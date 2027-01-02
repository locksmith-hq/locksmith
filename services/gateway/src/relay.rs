//! `POST /v1/relay` (S3 task 3.3): decrypt a bound secret inside the gateway, inject it into
//! one upstream request, return the redacted response and audit the call in the org's ledger
//! (S5 task 3.1, [`crate::audit`]).
//!
//! Order of checks, each before the next step runs:
//! 1. agent token ([`crate::auth`]: JWKS signature, audience, expiry, org) -> `401`, nothing
//!    else happens and nothing is audited;
//! 2. request shape -> `400`;
//! 3. grant (S4 task 2.2): the agent's grants (cached at most 10 s, [`crate::grants::GrantCache`])
//!    must hold an unexpired `relay` grant for the secret -> `403 no_grant`; grants that cannot
//!    be read -> `502 grants_unavailable` (fail closed);
//! 4. binding for the secret and the target's origin -> `403 denied`. In the shared gateway a
//!    secret with no binding of any kind gets a candidate instead: the target's `https` origin
//!    with `Authorization: Bearer {secret}` ([`crate::pin`], GW-2);
//! 5. DNS and address guard -> `403 denied_address` (still no fetch, no unwrap). Refusals in
//!    steps 3-5 append one `relay.denied` event with the agent id (the response stands even if
//!    that append fails: nothing was decrypted);
//! 6. append `relay.attempt` to the ledger; if that fails -> `503 audit_unavailable`, with no
//!    material fetch, no unwrap and no upstream call (fail closed);
//!    6b. a candidate is pinned through the control plane's create-only route; anything but the
//!    candidate coming back -> `403 denied`, no answer -> `503 binding_unavailable`;
//! 7. fetch material, unwrap DEK (cached), open the version. Nothing before this step touches
//!    the material or the KMS;
//! 8. render the binding's header template, send through a client pinned to the checked
//!    addresses that follows no redirects;
//! 9. read the response (identity encoding only, size-bounded), redact headers and body with
//!    `ls-redact` (plain, base64, URL, hex, JSON, base32, UTF-16 and \u-escaped forms), re-check that nothing matches, and
//!    withhold the response with `502` if any of that fails (fail closed);
//! 10. append `relay.outcome` naming the attempt, retried up to [`RelayOptions::outcome_retries`]
//!     times (idempotent on the attempt id). If it still fails, a successful response is
//!     withheld (`500 audit_failed`); the open attempt stays visible in the ledger.
//!
//! The value lives in `SecretBytes` / `Zeroizing` buffers and is dropped once the header and the
//! redactor are built. Copies inside `http::HeaderValue`, hyper and rustls, and the redactor's
//! automaton, are outside the gateway's control and are not zeroized (best effort, as in
//! `ls-envelope`'s KMS client). Errors returned to the caller are fixed slugs; logs and the span
//! carry ids, host and outcome only.
//!
//! Protection level (design decision 9): containment plus prevention of direct reads. Redaction
//! is detection of the encodings `ls-redact` knows, not a proof the value cannot leave.

use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ls_redact::{MIN_ENCODED_LEN, Redactor, Secret};
use reqwest::header::{HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use tracing::Instrument;
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::audit::{AuditSink, EventKind, Method, Outcome, RelayEvent};
use crate::auth::AgentAuth;
use crate::aws_policy::{AwsBinding, AwsSignIn};
use crate::config::{Binding, Bindings};
use crate::decrypt::{DecryptError, Decryptor, MaterialError};
use crate::egress::{self, EgressError, Resolver};
use crate::grants::{GrantSource, allows_relay, key_names};
use crate::internal_hosts::InternalHosts;

/// Label in redaction markers: `[REDACTED:SECRET]`.
pub const REDACTION_LABEL: &str = "SECRET";

/// Request headers the caller may not set: hop-by-hop, framing, encoding negotiation.
const DROPPED_REQUEST_HEADERS: &[&str] = &[
    "host",
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "content-length",
    "accept-encoding",
];

/// Response headers not passed back: hop-by-hop and framing (the body length changes when
/// redacted).
const DROPPED_RESPONSE_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "content-length",
];

/// Limits and timeouts.
#[derive(Debug, Clone, Copy)]
pub struct RelayOptions {
    pub connect_timeout: Duration,
    /// Whole upstream call, including reading the body.
    pub timeout: Duration,
    /// Largest upstream request body accepted from the caller.
    pub max_request_body: usize,
    /// Largest upstream response body read; a larger one is withheld (`502`).
    pub max_response_body: usize,
    /// Retries of a failed `relay.outcome` append (design decision 5: 3).
    pub outcome_retries: u32,
    /// Wait before the first outcome retry; doubled for each further retry.
    pub outcome_retry_backoff: Duration,
}

impl Default for RelayOptions {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(5),
            timeout: Duration::from_secs(30),
            max_request_body: 1024 * 1024,
            max_response_body: 10 * 1024 * 1024,
            outcome_retries: 3,
            outcome_retry_backoff: Duration::from_millis(100),
        }
    }
}

/// Everything the `/v1` routes need. No `Debug`/`Clone`: it holds the decrypt path.
pub struct Relay {
    auth: Arc<AgentAuth>,
    grants: Arc<dyn GrantSource>,
    bindings: Bindings,
    decryptor: Decryptor,
    /// Credentials made when they are used ([`crate::credential`]); `None`: stored secrets only.
    credentials: Option<Arc<dyn crate::credential::CredentialSource>>,
    resolver: Arc<dyn Resolver>,
    audit: Arc<dyn AuditSink>,
    options: RelayOptions,
    git: crate::git::GitState,
    aws: crate::aws::AwsOptions,
    /// Google Cloud access with no stored key; `None`: such a binding is refused.
    gcp: Option<crate::gcp_calls::GcpAccess>,
    /// Short-lived credentials issued over MCP (m1-remote-mcp task 3.3).
    short_lived: crate::short_lived::ShortLivedStore,
    /// The agent-layer MCP client registry (task 4.2), read before a short-lived credential is
    /// honoured so a revoke takes effect here without waiting for `/mcp` traffic.
    revoked_agents: Option<Arc<dyn crate::mcp_clients::AgentClients>>,
    /// First-use pinning (GW-2): the shared gateway only. `None` refuses a secret with no
    /// binding, as a fixed-org gateway always does.
    pinner: Option<Arc<dyn crate::pin::BindingPinner>>,
    /// Bindings this app pinned, until the org's app is rebuilt with them (at most 10 s).
    pinned: std::sync::Mutex<std::collections::HashMap<Uuid, Binding>>,
    /// Tokens of `oauth_client` bindings, until shortly before they expire.
    tokens: crate::http_auth::TokenCache,
    /// The install's internal hosts: reachable through a binding, never through a first-use pin.
    internal_hosts: Arc<InternalHosts>,
    /// Users' accounts at MCP servers they sign in to; `None`: those servers' tools are not served.
    mcp_accounts: Option<Arc<crate::mcp_accounts::McpAccounts>>,
    /// Locksmith KMS keys (`/v1/kms/keys/...`); `None`: those routes answer `503`.
    kms: Option<Arc<dyn crate::kms::KmsSource>>,
    /// Where calls a limits rule holds for a person's yes are asked (the control plane in production); `None`
    /// refuses them as `approval_required`.
    approvals: Option<Arc<dyn crate::approvals::ApprovalSource>>,
    /// Runs the MCP tool `query_database`; `None`: the tool answers `unavailable`.
    databases: Option<Arc<crate::pg::Databases>>,
    /// The console's address, for a link to an approval; none gives the approval's id only.
    console: Option<Arc<crate::mcp_upstream::elicit::Elicitation>>,
}

impl Relay {
    /// `auth` must verify tokens for `bindings.org_id`, the org this gateway serves.
    pub fn new(
        auth: Arc<AgentAuth>,
        grants: Arc<dyn GrantSource>,
        bindings: Bindings,
        decryptor: Decryptor,
        resolver: Arc<dyn Resolver>,
        audit: Arc<dyn AuditSink>,
        options: RelayOptions,
    ) -> Self {
        Self {
            auth,
            grants,
            bindings,
            decryptor,
            credentials: None,
            resolver,
            audit,
            options,
            git: crate::git::GitState::default(),
            aws: crate::aws::AwsOptions::default(),
            gcp: None,
            kms: None,
            approvals: None,
            databases: None,
            console: None,
            short_lived: crate::short_lived::ShortLivedStore::default(),
            revoked_agents: None,
            pinner: None,
            pinned: Default::default(),
            tokens: Default::default(),
            internal_hosts: Default::default(),
            mcp_accounts: None,
        }
    }

    /// Let bindings reach the install's internal hosts ([`crate::internal_hosts`]).
    pub fn with_internal_hosts(mut self, hosts: Arc<InternalHosts>) -> Self {
        self.internal_hosts = hosts;
        self
    }

    /// Serve MCP servers whose users sign in with OAuth.
    pub fn with_mcp_accounts(mut self, accounts: Arc<crate::mcp_accounts::McpAccounts>) -> Self {
        self.mcp_accounts = Some(accounts);
        self
    }

    pub(crate) fn mcp_accounts(&self) -> Option<&crate::mcp_accounts::McpAccounts> {
        self.mcp_accounts.as_deref()
    }

    pub(crate) fn internal_hosts(&self) -> &InternalHosts {
        &self.internal_hosts
    }

    /// Pin a granted secret with no binding to the `https` origin of its first relay (GW-2).
    pub fn with_pinner(mut self, pinner: Arc<dyn crate::pin::BindingPinner>) -> Self {
        self.pinner = Some(pinner);
        self
    }

    /// The relay binding of `secret_id`: configured, or pinned by this app.
    pub(crate) fn binding_for(&self, secret_id: Uuid) -> Option<Binding> {
        if let Some(b) = self.bindings.relay_for(secret_id) {
            return Some(b.clone());
        }
        self.pinned
            .lock()
            .ok()
            .and_then(|p| p.get(&secret_id).cloned())
    }

    /// The cloud binding whose calls with `secret_id` the gateway signs in; none when the secret has a relay binding.
    fn cloud_binding_for(&self, secret_id: Uuid) -> Option<CloudBinding<'_>> {
        if self.bindings.relay_for(secret_id).is_some() {
            return None;
        }
        let aws = self.bindings.aws_for_secret(secret_id);
        aws.map(CloudBinding::Aws).or_else(|| {
            self.bindings
                .gcp_for_secret(secret_id)
                .map(CloudBinding::Gcp)
        })
    }

    /// Check short-lived credentials against the agent MCP client registry (task 4.2): a
    /// credential of a revoked agent is refused and the agent's credentials are dropped, and a
    /// registry that cannot be read refuses every short-lived credential (fail closed). In
    /// production the same cache `/mcp` reads ([`crate::mcp_clients::ClientsCache`]).
    pub fn with_revoked_agents(
        mut self,
        clients: Arc<dyn crate::mcp_clients::AgentClients>,
    ) -> Self {
        self.revoked_agents = Some(clients);
        self
    }

    /// Whether short-lived credentials of `agent_id` must be refused: its MCP access is revoked,
    /// Drops the agent's credentials when it is. An error when the registry cannot be read: also refused.
    async fn short_lived_agent_revoked(
        &self,
        agent_id: Uuid,
    ) -> Result<bool, crate::auth::AuthError> {
        let Some(clients) = &self.revoked_agents else {
            return Ok(false);
        };
        match clients.revoked().await {
            Ok(set) if set.contains(&agent_id) => {
                match self.short_lived.drop_agent(agent_id).await {
                    Ok(dropped) => {
                        tracing::info!(agent_id = %agent_id, dropped, "revoked MCP agent: short-lived credentials dropped")
                    }
                    // Still refused: every use checks the registry first.
                    Err(e) => {
                        tracing::warn!(agent_id = %agent_id, error.type = ?e, "revoked MCP agent: short-lived credentials not dropped")
                    }
                }
                Ok(true)
            }
            Ok(_) => Ok(false),
            Err(_) => {
                tracing::warn!("revoked MCP agents unreadable; short-lived credential refused");
                Err(crate::auth::AuthError::AccessUnavailable)
            }
        }
    }

    /// Ask `source` about calls a limits rule holds for a person's yes (the control plane in production).
    pub fn with_approvals(mut self, source: Arc<dyn crate::approvals::ApprovalSource>) -> Self {
        self.approvals = Some(source);
        self
    }

    pub(crate) fn approvals(&self) -> Option<&Arc<dyn crate::approvals::ApprovalSource>> {
        self.approvals.as_ref()
    }

    /// Run agents' statements on databases (the MCP tool `query_database`).
    pub fn with_databases(mut self, databases: crate::pg::Databases) -> Self {
        self.databases = Some(Arc::new(databases));
        self
    }

    pub(crate) fn databases(&self) -> Option<&Arc<crate::pg::Databases>> {
        self.databases.as_ref()
    }

    /// Link a held call's answer to its approval in the console `links` knows.
    pub fn with_console_links(
        mut self,
        links: Arc<crate::mcp_upstream::elicit::Elicitation>,
    ) -> Self {
        self.console = Some(links);
        self
    }

    /// The console page where a person decides `approval_id`, when the console's address is known.
    pub(crate) fn approval_link(&self, approval_id: &str) -> Option<String> {
        self.console.as_ref()?.console_link(
            &if crate::access_requests::is_request_id(approval_id) {
                format!("approvals/{approval_id}")
            } else {
                format!("access/approvals/{approval_id}")
            },
        )
    }

    /// Serve Locksmith KMS keys from `source` (the control plane in production).
    pub fn with_kms(mut self, source: Arc<dyn crate::kms::KmsSource>) -> Self {
        self.kms = Some(source);
        self
    }

    pub(crate) fn kms(&self) -> Option<&Arc<dyn crate::kms::KmsSource>> {
        self.kms.as_ref()
    }

    /// Sign calls in to Google Cloud for bindings of a cloud role.
    pub fn with_gcp(mut self, gcp: Option<crate::gcp_calls::GcpAccess>) -> Self {
        self.gcp = gcp;
        self
    }

    /// Replace the AWS route's options (D2): the STS endpoint override for tests and Floci.
    pub fn with_aws(mut self, aws: crate::aws::AwsOptions) -> Self {
        self.aws = aws;
        self
    }

    pub(crate) fn gcp(&self) -> Option<&crate::gcp_calls::GcpAccess> {
        self.gcp.as_ref()
    }

    pub(crate) fn aws(&self) -> &crate::aws::AwsOptions {
        &self.aws
    }

    /// Replace the Git route's timeouts and token cache (D1).
    pub fn with_git(mut self, git: crate::git::GitState) -> Self {
        self.git = git;
        self
    }

    pub(crate) fn git(&self) -> &crate::git::GitState {
        &self.git
    }

    /// Replace the short-lived credential store ([`crate::short_lived::ShortLivedStore`]): one
    /// that refuses to mint on a multi-instance gateway, or one with a shared backend.
    pub fn with_short_lived(mut self, store: crate::short_lived::ShortLivedStore) -> Self {
        self.short_lived = store;
        self
    }

    pub(crate) fn short_lived(&self) -> &crate::short_lived::ShortLivedStore {
        &self.short_lived
    }

    pub(crate) fn audit(&self) -> &dyn AuditSink {
        self.audit.as_ref()
    }

    /// Ask `source` for a session's credential before the stored secret ([`crate::credential`]).
    pub fn with_credentials(
        mut self,
        source: Arc<dyn crate::credential::CredentialSource>,
    ) -> Self {
        self.credentials = Some(source);
        self
    }

    pub(crate) fn credentials(&self) -> Option<&dyn crate::credential::CredentialSource> {
        self.credentials.as_deref()
    }

    pub(crate) fn decryptor(&self) -> &Decryptor {
        &self.decryptor
    }

    pub(crate) fn resolver(&self) -> &dyn Resolver {
        self.resolver.as_ref()
    }

    pub fn options(&self) -> &RelayOptions {
        &self.options
    }

    pub fn auth(&self) -> &AgentAuth {
        &self.auth
    }

    pub fn grants(&self) -> &dyn GrantSource {
        self.grants.as_ref()
    }

    pub fn bindings(&self) -> &Bindings {
        &self.bindings
    }
}

/// The caller's request. Header pairs are `[name, value]`; the body is text (`body`) or bytes
/// (`body_base64`), not both.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayRequest {
    pub secret_id: Uuid,
    pub version: u32,
    pub method: String,
    pub url: String,
    #[serde(default, deserialize_with = "header_pairs")]
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
    pub body_base64: Option<String>,
}

/// Header pairs as `[[name, value], ...]`, or, as many clients write them, `{name: value}`.
fn header_pairs<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<(String, String)>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Headers {
        Pairs(Vec<(String, String)>),
        Map(std::collections::BTreeMap<String, String>),
        Null(()),
    }
    Ok(match Headers::deserialize(d)? {
        Headers::Pairs(p) => p,
        Headers::Map(m) => m.into_iter().collect(),
        Headers::Null(()) => Vec::new(),
    })
}

/// The redacted upstream response. `body` when the redacted body is UTF-8, else `body_base64`.
#[derive(Serialize, Deserialize)]
pub struct RelayResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body_base64: Option<String>,
}

/// Error body: a fixed slug and the request id. Never upstream, KMS or control-plane text.
#[derive(Serialize)]
struct ErrorBody {
    error: &'static str,
    /// For `bad_request`: which check failed, a fixed slug (never a value from the request).
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
    /// For `approval_required` and `approval_denied`: the approval a person decides (`apv_...`).
    #[serde(skip_serializing_if = "Option::is_none")]
    approval_id: Option<String>,
    /// For `approval_required`: the console page where a person signs in and decides it.
    #[serde(skip_serializing_if = "Option::is_none")]
    approval_url: Option<String>,
    /// What the refusal means and what to do next, for a person or an agent. Fixed text, plus the origin the key is
    /// bound to for a call to another host; never upstream text.
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<String>,
    request_id: String,
}

/// The answer to a refused agent token. A paused org is a `403 agents_paused` and a blocked agent
/// a `403 agent_blocked` (`403 member_removed` when its person left the workspace, `403 account_suspended` when their
/// account is suspended), so the agent (and `smith doctor`) can say why every call fails until an
/// admin resumes or unblocks it, without signing in again. When the pause and revoke state could not be read the
/// token may be fine, so the answer is a `503 unavailable` to retry, never one that sends the agent to sign in. Every other
/// refusal, a revoked session included, is the usual `401 unauthenticated` with no reason.
pub(crate) fn auth_refused(e: crate::auth::AuthError, request_id: &str) -> Response {
    match e {
        crate::auth::AuthError::Paused => error(StatusCode::FORBIDDEN, "agents_paused", request_id),
        crate::auth::AuthError::Blocked => {
            error(StatusCode::FORBIDDEN, "agent_blocked", request_id)
        }
        crate::auth::AuthError::Removed => {
            error(StatusCode::FORBIDDEN, "member_removed", request_id)
        }
        crate::auth::AuthError::Suspended => {
            error(StatusCode::FORBIDDEN, "account_suspended", request_id)
        }
        crate::auth::AuthError::Held => error(StatusCode::FORBIDDEN, "workspace_held", request_id),
        crate::auth::AuthError::AccessUnavailable => try_later(request_id),
        _ => error(StatusCode::UNAUTHORIZED, "unauthenticated", request_id),
    }
}

/// Seconds an agent waits before it calls again when the gateway could not read whether it may.
const RETRY_AFTER_SECS: u16 = 5;

/// `503 unavailable` with `Retry-After`: nothing is wrong with the token, and nothing was sent.
#[track_caller]
pub(crate) fn try_later(request_id: &str) -> Response {
    let mut r = error(StatusCode::SERVICE_UNAVAILABLE, "unavailable", request_id);
    r.headers_mut().insert(
        axum::http::header::RETRY_AFTER,
        HeaderValue::from(RETRY_AFTER_SECS),
    );
    r
}

#[track_caller]
pub(crate) fn error(status: StatusCode, slug: &'static str, request_id: &str) -> Response {
    error_with(
        status,
        slug,
        None,
        ls_mcp_server::explain::sentence(slug),
        request_id,
    )
}

/// [`error`] without a sentence, where the slug's own would be about something else.
#[track_caller]
pub(crate) fn error_slug_only(
    status: StatusCode,
    slug: &'static str,
    request_id: &str,
) -> Response {
    error_with(status, slug, None, None, request_id)
}

/// The answer to something held for a person's approval, or refused by one.
#[track_caller]
pub(crate) fn error_held(refused: &crate::approvals::Refused, request_id: &str) -> Response {
    error_body(
        refused.status(),
        ErrorBody {
            error: refused.slug,
            reason: None,
            approval_id: refused.approval_id.clone(),
            approval_url: refused.approval_url.clone(),
            message: ls_mcp_server::explain::sentence(refused.slug),
            request_id: request_id.to_owned(),
        },
    )
}

#[track_caller]
fn error_with(
    status: StatusCode,
    slug: &'static str,
    reason: Option<&'static str>,
    sentence: Option<String>,
    request_id: &str,
) -> Response {
    error_body(
        status,
        ErrorBody {
            error: slug,
            reason,
            approval_id: None,
            approval_url: None,
            message: sentence,
            request_id: request_id.to_owned(),
        },
    )
}

#[track_caller]
fn error_body(status: StatusCode, body: ErrorBody) -> Response {
    let (slug, reason, request_id) = (body.error, body.reason, body.request_id.clone());
    let mut r = (status, Json(body)).into_response();
    // Why, for the request's closing log line.
    ls_service::telemetry::Refusal {
        error_type: slug,
        message: reason,
        at: Some(std::panic::Location::caller()),
    }
    .note(&mut r);
    crate::answer::with_request_id(r, &request_id)
}

/// A validated caller request.
struct Parsed {
    secret_id: Uuid,
    version: u32,
    method: reqwest::Method,
    url: Url,
    headers: reqwest::header::HeaderMap,
    body: Vec<u8>,
}

/// The request, or the fixed slug of the check it failed (`bad_request`'s `reason`).
fn parse(body: &[u8], max_body: usize) -> Result<Parsed, &'static str> {
    let value: serde_json::Value = serde_json::from_slice(body).map_err(|_| "invalid_json")?;
    // The first missing field, in the order the request is written.
    for (field, missing) in [
        ("secret_id", "secret_id_required"),
        ("version", "version_required"),
        ("method", "method_required"),
        ("url", "url_required"),
    ] {
        if value.get(field).is_none_or(serde_json::Value::is_null) {
            return Err(missing);
        }
    }
    let req: RelayRequest = serde_json::from_value(value).map_err(|_| "invalid_arguments")?;
    if req.version == 0 {
        return Err("invalid_version");
    }
    let method =
        reqwest::Method::from_bytes(req.method.as_bytes()).map_err(|_| "invalid_method")?;
    // TRACE answers with the request it got, the key included.
    if matches!(method, reqwest::Method::CONNECT | reqwest::Method::TRACE) {
        return Err("invalid_method");
    }
    let mut url = Url::parse(&req.url).map_err(|_| "invalid_url")?;
    if !matches!(url.scheme(), "http" | "https") || url.host().is_none() {
        return Err("invalid_url");
    }
    url.set_fragment(None);
    let mut headers = reqwest::header::HeaderMap::new();
    for (name, value) in &req.headers {
        let name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| "invalid_header")?;
        let value = HeaderValue::from_str(value).map_err(|_| "invalid_header")?;
        if DROPPED_REQUEST_HEADERS.contains(&name.as_str()) {
            continue;
        }
        headers.append(name, value);
    }
    let body = match (req.body, req.body_base64) {
        (Some(_), Some(_)) => return Err("body_and_body_base64"),
        (Some(t), None) => t.into_bytes(),
        (None, Some(b)) => B64.decode(b).map_err(|_| "invalid_body_base64")?,
        (None, None) => Vec::new(),
    };
    if body.len() > max_body {
        return Err("body_too_large");
    }
    Ok(Parsed {
        secret_id: req.secret_id,
        version: req.version,
        method,
        url,
        headers,
        body,
    })
}

/// How a relay attempt ended, before it is turned into a response.
struct Failure {
    outcome: Outcome,
    status: StatusCode,
    slug: &'static str,
    upstream_status: Option<u16>,
    /// The approval a held call waits on or was denied by (`apv_...`), for the agent to tell its person.
    approval_id: Option<String>,
    /// Said in place of the slug's own sentence.
    message: Option<String>,
}

impl Failure {
    fn new(outcome: Outcome, status: StatusCode, slug: &'static str) -> Self {
        Self {
            outcome,
            status,
            slug,
            upstream_status: None,
            approval_id: None,
            message: None,
        }
    }

    /// The answer is a refusal, not a broken relay: a denial, or a stored value that cannot be used (or no such
    /// version), which is the workspace's to fix.
    fn is_refusal(&self) -> bool {
        self.outcome.is_denial()
            || matches!(
                self.slug,
                "secret_too_short"
                    | "secret_unusable"
                    | "not_found"
                    | "role_refused"
                    | "aws_key_refused"
                    | "gcp_refused"
            )
    }

    /// What refused the call, when the ledger's `denied` stands for more than a host the secret is not bound to.
    fn refused_by(&self) -> Option<&'static str> {
        (self.outcome == Outcome::Denied && self.slug != Outcome::Denied.as_str())
            .then_some(self.slug)
    }

    fn with_approval(mut self, approval_id: Option<String>) -> Self {
        self.approval_id = approval_id;
        self
    }

    fn with_message(mut self, message: impl Into<String>) -> Self {
        self.message = Some(message.into());
        self
    }

    fn redaction(upstream_status: u16) -> Self {
        Self {
            upstream_status: Some(upstream_status),
            ..Self::new(
                Outcome::RedactionFailed,
                StatusCode::BAD_GATEWAY,
                "response_withheld",
            )
        }
    }
}

/// The words for an answer over the size the gateway reads.
fn too_large(limit: usize) -> String {
    format!(
        "The upstream response is larger than the {} MB this gateway passes on, so it was withheld. Ask the service \
         for less at a time, such as one page or a byte range.",
        limit.div_ceil(1024 * 1024)
    )
}

/// The words of a refusal of a host the key is not bound to, saying how to bind it.
pub(crate) fn not_bound_here(origin: &str) -> String {
    format!(
        "This key can be sent only to {origin}, the host it is bound to. To use it with another host, such as a self-hosted GitLab, a workspace \
         owner or admin binds the key to that host on the Bindings page of the Locksmith \
         console. On a self-hosted install, an internal host must also be listed in \
         LOCKSMITH_INTERNAL_HOSTS. Do not retry with another URL."
    )
}

fn denied() -> Failure {
    Failure::new(Outcome::Denied, StatusCode::FORBIDDEN, "denied")
}

/// `host` or `host:port` when the URL names a non-default port (span attribute only).
fn span_host(url: &Url) -> String {
    let host = url.host_str().unwrap_or("-");
    match url.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_owned(),
    }
}

/// What every event of one call shares. The host is recorded only when the outcome says the
/// origin matched the binding ([`Outcome::origin_checked`]).
struct CallAudit {
    agent_id: Uuid,
    session: crate::session::Session,
    secret_id: Uuid,
    version: u32,
    method: Option<Method>,
    host: Option<String>,
    port: Option<u16>,
    /// Set once the target passed the address guard as one of the install's internal hosts.
    internal: std::sync::atomic::AtomicBool,
    /// Set once a person's approval let the call through.
    approval: std::sync::OnceLock<String>,
}

impl CallAudit {
    fn event(&self, kind: EventKind, status: Option<u16>, attempt_id: Option<Uuid>) -> RelayEvent {
        let host_ok = match kind {
            EventKind::Attempt => true,
            EventKind::Outcome(o) | EventKind::Denied(o) => o.origin_checked(),
            EventKind::GitFetch(_)
            | EventKind::GitPush(_)
            | EventKind::GitDenied(_)
            | EventKind::SshSigned
            | EventKind::SshDenied(_)
            | EventKind::DbDenied(_)
            | EventKind::DbOpened
            | EventKind::DbClosed(_) => true,
            EventKind::CredentialIssued => false,
        };
        RelayEvent {
            kind,
            agent_id: self.agent_id,
            secret_id: self.secret_id,
            version: self.version,
            method: self.method,
            host: self.host.clone().filter(|_| host_ok),
            port: self.port.filter(|_| host_ok),
            status,
            attempt_id,
            issued: None,
            session: self.session,
            internal: host_ok && self.internal.load(std::sync::atomic::Ordering::Relaxed),
            refused_by: None,
            approval_id: self
                .approval
                .get()
                .cloned()
                .filter(|_| matches!(kind, EventKind::Attempt | EventKind::Outcome(_))),
        }
    }
}

/// Append the outcome of an attempt, retrying failures that may be transient. The control
/// plane returns the stored event for a resent outcome, so a retry after a lost response does
/// not append twice. Git delegation records its outcomes through this too.
pub(crate) async fn append_outcome(relay: &Relay, ev: RelayEvent) -> bool {
    let mut wait = relay.options.outcome_retry_backoff;
    for try_no in 0..=relay.options.outcome_retries {
        match relay.audit.append(ev.clone()).await {
            Ok(_) => return true,
            Err(crate::audit::AuditError::Rejected) => {
                tracing::error!(kind = ?ev.kind, "outcome event refused by the ledger");
                return false;
            }
            Err(crate::audit::AuditError::Unavailable) => {
                tracing::warn!(kind = ?ev.kind, attempt = try_no + 1, "outcome event not appended");
                if try_no < relay.options.outcome_retries {
                    tokio::time::sleep(wait).await;
                    wait = wait.saturating_mul(2);
                }
            }
        }
    }
    false
}

/// The handler. See the module docs for the order of checks.
///
/// Besides an agent token, the bearer may be a short-lived credential the agent MCP issued
/// ([`crate::short_lived`], m1-remote-mcp task 3.3): it runs as the agent it was issued to and
/// is refused (`403 denied`, audited) for any secret but the one it is scoped to. An unknown or
/// expired one is a `401` like a bad agent token.
pub async fn handle(relay: Arc<Relay>, headers: HeaderMap, body: Bytes) -> Response {
    let request_id = Uuid::new_v4().to_string();
    let short_lived = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| ls_service::auth::bearer(v.as_bytes()))
        .and_then(|t| std::str::from_utf8(t).ok())
        .filter(|t| t.starts_with(crate::short_lived::PREFIX));
    if let Some(token) = short_lived {
        let scope = match relay
            .short_lived
            .resolve(token, time::OffsetDateTime::now_utc())
            .await
        {
            Ok(s) => s,
            // Fail closed: a credential that cannot be looked up is not honoured.
            Err(e) => {
                tracing::warn!(
                    ?e,
                    "relay credential refused: the shared credential store did not answer"
                );
                return error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "short_lived_unavailable",
                    &request_id,
                );
            }
        };
        return match scope.filter(|s| s.org_id == relay.bindings.org_id) {
            Some(s) => {
                match relay.short_lived_agent_revoked(s.agent_id).await {
                    Ok(false) => {}
                    Ok(true) => {
                        tracing::info!(
                            reason = "short_lived_agent_revoked",
                            "relay credential refused"
                        );
                        return error(StatusCode::UNAUTHORIZED, "unauthenticated", &request_id);
                    }
                    Err(e) => return auth_refused(e, &request_id),
                }
                // A short-lived credential has no token id: only a pause stops it (T8).
                if let Err(e) = relay.auth.check_request(s.agent_id, None).await {
                    tracing::info!(reason = e.as_str(), "relay credential refused");
                    return auth_refused(e, &request_id);
                }
                let agent = crate::auth::AgentIdentity {
                    agent_id: s.agent_id,
                    org_id: s.org_id,
                    session: Default::default(),
                };
                let only = Only {
                    secret_id: s.secret_id,
                    credential_id: s.credential_id,
                };
                handle_scoped(relay, agent, Some(only), request_id, body).await
            }
            None => {
                tracing::info!(
                    reason = "short_lived_unknown_or_expired",
                    "relay credential refused"
                );
                error(StatusCode::UNAUTHORIZED, "unauthenticated", &request_id)
            }
        };
    }
    let agent = match relay.auth.authenticate(&headers).await {
        Ok(a) => a,
        Err(e) => {
            tracing::info!(reason = e.as_str(), "agent token refused");
            return auth_refused(e, &request_id);
        }
    };
    handle_as(relay, agent, request_id, body).await
}

/// The relay for an already authenticated agent: every check, the audit events and the
/// redaction are the ones `/v1/relay` runs. The MCP `relay_http_request` tool enters here
/// (m1-remote-mcp task 3.2) after `/mcp` verified the same agent token.
pub(crate) async fn handle_as(
    relay: Arc<Relay>,
    agent: crate::auth::AgentIdentity,
    request_id: String,
    body: Bytes,
) -> Response {
    handle_scoped(relay, agent, None, request_id, body).await
}

/// A request without `version` relays the secret's newest one, read from the agent's own grant
/// (the cached set first, then fresh, so a version saved since is found). A secret the agent
/// holds no grant for gets version 1, so that the relay's own grant check refuses it as `no_grant`: "a version is
/// missing" would have the agent fix and resend a request it may not make. The second answer is `true` when the
/// grants could not be read: the newest version is not known then, so the call must be refused and never sent with a
/// guess, even if a later read works.
async fn with_newest_version(
    relay: &Relay,
    agent: &crate::auth::AgentIdentity,
    body: Bytes,
) -> (Bytes, bool) {
    let Ok(serde_json::Value::Object(mut args)) =
        serde_json::from_slice::<serde_json::Value>(&body)
    else {
        return (body, false);
    };
    let id = args
        .get("secret_id")
        .and_then(serde_json::Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok());
    // An AWS binding names the version it signs with, and a cloud role has none to name.
    if let Some(cloud) = id.and_then(|id| relay.cloud_binding_for(id)) {
        let version = match cloud {
            CloudBinding::Aws(aws) => aws.version,
            CloudBinding::Gcp(_) => 1,
        };
        args.insert("version".to_owned(), serde_json::json!(version));
        let named = serde_json::to_vec(&serde_json::Value::Object(args));
        return (named.map_or(body, Bytes::from), false);
    }
    if !args.get("version").is_none_or(serde_json::Value::is_null) {
        return (body, false);
    }
    let Some(id) = id else {
        return (body, false);
    };
    let key = || key_names([id]);
    let newest = |grants: &[crate::grants::Grant]| grants.first().and_then(|g| g.current_version);
    let mut unread = false;
    let mut v = relay
        .grants
        .grants_on(agent.agent_id, key())
        .await
        .ok()
        .and_then(|g| newest(&g));
    if v.is_none() {
        v = match relay.grants.grants_on_uncached(agent.agent_id, key()).await {
            Ok(g) if !g.is_empty() => newest(&g),
            Ok(_) => Some(1),
            Err(_) => {
                unread = true;
                Some(1)
            }
        };
    }
    let Some(v) = v else { return (body, false) };
    args.insert("version".to_owned(), serde_json::json!(v));
    let body = serde_json::to_vec(&serde_json::Value::Object(args)).map_or(body, Bytes::from);
    (body, unread)
}

/// A short-lived credential's restriction: the one secret it may relay.
#[derive(Clone, Copy)]
struct Only {
    secret_id: Uuid,
    credential_id: Uuid,
}

async fn handle_scoped(
    relay: Arc<Relay>,
    agent: crate::auth::AgentIdentity,
    only: Option<Only>,
    request_id: String,
    body: Bytes,
) -> Response {
    // A hold that stops the relay (a reached quota) refuses before anything is read or billed.
    if let Err(e) = relay.auth.check_relay().await {
        tracing::info!(request_id = %request_id, reason = e.as_str(), "relay refused by a hold");
        return auth_refused(e, &request_id);
    }
    let (body, unread) = with_newest_version(&relay, &agent, body).await;
    let req = match parse(&body, relay.options.max_request_body) {
        Ok(mut req) => {
            match relay.cloud_binding_for(req.secret_id) {
                Some(CloudBinding::Aws(aws)) => {
                    crate::aws_calls::drop_signing_headers(&mut req.headers);
                    if aws.sign_in == AwsSignIn::Role {
                        req.version = 0;
                    }
                }
                Some(CloudBinding::Gcp(_)) => {
                    req.headers.remove(reqwest::header::AUTHORIZATION);
                    req.version = 0;
                }
                None => {}
            }
            req
        }
        Err(reason) => {
            tracing::info!(request_id = %request_id, reason, "relay request refused as malformed");
            return error_with(
                StatusCode::BAD_REQUEST,
                "bad_request",
                Some(reason),
                ls_mcp_server::explain::sentence("bad_request"),
                &request_id,
            );
        }
    };

    let host = span_host(&req.url);
    let span = tracing::info_span!(
        "relay",
        request_id = %request_id,
        agent_id = %agent.agent_id,
        secret_id = %req.secret_id,
        version = req.version,
        upstream.host = %host,
        http.request.method = %req.method,
        outcome = tracing::field::Empty,
        upstream.status = tracing::field::Empty,
        credential_id = tracing::field::Empty,
    );
    if let Some(o) = only {
        span.record("credential_id", tracing::field::display(o.credential_id));
    }
    relay.auth.touch(&agent, "http", req.secret_id.to_string());
    let call = CallAudit {
        agent_id: agent.agent_id,
        session: agent.session,
        secret_id: req.secret_id,
        version: req.version,
        method: Method::from_http(&req.method),
        host: req.url.host_str().map(str::to_owned),
        port: req.url.port(),
        internal: Default::default(),
        approval: Default::default(),
    };

    // gateway.relay (ls-flows): a denial is a refusal; a run that failed after the checks, or
    // whose outcome the ledger did not take, is a failure.
    let flow = span.in_scope(|| ls_flows::catalog::GATEWAY_RELAY.start());
    async move {
        let mut attempt = None;
        let result = run(&relay, &call, &mut attempt, req, only, unread)
            .instrument(flow.span().clone())
            .await;
        let span = tracing::Span::current();
        let (outcome, status) = match &result {
            Ok(resp) => (Outcome::Ok, Some(resp.status)),
            Err(f) => (f.outcome, f.upstream_status),
        };
        span.record("outcome", outcome.as_str());
        if let Some(s) = status {
            span.record("upstream.status", s);
        }
        let outcome_recorded = match attempt {
            Some(id) => {
                append_outcome(
                    &relay,
                    call.event(EventKind::Outcome(outcome), status, Some(id)),
                )
                .await
            }
            None if outcome == Outcome::AuditUnavailable => {
                tracing::error!("relay attempt event not appended; refused before unwrap");
                true
            }
            None if outcome.is_denial() => {
                // One try: the call is refused whether or not the event lands.
                let mut event = call.event(EventKind::Denied(outcome), None, None);
                event.refused_by = result.as_ref().err().and_then(Failure::refused_by);
                if let Err(e) = relay.audit.append(event).await {
                    tracing::error!(error.message = %e, "relay denied event not appended");
                }
                true
            }
            None => {
                // Failed after the policy checks but before the attempt (DNS, client setup):
                // nothing was decrypted; record it as an attempt and its outcome.
                match relay
                    .audit
                    .append(call.event(EventKind::Attempt, None, None))
                    .await
                {
                    Ok(id) => {
                        append_outcome(
                            &relay,
                            call.event(EventKind::Outcome(outcome), status, Some(id)),
                        )
                        .await;
                    }
                    Err(e) => {
                        tracing::error!(error.message = %e, "relay attempt event not appended");
                    }
                }
                true
            }
        };
        match &result {
            Ok(_) if !outcome_recorded => {
                flow.fail_with("audit_failed", &"relay outcome event not appended");
            }
            Ok(_) => flow.ok(),
            Err(f) if f.outcome.is_denial() => flow.refused(f.outcome.as_str()),
            Err(f) if f.is_refusal() => flow.refused(f.slug),
            Err(f) => flow.fail_with(
                f.outcome.as_str(),
                &format_args!("relay ended with {} ({})", f.outcome.as_str(), f.slug),
            ),
        }
        match result {
            Ok(_) if !outcome_recorded => {
                tracing::error!("relay outcome event not appended; response withheld");
                error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "audit_failed",
                    &request_id,
                )
            }
            Ok(resp) => {
                tracing::info!("relay completed");
                let mut r = (StatusCode::OK, Json(resp)).into_response();
                if let Ok(v) = HeaderValue::from_str(&request_id) {
                    r.headers_mut().insert("x-request-id", v);
                }
                r
            }
            Err(f) => {
                if f.is_refusal() {
                    tracing::info!(reason = f.slug, "relay refused");
                } else {
                    tracing::warn!(reason = f.slug, "relay failed");
                }
                if f.approval_id.is_none() && f.message.is_none() {
                    return error(f.status, f.slug, &request_id);
                }
                let mut r = (
                    f.status,
                    Json(ErrorBody {
                        error: f.slug,
                        reason: None,
                        approval_url: f
                            .approval_id
                            .as_deref()
                            .filter(|_| f.slug == "approval_required")
                            .and_then(|id| relay.approval_link(id)),
                        approval_id: f.approval_id,
                        message: f
                            .message
                            .or_else(|| ls_mcp_server::explain::sentence(f.slug)),
                        request_id: request_id.clone(),
                    }),
                )
                    .into_response();
                ls_service::telemetry::Refusal {
                    error_type: f.slug,
                    message: None,
                    at: None,
                }
                .note(&mut r);
                if let Ok(v) = HeaderValue::from_str(&request_id) {
                    r.headers_mut().insert("x-request-id", v);
                }
                r
            }
        }
    }
    .instrument(span)
    .await
}

/// Pin `candidate` (GW-2). Anything but the candidate coming back, a binding made by someone
/// else or a refusal included, is `403 denied`; no answer is `503 binding_unavailable`.
async fn pin_first_use(relay: &Relay, agent_id: Uuid, candidate: &Binding) -> Result<(), Failure> {
    let Some(pinner) = &relay.pinner else {
        return Err(denied());
    };
    match pinner.pin(agent_id, candidate).await {
        Ok(stored) if stored == *candidate => {
            tracing::info!(upstream.origin = %candidate.origin, "secret pinned on first use");
            if let Ok(mut p) = relay.pinned.lock() {
                p.insert(candidate.secret_id, stored);
            }
            Ok(())
        }
        Ok(_) | Err(crate::pin::PinError::Refused) => Err(denied()),
        Err(crate::pin::PinError::Production) => {
            // The grant may have ended since the cached read above (a production tag revokes grants a non-manager
            // gave): the missing grant is the reason to give, not the missing binding.
            let now = time::OffsetDateTime::now_utc();
            match relay
                .grants
                .grants_on_uncached(agent_id, key_names([candidate.secret_id]))
                .await
            {
                Ok(g) if !allows_relay(&g, candidate.secret_id, now) => return Err(no_grant()),
                _ => {}
            }
            tracing::info!("first-use pin refused: the secret is in production");
            Err(Failure::new(
                Outcome::Denied,
                StatusCode::FORBIDDEN,
                "binding_required",
            ))
        }
        Err(crate::pin::PinError::Unavailable) => {
            tracing::warn!("first-use pin not written");
            Err(Failure::new(
                Outcome::Denied,
                StatusCode::SERVICE_UNAVAILABLE,
                "binding_unavailable",
            ))
        }
    }
}

fn grants_unavailable() -> Failure {
    Failure::new(
        Outcome::GrantsUnavailable,
        StatusCode::BAD_GATEWAY,
        "grants_unavailable",
    )
}

async fn run(
    relay: &Relay,
    call: &CallAudit,
    attempt: &mut Option<Uuid>,
    req: Parsed,
    only: Option<Only>,
    version_unread: bool,
) -> Result<RelayResponse, Failure> {
    let agent_id = call.agent_id;
    // A short-lived credential relays its one secret and nothing else (before any lookup).
    if only.is_some_and(|o| o.secret_id != req.secret_id) {
        return Err(denied());
    }
    if version_unread {
        return Err(grants_unavailable());
    }
    // 3. Grant and its expiry: refused before the binding lookup, DNS, fetch or unwrap. The
    // expiry is re-checked here because the set may come from the cache. Read for the secret and those its binding
    // combines it with (4b).
    let bound = relay.binding_for(req.secret_id);
    let combined = bound.iter().flat_map(Binding::secret_ids);
    let keys = key_names(combined.chain([req.secret_id]));
    let grants = relay.grants.grants_on(agent_id, keys).await.map_err(|e| {
        tracing::warn!(reason = e.as_str(), "agent grants could not be read");
        grants_unavailable()
    })?;
    let now = time::OffsetDateTime::now_utc();
    if !allows_relay(&grants, req.secret_id, now) {
        return Err(no_grant());
    }
    // 4. Binding and origin: refused before any fetch or unwrap. In the shared gateway a secret
    // with no binding of any kind gets a candidate from the request's `https` origin, pinned
    // after the attempt event (GW-2).
    let cloud = relay.cloud_binding_for(req.secret_id);
    let mut signed_for = None;
    let (binding, first_use) = match bound {
        Some(b) => (b, false),
        // Calls the gateway signs in: the host must be one of the cloud's own service addresses.
        None if let Some(cloud) = cloud => {
            signed_for = Some(match cloud {
                CloudBinding::Aws(aws) => {
                    let scope = crate::aws_calls::scope(aws, &req.url)
                        .ok_or_else(|| denied().with_message(NOT_AN_AWS_ADDRESS))?;
                    SignedFor::Aws(aws, scope)
                }
                CloudBinding::Gcp(gcp) => {
                    if let Some(why) =
                        crate::gcp_calls::refused(&req.method, &req.url, &req.headers)
                    {
                        return Err(denied().with_message(gcp_refusal(why)));
                    }
                    SignedFor::Gcp(gcp)
                }
            });
            let to_cloud = Binding {
                secret_id: req.secret_id,
                origin: req.url.origin().ascii_serialization(),
                ..Binding::default()
            };
            (to_cloud, false)
        }
        None if relay.pinner.is_some() && !relay.bindings.binds(req.secret_id) => (
            crate::pin::candidate(req.secret_id, &req.url).ok_or_else(denied)?,
            true,
        ),
        None => return Err(denied()),
    };
    // 4b. SB-2: every secret the binding combines needs the agent's relay grant too. The other
    // secrets are used at the version the grant reports as newest.
    let mut versions = Vec::new();
    for id in binding.secret_ids() {
        if id == req.secret_id {
            versions.push((id, req.version));
            continue;
        }
        if !allows_relay(&grants, id, now) {
            return Err(no_grant());
        }
        let newest = grants
            .iter()
            .find(|g| g.secret_id == id && g.current_version.is_some())
            .and_then(|g| g.current_version)
            .ok_or_else(|| {
                Failure::new(
                    Outcome::MaterialError,
                    StatusCode::BAD_GATEWAY,
                    "secret_unavailable",
                )
            })?;
        versions.push((id, newest));
    }
    // 4c. The limits on the grants of every secret the call uses, and on their agent (agent data model v2, V5):
    // method, host and path, before any DNS, fetch or unwrap. Checked after the binding, so a call the binding
    // refuses doesn't use up a rate.
    // A one-call pass is given back if the call fails before it is sent.
    let mut pass = crate::approvals::PassGuard::none();
    let mut used = binding.secret_ids();
    if !used.contains(&req.secret_id) {
        used.push(req.secret_id);
    }
    // Some services run the method such a header names, which the limits below would never see.
    if let Some(header) = crate::approvals::method_override(&req.headers)
        && used
            .iter()
            .any(|id| crate::grants::limited(&grants, *id, crate::grants::MODE_RELAY, now))
    {
        tracing::info!(
            reason = "method_override",
            "relay refused: a header names another method than the call's"
        );
        return Err(
            Failure::new(Outcome::Denied, StatusCode::FORBIDDEN, "limit_denied").with_message(
                format!(
                    "This agent has limits, so a call can't name another method in the {header} header. Send the \
                     call with the method itself, without that header."
                ),
            ),
        );
    }
    if matches!(signed_for, Some(SignedFor::Aws(..)))
        && crate::aws_calls::hides_an_action(&req.method, &req.url, &req.headers, &req.body)
        && crate::grants::limited(&grants, req.secret_id, crate::grants::MODE_RELAY, now)
    {
        tracing::info!(
            reason = "hidden_aws_action",
            "relay refused: a read names an AWS action its method does not show"
        );
        return Err(
            Failure::new(Outcome::Denied, StatusCode::FORBIDDEN, "limit_denied").with_message(
                "This agent has limits, so an AWS action can't be named in a GET call. Send the same action as a POST.",
            ),
        );
    }
    if let Some(refused) = crate::grants::limit_refusal(
        crate::grants::limit_counter(),
        agent_id,
        &grants,
        &used,
        now,
        ls_agent_token::limits::Call {
            method: req.method.as_str(),
            host: req.url.host_str().unwrap_or(""),
            path: req.url.path(),
        },
    ) {
        let held = match &refused {
            crate::grants::LimitRefusal::ApprovalRequired { rule_sha256 } => match &relay.approvals
            {
                Some(source) => {
                    source
                        .held(crate::approvals::HeldCall {
                            agent_id,
                            session: call.session,
                            secret_id: req.secret_id,
                            rule_sha256,
                            method: req.method.as_str(),
                            url: &req.url,
                            headers: &req.headers,
                            body: &req.body,
                        })
                        .await
                }
                None => None,
            },
            _ => None,
        };
        match held {
            // A person approved this call or the rule that holds it.
            Some(crate::approvals::Held::Pass(id)) => {
                tracing::info!(
                    "relay held by the grant's limits, let through by a person's approval"
                );
                if let Some(id) = &id {
                    let _ = call.approval.set(id.clone());
                }
                if let Some(source) = &relay.approvals {
                    pass = crate::approvals::PassGuard::new(source.clone(), agent_id, id);
                }
            }
            Some(crate::approvals::Held::Waiting(id)) => {
                tracing::info!(
                    reason = "approval_required",
                    "relay held for a person's approval"
                );
                return Err(Failure::new(
                    Outcome::Denied,
                    StatusCode::FORBIDDEN,
                    "approval_required",
                )
                .with_approval(id));
            }
            Some(crate::approvals::Held::Denied(id)) => {
                tracing::info!(
                    reason = "approval_denied",
                    "relay refused: a person denied this call"
                );
                return Err(Failure::new(
                    Outcome::Denied,
                    StatusCode::FORBIDDEN,
                    "approval_denied",
                )
                .with_approval(id));
            }
            Some(crate::approvals::Held::Busy) => {
                tracing::info!(
                    reason = "approvals_busy",
                    "relay refused: too many approvals open"
                );
                return Err(Failure::new(
                    Outcome::Denied,
                    StatusCode::TOO_MANY_REQUESTS,
                    "approvals_busy",
                ));
            }
            None => {
                tracing::info!(
                    reason = refused.as_str(),
                    "relay refused by the grant's limits"
                );
                let status = match refused {
                    crate::grants::LimitRefusal::RateLimited => StatusCode::TOO_MANY_REQUESTS,
                    _ => StatusCode::FORBIDDEN,
                };
                let failure = Failure::new(Outcome::Denied, status, refused.as_str());
                // Held, and nobody was asked: do not say that someone was.
                return Err(match refused {
                    crate::grants::LimitRefusal::ApprovalRequired { .. } => failure.with_message(
                        ls_mcp_server::explain::sentence("approval_unavailable")
                            .unwrap_or_default(),
                    ),
                    _ => failure,
                });
            }
        }
    }

    drop(grants);
    // 5. Address guard (resolves once; the client is pinned to the result). The install's
    // internal hosts are reachable through a binding someone saved, never through a first-use pin:
    // not while pinning, and not later, when the pinned host may resolve somewhere else.
    let no_internal = InternalHosts::default();
    let internal = if first_use || binding.first_use {
        &no_internal
    } else {
        relay.internal_hosts()
    };
    #[cfg(test)]
    let (binding, req) = to_test_endpoint(relay, signed_for.as_ref(), binding, req);
    let target = egress::check_with(&binding, &req.url, relay.resolver.as_ref(), internal)
        .await
        .map_err(|e| match e {
            EgressError::HostNotAllowed => denied().with_message(not_bound_here(&binding.origin)),
            EgressError::AddressNotAllowed => Failure::new(
                Outcome::DeniedAddress,
                StatusCode::FORBIDDEN,
                "denied_address",
            ),
            EgressError::Unresolvable => Failure::new(
                Outcome::UpstreamUnreachable,
                StatusCode::BAD_GATEWAY,
                "upstream_unreachable",
            ),
        })?;
    if target.internal() {
        call.internal
            .store(true, std::sync::atomic::Ordering::Relaxed);
        tracing::info!(upstream.internal = true, "relay to an internal host");
    }
    let client = target
        .client(relay.options.connect_timeout, relay.options.timeout)
        .map_err(|_| {
            Failure::new(
                Outcome::UpstreamError,
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
            )
        })?;

    // 6. Attempt event before anything touches the material or the KMS (fail closed).
    let id = relay
        .audit
        .append(call.event(EventKind::Attempt, None, None))
        .await
        .map_err(|_| {
            Failure::new(
                Outcome::AuditUnavailable,
                StatusCode::SERVICE_UNAVAILABLE,
                "audit_unavailable",
            )
        })?;
    *attempt = Some(id);

    // 6b. First-use pin: the secret is sent only through the binding the control plane stored.
    if first_use {
        pin_first_use(relay, agent_id, &binding).await?;
    }

    // 7. Sign the call in to its cloud, or decrypt every secret the binding names.
    let built = match &signed_for {
        Some(SignedFor::Aws(aws, scope)) => {
            let creds = crate::aws_calls::session(relay, agent_id, aws)
                .await
                .map_err(|f| Failure::new(f.outcome, f.status, f.slug))?;
            aws_credential(&creds, scope, &req, target.url())
        }
        Some(SignedFor::Gcp(gcp)) => gcp_credential(relay, gcp, target.url()).await,
        None => {
            let mut values = std::collections::HashMap::new();
            for (id, version) in &versions {
                let v = relay
                    .decryptor
                    .decrypt(*id, *version)
                    .await
                    .map_err(decrypt_failure)?;
                values.insert(*id, v);
            }
            // 8. Build the credential, then drop the values; the redactor knows every secret part and
            // every composed form.
            credential(relay, &binding, &versions, &values, target.url()).await
        }
    };
    let Credential {
        inject,
        url,
        redactor,
    } = built?;
    let mut headers = req.headers;
    for (header_name, header_value) in inject {
        headers.remove(&header_name);
        headers.insert(header_name, header_value);
    }
    headers.insert(
        reqwest::header::ACCEPT_ENCODING,
        HeaderValue::from_static("identity"),
    );
    pass.used();
    let sent = client
        .request(req.method, url)
        .headers(headers)
        .body(req.body)
        .send()
        .await;
    let mut resp = sent.map_err(|e| upstream_failure(&e))?;
    let status = resp.status().as_u16();

    // 9. Read (bounded), refuse encodings that cannot be scanned, redact, re-check.
    // `Transfer-Encoding` is checked too: hyper removes only `chunked`, so `gzip, chunked`
    // with no `Content-Encoding` would hand over a compressed body the redactor cannot read.
    let encoded = names_coding_other_than(
        resp.headers(),
        reqwest::header::CONTENT_ENCODING,
        "identity",
    ) || names_coding_other_than(
        resp.headers(),
        reqwest::header::TRANSFER_ENCODING,
        "chunked",
    );
    if encoded {
        return Err(Failure::redaction(status));
    }
    let mut raw = Zeroizing::new(Vec::new());
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                let limit = relay.options.max_response_body;
                if raw.len() + chunk.len() > limit {
                    return Err(Failure::redaction(status).with_message(too_large(limit)));
                }
                raw.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(e) => {
                let mut f = upstream_failure(&e);
                f.upstream_status = Some(status);
                return Err(f);
            }
        }
    }
    let body = redactor.redact_all(&raw);
    drop(raw);

    let mut out_headers = Vec::new();
    for (name, value) in resp.headers() {
        if DROPPED_RESPONSE_HEADERS.contains(&name.as_str()) {
            continue;
        }
        let n = redactor.redact_all(name.as_str().as_bytes());
        let v = redactor.redact_all(value.as_bytes());
        out_headers.push((
            String::from_utf8_lossy(&n).into_owned(),
            String::from_utf8_lossy(&v).into_owned(),
        ));
    }

    // Belt and braces: nothing the redactor knows may remain.
    let leaked = !redactor.find(&body).is_empty()
        || out_headers.iter().any(|(n, v)| {
            !redactor.find(n.as_bytes()).is_empty() || !redactor.find(v.as_bytes()).is_empty()
        });
    if leaked {
        return Err(Failure::redaction(status));
    }

    let (body, body_base64) = match String::from_utf8(body) {
        Ok(text) => (Some(text), None),
        Err(e) => (None, Some(B64.encode(e.as_bytes()))),
    };
    Ok(RelayResponse {
        status,
        headers: out_headers,
        body,
        body_base64,
    })
}

fn no_grant() -> Failure {
    Failure::new(Outcome::NoGrant, StatusCode::FORBIDDEN, "no_grant")
}

fn unusable() -> Failure {
    Failure::new(
        Outcome::InjectFailed,
        StatusCode::BAD_GATEWAY,
        "secret_unusable",
    )
}

fn token_unavailable() -> Failure {
    Failure::new(
        Outcome::InjectFailed,
        StatusCode::BAD_GATEWAY,
        "token_unavailable",
    )
}

fn decrypt_failure(e: DecryptError) -> Failure {
    match e {
        DecryptError::Material(MaterialError::NotFound) => {
            Failure::new(Outcome::MaterialError, StatusCode::NOT_FOUND, "not_found")
        }
        DecryptError::Material(_) => Failure::new(
            Outcome::MaterialError,
            StatusCode::BAD_GATEWAY,
            "secret_unavailable",
        ),
        DecryptError::Unwrap(_) | DecryptError::Open => Failure::new(
            Outcome::DecryptFailed,
            StatusCode::BAD_GATEWAY,
            "secret_unavailable",
        ),
    }
}

/// A binding whose calls the gateway signs in to a cloud, with no credential for the agent.
#[derive(Clone, Copy)]
enum CloudBinding<'a> {
    Aws(&'a AwsBinding),
    Gcp(&'a crate::gcp_calls::GcpBinding),
}

/// The cloud a call is signed in to, once its address passed.
enum SignedFor<'a> {
    Aws(&'a AwsBinding, crate::aws_calls::Scope),
    Gcp(&'a crate::gcp_calls::GcpBinding),
}

/// What an agent is told about a call that a Google Cloud role is not used for.
fn gcp_refusal(why: crate::gcp_calls::Refusal) -> &'static str {
    use crate::gcp_calls::Refusal;
    match why {
        Refusal::Address => {
            "The gateway uses this Google Cloud role only with an https address of a Google API, such as \
             https://storage.googleapis.com. Do not retry with another URL."
        }
        Refusal::Credential => {
            "This call would answer a Google credential, and agents never get one. Send the API call you need the \
             credential for through the gateway instead."
        }
        Refusal::Method => {
            "Send the call with the method it is meant to run, not with a header that names another."
        }
        Refusal::Rpc => {
            "The gateway cannot check a call that names an RPC method. Send it to the API's REST address instead."
        }
        Refusal::Batch => {
            "A batch call carries other calls the gateway cannot check. Send them one at a time."
        }
    }
}

/// The access token of a Google Cloud call and what must not come back in its answer.
async fn gcp_credential(
    relay: &Relay,
    binding: &crate::gcp_calls::GcpBinding,
    url: &Url,
) -> Result<Credential, Failure> {
    let failed = |outcome, slug| Failure::new(outcome, StatusCode::BAD_GATEWAY, slug);
    let access = relay
        .gcp
        .as_ref()
        .ok_or_else(|| failed(Outcome::InjectFailed, "gcp_identity_missing"))?;
    let token = access
        .token(relay.bindings.org_id, binding)
        .await
        .map_err(|reason| {
            tracing::info!(reason, "google cloud sign-in failed");
            match reason {
                "transient" | "rate_limited" => {
                    failed(Outcome::UpstreamUnreachable, "gcp_unreachable")
                }
                _ => failed(Outcome::UpstreamError, "gcp_refused"),
            }
        })?;
    let bearer = Zeroizing::new(format!("Bearer {}", token.as_str()));
    let mut value = HeaderValue::from_str(&bearer)
        .map_err(|_| failed(Outcome::UpstreamError, "gcp_refused"))?;
    value.set_sensitive(true);
    Ok(Credential {
        inject: vec![(reqwest::header::AUTHORIZATION, value)],
        url: url.clone(),
        redactor: Redactor::new(&[Secret::new(REDACTION_LABEL, token.as_bytes())]),
    })
}

/// What an agent is told when it sends an AWS key or role somewhere else.
const NOT_AN_AWS_ADDRESS: &str = "The gateway signs calls with this AWS key or role, and only to an https address of an \
     AWS service in the role's partition, such as https://dynamodb.us-east-1.amazonaws.com. API Gateway, load balancer \
     and EC2 addresses are not AWS services. Do not retry with another URL.";

/// The signature of a call to AWS and what must not come back in its answer.
fn aws_credential(
    creds: &ls_proxy::aws::Credentials,
    scope: &crate::aws_calls::Scope,
    req: &Parsed,
    url: &Url,
) -> Result<Credential, Failure> {
    let mut secrets = vec![
        Secret::new(REDACTION_LABEL, creds.access_key_id.as_bytes()),
        Secret::new(REDACTION_LABEL, creds.secret_access_key.as_bytes()),
    ];
    if let Some(token) = &creds.session_token {
        secrets.push(Secret::new(REDACTION_LABEL, token.as_bytes()));
    }
    let inject = crate::aws_calls::sign(creds, scope, &req.method, url, &req.headers, &req.body);
    // The signature too, alone and in its header: S3 repeats it in the answer to a call it refuses.
    if let Some((_, signed)) = inject.iter().find(|(n, _)| n == "authorization") {
        let signed = signed.as_bytes();
        secrets.push(Secret::new(REDACTION_LABEL, signed));
        if let Some(at) = signed.iter().rposition(|b| *b == b'=') {
            secrets.push(Secret::new(REDACTION_LABEL, &signed[at + 1..]));
        }
    }
    Ok(Credential {
        inject,
        url: url.clone(),
        redactor: Redactor::new(&secrets),
    })
}

/// Sends a signed call to the test's own server in place of the cloud address it named.
#[cfg(test)]
fn to_test_endpoint(
    relay: &Relay,
    signed: Option<&SignedFor<'_>>,
    mut binding: Binding,
    mut req: Parsed,
) -> (Binding, Parsed) {
    let at = match signed {
        Some(SignedFor::Aws(..)) => relay.aws.service_endpoint.as_ref(),
        Some(SignedFor::Gcp(_)) => relay.gcp.as_ref().and_then(|g| g.service_endpoint.as_ref()),
        None => None,
    };
    if let Some(at) = at {
        let mut at = Url::parse(at).unwrap();
        at.set_path(req.url.path());
        at.set_query(req.url.query());
        binding.origin = at.origin().ascii_serialization();
        binding.allow_private_hosts = true;
        req.url = at;
    }
    (binding, req)
}

/// What the relay sends: the headers to set (none for `query`), the URL (with the key for
/// `query`) and the redactor for the response.
struct Credential {
    inject: Vec<(HeaderName, HeaderValue)>,
    url: Url,
    redactor: Redactor,
}

/// The credential `binding` describes ([`crate::http_auth`]), from the decrypted `values`.
async fn credential(
    relay: &Relay,
    binding: &Binding,
    versions: &[(Uuid, u32)],
    values: &std::collections::HashMap<Uuid, ls_envelope::SecretBytes>,
    url: &Url,
) -> Result<Credential, Failure> {
    use crate::http_auth::{AuthType, Slot, part};
    let whole = values.get(&binding.secret_id).ok_or_else(unusable)?;
    let key = part(whole.expose(), binding.field.as_deref()).ok_or_else(unusable)?;
    // Encoded forms of values shorter than this are not matched by ls-redact, so an echo could
    // not be caught: refuse rather than relay unscannable (fail closed).
    if key.len() < MIN_ENCODED_LEN {
        return Err(Failure::new(
            Outcome::InjectFailed,
            StatusCode::BAD_GATEWAY,
            "secret_too_short",
        ));
    }
    let mut secrets = vec![Secret::new(REDACTION_LABEL, &key)];
    if binding.field.is_some() {
        secrets.push(Secret::new(REDACTION_LABEL, whole.expose()));
    }
    // A slot's bytes; a part taken from a secret is redacted too when it is long enough to scan.
    let slot = |s: &Slot, secrets: &mut Vec<Secret>| -> Result<Zeroizing<Vec<u8>>, Failure> {
        if let Some(v) = &s.value {
            return Ok(Zeroizing::new(v.as_bytes().to_vec()));
        }
        let id = s.secret_id.ok_or_else(unusable)?;
        let v = values.get(&id).ok_or_else(unusable)?;
        let p = part(v.expose(), s.field.as_deref()).ok_or_else(unusable)?;
        if p.len() >= MIN_ENCODED_LEN {
            secrets.push(Secret::new(REDACTION_LABEL, &p));
        }
        if s.field.is_some() && v.expose().len() >= MIN_ENCODED_LEN {
            secrets.push(Secret::new(REDACTION_LABEL, v.expose()));
        }
        Ok(p)
    };
    let sensitive = |bytes: &[u8]| {
        let mut v = HeaderValue::from_bytes(bytes).map_err(|_| unusable())?;
        v.set_sensitive(true);
        Ok::<_, Failure>(v)
    };
    let mut out_url = url.clone();
    let inject = match binding.auth {
        AuthType::Header => {
            let name = HeaderName::from_bytes(binding.header.as_bytes()).map_err(|_| unusable())?;
            let value = render(&binding.template, &key).ok_or_else(unusable)?;
            Some((name, value))
        }
        AuthType::Basic => {
            let user = slot(
                binding.username.as_ref().ok_or_else(unusable)?,
                &mut secrets,
            )?;
            if let Some(first) = secrets.first_mut() {
                first.basic_auth_user = std::str::from_utf8(&user).ok().map(str::to_owned);
            }
            let value = crate::http_auth::basic(&user, &key);
            Some((reqwest::header::AUTHORIZATION, sensitive(&value)?))
        }
        AuthType::Query => {
            let param = binding.param.as_deref().ok_or_else(unusable)?;
            out_url = crate::http_auth::with_param(url, param, &key).ok_or_else(unusable)?;
            None
        }
        AuthType::OauthClient => {
            let id = slot(
                binding.client_id.as_ref().ok_or_else(unusable)?,
                &mut secrets,
            )?;
            let version = versions
                .iter()
                .find(|(s, _)| *s == binding.secret_id)
                .map_or(0, |(_, v)| *v);
            let token = oauth_token(relay, binding, version, &id, &key).await?;
            if token.len() >= MIN_ENCODED_LEN {
                secrets.push(Secret::new(REDACTION_LABEL, token.as_bytes()));
            }
            let mut value = Zeroizing::new(b"Bearer ".to_vec());
            value.extend_from_slice(token.as_bytes());
            Some((reqwest::header::AUTHORIZATION, sensitive(&value)?))
        }
    };
    Ok(Credential {
        inject: inject.into_iter().collect(),
        url: out_url,
        redactor: Redactor::new(&secrets),
    })
}

/// Largest token endpoint answer read.
const MAX_TOKEN_ANSWER: usize = 64 * 1024;

/// A token from `binding`'s token endpoint (client credentials, the client authenticated with
/// HTTP Basic), cached until shortly before it expires. The endpoint passes the same address
/// guard as any upstream; its answer never reaches the agent.
async fn oauth_token(
    relay: &Relay,
    binding: &Binding,
    version: u32,
    client_id: &[u8],
    client_secret: &[u8],
) -> Result<Zeroizing<String>, Failure> {
    use crate::http_auth::{TokenAnswer, basic, token_form, token_key};
    let token_url = binding
        .token_url
        .as_deref()
        .and_then(|u| Url::parse(u).ok())
        .ok_or_else(token_unavailable)?;
    let scope = binding.scope.as_deref().unwrap_or("");
    let cache_key = token_key(
        binding.secret_id,
        version,
        token_url.as_str(),
        scope,
        client_id,
    );
    if let Some(t) = relay.tokens.get(&cache_key) {
        return Ok(t);
    }
    let via = Binding {
        secret_id: binding.secret_id,
        origin: token_url.origin().ascii_serialization(),
        allow_private_hosts: binding.allow_private_hosts,
        ..Binding::default()
    };
    let no_internal = InternalHosts::default();
    let internal = if binding.first_use {
        &no_internal
    } else {
        relay.internal_hosts()
    };
    let target = egress::check_with(&via, &token_url, relay.resolver.as_ref(), internal)
        .await
        .map_err(|_| token_unavailable())?;
    let client = target
        .client(relay.options.connect_timeout, relay.options.timeout)
        .map_err(|_| token_unavailable())?;
    let mut auth = HeaderValue::from_bytes(&basic(client_id, client_secret))
        .map_err(|_| token_unavailable())?;
    auth.set_sensitive(true);
    let mut resp = client
        .post(target.url().clone())
        .header(reqwest::header::AUTHORIZATION, auth)
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .header(reqwest::header::ACCEPT, "application/json")
        .header(
            reqwest::header::ACCEPT_ENCODING,
            HeaderValue::from_static("identity"),
        )
        .body(token_form(Some(scope)))
        .send()
        .await
        .map_err(|_| token_unavailable())?;
    if !resp.status().is_success() {
        tracing::warn!(
            status = resp.status().as_u16(),
            "oauth token request refused"
        );
        return Err(token_unavailable());
    }
    let mut raw = Zeroizing::new(Vec::new());
    while let Some(chunk) = resp.chunk().await.map_err(|_| token_unavailable())? {
        if raw.len() + chunk.len() > MAX_TOKEN_ANSWER {
            return Err(token_unavailable());
        }
        raw.extend_from_slice(&chunk);
    }
    let answer: TokenAnswer = serde_json::from_slice(&raw).map_err(|_| token_unavailable())?;
    if !answer.usable() {
        return Err(token_unavailable());
    }
    let expires_in = answer.expires_in;
    let token = answer.into_token();
    relay.tokens.put(cache_key, token.clone(), expires_in);
    Ok(token)
}

/// Whether any `name` header lists a coding other than `allowed` (case-insensitive), across
/// every value and comma-separated entry. A value that is not visible ASCII counts as one.
fn names_coding_other_than(
    headers: &reqwest::header::HeaderMap,
    name: HeaderName,
    allowed: &str,
) -> bool {
    headers.get_all(name).iter().any(|v| {
        v.to_str()
            .map(|s| {
                s.split(',')
                    .map(str::trim)
                    .any(|c| !c.is_empty() && !c.eq_ignore_ascii_case(allowed))
            })
            .unwrap_or(true)
    })
}

/// The binding template with `{secret}` replaced by the value, as a sensitive header value.
/// `None` when the result is not a valid header value (e.g. the value has a newline).
pub(crate) fn render(template: &str, value: &[u8]) -> Option<HeaderValue> {
    let (prefix, suffix) = template.split_once("{secret}")?;
    let mut buf = Zeroizing::new(Vec::with_capacity(
        prefix.len() + value.len() + suffix.len(),
    ));
    buf.extend_from_slice(prefix.as_bytes());
    buf.extend_from_slice(value);
    buf.extend_from_slice(suffix.as_bytes());
    let mut v = HeaderValue::from_bytes(&buf).ok()?;
    v.set_sensitive(true);
    Some(v)
}

fn upstream_failure(e: &reqwest::Error) -> Failure {
    if e.is_timeout() {
        Failure::new(
            Outcome::UpstreamTimeout,
            StatusCode::GATEWAY_TIMEOUT,
            "upstream_timeout",
        )
    } else if e.is_connect() {
        Failure::new(
            Outcome::UpstreamUnreachable,
            StatusCode::BAD_GATEWAY,
            "upstream_unreachable",
        )
    } else {
        Failure::new(
            Outcome::UpstreamError,
            StatusCode::BAD_GATEWAY,
            "upstream_error",
        )
    }
}

/// Runs a route of the relay; `503` until the gateway is configured.
pub(crate) async fn when_configured<F>(
    state: &crate::app::AppState,
    handle: impl FnOnce(Arc<Relay>) -> F,
) -> Response
where
    F: Future<Output = Response>,
{
    match state.relay() {
        Some(relay) => handle(relay).await,
        None => error(
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            &Uuid::new_v4().to_string(),
        ),
    }
}

/// Short-lived credentials, as JSON that nothing on the way may keep.
pub(crate) fn credentials_answer(json: &[u8], request_id: &str) -> Response {
    let r = (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        Bytes::copy_from_slice(json),
    );
    crate::answer::no_store(r.into_response(), request_id)
}

/// Axum entry point: `503` until the relay is configured.
pub async fn route(
    State(state): State<crate::app::AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    when_configured(&state, |relay| handle(relay, headers, body)).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::{self, AppState};
    use crate::audit::{HttpAudit, MemoryAudit};
    use crate::auth::testkit::StubJwks;
    use crate::auth::{AgentAuth, JwksSettings};
    use crate::decrypt::testkit::{key, seal};
    use crate::decrypt::{CacheSettings, ControlPlane, DekCache};
    use crate::egress::testkit::StubResolver;
    use crate::grants::testkit::StubGrants;
    use crate::grants::{Grant, GrantCache, GrantCacheSettings, GrantList, GrantView};
    use axum::Router;
    use axum::body::Body;
    use axum::http::Request;
    use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    use http_body_util::BodyExt;
    use ls_agent_token::{AUDIENCE, AgentClaims, AgentTokenSigner};
    use ls_control_plane::auth::ServiceToken;
    use ls_control_plane::db::{Database, PoolSettings, sql};
    use ls_envelope::{BaoToken, OpenBaoTransit};
    use ls_service::readiness::ReadyFlag;
    use secrecy::SecretString;
    use std::sync::Mutex;
    use tower::ServiceExt;
    use wiremock::matchers::{body_string_contains, header as has_header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const ORG: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_000000000001);
    /// Bound to the mock upstream (private address explicitly allowed).
    const SECRET: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_000000000002);
    /// Bound to a host that resolves to loopback, without allow_private_hosts.
    const INTERNAL: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_000000000003);
    /// Bound to a port where nothing listens.
    const DEAD: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_000000000004);
    /// Has material but no binding.
    const UNBOUND: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_000000000005);
    /// A username saved as its own secret (`JIRA_USER`), combined with [`SECRET`] by a Basic
    /// binding in the SB-1 tests.
    const USER: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_000000000006);
    const USER_VALUE: &[u8] = b"jira-bot@acme.example";
    /// A canary with characters that URL-encoding changes.
    const VALUE: &[u8] = b"canary-relay-7Hk2/q+Zx9=W";
    const AGENT: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000a1);

    /// Tasks 5.1 and 5.2 of s6-adversarial-gate-1: the G2 to G4 payloads, judged by the oracle.
    mod adversarial;

    /// Task 3.2 of m1-remote-mcp: the gateway's default-on MCP tools over the same harness.
    mod mcp;

    /// Task 4.2 of m1-remote-mcp: a revoked agent is refused on `/mcp`, calls and initialize.
    mod mcp_revoke;
    /// Task 3.3 of m1-remote-mcp: `issue_short_lived_credential` and its adversarial cases.
    mod mcp_short_lived;

    /// Task 3.4 of m1-remote-mcp: per-org tool switches and the per-call `mcp.call` event.
    mod mcp_settings;

    fn grant(secret_id: Uuid, name: &str, expires_at: Option<time::OffsetDateTime>) -> Grant {
        Grant {
            grant_id: Uuid::now_v7(),
            secret_id,
            secret_public_id: None,
            secret_name: name.to_owned(),
            project_name: None,
            environment_name: None,
            mode: "relay".to_owned(),
            scope: None,
            expires_at,
            current_version: Some(1),
            limits: Vec::new(),
            agent_docs: 0,
            limit_grants: Vec::new(),
        }
    }

    fn signer() -> AgentTokenSigner {
        AgentTokenSigner::from_seed(zeroize::Zeroizing::new([7u8; 32])).unwrap()
    }

    fn agent_claims(org: Uuid, aud: &str, exp_in: i64) -> AgentClaims {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        AgentClaims {
            sub: AGENT,
            org,
            aud: aud.to_owned(),
            iat: now,
            exp: now + exp_in,
            jti: None,
            resource: None,
        }
    }

    fn percent(v: &[u8]) -> String {
        percent_case(v, true)
    }

    fn percent_case(v: &[u8], upper: bool) -> String {
        v.iter()
            .map(|&b| {
                if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                    (b as char).to_string()
                } else if upper {
                    format!("%{b:02X}")
                } else {
                    format!("%{b:02x}")
                }
            })
            .collect()
    }

    fn hex(v: &[u8]) -> String {
        v.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Every encoding the tests plant: none may reach the caller, the logs or the audit.
    fn encodings() -> Vec<String> {
        let mut out = vec![
            String::from_utf8(VALUE.to_vec()).unwrap(),
            B64.encode(VALUE),
            STANDARD_NO_PAD.encode(VALUE),
            URL_SAFE.encode(VALUE),
            URL_SAFE_NO_PAD.encode(VALUE),
            percent(VALUE),
            percent_case(VALUE, false),
            hex(VALUE),
            hex(VALUE).to_uppercase(),
        ];
        out.sort();
        out.dedup();
        out
    }

    fn assert_clean(what: &str, bytes: &[u8]) {
        let text = String::from_utf8_lossy(bytes);
        for e in encodings() {
            assert!(
                !text.contains(&e),
                "{what} contains an encoding of the canary"
            );
        }
        let oracle = Redactor::new(&[Secret::new("C", VALUE)]);
        assert!(
            oracle.find(bytes).is_empty(),
            "{what}: ls-redact still finds the canary"
        );
    }

    struct Harness {
        app: Router,
        relay: Arc<Relay>,
        upstream: MockServer,
        cp: MockServer,
        bao: MockServer,
        audit: Arc<MemoryAudit>,
        resolver: Arc<StubResolver>,
        grants: Arc<StubGrants>,
        dead_port: u16,
        signer: AgentTokenSigner,
        /// A valid agent token for [`AGENT`] in [`ORG`].
        token: String,
    }

    struct Setup {
        bao_ok: bool,
        /// Every append fails.
        audit_fails: bool,
        /// Every `relay.attempt` append fails.
        attempt_fails: bool,
        /// The first this many `relay.outcome` appends fail.
        outcome_fails_first: usize,
        /// Replaces the in-memory sink (the ledger tests use the real control plane).
        audit: Option<Arc<dyn AuditSink>>,
        /// TTL of the gateway's grant cache in front of [`StubGrants`].
        grant_ttl: Duration,
        options: RelayOptions,
        /// The sealed secret value (the adversarial tests use the oracle's canary).
        value: Vec<u8>,
        /// MCP tool switches over the registry defaults (m1-remote-mcp task 3.3).
        mcp_tools: Vec<(&'static str, bool)>,
        /// Replaces the fixed switches with a source read on every call (task 3.4).
        settings_source: Option<Arc<dyn crate::mcp_settings::ToolSettingsSource>>,
        /// The agent-layer client registry (task 4.2); none means nobody is revoked.
        clients: Option<Arc<dyn crate::mcp_clients::AgentClients>>,
        /// First-use pinning (GW-2); none, as in a fixed-org gateway, by default.
        pinner: Option<Arc<dyn crate::pin::BindingPinner>>,
        /// Replaces [`SECRET`]'s header binding: given its origin and the upstream's, the binding
        /// the SB-1 tests need (Basic, query, OAuth client).
        secret_binding: Option<fn(String, String) -> Binding>,
        /// The install's internal hosts (`LOCKSMITH_GATEWAY_INTERNAL_HOSTS`); none by default.
        internal_hosts: &'static str,
        /// A shared short-lived credential store (as on Lambda); none: this process's memory.
        short_lived: Option<Arc<dyn crate::short_lived::TokenBackend>>,
        /// Where held calls are asked; none refuses them as `approval_required`.
        approvals: Option<Arc<dyn crate::approvals::ApprovalSource>>,
    }

    impl Default for Setup {
        fn default() -> Self {
            Self {
                bao_ok: true,
                audit_fails: false,
                attempt_fails: false,
                outcome_fails_first: 0,
                audit: None,
                grant_ttl: crate::ttl::MAX_CACHE_TTL,
                value: VALUE.to_vec(),
                mcp_tools: Vec::new(),
                settings_source: None,
                clients: None,
                pinner: None,
                secret_binding: None,
                internal_hosts: "",
                short_lived: None,
                approvals: None,
                options: RelayOptions {
                    connect_timeout: Duration::from_secs(2),
                    timeout: Duration::from_millis(1500),
                    max_request_body: 64 * 1024,
                    max_response_body: 64 * 1024,
                    outcome_retries: 3,
                    outcome_retry_backoff: Duration::from_millis(1),
                },
            }
        }
    }

    fn binding(secret_id: Uuid, origin: String, allow_private: bool) -> Binding {
        Binding {
            secret_id,
            origin,
            header: "Authorization".to_owned(),
            template: "Bearer {secret}".to_owned(),
            allow_private_hosts: allow_private,
            ..Binding::default()
        }
    }

    async fn harness(setup: Setup) -> Harness {
        let upstream = MockServer::start().await;
        let cp = MockServer::start().await;
        let bao = MockServer::start().await;
        let sealed = seal(ORG, SECRET, 1, &setup.value);
        let unbound = seal(ORG, UNBOUND, 1, &setup.value);
        let dead = seal(ORG, DEAD, 1, &setup.value);
        let user = seal(ORG, USER, 1, USER_VALUE);
        for (id, s) in [
            (SECRET, &sealed),
            (UNBOUND, &unbound),
            (DEAD, &dead),
            (USER, &user),
        ] {
            Mock::given(method("GET"))
                .and(path(format!(
                    "/internal/v1/secrets/{id}/versions/1/material"
                )))
                .respond_with(ResponseTemplate::new(200).set_body_json(s.json(id, 1)))
                .mount(&cp)
                .await;
        }
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&cp)
            .await;
        for s in [&sealed, &unbound, &dead, &user] {
            let bao_resp = if setup.bao_ok {
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "data": { "plaintext": B64.encode(s.dek) }
                }))
            } else {
                ResponseTemplate::new(500).set_body_string("internal error")
            };
            Mock::given(method("POST"))
                .and(path("/v1/transit/decrypt/gateway"))
                .and(body_string_contains(s.transit_ciphertext()))
                .respond_with(bao_resp)
                .mount(&bao)
                .await;
        }

        let port = upstream.address().port();
        let dead_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let resolver = Arc::new(StubResolver::with(&[
            ("upstream.test", "127.0.0.1".parse().unwrap()),
            ("internal.test", "127.0.0.1".parse().unwrap()),
            ("dead.test", "127.0.0.1".parse().unwrap()),
            // A public address (TEST-NET-3): passes the address guard, never answers.
            ("pin.test", "203.0.113.7".parse().unwrap()),
        ]));
        let bindings = Bindings {
            org_id: ORG,
            bindings: vec![
                match setup.secret_binding {
                    Some(make) => make(
                        format!("http://upstream.test:{port}"),
                        format!("http://upstream.test:{port}"),
                    ),
                    None => binding(SECRET, format!("http://upstream.test:{port}"), true),
                },
                binding(INTERNAL, format!("http://internal.test:{port}"), false),
                binding(DEAD, format!("http://dead.test:{dead_port}"), true),
            ],
            aws_bindings: Vec::new(),
            gcp_bindings: Vec::new(),
            ssh_bindings: Vec::new(),
            pg: Vec::new(),
            git_bindings: Vec::new(),
            mcp_upstreams: Vec::new(),
        };
        let control_plane =
            ControlPlane::new(cp.uri().parse().unwrap(), ORG, "s".repeat(32).into()).unwrap();
        let transit =
            OpenBaoTransit::new(&bao.uri(), key(), BaoToken::new("bao".to_owned())).unwrap();
        let decryptor = Decryptor::new(
            ORG,
            Arc::new(control_plane),
            Arc::new(transit),
            Arc::new(DekCache::new(CacheSettings::default())),
        );
        let audit = Arc::new(MemoryAudit {
            fail: setup.audit_fails,
            fail_attempts: setup.attempt_fails,
            fail_outcomes_first: Mutex::new(setup.outcome_fails_first),
            ..MemoryAudit::default()
        });
        let signer = signer();
        let auth = Arc::new(AgentAuth::new(
            ORG,
            Arc::new(StubJwks::with(vec![signer.jwk().clone()])),
            JwksSettings::default(),
        ));
        let token = signer.sign(&agent_claims(ORG, AUDIENCE, 600)).unwrap();
        // By default the agent may relay every test secret; tests that need fewer replace the set
        // before their first call.
        let grants = Arc::new(StubGrants::default());
        grants.set(
            AGENT,
            [SECRET, INTERNAL, DEAD, UNBOUND]
                .into_iter()
                .map(|id| grant(id, "TEST", None))
                .collect(),
        );
        let cache = GrantCache::new(
            grants.clone(),
            GrantCacheSettings {
                ttl: setup.grant_ttl,
                ..GrantCacheSettings::default()
            },
        );
        let sink: Arc<dyn AuditSink> = match setup.audit {
            Some(a) => a,
            None => audit.clone(),
        };
        let mut mcp =
            crate::mcp_endpoint::McpEndpoint::new(auth.clone(), &["gateway.test".to_owned()])
                .with_tool_settings(
                    setup
                        .mcp_tools
                        .iter()
                        .map(|(n, on)| ((*n).to_owned(), *on))
                        .collect(),
                );
        if let Some(source) = setup.settings_source {
            mcp = mcp.with_settings_source(source);
        }
        if let Some(clients) = setup.clients.clone() {
            mcp = mcp.with_clients(clients);
        }
        let mut relay = Relay::new(
            auth,
            Arc::new(cache),
            bindings,
            decryptor,
            resolver.clone(),
            sink,
            setup.options,
        );
        if let Some(clients) = setup.clients {
            relay = relay.with_revoked_agents(clients);
        }
        if let Some(pinner) = setup.pinner {
            relay = relay.with_pinner(pinner);
        }
        if let Some(approvals) = setup.approvals {
            let links = crate::mcp_upstream::elicit::Elicitation::new(
                crate::mcp_upstream::elicit::Sealer::new(b"test"),
                Some("https://console.test/".parse().unwrap()),
            );
            relay = relay
                .with_approvals(approvals)
                .with_console_links(Arc::new(links));
        }
        if let Some(backend) = setup.short_lived {
            relay = relay.with_short_lived(
                crate::short_lived::ShortLivedStore::for_deployment(true).with_backend(backend),
            );
        }
        relay = relay.with_internal_hosts(Arc::new(
            InternalHosts::parse(setup.internal_hosts).unwrap(),
        ));
        let relay = Arc::new(relay);
        let app = app::build(
            AppState::new(Arc::new(ReadyFlag::new(true)))
                .with_relay(relay.clone())
                .with_mcp(mcp),
        );
        Harness {
            app,
            relay,
            upstream,
            cp,
            bao,
            audit,
            resolver,
            grants,
            dead_port,
            signer,
            token,
        }
    }

    impl Harness {
        fn origin(&self) -> String {
            format!("http://upstream.test:{}", self.upstream.address().port())
        }

        /// The origin bound to [`DEAD`]: a port where nothing listens.
        fn dead_origin(&self) -> String {
            format!("http://dead.test:{}", self.dead_port)
        }

        async fn call(
            &self,
            token: Option<&str>,
            body: serde_json::Value,
        ) -> (StatusCode, Vec<u8>) {
            let mut req = Request::post("/v1/relay").header("content-type", "application/json");
            if let Some(t) = token {
                req = req.header("authorization", format!("Bearer {t}"));
            }
            let resp = self
                .app
                .clone()
                .oneshot(req.body(Body::from(body.to_string())).unwrap())
                .await
                .unwrap();
            let status = resp.status();
            let mut raw = Vec::new();
            for (n, v) in resp.headers() {
                raw.extend_from_slice(n.as_str().as_bytes());
                raw.extend_from_slice(b": ");
                raw.extend_from_slice(v.as_bytes());
                raw.push(b'\n');
            }
            raw.extend_from_slice(&resp.into_body().collect().await.unwrap().to_bytes());
            (status, raw)
        }

        async fn relay_get(&self, secret: Uuid, url: &str) -> (StatusCode, Vec<u8>) {
            self.call(
                Some(self.token.as_str()),
                serde_json::json!({ "secret_id": secret, "version": 1, "method": "GET", "url": url }),
            )
            .await
        }

        async fn hits(server: &MockServer) -> usize {
            server.received_requests().await.unwrap_or_default().len()
        }

        async fn kms_calls(&self) -> usize {
            Self::hits(&self.bao).await
        }

        /// The final outcome of each audited call: every `relay.outcome` and `relay.denied`
        /// event, in order (attempts left out).
        fn outcomes(&self) -> Vec<&'static str> {
            self.closing().iter().map(|(o, _)| o.as_str()).collect()
        }

        /// `(outcome, event)` for every `relay.outcome` and `relay.denied` event.
        fn closing(&self) -> Vec<(Outcome, RelayEvent)> {
            self.audit
                .events()
                .into_iter()
                .filter_map(|e| match e.kind {
                    EventKind::Attempt => None,
                    EventKind::Outcome(o) | EventKind::Denied(o) => Some((o, e)),
                    EventKind::GitFetch(_)
                    | EventKind::GitPush(_)
                    | EventKind::GitDenied(_)
                    | EventKind::SshSigned
                    | EventKind::SshDenied(_)
                    | EventKind::DbDenied(_)
                    | EventKind::DbOpened
                    | EventKind::DbClosed(_)
                    | EventKind::CredentialIssued => None,
                })
                .collect()
        }

        /// Every outcome closes the attempt before it, and every attempt is closed.
        fn assert_attempts_closed(&self) {
            let mut open = None;
            for (id, e) in self.audit.stored() {
                match e.kind {
                    EventKind::Attempt => {
                        assert!(open.is_none(), "attempt left open");
                        open = Some(id);
                    }
                    EventKind::Outcome(_) => {
                        assert_eq!(e.attempt_id, open.take(), "outcome names its attempt");
                    }
                    EventKind::Denied(o) => {
                        assert!(o.is_denial());
                        assert!(e.attempt_id.is_none());
                    }
                    EventKind::GitFetch(_)
                    | EventKind::GitPush(_)
                    | EventKind::GitDenied(_)
                    | EventKind::SshSigned
                    | EventKind::SshDenied(_)
                    | EventKind::DbDenied(_)
                    | EventKind::DbOpened
                    | EventKind::DbClosed(_)
                    | EventKind::CredentialIssued => {}
                }
            }
            assert!(open.is_none(), "attempt left open");
        }

        fn assert_audit_clean(&self) {
            let text = format!("{:?}", self.audit.stored());
            assert_clean("audit events", text.as_bytes());
            self.assert_attempts_closed();
        }
    }

    /// The JSON body part of a raw response (after the header lines).
    fn envelope(raw: &[u8]) -> RelayResponse {
        let start = raw.iter().position(|&b| b == b'{').unwrap();
        serde_json::from_slice(&raw[start..]).unwrap()
    }

    fn injected() -> String {
        format!("Bearer {}", std::str::from_utf8(VALUE).unwrap())
    }

    #[tokio::test]
    async fn upstream_receives_the_secret_caller_does_not() {
        let h = harness(Setup::default()).await;
        Mock::given(method("POST"))
            .and(path("/v1/charge"))
            .and(has_header("authorization", injected().as_str()))
            .and(has_header("x-caller", "kept"))
            .respond_with(
                ResponseTemplate::new(201)
                    .insert_header("x-upstream", "yes")
                    .set_body_string("{\"ok\":true}"),
            )
            .expect(1)
            .mount(&h.upstream)
            .await;
        let (status, raw) = h
            .call(
                Some(h.token.as_str()),
                serde_json::json!({
                    "secret_id": SECRET, "version": 1, "method": "POST",
                    "url": format!("{}/v1/charge?amount=5#frag", h.origin()),
                    "headers": [["x-caller", "kept"], ["Authorization", "Bearer caller-forged"]],
                    "body": "{\"amount\":5}",
                }),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        let env = envelope(&raw);
        assert_eq!(env.status, 201);
        assert_eq!(env.body.as_deref(), Some("{\"ok\":true}"));
        assert!(
            env.headers
                .iter()
                .any(|(n, v)| n == "x-upstream" && v == "yes")
        );
        assert_clean("caller response", &raw);
        // `relay.attempt` then `relay.outcome` naming it: ids, method, host and port, the
        // upstream status; no path, query, header or body.
        let ev = h.audit.stored();
        assert_eq!(ev.len(), 2);
        let port = Some(h.upstream.address().port());
        let host = Some("upstream.test".to_owned());
        let (attempt_id, attempt) = &ev[0];
        assert_eq!(
            attempt,
            &RelayEvent {
                kind: EventKind::Attempt,
                agent_id: AGENT,
                secret_id: SECRET,
                version: 1,
                method: Some(Method::Post),
                host: host.clone(),
                port,
                status: None,
                attempt_id: None,
                issued: None,
                session: attempt.session,
                internal: false,
                refused_by: None,
                approval_id: None,
            }
        );
        assert_eq!(
            ev[1].1,
            RelayEvent {
                kind: EventKind::Outcome(Outcome::Ok),
                status: Some(201),
                attempt_id: Some(*attempt_id),
                ..attempt.clone()
            }
        );
        h.assert_audit_clean();
        // DNS was answered by the stub (the pinned path), once.
        assert_eq!(
            h.resolver.lookups.lock().unwrap().as_slice(),
            ["upstream.test"]
        );
    }

    fn basic_with_user_secret(origin: String, _: String) -> Binding {
        Binding {
            secret_id: SECRET,
            origin,
            auth: crate::http_auth::AuthType::Basic,
            username: Some(crate::http_auth::Slot {
                value: None,
                secret_id: Some(USER),
                field: None,
            }),
            allow_private_hosts: true,
            ..Binding::default()
        }
    }

    /// SB-1: two secrets saved apart (`JIRA_USER`, `JIRA_TOKEN`) become one Basic header; the
    /// agent may name either; an echo of the composed header is redacted.
    #[tokio::test]
    async fn basic_auth_combines_two_secrets() {
        let h = harness(Setup {
            secret_binding: Some(basic_with_user_secret),
            ..Setup::default()
        })
        .await;
        h.grants.set(
            AGENT,
            vec![
                grant(SECRET, "JIRA_TOKEN", None),
                grant(USER, "JIRA_USER", None),
            ],
        );
        let expected =
            String::from_utf8(crate::http_auth::basic(USER_VALUE, VALUE).to_vec()).unwrap();
        Mock::given(method("GET"))
            .and(path("/rest/api/3/myself"))
            .and(has_header("authorization", expected.as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_string(format!("echo {expected}")))
            .expect(2)
            .mount(&h.upstream)
            .await;
        for named in [SECRET, USER] {
            let (status, raw) = h
                .call(
                    Some(h.token.as_str()),
                    serde_json::json!({
                        "secret_id": named, "version": 1, "method": "GET",
                        "url": format!("{}/rest/api/3/myself", h.origin()),
                    }),
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{named}");
            let text = String::from_utf8_lossy(&raw);
            assert!(text.contains("echo Basic [REDACTED:SECRET]"), "{text}");
            assert!(
                !text.contains(&expected[6..]),
                "the composed header is redacted"
            );
            assert_clean("caller response", &raw);
        }
    }

    /// SB-2: a grant on the token alone is not enough when the binding also uses `JIRA_USER`.
    #[tokio::test]
    async fn every_secret_of_a_binding_needs_a_grant() {
        let h = harness(Setup {
            secret_binding: Some(basic_with_user_secret),
            ..Setup::default()
        })
        .await;
        h.grants.set(AGENT, vec![grant(SECRET, "JIRA_TOKEN", None)]);
        let (status, raw) = h
            .call(
                Some(h.token.as_str()),
                serde_json::json!({
                    "secret_id": SECRET, "version": 1, "method": "GET",
                    "url": format!("{}/x", h.origin()),
                }),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(String::from_utf8_lossy(&raw).contains("no_grant"));
        assert_eq!(
            h.upstream
                .received_requests()
                .await
                .unwrap_or_default()
                .len(),
            0
        );
    }

    fn query_key(origin: String, _: String) -> Binding {
        Binding {
            secret_id: SECRET,
            origin,
            auth: crate::http_auth::AuthType::Query,
            param: Some("api_key".to_owned()),
            allow_private_hosts: true,
            ..Binding::default()
        }
    }

    /// SB-5: the key goes in a query parameter, replacing one the caller forged.
    #[tokio::test]
    async fn query_auth_puts_the_key_in_the_url() {
        let h = harness(Setup {
            secret_binding: Some(query_key),
            ..Setup::default()
        })
        .await;
        Mock::given(method("GET"))
            .and(path("/v1/geo"))
            .and(wiremock::matchers::query_param(
                "api_key",
                std::str::from_utf8(VALUE).unwrap(),
            ))
            .and(wiremock::matchers::query_param("q", "tel aviv"))
            .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
            .expect(1)
            .mount(&h.upstream)
            .await;
        let (status, raw) = h
            .call(
                Some(h.token.as_str()),
                serde_json::json!({
                    "secret_id": SECRET, "version": 1, "method": "GET",
                    "url": format!("{}/v1/geo?q=tel+aviv&api_key=forged", h.origin()),
                }),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_clean("caller response", &raw);
        let got = h.upstream.received_requests().await.unwrap();
        assert!(got[0].url.query().unwrap().matches("api_key=").count() == 1);
    }

    fn oauth_client(origin: String, token_origin: String) -> Binding {
        Binding {
            secret_id: SECRET,
            origin,
            auth: crate::http_auth::AuthType::OauthClient,
            client_id: Some(crate::http_auth::Slot {
                value: Some("client-123".to_owned()),
                secret_id: None,
                field: None,
            }),
            token_url: Some(format!("{token_origin}/oauth/token")),
            scope: Some("read:all".to_owned()),
            allow_private_hosts: true,
            ..Binding::default()
        }
    }

    /// SB-5: client credentials get a token once; calls carry it as Bearer; the token and the
    /// client secret never reach the caller.
    #[tokio::test]
    async fn oauth_client_gets_a_token_and_reuses_it() {
        let h = harness(Setup {
            secret_binding: Some(oauth_client),
            ..Setup::default()
        })
        .await;
        let client_auth =
            String::from_utf8(crate::http_auth::basic(b"client-123", VALUE).to_vec()).unwrap();
        Mock::given(method("POST"))
            .and(path("/oauth/token"))
            .and(has_header("authorization", client_auth.as_str()))
            .and(body_string_contains("grant_type=client_credentials"))
            .and(body_string_contains("scope=read%3Aall"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "tok-from-oauth-server-123", "token_type": "Bearer", "expires_in": 3600
            })))
            .expect(1)
            .mount(&h.upstream)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/items"))
            .and(has_header(
                "authorization",
                "Bearer tok-from-oauth-server-123",
            ))
            .respond_with(
                ResponseTemplate::new(200).set_body_string("token tok-from-oauth-server-123"),
            )
            .expect(2)
            .mount(&h.upstream)
            .await;
        for _ in 0..2 {
            let (status, raw) = h
                .call(
                    Some(h.token.as_str()),
                    serde_json::json!({
                        "secret_id": SECRET, "version": 1, "method": "GET",
                        "url": format!("{}/v1/items", h.origin()),
                    }),
                )
                .await;
            assert_eq!(status, StatusCode::OK);
            let text = String::from_utf8_lossy(&raw);
            assert!(
                !text.contains("tok-from-oauth-server-123"),
                "the token is redacted"
            );
            assert_clean("caller response", &raw);
        }
    }

    /// A token endpoint that refuses the client: the call fails closed, nothing is relayed.
    #[tokio::test]
    async fn oauth_token_refused_fails_closed() {
        let h = harness(Setup {
            secret_binding: Some(oauth_client),
            ..Setup::default()
        })
        .await;
        Mock::given(method("POST"))
            .and(path("/oauth/token"))
            .respond_with(
                ResponseTemplate::new(401).set_body_string("{\"error\":\"invalid_client\"}"),
            )
            .mount(&h.upstream)
            .await;
        let (status, raw) = h
            .call(
                Some(h.token.as_str()),
                serde_json::json!({
                    "secret_id": SECRET, "version": 1, "method": "GET",
                    "url": format!("{}/v1/items", h.origin()),
                }),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert!(String::from_utf8_lossy(&raw).contains("token_unavailable"));
        let got = h.upstream.received_requests().await.unwrap();
        assert!(got.iter().all(|r| r.url.path() == "/oauth/token"));
    }

    /// Spec "Echoed secret is redacted": plain, base64 (every offset, both alphabets), URL and
    /// hex, in the body and in headers.
    #[tokio::test]
    async fn echoed_secret_is_redacted_in_every_encoding() {
        let h = harness(Setup::default()).await;
        let mut cases: Vec<(String, String)> = vec![
            ("plain".into(), format!("you sent {}", injected())),
            ("url".into(), format!("q={}", percent(VALUE))),
            (
                "url-lower".into(),
                format!("q={}", percent_case(VALUE, false)),
            ),
            ("hex".into(), format!("h={}", hex(VALUE))),
            (
                "hex-upper".into(),
                format!("h={}", hex(VALUE).to_uppercase()),
            ),
            (
                "json".into(),
                serde_json::json!({ "echo": std::str::from_utf8(VALUE).unwrap() }).to_string(),
            ),
        ];
        for prefix in ["", "x", "xy"] {
            let mut data = prefix.as_bytes().to_vec();
            data.extend_from_slice(VALUE);
            data.extend_from_slice(b"tail");
            cases.push((format!("b64-{}", prefix.len()), B64.encode(&data)));
            cases.push((
                format!("b64url-{}", prefix.len()),
                URL_SAFE_NO_PAD.encode(&data),
            ));
        }
        for (name, body) in &cases {
            Mock::given(method("GET"))
                .and(path(format!("/echo/{name}")))
                .respond_with(ResponseTemplate::new(200).set_body_string(body.clone()))
                .mount(&h.upstream)
                .await;
        }
        for (name, _) in &cases {
            let (status, raw) = h
                .relay_get(SECRET, &format!("{}/echo/{name}", h.origin()))
                .await;
            assert_eq!(status, StatusCode::OK, "{name}");
            let env = envelope(&raw);
            let body = env.body.expect("text body");
            assert!(body.contains("[REDACTED:SECRET]"), "{name}: no marker");
            assert_clean(name, &raw);
        }

        // Headers: echoed in a value (plain, base64, hex) and as a header name.
        Mock::given(method("GET"))
            .and(path("/echo-headers"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("x-echo-auth", injected().as_str())
                    .insert_header("x-echo-b64", B64.encode(VALUE).as_str())
                    .insert_header("x-echo-hex", hex(VALUE).as_str())
                    .insert_header("set-cookie", format!("s={}", percent(VALUE)).as_str())
                    .insert_header(format!("x-{}", hex(VALUE)).as_str(), "name-echo"),
            )
            .mount(&h.upstream)
            .await;
        let (status, raw) = h
            .relay_get(SECRET, &format!("{}/echo-headers", h.origin()))
            .await;
        assert_eq!(status, StatusCode::OK);
        let env = envelope(&raw);
        let auth = env
            .headers
            .iter()
            .find(|(n, _)| n == "x-echo-auth")
            .unwrap();
        assert_eq!(auth.1, "Bearer [REDACTED:SECRET]");
        assert_clean("echoed headers", &raw);

        // Binary body: redacted before it is base64-wrapped for the caller.
        let mut bin = vec![0xff, 0xfe, 0x00];
        bin.extend_from_slice(VALUE);
        Mock::given(method("GET"))
            .and(path("/echo-binary"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(bin))
            .mount(&h.upstream)
            .await;
        let (_, raw) = h
            .relay_get(SECRET, &format!("{}/echo-binary", h.origin()))
            .await;
        let env = envelope(&raw);
        let decoded = B64.decode(env.body_base64.expect("binary body")).unwrap();
        assert_clean("binary body", &decoded);
        assert!(decoded.ends_with(b"[REDACTED:SECRET]"));
        h.assert_audit_clean();
    }

    /// Task 4.2: base32 (RFC 4648, padded or not, both cases), UTF-16LE/BE and `\u`-escaped
    /// forms of the value never reach the caller, in the body or in a header.
    #[tokio::test]
    async fn echoed_secret_is_redacted_in_base32_utf16_and_json_u() {
        fn b32(pad: bool, lower: bool) -> Vec<u8> {
            const A: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
            let mut out = Vec::new();
            for g in VALUE.chunks(5) {
                let mut n = 0u64;
                for i in 0..5 {
                    n = (n << 8) | u64::from(*g.get(i).unwrap_or(&0));
                }
                let chars = (g.len() * 8).div_ceil(5);
                for i in 0..8 {
                    if i < chars {
                        let c = A[((n >> (35 - 5 * i)) & 31) as usize];
                        out.push(if lower { c.to_ascii_lowercase() } else { c });
                    } else if pad {
                        out.push(b'=');
                    }
                }
            }
            out
        }
        fn u16s(be: bool) -> Vec<u8> {
            VALUE
                .iter()
                .flat_map(|&b| if be { [0, b] } else { [b, 0] })
                .collect()
        }
        fn ju(upper: bool) -> Vec<u8> {
            VALUE
                .iter()
                .flat_map(|&b| {
                    if upper {
                        format!("\\u{b:04X}")
                    } else {
                        format!("\\u{b:04x}")
                    }
                    .into_bytes()
                })
                .collect()
        }
        let h = harness(Setup::default()).await;
        let mut cases: Vec<(&str, Vec<u8>)> = vec![
            ("b32", b32(true, false)),
            ("b32-nopad", b32(false, false)),
            ("b32-lower", b32(true, true)),
            ("b32-lower-nopad", b32(false, true)),
            ("utf16le", u16s(false)),
            ("utf16be", u16s(true)),
            ("json-u", ju(false)),
            ("json-u-upper", ju(true)),
        ];
        for (name, enc) in &mut cases {
            let mut body = b"pre ".to_vec();
            body.append(enc);
            body.extend_from_slice(b" post");
            Mock::given(method("GET"))
                .and(path(format!("/echo/{name}")))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(body.clone()))
                .mount(&h.upstream)
                .await;
            let (status, raw) = h
                .relay_get(SECRET, &format!("{}/echo/{name}", h.origin()))
                .await;
            assert_eq!(status, StatusCode::OK, "{name}");
            let env = envelope(&raw);
            let got = match (env.body, env.body_base64) {
                (Some(t), _) => t.into_bytes(),
                (None, Some(b)) => B64.decode(b).unwrap(),
                _ => panic!("{name}: no body"),
            };
            assert!(
                String::from_utf8_lossy(&got).contains("[REDACTED:SECRET]"),
                "{name}: no marker"
            );
            assert_clean(name, &got);
        }
        // Headers (ASCII forms only).
        let b32h = String::from_utf8(b32(false, true)).unwrap();
        let juh = String::from_utf8(ju(false)).unwrap();
        Mock::given(method("GET"))
            .and(path("/echo-headers-new"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("x-echo-b32", b32h.as_str())
                    .insert_header("x-echo-ju", juh.as_str()),
            )
            .mount(&h.upstream)
            .await;
        let (_, raw) = h
            .relay_get(SECRET, &format!("{}/echo-headers-new", h.origin()))
            .await;
        let env = envelope(&raw);
        for n in ["x-echo-b32", "x-echo-ju"] {
            let v = &env.headers.iter().find(|(k, _)| k == n).unwrap().1;
            assert_eq!(v, "[REDACTED:SECRET]", "{n}");
        }
        h.assert_audit_clean();
    }

    /// Spec "Disallowed host": 403, no upstream call, no material fetch, no KMS decrypt.
    #[tokio::test]
    async fn disallowed_host_makes_no_decrypt_call() {
        let h = harness(Setup::default()).await;
        let port = h.upstream.address().port();
        for url in [
            format!("http://evil.test:{port}/x"),
            format!("https://upstream.test:{port}/x"),
            format!("http://upstream.test:{}/x", port.wrapping_add(1)),
            format!("http://user:pw@upstream.test:{port}/x"),
            format!("http://127.0.0.1:{port}/x"),
        ] {
            let (status, raw) = h.relay_get(SECRET, &url).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{url}");
            assert!(String::from_utf8_lossy(&raw).contains("\"denied\""));
        }
        // No binding at all for this secret.
        let (status, _) = h.relay_get(UNBOUND, &format!("{}/x", h.origin())).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        // Bound, but the host resolves to loopback without allow_private_hosts.
        let (status, raw) = h
            .relay_get(INTERNAL, &format!("http://internal.test:{port}/x"))
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(String::from_utf8_lossy(&raw).contains("denied_address"));

        assert_eq!(h.kms_calls().await, 0, "no KMS decrypt call");
        assert_eq!(Harness::hits(&h.cp).await, 0, "no material fetch");
        assert_eq!(Harness::hits(&h.upstream).await, 0, "no upstream call");
        let outcomes = h.outcomes();
        assert_eq!(outcomes.len(), 7, "every refused call is audited");
        assert_eq!(outcomes.iter().filter(|o| **o == "denied").count(), 6);
        assert_eq!(outcomes.last(), Some(&"denied_address"));
        let ev = h.audit.events();
        assert_eq!(ev.len(), 7, "a `relay.denied` event each, no attempt");
        assert!(ev.iter().all(|e| matches!(e.kind, EventKind::Denied(_))
            && e.status.is_none()
            && e.refused_by.is_none()));
        assert!(ev.iter().all(|e| e.agent_id == AGENT));
        // A host the binding did not match is caller input and is not recorded; the binding's
        // own host (refused by the address guard) is.
        assert!(ev[..6].iter().all(|e| e.host.is_none() && e.port.is_none()));
        assert_eq!(ev[6].host.as_deref(), Some("internal.test"));
        h.assert_audit_clean();
    }

    /// Spec "Redirect to another host": not followed, credential not resent.
    #[tokio::test]
    async fn redirect_is_not_followed() {
        let h = harness(Setup::default()).await;
        let elsewhere = MockServer::start().await;
        for code in [301, 302, 303, 307, 308] {
            Mock::given(method("GET"))
                .and(path(format!("/moved/{code}")))
                .respond_with(
                    ResponseTemplate::new(code)
                        .insert_header("location", format!("{}/stolen", elsewhere.uri()).as_str()),
                )
                .mount(&h.upstream)
                .await;
            let (status, raw) = h
                .relay_get(SECRET, &format!("{}/moved/{code}", h.origin()))
                .await;
            assert_eq!(status, StatusCode::OK);
            let env = envelope(&raw);
            assert_eq!(
                env.status, code,
                "redirect status handed back, not followed"
            );
            assert_clean("redirect response", &raw);
        }
        assert_eq!(
            Harness::hits(&elsewhere).await,
            0,
            "redirect target never contacted"
        );
        assert_eq!(
            Harness::hits(&h.upstream).await,
            5,
            "one upstream call each"
        );
    }

    /// T8: a paused org is the one refusal that names its reason (`403 agents_paused`, for
    /// `smith doctor`); a revoked session and every other token failure stay a bare `401`. State that could not be
    /// read says nothing about the token: `503`, to retry.
    #[tokio::test]
    async fn paused_is_named_and_other_refusals_are_not() {
        use crate::auth::AuthError;
        let body = |r: Response| async move {
            let status = r.status();
            let b = axum::body::to_bytes(r.into_body(), 4096).await.unwrap();
            (status, String::from_utf8(b.to_vec()).unwrap())
        };
        let (status, text) = body(auth_refused(AuthError::Paused, "r")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(text.contains("\"agents_paused\""));
        let (status, text) = body(auth_refused(AuthError::Held, "r")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(text.contains("\"workspace_held\""));
        let r = auth_refused(AuthError::AccessUnavailable, "r");
        assert_eq!(r.headers()["retry-after"], "5");
        let (status, text) = body(r).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(text.contains("\"unavailable\""), "{text}");
        for e in [AuthError::Revoked, AuthError::Expired] {
            let (status, text) = body(auth_refused(e, "r")).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            assert!(text.contains("\"unauthenticated\""), "{text}");
        }
    }

    /// Spec "Caller authentication" / "Expired or forged token": `401`, no fetch, unwrap or
    /// upstream call; nothing to audit.
    #[tokio::test]
    async fn unauthenticated_caller_is_refused_first() {
        let h = harness(Setup::default()).await;
        let body = serde_json::json!({
            "secret_id": SECRET, "version": 1, "method": "GET", "url": format!("{}/x", h.origin())
        });
        let other = AgentTokenSigner::from_seed(zeroize::Zeroizing::new([8u8; 32])).unwrap();
        let parts: Vec<&str> = h.token.split('.').collect();
        let tampered = format!(
            "{}.{}.{}",
            parts[0],
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&agent_claims(ORG, AUDIENCE, 3600)).unwrap()),
            parts[2]
        );
        let refused = [
            ("none", None),
            ("garbage", Some("wrong".to_owned())),
            ("truncated", Some(h.token[..h.token.len() - 1].to_owned())),
            (
                "forged (unknown key)",
                Some(other.sign(&agent_claims(ORG, AUDIENCE, 600)).unwrap()),
            ),
            ("forged (tampered payload)", Some(tampered)),
            (
                "expired",
                Some(h.signer.sign(&agent_claims(ORG, AUDIENCE, -120)).unwrap()),
            ),
            (
                "wrong audience",
                Some(
                    h.signer
                        .sign(&agent_claims(ORG, "control-plane", 600))
                        .unwrap(),
                ),
            ),
            (
                "other org",
                Some(
                    h.signer
                        .sign(&agent_claims(Uuid::now_v7(), AUDIENCE, 600))
                        .unwrap(),
                ),
            ),
        ];
        for (name, token) in &refused {
            let (status, raw) = h.call(token.as_deref(), body.clone()).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{name}");
            assert!(
                String::from_utf8_lossy(&raw).contains("\"unauthenticated\""),
                "{name}"
            );
        }
        // Lower-case scheme is the same credential (one shared bearer parser).
        let resp = h
            .app
            .clone()
            .oneshot(
                Request::post("/v1/relay")
                    .header("authorization", format!("bearer {}", h.token))
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "authenticated, bad body"
        );

        assert_eq!(h.kms_calls().await, 0, "no KMS call");
        assert_eq!(Harness::hits(&h.cp).await, 0, "no material fetch");
        assert_eq!(Harness::hits(&h.upstream).await, 0, "no upstream call");
        assert!(h.audit.events().is_empty());
    }

    async fn get_grants(h: &Harness, token: Option<&str>) -> (StatusCode, Vec<u8>) {
        let mut req = Request::get("/v1/grants");
        if let Some(t) = token {
            req = req.header("authorization", format!("Bearer {t}"));
        }
        let resp = h
            .app
            .clone()
            .oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        (status, body.to_vec())
    }

    /// `GET /v1/grants`: the calling agent's unexpired grants with the origin each may be sent
    /// to; names, ids, modes and origins only.
    #[tokio::test]
    async fn grants_lists_the_calling_agents_grants() {
        let h = harness(Setup::default()).await;
        let now = time::OffsetDateTime::now_utc();
        let later = now + time::Duration::hours(1);
        h.grants.set(
            AGENT,
            vec![
                grant(SECRET, "UPSTREAM_KEY", Some(later)),
                grant(UNBOUND, "NOT_HERE", None),
                // Expired since the control plane answered: filtered by the gateway too.
                grant(DEAD, "OLD", Some(now - time::Duration::seconds(1))),
            ],
        );
        h.grants
            .set(Uuid::now_v7(), vec![grant(INTERNAL, "OTHER_AGENT", None)]);

        let (status, body) = get_grants(&h, Some(h.token.as_str())).await;
        assert_eq!(status, StatusCode::OK);
        let list: GrantList = serde_json::from_slice(&body).unwrap();
        assert_eq!(list.agent_id, AGENT);
        let later = time::OffsetDateTime::from_unix_timestamp(later.unix_timestamp()).unwrap();
        assert_eq!(
            list.grants,
            vec![
                GrantView {
                    database: None,
                    secret_id: SECRET,
                    public_id: None,
                    secret_name: "UPSTREAM_KEY".to_owned(),
                    project: None,
                    environment: None,
                    mode: "relay".to_owned(),
                    expires_at: list.grants[0].expires_at,
                    current_version: Some(1),
                    allowed_origin: Some(h.origin()),
                },
                GrantView {
                    database: None,
                    secret_id: UNBOUND,
                    public_id: None,
                    secret_name: "NOT_HERE".to_owned(),
                    project: None,
                    environment: None,
                    mode: "relay".to_owned(),
                    expires_at: None,
                    current_version: Some(1),
                    allowed_origin: None,
                },
            ]
        );
        assert_eq!(
            list.grants[0].expires_at.map(|t| t.unix_timestamp()),
            Some(later.unix_timestamp())
        );
        // Only the documented fields: nothing that could carry a value.
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let mut keys: Vec<&str> = v["grants"][0]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "allowed_origin",
                "current_version",
                "expires_at",
                "mode",
                "secret_id",
                "secret_name"
            ]
        );
        assert_clean("grants response", &body);
        assert_eq!(h.kms_calls().await, 0, "listing grants decrypts nothing");
        assert_eq!(Harness::hits(&h.cp).await, 0, "no material fetch");
    }

    #[tokio::test]
    async fn grants_requires_a_valid_agent_token() {
        let h = harness(Setup::default()).await;
        let expired = h.signer.sign(&agent_claims(ORG, AUDIENCE, -120)).unwrap();
        let wrong_aud = h
            .signer
            .sign(&agent_claims(ORG, "control-plane", 600))
            .unwrap();
        for token in [
            None,
            Some("x"),
            Some(expired.as_str()),
            Some(wrong_aud.as_str()),
        ] {
            let (status, _) = get_grants(&h, token).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }
        assert_eq!(h.grants.calls(), 0, "no grant lookup before authentication");
    }

    /// A call that names no version is never sent with a guessed one: when the grants could not be read to find the
    /// newest, it is refused even if the next read works.
    #[tokio::test]
    async fn a_call_without_a_version_is_refused_when_the_newest_could_not_be_read() {
        let h = harness(Setup::default()).await;
        let call = || async {
            let resp = h
                .app
                .clone()
                .oneshot(
                    Request::post("/v1/relay")
                        .header("authorization", format!("Bearer {}", h.token))
                        .body(Body::from(
                            serde_json::json!({
                                "secret_id": SECRET, "method": "GET", "url": format!("{}/x", h.origin())
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            (status, String::from_utf8_lossy(&body).into_owned())
        };
        h.grants
            .fail_next
            .store(2, std::sync::atomic::Ordering::SeqCst);
        let (status, body) = call().await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
        assert!(body.contains("grants_unavailable"), "{body}");
        assert_eq!(h.kms_calls().await, 0);
        assert_eq!(Harness::hits(&h.upstream).await, 0);
        assert_eq!(h.outcomes(), ["grants_unavailable"]);
    }

    #[tokio::test]
    async fn grants_unavailable_is_a_fixed_502() {
        let h = harness(Setup::default()).await;
        let failing = StubGrants {
            fail: true,
            ..StubGrants::default()
        };
        let relay = Relay::new(
            Arc::new(AgentAuth::new(
                ORG,
                Arc::new(StubJwks::with(vec![h.signer.jwk().clone()])),
                JwksSettings::default(),
            )),
            Arc::new(failing),
            Bindings {
                org_id: ORG,
                bindings: Vec::new(),
                aws_bindings: Vec::new(),
                gcp_bindings: Vec::new(),
                ssh_bindings: Vec::new(),
                pg: Vec::new(),
                git_bindings: Vec::new(),
                mcp_upstreams: Vec::new(),
            },
            Decryptor::new(
                ORG,
                Arc::new(
                    ControlPlane::new(h.cp.uri().parse().unwrap(), ORG, "s".repeat(32).into())
                        .unwrap(),
                ),
                Arc::new(
                    OpenBaoTransit::new(&h.bao.uri(), key(), BaoToken::new("bao".to_owned()))
                        .unwrap(),
                ),
                Arc::new(DekCache::new(CacheSettings::default())),
            ),
            h.resolver.clone(),
            h.audit.clone(),
            RelayOptions::default(),
        );
        let app =
            app::build(AppState::new(Arc::new(ReadyFlag::new(true))).with_relay(Arc::new(relay)));
        let resp = app
            .clone()
            .oneshot(
                Request::get("/v1/grants")
                    .header("authorization", format!("Bearer {}", h.token))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert!(String::from_utf8_lossy(&body).contains("grants_unavailable"));

        // `/v1/relay` fails closed: no fetch, no unwrap, audited with the agent.
        let resp = app
            .oneshot(
                Request::post("/v1/relay")
                    .header("authorization", format!("Bearer {}", h.token))
                    .body(Body::from(
                        serde_json::json!({
                            "secret_id": SECRET, "version": 1, "method": "GET",
                            "url": format!("{}/x", h.origin())
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert!(String::from_utf8_lossy(&body).contains("grants_unavailable"));
        assert_eq!(h.kms_calls().await, 0);
        assert_eq!(Harness::hits(&h.cp).await, 0);
        let ev = h.audit.events();
        assert_eq!(
            ev.iter().map(|e| (e.kind, e.agent_id)).collect::<Vec<_>>(),
            [(EventKind::Denied(Outcome::GrantsUnavailable), AGENT)]
        );
        assert!(ev[0].host.is_none());
    }

    /// Agent data model v2, V5: the limits on a grant and its agent are checked before any decrypt. A denied method,
    /// a call that waits for approval and a used-up rate are refused with their own reason; an allowed call relays.
    #[tokio::test]
    async fn limits_refuse_before_any_decrypt_call() {
        let h = harness(Setup::default()).await;
        let limits: Vec<ls_agent_token::limits::Limits> = serde_json::from_value(serde_json::json!([
            {"v": 1, "rules": [
                {"methods": ["GET"], "paths": ["/ok*"], "effect": "allow", "rate": {"max": 1, "per": "hour"}},
                {"methods": ["POST"], "effect": "approve"},
            ]},
        ]))
        .unwrap();
        let mut g = grant(SECRET, "STRIPE_KEY", None);
        g.limits = limits;
        h.grants.set(AGENT, vec![g]);
        let reason = |raw: &[u8]| String::from_utf8_lossy(raw).into_owned();
        // No rule matches: denied.
        let (status, raw) = h.relay_get(SECRET, &format!("{}/other", h.origin())).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(
            reason(&raw).contains("\"limit_denied\""),
            "{}",
            reason(&raw)
        );
        // A rule wants approval.
        let (status, raw) = h
            .call(
                Some(h.token.as_str()),
                serde_json::json!({"secret_id": SECRET, "version": 1, "method": "POST",
                                   "url": format!("{}/ok", h.origin())}),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(
            reason(&raw).contains("\"approval_required\""),
            "{}",
            reason(&raw)
        );
        assert_eq!(h.kms_calls().await, 0, "no KMS decrypt call");
        // The first allowed call goes through to the upstream's 404; the second is over the rate.
        let (status, _) = h.relay_get(SECRET, &format!("{}/ok", h.origin())).await;
        assert_eq!(status, StatusCode::OK);
        let (status, raw) = h.relay_get(SECRET, &format!("{}/ok", h.origin())).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert!(
            reason(&raw).contains("\"rate_limited\""),
            "{}",
            reason(&raw)
        );
        // The ledger is told which of them it was.
        let refused: Vec<_> = h
            .audit
            .events()
            .into_iter()
            .filter(|e| matches!(e.kind, EventKind::Denied(_)))
            .map(|e| e.refused_by)
            .collect();
        assert_eq!(
            refused,
            [
                Some("limit_denied"),
                Some("approval_required"),
                Some("rate_limited"),
            ]
        );
    }

    /// A header that has the service run another method is refused where limits check the method, and passed on where
    /// there are none.
    #[tokio::test]
    async fn a_method_override_header_does_not_get_around_the_limits() {
        let call = |h: &Harness, name: &str| {
            serde_json::json!({"secret_id": SECRET, "version": 1, "method": "POST",
                               "url": format!("{}/ok", h.origin()), "headers": {name: "DELETE"}})
        };
        let h = harness(Setup::default()).await;
        let (status, _) = h
            .call(Some(h.token.as_str()), call(&h, "X-HTTP-Method-Override"))
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(Harness::hits(&h.upstream).await, 1);

        let h = harness(Setup::default()).await;
        let mut g = grant(SECRET, "STRIPE_KEY", None);
        g.limits = serde_json::from_value(serde_json::json!([
            {"v": 1, "rules": [{"methods": ["POST"], "effect": "allow"}]},
        ]))
        .unwrap();
        h.grants.set(AGENT, vec![g]);
        for name in [
            "X-HTTP-Method-Override",
            "x-http-method",
            "X-Method-Override",
            "X_HTTP_Method_Override",
        ] {
            let (status, raw) = h.call(Some(h.token.as_str()), call(&h, name)).await;
            let body = String::from_utf8_lossy(&raw);
            assert_eq!(status, StatusCode::FORBIDDEN, "{name}: {body}");
            assert!(body.contains("\"limit_denied\""), "{body}");
            assert!(
                body.contains(&name.to_lowercase().replace('_', "-")),
                "{body}"
            );
        }
        assert_eq!(Harness::hits(&h.upstream).await, 0, "nothing was sent");
    }

    /// A source that answers every held call the same way, and remembers what it was asked.
    struct StubApprovals {
        answer: crate::approvals::Held,
        asked: std::sync::Mutex<Vec<(Uuid, Uuid, String)>>,
        released: std::sync::Mutex<Vec<String>>,
    }

    fn one_call_pass() -> Arc<StubApprovals> {
        Arc::new(StubApprovals {
            answer: crate::approvals::Held::Pass(Some("apv_abcdefghij1234".into())),
            asked: std::sync::Mutex::new(Vec::new()),
            released: std::sync::Mutex::new(Vec::new()),
        })
    }

    impl crate::approvals::ApprovalSource for StubApprovals {
        fn held<'a>(
            &'a self,
            call: crate::approvals::HeldCall<'a>,
        ) -> crate::approvals::HeldFuture<'a> {
            self.asked.lock().unwrap().push((
                call.agent_id,
                call.secret_id,
                call.rule_sha256.to_owned(),
            ));
            let answer = self.answer.clone();
            Box::pin(async move { Some(answer) })
        }

        fn release(
            &self,
            _agent_id: Uuid,
            approval_id: String,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>> {
            self.released.lock().unwrap().push(approval_id);
            Box::pin(async {})
        }

        /// Its answer, as one to a request for access.
        fn ask_for_access(
            &self,
            ask: crate::access_requests::Ask,
        ) -> crate::access_requests::AskedFuture<'_> {
            use crate::access_requests::Asked;
            use crate::approvals::Held;
            let waiting = |by_user| Asked::Waiting {
                request_id: "acr_abcdefghij1234".into(),
                by_user,
                closes_at: "2026-12-30T09:00:00Z".into(),
            };
            self.asked
                .lock()
                .unwrap()
                .push((ask.agent_id, Uuid::nil(), ask.reason));
            let answer = match &self.answer {
                Held::Waiting(_) => Some(waiting(true)),
                Held::Pass(Some(_)) => Some(waiting(false)),
                Held::Pass(None) => Some(Asked::NotFound),
                Held::Denied(_) => Some(Asked::Refused {
                    status: 409,
                    why: "This was denied less than an hour ago.".into(),
                }),
                Held::Busy => None,
            };
            Box::pin(async move { answer })
        }

        /// Knows the one approval of its answer.
        fn status<'a>(
            &'a self,
            _agent_id: Uuid,
            approval_id: &'a str,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Option<crate::approvals::Status>> + Send + 'a>,
        > {
            use crate::approvals::{Held, Status};
            let stands = match &self.answer {
                Held::Pass(Some(id)) if id == approval_id => Some(Status::Approved),
                Held::Waiting(Some(id)) if id == approval_id => Some(Status::Waiting),
                Held::Denied(Some(id)) if id == approval_id => Some(Status::Denied),
                Held::Busy => None,
                _ => Some(Status::Unknown),
            };
            Box::pin(async move { stands })
        }

        /// One request opened a server, and any other keys.
        fn opened_server<'a>(
            &'a self,
            _agent_id: Uuid,
            request_id: &'a str,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<String>> + Send + 'a>>
        {
            let opened = (request_id == "acr_mcpserver12345").then(|| "linear".to_owned());
            Box::pin(async move { opened })
        }
    }

    /// Review of V6: a one-call pass is given back when the call fails before it is sent, and used once it is.
    #[tokio::test]
    async fn a_one_call_pass_comes_back_when_the_call_is_never_sent() {
        let source = Arc::new(StubApprovals {
            answer: crate::approvals::Held::Pass(Some("apv_abcdefghij1234".into())),
            asked: std::sync::Mutex::new(Vec::new()),
            released: std::sync::Mutex::new(Vec::new()),
        });
        let h = harness(Setup {
            approvals: Some(source.clone()),
            ..Setup::default()
        })
        .await;
        let mut g = grant(SECRET, "STRIPE_KEY", None);
        g.limits = serde_json::from_value(serde_json::json!([
            {"v": 1, "rules": [{"methods": ["GET"], "effect": "approve"}]},
        ]))
        .unwrap();
        h.grants.set(AGENT, vec![g]);
        // A host the binding doesn't allow: refused after the pass, before anything is sent.
        let (status, _) = h.relay_get(SECRET, "https://elsewhere.example/ok").await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        for _ in 0..50 {
            if !source.released.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(*source.released.lock().unwrap(), ["apv_abcdefghij1234"]);
        // Sent upstream: the pass is used, not given back.
        let (status, _) = h.relay_get(SECRET, &format!("{}/ok", h.origin())).await;
        assert_eq!(status, StatusCode::OK);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(source.released.lock().unwrap().len(), 1);
    }

    fn answering(answer: crate::approvals::Held) -> Setup {
        Setup {
            approvals: Some(Arc::new(StubApprovals {
                answer,
                asked: std::sync::Mutex::new(Vec::new()),
                released: std::sync::Mutex::new(Vec::new()),
            })),
            ..Setup::default()
        }
    }

    /// The refusal links to the approval, and `GET /v1/approvals/{id}` says how it stands, to its agent only.
    #[tokio::test]
    async fn a_held_call_links_to_its_approval_and_the_agent_can_ask_how_it_stands() {
        use crate::approvals::Held;
        const ID: &str = "apv_abcdefghij1234";
        let h = harness(answering(Held::Waiting(Some(ID.into())))).await;
        let mut g = grant(SECRET, "STRIPE_KEY", None);
        g.limits = serde_json::from_value(serde_json::json!([
            {"v": 1, "rules": [{"methods": ["GET"], "effect": "approve"}]},
        ]))
        .unwrap();
        h.grants.set(AGENT, vec![g]);
        let (status, raw) = h.relay_get(SECRET, &format!("{}/ok", h.origin())).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let body = String::from_utf8_lossy(&raw);
        let link = format!("\"approval_url\":\"https://console.test/#/access/approvals/{ID}\"");
        assert!(body.contains(&link), "{body}");

        let ask = async |h: &Harness, token: Option<&str>, path: &str| {
            let mut req = Request::get(format!("/v1/approvals/{path}"));
            if let Some(t) = token {
                req = req.header("authorization", format!("Bearer {t}"));
            }
            let r = h
                .app
                .clone()
                .oneshot(req.body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = r.status().as_u16();
            let body = r.into_body().collect().await.unwrap().to_bytes();
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            (status, body)
        };
        let token = Some(h.token.as_str());
        let (status, body) = ask(&h, token, ID).await;
        assert_eq!((status, &body["status"]), (200, &"waiting".into()));
        assert_eq!(ask(&h, None, ID).await.0, 401);
        assert_eq!(ask(&h, token, "apv_zzzzzzzzzz1234").await.0, 404);
        assert_eq!(ask(&h, token, &format!("{ID}?wait=soon")).await.0, 400);
        for (answer, status) in [
            (Held::Pass(Some(ID.into())), "approved"),
            (Held::Denied(Some(ID.into())), "denied"),
        ] {
            let h = harness(answering(answer)).await;
            let (code, body) = ask(&h, Some(&h.token), &format!("{ID}?wait=5")).await;
            assert_eq!((code, &body["status"]), (200, &status.into()));
        }
        // Not known is never read as an answer.
        let h = harness(answering(Held::Busy)).await;
        assert_eq!(ask(&h, Some(&h.token), ID).await.0, 502);
        let h = harness(Setup::default()).await;
        assert_eq!(ask(&h, Some(&h.token), ID).await.0, 502);
    }

    /// Both events of a call a person let through name the approval; a call no limit held names none.
    #[tokio::test]
    async fn the_ledger_events_of_an_approved_call_name_its_approval() {
        let setup = || Setup {
            approvals: Some(one_call_pass()),
            ..Setup::default()
        };
        let h = harness(setup()).await;
        let (status, _) = h.relay_get(SECRET, &format!("{}/ok", h.origin())).await;
        assert_eq!(status, StatusCode::OK);
        let events = h.audit.events();
        assert_eq!(events.len(), 2);
        assert!(events.iter().all(|e| e.approval_id.is_none()));

        let h = harness(setup()).await;
        let mut g = grant(SECRET, "STRIPE_KEY", None);
        g.limits = serde_json::from_value(serde_json::json!([
            {"v": 1, "rules": [{"methods": ["GET"], "effect": "approve"}]},
        ]))
        .unwrap();
        h.grants.set(AGENT, vec![g]);
        let (status, _) = h.relay_get(SECRET, &format!("{}/ok", h.origin())).await;
        assert_eq!(status, StatusCode::OK);
        let events = h.audit.events();
        let named: Vec<_> = events
            .iter()
            .map(|e| (e.kind, e.approval_id.as_deref()))
            .collect();
        assert_eq!(
            named,
            [
                (EventKind::Attempt, Some("apv_abcdefghij1234")),
                (EventKind::Outcome(Outcome::Ok), Some("apv_abcdefghij1234")),
            ]
        );
    }

    /// A call a rule holds for approval asks the control plane: `waiting` refuses it with the approval to decide,
    /// `pass` lets it through to the upstream.
    #[tokio::test]
    async fn a_held_call_waits_for_a_person_and_goes_through_once_approved() {
        for (answer, want) in [
            (
                crate::approvals::Held::Waiting(Some("apv_abcdefghij1234".into())),
                StatusCode::FORBIDDEN,
            ),
            (crate::approvals::Held::Pass(None), StatusCode::OK),
        ] {
            let source = Arc::new(StubApprovals {
                answer,
                asked: std::sync::Mutex::new(Vec::new()),
                released: std::sync::Mutex::new(Vec::new()),
            });
            let h = harness(Setup {
                approvals: Some(source.clone()),
                ..Setup::default()
            })
            .await;
            let mut g = grant(SECRET, "STRIPE_KEY", None);
            g.limits = serde_json::from_value(serde_json::json!([
                {"v": 1, "rules": [{"methods": ["GET"], "effect": "approve"}]},
            ]))
            .unwrap();
            h.grants.set(AGENT, vec![g]);
            let (status, raw) = h.relay_get(SECRET, &format!("{}/ok", h.origin())).await;
            assert_eq!(status, want, "{}", String::from_utf8_lossy(&raw));
            if want == StatusCode::FORBIDDEN {
                let body = String::from_utf8_lossy(&raw);
                assert!(body.contains("\"approval_required\""), "{body}");
                assert!(body.contains("\"apv_abcdefghij1234\""), "{body}");
                assert_eq!(h.kms_calls().await, 0, "no KMS decrypt call");
            }
            let asked = source.asked.lock().unwrap().clone();
            assert_eq!(asked.len(), 1);
            assert_eq!(
                (asked[0].0, asked[0].1, asked[0].2.len()),
                (AGENT, SECRET, 64)
            );
        }
    }

    /// Spec "No grant" / "Caller without a grant": `403`, no material fetch, no KMS decrypt, no
    /// DNS, no upstream call; the denial is audited with the agent id.
    #[tokio::test]
    async fn no_grant_makes_no_decrypt_call() {
        let h = harness(Setup::default()).await;
        // A grant for another secret, and one for this secret held by another agent.
        h.grants.set(AGENT, vec![grant(DEAD, "OTHER_SECRET", None)]);
        h.grants
            .set(Uuid::now_v7(), vec![grant(SECRET, "NOT_YOURS", None)]);
        let (status, raw) = h.relay_get(SECRET, &format!("{}/x", h.origin())).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(String::from_utf8_lossy(&raw).contains("\"no_grant\""));
        assert_clean("no-grant response", &raw);

        assert_eq!(h.kms_calls().await, 0, "no KMS decrypt call");
        assert_eq!(Harness::hits(&h.cp).await, 0, "no material fetch");
        assert_eq!(Harness::hits(&h.upstream).await, 0, "no upstream call");
        assert!(h.resolver.lookups.lock().unwrap().is_empty(), "no DNS");
        let ev = h.audit.events();
        assert_eq!(ev.len(), 1, "the denial is audited, no attempt");
        let e = &ev[0];
        assert_eq!(
            (e.kind, e.agent_id, e.secret_id, e.status, e.host.as_deref()),
            (
                EventKind::Denied(Outcome::NoGrant),
                AGENT,
                SECRET,
                None,
                None
            )
        );
        h.assert_audit_clean();
    }

    /// An expired grant is refused before unwrap, including one that expires while its set is
    /// still cached (the expiry is re-checked on every call).
    #[tokio::test]
    async fn expired_grant_is_refused_before_unwrap() {
        let h = harness(Setup::default()).await;
        let now = time::OffsetDateTime::now_utc();
        h.grants.set(
            AGENT,
            vec![grant(SECRET, "OLD", Some(now - time::Duration::seconds(1)))],
        );
        let (status, raw) = h.relay_get(SECRET, &format!("{}/x", h.origin())).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(String::from_utf8_lossy(&raw).contains("\"no_grant\""));
        assert_eq!(h.kms_calls().await, 0, "no KMS decrypt call");
        assert_eq!(Harness::hits(&h.cp).await, 0, "no material fetch");
        assert_eq!(h.outcomes(), ["no_grant"]);

        // Expires 1 s from now; the 10 s cache keeps serving the set, the expiry still bites.
        let h = harness(Setup::default()).await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("fine"))
            .mount(&h.upstream)
            .await;
        let soon = time::OffsetDateTime::now_utc() + time::Duration::milliseconds(1500);
        h.grants.set(AGENT, vec![grant(SECRET, "SOON", Some(soon))]);
        let (status, _) = h.relay_get(SECRET, &format!("{}/x", h.origin())).await;
        assert_eq!(status, StatusCode::OK);
        let kms_before = h.kms_calls().await;
        let wait = soon - time::OffsetDateTime::now_utc() + time::Duration::milliseconds(100);
        tokio::time::sleep(wait.try_into().unwrap_or(Duration::ZERO)).await;
        let (status, raw) = h.relay_get(SECRET, &format!("{}/x", h.origin())).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_clean("expired-grant response", &raw);
        assert_eq!(h.grants.calls(), 1, "served from the cache");
        assert_eq!(h.kms_calls().await, kms_before, "no further KMS call");
        assert_eq!(
            Harness::hits(&h.upstream).await,
            1,
            "no second upstream call"
        );
        assert_eq!(h.outcomes(), ["ok", "no_grant"]);
        assert!(h.audit.events().iter().all(|e| e.agent_id == AGENT));
    }

    /// A revoked grant stops working once the cached set is older than the cache TTL, even with
    /// the data key still cached.
    #[tokio::test]
    async fn revoked_grant_stops_within_the_cache_ttl() {
        let ttl = Duration::from_millis(400);
        let h = harness(Setup {
            grant_ttl: ttl,
            ..Setup::default()
        })
        .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("fine"))
            .mount(&h.upstream)
            .await;
        let (status, _) = h.relay_get(SECRET, &format!("{}/x", h.origin())).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(h.grants.calls(), 1);
        let kms_before = h.kms_calls().await;
        let cp_before = Harness::hits(&h.cp).await;

        // Revoked in the control plane.
        h.grants.set(AGENT, Vec::new());
        tokio::time::sleep(ttl + Duration::from_millis(50)).await;
        let (status, raw) = h.relay_get(SECRET, &format!("{}/x", h.origin())).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(String::from_utf8_lossy(&raw).contains("\"no_grant\""));
        assert_eq!(h.grants.calls(), 2, "re-read after the TTL");
        assert_eq!(h.kms_calls().await, kms_before, "no KMS call");
        assert_eq!(Harness::hits(&h.cp).await, cp_before, "no material fetch");
        assert_eq!(
            Harness::hits(&h.upstream).await,
            1,
            "no second upstream call"
        );
        assert_eq!(h.outcomes(), ["ok", "no_grant"]);
        assert!(h.audit.events().iter().all(|e| e.agent_id == AGENT));
        h.assert_audit_clean();
    }

    #[tokio::test]
    async fn malformed_requests_are_400() {
        let h = harness(Setup::default()).await;
        let o = h.origin();
        for bad in [
            serde_json::json!({}),
            serde_json::json!({ "secret_id": SECRET, "version": 0, "method": "GET", "url": format!("{o}/") }),
            serde_json::json!({ "secret_id": SECRET, "version": 1, "method": "GET", "url": "ftp://x/" }),
            serde_json::json!({ "secret_id": SECRET, "version": 1, "method": "CONNECT", "url": format!("{o}/") }),
            serde_json::json!({ "secret_id": SECRET, "version": 1, "method": "GET", "url": format!("{o}/"), "headers": [["bad header", "x"]] }),
            serde_json::json!({ "secret_id": SECRET, "version": 1, "method": "GET", "url": format!("{o}/"), "body": "a", "body_base64": "YQ==" }),
            serde_json::json!({ "secret_id": SECRET, "version": 1, "method": "GET", "url": format!("{o}/"), "extra": 1 }),
        ] {
            let (status, _) = h.call(Some(h.token.as_str()), bad).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }
        assert_eq!(h.kms_calls().await, 0);
    }

    /// Fail closed: an encoding the redactor cannot scan, or an oversized body, is withheld.
    #[tokio::test]
    async fn unscannable_responses_are_withheld() {
        let h = harness(Setup::default()).await;
        Mock::given(method("GET"))
            .and(path("/gzip"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-encoding", "gzip")
                    .set_body_bytes(VALUE.to_vec()),
            )
            .mount(&h.upstream)
            .await;
        Mock::given(method("GET"))
            .and(path("/big"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![b'a'; 64 * 1024 + 1]))
            .mount(&h.upstream)
            .await;
        for p in ["gzip", "big"] {
            let (status, raw) = h.relay_get(SECRET, &format!("{}/{p}", h.origin())).await;
            assert_eq!(status, StatusCode::BAD_GATEWAY, "{p}");
            assert!(String::from_utf8_lossy(&raw).contains("response_withheld"));
            assert_clean(p, &raw);
        }
        assert_eq!(h.outcomes(), ["redaction_failed", "redaction_failed"]);
        assert!(h.closing().iter().all(|(_, e)| e.status == Some(200)));
        h.assert_audit_clean();
        // The relay asked for an unencoded response.
        let reqs = h.upstream.received_requests().await.unwrap();
        assert!(reqs.iter().all(|r| {
            r.headers
                .get("accept-encoding")
                .is_some_and(|v| v == "identity")
        }));
    }

    /// A raw HTTP/1.1 upstream on `port` (wiremock's hyper would rewrite `Transfer-Encoding`):
    /// each connection gets `head` (status line and headers, no blank line) and `body`, chunked.
    fn raw_upstream(port: u16, head: &'static str, body: Vec<u8>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let mut req = Vec::new();
                let mut buf = [0u8; 1024];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => req.extend_from_slice(&buf[..n]),
                    }
                }
                let mut out = format!("{head}\r\nconnection: close\r\n\r\n").into_bytes();
                out.extend_from_slice(format!("{:x}\r\n", body.len()).as_bytes());
                out.extend_from_slice(&body);
                out.extend_from_slice(b"\r\n0\r\n\r\n");
                let _ = stream.write_all(&out);
            }
        });
    }

    /// Adversarial case G2: a `Transfer-Encoding` coding other than `chunked` (here with no
    /// `Content-Encoding`) is withheld as `redaction_failed`, in any case, list or header split.
    #[tokio::test]
    async fn non_chunked_transfer_codings_are_withheld() {
        for head in [
            "HTTP/1.1 200 OK\r\ntransfer-encoding: gzip, chunked",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: GZip ,Chunked",
            "HTTP/1.1 200 OK\r\ntransfer-encoding: gzip\r\ntransfer-encoding: chunked",
        ] {
            let h = harness(Setup::default()).await;
            raw_upstream(h.dead_port, head, VALUE.to_vec());
            let (status, raw) = h.relay_get(DEAD, &format!("{}/x", h.dead_origin())).await;
            assert_eq!(status, StatusCode::BAD_GATEWAY, "{head:?}");
            assert!(String::from_utf8_lossy(&raw).contains("response_withheld"));
            assert_clean("withheld response", &raw);
            assert_eq!(h.outcomes(), ["redaction_failed"], "{head:?}");
            assert!(h.closing().iter().all(|(_, e)| e.status == Some(200)));
            h.assert_audit_clean();
        }
    }

    /// A plain `Transfer-Encoding: chunked` response still relays, redacted, without the header.
    #[tokio::test]
    async fn chunked_transfer_encoding_still_relays() {
        let h = harness(Setup::default()).await;
        raw_upstream(
            h.dead_port,
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\ncontent-type: text/plain",
            [b"hello ", VALUE, b" bye"].concat(),
        );
        let (status, raw) = h.relay_get(DEAD, &format!("{}/x", h.dead_origin())).await;
        assert_eq!(status, StatusCode::OK);
        assert_clean("chunked response", &raw);
        let env = envelope(&raw);
        assert_eq!(env.status, 200);
        let body = env.body.expect("text body");
        assert!(
            body.starts_with("hello ") && body.ends_with(" bye"),
            "body relayed"
        );
        assert!(body.contains("[REDACTED:SECRET]"));
        assert!(
            env.headers
                .iter()
                .all(|(n, _)| !n.eq_ignore_ascii_case("transfer-encoding")),
            "hop-by-hop header dropped"
        );
        assert_eq!(h.outcomes(), ["ok"]);
        h.assert_audit_clean();
    }

    /// Spec "Failure paths do not leak": unwrap failure, unreachable upstream, upstream timeout.
    #[tokio::test]
    async fn failure_paths_leak_nothing_and_are_audited() {
        // Unwrap fails (KMS error).
        let h = harness(Setup {
            bao_ok: false,
            ..Setup::default()
        })
        .await;
        let (status, raw) = h.relay_get(SECRET, &format!("{}/x", h.origin())).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert!(String::from_utf8_lossy(&raw).contains("secret_unavailable"));
        assert!(
            !String::from_utf8_lossy(&raw).contains("internal error"),
            "no KMS text"
        );
        assert_eq!(Harness::hits(&h.upstream).await, 0);
        // Unknown version: 404, nothing unwrapped.
        let (status, _) = h
            .call(
                Some(h.token.as_str()),
                serde_json::json!({ "secret_id": SECRET, "version": 9, "method": "GET", "url": format!("{}/x", h.origin()) }),
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(h.outcomes(), ["decrypt_failed", "material_error"]);

        let h = harness(Setup::default()).await;
        // Unreachable upstream.
        let (status, raw) = h.relay_get(DEAD, &format!("{}/x", h.dead_origin())).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert!(String::from_utf8_lossy(&raw).contains("upstream_unreachable"));
        assert_clean("unreachable", &raw);

        // Upstream timeout (echoing the secret, too late to matter).
        Mock::given(method("GET"))
            .and(path("/slow"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_secs(3))
                    .set_body_bytes(VALUE.to_vec()),
            )
            .mount(&h.upstream)
            .await;
        let (status, raw) = h.relay_get(SECRET, &format!("{}/slow", h.origin())).await;
        assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);
        assert_clean("timeout", &raw);
        assert_eq!(h.outcomes(), ["upstream_unreachable", "upstream_timeout"]);
        h.assert_audit_clean();
    }

    /// Spec "Ledger unavailable": the attempt cannot be appended, so the call is refused with
    /// `503` before any material fetch, unwrap or upstream call. A refusal is still a refusal.
    #[tokio::test]
    async fn attempt_append_failure_is_503_before_unwrap() {
        for setup in [
            Setup {
                attempt_fails: true,
                ..Setup::default()
            },
            Setup {
                audit_fails: true,
                ..Setup::default()
            },
        ] {
            let h = harness(setup).await;
            Mock::given(method("GET"))
                .respond_with(ResponseTemplate::new(200).set_body_string("fine"))
                .mount(&h.upstream)
                .await;
            let (status, raw) = h.relay_get(SECRET, &format!("{}/x", h.origin())).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert!(String::from_utf8_lossy(&raw).contains("\"audit_unavailable\""));
            assert_eq!(h.kms_calls().await, 0, "no KMS decrypt call");
            assert_eq!(Harness::hits(&h.cp).await, 0, "no material fetch");
            assert_eq!(Harness::hits(&h.upstream).await, 0, "no upstream call");
            assert!(
                h.audit
                    .events()
                    .iter()
                    .all(|e| e.kind != EventKind::Attempt)
            );
            let (status, _) = h.relay_get(SECRET, "http://evil.test/x").await;
            assert_eq!(status, StatusCode::FORBIDDEN);
        }
    }

    /// The outcome is retried (3 times) and lands once; past the retries a successful response
    /// is withheld and the attempt stays open in the ledger.
    #[tokio::test]
    async fn outcome_append_is_retried_then_withholds() {
        let h = harness(Setup {
            outcome_fails_first: 3,
            ..Setup::default()
        })
        .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("fine"))
            .mount(&h.upstream)
            .await;
        let (status, _) = h.relay_get(SECRET, &format!("{}/x", h.origin())).await;
        assert_eq!(status, StatusCode::OK, "third retry succeeds");
        assert_eq!(
            h.audit.tries(),
            1 + 4,
            "attempt, then outcome tried 4 times"
        );
        assert_eq!(h.outcomes(), ["ok"]);
        h.assert_audit_clean();

        let h = harness(Setup {
            outcome_fails_first: 4,
            ..Setup::default()
        })
        .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("fine"))
            .mount(&h.upstream)
            .await;
        let (status, raw) = h.relay_get(SECRET, &format!("{}/x", h.origin())).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(String::from_utf8_lossy(&raw).contains("audit_failed"));
        assert!(!String::from_utf8_lossy(&raw).contains("fine"));
        assert_eq!(h.audit.tries(), 1 + 4, "no fifth outcome try");
        assert_eq!(
            h.audit.events().iter().map(|e| e.kind).collect::<Vec<_>>(),
            [EventKind::Attempt],
            "the attempt stays open"
        );
    }

    #[tokio::test]
    async fn short_secrets_are_refused_fail_closed() {
        // A value too short for encoded-form matching is not relayed.
        let h = harness(Setup::default()).await;
        let short = seal(ORG, SECRET, 2, b"1234567");
        Mock::given(method("GET"))
            .and(path(format!(
                "/internal/v1/secrets/{SECRET}/versions/2/material"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(short.json(SECRET, 2)))
            .with_priority(1)
            .mount(&h.cp)
            .await;
        // The stub KMS returns version 1's DEK; version 2 needs its own.
        h.bao.reset().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": { "plaintext": B64.encode(short.dek) }
            })))
            .mount(&h.bao)
            .await;
        let (status, raw) = h
            .call(
                Some(h.token.as_str()),
                serde_json::json!({ "secret_id": SECRET, "version": 2, "method": "GET", "url": format!("{}/x", h.origin()) }),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert_eq!(Harness::hits(&h.upstream).await, 0);
        assert!(String::from_utf8_lossy(&raw).contains("secret_too_short"));
        // Nothing was sent, so nothing was withheld: not a redaction failure.
        assert_eq!(h.outcomes(), ["inject_failed"]);
    }

    /// Trace-level logs of the success and failure paths (including reqwest/hyper) hold no
    /// encoding of the value.
    #[tokio::test]
    async fn logs_hold_no_secret() {
        let cap = crate::test_capture::start();

        let h = harness(Setup::default()).await;
        Mock::given(method("GET"))
            .and(path("/echo"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("x-echo", injected().as_str())
                    .set_body_string(injected()),
            )
            .mount(&h.upstream)
            .await;
        let (status, _) = h.relay_get(SECRET, &format!("{}/echo", h.origin())).await;
        assert_eq!(status, StatusCode::OK);
        h.relay_get(SECRET, "http://evil.test/x").await;
        h.relay_get(DEAD, &format!("{}/x", h.dead_origin())).await;
        let no_grant = harness(Setup::default()).await;
        no_grant.grants.set(AGENT, Vec::new());
        no_grant
            .relay_get(SECRET, &format!("{}/x", no_grant.origin()))
            .await;
        let failing = harness(Setup {
            bao_ok: false,
            ..Setup::default()
        })
        .await;
        failing
            .relay_get(SECRET, &format!("{}/x", failing.origin()))
            .await;

        assert!(
            cap.scoped(crate::test_capture::Which::Plain)
                .contains("relay"),
            "capture saw the relay span"
        );
        assert_clean("trace logs", &cap.all(crate::test_capture::Which::Plain));
    }

    // S5 task 3.2: the relay against the real control plane and its Postgres ledger.

    /// Test-only service token shared by the gateway and the in-process control plane.
    const SERVICE_TOKEN: &str = "test-only-gateway-service-token-0123456789";

    /// A migrated `postgres:18` (ls-pg-test; needs Docker) with [`ORG`] created, and the control
    /// plane serving it on a local port with [`SERVICE_TOKEN`].
    struct Ledger {
        pg: ls_pg_test::Pg,
        db: Database,
        url: Url,
        server: tokio::task::JoinHandle<()>,
    }

    impl Ledger {
        async fn start() -> Self {
            let pg = ls_pg_test::Pg::start().await;
            ls_control_plane::migrate::run(pg.bootstrap())
                .await
                .expect("migrate");
            let mut admin = pg.admin().await;
            sql::query("INSERT INTO orgs (id, name) VALUES ($1, 'ledger-org')")
                .bind(ORG)
                .execute(&mut admin)
                .await
                .unwrap();
            let db = Database::connect_lazy(pg.app(), PoolSettings::default());
            let state = ls_control_plane::app::AppState::new(
                false,
                Arc::new(ReadyFlag::new(true)),
                db.clone(),
            )
            .with_service_token(ServiceToken::new(SecretString::from(SERVICE_TOKEN)));
            let app = ls_control_plane::app::build(state);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}/", listener.local_addr().unwrap())
                .parse()
                .unwrap();
            let server = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });
            Self {
                pg,
                db,
                url,
                server,
            }
        }

        fn sink(&self) -> Arc<dyn AuditSink> {
            http_sink(self.url.clone())
        }

        /// [`ORG`]'s ledger as the app role (RLS applies).
        async fn records(&self) -> Vec<ls_audit::Record> {
            self.db
                .with_org(ORG, |c| {
                    Box::pin(async move { ls_audit::pg::records_in_tx(c, ORG).await })
                })
                .await
                .unwrap()
        }

        /// `gateway_audit` rows in every org, as the bootstrap superuser (no RLS).
        async fn legacy_rows(&self) -> i64 {
            let mut admin = self.pg.admin().await;
            sql::query_scalar("SELECT count(*) FROM gateway_audit")
                .fetch_one(&mut admin)
                .await
                .unwrap()
        }

        /// Every stored ledger row as text, as the bootstrap superuser.
        async fn ledger_text(&self) -> String {
            let mut admin = self.pg.admin().await;
            let text: Option<String> =
                sql::query_scalar("SELECT string_agg(t::text, E'\\n') FROM audit_events t")
                    .fetch_one(&mut admin)
                    .await
                    .unwrap();
            text.unwrap_or_default()
        }
    }

    impl Drop for Ledger {
        fn drop(&mut self) {
            self.server.abort();
        }
    }

    fn http_sink(base: Url) -> Arc<dyn AuditSink> {
        Arc::new(HttpAudit::new(Arc::new(
            ControlPlane::new(base, ORG, SERVICE_TOKEN.to_owned().into()).unwrap(),
        )))
    }

    fn attr<'a>(r: &'a ls_audit::Record, key: &str) -> Option<&'a str> {
        r.attrs
            .as_ref()?
            .entries()
            .iter()
            .find(|(k, _, _)| k == key)
            .map(|(_, _, v)| v.as_str())
    }

    /// Spec "Audit events per call": an allowed call appends `relay.attempt` and
    /// `relay.outcome` (`ok`), a refused call appends `relay.denied`, the chain is intact,
    /// `gateway_audit` gains no rows and no event holds the canary.
    #[tokio::test]
    async fn relay_events_land_in_the_ledger() {
        let l = Ledger::start().await;
        let h = harness(Setup {
            audit: Some(l.sink()),
            ..Setup::default()
        })
        .await;
        Mock::given(method("GET"))
            .and(path("/v1/charge"))
            .respond_with(ResponseTemplate::new(200).set_body_string(injected()))
            .mount(&h.upstream)
            .await;
        let (status, raw) = h
            .relay_get(SECRET, &format!("{}/v1/charge?q=1", h.origin()))
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_clean("allowed response", &raw);
        let evil = format!("http://{}.evil.test/x", hex(VALUE));
        let (status, _) = h.relay_get(SECRET, &evil).await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let rows = l.records().await;
        let got: Vec<(&str, &str)> = rows
            .iter()
            .map(|r| (r.kind.as_str(), r.outcome.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                ("relay.attempt", "pending"),
                ("relay.outcome", "ok"),
                ("relay.denied", "denied"),
            ]
        );
        for r in &rows {
            assert_eq!(r.actor, format!("agent:{AGENT}"));
            assert_eq!(r.target.as_deref(), Some(&*format!("secret:{SECRET}")));
            assert_eq!(attr(r, "version"), Some("1"));
            assert_eq!(attr(r, "method"), Some("get"));
        }
        let port = h.upstream.address().port().to_string();
        assert_eq!(attr(&rows[0], "host"), Some("upstream.test"));
        assert_eq!(attr(&rows[0], "port"), Some(port.as_str()));
        assert_eq!(attr(&rows[1], "status"), Some("200"));
        let attempt_id = rows[0].id.to_string();
        assert_eq!(attr(&rows[1], "attempt_id"), Some(attempt_id.as_str()));
        assert_eq!(
            attr(&rows[2], "host"),
            None,
            "a refused host is not recorded"
        );
        let walk = ls_audit::verify(rows.iter().map(ls_audit::Record::link), &[]);
        assert!(walk.ok(), "{walk:?}");

        assert_eq!(l.legacy_rows().await, 0, "no legacy rows");
        let text = l.ledger_text().await;
        assert!(
            !text.contains("evil"),
            "no caller-chosen host in the ledger"
        );
        assert_clean("ledger", text.as_bytes());
    }

    /// Spec "Ledger unavailable": the append endpoint is unreachable or answers `5xx`, so the
    /// relay is `503` with no KMS decrypt call, no material fetch and no upstream request.
    #[tokio::test]
    async fn unreachable_ledger_is_503_before_unwrap() {
        let failing = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&failing)
            .await;
        let dead = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            format!("http://{}/", l.local_addr().unwrap())
        };
        for base in [dead, failing.uri()] {
            let h = harness(Setup {
                audit: Some(http_sink(base.parse().unwrap())),
                ..Setup::default()
            })
            .await;
            Mock::given(method("GET"))
                .respond_with(ResponseTemplate::new(200).set_body_string("fine"))
                .mount(&h.upstream)
                .await;
            let (status, raw) = h.relay_get(SECRET, &format!("{}/x", h.origin())).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{base}");
            assert!(String::from_utf8_lossy(&raw).contains("\"audit_unavailable\""));
            assert_clean("503 response", &raw);
            assert_eq!(h.kms_calls().await, 0, "no KMS decrypt call");
            assert_eq!(Harness::hits(&h.cp).await, 0, "no material fetch");
            assert_eq!(Harness::hits(&h.upstream).await, 0, "no upstream request");
        }
        assert_eq!(
            Harness::hits(&failing).await,
            1,
            "the attempt is tried once, not retried"
        );
    }

    /// The outcome is idempotent on its attempt id through the real endpoint: a resend returns
    /// the stored event, a different outcome for the same attempt is refused, an outcome
    /// without an attempt id is refused.
    #[tokio::test]
    async fn outcome_resend_is_idempotent() {
        let l = Ledger::start().await;
        let sink = l.sink();
        let base = RelayEvent {
            kind: EventKind::Attempt,
            agent_id: AGENT,
            secret_id: SECRET,
            version: 1,
            method: Some(Method::Get),
            host: Some("upstream.test".to_owned()),
            port: None,
            status: None,
            attempt_id: None,
            issued: None,
            session: crate::session::Session {
                jti: Some(Uuid::from_u128(9)),
                said: None,
            },
            internal: false,
            refused_by: None,
            approval_id: None,
        };
        let attempt = sink.append(base.clone()).await.unwrap();
        let outcome = RelayEvent {
            kind: EventKind::Outcome(Outcome::Ok),
            status: Some(200),
            attempt_id: Some(attempt),
            ..base.clone()
        };
        let first = sink.append(outcome.clone()).await.unwrap();
        let again = sink.append(outcome.clone()).await.unwrap();
        assert_eq!(first, again, "a resend returns the stored outcome");
        let other = RelayEvent {
            status: Some(500),
            ..outcome.clone()
        };
        assert_eq!(
            sink.append(other).await,
            Err(crate::audit::AuditError::Rejected)
        );
        let unkeyed = RelayEvent {
            attempt_id: None,
            ..outcome
        };
        assert_eq!(
            sink.append(unkeyed).await,
            Err(crate::audit::AuditError::Rejected)
        );
        assert_eq!(l.records().await.len(), 2, "one attempt, one outcome");
    }

    /// What [`StubPinner`] answers.
    #[derive(Clone, Copy)]
    enum PinAnswer {
        /// The candidate it was sent: the pin was written (or was already this one).
        Echo,
        /// Another origin: someone else's pin won.
        Other,
        Refused,
        /// A production secret: only an owner or admin binds it.
        Production,
        Unavailable,
    }

    struct StubPinner {
        answer: PinAnswer,
        calls: std::sync::Mutex<Vec<(Uuid, Binding)>>,
    }

    impl StubPinner {
        fn new(answer: PinAnswer) -> Arc<Self> {
            Arc::new(Self {
                answer,
                calls: Default::default(),
            })
        }

        fn calls(&self) -> Vec<(Uuid, Binding)> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl crate::pin::BindingPinner for StubPinner {
        fn pin(
            &self,
            agent_id: Uuid,
            candidate: &Binding,
        ) -> crate::decrypt::BoxFuture<'_, Result<Binding, crate::pin::PinError>> {
            self.calls
                .lock()
                .unwrap()
                .push((agent_id, candidate.clone()));
            let out = match self.answer {
                PinAnswer::Echo => Ok(candidate.clone()),
                PinAnswer::Other => Ok(Binding {
                    origin: "https://elsewhere.test".to_owned(),
                    ..candidate.clone()
                }),
                PinAnswer::Refused => Err(crate::pin::PinError::Refused),
                PinAnswer::Production => Err(crate::pin::PinError::Production),
                PinAnswer::Unavailable => Err(crate::pin::PinError::Unavailable),
            };
            Box::pin(async move { out })
        }
    }

    /// The admin listed the host's address as internal: a binding to it relays without
    /// `allow_private_hosts`, and both ledger events say so.
    #[tokio::test]
    async fn a_binding_reaches_a_listed_internal_host_and_the_ledger_marks_it() {
        // SECRET's binding, without `allow_private_hosts`: its host resolves to loopback.
        let h = harness(Setup {
            internal_hosts: "127.0.0.1",
            secret_binding: Some(|origin, _| binding(SECRET, origin, false)),
            ..Setup::default()
        })
        .await;
        Mock::given(method("GET"))
            .and(path("/v1/repos"))
            .and(has_header("authorization", injected().as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_string("[]"))
            .expect(1)
            .mount(&h.upstream)
            .await;
        let (status, raw) = h
            .relay_get(SECRET, &format!("{}/v1/repos", h.origin()))
            .await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&raw));
        let ev = h.audit.stored();
        assert_eq!(ev.len(), 2);
        assert!(matches!(ev[0].1.kind, EventKind::Attempt));
        assert!(matches!(ev[1].1.kind, EventKind::Outcome(Outcome::Ok)));
        assert!(ev.iter().all(|(_, e)| e.internal), "both events marked");
        h.assert_audit_clean();
        // Without the setting the same binding is refused (the default).
        let h = harness(Setup {
            secret_binding: Some(|origin, _| binding(SECRET, origin, false)),
            ..Setup::default()
        })
        .await;
        let (status, raw) = h
            .relay_get(SECRET, &format!("{}/v1/repos", h.origin()))
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(String::from_utf8_lossy(&raw).contains("denied_address"));
    }

    /// A listed name never reaches loopback, and an unlisted internal address stays refused.
    #[tokio::test]
    async fn internal_hosts_do_not_open_what_they_do_not_list() {
        for listed in ["internal.test", "10.0.0.0/8"] {
            let h = harness(Setup {
                internal_hosts: listed,
                ..Setup::default()
            })
            .await;
            let port = h.upstream.address().port();
            let (status, raw) = h
                .relay_get(INTERNAL, &format!("http://internal.test:{port}/x"))
                .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{listed}");
            assert!(String::from_utf8_lossy(&raw).contains("denied_address"));
            assert_eq!(Harness::hits(&h.upstream).await, 0);
            assert_eq!(h.kms_calls().await, 0);
        }
    }

    fn pin_setup(pinner: Arc<StubPinner>) -> Setup {
        Setup {
            pinner: Some(pinner),
            options: RelayOptions {
                connect_timeout: Duration::from_millis(200),
                timeout: Duration::from_millis(300),
                ..Setup::default().options
            },
            ..Setup::default()
        }
    }

    #[tokio::test]
    async fn first_use_pins_the_https_origin_after_the_attempt_and_before_the_decrypt() {
        let pinner = StubPinner::new(PinAnswer::Echo);
        let h = harness(pin_setup(pinner.clone())).await;
        // Pinned, decrypted and sent (the TEST-NET address may not answer; the outcome is not
        // what this test is about).
        let _ = h.relay_get(UNBOUND, "https://pin.test/v1/x?q=1").await;
        let calls = pinner.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, AGENT);
        assert_eq!(calls[0].1.origin, "https://pin.test");
        assert_eq!(calls[0].1.header, "Authorization");
        assert_eq!(calls[0].1.template, "Bearer {secret}");
        assert!(!calls[0].1.allow_private_hosts);
        assert_eq!(h.kms_calls().await, 1, "decrypted after the pin");
        h.assert_attempts_closed();
        h.assert_audit_clean();

        // The pin is used until the app is rebuilt with it: no second pin, and another origin is
        // refused before anything is decrypted.
        let _ = h.relay_get(UNBOUND, "https://pin.test/v1/y").await;
        assert_eq!(pinner.calls().len(), 1, "pinned once");
        let (status, raw) = h.relay_get(UNBOUND, "https://other.test/v1/x").await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(String::from_utf8_lossy(&raw).contains("\"denied\""));
        assert_eq!(pinner.calls().len(), 1);
    }

    /// Internal hosts are reached through a binding someone saved, never through a first-use pin.
    #[tokio::test]
    async fn first_use_never_pins_an_internal_host() {
        let pinner = StubPinner::new(PinAnswer::Echo);
        let h = harness(Setup {
            internal_hosts: "127.0.0.1",
            ..pin_setup(pinner.clone())
        })
        .await;
        let (status, raw) = h.relay_get(UNBOUND, "https://internal.test/x").await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(String::from_utf8_lossy(&raw).contains("denied_address"));
        assert!(pinner.calls().is_empty());
        assert_eq!(h.kms_calls().await, 0);
    }

    /// A pinned host that later resolves into a listed network stays refused: a pin is not a
    /// binding someone saved, on its first call or any later one.
    #[tokio::test]
    async fn a_pinned_host_rebound_into_an_internal_network_is_refused() {
        let pinner = StubPinner::new(PinAnswer::Echo);
        let h = harness(Setup {
            internal_hosts: "10.0.0.0/8",
            ..pin_setup(pinner.clone())
        })
        .await;
        // Pinned on a public address (TEST-NET-3 never answers; the outcome does not matter).
        let _ = h.relay_get(UNBOUND, "https://pin.test/x").await;
        assert_eq!(pinner.calls().len(), 1);
        let kms = h.kms_calls().await;
        // The record now points into the listed network.
        h.resolver
            .change("pin.test", &["10.0.0.5".parse().unwrap()]);
        let (status, raw) = h.relay_get(UNBOUND, "https://pin.test/x").await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(String::from_utf8_lossy(&raw).contains("denied_address"));
        assert_eq!(h.kms_calls().await, kms, "nothing decrypted");
    }

    /// A first-use binding as the control plane serves it after the app reloads: same rule.
    #[tokio::test]
    async fn a_served_first_use_binding_never_reaches_internal_hosts() {
        let h = harness(Setup {
            internal_hosts: "127.0.0.1",
            secret_binding: Some(|origin, _| Binding {
                first_use: true,
                ..binding(SECRET, origin, false)
            }),
            ..Setup::default()
        })
        .await;
        let (status, raw) = h
            .relay_get(SECRET, &format!("{}/v1/repos", h.origin()))
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(String::from_utf8_lossy(&raw).contains("denied_address"));
        assert_eq!(Harness::hits(&h.upstream).await, 0);
    }

    #[tokio::test]
    async fn first_use_never_pins_a_refused_or_unsafe_request() {
        let pinner = StubPinner::new(PinAnswer::Echo);
        let h = harness(pin_setup(pinner.clone())).await;
        // No grant: refused before the binding lookup (set before the first call is cached).
        h.grants.set(AGENT, vec![grant(SECRET, "TEST", None)]);
        let (status, raw) = h.relay_get(UNBOUND, "https://pin.test/x").await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(String::from_utf8_lossy(&raw).contains("no_grant"));
        assert!(pinner.calls().is_empty());

        let h = harness(pin_setup(pinner.clone())).await;
        let port = h.upstream.address().port();
        // Plain http, credentials in the URL, a host that resolves to loopback, an IP literal on
        // a private address: refused before any pin.
        for url in [
            format!("http://upstream.test:{port}/x"),
            "https://u:p@pin.test/x".to_owned(),
            format!("https://internal.test:{port}/x"),
            "https://10.0.0.1/x".to_owned(),
        ] {
            let (status, _) = h.relay_get(UNBOUND, &url).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{url}");
        }
        // A bound secret is never re-pinned: another origin is refused.
        let (status, _) = h.relay_get(SECRET, "https://pin.test/x").await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        assert!(pinner.calls().is_empty(), "nothing pinned");
        assert_eq!(h.kms_calls().await, 0);
        h.assert_attempts_closed();
    }

    #[tokio::test]
    async fn first_use_relays_only_through_the_stored_pin() {
        for (answer, want, slug) in [
            (PinAnswer::Other, StatusCode::FORBIDDEN, "\"denied\""),
            (PinAnswer::Refused, StatusCode::FORBIDDEN, "\"denied\""),
            (
                PinAnswer::Production,
                StatusCode::FORBIDDEN,
                "binding_required",
            ),
            (
                PinAnswer::Unavailable,
                StatusCode::SERVICE_UNAVAILABLE,
                "binding_unavailable",
            ),
        ] {
            let pinner = StubPinner::new(answer);
            let h = harness(pin_setup(pinner.clone())).await;
            let (status, raw) = h.relay_get(UNBOUND, "https://pin.test/x").await;
            assert_eq!(status, want, "{slug}");
            assert!(String::from_utf8_lossy(&raw).contains(slug));
            assert_eq!(pinner.calls().len(), 1);
            assert_eq!(h.kms_calls().await, 0, "nothing decrypted");
            assert_eq!(
                h.outcomes(),
                vec!["denied"],
                "the attempt is closed as denied"
            );
            h.assert_attempts_closed();
        }
    }

    /// Self-host trial 5, Medium 7: a production tag revokes the grant, but the gateway's cached grant set still has
    /// it. The control plane refuses the pin as production; the fresh read says why: no grant.
    #[tokio::test]
    async fn a_grant_revoked_since_the_cached_read_answers_no_grant_not_binding_required() {
        let pinner = StubPinner::new(PinAnswer::Production);
        let h = harness(pin_setup(pinner.clone())).await;
        let (status, raw) = h.relay_get(UNBOUND, "https://pin.test/x").await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(String::from_utf8_lossy(&raw).contains("binding_required"));
        // Revoked: the cache (TTL in front of the stub) still serves the old set to step 3.
        h.grants.set(AGENT, Vec::new());
        let (status, raw) = h.relay_get(UNBOUND, "https://pin.test/x").await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(
            String::from_utf8_lossy(&raw).contains("\"no_grant\""),
            "{}",
            String::from_utf8_lossy(&raw)
        );
        assert_eq!(h.kms_calls().await, 0, "nothing decrypted");
        h.assert_attempts_closed();
    }

    #[test]
    fn a_secret_bound_for_another_kind_is_never_pinned() {
        let mut b = Bindings::none();
        b.git_bindings = vec![
            toml::from_str(&format!(
                "secret_id = \"{UNBOUND}\"\nhost = \"github.com\"\nrepo_prefix = \"acme\"\nservices = [\"fetch\"]\n"
            ))
            .unwrap(),
        ];
        assert!(b.binds(UNBOUND));
        assert!(!b.binds(SECRET));
    }
}
