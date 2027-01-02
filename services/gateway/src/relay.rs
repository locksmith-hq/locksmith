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

mod answers;
mod call_audit;
mod credential;
mod request;
mod run;

pub use answers::*;
pub(crate) use call_audit::*;
pub(crate) use credential::*;
pub use request::*;
use run::*;

/// Label in redaction markers: `[REDACTED:SECRET]`.
pub const REDACTION_LABEL: &str = "SECRET";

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

/// Axum entry point: `503` until the relay is configured.
pub async fn route(
    State(state): State<crate::app::AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    when_configured(&state, |relay| handle(relay, headers, body)).await
}

#[cfg(test)]
mod tests;
