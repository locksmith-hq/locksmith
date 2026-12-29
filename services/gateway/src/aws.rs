//! `POST /v1/aws/credentials` (D2 task 3): short-lived, scoped AWS credentials for an agent.
//!
//! Order of checks, all before the base credential is decrypted: agent token, request shape and
//! duration floor, grants read, AWS binding selection, the binding's `vend` opt-in, an unexpired
//! `delegate` grant for the binding, the session policy rendered from the grant's allow-list
//! ([`render_session_policy`]: empty or too-broad grants are refused) and the duration clamp.
//! Only then is the base credential decrypted and STS `AssumeRole` called through
//! [`ls_proxy::aws::sts::assume_role`] on a blocking thread. The base credential lives inside that
//! blocking task only and is dropped (zeroized) when it ends; the response body is built and
//! checked there, so it is refused when it carries any part of the base credential.
//!
//! A binding whose sign-in is `role` stores no base credential: the gateway assumes the role with its own AWS identity
//! ([`crate::aws_role::assume_role`]) after the same checks, and nothing is decrypted.
//!
//! The agent cannot supply or widen the policy: the request has no policy field, and unknown
//! fields (a `policy` among them) are ignored. Errors are fixed slugs; STS error text is never
//! returned, logged or recorded. Every refusal after the binding is known appends one
//! `aws.credentials.denied` event; an issue appends `aws.credentials.issued` before the answer
//! is sent, and the credentials are withheld (`500 audit_failed`) when the ledger does not take
//! it (fail closed). Events hold the binding's secret id, region, duration and outcome only.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use ls_agent_token::limits::Effect;
use ls_proxy::aws::Credentials;
use ls_proxy::aws::sts::assume_role;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::approvals::{HeldAction, PassGuard};
use crate::audit::{AuditError, Cloud, CloudEvent, CloudEventKind, Outcome};
use crate::auth::AgentIdentity;
use crate::aws_policy::{
    AwsBinding, AwsGrantScope, AwsSignIn, MIN_DURATION_SECS, PolicyError, clamp_duration,
    render_session_policy,
};
use crate::decrypt::{DecryptError, MaterialError};
use crate::grants::{Grant, delegate_grant, key_names};
use crate::relay::{Relay, error, error_held};

/// AWS route options.
#[derive(Clone, Default)]
pub struct AwsOptions {
    /// STS endpoint override (Floci or a stub in tests and the local smoke). `None`: the regional AWS
    /// endpoint `https://sts.<region>.amazonaws.com/`.
    pub sts_endpoint: Option<String>,
    /// The gateway's own AWS identity, for bindings that sign in with a role. `None`: such a binding is refused.
    pub identity: Option<Identity>,
    /// Sessions that sign agents' calls ([`crate::aws_calls`]), shared by every workspace this process serves.
    pub sessions: Arc<crate::aws_calls::Sessions>,
    /// Where signed calls go in tests, in place of the AWS address they name.
    #[cfg(test)]
    pub service_endpoint: Option<String>,
}

/// How the gateway assumes a role with its own AWS identity.
#[derive(Clone)]
pub struct Identity {
    pub trust: crate::aws_role::AwsTrust,
    /// Reads the gateway's credentials where the environment names an address for them.
    pub http: reqwest::Client,
}

/// The agent's request. Every field is optional; unknown fields are ignored (an agent-supplied
/// `policy` has no effect).
#[derive(Deserialize, Default)]
struct CredentialsRequest {
    /// The binding's base-credential secret id.
    #[serde(default)]
    secret_id: Option<Uuid>,
    /// The bound role, as an alternative to `secret_id`.
    #[serde(default)]
    role_arn: Option<String>,
    /// Requested lifetime; default 900 s, clamped to the grant and binding, below 900 is a `400`.
    #[serde(default)]
    duration_secs: Option<u32>,
}

/// The AWS CLI `credential_process` document (Version 1).
#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct CredentialProcess<'a> {
    version: u8,
    access_key_id: &'a str,
    secret_access_key: &'a str,
    session_token: &'a str,
    expiration: String,
}

/// A refusal or failure: the ledger outcome, the status and the fixed slug.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Failure {
    pub(crate) outcome: Outcome,
    pub(crate) status: StatusCode,
    pub(crate) slug: &'static str,
}

pub(crate) const fn failure(outcome: Outcome, status: StatusCode, slug: &'static str) -> Failure {
    Failure {
        outcome,
        status,
        slug,
    }
}

const STS_ERROR: Failure = failure(Outcome::UpstreamError, StatusCode::BAD_GATEWAY, "sts_error");
const STS_UNREACHABLE: Failure = failure(
    Outcome::UpstreamUnreachable,
    StatusCode::BAD_GATEWAY,
    "sts_unreachable",
);
/// AWS refused the stored key, or its use of the role: the workspace's to fix.
const KEY_REFUSED: Failure = failure(
    Outcome::UpstreamError,
    StatusCode::BAD_GATEWAY,
    "aws_key_refused",
);
/// AWS refused the gateway's identity: the role does not trust it with this cloud role's id, or is not there.
const ROLE_REFUSED: Failure = failure(
    Outcome::UpstreamError,
    StatusCode::BAD_GATEWAY,
    "role_refused",
);
/// This gateway has no AWS identity to assume a role with.
const NO_IDENTITY: Failure = failure(
    Outcome::InjectFailed,
    StatusCode::BAD_GATEWAY,
    "aws_identity_missing",
);
const REDACTION_FAILED: Failure = failure(
    Outcome::RedactionFailed,
    StatusCode::BAD_GATEWAY,
    "redaction_failed",
);
const SECRET_UNUSABLE: Failure = failure(
    Outcome::InjectFailed,
    StatusCode::BAD_GATEWAY,
    "secret_unusable",
);

fn policy_failure(e: PolicyError) -> Failure {
    failure(Outcome::Denied, StatusCode::FORBIDDEN, e.as_str())
}

/// Parse the stored base credential `{"access_key_id","secret_access_key"[,"session_token"]}`.
/// The secret parts go straight into zeroizing buffers; errors carry nothing.
fn parse_base(value: &[u8]) -> Option<Credentials> {
    #[derive(Deserialize)]
    struct Stored {
        access_key_id: String,
        secret_access_key: String,
        #[serde(default)]
        session_token: Option<String>,
    }
    let s: Stored = serde_json::from_slice(value).ok()?;
    let creds = Credentials {
        access_key_id: s.access_key_id,
        secret_access_key: Zeroizing::new(s.secret_access_key),
        session_token: s.session_token.map(Zeroizing::new),
    };
    let ok = !creds.access_key_id.is_empty() && !creds.secret_access_key.is_empty();
    ok.then_some(creds)
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

/// Whether `body` carries any part of the base credential.
fn leaks_base(body: &[u8], base: &Credentials) -> bool {
    contains(body, base.access_key_id.as_bytes())
        || contains(body, base.secret_access_key.as_bytes())
        || base
            .session_token
            .as_ref()
            .is_some_and(|t| contains(body, t.as_bytes()))
}

/// What the blocking STS task needs. Owns the base credential; dropping it zeroizes the secret.
struct StsCall {
    base: Credentials,
    region: String,
    role_arn: String,
    external_id: Option<String>,
    session_name: String,
    policy: String,
    duration_secs: u32,
    endpoint: Option<String>,
}

/// Temporary credentials and when they end (Unix seconds).
type Session = (Credentials, i64);

/// Call STS. The base credential is dropped when this returns.
fn issue(call: StsCall) -> Result<Session, Failure> {
    let StsCall {
        base,
        region,
        role_arn,
        external_id,
        session_name,
        policy,
        duration_secs,
        endpoint,
    } = call;
    let (tmp, expiry) = assume_role(
        &base,
        &region,
        &role_arn,
        external_id.as_deref(),
        &session_name,
        Some(&policy),
        duration_secs,
        endpoint.as_deref(),
    )
    // The error text carries AWS's code and message, which may echo request details: it is
    // classified and dropped, never logged or returned.
    .map_err(|e| {
        // Read from its start: AWS's message can repeat any text.
        if e.starts_with("AssumeRole failed: HTTP 403 ") {
            KEY_REFUSED
        } else if e.starts_with("AssumeRole: request failed") {
            STS_UNREACHABLE
        } else {
            STS_ERROR
        }
    })?;
    if leaks_base(&credential_process(&tmp, expiry)?, &base) {
        return Err(REDACTION_FAILED);
    }
    Ok((tmp, expiry))
}

/// The answer's body for credentials that end at `expiry` (Unix seconds).
fn credential_process(tmp: &Credentials, expiry: i64) -> Result<Zeroizing<Vec<u8>>, Failure> {
    let token = tmp.session_token.as_ref().ok_or(STS_ERROR)?;
    let expiration = OffsetDateTime::from_unix_timestamp(expiry)
        .ok()
        .and_then(|t| {
            t.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .ok_or(STS_ERROR)?;
    Ok(Zeroizing::new(
        serde_json::to_vec(&CredentialProcess {
            version: 1,
            access_key_id: &tmp.access_key_id,
            secret_access_key: &tmp.secret_access_key,
            session_token: token,
            expiration,
        })
        .map_err(|_| STS_ERROR)?,
    ))
}

/// What the customer's CloudTrail shows for `agent_id`.
pub(crate) fn session_name(agent_id: Uuid) -> String {
    format!("locksmith-{}", agent_id.simple())
}

/// Assume the binding's role for a call that passed every check. Only here is a base credential decrypted, or the
/// gateway's own identity used.
pub(crate) async fn assume(
    relay: &Relay,
    binding: &AwsBinding,
    session_name: String,
    policy: String,
    duration_secs: u32,
) -> Result<Session, Failure> {
    match binding.sign_in {
        AwsSignIn::Key => issue_with_key(relay, binding, session_name, policy, duration_secs).await,
        AwsSignIn::Role => {
            let identity = relay.aws().identity.as_ref();
            issue_with_role(identity, binding, session_name, policy, duration_secs).await
        }
    }
}

/// The credentials of a call that passed every check, made with the gateway's own identity.
async fn issue_with_role(
    identity: Option<&Identity>,
    binding: &AwsBinding,
    session_name: String,
    policy: String,
    duration_secs: u32,
) -> Result<Session, Failure> {
    let Identity { trust, http } = identity.ok_or(NO_IDENTITY)?;
    let call = crate::aws_role::Assume {
        role_arn: binding.role_arn.clone(),
        region: binding.region.clone(),
        // Checked when the binding was read; a role is never assumed without one.
        external_id: binding.external_id.clone().ok_or(ROLE_REFUSED)?,
        session_name,
        policy: Some(policy),
        duration_secs,
    };
    crate::aws_role::assume_role(trust, http, call)
        .await
        .map_err(|slug| match slug {
            "not_configured" => NO_IDENTITY,
            "transient" => STS_UNREACHABLE,
            _ => ROLE_REFUSED,
        })
}

/// The credentials of a call that passed every check, made with the binding's stored access key.
async fn issue_with_key(
    relay: &Relay,
    binding: &AwsBinding,
    session_name: String,
    policy: String,
    duration_secs: u32,
) -> Result<Session, Failure> {
    let unavailable = |outcome| failure(outcome, StatusCode::BAD_GATEWAY, "secret_unavailable");
    let value = relay
        .decryptor()
        .decrypt(binding.secret_id, binding.version)
        .await
        .map_err(|e| match e {
            DecryptError::Material(MaterialError::NotFound) => unavailable(Outcome::MaterialError),
            _ => unavailable(Outcome::DecryptFailed),
        })?;
    let base = parse_base(value.expose()).ok_or(SECRET_UNUSABLE)?;
    drop(value);
    let sts = StsCall {
        base,
        region: binding.region.clone(),
        role_arn: binding.role_arn.clone(),
        external_id: binding.external_id.clone(),
        session_name,
        policy,
        duration_secs,
        endpoint: relay.aws().sts_endpoint.clone(),
    };
    tokio::task::spawn_blocking(move || issue(sts))
        .await
        .map_err(|_| {
            failure(
                Outcome::UpstreamError,
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
            )
        })?
}

/// The bindings a request can mean, before the agent's grants are looked at.
fn named<'a>(bindings: &'a [AwsBinding], req: &CredentialsRequest) -> Vec<&'a AwsBinding> {
    bindings
        .iter()
        .filter(|b| req.secret_id.is_none_or(|s| s == b.secret_id))
        .filter(|b| req.role_arn.as_deref().is_none_or(|r| r == b.role_arn))
        .collect()
}

/// Pick the binding: by `secret_id` and/or `role_arn` when given, else the one AWS binding (or
/// the one the agent holds a delegate grant for). `Err` is the refusal.
fn select<'a>(
    named: &[&'a AwsBinding],
    grants: &[Grant],
    now: OffsetDateTime,
) -> Result<&'a AwsBinding, Failure> {
    match named {
        [] => Err(failure(Outcome::Denied, StatusCode::FORBIDDEN, "not_bound")),
        [one] => Ok(one),
        many => {
            let granted: Vec<&&'a AwsBinding> = many
                .iter()
                .filter(|b| delegate_grant(grants, b.secret_id, now).is_some())
                .collect();
            match granted.as_slice() {
                [one] => Ok(one),
                [] => Err(failure(Outcome::NoGrant, StatusCode::FORBIDDEN, "no_grant")),
                _ => Err(failure(
                    Outcome::Denied,
                    StatusCode::BAD_REQUEST,
                    "binding_ambiguous",
                )),
            }
        }
    }
}

fn event(
    kind: CloudEventKind,
    agent: &AgentIdentity,
    binding: &AwsBinding,
    duration: Option<u32>,
) -> CloudEvent {
    CloudEvent {
        kind,
        agent_id: agent.agent_id,
        session: agent.session,
        secret_id: binding.secret_id,
        cloud: Cloud::Aws {
            region: binding.region.clone(),
        },
        duration_secs: duration,
        approval_id: None,
    }
}

/// Most lines of what credentials may do in a preview (the control plane's limit).
const MAX_ALLOWS: usize = 20;

/// What credentials held for a person's approval are asked with.
fn held_credentials(
    agent: &AgentIdentity,
    binding: &AwsBinding,
    scope: &AwsGrantScope,
    policy: &str,
    duration: u32,
) -> HeldAction {
    let secs = duration.to_string();
    let parts = [&binding.role_arn, &binding.region, policy, &secs].map(|p: &str| p.as_bytes());
    let sha256 = crate::approvals::digest(b"locksmith.aws-credentials.v1", parts);
    let on = scope.resources.iter().map(|r| format!("on {r}"));
    let mut allows: Vec<String> = (scope.actions.iter().cloned().chain(on))
        .map(|line| crate::approvals::shown_name(&line))
        .collect();
    if allows.len() > MAX_ALLOWS {
        let more = allows.len() - (MAX_ALLOWS - 1);
        allows.truncate(MAX_ALLOWS - 1);
        allows.push(format!("and {more} more"));
    }
    HeldAction {
        agent_id: agent.agent_id,
        session: agent.session,
        secret_id: binding.secret_id,
        rule_sha256: crate::approvals::limit_sha256("cloud", Effect::Approve),
        payload_sha256: sha256.clone(),
        // The same role, policy and lifetime again, where the control plane lets an approval last.
        target_sha256: Some(sha256),
        preview: serde_json::json!({
            "method": "ASSUME",
            "host": "sts.amazonaws.com",
            "path": format!("/{}", binding.role_arn),
            "action": {
                "kind": "cloud_credentials",
                "provider": "aws",
                "role": binding.role_arn,
                "region": binding.region,
                "duration_secs": duration,
                "allows": allows,
            },
        }),
    }
}

/// One admitted-binding call: records refusals and the issue.
struct Call<'a> {
    relay: &'a Relay,
    agent: AgentIdentity,
    binding: &'a AwsBinding,
    duration: Option<u32>,
    /// The approval that let held credentials through.
    approval_id: Option<String>,
    request_id: &'a str,
}

impl Call<'_> {
    /// Record `f` as `aws.credentials.denied` (one try: the call is refused either way) and
    /// answer with its slug.
    async fn refuse(&self, f: Failure) -> Response {
        tracing::info!(
            agent_id = %self.agent.agent_id,
            aws.role_arn = %self.binding.role_arn,
            aws.region = %self.binding.region,
            outcome = f.outcome.as_str(),
            reason = f.slug,
            "aws credentials refused"
        );
        let ev = event(
            CloudEventKind::Denied(f.outcome),
            &self.agent,
            self.binding,
            self.duration,
        );
        if let Err(e) = self.relay.audit().append_cloud(ev).await {
            tracing::error!(agent_id = %self.agent.agent_id, error.message = %e, "aws denied event not appended");
        }
        error(f.status, f.slug, self.request_id)
    }

    /// Record the issue, retried like a relay outcome. `false` when the ledger did not take it.
    async fn record_issued(&self) -> bool {
        let mut ev = event(
            CloudEventKind::Issued,
            &self.agent,
            self.binding,
            self.duration,
        );
        ev.approval_id = self.approval_id.clone();
        record_issued(self.relay, ev).await
    }
}

/// Append an issue, retried like a relay outcome. `false` when the ledger did not take it: the credentials are withheld.
pub(crate) async fn record_issued(relay: &Relay, ev: CloudEvent) -> bool {
    let opts = relay.options();
    let mut wait = opts.outcome_retry_backoff;
    for try_no in 0..=opts.outcome_retries {
        match relay.audit().append_cloud(ev.clone()).await {
            Ok(_) => return true,
            Err(AuditError::Rejected) => break,
            Err(AuditError::Unavailable) => {
                if try_no < opts.outcome_retries {
                    tokio::time::sleep(wait).await;
                    wait = wait.saturating_mul(2);
                }
            }
        }
    }
    tracing::error!(agent_id = %ev.agent_id, "cloud credentials issue not appended; credentials withheld");
    false
}

/// The handler. See the module docs for the order of checks.
pub async fn handle(relay: Arc<Relay>, headers: HeaderMap, body: Bytes) -> Response {
    let request_id = Uuid::new_v4().to_string();
    let agent = match relay.auth().authenticate(&headers).await {
        Ok(a) => a,
        Err(e) => {
            tracing::info!(reason = e.as_str(), "aws: agent token refused");
            return crate::relay::auth_refused(e, &request_id);
        }
    };
    let req: CredentialsRequest = if body.iter().all(u8::is_ascii_whitespace) {
        CredentialsRequest::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(r) => r,
            Err(_) => return error(StatusCode::BAD_REQUEST, "invalid_request", &request_id),
        }
    };
    if req.duration_secs.is_some_and(|d| d < MIN_DURATION_SECS) {
        return error(StatusCode::BAD_REQUEST, "duration_too_short", &request_id);
    }
    let named = named(&relay.bindings().aws_bindings, &req);
    let keys = key_names(named.iter().map(|b| b.secret_id));
    let grants = match relay.grants().grants_on(agent.agent_id, keys).await {
        Ok(g) => g,
        Err(e) => {
            tracing::warn!(reason = e.as_str(), "aws: agent grants could not be read");
            return error(StatusCode::BAD_GATEWAY, "grants_unavailable", &request_id);
        }
    };
    let now = OffsetDateTime::now_utc();
    let binding = match select(&named, &grants, now) {
        Ok(b) => b,
        Err(f) => {
            // No single binding to name in the ledger: logs only.
            tracing::info!(agent_id = %agent.agent_id, reason = f.slug, "aws credentials refused");
            return error(f.status, f.slug, &request_id);
        }
    };
    relay
        .auth()
        .touch(&agent, "aws", binding.secret_id.to_string());
    let mut call = Call {
        relay: &relay,
        agent,
        binding,
        duration: None,
        approval_id: None,
        request_id: &request_id,
    };
    // Off by default (H1-2): the binding must opt in.
    if !binding.vend {
        return call
            .refuse(failure(
                Outcome::Denied,
                StatusCode::FORBIDDEN,
                "vend_disabled",
            ))
            .await;
    }
    let Some(grant) = delegate_grant(&grants, binding.secret_id, now) else {
        return call
            .refuse(failure(Outcome::NoGrant, StatusCode::FORBIDDEN, "no_grant"))
            .await;
    };
    let access = crate::grants::cloud_access(&grants, binding.secret_id, now);
    if access.is_none_or(|a| a == Effect::Deny) {
        return call
            .refuse(failure(
                Outcome::Denied,
                StatusCode::FORBIDDEN,
                "limit_denied",
            ))
            .await;
    }
    let scope = grant.scope.clone().unwrap_or_default();
    // Credentials never outlast the access. AWS makes none for less than 15 minutes.
    let left = crate::grants::seconds_left(grant.expires_at, now);
    drop(grants);
    let asked = clamp_duration(binding, &scope, req.duration_secs);
    if left.is_some_and(|l| l < MIN_DURATION_SECS) {
        return call
            .refuse(failure(
                Outcome::Denied,
                StatusCode::FORBIDDEN,
                "access_ends_soon",
            ))
            .await;
    }
    let duration = asked.min(left.unwrap_or(u32::MAX));
    call.duration = Some(duration);
    let policy = match render_session_policy(binding, &scope) {
        Ok(p) => p,
        Err(e) => return call.refuse(policy_failure(e)).await,
    };
    // Held for a person: the approval covers this role, policy and lifetime (as asked, not as cut to what is left of the
    // access, which is less each time). A one-time one is given back unless the credentials are issued.
    let mut pass = PassGuard::none();
    if access == Some(Effect::Approve) {
        let action = held_credentials(&agent, binding, &scope, &policy, asked);
        match crate::approvals::ask(&relay, action).await {
            Ok((id, guard)) => {
                call.approval_id = id;
                pass = guard;
            }
            Err(refused) => {
                call.refuse(failure(Outcome::Denied, refused.status(), refused.slug))
                    .await;
                return error_held(&refused, &request_id);
            }
        }
    }

    let made = assume(
        &relay,
        binding,
        session_name(agent.agent_id),
        policy,
        duration,
    )
    .await
    .and_then(|(tmp, expiry)| credential_process(&tmp, expiry));
    let body = match made {
        Ok(body) => {
            pass.used();
            body
        }
        Err(f) => return call.refuse(f).await,
    };
    // The ledger takes the issue before the agent sees the credentials (fail closed).
    if !call.record_issued().await {
        return error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "audit_failed",
            &request_id,
        );
    }
    tracing::info!(
        agent_id = %agent.agent_id,
        aws.role_arn = %binding.role_arn,
        aws.region = %binding.region,
        aws.duration_secs = duration,
        "aws credentials issued"
    );
    let mut r = (StatusCode::OK, Bytes::from(body.to_vec())).into_response();
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(v) = HeaderValue::from_str(&request_id) {
        h.insert("x-request-id", v);
    }
    r
}

/// Axum entry point: `503` until the gateway is configured.
pub async fn route(
    State(state): State<crate::app::AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match state.relay() {
        Some(relay) => handle(relay, headers, body).await,
        None => error(
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            &Uuid::new_v4().to_string(),
        ),
    }
}

#[cfg(test)]
#[path = "aws_tests.rs"]
mod tests;
