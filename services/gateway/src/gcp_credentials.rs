//! `POST /v1/gcp/credentials`: a short-lived Google Cloud access token for an agent to hold, for the tools that cannot
//! send their calls through `/v1/relay` (roadmap `keyless-cloud-access.md`, slice K4).
//!
//! The checks are those of [`crate::aws`], in the same order and all before any sign-in: agent token, request shape,
//! grants read, binding, the binding's `vend` opt-in, an unexpired `delegate` grant, limits and approval. The ledger
//! takes the issue before the agent sees the token.
//!
//! Google cannot narrow a token to what a grant allows, so two things differ from AWS. The binding must name a service
//! account, whose own roles are then the most the token can do. And the grant must allow every action on every resource:
//! one that names less is refused, because the token would do more than it says.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use ls_agent_token::limits::Effect;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::approvals::{HeldAction, PassGuard};
use crate::audit::{Cloud, CloudEvent, CloudEventKind, Outcome};
use crate::auth::AgentIdentity;
use crate::aws::{Failure, failure, record_issued};
use crate::aws_policy::{
    AwsGrantScope, DEFAULT_DURATION_SECS, MAX_DURATION_SECS, MIN_DURATION_SECS,
};
use crate::gcp_calls::GcpBinding;
use crate::grants::{Grant, MODE_DELEGATE, key_names};
use crate::relay::{Relay, error, error_held};

/// The agent's request. Unknown fields are ignored.
#[derive(Deserialize, Default)]
struct TokenRequest {
    /// The binding's cloud role.
    #[serde(default)]
    secret_id: Option<Uuid>,
    /// Requested lifetime; default 900 s, clamped to the grant, below 900 is a `400`.
    #[serde(default)]
    duration_secs: Option<u32>,
}

#[derive(Serialize)]
struct TokenAnswer<'a> {
    access_token: &'a str,
    token_type: &'static str,
    expires_in: i64,
    expires_at: String,
    service_account: &'a str,
}

const fn denied(slug: &'static str) -> Failure {
    failure(Outcome::Denied, StatusCode::FORBIDDEN, slug)
}

/// Whether a grant allows all a service account can do, the only thing a Google token can be held to.
fn allows_everything(scope: &AwsGrantScope) -> bool {
    let all = |of: &[String]| of.iter().any(|v| v == "*");
    all(&scope.actions) && all(&scope.resources)
}

/// The grant's cap holds also below the shortest lifetime an agent can ask for: Google, unlike AWS, has no minimum.
fn lifetime(scope: &AwsGrantScope, requested: Option<u32>) -> u32 {
    let cap = scope.max_duration_secs.unwrap_or(MAX_DURATION_SECS);
    requested
        .unwrap_or(DEFAULT_DURATION_SECS)
        .min(cap)
        .min(MAX_DURATION_SECS)
}

/// The agent's active delegate grants on `secret_id`.
fn delegated(grants: &[Grant], secret_id: Uuid, now: OffsetDateTime) -> Vec<&Grant> {
    grants
        .iter()
        .filter(|g| g.secret_id == secret_id && g.mode == MODE_DELEGATE && g.active_at(now))
        .collect()
}

/// The one binding a request means: the only one, or the only one the agent has a delegate grant for.
fn select<'a>(
    named: &[&'a GcpBinding],
    grants: &[Grant],
    now: OffsetDateTime,
) -> Result<&'a GcpBinding, Failure> {
    if let [one] = named {
        return Ok(one);
    }
    if named.is_empty() {
        return Err(denied("not_bound"));
    }
    let mut granted = named
        .iter()
        .filter(|b| !delegated(grants, b.secret_id, now).is_empty());
    match (granted.next(), granted.next()) {
        (Some(one), None) => Ok(one),
        (None, _) => Err(failure(Outcome::NoGrant, StatusCode::FORBIDDEN, "no_grant")),
        _ => Err(failure(
            Outcome::Denied,
            StatusCode::BAD_REQUEST,
            "binding_ambiguous",
        )),
    }
}

/// What a token held for a person's approval is asked with.
fn held(agent: &AgentIdentity, binding: &GcpBinding, account: &str, duration: u32) -> HeldAction {
    let secs = duration.to_string();
    let parts = [binding.provider.as_str(), account, &secs].map(str::as_bytes);
    let sha256 = crate::approvals::digest(b"locksmith.gcp-credentials.v1", parts);
    HeldAction {
        agent_id: agent.agent_id,
        session: agent.session,
        secret_id: binding.secret_id,
        rule_sha256: crate::approvals::limit_sha256("cloud", Effect::Approve),
        payload_sha256: sha256.clone(),
        // The same account and lifetime again, where the control plane lets an approval last.
        target_sha256: Some(sha256),
        preview: serde_json::json!({
            "method": "ASSUME",
            "host": "iamcredentials.googleapis.com",
            "path": format!("/{account}"),
            "action": {
                "kind": "cloud_credentials",
                "provider": "gcp",
                "role": account,
                "duration_secs": duration,
                "allows": ["Everything this service account can do"],
            },
        }),
    }
}

/// One admitted-binding call: records refusals and the issue.
struct Call<'a> {
    relay: &'a Relay,
    agent: AgentIdentity,
    binding: &'a GcpBinding,
    duration: Option<u32>,
    approval_id: Option<String>,
    request_id: &'a str,
}

impl Call<'_> {
    fn event(&self, kind: CloudEventKind) -> CloudEvent {
        CloudEvent {
            kind,
            agent_id: self.agent.agent_id,
            session: self.agent.session,
            secret_id: self.binding.secret_id,
            cloud: Cloud::Gcp,
            duration_secs: self.duration,
            approval_id: self.approval_id.clone(),
        }
    }

    /// Record `f` (one try: the call is refused either way) and answer with its slug.
    async fn refuse(&self, f: Failure) -> Response {
        tracing::info!(
            agent_id = %self.agent.agent_id,
            secret_id = %self.binding.secret_id,
            outcome = f.outcome.as_str(),
            reason = f.slug,
            "google cloud credentials refused"
        );
        let mut ev = self.event(CloudEventKind::Denied(f.outcome));
        ev.approval_id = None;
        if let Err(e) = self.relay.audit().append_cloud(ev).await {
            tracing::error!(agent_id = %self.agent.agent_id, error.message = %e, "google cloud denied event not appended");
        }
        error(f.status, f.slug, self.request_id)
    }
}

/// The token of a call that passed every check, as the answer's body.
async fn issue(
    relay: &Relay,
    binding: &GcpBinding,
    account: &str,
    duration: u32,
) -> Result<Zeroizing<Vec<u8>>, Failure> {
    let failed = |outcome, slug| failure(outcome, StatusCode::BAD_GATEWAY, slug);
    let refused = || failed(Outcome::UpstreamError, "gcp_refused");
    let access = relay
        .gcp()
        .ok_or_else(|| failed(Outcome::InjectFailed, "gcp_identity_missing"))?;
    let (token, ends) = access
        .issue(binding, duration)
        .await
        .map_err(|reason| match reason {
            "transient" | "rate_limited" => failed(Outcome::UpstreamUnreachable, "gcp_unreachable"),
            _ => refused(),
        })?;
    let expires_at = OffsetDateTime::from_unix_timestamp(ends)
        .ok()
        .and_then(|t| {
            t.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .ok_or_else(refused)?;
    let answer = TokenAnswer {
        access_token: &token,
        token_type: "Bearer",
        expires_in: ends - OffsetDateTime::now_utc().unix_timestamp(),
        expires_at,
        service_account: account,
    };
    Ok(Zeroizing::new(
        serde_json::to_vec(&answer).map_err(|_| refused())?,
    ))
}

/// The handler. See the module docs for the order of checks.
pub async fn handle(relay: Arc<Relay>, headers: HeaderMap, body: Bytes) -> Response {
    let request_id = Uuid::new_v4().to_string();
    let agent = match relay.auth().authenticate(&headers).await {
        Ok(a) => a,
        Err(e) => {
            tracing::info!(reason = e.as_str(), "gcp: agent token refused");
            return crate::relay::auth_refused(e, &request_id);
        }
    };
    let req: TokenRequest = if body.iter().all(u8::is_ascii_whitespace) {
        TokenRequest::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(r) => r,
            Err(_) => return error(StatusCode::BAD_REQUEST, "invalid_request", &request_id),
        }
    };
    if req.duration_secs.is_some_and(|d| d < MIN_DURATION_SECS) {
        return error(StatusCode::BAD_REQUEST, "duration_too_short", &request_id);
    }
    let named: Vec<&GcpBinding> = (relay.bindings().gcp_bindings.iter())
        .filter(|b| req.secret_id.is_none_or(|s| s == b.secret_id))
        .collect();
    let keys = key_names(named.iter().map(|b| b.secret_id));
    let grants = match relay.grants().grants_on(agent.agent_id, keys).await {
        Ok(g) => g,
        Err(e) => {
            tracing::warn!(reason = e.as_str(), "gcp: agent grants could not be read");
            return error(StatusCode::BAD_GATEWAY, "grants_unavailable", &request_id);
        }
    };
    let now = OffsetDateTime::now_utc();
    let binding = match select(&named, &grants, now) {
        Ok(b) => b,
        Err(f) => {
            // No single binding to name in the ledger: logs only.
            tracing::info!(agent_id = %agent.agent_id, reason = f.slug, "google cloud credentials refused");
            return error(f.status, f.slug, &request_id);
        }
    };
    relay
        .auth()
        .touch(&agent, "gcp", binding.secret_id.to_string());
    let mut call = Call {
        relay: &relay,
        agent,
        binding,
        duration: None,
        approval_id: None,
        request_id: &request_id,
    };
    // Off by default. Without a service account neither the lifetime nor what the token can do has a bound.
    let account = match &binding.service_account {
        Some(account) if binding.vend => account.as_str(),
        _ => return call.refuse(denied("vend_disabled")).await,
    };
    let held_grants = delegated(&grants, binding.secret_id, now);
    if held_grants.is_empty() {
        return call
            .refuse(failure(Outcome::NoGrant, StatusCode::FORBIDDEN, "no_grant"))
            .await;
    }
    let access = crate::grants::cloud_access(&grants, binding.secret_id, now);
    if access.is_none_or(|a| a == Effect::Deny) {
        return call.refuse(denied("limit_denied")).await;
    }
    let Some((scope, ends)) = (held_grants.iter())
        .filter_map(|g| Some((g.scope.as_ref()?, g.expires_at)))
        .find(|(s, _)| allows_everything(s))
    else {
        return call.refuse(denied("grant_not_enforceable")).await;
    };
    let asked = lifetime(scope, req.duration_secs);
    // A token never outlasts the access. Google makes one as short as it takes.
    let duration = asked.min(crate::grants::seconds_left(ends, now).map_or(u32::MAX, |l| l.max(1)));
    drop(grants);
    call.duration = Some(duration);
    // Held for a person: the approval covers this account and lifetime (as asked, not as cut to what is left of the
    // access). A one-time one is given back unless the token is issued.
    let mut pass = PassGuard::none();
    if access == Some(Effect::Approve) {
        match crate::approvals::ask(&relay, held(&agent, binding, account, asked)).await {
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
    let body = match issue(&relay, binding, account, duration).await {
        Ok(body) => {
            pass.used();
            body
        }
        Err(f) => return call.refuse(f).await,
    };
    // The ledger takes the issue before the agent sees the token (fail closed).
    if !record_issued(&relay, call.event(CloudEventKind::Issued)).await {
        return error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "audit_failed",
            &request_id,
        );
    }
    tracing::info!(
        agent_id = %agent.agent_id,
        secret_id = %binding.secret_id,
        "google cloud credentials issued"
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
