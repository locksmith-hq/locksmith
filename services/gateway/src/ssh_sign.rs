//! `POST /v1/ssh/sign`: one login to an SSH server, signed with a key the agent never holds, and `GET /v1/ssh/servers`,
//! which servers the agent may log in to (roadmap `ssh-for-agents.md`).
//!
//! The agent's own `ssh` connects to the server. `smith` stands as its SSH agent and sends here what `ssh` says of the
//! connection: the server's host key, the session, the server's signature over it, and the login to sign. A signature
//! is made only for a login on that session, as the saved user, to the server that holds the saved host key
//! ([`ls_ssh::login::check`]), so it is worth nothing on any other connection.
//!
//! The order of checks: agent token, request shape, binding, relay grant and limits, the login itself, approval,
//! decrypt. The ledger takes the login before the agent gets the signature. What runs in the session is not seen here.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::{Json, http::header::CACHE_CONTROL};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ls_agent_token::limits::Effect;
use ls_ssh::login::{Allowed, Asked, Checked, Refusal, check};
use ls_ssh::{PrivateKey, PublicKey};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::approvals::HeldAction;
use crate::audit::{AuditError, EventKind, Outcome, RelayEvent};
use crate::auth::AgentIdentity;
use crate::aws::{Failure, failure};
use crate::decrypt::{DecryptError, MaterialError};
use crate::grants::{database_access, key_names};
use crate::relay::{Relay, error, error_held};

/// Largest request: a login is a few hundred bytes, an RSA host key and signature about 2 KB.
pub const MAX_BODY: usize = 16 * 1024;

/// One server and one user on it (`[[ssh_binding]]`). Both keys are public; `secret_id` is the private one.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshBinding {
    pub secret_id: Uuid,
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    pub user: String,
    pub host_key: SavedKey,
    /// The public half of the private key.
    pub public_key: SavedKey,
    #[serde(default = "default_version")]
    pub version: u32,
}

fn default_port() -> u16 {
    22
}

fn default_version() -> u32 {
    1
}

/// A public key of a binding, as `ssh-ed25519 AAAA…`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct SavedKey(pub PublicKey);

impl TryFrom<String> for SavedKey {
    type Error = ls_ssh::Malformed;

    fn try_from(line: String) -> Result<Self, Self::Error> {
        PublicKey::parse(&line).map(Self)
    }
}

impl SshBinding {
    /// The first field that breaks a rule. The host and the user end up as arguments of `ssh`.
    pub fn validate(&self) -> Result<(), &'static str> {
        let word = |s: &str| {
            !s.is_empty()
                && !s.starts_with('-')
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'@'))
        };
        if self.host.len() > 253 || !word(&self.host) {
            return Err("ssh_binding.host");
        }
        if self.port == 0 {
            return Err("ssh_binding.port");
        }
        if self.user.len() > 64 || !word(&self.user) {
            return Err("ssh_binding.user");
        }
        if self.public_key.0.kind() != "ssh-ed25519" {
            return Err("ssh_binding.public_key");
        }
        if self.version == 0 {
            return Err("ssh_binding.version");
        }
        Ok(())
    }

    /// Where the key signs in, as an agent reads it in its grants.
    pub(crate) fn origin(&self) -> String {
        format!("ssh://{}@{}:{}", self.user, self.host, self.port)
    }
}

/// What `smith` sends. Every field but the id is base64 of the bytes `ssh` gave it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignRequest {
    secret_id: Uuid,
    /// The key of the server `ssh` reached.
    host_key: String,
    session_id: String,
    /// The server's signature over the session.
    host_signature: String,
    /// The login `ssh` asks to have signed.
    data: String,
}

#[derive(Serialize)]
struct SignAnswer {
    signature: String,
}

/// The servers an agent may log in to.
#[derive(Debug, Serialize)]
pub struct ServerList {
    pub servers: Vec<ServerView>,
}

/// One server. Nothing in it is secret.
#[derive(Debug, Serialize)]
pub struct ServerView {
    pub secret_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_id: Option<String>,
    /// The key's name.
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    pub host: String,
    pub port: u16,
    pub user: String,
    pub host_key: String,
    pub public_key: String,
}

const fn denied(slug: &'static str) -> Failure {
    failure(Outcome::Denied, StatusCode::FORBIDDEN, slug)
}

const fn unusable(outcome: Outcome) -> Failure {
    failure(outcome, StatusCode::BAD_GATEWAY, "ssh_key_unusable")
}

const NO_GRANT: Failure = failure(Outcome::NoGrant, StatusCode::FORBIDDEN, "no_grant");

fn refused(why: Refusal) -> Failure {
    denied(match why {
        Refusal::HostKeyMismatch | Refusal::HostNotProven => "host_key_mismatch",
        Refusal::UserNotAllowed => "user_not_allowed",
        Refusal::NotALogin | Refusal::Forwarding | Refusal::KeyMismatch => "not_a_login",
    })
}

/// What a login held for a person's approval is asked with. A client logs in as often as it needs, so the approval is
/// for the server and its user, and lasts.
fn held(agent: &AgentIdentity, binding: &SshBinding) -> HeldAction {
    let port = binding.port.to_string();
    let parts = [
        binding.host.as_bytes(),
        port.as_bytes(),
        binding.user.as_bytes(),
        binding.host_key.0.blob(),
    ];
    let sha256 = crate::approvals::digest(b"locksmith.ssh.v1", parts);
    HeldAction {
        agent_id: agent.agent_id,
        session: agent.session,
        secret_id: binding.secret_id,
        rule_sha256: crate::approvals::limit_sha256("databases", Effect::Approve),
        payload_sha256: sha256.clone(),
        target_sha256: Some(sha256),
        preview: serde_json::json!({
            "method": "CONNECT",
            "host": binding.host,
            "path": "/",
            "action": { "kind": "ssh", "user": binding.user, "port": binding.port },
        }),
    }
}

/// One call on a binding: records its refusal or its login.
struct Call<'a> {
    relay: &'a Relay,
    agent: AgentIdentity,
    binding: &'a SshBinding,
    request_id: &'a str,
}

impl Call<'_> {
    /// The host is the binding's (configuration), never the agent's word.
    fn event(&self, kind: EventKind) -> RelayEvent {
        RelayEvent {
            kind,
            agent_id: self.agent.agent_id,
            secret_id: self.binding.secret_id,
            version: self.binding.version,
            method: None,
            host: Some(self.binding.host.clone()),
            port: Some(self.binding.port),
            status: None,
            attempt_id: None,
            issued: None,
            session: self.agent.session,
            internal: false,
            refused_by: None,
            approval_id: None,
        }
    }

    /// Record `f` (one try: the login is refused either way) and answer with its slug.
    async fn refuse(&self, f: Failure) -> Response {
        tracing::info!(
            agent_id = %self.agent.agent_id,
            secret_id = %self.binding.secret_id,
            outcome = f.outcome.as_str(),
            reason = f.slug,
            "ssh login refused"
        );
        let mut ev = self.event(EventKind::SshDenied(f.outcome));
        ev.refused_by =
            (f.outcome == Outcome::Denied && f.slug != "approval_unavailable").then_some(f.slug);
        if let Err(e) = self.relay.audit().append(ev).await {
            tracing::error!(agent_id = %self.agent.agent_id, error.message = %e, "ssh denied event not appended");
        }
        error(f.status, f.slug, self.request_id)
    }

    /// Record the login, retried like a relay outcome. `false`: the ledger did not take it, and nothing is answered.
    async fn record(&self, approval_id: Option<String>) -> bool {
        let mut ev = self.event(EventKind::SshSigned);
        ev.approval_id = approval_id;
        let opts = self.relay.options();
        let mut wait = opts.outcome_retry_backoff;
        for try_no in 0..=opts.outcome_retries {
            match self.relay.audit().append(ev.clone()).await {
                Ok(_) => return true,
                Err(AuditError::Rejected) => break,
                Err(AuditError::Unavailable) if try_no < opts.outcome_retries => {
                    tokio::time::sleep(wait).await;
                    wait = wait.saturating_mul(2);
                }
                Err(AuditError::Unavailable) => {}
            }
        }
        tracing::error!(agent_id = %self.agent.agent_id, "ssh login not appended; signature withheld");
        false
    }
}

/// Sign a login that passed every check.
async fn sign(
    relay: &Relay,
    binding: &SshBinding,
    login: &Checked<'_>,
) -> Result<Vec<u8>, Failure> {
    let file = (relay.decryptor())
        .decrypt(binding.secret_id, binding.version)
        .await
        .map_err(|e| match e {
            DecryptError::Material(MaterialError::NotFound) => unusable(Outcome::MaterialError),
            DecryptError::Material(_) => failure(
                Outcome::MaterialError,
                StatusCode::BAD_GATEWAY,
                "material_error",
            ),
            DecryptError::Unwrap(_) | DecryptError::Open => failure(
                Outcome::DecryptFailed,
                StatusCode::BAD_GATEWAY,
                "decrypt_failed",
            ),
        })?;
    // No usable key in it, or another key than the binding's: replaced without its public half, for one.
    PrivateKey::from_openssh(file.expose())
        .ok()
        .and_then(|key| login.sign(&key))
        .ok_or(unusable(Outcome::InjectFailed))
}

/// The handler. See the module docs for the order of checks.
pub async fn handle(relay: Arc<Relay>, headers: HeaderMap, body: Bytes) -> Response {
    let request_id = Uuid::new_v4().to_string();
    let agent = match relay.auth().authenticate(&headers).await {
        Ok(a) => a,
        Err(e) => {
            tracing::info!(reason = e.as_str(), "ssh: agent token refused");
            return crate::relay::auth_refused(e, &request_id);
        }
    };
    let decoded = serde_json::from_slice::<SignRequest>(&body)
        .ok()
        .and_then(|r| {
            let bytes = |s: &str| B64.decode(s).ok();
            Some((
                r.secret_id,
                bytes(&r.host_key)?,
                bytes(&r.session_id)?,
                bytes(&r.host_signature)?,
                bytes(&r.data)?,
            ))
        });
    let Some((secret_id, host_key, session_id, signature, data)) = decoded else {
        return error(StatusCode::BAD_REQUEST, "invalid_request", &request_id);
    };
    let Some(binding) = relay.bindings().ssh_for_secret(secret_id) else {
        // No binding, so nothing for the ledger to name: logs only.
        tracing::info!(agent_id = %agent.agent_id, reason = "not_bound", "ssh login refused");
        return error(StatusCode::FORBIDDEN, "not_bound", &request_id);
    };
    let call = Call {
        relay: &relay,
        agent,
        binding,
        request_id: &request_id,
    };
    let grants = match (relay.grants())
        .grants_on(agent.agent_id, key_names([secret_id]))
        .await
    {
        Ok(g) => g,
        Err(e) => {
            tracing::warn!(reason = e.as_str(), "ssh: agent grants could not be read");
            let f = failure(
                Outcome::GrantsUnavailable,
                StatusCode::BAD_GATEWAY,
                "grants_unavailable",
            );
            return call.refuse(f).await;
        }
    };
    relay.auth().touch(&agent, "ssh", secret_id.to_string());
    let access = match database_access(&grants, secret_id, OffsetDateTime::now_utc()) {
        None => return call.refuse(NO_GRANT).await,
        Some(Effect::Deny) => return call.refuse(denied("limit_denied")).await,
        Some(a) => a,
    };
    drop(grants);
    let asked = Asked {
        data: &data,
        host_key: &host_key,
        session_id: &session_id,
        signature: &signature,
        // `smith` answers a forwarded connection itself; here nothing says it is one.
        forwarding: false,
    };
    let allowed = Allowed {
        host_key: &binding.host_key.0,
        user: &binding.user,
        key: &binding.public_key.0,
    };
    let login = match check(&asked, &allowed) {
        Ok(login) => login,
        Err(why) => return call.refuse(refused(why)).await,
    };
    let mut approval_id = None;
    if access == Effect::Approve {
        match crate::approvals::ask(&relay, held(&agent, binding)).await {
            Ok((id, mut pass)) => {
                // It lasts, so there is no one-time pass to give back.
                pass.used();
                approval_id = id;
            }
            Err(refused) => {
                call.refuse(failure(Outcome::Denied, refused.status(), refused.slug))
                    .await;
                return error_held(&refused, &request_id);
            }
        }
    }
    let signature = match sign(&relay, binding, &login).await {
        Ok(s) => s,
        Err(f) => return call.refuse(f).await,
    };
    if !call.record(approval_id).await {
        return error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "audit_failed",
            &request_id,
        );
    }
    tracing::info!(agent_id = %agent.agent_id, secret_id = %secret_id, "ssh login signed");
    answer(
        &SignAnswer {
            signature: B64.encode(signature),
        },
        &request_id,
    )
}

fn answer(body: &impl Serialize, request_id: &str) -> Response {
    let mut r = Json(body).into_response();
    let h = r.headers_mut();
    h.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(v) = HeaderValue::from_str(request_id) {
        h.insert(header::HeaderName::from_static("x-request-id"), v);
    }
    r
}

/// The servers the agent has an unexpired relay grant for, and whose limits do not refuse it.
async fn list(relay: &Relay, headers: &HeaderMap, request_id: &str) -> Response {
    let agent = match relay.auth().authenticate(headers).await {
        Ok(a) => a,
        Err(e) => {
            tracing::info!(reason = e.as_str(), "agent token refused");
            return crate::relay::auth_refused(e, request_id);
        }
    };
    let bindings = &relay.bindings().ssh_bindings;
    let keys = key_names(bindings.iter().map(|b| b.secret_id));
    let grants = if keys.is_empty() {
        Vec::new()
    } else {
        match relay.grants().grants_on(agent.agent_id, keys).await {
            Ok(g) => g,
            Err(e) => {
                tracing::warn!(reason = e.as_str(), "ssh: agent grants could not be read");
                return error(StatusCode::BAD_GATEWAY, "grants_unavailable", request_id);
            }
        }
    };
    let now = OffsetDateTime::now_utc();
    let servers = (bindings.iter())
        .filter(|b| database_access(&grants, b.secret_id, now).is_some_and(|a| a != Effect::Deny))
        .filter_map(|b| {
            let g = grants.iter().find(|g| g.secret_id == b.secret_id)?;
            Some(ServerView {
                secret_id: b.secret_id,
                public_id: g.secret_public_id.clone(),
                name: g.secret_name.clone(),
                project: g.project_name.clone(),
                environment: g.environment_name.clone(),
                host: b.host.clone(),
                port: b.port,
                user: b.user.clone(),
                host_key: b.host_key.0.to_string(),
                public_key: b.public_key.0.to_string(),
            })
        })
        .collect();
    answer(&ServerList { servers }, request_id)
}

fn unconfigured() -> Response {
    error(
        StatusCode::SERVICE_UNAVAILABLE,
        "unavailable",
        &Uuid::new_v4().to_string(),
    )
}

/// Axum entry point: `503` until the gateway is configured.
pub async fn route(
    State(state): State<crate::app::AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match state.relay() {
        Some(relay) => handle(relay, headers, body).await,
        None => unconfigured(),
    }
}

/// `GET /v1/ssh/servers`.
pub async fn servers(State(state): State<crate::app::AppState>, headers: HeaderMap) -> Response {
    match state.relay() {
        Some(relay) => list(&relay, &headers, &Uuid::new_v4().to_string()).await,
        None => unconfigured(),
    }
}
