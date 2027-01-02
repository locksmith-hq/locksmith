//! The relay's answers: what it says when it refuses, and the upstream's answer on its way back.

use super::*;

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
pub(super) struct ErrorBody {
    pub(super) error: &'static str,
    /// For `bad_request`: which check failed, a fixed slug (never a value from the request).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) reason: Option<&'static str>,
    /// For `approval_required` and `approval_denied`: the approval a person decides (`apv_...`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) approval_id: Option<String>,
    /// For `approval_required`: the console page where a person signs in and decides it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) approval_url: Option<String>,
    /// What the refusal means and what to do next, for a person or an agent. Fixed text, plus the origin the key is
    /// bound to for a call to another host; never upstream text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) message: Option<String>,
    pub(super) request_id: String,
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
pub(super) fn error_with(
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

/// How a relay attempt ended, before it is turned into a response.
pub(super) struct Failure {
    pub(super) outcome: Outcome,
    pub(super) status: StatusCode,
    pub(super) slug: &'static str,
    pub(super) upstream_status: Option<u16>,
    /// The approval a held call waits on or was denied by (`apv_...`), for the agent to tell its person.
    pub(super) approval_id: Option<String>,
    /// Said in place of the slug's own sentence.
    pub(super) message: Option<String>,
}

impl Failure {
    pub(super) fn new(outcome: Outcome, status: StatusCode, slug: &'static str) -> Self {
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
    pub(super) fn is_refusal(&self) -> bool {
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
    pub(super) fn refused_by(&self) -> Option<&'static str> {
        (self.outcome == Outcome::Denied && self.slug != Outcome::Denied.as_str())
            .then_some(self.slug)
    }

    pub(super) fn with_approval(mut self, approval_id: Option<String>) -> Self {
        self.approval_id = approval_id;
        self
    }

    pub(super) fn with_message(mut self, message: impl Into<String>) -> Self {
        self.message = Some(message.into());
        self
    }

    pub(super) fn redaction(upstream_status: u16) -> Self {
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
pub(super) fn too_large(limit: usize) -> String {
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

pub(super) fn denied() -> Failure {
    Failure::new(Outcome::Denied, StatusCode::FORBIDDEN, "denied")
}

pub(super) fn unusable() -> Failure {
    Failure::new(
        Outcome::InjectFailed,
        StatusCode::BAD_GATEWAY,
        "secret_unusable",
    )
}

pub(super) fn token_unavailable() -> Failure {
    Failure::new(
        Outcome::InjectFailed,
        StatusCode::BAD_GATEWAY,
        "token_unavailable",
    )
}

pub(super) fn decrypt_failure(e: DecryptError) -> Failure {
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

pub(super) fn upstream_failure(e: &reqwest::Error) -> Failure {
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

/// Short-lived credentials, as JSON that nothing on the way may keep.
pub(crate) fn credentials_answer(json: &[u8], request_id: &str) -> Response {
    let r = (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        Bytes::copy_from_slice(json),
    );
    crate::answer::no_store(r.into_response(), request_id)
}
