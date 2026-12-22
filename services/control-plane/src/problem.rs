//! RFC 9457 problem details (design decision 9). Built in-house: `http-api-problem` 0.60 is
//! RFC 7807-era and adds an axum-core dependency for a 40-line type. Every error response is
//! `application/problem+json` with a stable `type` URI, and never echoes a request body.

use axum::Json;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use utoipa::ToSchema;

use crate::authz::refusals::Refused;
use crate::db::sql;

/// Media type of every error body.
pub const PROBLEM_JSON: &str = "application/problem+json";

/// The kinds of error the API returns. Each has a fixed status, title and `type` URI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Validation,
    Unprocessable,
    Unauthenticated,
    EmailVerificationRequired,
    /// A self-hosted install lets in invited people only, and this one has no open invite.
    NotInvited,
    Forbidden,
    /// The workspace's plan does not include the feature.
    PlanFeature,
    /// The workspace's plan includes no more of what is being created.
    PlanLimit,
    /// A workspace policy refuses it (GP-1): the detail names the policy and who can allow it.
    PolicyDenied,
    /// The workspace is on hold ([`crate::holds`]): the detail is the hold's reason.
    WorkspaceHeld,
    /// The workspace, or the user, asks for a code sent by email and this sign-in has not entered
    /// one yet.
    SecondStepRequired,
    /// The change asks for a code by email entered in the last few minutes (a step-up), and this sign-in has not
    /// entered one that recently.
    StepUpRequired,
    /// The workspace does not accept the way this user signed in (Google, GitHub, password).
    SignInMethodNotAllowed,
    /// The request names no workspace and the user belongs to none (decision WA-2): they create one first.
    NoWorkspace,
    NotFound,
    Conflict,
    PayloadTooLarge,
    UnsupportedMediaType,
    TooManyRequests,
    Unavailable,
    Internal,
    NotImplemented,
}

impl Kind {
    pub fn status(self) -> StatusCode {
        match self {
            Kind::Validation => StatusCode::BAD_REQUEST,
            Kind::Unprocessable => StatusCode::UNPROCESSABLE_ENTITY,
            Kind::Unauthenticated => StatusCode::UNAUTHORIZED,
            Kind::EmailVerificationRequired
            | Kind::NotInvited
            | Kind::Forbidden
            | Kind::PlanFeature
            | Kind::PlanLimit
            | Kind::PolicyDenied
            | Kind::SecondStepRequired
            | Kind::StepUpRequired
            | Kind::SignInMethodNotAllowed => StatusCode::FORBIDDEN,
            Kind::WorkspaceHeld => StatusCode::LOCKED,
            Kind::NotFound => StatusCode::NOT_FOUND,
            Kind::Conflict | Kind::NoWorkspace => StatusCode::CONFLICT,
            Kind::PayloadTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Kind::UnsupportedMediaType => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Kind::TooManyRequests => StatusCode::TOO_MANY_REQUESTS,
            Kind::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
            Kind::Internal => StatusCode::INTERNAL_SERVER_ERROR,
            Kind::NotImplemented => StatusCode::NOT_IMPLEMENTED,
        }
    }

    /// Stable identifier of the kind; the last segment of the `type` URI.
    pub fn slug(self) -> &'static str {
        match self {
            Kind::Validation => "validation",
            Kind::Unprocessable => "unprocessable",
            Kind::Unauthenticated => "unauthenticated",
            Kind::EmailVerificationRequired => "email-verification-required",
            Kind::NotInvited => "not-invited",
            Kind::Forbidden => "forbidden",
            Kind::PlanFeature => "plan-feature",
            Kind::PlanLimit => "plan-limit",
            Kind::PolicyDenied => "policy-denied",
            Kind::WorkspaceHeld => "workspace-held",
            Kind::SecondStepRequired => "second-step-required",
            Kind::StepUpRequired => "step-up-required",
            Kind::SignInMethodNotAllowed => "sign-in-method-not-allowed",
            Kind::NoWorkspace => "no-workspace",
            Kind::NotFound => "not-found",
            Kind::Conflict => "conflict",
            Kind::PayloadTooLarge => "payload-too-large",
            Kind::UnsupportedMediaType => "unsupported-media-type",
            Kind::TooManyRequests => "too-many-requests",
            Kind::Unavailable => "unavailable",
            Kind::Internal => "internal",
            Kind::NotImplemented => "not-implemented",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Kind::Validation => "Invalid request",
            Kind::Unprocessable => "Request refused",
            Kind::Unauthenticated => "Authentication required",
            Kind::EmailVerificationRequired => "Email verification required",
            Kind::NotInvited => "Invite required",
            Kind::Forbidden => "Forbidden",
            Kind::PlanFeature => "Not included in this plan",
            Kind::PlanLimit => "Plan limit reached",
            Kind::PolicyDenied => "Refused by a workspace policy",
            Kind::WorkspaceHeld => "Workspace activity paused",
            Kind::SecondStepRequired => "Two-factor authentication required",
            Kind::StepUpRequired => "Recent two-factor authentication required",
            Kind::SignInMethodNotAllowed => "Sign-in method not allowed",
            Kind::NoWorkspace => "No workspace",
            Kind::NotFound => "Resource not found",
            Kind::Conflict => "Conflict",
            Kind::PayloadTooLarge => "Request body too large",
            Kind::UnsupportedMediaType => "Unsupported media type",
            Kind::TooManyRequests => "Too many requests",
            Kind::Unavailable => "Service unavailable",
            Kind::Internal => "Internal error",
            Kind::NotImplemented => "Not implemented",
        }
    }

    /// The `type` URI. A URN, so it is stable and needs no hosted documentation page.
    pub fn type_uri(self) -> String {
        format!("urn:locksmith:problem:{}", self.slug())
    }
}

/// The JSON body of an error response.
#[derive(Debug, Serialize, ToSchema)]
pub struct Problem {
    #[serde(rename = "type")]
    pub type_uri: String,
    pub title: &'static str,
    pub status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// An API error: a [`Kind`] plus an optional human-readable detail that never contains request
/// data other than a field name.
#[derive(Debug)]
pub struct ApiError {
    pub kind: Kind,
    pub detail: Option<String>,
    /// The permission check that refused the request, for the audit log. Never in the response's body.
    refused: Option<Refused>,
}

impl ApiError {
    pub fn new(kind: Kind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: Some(detail.into()),
            refused: None,
        }
    }

    pub fn bare(kind: Kind) -> Self {
        Self {
            kind,
            detail: None,
            refused: None,
        }
    }

    /// The same error, naming the permission check it comes from.
    pub(crate) fn with_refused(self, refused: Refused) -> Self {
        Self {
            refused: Some(refused),
            ..self
        }
    }

    /// Whether the request was refused, rather than the server failing to answer it.
    pub fn is_refusal(&self) -> bool {
        self.kind.status().is_client_error()
    }

    pub fn validation(detail: impl Into<String>) -> Self {
        Self::new(Kind::Validation, detail)
    }

    /// `422`: the request is well formed but refused on its content (an unpinned workload
    /// policy, a private issuer address).
    pub fn unprocessable(detail: impl Into<String>) -> Self {
        Self::new(Kind::Unprocessable, detail)
    }

    pub fn not_found() -> Self {
        Self::bare(Kind::NotFound)
    }

    pub fn unauthenticated() -> Self {
        Self::bare(Kind::Unauthenticated)
    }

    /// `403`: the token is valid but its email is not verified (T1 spec: unverified email).
    pub fn email_verification_required() -> Self {
        Self::bare(Kind::EmailVerificationRequired)
    }

    /// `403`: a self-hosted install that lets in invited people only, and no open invite for this
    /// identity's email (or the install has no owner yet).
    pub fn not_invited() -> Self {
        Self::new(
            Kind::NotInvited,
            "This Locksmith lets in invited users only. If you were invited, open the invite link you were sent; otherwise ask an admin to invite your email address.",
        )
    }

    /// `403`, the same type as [`Self::not_invited`]: someone with an account on a self-hosted install who is not a
    /// member of its workspace now, such as a user an admin or the company's directory removed. Not told they were
    /// never invited (self-host trial 16).
    pub fn not_a_member_now() -> Self {
        Self::new(
            Kind::NotInvited,
            "You are not a member of this workspace now. If you should have access, ask an admin to add you back or to send you a new invite.",
        )
    }

    /// `409` no-workspace: the request names no workspace and the user is a member of none. They create one
    /// (`POST /v1/orgs`) or accept an invite.
    pub fn no_workspace() -> Self {
        Self::new(
            Kind::NoWorkspace,
            "You are not in a workspace yet. Create one, or accept an invite to join one.",
        )
    }

    /// `403`: the person is in the org, but their role does not allow this.
    /// `403`: enter the code sent by email first (`POST /v1/me/sign-in-code`).
    pub fn second_step_required() -> Self {
        Self::new(
            Kind::SecondStepRequired,
            "Enter the code we send to your email address to continue.",
        )
    }

    /// `403` step-up-required: enter a new code to confirm this change.
    pub fn step_up_required() -> Self {
        Self::new(
            Kind::StepUpRequired,
            "Enter the code we send to your email address to confirm this change.",
        )
    }

    /// `403` second-step-required for a client that cannot ask for the code itself (an MCP client).
    pub fn second_step_required_in_console() -> Self {
        Self::new(
            Kind::SecondStepRequired,
            "Open Locksmith in your browser and enter the code we email you, then try again.",
        )
    }

    /// `403`: the workspace accepts only `allowed` (names as people know them).
    pub fn sign_in_method_not_allowed(allowed: &[&str]) -> Self {
        let list = match allowed {
            [] => "no sign-in method".to_owned(),
            [one] => (*one).to_owned(),
            [rest @ .., last] => format!("{} or {last}", rest.join(", ")),
        };
        Self::new(
            Kind::SignInMethodNotAllowed,
            format!(
                "This workspace allows sign-in with {list} only. Sign out and sign in that way."
            ),
        )
    }

    pub fn forbidden() -> Self {
        Self::bare(Kind::Forbidden)
    }

    /// `403` for a change only a workspace owner or admin may make, saying so (self-host trial 8: a member who filled
    /// a whole form got a bare "Forbidden").
    pub fn owner_or_admin_only() -> Self {
        Self::new(
            Kind::Forbidden,
            "Only an owner or admin of this workspace can do this.",
        )
    }

    /// `409` with a fixed reason.
    pub fn conflict(detail: impl Into<String>) -> Self {
        Self::new(Kind::Conflict, detail)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = self.kind.status();
        let body = Problem {
            type_uri: self.kind.type_uri(),
            title: self.kind.title(),
            status: status.as_u16(),
            detail: self.detail,
        };
        let mut response = (status, Json(body)).into_response();
        if let Some(refused) = self.refused {
            response.extensions_mut().insert(refused);
        }
        response
            .headers_mut()
            .insert(header::CONTENT_TYPE, HeaderValue::from_static(PROBLEM_JSON));
        response
    }
}

impl From<sql::Error> for ApiError {
    fn from(e: sql::Error) -> Self {
        use sqlx_core::error::ErrorKind;
        // A person removed from the org they chose: the same answer as an org that does not exist.
        if matches!(&e, sql::Error::Configuration(inner) if inner.is::<crate::db::NotAMember>() || inner.is::<crate::db::OrgDeleted>())
        {
            return Self::not_found();
        }
        if let Some(db) = e.as_database_error() {
            match db.kind() {
                ErrorKind::UniqueViolation => {
                    return Self::new(
                        Kind::Conflict,
                        "a resource with that name already exists in this parent",
                    );
                }
                // Parents are RESTRICT-deleted (design decision 15): a parent with children
                // cannot be removed. Inserts check their parent first, so this is the delete.
                ErrorKind::ForeignKeyViolation => {
                    return Self::new(Kind::Conflict, "the resource still has child resources");
                }
                _ => {}
            }
        }
        match e {
            sql::Error::PoolTimedOut | sql::Error::Io(_) | sql::Error::PoolClosed => {
                tracing::warn!("database unavailable");
                Self::bare(Kind::Unavailable)
            }
            other => {
                // Log only the error class: never the statement, parameters or message text.
                let code = other
                    .as_database_error()
                    .and_then(|d| d.code().map(|c| c.into_owned()));
                tracing::error!(db_error_code = ?code, "database error");
                Self::bare(Kind::Internal)
            }
        }
    }
}
