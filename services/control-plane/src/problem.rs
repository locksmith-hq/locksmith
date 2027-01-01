//! RFC 9457 problem details (design decision 9). Built in-house: `http-api-problem` 0.60 is
//! RFC 7807-era and adds an axum-core dependency for a 40-line type. Every error response is
//! `application/problem+json` with a stable `type` URI, and never echoes a request body.

use std::borrow::Cow;
use std::panic::Location;

use axum::Json;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use ls_service::telemetry::Refusal;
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
    /// The environment asks for approval of changes to its secrets: the change was kept and waits, and
    /// nothing changed yet ([`crate::secret_changes`]).
    ApprovalRequired,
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
    /// The workspace opens only from its own network addresses, and this request came from another.
    NetworkNotAllowed,
    /// The request names no workspace and the user belongs to none (decision WA-2): they create one first.
    NoWorkspace,
    /// The user asked to delete their account: nothing is open to them until they undo it.
    AccountDeletionPending,
    /// The account is suspended ([`crate::account_suspension`]): nothing is open to its user until that is lifted.
    AccountSuspended,
    /// The sign-in only tried a connection that is not in use yet, so it signs nobody in.
    SignInTest,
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
            | Kind::ApprovalRequired
            | Kind::SecondStepRequired
            | Kind::StepUpRequired
            | Kind::SignInMethodNotAllowed
            | Kind::NetworkNotAllowed
            | Kind::AccountDeletionPending
            | Kind::AccountSuspended
            | Kind::SignInTest => StatusCode::FORBIDDEN,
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
            Kind::ApprovalRequired => "approval-required",
            Kind::WorkspaceHeld => "workspace-held",
            Kind::SecondStepRequired => "second-step-required",
            Kind::StepUpRequired => "step-up-required",
            Kind::SignInMethodNotAllowed => "sign-in-method-not-allowed",
            Kind::NetworkNotAllowed => "network-not-allowed",
            Kind::NoWorkspace => "no-workspace",
            Kind::AccountDeletionPending => "account-deletion-pending",
            Kind::AccountSuspended => "account-suspended",
            Kind::SignInTest => "sign-in-test",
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
            Kind::ApprovalRequired => "Waiting for approval",
            Kind::WorkspaceHeld => "Workspace activity paused",
            Kind::SecondStepRequired => "Two-factor authentication required",
            Kind::StepUpRequired => "Recent two-factor authentication required",
            Kind::SignInMethodNotAllowed => "Sign-in method not allowed",
            Kind::NetworkNotAllowed => "Network not allowed",
            Kind::NoWorkspace => "No workspace",
            Kind::AccountDeletionPending => "Account waiting to be deleted",
            Kind::AccountSuspended => "Account suspended",
            Kind::SignInTest => "Test sign-in",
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
    /// With `approval-required`: the change that waits (`chg_...`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub change_id: Option<String>,
}

/// An API error: a [`Kind`] plus an optional human-readable detail that never contains request
/// data other than a field name.
#[derive(Debug)]
pub struct ApiError {
    pub kind: Kind,
    pub detail: Option<String>,
    /// The detail when it is a literal, for the log; one built at run time may name something of the caller's.
    literal: Option<&'static str>,
    /// The line that made this error, for the log.
    at: &'static Location<'static>,
    /// The permission check that refused the request, for the audit log. Never in the response's body.
    refused: Option<Refused>,
    /// The public id of the change that waits for approval.
    change_id: Option<Box<str>>,
}

impl ApiError {
    #[track_caller]
    pub fn new(kind: Kind, detail: impl Into<Cow<'static, str>>) -> Self {
        let detail = detail.into();
        Self {
            kind,
            literal: match &detail {
                Cow::Borrowed(text) => Some(text),
                Cow::Owned(_) => None,
            },
            detail: Some(detail.into_owned()),
            at: Location::caller(),
            refused: None,
            change_id: None,
        }
    }

    #[track_caller]
    pub fn bare(kind: Kind) -> Self {
        Self {
            kind,
            detail: None,
            literal: None,
            at: Location::caller(),
            refused: None,
            change_id: None,
        }
    }

    /// The stable class of this error, for the `error.type` of a log line.
    pub fn error_type(&self) -> &'static str {
        self.kind.slug()
    }

    /// `file:line` of what made this error, for the `error.source` of a log line.
    pub fn source_line(&self) -> String {
        ls_service::telemetry::requests::source_line(self.at)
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

    #[track_caller]
    pub fn validation(detail: impl Into<Cow<'static, str>>) -> Self {
        Self::new(Kind::Validation, detail)
    }

    /// `422`: the request is well formed but refused on its content (an unpinned workload
    /// policy, a private issuer address).
    #[track_caller]
    pub fn unprocessable(detail: impl Into<Cow<'static, str>>) -> Self {
        Self::new(Kind::Unprocessable, detail)
    }

    #[track_caller]
    pub fn not_found() -> Self {
        Self::bare(Kind::NotFound)
    }

    #[track_caller]
    pub fn unauthenticated() -> Self {
        Self::bare(Kind::Unauthenticated)
    }

    /// `403`: the token is valid but its email is not verified (T1 spec: unverified email).
    #[track_caller]
    pub fn email_verification_required() -> Self {
        Self::bare(Kind::EmailVerificationRequired)
    }

    /// `403`: a self-hosted install that lets in invited people only, and no open invite for this
    /// identity's email (or the install has no owner yet).
    #[track_caller]
    pub fn not_invited() -> Self {
        Self::new(
            Kind::NotInvited,
            "This Locksmith lets in invited users only. If you were invited, open the invite link you were sent; otherwise ask an admin to invite your email address.",
        )
    }

    /// `403`, the same type as [`Self::not_invited`]: someone with an account on a self-hosted install who is not a
    /// member of its workspace now, such as a user an admin or the company's directory removed. Not told they were
    /// never invited (self-host trial 16).
    #[track_caller]
    pub fn not_a_member_now() -> Self {
        Self::new(
            Kind::NotInvited,
            "You are not a member of this workspace now. If you should have access, ask an admin to add you back or to send you a new invite.",
        )
    }

    /// `409` no-workspace: the request names no workspace and the user is a member of none. They create one
    /// (`POST /v1/orgs`) or accept an invite.
    #[track_caller]
    pub fn no_workspace() -> Self {
        Self::new(
            Kind::NoWorkspace,
            "You are not in a workspace yet. Create one, or accept an invite to join one.",
        )
    }

    /// `403` account-deletion-pending: the user undoes it with `DELETE /v1/me/deletion`.
    #[track_caller]
    pub fn account_deletion_pending() -> Self {
        Self::new(
            Kind::AccountDeletionPending,
            "This account is waiting to be deleted. To keep it, sign in to Locksmith in your browser and undo the deletion.",
        )
    }

    /// `403` account-suspended: whoever runs the service lifts it.
    #[track_caller]
    pub fn account_suspended() -> Self {
        Self::new(
            Kind::AccountSuspended,
            "This account is suspended. If you think this is a mistake, contact Locksmith support.",
        )
    }

    /// `403` sign-in-test: it reached us, and that is all a test is for.
    #[track_caller]
    pub fn sign_in_test() -> Self {
        Self::new(
            Kind::SignInTest,
            "This was a test sign-in. It worked, and it signs nobody in.",
        )
    }

    /// `403`: the person is in the org, but their role does not allow this.
    /// `403`: enter the code sent by email first (`POST /v1/me/sign-in-code`).
    #[track_caller]
    pub fn second_step_required() -> Self {
        Self::new(
            Kind::SecondStepRequired,
            "Enter the code we send to your email address to continue.",
        )
    }

    /// `403` step-up-required: enter a new code to confirm this change.
    #[track_caller]
    pub fn step_up_required() -> Self {
        Self::new(
            Kind::StepUpRequired,
            "Enter the code we send to your email address to confirm this change.",
        )
    }

    /// `403` second-step-required for a client that cannot ask for the code itself (an MCP client).
    #[track_caller]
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

    /// `403`: the workspace opens only from its own network addresses. Names the caller's own address, so they can ask
    /// for it to be added.
    #[track_caller]
    pub fn network_not_allowed(ip: Option<std::net::IpAddr>) -> Self {
        let from = ip.map_or_else(
            || "Your address could not be read".to_owned(),
            |ip| format!("Your address, {ip}, is not one of them"),
        );
        Self::new(
            Kind::NetworkNotAllowed,
            format!(
                "This workspace opens only from the network addresses it allows. {from}. Connect through your \
                 company's network or VPN, or ask an owner or admin of the workspace to add your address."
            ),
        )
    }

    #[track_caller]
    pub fn forbidden() -> Self {
        Self::bare(Kind::Forbidden)
    }

    /// `403` for something no API key may do.
    #[track_caller]
    pub fn not_with_api_key() -> Self {
        Self::new(
            Kind::Forbidden,
            "This cannot be done with an API key. Use the console.",
        )
    }

    /// `403` for a change only a workspace owner or admin may make, saying so (self-host trial 8: a member who filled
    /// a whole form got a bare "Forbidden").
    #[track_caller]
    pub fn owner_or_admin_only() -> Self {
        Self::new(
            Kind::Forbidden,
            "Only an owner or admin of this workspace can do this.",
        )
    }

    /// `403` approval-required: the change `id` (a public id) was kept and waits for another user.
    #[track_caller]
    pub fn approval_required(id: String) -> Self {
        Self {
            change_id: Some(id.into_boxed_str()),
            ..Self::new(
                Kind::ApprovalRequired,
                "Changes to secrets in this environment need approval. Your change is saved and waits; \
                 nothing changes until it is approved.",
            )
        }
    }

    /// `409` with a fixed reason.
    #[track_caller]
    pub fn conflict(detail: impl Into<Cow<'static, str>>) -> Self {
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
            change_id: self.change_id.map(String::from),
        };
        let mut response = (status, Json(body)).into_response();
        if let Some(refused) = self.refused {
            response.extensions_mut().insert(refused);
        }
        response
            .headers_mut()
            .insert(header::CONTENT_TYPE, HeaderValue::from_static(PROBLEM_JSON));
        // Why, for the request's closing log line (`telemetry::requests`).
        Refusal {
            error_type: self.kind.slug(),
            message: self.literal.or_else(|| Some(self.kind.title())),
            at: Some(self.at),
        }
        .note(&mut response);
        response
    }
}

/// The class of a database error for a log line (`error.type`): its SQLSTATE code, or what kept the database from
/// answering. Never the message, the statement or its parameters, which can hold what a user typed.
pub fn db_error_type(e: &sql::Error) -> Cow<'static, str> {
    if let Some(code) = e.as_database_error().and_then(|d| d.code()) {
        return Cow::Owned(format!("sqlstate_{code}"));
    }
    Cow::Borrowed(match e {
        sql::Error::PoolTimedOut => "pool_timed_out",
        sql::Error::PoolClosed => "pool_closed",
        sql::Error::Io(_) => "io",
        sql::Error::Tls(_) => "tls",
        sql::Error::Protocol(_) => "protocol",
        sql::Error::Configuration(_) => "configuration",
        sql::Error::RowNotFound => "row_not_found",
        sql::Error::ColumnNotFound(_) => "column_not_found",
        sql::Error::ColumnDecode { .. } | sql::Error::Decode(_) => "decode",
        sql::Error::Encode(_) => "encode",
        _ => "other",
    })
}

/// Whether the connection was lost or ended for being idle, or Postgres is stopping or starting: nothing about the request is wrong.
pub(crate) fn unreachable(e: &sql::Error) -> bool {
    match e {
        sql::Error::Io(_) => true,
        // admin_shutdown, crash_shutdown, cannot_connect_now, idle_session_timeout, and class 08 (connection exception).
        sql::Error::Database(db) => db.code().is_some_and(|c| {
            matches!(c.as_ref(), "57P01" | "57P02" | "57P03" | "57P05") || c.starts_with("08")
        }),
        _ => false,
    }
}

/// What a unique rule refused, in the words the console uses for the thing.
fn taken(table: Option<&str>, constraint: Option<&str>) -> &'static str {
    match (table, constraint) {
        (Some("gateway_binding_defs"), Some("gateway_binding_defs_secret")) => {
            "this secret already has a binding of that kind"
        }
        (Some("gateway_binding_defs"), _) => {
            "a binding with that name already exists in this workspace"
        }
        (Some("projects"), _) => "a project with that name already exists in this workspace",
        (Some("environments"), _) => "an environment with that name already exists in this project",
        (Some("secrets"), _) => "a secret with that name already exists in this environment",
        (Some("agents"), _) => "an agent with that name already exists in this workspace",
        _ => "that name is already in use",
    }
}

impl From<sql::Error> for ApiError {
    #[track_caller]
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
                    return Self::new(Kind::Conflict, taken(db.table(), db.constraint()));
                }
                // Parents are RESTRICT-deleted (design decision 15): a parent with children
                // cannot be removed. A row that names a parent that is not there is the other half of the same
                // SQLSTATE; Postgres words that one "insert or update on table ...".
                ErrorKind::ForeignKeyViolation => {
                    if db.message().starts_with("insert or update") {
                        return Self::not_found();
                    }
                    return Self::new(Kind::Conflict, "the resource still has child resources");
                }
                _ => {}
            }
            // Postgres text cannot hold a NUL character, in a column (22021) or in JSON (22P05).
            if matches!(db.code().as_deref(), Some("22021" | "22P05")) {
                return Self::validation("text must not contain a NUL character");
            }
        }
        if unreachable(&e) {
            tracing::warn!(
                error.type = %db_error_type(&e),
                error.source = ls_service::telemetry::requests::source_line(Location::caller()),
                "database unavailable"
            );
            return Self::bare(Kind::Unavailable);
        }
        match e {
            sql::Error::PoolTimedOut | sql::Error::PoolClosed => {
                tracing::warn!(
                    error.type = %db_error_type(&e),
                    error.source = ls_service::telemetry::requests::source_line(Location::caller()),
                    "database unavailable"
                );
                Self::bare(Kind::Unavailable)
            }
            other => {
                // Log only the error class: never the statement, parameters or message text.
                tracing::error!(
                    error.type = %db_error_type(&other),
                    error.source = ls_service::telemetry::requests::source_line(Location::caller()),
                    "database error"
                );
                Self::bare(Kind::Internal)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The closing log line explains a refusal with our own sentence, never with one that quotes the caller.
    #[test]
    fn only_a_literal_detail_reaches_the_log() {
        let refusal = |e: ApiError| {
            let res = e.into_response();
            *res.extensions()
                .get::<ls_service::telemetry::Refusal>()
                .expect("every problem notes why")
        };
        let ours = refusal(ApiError::validation("the name is too long"));
        assert_eq!(ours.message, Some("the name is too long"));
        assert!(ours.at.expect("a line").file().ends_with("problem.rs"));
        let typed = String::from("typed by a person");
        let theirs = refusal(ApiError::validation(format!("no such field: {typed}")));
        assert_eq!(
            theirs.message,
            Some("Invalid request"),
            "the title stands in"
        );
        assert_eq!(theirs.error_type, ours.error_type);
    }
}
