//! Sign-in and sign-out markers for the audit ledger (T1 task 5.1).
//!
//! Authentication itself happens at the OIDC issuer and on every request (bearer token). These
//! two routes let a client say "a session started" and "a session ended", so the org's ledger
//! records `auth.sign_in` and `auth.sign_out` once per session instead of once per request.
//! Both need a verified human bearer token (the dev header is refused), take no body and
//! return `204`. Sign-out is stateless: the client discards its tokens; the access token stays
//! valid until it expires. The event holds the user id and the issuer host only, never a token.

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use tracing::Instrument;

use super::account_append;
use super::responses::ReadErrors;
use crate::app::AppState;
use crate::audit;
use crate::auth::{HumanSession, LeavingSession};
use crate::caller::Caller;
use crate::problem::ApiError;

/// `POST /v1/auth/sign-in`: record `auth.sign_in` for the caller.
#[utoipa::path(
    post,
    path = "/v1/auth/sign-in",
    operation_id = "auth_sign_in",
    tag = "auth",
    summary = "Record a sign-in in the audit ledger",
    responses((status = 204, description = "Recorded"), ReadErrors),
    security(("bearer" = [])),
)]
pub async fn sign_in(
    State(state): State<AppState>,
    headers: HeaderMap,
    caller: Caller,
    session: Result<HumanSession, ApiError>,
) -> Result<StatusCode, ApiError> {
    // auth.sign_in (ls-flows): verifying the person (taken here as a result, so an issuer that
    // cannot be reached is a failure and a bad token a refusal) and recording the sign-in.
    let flow = ls_flows::catalog::AUTH_SIGN_IN.start();
    let result = async {
        let session = session?;
        let event = audit::auth_sign_in(session.user_id, &session.issuer);
        account_append(&state, session.user_id, event).await?;
        super::devices::admitted(&state, &session, &headers, &caller).await?;
        Ok(StatusCode::NO_CONTENT)
    }
    .instrument(flow.span().clone())
    .await;
    crate::flows::end_api(flow, &result);
    result
}

/// `POST /v1/auth/sign-out`: record `auth.sign_out` for the caller.
#[utoipa::path(
    post,
    path = "/v1/auth/sign-out",
    operation_id = "auth_sign_out",
    tag = "auth",
    summary = "Record a sign-out in the audit ledger",
    responses((status = 204, description = "Recorded"), ReadErrors),
    security(("bearer" = [])),
)]
pub async fn sign_out(
    State(state): State<AppState>,
    LeavingSession(session): LeavingSession,
) -> Result<StatusCode, ApiError> {
    // A sign-in that entered an email code stops counting as proven.
    crate::second_step::end(state.db(), session.user_id, session.sign_in).await?;
    let event = audit::auth_sign_out(session.user_id, &session.issuer);
    account_append(&state, session.user_id, event).await?;
    Ok(StatusCode::NO_CONTENT)
}
