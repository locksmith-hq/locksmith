//! The console's cookie sign-in ([`crate::console_sessions::web`]). Served only when the API has
//! an OAuth client for the console (`LOCKSMITH_OIDC_CLIENT_ID`); otherwise every route answers
//! `404` and the console keeps signing in with bearer tokens.
//!
//! - `GET /v1/auth/login` sends the browser to the issuer.
//! - `GET /v1/auth/callback` takes the issuer's code, signs the person in and sets the cookie.
//! - `POST /v1/auth/logout` ends this session; `POST /v1/auth/logout-all` ends all of the person's.
//!
//! The audit events stay where they are: the console still calls `POST /v1/auth/sign-in` and
//! `/v1/auth/sign-out`, now with its cookie.

use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use time::OffsetDateTime;
use tracing::Instrument;

use super::agents::no_store;
use crate::app::AppState;
use crate::console_sessions::Unavailable;
use crate::console_sessions::web::{
    ConsoleSessions, LoginHints, SIGN_IN_COOKIE, clear_cookie, clear_sign_in_cookie, cookie_named,
    session_id, set_cookie, set_sign_in_cookie,
};
use crate::problem::ApiError;

fn sessions(state: &AppState) -> Result<&ConsoleSessions, ApiError> {
    state.console_sessions().ok_or_else(ApiError::not_found)
}

fn redirect(to: &str) -> Response {
    let mut r = StatusCode::FOUND.into_response();
    if let Ok(v) = HeaderValue::from_str(to) {
        r.headers_mut().insert(header::LOCATION, v);
    }
    no_store(r)
}

/// `GET /v1/auth/login`: start a cookie sign-in at the issuer.
#[utoipa::path(
    get,
    path = "/v1/auth/login",
    operation_id = "auth_login",
    tag = "auth",
    summary = "Sign in to the console with a cookie session",
    params(LoginHints),
    responses(
        (status = 302, description = "To the issuer's sign-in page"),
        (status = 400, description = "A hint or the return path is not valid"),
        (status = 404, description = "Cookie sign-in is not configured"),
        (status = 503, description = "The session store is unavailable"),
    ),
)]
pub async fn login(
    State(state): State<AppState>,
    Query(hints): Query<LoginHints>,
) -> Result<Response, ApiError> {
    let (url, browser) = sessions(&state)?.begin(&hints).await?;
    let mut r = redirect(&url);
    r.headers_mut()
        .append(header::SET_COOKIE, set_sign_in_cookie(&browser));
    Ok(r)
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct Callback {
    code: Option<String>,
    state: Option<String>,
    /// Set by the issuer when the person did not sign in (cancelled, refused).
    error: Option<String>,
}

/// `GET /v1/auth/callback`: the issuer sends the person back here with a code.
#[utoipa::path(
    get,
    path = "/v1/auth/callback",
    operation_id = "auth_callback",
    tag = "auth",
    summary = "Finish a cookie sign-in",
    params(Callback),
    responses(
        (status = 302, description = "Signed in: to the return path, with the session cookie set. Not signed in (the sign-in expired, was used or started in another browser, or the issuer or the store refused or failed): to the console's start page, which says the sign-in failed"),
        (status = 404, description = "Cookie sign-in is not configured"),
    ),
)]
pub async fn callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<Callback>,
) -> Result<Response, ApiError> {
    let sessions = sessions(&state)?;
    // auth.sign_in (ls-flows): the issuer or the store failing is a failure, a used or forged
    // code a refusal.
    let flow = ls_flows::catalog::AUTH_SIGN_IN.start();
    let result = async {
        if q.error.is_some() {
            return Err(ApiError::validation(
                "The sign-in did not finish. Sign in again.",
            ));
        }
        let (Some(code), Some(st)) = (q.code.as_deref(), q.state.as_deref()) else {
            return Err(ApiError::validation(
                "The sign-in did not finish. Sign in again.",
            ));
        };
        let browser = cookie_named(&headers, SIGN_IN_COOKIE);
        let (tokens, return_to) = sessions.finish(st, code, browser).await?;
        let bearer = zeroize::Zeroizing::new(format!("Bearer {}", tokens.access));
        let (_, user) = crate::auth::human_login(&state, bearer.as_bytes()).await?;
        let id = sessions.create(user.user_id, &tokens).await?;
        tracing::info!(user_id = %user.user_id, "console session started");
        let mut r = redirect(&return_to);
        r.headers_mut().append(header::SET_COOKIE, set_cookie(&id));
        r.headers_mut()
            .append(header::SET_COOKIE, clear_sign_in_cookie());
        Ok(r)
    }
    .instrument(flow.span().clone())
    .await;
    crate::flows::end_api(flow, &result);
    // The browser arrives here from the issuer, so a failure goes back to the console, which says the
    // sign-in failed, never to a JSON page.
    Ok(result.unwrap_or_else(|_| {
        let mut r = redirect("/");
        r.headers_mut()
            .append(header::SET_COOKIE, clear_sign_in_cookie());
        r
    }))
}

/// `POST /v1/auth/logout`: end this browser's session. Always clears the cookie.
#[utoipa::path(
    post,
    path = "/v1/auth/logout",
    operation_id = "auth_logout",
    tag = "auth",
    summary = "End the console's cookie session",
    responses(
        (status = 204, description = "Signed out; the cookie is cleared"),
        (status = 403, description = "The CSRF header is missing"),
        (status = 404, description = "Cookie sign-in is not configured"),
        (status = 503, description = "The session store is unavailable"),
    ),
)]
pub async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let sessions = sessions(&state)?;
    if let Some(id) = session_id(&headers) {
        sessions
            .sign_out(&id)
            .await
            .map_err(|Unavailable| ApiError::bare(crate::problem::Kind::Unavailable))?;
    }
    Ok(signed_out())
}

/// `POST /v1/auth/logout-all`: end every session of the person signed in on this browser.
#[utoipa::path(
    post,
    path = "/v1/auth/logout-all",
    operation_id = "auth_logout_all",
    tag = "auth",
    summary = "End all of the person's console sessions",
    responses(
        (status = 204, description = "Every session ended; the cookie is cleared"),
        (status = 401, description = "No live session"),
        (status = 403, description = "The CSRF header is missing"),
        (status = 404, description = "Cookie sign-in is not configured"),
        (status = 503, description = "The session store is unavailable"),
    ),
)]
pub async fn logout_all(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let sessions = sessions(&state)?;
    let down = |Unavailable| ApiError::bare(crate::problem::Kind::Unavailable);
    let id = session_id(&headers).ok_or_else(ApiError::unauthenticated)?;
    let session = sessions
        .store()
        .touch(&id, OffsetDateTime::now_utc())
        .await
        .map_err(down)?
        .ok_or_else(ApiError::unauthenticated)?;
    sessions.sign_out(&id).await.map_err(down)?;
    let ended = sessions
        .store()
        .end_all(session.user_id)
        .await
        .map_err(down)?;
    tracing::info!(user_id = %session.user_id, ended, "console sessions ended everywhere");
    Ok(signed_out())
}

fn signed_out() -> Response {
    let mut r = StatusCode::NO_CONTENT.into_response();
    r.headers_mut().append(header::SET_COOKIE, clear_cookie());
    no_store(r)
}
