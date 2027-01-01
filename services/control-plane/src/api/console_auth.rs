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
use crate::caller::Caller;
use crate::console_sessions::Unavailable;
use crate::console_sessions::web::{
    ConsoleSessions, Finished, LoginHints, SIGN_IN_COOKIE, Tokens, clear_cookie,
    clear_sign_in_cookie, cookie_named, session_id, set_cookie, set_sign_in_cookie,
};
use crate::devices::{self, Facts, Recorded};
use crate::problem::ApiError;
use crate::second_step::SignInKey;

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
    /// The issuer's reason for `error`, in its own words.
    error_description: Option<String>,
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
        (status = 302, description = "Signed in: to the return path, with the session cookie set. Signed out from another device since: back to the issuer, to enter the password. Not signed in: to the console's start page with `sign_in=not-invited`, `email-unverified`, `suspended`, `tested` or `test-failed` (a test of a connection that is not in use yet), or `failed` (expired, used, started in another browser, or refused or failed at the issuer or the store)"),
        (status = 404, description = "Cookie sign-in is not configured"),
    ),
)]
pub async fn callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    caller: Caller,
    Query(q): Query<Callback>,
) -> Result<Response, ApiError> {
    let sessions = sessions(&state)?;
    // auth.sign_in (ls-flows): the issuer or the store failing is a failure, a used or forged
    // code a refusal.
    let flow = ls_flows::catalog::AUTH_SIGN_IN.start();
    // A test of a connection ended at the issuer: a refusal like any other, with a reason of its own.
    let mut failed_test = false;
    let result = async {
        if q.error.is_some() {
            if let Some(st) = q.state.as_deref()
                && let Some(provider) = sessions
                    .give_up(st, cookie_named(&headers, SIGN_IN_COOKIE))
                    .await?
                && state
                    .sign_in_policy()
                    .test_failed(state.db(), &provider, q.error_description.as_deref())
                    .await?
            {
                failed_test = true;
            }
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
        let Finished {
            mut tokens,
            return_to,
            tablet,
            asked_again,
        } = sessions.finish(st, code, browser).await?;
        let bearer = zeroize::Zeroizing::new(format!("Bearer {}", tokens.access));
        let identity = crate::auth::human_identity(&state, bearer.as_bytes()).await?;
        // Signs the person in as any bearer request would (a first sign-in creates the user). A setup
        // or invite link admits the person itself once the console uses it, as it does for a bearer
        // token: so on the way back to one, a person the install does not admit yet still gets a
        // session, which every other route refuses until the link has let them in.
        let device = devices::Token::of(&headers)?;
        let facts = Facts::of(&headers, &caller, tablet);
        let mut new_device = None;
        // A user whose account waits to be deleted gets a session too: the console shows them only how to undo it.
        match crate::sign_in_policy::resolve_leaving(&state, &identity, state.admission()).await {
            Ok(user) => {
                let recorded = devices::record(
                    state.db(),
                    user.user_id,
                    SignInKey::of(&identity),
                    identity.auth_time,
                    &device,
                    facts.clone(),
                    &caller,
                )
                .await?;
                match recorded {
                    Recorded::Refused if asked_again => {
                        return Err(ApiError::validation(
                            "This device was signed out. Sign in again with your password.",
                        ));
                    }
                    // The issuer let the browser in with a session of its own that the user has since signed out from
                    // another device: have it ask for the password.
                    Recorded::Refused => {
                        let (url, browser) = sessions
                            .begin(&LoginHints {
                                return_to: Some(return_to),
                                prompt: Some("login".to_owned()),
                                device: tablet.then(|| "tablet".to_owned()),
                                ..LoginHints::default()
                            })
                            .await?;
                        tracing::info!(user_id = %user.user_id, "signed-out device sent back to the issuer");
                        let mut r = redirect(&url);
                        r.headers_mut()
                            .append(header::SET_COOKIE, set_sign_in_cookie(&browser));
                        return Ok(r);
                    }
                    Recorded::New { first: false, .. } => new_device = Some(user.user_id),
                    Recorded::New { .. } | Recorded::Known(_) => {}
                }
                tokens.sign_in = recorded.sign_in();
                tracing::info!(user_id = %user.user_id, "console session started");
            }
            Err(e) if admission_link(&return_to) && waits_for_the_link(&e) => {
                tracing::info!("console session started for a setup or invite link")
            }
            Err(e) => return Err(e),
        }
        let id = sessions
            .create(session_owner(&identity.issuer, &identity.subject), &tokens)
            .await?;
        let mut r = redirect(&return_to);
        r.headers_mut().append(header::SET_COOKIE, set_cookie(&id));
        r.headers_mut()
            .append(header::SET_COOKIE, clear_sign_in_cookie());
        if let Some(cookie) = device.set_cookie() {
            r.headers_mut().append(header::SET_COOKIE, cookie);
        }
        if let (Some(user_id), Some(to)) = (new_device, identity.email.as_deref()) {
            devices::tell(&state, user_id, to, &facts, &caller).await;
        }
        Ok(r)
    }
    .instrument(flow.span().clone())
    .await;
    crate::flows::end_api(flow, &result);
    // The browser arrives here from the issuer, so a failure goes back to the console with its
    // reason (`sign_in`), never to a JSON page.
    Ok(result.unwrap_or_else(|e| {
        let reason = match e.kind {
            crate::problem::Kind::NotInvited => "not-invited",
            crate::problem::Kind::EmailVerificationRequired => "email-unverified",
            crate::problem::Kind::AccountSuspended => "suspended",
            crate::problem::Kind::SignInTest => "tested",
            _ if failed_test => "test-failed",
            _ => "failed",
        };
        let mut r = redirect(&format!("/?sign_in={reason}"));
        r.headers_mut()
            .append(header::SET_COOKIE, clear_sign_in_cookie());
        r
    }))
}

/// A refusal that a setup or invite link may lift: the install admits invited people only, or the
/// issuer has not verified the email (a link vouches for it).
fn waits_for_the_link(e: &ApiError) -> bool {
    matches!(
        e.kind,
        crate::problem::Kind::NotInvited | crate::problem::Kind::EmailVerificationRequired
    )
}

/// The console's setup link (`#/setup/<token>`) or invite link (`#/invite/<token>`).
fn admission_link(return_to: &str) -> bool {
    ["#/setup/", "#/invite/"].iter().any(|p| {
        return_to.split_once(p).is_some_and(|(_, token)| {
            !token.is_empty()
                && token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        })
    })
}

/// Whose sessions these are, for "sign out everywhere": the issuer's identity, which exists before
/// a user row does (a person on their way to a setup or invite link has none yet).
pub(super) fn session_owner(issuer: &str, subject: &str) -> uuid::Uuid {
    const NAMESPACE: uuid::Uuid = uuid::uuid!("6f1c8b0e-4a59-4d3e-9a57-2f0c1e7b5d21");
    let mut name = Vec::with_capacity(issuer.len() + subject.len() + 16);
    for part in [issuer, subject] {
        name.extend_from_slice(&(part.len() as u64).to_be_bytes());
        name.extend_from_slice(part.as_bytes());
    }
    uuid::Uuid::new_v5(&NAMESPACE, &name)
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
    let sign_in = Tokens::decode(session.payload.expose()).and_then(|t| t.sign_in);
    // This browser's own session ends last: when anything before it fails, the user can ask again.
    let mut ended = 0;
    // The store files sessions by how the user signed in: end those of their other ways in too. A session older than
    // the list of devices names no user, and ends its own way's only.
    if let Some(sign_in) = sign_in {
        for owner in super::devices::sign_out_everywhere(&state, sign_in).await? {
            if owner != session.user_id {
                ended += sessions.store().end_all(owner).await.map_err(down)?;
            }
        }
    }
    let own = sessions.store().handle(&id);
    let listed = sessions
        .store()
        .list(session.user_id, OffsetDateTime::now_utc())
        .await
        .map_err(down)?;
    for other in listed.iter().filter(|l| l.handle != own) {
        sessions
            .store()
            .end_listed(session.user_id, &other.handle)
            .await
            .map_err(down)?;
        ended += 1;
    }
    sessions.sign_out(&id).await.map_err(down)?;
    ended += 1;
    tracing::info!(ended, "console sessions ended everywhere");
    Ok(signed_out())
}

fn signed_out() -> Response {
    let mut r = StatusCode::NO_CONTENT.into_response();
    r.headers_mut().append(header::SET_COOKIE, clear_cookie());
    no_store(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admission_links_are_setup_and_invite_tokens_only() {
        for yes in ["/#/setup/abc_1-2", "/#/invite/Zx9", "/app#/invite/t"] {
            assert!(admission_link(yes), "{yes}");
        }
        for no in [
            "/",
            "/#/setup/",
            "/#/invite/a/b",
            "/#/invite/a?x",
            "/#/home",
            "/setup/abc",
        ] {
            assert!(!admission_link(no), "{no}");
        }
    }

    #[test]
    fn a_session_owner_is_one_per_identity() {
        assert_eq!(session_owner("i", "s"), session_owner("i", "s"));
        assert_ne!(session_owner("i", "s"), session_owner("i", "t"));
        assert_ne!(session_owner("ab", "c"), session_owner("a", "bc"));
    }
}
