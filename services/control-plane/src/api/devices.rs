//! The user's own devices ([`crate::devices`]), on User settings.
//!
//! * `GET /v1/me/devices`: where the user signed in from, and which of them are signed in now.
//! * `DELETE /v1/me/devices/{device_id}`: sign another device out and forget it.
//! * `POST /v1/me/devices/sign-out-others`: end every session but this one.
//!
//! Served only when the API signs the console in with cookies, as the sign-in itself is: without sessions on the server
//! there is nothing to list or to end.

use std::collections::HashMap;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use serde::Serialize;
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::console_auth::session_owner;
use super::responses::{ReadErrors, WriteErrors};
use super::utc;
use crate::app::AppState;
use crate::audit;
use crate::auth::HumanSession;
use crate::caller::Caller;
use crate::console_sessions::Unavailable;
use crate::console_sessions::web::{ConsoleSessions, SignInRef, Tokens, session_id};
use crate::db::sql::{self, Row as _};
use crate::devices::{self, Facts, LISTED_DAYS, Recorded};
use crate::problem::{ApiError, Kind};
use crate::second_step;

/// A browser the user signed in from.
#[derive(Debug, Serialize, ToSchema)]
pub struct Device {
    /// Public id of the device.
    pub id: String,
    /// `computer`, `phone`, `tablet` or `unknown`. More may be added: show one you do not know as `unknown`.
    pub kind: String,
    /// Name of the browser, such as `Chrome`. Absent when it is not known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub browser: Option<String>,
    /// Name of the operating system, such as `macOS`. Absent when it is not known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    /// This request came from it.
    pub current: bool,
    /// It has a live session now.
    pub signed_in: bool,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub first_seen_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub last_seen_at: OffsetDateTime,
    /// The address it was last seen at.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    /// Roughly where that address is, where this Locksmith can tell.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct DeviceList {
    /// The device in use, then the other signed-in ones, then the rest; the last seen first in each.
    pub items: Vec<Device>,
}

fn down(_: Unavailable) -> ApiError {
    ApiError::bare(Kind::Unavailable)
}

/// One of the user's live sessions.
struct Session {
    owner: Uuid,
    handle: String,
    sign_in: Option<Uuid>,
    last_used: Option<OffsetDateTime>,
    current: bool,
}

/// Whose sessions the store may hold for `user_id`: one owner for each of their ways to sign in.
pub(super) async fn owners(state: &AppState, user_id: Uuid) -> Result<Vec<Uuid>, ApiError> {
    let ways: Vec<(String, String)> = state
        .db()
        .with_account(user_id, move |c| {
            Box::pin(async move {
                sql::query_as("SELECT issuer, subject FROM user_identities WHERE user_id = $1")
                    .bind(user_id)
                    .fetch_all(c)
                    .await
            })
        })
        .await
        .map_err(|e: sql::Error| ApiError::from(e))?;
    Ok(ways.iter().map(|(i, s)| session_owner(i, s)).collect())
}

async fn live(
    state: &AppState,
    sessions: &ConsoleSessions,
    user_id: Uuid,
    headers: &HeaderMap,
) -> Result<Vec<Session>, ApiError> {
    let store = sessions.store();
    let here = session_id(headers).map(|id| store.handle(&id));
    let now = OffsetDateTime::now_utc();
    let mut out = Vec::new();
    for owner in owners(state, user_id).await? {
        for s in store.list(owner, now).await.map_err(down)? {
            let sign_in = Tokens::decode(s.payload.expose()).and_then(|t| t.sign_in);
            out.push(Session {
                owner,
                current: here.as_deref() == Some(s.handle.as_str()),
                handle: s.handle,
                sign_in: sign_in.filter(|r| r.user_id == user_id).map(|r| r.id),
                last_used: s.last_used,
            });
        }
    }
    Ok(out)
}

/// Which device each of `sessions` is on.
async fn places(
    state: &AppState,
    user_id: Uuid,
    sessions: &[Session],
) -> Result<HashMap<Uuid, Uuid>, ApiError> {
    let ids: Vec<Uuid> = sessions.iter().filter_map(|s| s.sign_in).collect();
    let pairs: Vec<(Uuid, Uuid)> = state
        .db()
        .with_account(user_id, move |c| {
            Box::pin(async move {
                sql::query_as(
                    "SELECT id, device_id FROM user_sign_ins WHERE user_id = $1 AND id = ANY($2)",
                )
                .bind(user_id)
                .bind(ids)
                .fetch_all(c)
                .await
            })
        })
        .await
        .map_err(|e: sql::Error| ApiError::from(e))?;
    Ok(pairs.into_iter().collect())
}

/// `GET /v1/me/devices`: the devices the user signed in from.
#[utoipa::path(
    get,
    path = "/v1/me/devices",
    operation_id = "list_my_devices",
    tag = "me",
    summary = "List the devices you signed in from",
    description = "The browsers the signed-in user opened the console with: those signed in now, and those seen in the last 90 days. Only the user sees them. `404` when this Locksmith does not sign the console in with cookies.",
    responses((status = 200, description = "OK", body = DeviceList), ReadErrors),
    security(("bearer" = [])),
)]
pub async fn list(
    State(state): State<AppState>,
    s: HumanSession,
    headers: HeaderMap,
) -> Result<Json<DeviceList>, ApiError> {
    let sessions = state.console_sessions().ok_or_else(ApiError::not_found)?;
    let user_id = s.user_id;
    let live = live(&state, sessions, user_id, &headers).await?;
    let places = places(&state, user_id, &live).await?;
    let place = |s: &Session| s.sign_in.and_then(|i| places.get(&i)).copied();
    let current = live.iter().find(|s| s.current).and_then(place);
    let mut used: HashMap<Uuid, Option<OffsetDateTime>> = HashMap::new();
    for s in &live {
        if let Some(d) = place(s) {
            let at = used.entry(d).or_default();
            *at = (*at).max(s.last_used);
        }
    }
    let signed_in: Vec<Uuid> = used.keys().copied().collect();
    let rows = state
        .db()
        .with_account(user_id, move |c| {
            Box::pin(async move {
                sql::query(
                    "SELECT id, user_agent, ua_brands, ua_platform, ua_mobile, ua_tablet, first_seen_at, \
                            last_seen_at, last_ip, last_location \
                       FROM user_devices \
                      WHERE user_id = $1 \
                        AND (id = ANY($2) \
                             OR (forgotten_at IS NULL AND last_seen_at > now() - make_interval(days => $3)))",
                )
                .bind(user_id)
                .bind(signed_in)
                .bind(LISTED_DAYS)
                .fetch_all(c)
                .await
            })
        })
        .await
        .map_err(|e: sql::Error| ApiError::from(e))?;
    let mut items = rows
        .iter()
        .map(|r| {
            let id: Uuid = r.try_get("id")?;
            let reading = Facts {
                user_agent: r.try_get("user_agent")?,
                brands: r.try_get("ua_brands")?,
                platform: r.try_get("ua_platform")?,
                mobile: r.try_get("ua_mobile")?,
                tablet: r.try_get("ua_tablet")?,
            }
            .read();
            let stored = utc(r, "last_seen_at")?;
            Ok(Device {
                id: id.to_string(),
                kind: reading.kind.to_owned(),
                browser: reading.browser.map(str::to_owned),
                os: reading.os.map(str::to_owned),
                current: current == Some(id),
                signed_in: used.contains_key(&id),
                first_seen_at: utc(r, "first_seen_at")?,
                // The session store knows each use; Postgres hears of it when a token is refreshed.
                last_seen_at: used
                    .get(&id)
                    .copied()
                    .flatten()
                    .map_or(stored, |u| u.max(stored)),
                ip: r.try_get("last_ip")?,
                location: r.try_get("last_location")?,
            })
        })
        .collect::<sql::Result<Vec<_>>>()?;
    items.sort_by_key(|d| std::cmp::Reverse((d.current, d.signed_in, d.last_seen_at)));
    Ok(Json(DeviceList { items }))
}

/// Ends `ended` in the store. Asking again is safe when it fails half-way.
async fn end(sessions: &ConsoleSessions, ended: &[&Session]) -> Result<(), ApiError> {
    for s in ended {
        sessions
            .store()
            .end_listed(s.owner, &s.handle)
            .await
            .map_err(down)?;
    }
    Ok(())
}

/// `DELETE /v1/me/devices/{device_id}`: sign a device out and forget it.
#[utoipa::path(
    delete,
    path = "/v1/me/devices/{device_id}",
    operation_id = "delete_my_device",
    tag = "me",
    summary = "Sign out one of your devices",
    description = "Its sessions end at once and it leaves the list; if it signs in again it must enter the password, counts as new, and you are emailed. Needs a code entered in the last 10 minutes (`403` step-up-required). `400` for the device you are using: sign out there instead. `503` when the sessions could not be ended; ask again.",
    params(("device_id" = String, Path, description = "Public id of the device")),
    responses((status = 204, description = "Signed out and forgotten"), WriteErrors),
    security(("bearer" = [])),
)]
pub async fn remove(
    State(state): State<AppState>,
    s: HumanSession,
    Path(device): Path<Uuid>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let sessions = state.console_sessions().ok_or_else(ApiError::not_found)?;
    second_step::require_step_up(&state, &s).await?;
    let (user_id, own) = (s.user_id, s.sign_in);
    let all = live(&state, sessions, user_id, &headers).await?;
    let places = places(&state, user_id, &all).await?;
    let on_it: Vec<&Session> = all
        .iter()
        .filter(|s| s.sign_in.and_then(|i| places.get(&i)) == Some(&device))
        .collect();
    if on_it.iter().any(|s| s.current) {
        return Err(ApiError::validation(
            "This is the device you are using. Sign out from the account menu instead.",
        ));
    }
    let live_on_it = !on_it.is_empty();
    state
        .db()
        .with_account(user_id, move |c| {
            Box::pin(async move {
                let known: bool = sql::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM user_devices \
                      WHERE user_id = $1 AND id = $2 AND forgotten_at IS NULL)",
                )
                .bind(user_id)
                .bind(device)
                .fetch_one(&mut *c)
                .await?;
                // A session made while its device was being forgotten can still be ended.
                if !known && !live_on_it {
                    return Err(ApiError::not_found());
                }
                devices::revoke(c, user_id, Some(device), Some(own.bytes())).await?;
                Ok(())
            })
        })
        .await?;
    // Forgotten only once its sessions are over: until then it stays on the list, to be tried again.
    end(sessions, &on_it).await?;
    let ended = on_it.len();
    state
        .db()
        .with_account(user_id, move |c| {
            Box::pin(async move {
                sql::query(
                    "UPDATE user_devices SET forgotten_at = now() \
                      WHERE user_id = $1 AND id = $2 AND forgotten_at IS NULL",
                )
                .bind(user_id)
                .bind(device)
                .execute(&mut *c)
                .await?;
                audit::append_account(c, user_id, &audit::auth_device_signed_out(user_id, ended))
                    .await?;
                Ok::<_, ApiError>(())
            })
        })
        .await?;
    tracing::info!(user_id = %user_id, ended, "device signed out");
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/me/devices/sign-out-others`: end every console session but this one.
#[utoipa::path(
    post,
    path = "/v1/me/devices/sign-out-others",
    operation_id = "sign_out_my_other_devices",
    tag = "me",
    summary = "Sign out all your other devices",
    description = "Every console session of yours but this one ends at once, whichever way you signed in. The devices stay on the list, and each must enter the password to sign in again. Needs a code entered in the last 10 minutes (`403` step-up-required). `503` when the sessions could not be ended; ask again.",
    responses((status = 204, description = "Signed out"), WriteErrors),
    security(("bearer" = [])),
)]
pub async fn sign_out_others(
    State(state): State<AppState>,
    s: HumanSession,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let sessions = state.console_sessions().ok_or_else(ApiError::not_found)?;
    second_step::require_step_up(&state, &s).await?;
    let (user_id, own) = (s.user_id, s.sign_in);
    revoke_all(&state, user_id, own).await?;
    let all = live(&state, sessions, user_id, &headers).await?;
    let others: Vec<&Session> = all.iter().filter(|s| !s.current).collect();
    end(sessions, &others).await?;
    let ended = others.len();
    super::account_append(
        &state,
        user_id,
        audit::auth_device_signed_out(user_id, ended),
    )
    .await?;
    tracing::info!(user_id = %user_id, ended, "other devices signed out");
    Ok(StatusCode::NO_CONTENT)
}

/// The user of a session made on the way to a setup or invite link exists now: put its device on their list. Nothing
/// happens for a session that is on it already, or a request with no session.
pub(super) async fn admitted(
    state: &AppState,
    s: &HumanSession,
    headers: &HeaderMap,
    caller: &Caller,
) -> Result<(), ApiError> {
    let (Some(sessions), Some(id), Some(device)) = (
        state.console_sessions(),
        session_id(headers),
        devices::Token::sent(headers),
    ) else {
        return Ok(());
    };
    if !matches!(sessions.sign_in_of(&id).await.map_err(down)?, Some(None)) {
        return Ok(());
    }
    let facts = Facts::of(headers, caller, false);
    let recorded = devices::record(
        state.db(),
        s.user_id,
        s.sign_in,
        None,
        &device,
        facts.clone(),
        caller,
    )
    .await?;
    if let Some(sign_in) = recorded.sign_in()
        && !sessions.name_sign_in(&id, sign_in).await.map_err(down)?
    {
        // The session changed just now (a refresh): it stays unnamed, and the next sign-in names its own.
        tracing::info!(user_id = %s.user_id, "console session not tied to its device");
    }
    if let (Recorded::New { first: false, .. }, Some(to)) = (&recorded, s.email.as_deref()) {
        devices::tell(state, s.user_id, to, &facts, caller).await;
    }
    Ok(())
}

/// For `POST /v1/auth/logout-all`: revokes every sign-in of the user but the one asking (which signs out as it always
/// does), and returns whose sessions to end.
pub(super) async fn sign_out_everywhere(
    state: &AppState,
    from: SignInRef,
) -> Result<Vec<Uuid>, ApiError> {
    let SignInRef { user_id, id } = from;
    state
        .db()
        .with_account(user_id, move |c| {
            Box::pin(async move {
                let own: Option<Vec<u8>> = sql::query_scalar(
                    "SELECT sign_in FROM user_sign_ins WHERE user_id = $1 AND id = $2",
                )
                .bind(user_id)
                .bind(id)
                .fetch_optional(&mut *c)
                .await?;
                devices::revoke(c, user_id, None, own.as_deref()).await
            })
        })
        .await
        .map_err(|e: sql::Error| ApiError::from(e))?;
    owners(state, user_id).await
}

/// Ends every console session of the user, this one included.
pub(super) async fn end_every_session(state: &AppState, user_id: Uuid) -> Result<(), ApiError> {
    let Some(sessions) = state.console_sessions() else {
        return Ok(());
    };
    for owner in owners(state, user_id).await? {
        sessions.store().end_all(owner).await.map_err(down)?;
    }
    Ok(())
}

async fn revoke_all(
    state: &AppState,
    user_id: Uuid,
    own: second_step::SignInKey,
) -> Result<(), ApiError> {
    state
        .db()
        .with_account(user_id, move |c| {
            Box::pin(async move { devices::revoke(c, user_id, None, Some(own.bytes())).await })
        })
        .await
        .map_err(|e: sql::Error| ApiError::from(e))
}
