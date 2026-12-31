//! `GET /v1/me/activity`: the signed-in user's own account log (decision WA-2, migration 0122).
//!
//! A user's sign-ins and sign-outs, email codes, sign-in methods added and the server's changes to their account are
//! written to a chain of their own, outside every workspace: no workspace admin reads them, and the user reads them
//! whichever workspace they are in. Events from before the account log stay in the workspace ledger they were written
//! to.

use axum::Json;
use axum::extract::State;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};

use super::extract::ApiQuery;
use super::responses::ReadErrors;
use super::utc;
use crate::app::AppState;
use crate::auth::HumanSession;
use crate::db::sql::{self, Row as _};
use crate::problem::ApiError;
use uuid::Uuid;

/// Most events on one page.
const MAX_PAGE: u32 = 100;
/// Events on a page when the request names no size.
const DEFAULT_PAGE: u32 = 50;

/// One event of the user's account log.
#[derive(Debug, Serialize, ToSchema)]
pub struct AccountEvent {
    /// Position in the user's chain, starting at 1 with no gaps.
    pub seq: i64,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub at: OffsetDateTime,
    /// Static event code: `auth.sign_in`, `auth.sign_out`, `auth.email_code.sent`, `auth.email_code.passed`,
    /// `auth.email_code.failed`, `auth.email_code.switched`, `auth.authenticator.added`,
    /// `auth.authenticator.removed`, `auth.authenticator.passed`, `auth.authenticator.failed`, `auth.recovery_code.used`,
    /// `auth.device.added`, `auth.device.signed_out`, `auth.identity_linked`, `auth.verify_failed`,
    /// `account.deletion_requested`, `account.deletion_cancelled`, `account.suspended` or `account.reinstated`.
    pub kind: String,
    /// `ok`, or `denied` for a refused sign-in or a code that stopped working.
    pub outcome: String,
    /// `user:<id>` when the user did it, `service:<code>` when the server did (a reset by whoever runs the install).
    /// A user is named by public id.
    pub actor: String,
    /// Identifier-typed attributes only: the issuer's host, the sign-in method, a reason code.
    #[schema(value_type = Object)]
    pub attrs: serde_json::Value,
    /// This event's SHA-256 chain digest, lowercase hex.
    pub digest: String,
}

/// A page of the account log, newest first.
#[derive(Debug, Serialize, ToSchema)]
pub struct AccountEventPage {
    pub items: Vec<AccountEvent>,
    /// The cursor for the next (older) page; absent on the last one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
}

#[derive(Debug, Default, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct AccountEventParams {
    /// Page size, 1 to 100 (default 50).
    limit: Option<u32>,
    /// Opaque cursor: the `next` value of the previous page.
    cursor: Option<String>,
}

/// `GET /v1/me/activity`: the signed-in user's account log, newest first.
#[utoipa::path(
    get,
    path = "/v1/me/activity",
    operation_id = "list_my_account_events",
    tag = "me",
    summary = "List the events of your own account",
    description = "Sign-ins and sign-outs, email codes, sign-in methods added and refused sign-ins of the signed-in user, newest first. They are kept in the user's own tamper-evident log, outside every workspace, so no workspace admin can read them.",
    params(AccountEventParams),
    responses((status = 200, description = "OK", body = AccountEventPage), ReadErrors),
    security(("bearer" = [])),
)]
pub async fn list(
    State(state): State<AppState>,
    s: HumanSession,
    ApiQuery(params): ApiQuery<AccountEventParams>,
) -> Result<Json<AccountEventPage>, ApiError> {
    let limit = params.limit.unwrap_or(DEFAULT_PAGE);
    if !(1..=MAX_PAGE).contains(&limit) {
        return Err(ApiError::validation("limit must be 1 to 100"));
    }
    let before: Option<i64> = match params.cursor.as_deref() {
        None => None,
        Some(c) => Some(
            c.parse::<i64>()
                .ok()
                .filter(|seq| *seq > 1)
                .ok_or_else(|| ApiError::validation("cursor is not valid"))?,
        ),
    };
    let user_id = s.user_id;
    let rows = state
        .db()
        .with_account(user_id, move |c| {
            Box::pin(async move {
                let rows = sql::query(
                    "SELECT e.seq, e.at, e.kind, e.outcome, e.attrs::text AS attrs, e.hash, u.public_id AS me, \
                            CASE WHEN e.actor = 'user:' || e.user_id::text THEN 'user:' || u.public_id \
                                 ELSE e.actor END AS actor \
                       FROM account_events e JOIN users u ON u.id = e.user_id \
                      WHERE e.user_id = $1 AND ($2::bigint IS NULL OR e.seq < $2) \
                      ORDER BY e.seq DESC LIMIT $3",
                )
                .bind(user_id)
                .bind(before)
                .bind(i64::from(limit) + 1)
                .fetch_all(c)
                .await?;
                Ok::<_, ApiError>(rows)
            })
        })
        .await?;
    let more = rows.len() > limit as usize;
    let items = rows
        .iter()
        .take(limit as usize)
        .map(|r| {
            Ok(AccountEvent {
                seq: r.try_get("seq")?,
                at: utc(r, "at")?,
                kind: r.try_get("kind")?,
                outcome: r.try_get("outcome")?,
                actor: r.try_get("actor")?,
                attrs: public_attrs(
                    serde_json::from_str(&r.try_get::<String, _>("attrs")?)
                        .map_err(|e| sql::Error::Decode(Box::new(e)))?,
                    user_id,
                    &r.try_get::<String, _>("me")?,
                ),
                digest: hex::encode(r.try_get::<Vec<u8>, _>("hash")?),
            })
        })
        .collect::<sql::Result<Vec<_>>>()?;
    let next = more
        .then(|| items.last().map(|e| e.seq.to_string()))
        .flatten();
    Ok(Json(AccountEventPage { items, next }))
}

/// `attrs` with no internal id: an identifier attribute (`{"id": "<uuid>"}`) naming the user becomes their public
/// id, and any other becomes `unknown`, as the workspace audit list does (`api/audit.rs`).
fn public_attrs(mut attrs: serde_json::Value, user_id: Uuid, public: &str) -> serde_json::Value {
    if let Some(map) = attrs.as_object_mut() {
        for v in map.values_mut() {
            let Some(id) = super::audit::attr_uuid(v) else {
                continue;
            };
            let shown = if id == user_id { public } else { "unknown" };
            *v = serde_json::json!({ "id": shown });
        }
    }
    attrs
}
