//! `GET /v1/announcements` and `POST /v1/announcements/seen`: the announcements a signed-in user
//! sees behind the console's megaphone, and the mark that they opened the list.
//!
//! What a user sees follows their workspace's plan ([`crate::plans::read`]). What is new to them
//! is what was published after they last opened the list (`users.announcements_seen_at`), so the
//! mark follows the user into every workspace. Writing announcements is not here: see
//! [`crate::announcements`].

use axum::Json;
use axum::extract::State;
use serde::Serialize;
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::responses::{ReadErrors, WriteErrors};
use crate::announcements::{self, Announcement};
use crate::app::AppState;
use crate::auth::{HumanSession, OrgBinding};
use crate::db::bind_org;
use crate::db::sql::{self, PgConnection};
use crate::plans;
use crate::problem::ApiError;

/// The announcements the user sees now, newest first.
#[derive(Debug, Serialize, ToSchema)]
pub struct AnnouncementList {
    /// At most 30.
    pub items: Vec<Announcement>,
    /// When the user last opened the list; null if never.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime, required = true)]
    pub seen_at: Option<OffsetDateTime>,
    /// How many of `items` were published after `seen_at`.
    pub unread_count: i64,
}

/// When the user last opened the list.
#[derive(Debug, Serialize, ToSchema)]
pub struct AnnouncementsSeen {
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub seen_at: OffsetDateTime,
}

async fn seen_at(c: &mut PgConnection, user_id: Uuid) -> Result<Option<OffsetDateTime>, ApiError> {
    let at: Option<Option<OffsetDateTime>> =
        sql::query_scalar("SELECT announcements_seen_at FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_optional(c)
            .await?;
    Ok(at
        .ok_or_else(ApiError::unauthenticated)?
        .map(|t| t.to_offset(time::UtcOffset::UTC)))
}

#[utoipa::path(
    get,
    path = "/v1/announcements",
    operation_id = "list_announcements",
    tag = "announcements",
    summary = "The announcements the signed-in user sees, and which are new to them",
    responses((status = 200, description = "OK", body = AnnouncementList), ReadErrors),
    security(("bearer" = [])),
)]
pub async fn list(
    State(state): State<AppState>,
    org: OrgBinding,
    s: HumanSession,
) -> Result<Json<AnnouncementList>, ApiError> {
    let HumanSession {
        user_id,
        issuer,
        subject,
        ..
    } = s;
    // The plan of the workspace the request is in picks what is shown.
    let items = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let plan = plans::read(c, org.org_id).await?.plan.id;
                Ok::<_, ApiError>(announcements::visible(c, &plan).await?)
            })
        })
        .await?;
    // What is new is the user's own, in every workspace.
    let seen_at = state
        .db()
        .with_login(&issuer, &subject, None, move |c| {
            Box::pin(async move { seen_at(c, user_id).await })
        })
        .await?;
    let unread_count = items
        .iter()
        .filter(|a| seen_at.is_none_or(|s| a.publish_at > s))
        .count() as i64;
    Ok(Json(AnnouncementList {
        items,
        seen_at,
        unread_count,
    }))
}

#[utoipa::path(
    post,
    path = "/v1/announcements/seen",
    operation_id = "mark_announcements_seen",
    tag = "announcements",
    summary = "Mark every announcement published until now as seen by the signed-in user",
    responses((status = 200, description = "OK", body = AnnouncementsSeen), WriteErrors),
    security(("bearer" = [])),
)]
pub async fn seen(
    State(state): State<AppState>,
    s: HumanSession,
) -> Result<Json<AnnouncementsSeen>, ApiError> {
    let HumanSession {
        user_id,
        issuer,
        subject,
        ..
    } = s;
    let seen_at = state
        .db()
        .with_login(&issuer, &subject, None, move |c| {
            Box::pin(async move {
                // The `users` policy checks a write against the user's own personal workspace,
                // whichever workspace the request is in.
                let personal: Uuid =
                    sql::query_scalar("SELECT personal_org_id FROM users WHERE id = $1")
                        .bind(user_id)
                        .fetch_optional(&mut *c)
                        .await?
                        .ok_or_else(ApiError::unauthenticated)?;
                bind_org(c, personal).await?;
                let at: OffsetDateTime = sql::query_scalar(
                    "UPDATE users SET announcements_seen_at = now() WHERE id = $1 \
                     RETURNING announcements_seen_at",
                )
                .bind(user_id)
                .fetch_one(&mut *c)
                .await?;
                Ok::<_, ApiError>(at.to_offset(time::UtcOffset::UTC))
            })
        })
        .await?;
    Ok(Json(AnnouncementsSeen { seen_at }))
}
