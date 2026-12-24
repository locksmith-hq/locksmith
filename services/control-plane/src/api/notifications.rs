//! The caller's inbox (every member), and the org's notification rules and channels (owners and
//! admins) (N1 groups 4 and 5).
//!
//! An inbox read first brings the org's notifications up to date and sends what email is due,
//! each in its own committed transaction, so reading it is enough to deliver everything even where
//! no background worker runs (a process that sleeps between requests).
//! The request's own reads and writes run in its tenant transaction, filtered by org and user.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::extract::{ApiJson, ApiPath, ApiQuery};
use super::responses::{ReadErrors, WriteErrors};
use super::{exists_or_404, utc};
use crate::app::AppState;
use crate::audit;
use crate::auth::OrgBinding;
use crate::authz::Permission;
use crate::db::sql::{self, PgConnection, Row};
use crate::live::{self, Topic};
use crate::notify::{self, Channel, Kind, Level, Payload, describe, iso_millis};
use crate::problem::{ApiError, Kind as Problem};

/// Newest items returned per request; `unread_count` always counts every unread item.
const INBOX_PAGE_SIZE: i64 = 100;
/// The most rules one request may switch.
const MAX_RULES: usize = 100;

/// One item of the caller's inbox.
#[derive(Debug, Serialize, ToSchema)]
pub struct Notification {
    pub id: Uuid,
    pub kind: Kind,
    /// One line and a sentence, written from the payload when read (the same words as the email).
    pub title: String,
    pub body: String,
    pub level: Level,
    /// The product area it belongs to, for the console's icon.
    pub product: String,
    pub payload: Payload,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime, required = true)]
    pub read_at: Option<OffsetDateTime>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct NotificationPage {
    /// The newest 100.
    pub items: Vec<Notification>,
    /// Every unread item, also those not on this page.
    pub unread_count: i64,
}

#[derive(Debug, Default, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct NotificationParams {
    /// `true` for unread items only.
    unread: Option<String>,
}

/// One row of the rules matrix: whether the org's owners hear of `kind` on `channel`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NotificationRule {
    pub kind: Kind,
    pub channel: Channel,
    pub enabled: bool,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NotificationRules {
    /// At most 100.
    pub rules: Vec<NotificationRule>,
}

/// `available` is false when the server has no mail transport configured; `delivery_failed` is
/// true while the org's newest email delivery ended `failed` (N1 decision 7).
#[derive(Debug, Serialize, ToSchema)]
pub struct EmailChannel {
    pub available: bool,
    pub enabled: bool,
    pub delivery_failed: bool,
}

/// Slack is not available yet, so it is only ever `configured: false`.
#[derive(Debug, Serialize, ToSchema)]
pub struct SlackChannel {
    pub configured: bool,
}

/// The channels this deployment can deliver.
#[derive(Debug, Serialize, ToSchema)]
pub struct NotificationChannels {
    pub email: EmailChannel,
    pub slack: SlackChannel,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewEmailChannel {
    pub enabled: bool,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewNotificationChannels {
    pub email: NewEmailChannel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum TestState {
    /// The email is on its way to the caller's address.
    Queued,
    /// This deployment has no mail transport.
    Unavailable,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct NotificationTestResult {
    pub state: TestState,
}

/// The inbox is a person's: the dev org header names no person, so it has no inbox (`401`).
fn person(org: &OrgBinding) -> Result<Uuid, ApiError> {
    org.user.ok_or_else(ApiError::unauthenticated)
}

/// Rules and channels belong to owners and admins. The dev org header (no person) may read and
/// change them, as it may everything else in a dev stack.
fn owner_only(org: &OrgBinding) -> Result<(), ApiError> {
    org.require(Permission::NotificationsManage)
}

/// The caller's newest notifications.
/// How long an inbox read waits for the notification pass before it answers without it.
const CATCH_UP_WAIT: std::time::Duration = std::time::Duration::from_secs(3);

#[utoipa::path(
    get,
    path = "/v1/notifications",
    operation_id = "list_notifications",
    tag = "notifications",
    summary = "List the caller's notifications",
    params(NotificationParams),
    responses(
        (status = 200, description = "OK", body = NotificationPage),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiQuery(params): ApiQuery<NotificationParams>,
) -> Result<Json<NotificationPage>, ApiError> {
    let user = person(&org)?;
    let unread_only = match params.unread.as_deref() {
        None | Some("false") => false,
        Some("true") => true,
        Some(_) => return Err(ApiError::validation("`unread` must be true or false")),
    };
    let org_id = org.org_id;
    // The pass runs on its own task: a slow one (mail, a backlog) finishes in the background
    // instead of being cut off by the request timeout, and the read answers with what is there.
    let (db, mailer, url) = (
        state.db().clone(),
        state.mailer().cloned(),
        state.console_url().map(str::to_owned),
    );
    let pass = tokio::spawn(async move {
        notify::catch_up(&db, org_id, mailer.as_ref(), url.as_deref()).await;
    });
    if tokio::time::timeout(CATCH_UP_WAIT, pass).await.is_err() {
        tracing::warn!(
            org_id = %org_id,
            duration_ms = CATCH_UP_WAIT.as_millis() as u64,
            "notify catch-up outlasted the inbox read"
        );
    }
    let page = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let rows = sql::query(
                    "SELECT id, kind, payload::text AS payload, created_at, read_at \
                     FROM notifications \
                     WHERE org_id = $1 AND user_id = $2 AND ($3 IS FALSE OR read_at IS NULL) \
                     ORDER BY created_at DESC, id DESC LIMIT $4",
                )
                .bind(org_id)
                .bind(user)
                .bind(unread_only)
                .bind(INBOX_PAGE_SIZE)
                .fetch_all(&mut *c)
                .await?;
                let unread_count: i64 = sql::query_scalar(
                    "SELECT count(*) FROM notifications \
                     WHERE org_id = $1 AND user_id = $2 AND read_at IS NULL",
                )
                .bind(org_id)
                .bind(user)
                .fetch_one(&mut *c)
                .await?;
                let mut items = Vec::with_capacity(rows.len());
                for r in &rows {
                    // Re-read through the allow-list: a stored field outside it never reaches a
                    // response.
                    let payload = serde_json::from_str::<Payload>(r.try_get("payload")?);
                    let (Ok(payload), Some(kind)) = (payload, Kind::parse(r.try_get("kind")?))
                    else {
                        continue;
                    };
                    let words = describe(&payload);
                    items.push(Notification {
                        id: r.try_get("id")?,
                        kind,
                        title: words.title,
                        body: words.body,
                        level: words.level,
                        product: words.product.to_owned(),
                        payload,
                        created_at: utc(r, "created_at")?,
                        read_at: r
                            .try_get::<Option<OffsetDateTime>, _>("read_at")?
                            .map(|t| t.to_offset(time::UtcOffset::UTC)),
                    });
                }
                Ok::<_, ApiError>(NotificationPage {
                    items,
                    unread_count,
                })
            })
        })
        .await?;
    Ok(Json(page))
}

/// Mark one of the caller's notifications read. Doing it again changes nothing; another
/// person's or org's id is a `404`.
#[utoipa::path(
    post,
    path = "/v1/notifications/{id}/read",
    operation_id = "read_notification",
    tag = "notifications",
    summary = "Mark a notification read",
    params(("id" = Uuid, Path, description = "Notification id")),
    responses(
        (status = 204, description = "Read"),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn read(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<StatusCode, ApiError> {
    let user = person(&org)?;
    let org_id = org.org_id;
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                exists_or_404(
                    &mut *c,
                    sql::query_scalar(
                        "SELECT 1 FROM notifications WHERE id = $1 AND org_id = $2 AND user_id = $3",
                    )
                    .bind(id)
                    .bind(org_id)
                    .bind(user),
                )
                .await?;
                sql::query(
                    "UPDATE notifications SET read_at = now() WHERE id = $1 AND read_at IS NULL",
                )
                .bind(id)
                .execute(c)
                .await?;
                live::note_user(org_id, user, Topic::Inbox);
                Ok::<_, ApiError>(())
            })
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Mark every notification of the caller read.
#[utoipa::path(
    post,
    path = "/v1/notifications/read-all",
    operation_id = "read_all_notifications",
    tag = "notifications",
    summary = "Mark all notifications read",
    responses(
        (status = 204, description = "Read"),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn read_all(
    State(state): State<AppState>,
    org: OrgBinding,
) -> Result<StatusCode, ApiError> {
    let user = person(&org)?;
    let org_id = org.org_id;
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                sql::query(
                    "UPDATE notifications SET read_at = now() \
                     WHERE org_id = $1 AND user_id = $2 AND read_at IS NULL",
                )
                .bind(org_id)
                .bind(user)
                .execute(c)
                .await?;
                live::note_user(org_id, user, Topic::Inbox);
                Ok::<_, ApiError>(())
            })
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The owner rows of the matrix, one per kind and channel.
async fn rules_of(c: &mut PgConnection) -> Result<Vec<NotificationRule>, sql::Error> {
    let rows = sql::query(
        "SELECT kind, channel, enabled FROM notification_rules \
         WHERE audience = 'owner' ORDER BY kind, channel",
    )
    .fetch_all(c)
    .await?;
    let mut rules = Vec::with_capacity(rows.len());
    for r in &rows {
        let (Some(kind), Some(channel)) = (
            Kind::parse(r.try_get("kind")?),
            Channel::parse(r.try_get("channel")?),
        ) else {
            continue;
        };
        if kind.always_told() {
            continue;
        }
        rules.push(NotificationRule {
            kind,
            channel,
            enabled: r.try_get("enabled")?,
        });
    }
    Ok(rules)
}

/// Which events reach the org's owners, and how.
#[utoipa::path(
    get,
    path = "/v1/notification-rules",
    operation_id = "list_notification_rules",
    tag = "notifications",
    summary = "List the notification rules",
    responses(
        (status = 200, description = "OK", body = NotificationRules),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn rules(
    State(state): State<AppState>,
    org: OrgBinding,
) -> Result<Json<NotificationRules>, ApiError> {
    owner_only(&org)?;
    let rules = state
        .db()
        .with_org(org, |c| {
            Box::pin(async move { Ok::<_, ApiError>(rules_of(c).await?) })
        })
        .await?;
    Ok(Json(NotificationRules { rules }))
}

/// Switch the listed rules. Rules not listed keep their state. A change records one
/// `notification.rules_changed` ledger event.
#[utoipa::path(
    put,
    path = "/v1/notification-rules",
    operation_id = "set_notification_rules",
    tag = "notifications",
    summary = "Change notification rules",
    request_body = NotificationRules,
    responses(
        (status = 200, description = "OK", body = NotificationRules),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn set_rules(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiJson(body): ApiJson<NotificationRules>,
) -> Result<Json<NotificationRules>, ApiError> {
    owner_only(&org)?;
    if body.rules.len() > MAX_RULES {
        return Err(ApiError::validation("at most 100 rules"));
    }
    if body.rules.iter().any(|r| r.channel == Channel::Slack) {
        return Err(ApiError::new(
            Problem::Unprocessable,
            "Slack is not available yet",
        ));
    }
    if body.rules.iter().any(|r| r.kind.always_told()) {
        return Err(ApiError::new(
            Problem::Unprocessable,
            "owners are always told of changes to roles and production access",
        ));
    }
    let (org_id, actor) = (org.org_id, org.actor());
    let rules = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let mut changed = 0;
                for r in &body.rules {
                    changed += sql::query(
                        "INSERT INTO notification_rules (org_id, kind, channel, audience, enabled) \
                         VALUES ($1, $2, $3, 'owner', $4) \
                         ON CONFLICT (org_id, kind, channel) DO UPDATE SET enabled = EXCLUDED.enabled \
                         WHERE notification_rules.enabled <> EXCLUDED.enabled",
                    )
                    .bind(org_id)
                    .bind(r.kind.as_str())
                    .bind(r.channel.as_str())
                    .bind(r.enabled)
                    .execute(&mut *c)
                    .await?
                    .rows_affected();
                }
                if changed > 0 {
                    let event = audit::notification_rules_changed(actor, org_id);
                    audit::append(&mut *c, org_id, &event).await?;
                }
                Ok::<_, ApiError>(rules_of(c).await?)
            })
        })
        .await?;
    Ok(Json(NotificationRules { rules }))
}

async fn channels_of(
    c: &mut PgConnection,
    available: bool,
) -> Result<NotificationChannels, sql::Error> {
    let enabled: bool = sql::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM notification_rules WHERE channel = 'email' AND enabled)",
    )
    .fetch_one(&mut *c)
    .await?;
    let last: Option<String> = sql::query_scalar(
        "SELECT state FROM notification_deliveries \
         WHERE channel = 'email' AND state <> 'pending' ORDER BY created_at DESC, id DESC LIMIT 1",
    )
    .fetch_optional(c)
    .await?;
    Ok(NotificationChannels {
        email: EmailChannel {
            available,
            enabled,
            delivery_failed: last.as_deref() == Some("failed"),
        },
        slack: SlackChannel { configured: false },
    })
}

/// The channels this deployment can deliver, and whether email alerts are on.
#[utoipa::path(
    get,
    path = "/v1/notification-channels",
    operation_id = "get_notification_channels",
    tag = "notifications",
    summary = "Get the notification channels",
    responses(
        (status = 200, description = "OK", body = NotificationChannels),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn channels(
    State(state): State<AppState>,
    org: OrgBinding,
) -> Result<Json<NotificationChannels>, ApiError> {
    owner_only(&org)?;
    let available = state.mailer().is_some();
    let channels = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move { Ok::<_, ApiError>(channels_of(c, available).await?) })
        })
        .await?;
    Ok(Json(channels))
}

/// Email alerts on or off for the whole org. Off switches every email rule off; on switches the
/// default security kinds back on (pause, revoke, decoy).
#[utoipa::path(
    put,
    path = "/v1/notification-channels",
    operation_id = "set_notification_channels",
    tag = "notifications",
    summary = "Turn email alerts on or off",
    request_body = NewNotificationChannels,
    responses(
        (status = 200, description = "OK", body = NotificationChannels),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn set_channels(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiJson(body): ApiJson<NewNotificationChannels>,
) -> Result<Json<NotificationChannels>, ApiError> {
    owner_only(&org)?;
    let available = state.mailer().is_some();
    let (org_id, actor) = (org.org_id, org.actor());
    let channels = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let statement = if body.email.enabled {
                    "UPDATE notification_rules SET enabled = true \
                     WHERE org_id = $1 AND channel = 'email' AND audience = 'owner' AND NOT enabled \
                       AND kind IN ('agents.paused', 'session.revoked', 'honey.triggered')"
                } else {
                    "UPDATE notification_rules SET enabled = false \
                     WHERE org_id = $1 AND channel = 'email' AND enabled"
                };
                let changed = sql::query(statement)
                    .bind(org_id)
                    .execute(&mut *c)
                    .await?
                    .rows_affected();
                if changed > 0 {
                    let event = audit::notification_rules_changed(actor, org_id);
                    audit::append(&mut *c, org_id, &event).await?;
                }
                Ok::<_, ApiError>(channels_of(c, available).await?)
            })
        })
        .await?;
    Ok(Json(channels))
}

/// Queue one email to the caller, about nothing that happened, to check that email arrives.
#[utoipa::path(
    post,
    path = "/v1/notification-channels/test",
    operation_id = "test_notification_channels",
    tag = "notifications",
    summary = "Send a test email",
    responses(
        (status = 200, description = "OK", body = NotificationTestResult),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn test(
    State(state): State<AppState>,
    org: OrgBinding,
) -> Result<Json<NotificationTestResult>, ApiError> {
    owner_only(&org)?;
    let user = person(&org)?;
    if state.mailer().is_none() {
        return Ok(Json(NotificationTestResult {
            state: TestState::Unavailable,
        }));
    }
    let org_id = org.org_id;
    let payload = Payload {
        kind: Kind::Test,
        actor: None,
        object_name: None,
        count: None,
        secret_name: None,
        host: None,
        reason: None,
        hold: None,
        stops: None,
        occurred_at: iso_millis(OffsetDateTime::now_utc()),
        link: Kind::Test.link().to_owned(),
    };
    let stored = serde_json::to_string(&payload).map_err(|_| ApiError::bare(Problem::Internal))?;
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                // Already read: a test belongs in the mailbox, not in the inbox's unread count.
                let id: Uuid = sql::query_scalar(
                    "INSERT INTO notifications (org_id, user_id, kind, payload, read_at) \
                     VALUES ($1, $2, $3, $4::jsonb, now()) RETURNING id",
                )
                .bind(org_id)
                .bind(user)
                .bind(Kind::Test.as_str())
                .bind(stored)
                .fetch_one(&mut *c)
                .await?;
                sql::query(
                    "INSERT INTO notification_deliveries (org_id, notification_id, channel, state) \
                     VALUES ($1, $2, 'email', 'pending')",
                )
                .bind(org_id)
                .bind(id)
                .execute(c)
                .await?;
                Ok::<_, ApiError>(())
            })
        })
        .await?;
    Ok(Json(NotificationTestResult {
        state: TestState::Queued,
    }))
}
