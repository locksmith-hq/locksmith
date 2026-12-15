//! How long an MCP client's agent sign-in lasts (owner decision 2026-12-15).
//!
//! When a person signs an agent in from an MCP client (the OAuth code exchange, [`super::oauth`]), the refresh token
//! it gets works for the workspace's sign-in length, counted from that sign-in (not from the last use, so an unused
//! but leaked refresh token still ends). Owners and admins pick one of the standard periods: 30, 60, 90, 180 or 365
//! days, 90 by default; nothing shorter than a month. A change applies to the next sign-in; an agent signed in already keeps its end. The agent's
//! person is told 7 days before it ends (`agent.sign_in_ending`, [`remind_due`]), and signs it in again from the
//! client. Agents enrolled with a registration secret (`smith login --agent`, service agents) have no end.

use axum::Json;
use axum::extract::State;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::extract::ApiJson;
use super::responses::{ReadErrors, WriteErrors};
use crate::app::AppState;
use crate::audit;
use crate::auth::OrgBinding;
use crate::db::sql::{self, PgConnection};
use crate::problem::ApiError;

/// The only lengths a workspace may pick (owner decision 2026-12-15: standard periods, nothing very short).
pub const PRESET_DAYS: [i32; 5] = [30, 60, 90, 180, 365];
/// What a workspace that has not chosen gets.
pub const DEFAULT_DAYS: i32 = 90;
/// The agent's person is told this many days before the sign-in ends.
pub const REMIND_DAYS: i32 = 7;

/// The workspace's agent sign-in length.
#[derive(Debug, Serialize, ToSchema)]
pub struct AgentSignIn {
    /// Days an MCP client's agent sign-in lasts, counted from the sign-in.
    pub days: i32,
    /// The lengths a workspace may pick: 30, 60, 90, 180 or 365.
    pub presets: Vec<i32>,
    pub default_days: i32,
    /// Days before the end that the agent's person is told.
    pub remind_days: i32,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewAgentSignIn {
    /// 30, 60, 90, 180 or 365.
    pub days: i32,
}

fn answer(days: i32) -> AgentSignIn {
    AgentSignIn {
        days,
        presets: PRESET_DAYS.to_vec(),
        default_days: DEFAULT_DAYS,
        remind_days: REMIND_DAYS,
    }
}

/// The bound workspace's length in days.
pub(crate) async fn days(c: &mut PgConnection, org_id: Uuid) -> Result<i32, sql::Error> {
    Ok(
        sql::query_scalar("SELECT agent_sign_in_days FROM orgs WHERE id = $1")
            .bind(org_id)
            .fetch_optional(c)
            .await?
            .unwrap_or(DEFAULT_DAYS),
    )
}

#[utoipa::path(
    get,
    path = "/v1/orgs/current/agent-sign-in",
    operation_id = "get_agent_sign_in",
    tag = "agents",
    summary = "How long an MCP client's agent sign-in lasts",
    responses(
        (status = 200, description = "OK", body = AgentSignIn),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn get(
    State(state): State<AppState>,
    org: OrgBinding,
) -> Result<Json<AgentSignIn>, ApiError> {
    let org_id = org.org_id;
    let days = state
        .db()
        .with_org(org, move |c| Box::pin(async move { days(c, org_id).await }))
        .await?;
    Ok(Json(answer(days)))
}

/// Sets the length for the next sign-ins. Owners and admins only.
#[utoipa::path(
    put,
    path = "/v1/orgs/current/agent-sign-in",
    operation_id = "set_agent_sign_in",
    tag = "agents",
    summary = "Set how long an MCP client's agent sign-in lasts",
    description = "Applies to the next sign-in of each agent; agents signed in already keep their end.",
    request_body = NewAgentSignIn,
    responses(
        (status = 200, description = "OK", body = AgentSignIn),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn put(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiJson(input): ApiJson<NewAgentSignIn>,
) -> Result<Json<AgentSignIn>, ApiError> {
    org.require_owner_or_admin()?;
    if !PRESET_DAYS.contains(&input.days) {
        return Err(ApiError::validation(
            "`days` must be 30, 60, 90, 180 or 365",
        ));
    }
    let days = input.days;
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let before = self::days(c, org.org_id).await?;
                if before == days {
                    return Ok::<_, ApiError>(());
                }
                sql::query("UPDATE orgs SET agent_sign_in_days = $2 WHERE id = $1")
                    .bind(org.org_id)
                    .bind(days)
                    .execute(&mut *c)
                    .await?;
                let event =
                    audit::org_agent_sign_in_changed(org.actor(), org.org_id, i64::from(days));
                audit::append(c, org.org_id, &event).await?;
                Ok(())
            })
        })
        .await?;
    Ok(Json(answer(days)))
}

/// Writes `agent.sign_in_ending` once for each agent of the bound org whose sign-in ends within [`REMIND_DAYS`], so
/// the fan-out tells its person. Run before each fan-out pass; each agent is told once per sign-in (a new sign-in
/// clears `sign_in_reminded_at`).
pub(crate) async fn remind_due(c: &mut PgConnection, org_id: Uuid) -> Result<u64, sql::Error> {
    let due: Vec<(Uuid, i64)> = sql::query_as(
        "UPDATE agents SET sign_in_reminded_at = now() \
         WHERE signed_in_until IS NOT NULL AND sign_in_reminded_at IS NULL \
           AND signed_in_until > now() AND signed_in_until <= now() + make_interval(days => $1) \
         RETURNING id, greatest(1, ceil(extract(epoch FROM signed_in_until - now()) / 86400))::bigint",
    )
    .bind(REMIND_DAYS)
    .fetch_all(&mut *c)
    .await?;
    for (agent_id, days_left) in &due {
        let event = audit::agent_sign_in_ending(*agent_id, *days_left);
        audit::append(&mut *c, org_id, &event).await?;
    }
    Ok(due.len() as u64)
}
