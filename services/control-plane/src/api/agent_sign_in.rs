//! How long an MCP client's agent sign-in lasts (owner decision 2026-12-15).
//!
//! When a person signs an agent in from an MCP client (the OAuth code exchange, [`super::oauth`]), the refresh token
//! it gets works for the workspace's sign-in length, counted from that sign-in (not from the last use, so an unused
//! but leaked refresh token still ends). Owners and admins pick one of the standard periods: 30, 60, 90, 180 or 365
//! days, 90 by default; nothing shorter than a month. A change applies to the next sign-in; an agent signed in already keeps its end. The agent's
//! person is told 7 days before it ends (`agent.sign_in_ending`, [`remind_due`]), and signs it in again from the
//! client.
//!
//! Two more limits (agent data model v2, slice V2b): an MCP client's sign-in that minted no token for
//! `orgs.agent_idle_days` (14, 30, 60 or 90; off; 30 by default) is signed out, and an agent identity's enrollment secret
//! (`smith login --agent`, agent identities) ends `orgs.agent_identity_credential_days` after it was made (90, 180, 365 or 730; 365
//! by default); rotating the secret renews it. Both are checked at token mint on the agent's credential.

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
use crate::authz::Permission;
use crate::db::sql::{self, PgConnection};
use crate::problem::ApiError;

/// The only lengths a workspace may pick (owner decision 2026-12-15: standard periods, nothing very short).
pub const PRESET_DAYS: [i32; 5] = [30, 60, 90, 180, 365];
/// What a workspace that has not chosen gets.
pub const DEFAULT_DAYS: i32 = 90;
/// The agent's person is told this many days before the sign-in ends.
pub const REMIND_DAYS: i32 = 7;
/// The idle limits a workspace may pick, in days; it may also turn the limit off.
pub const IDLE_PRESET_DAYS: [i32; 4] = [14, 30, 60, 90];
/// What a workspace that has not chosen gets.
pub const DEFAULT_IDLE_DAYS: i32 = 30;
/// The lengths an agent identity's enrollment secret may have, in days.
pub const AGENT_IDENTITY_CREDENTIAL_PRESET_DAYS: [i32; 4] = [90, 180, 365, 730];
/// What a workspace that has not chosen gets.
pub const DEFAULT_SERVICE_CREDENTIAL_DAYS: i32 = 365;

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
    /// Idle sign-out: days without a new token after which an MCP client's sign-in ends. `null`: off.
    pub idle_days: Option<i32>,
    /// The idle limits a workspace may pick: 14, 30, 60 or 90 (or off).
    pub idle_presets: Vec<i32>,
    /// Days an agent identity's enrollment secret lasts from when it was made; rotating it renews it.
    pub agent_identity_credential_days: i32,
    /// The lengths a workspace may pick: 90, 180, 365 or 730.
    pub agent_identity_credential_presets: Vec<i32>,
}

/// Each field is optional; a field left out keeps its value.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewAgentSignIn {
    /// 30, 60, 90, 180 or 365.
    #[serde(default)]
    pub days: Option<i32>,
    /// 14, 30, 60 or 90; 0 turns idle sign-out off.
    #[serde(default)]
    pub idle_days: Option<i32>,
    /// 90, 180, 365 or 730.
    #[serde(default)]
    pub agent_identity_credential_days: Option<i32>,
}

/// The bound workspace's three limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Limits {
    pub days: i32,
    pub idle_days: Option<i32>,
    pub agent_identity_credential_days: i32,
}

fn answer(l: Limits) -> AgentSignIn {
    AgentSignIn {
        days: l.days,
        presets: PRESET_DAYS.to_vec(),
        default_days: DEFAULT_DAYS,
        remind_days: REMIND_DAYS,
        idle_days: l.idle_days,
        idle_presets: IDLE_PRESET_DAYS.to_vec(),
        agent_identity_credential_days: l.agent_identity_credential_days,
        agent_identity_credential_presets: AGENT_IDENTITY_CREDENTIAL_PRESET_DAYS.to_vec(),
    }
}

/// The bound workspace's limits.
pub(crate) async fn limits(c: &mut PgConnection, org_id: Uuid) -> Result<Limits, sql::Error> {
    let row: Option<(i32, Option<i32>, i32)> = sql::query_as(
        "SELECT agent_sign_in_days, agent_idle_days, agent_identity_credential_days FROM orgs WHERE id = $1",
    )
    .bind(org_id)
    .fetch_optional(c)
    .await?;
    Ok(row.map_or(
        Limits {
            days: DEFAULT_DAYS,
            idle_days: Some(DEFAULT_IDLE_DAYS),
            agent_identity_credential_days: DEFAULT_SERVICE_CREDENTIAL_DAYS,
        },
        |(days, idle_days, agent_identity_credential_days)| Limits {
            days,
            idle_days,
            agent_identity_credential_days,
        },
    ))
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
    let limits = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move { limits(c, org_id).await })
        })
        .await?;
    Ok(Json(answer(limits)))
}

/// Sets the length for the next sign-ins, the idle sign-out and the agent identity secret length. Owners and admins only.
#[utoipa::path(
    put,
    path = "/v1/orgs/current/agent-sign-in",
    operation_id = "set_agent_sign_in",
    tag = "agents",
    summary = "Set how long an MCP client's agent sign-in lasts, its idle sign-out and the agent identity secret length",
    description = "Each field is optional. `days` applies to the next sign-in of each agent; agents signed in already keep their end. `idle_days` (0: off) applies at once. `agent_identity_credential_days` applies to secrets made or rotated from now on.",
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
    org.require(Permission::AgentsManage)?;
    if input.days.is_some_and(|d| !PRESET_DAYS.contains(&d)) {
        return Err(ApiError::validation(
            "`days` must be 30, 60, 90, 180 or 365",
        ));
    }
    if input
        .idle_days
        .is_some_and(|d| d != 0 && !IDLE_PRESET_DAYS.contains(&d))
    {
        return Err(ApiError::validation(
            "`idle_days` must be 14, 30, 60 or 90, or 0 for off",
        ));
    }
    if input
        .agent_identity_credential_days
        .is_some_and(|d| !AGENT_IDENTITY_CREDENTIAL_PRESET_DAYS.contains(&d))
    {
        return Err(ApiError::validation(
            "`agent_identity_credential_days` must be 90, 180, 365 or 730",
        ));
    }
    let limits = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let before = limits(c, org.org_id).await?;
                let after = Limits {
                    days: input.days.unwrap_or(before.days),
                    idle_days: input
                        .idle_days
                        .map_or(before.idle_days, |d| (d != 0).then_some(d)),
                    agent_identity_credential_days: input
                        .agent_identity_credential_days
                        .unwrap_or(before.agent_identity_credential_days),
                };
                if before == after {
                    return Ok::<_, ApiError>(after);
                }
                sql::query(
                    "UPDATE orgs SET agent_sign_in_days = $2, agent_idle_days = $3, agent_identity_credential_days = $4 \
                     WHERE id = $1",
                )
                .bind(org.org_id)
                .bind(after.days)
                .bind(after.idle_days)
                .bind(after.agent_identity_credential_days)
                .execute(&mut *c)
                .await?;
                if after.days != before.days {
                    let event = audit::org_agent_sign_in_changed(
                        org.actor(),
                        org.org_id,
                        i64::from(after.days),
                    );
                    audit::append(&mut *c, org.org_id, &event).await?;
                }
                if after.idle_days != before.idle_days {
                    let event = audit::org_agent_idle_changed(
                        org.actor(),
                        org.org_id,
                        i64::from(after.idle_days.unwrap_or(0)),
                    );
                    audit::append(&mut *c, org.org_id, &event).await?;
                }
                if after.agent_identity_credential_days != before.agent_identity_credential_days {
                    let event = audit::org_credential_days_changed(
                        org.actor(),
                        org.org_id,
                        i64::from(after.agent_identity_credential_days),
                    );
                    audit::append(&mut *c, org.org_id, &event).await?;
                }
                Ok(after)
            })
        })
        .await?;
    Ok(Json(answer(limits)))
}

/// Writes `agent.sign_in_ending` once for each agent of the bound org whose sign-in ends within [`REMIND_DAYS`], so
/// the fan-out tells its person. Run before each fan-out pass; each agent is told once per sign-in (a new sign-in is a
/// new credential, not yet reminded).
pub(crate) async fn remind_due(c: &mut PgConnection, org_id: Uuid) -> Result<u64, sql::Error> {
    let due: Vec<(Uuid, i64)> = sql::query_as(
        "UPDATE agent_credentials SET reminded_at = now() \
         WHERE kind = 'oauth' AND revoked_at IS NULL AND reminded_at IS NULL \
           AND expires_at > now() AND expires_at <= now() + make_interval(days => $1) \
         RETURNING agent_id, greatest(1, ceil(extract(epoch FROM expires_at - now()) / 86400))::bigint",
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
