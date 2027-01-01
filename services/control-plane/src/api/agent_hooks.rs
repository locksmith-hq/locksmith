//! Whether the workspace keeps agent hooks on (owner decision 2027-01-01).
//!
//! The desktop app adds Locksmith's hook and MCP server to the settings of the agents on a computer when its user turns
//! that on. With this set it is on for every member, and their app does not let them turn it off. The app reads it in
//! `GET /v1/orgs`, for all of the user's workspaces at once: choosing another workspace does not end it.

use axum::Json;
use axum::extract::State;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::extract::ApiJson;
use super::responses::{ReadErrors, WriteErrors};
use crate::app::AppState;
use crate::audit;
use crate::auth::OrgBinding;
use crate::authz::Permission;
use crate::db::sql;
use crate::problem::ApiError;

/// Whether every member's desktop app keeps agent hooks on.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentHooks {
    pub required: bool,
}

#[utoipa::path(
    get,
    path = "/v1/orgs/current/agent-hooks",
    operation_id = "get_agent_hooks",
    tag = "agents",
    summary = "Whether the workspace keeps agent hooks on",
    responses(
        (status = 200, description = "OK", body = AgentHooks),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn get(
    State(state): State<AppState>,
    org: OrgBinding,
) -> Result<Json<AgentHooks>, ApiError> {
    let org_id = org.org_id;
    let required = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let found: Option<bool> =
                    sql::query_scalar("SELECT agent_hooks_required FROM orgs WHERE id = $1")
                        .bind(org_id)
                        .fetch_optional(c)
                        .await?;
                found.ok_or_else(ApiError::not_found)
            })
        })
        .await?;
    Ok(Json(AgentHooks { required }))
}

#[utoipa::path(
    put,
    path = "/v1/orgs/current/agent-hooks",
    operation_id = "set_agent_hooks",
    tag = "agents",
    summary = "Keep agent hooks on for every member, or leave it to each of them",
    description = "While `required` is set, the desktop app of every member adds Locksmith's hook and MCP server to the settings of the agents on their computer, and they cannot turn it off. Unset, each member's own choice counts again.",
    request_body = AgentHooks,
    responses(
        (status = 200, description = "OK", body = AgentHooks),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn put(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiJson(input): ApiJson<AgentHooks>,
) -> Result<Json<AgentHooks>, ApiError> {
    org.require(Permission::AgentsManage)?;
    let required = input.required;
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let changed = sql::query(
                    "UPDATE orgs SET agent_hooks_required = $2, updated_at = now() \
                     WHERE id = $1 AND agent_hooks_required <> $2",
                )
                .bind(org.org_id)
                .bind(required)
                .execute(&mut *c)
                .await?
                .rows_affected()
                    > 0;
                if changed {
                    let event = audit::org_agent_hooks_changed(org.actor(), org.org_id, required);
                    audit::append(&mut *c, org.org_id, &event).await?;
                }
                Ok::<_, ApiError>(())
            })
        })
        .await?;
    Ok(Json(input))
}
