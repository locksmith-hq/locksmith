//! Limits of an agent and of one grant.

use super::*;

/// Limits to set; `null` takes them off.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SetLimits {
    #[schema(value_type = Option<Limits>)]
    pub limits: Option<Limits>,
}

/// The document as stored, after the rules every document keeps.
pub(crate) fn limits_json(limits: Option<&Limits>) -> Result<Option<String>, ApiError> {
    match limits {
        None => Ok(None),
        Some(l) => {
            l.validate().map_err(ApiError::validation)?;
            serde_json::to_string(l)
                .map(Some)
                .map_err(|_| ApiError::validation("invalid `limits`"))
        }
    }
}

#[utoipa::path(
    put,
    path = "/v1/agents/{agent_id}/limits",
    operation_id = "set_agent_limits",
    tag = "agents",
    summary = "Limit what an agent can do",
    description = "Rules on every call the agent relays, whatever grant it uses (its person's access included): by method, upstream host and path, each allows (optionally at most so many calls a second, minute or hour), waits for a person's approval or denies. The first matching rule decides; once there is a rule, a call that matches none is denied. The rules speak of HTTP calls: a version 2 document also says what holds for Git (`approve_delete` asks before a push that removes a branch or tag, or may drop commits), databases, cloud credentials and MCP servers, and a version 1 document with rules refuses these. `null` takes the limits off. Workspace owners and admins, and the agent's own users; limits an owner or admin set can be changed or taken off only by an owner or admin (`403`). The gateway applies a change within its grant cache (10 seconds); a rate is counted by each gateway on its own.",
    params(("agent_id" = Uuid, Path, description = "Agent id")),
    request_body = SetLimits,
    responses(
        (status = 200, description = "The agent with its limits", body = Agent),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn set_agent_limits(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(agent_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<SetLimits>,
) -> Result<Json<Agent>, ApiError> {
    let stored = limits_json(input.limits.as_ref())?;
    let limits = input.limits;
    let rules = limits.as_ref().map(|l| l.rules.len());
    let agent = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let people = agent_rights::agent_people(c, agent_id)
                    .await?
                    .ok_or_else(ApiError::not_found)?;
                let by_admin: bool =
                    sql::query_scalar("SELECT limits_by_admin FROM agents WHERE id = $1 FOR UPDATE")
                        .bind(agent_id)
                        .fetch_optional(&mut *c)
                        .await?
                        .ok_or_else(ApiError::not_found)?;
                let admin = agent_rights::may_limit(&org, &people, by_admin)?;
                let row = sql::query(concat!(
                    "UPDATE agents SET limits = $2::text::jsonb, limits_by_admin = $3, updated_at = now() \
                     WHERE id = $1 RETURNING ",
                    agent_cols!()
                ))
                .bind(agent_id)
                .bind(stored)
                .bind(admin && rules.is_some())
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                if admin && rules.is_some() {
                    super::super::agent_approvals::end_own_passes(c, agent_id, &people, org.user).await?;
                }
                let agent = agent_from_row(&row)?;
                audit::append(c, org.org_id, &audit::agent_limited(org.actor(), agent_id, limits.as_ref()))
                    .await?;
                Ok::<_, ApiError>(agent)
            })
        })
        .await?;
    tracing::info!(agent_id = %agent_id, rules = rules.unwrap_or(0), "agent limits set");
    Ok(Json(agent))
}

/// What a grant's limits answer: its id and the limits now on it.
#[derive(Debug, Serialize, ToSchema)]
pub struct GrantLimits {
    pub grant_id: Uuid,
    pub agent_id: Uuid,
    #[schema(value_type = Option<Limits>, required = true)]
    pub limits: Option<Limits>,
}

#[utoipa::path(
    put,
    path = "/v1/agents/{agent_id}/grants/{grant_id}/limits",
    operation_id = "set_agent_grant_limits",
    tag = "agents",
    summary = "Limit what an agent can do with one grant",
    description = "The same rules as an agent's limits, on one grant: a key, or a whole environment or project. Both the agent's and the grant's limits must allow a call. Limits an owner or admin set on a whole environment or project also hold for a key in it that the agent has a grant of its own on, unless an owner or admin set limits on that grant too. A key an agent gets from its person is no grant of its own: limit the agent instead (`404`). Workspace owners and admins, and the agent's own users; limits an owner or admin set can be changed or taken off only by an owner or admin (`403`).",
    params(("agent_id" = Uuid, Path, description = "Agent id"), ("grant_id" = Uuid, Path, description = "Grant id")),
    request_body = SetLimits,
    responses(
        (status = 200, description = "The grant's limits", body = GrantLimits),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn set_grant_limits(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath((agent_id, grant_id)): ApiPath<(Uuid, Uuid)>,
    ApiJson(input): ApiJson<SetLimits>,
) -> Result<Json<GrantLimits>, ApiError> {
    let stored = limits_json(input.limits.as_ref())?;
    let limits = input.limits;
    let rules = limits.as_ref().map(|l| l.rules.len());
    let limits = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let people = agent_rights::agent_people(c, agent_id)
                    .await?
                    .ok_or_else(ApiError::not_found)?;
                let by_admin: bool = sql::query_scalar(
                    "SELECT limits_by_admin FROM agent_grants WHERE id = $1 AND agent_id = $2 FOR UPDATE",
                )
                .bind(grant_id)
                .bind(agent_id)
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                let admin = agent_rights::may_limit(&org, &people, by_admin)?;
                sql::query(
                    "UPDATE agent_grants SET limits = $3::text::jsonb, limits_by_admin = $4 \
                     WHERE id = $1 AND agent_id = $2",
                )
                .bind(grant_id)
                .bind(agent_id)
                .bind(stored)
                .bind(admin && rules.is_some())
                .execute(&mut *c)
                .await?;
                if admin && rules.is_some() {
                    super::super::agent_approvals::end_own_passes(c, agent_id, &people, org.user).await?;
                }
                audit::append(
                    c,
                    org.org_id,
                    &audit::grant_limited(org.actor(), grant_id, agent_id, limits.as_ref()),
                )
                .await?;
                Ok::<_, ApiError>(limits)
            })
        })
        .await?;
    tracing::info!(agent_id = %agent_id, grant_id = %grant_id, rules = rules.unwrap_or(0), "grant limits set");
    Ok(Json(GrantLimits {
        grant_id,
        agent_id,
        limits,
    }))
}
