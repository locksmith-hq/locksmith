//! Every agent against every server: the access map.

use super::*;

// ---------------------------------------------------------------------------------------------------------------
// Access across servers: what an agent reaches on every server, a map of agents by servers, and the rules that
// name a project or the caller.

/// Most agents one map lists; `truncated` says there were more.
const MAX_MAP_AGENTS: i64 = 200;

/// Every server's tools and rules, read once for the views that span servers.
pub(super) struct Everything {
    servers: Vec<McpServer>,
    rules: std::collections::BTreeMap<Uuid, Vec<mcp_access::Rule>>,
    changes: std::collections::BTreeMap<Uuid, mcp_access::ChangePolicy>,
    tools: std::collections::BTreeMap<Uuid, Vec<mcp_access::StoredTool>>,
    /// The plan approves calls one by one ([`approvals_on`]).
    approvals: bool,
}

pub(super) async fn everything(c: &mut PgConnection, org_id: Uuid) -> Result<Everything, ApiError> {
    let rows = sql::query(concat!(
        "SELECT ",
        server_columns!(),
        " FROM mcp_servers ORDER BY slug LIMIT $1"
    ))
    .bind(MAX_SERVERS)
    .fetch_all(&mut *c)
    .await?;
    let servers = rows
        .iter()
        .map(server_from_row)
        .collect::<Result<Vec<_>, _>>()?;
    let ceilings: std::collections::BTreeMap<Uuid, GrantMax> = servers
        .iter()
        .map(|s| (s.id, s.project_grant_max))
        .collect();
    let mut rules: std::collections::BTreeMap<Uuid, Vec<mcp_access::Rule>> =
        std::collections::BTreeMap::new();
    let rows = sql::query(concat!(
        "SELECT ",
        rule_columns!(),
        " FROM mcp_access_rules WHERE request_id IS NULL OR expires_at > now() \
         ORDER BY request_id IS NOT NULL, server_id, created_at, id LIMIT $1"
    ))
    .bind(MAX_SERVERS * MAX_RULES + MAX_REQUESTED)
    .fetch_all(&mut *c)
    .await?;
    for r in &rows {
        let server: Uuid = r.try_get("server_id")?;
        if let Some(ceiling) = ceilings.get(&server) {
            rules
                .entry(server)
                .or_default()
                .push(eval_rule(r, *ceiling)?);
        }
    }
    let changes = servers
        .iter()
        .map(|s| Ok::<_, ApiError>((s.id, s.when_tool_changes.eval()?)))
        .collect::<Result<_, _>>()?;
    let mut tools: std::collections::BTreeMap<Uuid, Vec<mcp_access::StoredTool>> =
        std::collections::BTreeMap::new();
    let rows = sql::query(concat!(
        "SELECT server_id, ",
        stored_tool_columns!(),
        " FROM mcp_server_tools ORDER BY server_id, name LIMIT $1"
    ))
    .bind(MAX_SERVERS * MAX_TOOLS as i64)
    .fetch_all(&mut *c)
    .await?;
    for r in &rows {
        tools
            .entry(r.try_get("server_id")?)
            .or_default()
            .push(stored_tool(r)?);
    }
    Ok(Everything {
        servers,
        rules,
        changes,
        tools,
        approvals: approvals_on(c, org_id).await?,
    })
}

impl Everything {
    /// The agent's reach and decisions on one server.
    fn decide(
        &self,
        caller: &mcp_access::Caller,
        server: &McpServer,
        now: OffsetDateTime,
    ) -> (bool, Vec<(String, mcp_access::Verdict)>) {
        let rules = self.rules.get(&server.id).map(Vec::as_slice).unwrap_or(&[]);
        let on = server_on(server);
        let holds_all = mcp_access::ChangePolicy::default();
        let decides = mcp_access::ServerAccess {
            enabled: on,
            defaults: &server.default_access,
            rules,
            changes: self.changes.get(&server.id).unwrap_or(&holds_all),
            approvals: self.approvals,
        };
        let tools = self
            .tools
            .get(&server.id)
            .map(|ts| {
                ts.iter()
                    .map(|t| (t.name.clone(), decides.verdict(caller, t, now)))
                    .collect()
            })
            .unwrap_or_default();
        (
            mcp_access::reachable_with(caller, on, &server.default_access, rules, now),
            tools,
        )
    }
}

/// Whether the caller may look at this agent's access: a workspace manager, one of the agent's own people, or
/// someone with a role on a project the agent works in. Anyone else gets `404`, as for an agent that is not there.
pub(super) async fn may_see_agent(
    c: &mut PgConnection,
    org: &OrgBinding,
    access: &Access,
    agent_id: Uuid,
    caller: &mcp_access::Caller,
) -> Result<(), ApiError> {
    if org.has(Permission::AgentsView) {
        return Ok(());
    }
    let people = crate::agent_rights::agent_people(c, agent_id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    if crate::agent_rights::owns(org, &people) {
        return Ok(());
    }
    let scope = access.scope(c).await?;
    if caller.projects.iter().any(|p| scope.role_on(*p).is_some()) {
        return Ok(());
    }
    Err(ApiError::not_found())
}

/// One server, as the views that span servers name it.
#[derive(Debug, Serialize, ToSchema)]
pub struct McpServerRef {
    pub server_id: Uuid,
    pub slug: String,
    pub display_name: String,
    /// The catalog entry, whose logo the console knows; `null` for a custom server.
    #[schema(required = true)]
    pub catalog_key: Option<String>,
    /// A custom server's uploaded logo.
    #[schema(required = true)]
    pub icon: Option<String>,
    /// On, and holding its secret when it needs one.
    pub serving: bool,
}

impl McpServerRef {
    fn of(s: &McpServer) -> Self {
        Self {
            server_id: s.id,
            slug: s.slug.clone(),
            display_name: s.display_name.clone(),
            catalog_key: s.catalog_key.clone(),
            icon: s.icon.clone(),
            serving: server_on(s),
        }
    }
}

/// What an agent gets on one server.
#[derive(Debug, Serialize, ToSchema)]
pub struct McpServerAccess {
    pub server: McpServerRef,
    /// Whether the agent sees the server at all.
    pub reachable: bool,
    pub tools: Vec<ToolAnswer>,
}

/// What an agent gets on every server, by slug.
#[derive(Debug, Serialize, ToSchema)]
pub struct AgentMcpAccess {
    pub agent_id: Uuid,
    pub servers: Vec<McpServerAccess>,
}

/// One agent's access on every MCP server. Owners and admins see any agent; anyone else sees their own agents and
/// the agents of the projects they have a role on.
#[utoipa::path(
    get,
    path = "/v1/mcp-access/agents/{agent_id}",
    operation_id = "get_agent_mcp_access",
    tag = "mcp",
    summary = "What an agent gets on every MCP server",
    params(("agent_id" = String, Path, description = "Agent id")),
    responses(
        (status = 200, description = "By server slug", body = AgentMcpAccess),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn agent_access(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(agent_id): ApiPath<Uuid>,
) -> Result<Json<AgentMcpAccess>, ApiError> {
    let source = state.project_access();
    let access = state.access(org);
    let out = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let caller = match caller_of(c, &source, org.org_id, agent_id).await {
                    Ok(caller) => caller,
                    Err(_) => return Err(ApiError::not_found()),
                };
                may_see_agent(c, &org, &access, agent_id, &caller).await?;
                let all = everything(c, org.org_id).await?;
                let now = OffsetDateTime::now_utc();
                let servers = all
                    .servers
                    .iter()
                    .map(|s| {
                        let (reachable, tools) = all.decide(&caller, s, now);
                        McpServerAccess {
                            server: McpServerRef::of(s),
                            reachable,
                            tools: tools.into_iter().map(|(n, d)| answer(n, d)).collect(),
                        }
                    })
                    .collect();
                Ok::<_, ApiError>(AgentMcpAccess { agent_id, servers })
            })
        })
        .await?;
    Ok(Json(out))
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct MapQuery {
    /// Only the agents that work in this project (the caller needs a role on it).
    pub project_id: Option<Uuid>,
    /// Only the caller's own agents.
    pub mine: Option<bool>,
}

/// An agent on the map.
#[derive(Debug, Serialize, ToSchema)]
pub struct McpMapAgent {
    pub agent_id: Uuid,
    pub name: String,
    /// The person who connected it; `null` for an agent identity.
    #[schema(required = true)]
    pub person_id: Option<Uuid>,
}

/// What one agent gets on one server, counted by tool.
#[derive(Debug, Serialize, ToSchema)]
pub struct McpMapCell {
    pub agent_id: Uuid,
    pub server_id: Uuid,
    pub reachable: bool,
    /// Tools the agent calls freely.
    pub allow: u32,
    /// Tools each call of which waits for a person.
    pub approve: u32,
    /// Tools the agent does not see.
    pub hidden: u32,
}

/// Agents by servers: a cell for every pair.
#[derive(Debug, Serialize, ToSchema)]
pub struct McpAccessMap {
    pub servers: Vec<McpServerRef>,
    pub agents: Vec<McpMapAgent>,
    pub cells: Vec<McpMapCell>,
    /// More agents matched than the map lists (200).
    pub truncated: bool,
}

/// The agents `q` names, by name, one more than the map lists.
async fn map_agents(
    c: &mut PgConnection,
    org: &OrgBinding,
    access: &Access,
    source: &Arc<dyn ProjectAccessSource>,
    q: &MapQuery,
) -> Result<Vec<(Uuid, String, Option<Uuid>)>, ApiError> {
    macro_rules! agents_where {
        ($w:literal) => {
            concat!(
                "SELECT a.id, a.name, p.connected_by FROM agents a \
                 LEFT JOIN agent_profiles p ON p.org_id = a.org_id AND p.agent_id = a.id ",
                $w
            )
        };
    }
    let mine = q.mine.unwrap_or(false);
    let rows: Vec<(Uuid, String, Option<Uuid>)> = match (q.project_id, mine) {
        (Some(_), true) => {
            return Err(ApiError::validation(
                "give `project_id` or `mine`, not both",
            ));
        }
        (None, true) => {
            let me = org
                .user
                .ok_or_else(|| ApiError::validation("`mine` needs a signed-in person"))?;
            sql::query_as(agents_where!(
                "WHERE a.created_by = $1 OR p.connected_by = $1 \
                   OR EXISTS (SELECT 1 FROM agent_oauth_codes o WHERE o.agent_id = a.id AND o.created_by = $1) \
                 ORDER BY a.name LIMIT $2"
            ))
            .bind(me)
            .bind(MAX_MAP_AGENTS + 1)
            .fetch_all(&mut *c)
            .await?
        }
        (Some(project), false) => {
            if !org.has(Permission::AgentsView) {
                access
                    .scope(c)
                    .await?
                    .require(project, crate::project_access::ProjectRole::Viewer)?;
            }
            let ended = policy::ended_with_giver(
                c,
                source,
                org.org_id,
                policy::Passed {
                    agents: None,
                    keys: Some(&[]),
                },
            )
            .await?;
            sql::query_as(agents_where!(
                "WHERE EXISTS (SELECT 1 FROM agent_grants g WHERE g.secret_id IS NULL AND g.agent_id = a.id \
                     AND g.project_id = $1 AND g.id <> ALL($3) AND (g.expires_at IS NULL OR g.expires_at > now())) \
                   OR EXISTS (SELECT 1 FROM project_members m WHERE m.project_id = $1 \
                     AND (m.user_id = p.connected_by OR m.group_id IN \
                       (SELECT gm.group_id FROM group_members gm WHERE gm.user_id = p.connected_by))) \
                 ORDER BY a.name LIMIT $2"
            ))
            .bind(project)
            .bind(MAX_MAP_AGENTS + 1)
            .bind(&ended)
            .fetch_all(&mut *c)
            .await?
        }
        (None, false) => {
            org.require(Permission::AgentsView)?;
            sql::query_as(agents_where!("ORDER BY a.name LIMIT $1"))
                .bind(MAX_MAP_AGENTS + 1)
                .fetch_all(&mut *c)
                .await?
        }
    };
    Ok(rows)
}

/// A map of agents by MCP servers: how many tools each agent calls freely, after approval, or not at all. With no
/// filter it lists every agent, for owners and admins; `project_id` lists a project's agents for anyone with a role
/// on it; `mine` lists the caller's own agents.
#[utoipa::path(
    get,
    path = "/v1/mcp-access/map",
    operation_id = "get_mcp_access_map",
    tag = "mcp",
    summary = "Agents by MCP servers",
    params(MapQuery),
    responses(
        (status = 200, description = "Agents by name, servers by slug", body = McpAccessMap),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn access_map(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiQuery(q): ApiQuery<MapQuery>,
) -> Result<Json<McpAccessMap>, ApiError> {
    let source = state.project_access();
    let access = state.access(org);
    let out = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let mut agents = map_agents(c, &org, &access, &source, &q).await?;
                let truncated = agents.len() as i64 > MAX_MAP_AGENTS;
                agents.truncate(MAX_MAP_AGENTS as usize);
                let all = everything(c, org.org_id).await?;
                let now = OffsetDateTime::now_utc();
                let mut cells = Vec::with_capacity(agents.len() * all.servers.len());
                let ids: Vec<Uuid> = agents.iter().map(|(id, _, _)| *id).collect();
                let callers = callers_of(c, &source, org.org_id, &ids).await?;
                for (agent_id, _, _) in &agents {
                    let caller = callers
                        .get(agent_id)
                        .cloned()
                        .ok_or_else(ApiError::not_found)?;
                    for s in &all.servers {
                        let (reachable, tools) = all.decide(&caller, s, now);
                        let mut cell = McpMapCell {
                            agent_id: *agent_id,
                            server_id: s.id,
                            reachable,
                            allow: 0,
                            approve: 0,
                            hidden: 0,
                        };
                        for (_, d) in &tools {
                            match d.decision {
                                mcp_access::Decision::Allow { .. } => cell.allow += 1,
                                mcp_access::Decision::Approve { .. } => cell.approve += 1,
                                mcp_access::Decision::Hide { .. } => cell.hidden += 1,
                            }
                        }
                        cells.push(cell);
                    }
                }
                Ok::<_, ApiError>(McpAccessMap {
                    servers: all.servers.iter().map(McpServerRef::of).collect(),
                    agents: agents
                        .into_iter()
                        .map(|(agent_id, name, person_id)| McpMapAgent {
                            agent_id,
                            name,
                            person_id,
                        })
                        .collect(),
                    cells,
                    truncated,
                })
            })
        })
        .await?;
    Ok(Json(out))
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct RulesQuery {
    /// The rules whose subject is this project (the caller needs a role on it).
    pub project_id: Option<Uuid>,
    /// The rules that name the caller, a group they are in, or one of their own agents.
    pub mine: Option<bool>,
}

/// Rules on every server that name one project, or the caller. One of `project_id` and `mine` is needed.
#[utoipa::path(
    get,
    path = "/v1/mcp-rules",
    operation_id = "list_mcp_rules_across_servers",
    tag = "mcp",
    summary = "Rules that name a project or the caller, on every server",
    params(RulesQuery),
    responses(
        (status = 200, description = "Oldest first", body = McpRuleList),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn rules_across(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiQuery(q): ApiQuery<RulesQuery>,
) -> Result<Json<McpRuleList>, ApiError> {
    let access = state.access(org);
    let items = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let rows = match (q.project_id, q.mine.unwrap_or(false)) {
                    (Some(project), false) => {
                        if !org.has(Permission::AgentsView) {
                            access.scope(c).await?.require(
                                project,
                                crate::project_access::ProjectRole::Viewer,
                            )?;
                        }
                        sql::query(concat!(
                            "SELECT ",
                            rule_columns!(),
                            " FROM mcp_access_rules WHERE project_id = $1 ORDER BY created_at, id LIMIT $2"
                        ))
                        .bind(project)
                        .bind(MAX_RULES)
                        .fetch_all(&mut *c)
                        .await?
                    }
                    (None, true) => {
                        let me = org.user.ok_or_else(|| {
                            ApiError::validation("`mine` needs a signed-in person")
                        })?;
                        sql::query(concat!(
                            "SELECT ",
                            rule_columns!(),
                            " FROM mcp_access_rules WHERE (user_id = $1 \
                               OR group_id IN (SELECT group_id FROM group_members WHERE user_id = $1) \
                               OR agent_id IN (SELECT a.id FROM agents a \
                                 LEFT JOIN agent_profiles p ON p.org_id = a.org_id AND p.agent_id = a.id \
                                 WHERE a.created_by = $1 OR p.connected_by = $1)) \
                               AND (request_id IS NULL OR expires_at > now()) \
                             ORDER BY request_id IS NOT NULL, created_at, id LIMIT $2"
                        ))
                        .bind(me)
                        .bind(MAX_RULES)
                        .fetch_all(&mut *c)
                        .await?
                    }
                    _ => {
                        return Err(ApiError::validation(
                            "give one of `project_id` and `mine`",
                        ));
                    }
                };
                rows.iter()
                    .map(rule_from_row)
                    .collect::<Result<Vec<_>, _>>()
            })
        })
        .await?;
    Ok(Json(McpRuleList { items }))
}
