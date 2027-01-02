//! What a change of the rules would open and close.

use super::*;

/// A change to try before saving it: new defaults, an exception to add, an exception to remove, or any mix. Leave all
/// out to see only which exceptions change nothing today.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AccessPreviewRequest {
    pub default_access: Option<Defaults>,
    pub add_rule: Option<NewMcpRuleBody>,
    pub remove_rule_id: Option<Uuid>,
}

/// One agent's answer on one tool that the change would move.
#[derive(Debug, Serialize, ToSchema)]
pub struct AccessChange {
    pub agent_id: Uuid,
    pub agent_name: String,
    pub tool: String,
    pub before: ToolDecision,
    pub after: ToolDecision,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AccessPreview {
    /// The answers that would move, agents by name then tools by name; at most 500.
    pub changes: Vec<AccessChange>,
    /// How many agents would gain or lose anything.
    pub agents_changed: usize,
    /// How many agents were checked.
    pub agents_checked: usize,
    /// The workspace has more agents, or more changes, than were checked or listed.
    pub truncated: bool,
    /// Exceptions that, after the change, decide nothing differently from what agents would get without them: the
    /// defaults or a broader exception already give the same. Worth a look, never removed by themselves. `null` when
    /// the server has too many rules, tools and agents to work it out in one answer.
    #[schema(required = true)]
    pub unchanged_by: Option<Vec<Uuid>>,
}

const MAX_PREVIEW_CHANGES: usize = 500;

/// About how many single decisions one preview may make before it stops checking more agents.
const PREVIEW_BUDGET: usize = 40_000_000;

/// What a change to the server's defaults or exceptions would do, before anyone saves it: every agent of the workspace
/// against every known tool, before and after. Owners, admins and the server's stewards only, since it shows every
/// agent's access.
#[utoipa::path(
    post,
    path = "/v1/mcp-servers/{server_id}/access-preview",
    operation_id = "preview_mcp_access",
    tag = "mcp",
    summary = "Preview what a change to a server's access would do",
    params(("server_id" = String, Path, description = "Server id")),
    request_body = AccessPreviewRequest,
    responses(
        (status = 200, description = "OK", body = AccessPreview),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn preview(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(server_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<AccessPreviewRequest>,
) -> Result<Json<AccessPreview>, ApiError> {
    let source = state.project_access();
    let out = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let server = load_server(c, server_id, false).await?;
                if power(c, &org, server.steward_group_id).await? == Power::Member {
                    return Err(org.refused(Permission::McpRules, ApiError::forbidden()));
                }
                let before_rules = eval_rules(c, &server).await?;
                let mut after_rules = before_rules.clone();
                if let Some(id) = input.remove_rule_id {
                    let len = after_rules.len();
                    after_rules.retain(|r| r.id != id);
                    if after_rules.len() == len {
                        return Err(ApiError::validation(
                            "`remove_rule_id` is not a rule of this server",
                        ));
                    }
                }
                if let Some(body) = input.add_rule {
                    let mut rule = body.resolve(c).await?;
                    checked_shape(&mut rule)?;
                    let guardrail = guardrail_of(&rule)?;
                    require_subject(c, rule.subject_kind, rule.subject_id).await?;
                    let trial = McpRule {
                        id: Uuid::nil(),
                        server_id,
                        subject_kind: rule.subject_kind,
                        subject_id: rule.subject_id,
                        tools: rule.tools,
                        risk_max: rule.risk_max,
                        tool_names: rule.tool_names.unwrap_or_default(),
                        effect: rule.effect,
                        guardrail,
                        expires_at: rule.expires_at,
                        reason: None,
                        created_by: org.user,
                        created_at: OffsetDateTime::now_utc(),
                        request_id: None,
                    };
                    after_rules.push(eval_of(&trial, None)?);
                }
                let before_defaults = server.default_access;
                let after_defaults = input.default_access.unwrap_or(before_defaults);
                let tools: Vec<mcp_access::StoredTool> = sql::query(concat!(
                    "SELECT ",
                    stored_tool_columns!(),
                    " FROM mcp_server_tools WHERE server_id = $1 ORDER BY name LIMIT $2"
                ))
                .bind(server_id)
                .bind(MAX_TOOLS as i64)
                .fetch_all(&mut *c)
                .await?
                .iter()
                .map(stored_tool)
                .collect::<Result<_, _>>()?;
                let per_agent =
                    tools.len().max(1) * (before_rules.len() + after_rules.len()).max(1);
                let max_agents = (PREVIEW_BUDGET / per_agent).clamp(1, 5000);
                let agents: Vec<(Uuid, String)> =
                    sql::query_as("SELECT id, name FROM agents ORDER BY name, id LIMIT $1")
                        .bind(max_agents as i64 + 1)
                        .fetch_all(&mut *c)
                        .await?;
                let mut truncated = agents.len() > max_agents;
                let agents = &agents[..agents.len().min(max_agents)];
                let ids: Vec<Uuid> = agents.iter().map(|(id, _)| *id).collect();
                let callers = callers_of(c, &source, org.org_id, &ids).await?;
                let enabled = server_on(&server);
                let approvals = approvals_on(c, org.org_id).await?;
                let now = OffsetDateTime::now_utc();
                let on_change = server.when_tool_changes.eval()?;
                let decision = |caller: &mcp_access::Caller,
                                defaults: &Defaults,
                                rules: &[mcp_access::Rule],
                                tool: &mcp_access::StoredTool| {
                    let decides = mcp_access::ServerAccess {
                        enabled,
                        defaults,
                        rules,
                        changes: &on_change,
                        approvals,
                    };
                    answer(String::new(), decides.verdict(caller, tool, now)).decision
                };
                let mut changes = Vec::new();
                let mut agents_changed = 0;
                for (agent_id, agent_name) in agents {
                    let Some(caller) = callers.get(agent_id) else {
                        continue;
                    };
                    let mut moved = false;
                    for tool in &tools {
                        let before = decision(caller, &before_defaults, &before_rules, tool);
                        let after = decision(caller, &after_defaults, &after_rules, tool);
                        if before != after {
                            moved = true;
                            if changes.len() < MAX_PREVIEW_CHANGES {
                                changes.push(AccessChange {
                                    agent_id: *agent_id,
                                    agent_name: agent_name.clone(),
                                    tool: tool.name.clone(),
                                    before,
                                    after,
                                });
                            } else {
                                truncated = true;
                            }
                        }
                    }
                    if moved {
                        agents_changed += 1;
                    }
                }
                // An exception changes nothing when, without it, every checked agent gets the same on every tool.
                let rule_work = per_agent * after_rules.len() * agents.len();
                let unchanged_by = (!truncated && rule_work <= PREVIEW_BUDGET).then(|| {
                    after_rules
                        .iter()
                        .filter(|r| !r.id.is_nil())
                        .filter(|r| {
                            let without: Vec<mcp_access::Rule> = after_rules
                                .iter()
                                .filter(|o| o.id != r.id)
                                .cloned()
                                .collect();
                            agents.iter().all(|(id, _)| {
                                callers.get(id).is_none_or(|caller| {
                                    tools.iter().all(|tool| {
                                        decision(caller, &after_defaults, &after_rules, tool)
                                            == decision(caller, &after_defaults, &without, tool)
                                    })
                                })
                            })
                        })
                        .map(|r| r.id)
                        .collect()
                });
                Ok::<_, ApiError>(AccessPreview {
                    changes,
                    agents_changed,
                    agents_checked: agents.len(),
                    truncated,
                    unchanged_by,
                })
            })
        })
        .await?;
    Ok(Json(out))
}
