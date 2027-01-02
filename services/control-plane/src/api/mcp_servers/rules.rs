//! Writing access rules: who may, and what is refused.

use super::*;

/// A rule as the evaluator reads it, with the cap [`eval_rule`] worked out.
pub(super) fn eval_of(rule: &McpRule, cap: Option<Risk>) -> Result<mcp_access::Rule, ApiError> {
    let subject = subject_of(rule.subject_kind, rule.subject_id)?;
    let tools = match rule.tools {
        ToolsKind::All => Tools::All,
        ToolsKind::Risk => Tools::UpTo(
            rule.risk_max
                .ok_or_else(|| ApiError::bare(Kind::Internal))?
                .risk(),
        ),
        ToolsKind::Named => Tools::Named(rule.tool_names.iter().cloned().collect()),
    };
    Ok(mcp_access::Rule {
        id: rule.id,
        subject,
        tools,
        effect: rule.effect.effect(),
        guardrail: rule.guardrail,
        expires_at: rule.expires_at,
        cap,
        requested: rule.request_id.is_some(),
    })
}

pub(super) fn tool_name_ok(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// Whether the workspace's plan approves calls one by one (`Feature::McpApprovals`, Enterprise). Without it an
/// `approve` rule cannot be written, and a tool that would wait for a person is hidden instead.
pub(super) async fn approvals_on(c: &mut PgConnection, org_id: Uuid) -> Result<bool, ApiError> {
    Ok(crate::plans::read(c, org_id)
        .await?
        .has(ls_entitlements::Feature::McpApprovals))
}

pub(super) fn plan_approvals() -> ApiError {
    ApiError::new(
        Kind::PlanFeature,
        "Rules that wait for a person to approve each call are part of the Enterprise plan.",
    )
}

pub(super) fn plan_groups() -> ApiError {
    ApiError::new(
        Kind::PlanFeature,
        "Rules for a group are part of the Team plan.",
    )
}

fn not_yours() -> ApiError {
    ApiError::new(
        Kind::PolicyDenied,
        "Only workspace owners and admins, or this server's stewards, change this rule.",
    )
}

fn not_your_agent() -> ApiError {
    ApiError::new(
        Kind::PolicyDenied,
        "Only workspace owners and admins, this server's stewards, or the user who connected the agent \
         (to narrow what it may do) change its rules.",
    )
}

/// The rule's shape, checked; the names sorted and without repeats.
pub(super) fn checked_shape(input: &mut NewMcpRule) -> Result<(), ApiError> {
    if input.subject_kind.takes_id() != input.subject_id.is_some() {
        return Err(ApiError::validation(
            "`subject_id` is required for user, group, project and agent, and taken by no other kind",
        ));
    }
    match input.tools {
        ToolsKind::All => {
            if input.risk_max.is_some() || input.tool_names.is_some() {
                return Err(ApiError::validation(
                    "`tools: all` takes no `risk_max` and no `tool_names`",
                ));
            }
        }
        ToolsKind::Risk => {
            if input.risk_max.is_none() || input.tool_names.is_some() {
                return Err(ApiError::validation(
                    "`tools: risk` takes a `risk_max` and no `tool_names`",
                ));
            }
        }
        ToolsKind::Named => {
            let names = input.tool_names.take().unwrap_or_default();
            let names: BTreeSet<String> = names.into_iter().collect();
            if input.risk_max.is_some()
                || names.is_empty()
                || names.len() > MAX_NAMED
                || !names.iter().all(|n| tool_name_ok(n))
            {
                return Err(ApiError::validation(format!(
                    "`tools: named` takes 1 to {MAX_NAMED} `tool_names` of [A-Za-z0-9_.-]{{1,128}} and no `risk_max`"
                )));
            }
            input.tool_names = Some(names.into_iter().collect());
        }
    }
    if input
        .reason
        .as_ref()
        .is_some_and(|r| r.chars().count() > 500)
    {
        return Err(ApiError::validation("`reason` is at most 500 characters"));
    }
    if input
        .expires_at
        .is_some_and(|t| t <= OffsetDateTime::now_utc())
    {
        return Err(ApiError::validation("`expires_at` must be in the future"));
    }
    Ok(())
}

/// The subject must be one of the org's.
pub(super) async fn require_subject(
    c: &mut PgConnection,
    kind: SubjectKind,
    id: Option<Uuid>,
) -> Result<(), ApiError> {
    let (Some(id), table) = (
        id,
        match kind {
            SubjectKind::User => "memberships WHERE user_id = $1",
            SubjectKind::Group => "groups WHERE id = $1",
            SubjectKind::Project => "projects WHERE id = $1",
            SubjectKind::Agent => "agents WHERE id = $1",
            _ => return Ok(()),
        },
    ) else {
        return Ok(());
    };
    // `table` is one of the fixed texts above, never input.
    let text = sqlx_core::sql_str::AssertSqlSafe(format!("SELECT 1 FROM {table}"));
    let found: Option<i32> = sql::query_scalar(text).bind(id).fetch_optional(c).await?;
    found.map(|_| ()).ok_or_else(|| {
        ApiError::validation(format!(
            "`subject_id` is not a {} of this org",
            kind.as_str()
        ))
    })
}

/// Whether the caller may add or remove this rule on this server, and whether the rule is a project admin's, held
/// to the server's project ceiling whenever it is read.
async fn may_write_rule(
    c: &mut PgConnection,
    access: &Access,
    org: &OrgBinding,
    server: &McpServer,
    rule: &NewMcpRule,
) -> Result<bool, ApiError> {
    let mut yours = false;
    if power(c, org, server.steward_group_id).await? >= Power::Steward {
        yours = rule.effect != RuleEffect::Deny
            && rules_by_permission_only(c, org, server.steward_group_id).await?
            && reaches_caller(c, access, org, rule.subject_kind, rule.subject_id).await?;
        if !yours {
            return Ok(false);
        }
        // As any member from here: a project admin gives up to the server's ceiling, and a member may hold back the
        // agents they connected.
    }
    match (rule.subject_kind, rule.subject_id) {
        (SubjectKind::Project, Some(project_id)) => {
            let reach = access.require_open(c, project_id).await?;
            if !policy::manages_production(&access.caller(), &reach.scope, project_id) {
                return Err(policy::not_a_project_manager(
                    &reach.scope,
                    project_id,
                    "set this project's rules on this server (or ask one of its stewards)",
                ));
            }
            if rule.effect == RuleEffect::Deny {
                return Ok(true);
            }
            let ceiling = server.project_grant_max.risk().ok_or_else(|| {
                ApiError::new(
                    Kind::PolicyDenied,
                    "This server's project admins may only deny: an owner or admin gives access.",
                )
            })?;
            let within = match rule.tools {
                ToolsKind::All => ceiling == Risk::Destructive,
                ToolsKind::Risk => rule.risk_max.is_some_and(|r| r.risk() <= ceiling),
                ToolsKind::Named => {
                    let names = rule.tool_names.clone().unwrap_or_default();
                    let risks: Vec<String> = sql::query_scalar(
                        "SELECT risk FROM mcp_server_tools WHERE server_id = $1 AND name = ANY($2)",
                    )
                    .bind(server.id)
                    .bind(&names)
                    .fetch_all(&mut *c)
                    .await?;
                    risks.len() == names.len()
                        && risks.iter().all(|r| {
                            Risk::parse(r).is_some_and(|r| r != Risk::Unreviewed && r <= ceiling)
                        })
                }
            };
            if within {
                Ok(true)
            } else {
                Err(ApiError::new(
                    Kind::PolicyDenied,
                    format!(
                        "A project admin gives reviewed tools up to {} on this server.",
                        server.project_grant_max.as_str()
                    ),
                ))
            }
        }
        (SubjectKind::Agent, Some(agent_id)) if rule.effect != RuleEffect::Allow => {
            let connected_by: Option<Option<Uuid>> =
                sql::query_scalar("SELECT connected_by FROM agent_profiles WHERE agent_id = $1")
                    .bind(agent_id)
                    .fetch_optional(&mut *c)
                    .await?;
            match (connected_by.flatten(), org.user) {
                (Some(by), Some(me)) if by == me => Ok(false),
                _ => Err(not_your_agent()),
            }
        }
        _ if yours => Err(not_for_yourself()),
        _ => Err(not_yours()),
    }
}

pub(super) fn subject_text(kind: SubjectKind) -> Result<Text, ApiError> {
    Text::parse(kind.as_str()).map_err(|_| ApiError::bare(Kind::Internal))
}

pub(super) fn effect_text(effect: RuleEffect) -> Result<Text, ApiError> {
    Text::parse(effect.effect().as_str()).map_err(|_| ApiError::bare(Kind::Internal))
}

fn guardrail_power() -> ApiError {
    ApiError::new(
        Kind::PolicyDenied,
        "Only an owner, an admin or one of this server's stewards writes a deny that a more specific allow can \
         override: leave `guardrail` out.",
    )
}

/// Whether a new rule is a guardrail: a deny is one unless it says `guardrail: false`; nothing else ever is.
pub(super) fn guardrail_of(rule: &NewMcpRule) -> Result<bool, ApiError> {
    match (rule.effect, rule.guardrail) {
        (RuleEffect::Deny, g) => Ok(g.unwrap_or(true)),
        (_, Some(true)) => Err(ApiError::validation(
            "only a `deny` rule can be a `guardrail`",
        )),
        (_, _) => Ok(false),
    }
}

/// Adds a rule in the caller's transaction, checking who may. `groups` says whether a group may be the subject:
/// the paid build passes `true` once the plan includes groups.
pub async fn add_rule(
    c: &mut PgConnection,
    access: &Access,
    org: &OrgBinding,
    server_id: Uuid,
    mut input: NewMcpRule,
    groups: bool,
) -> Result<McpRule, ApiError> {
    checked_shape(&mut input)?;
    if input.subject_kind == SubjectKind::Group && !groups {
        return Err(plan_groups());
    }
    if input.effect == RuleEffect::Approve && !approvals_on(c, org.org_id).await? {
        return Err(plan_approvals());
    }
    let server = load_server(c, server_id, true).await?;
    require_subject(c, input.subject_kind, input.subject_id).await?;
    let guardrail = guardrail_of(&input)?;
    if input.effect == RuleEffect::Deny
        && !guardrail
        && power(c, org, server.steward_group_id).await? < Power::Steward
    {
        return Err(guardrail_power());
    }
    let capped = may_write_rule(c, access, org, &server, &input).await?;
    let count: i64 = sql::query_scalar(
        "SELECT count(*) FROM mcp_access_rules WHERE server_id = $1 AND request_id IS NULL",
    )
    .bind(server_id)
    .fetch_one(&mut *c)
    .await?;
    if count >= MAX_RULES {
        return Err(ApiError::conflict(format!(
            "a server has at most {MAX_RULES} rules"
        )));
    }
    let id_for = |k: SubjectKind| {
        (input.subject_kind == k)
            .then_some(input.subject_id)
            .flatten()
    };
    let row = sql::query(concat!(
        "INSERT INTO mcp_access_rules (org_id, server_id, subject_kind, user_id, group_id, project_id, agent_id, \
         tools, risk_max, tool_names, effect, expires_at, reason, capped, created_by, guardrail) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, coalesce($10, '{}'), $11, $12, coalesce($13, ''), $14, $15, \
         $16) \
         RETURNING ",
        rule_columns!()
    ))
    .bind(org.org_id)
    .bind(server_id)
    .bind(input.subject_kind.as_str())
    .bind(id_for(SubjectKind::User))
    .bind(id_for(SubjectKind::Group))
    .bind(id_for(SubjectKind::Project))
    .bind(id_for(SubjectKind::Agent))
    .bind(match input.tools {
        ToolsKind::All => "all",
        ToolsKind::Risk => "risk",
        ToolsKind::Named => "named",
    })
    .bind(input.risk_max.map(|r| r.risk().as_str()))
    .bind(input.tool_names.clone())
    .bind(input.effect.effect().as_str())
    .bind(input.expires_at)
    .bind(input.reason.as_deref().map(str::trim).filter(|s| !s.is_empty()))
    .bind(capped)
    .bind(org.user)
    .bind(guardrail)
    .fetch_one(&mut *c)
    .await?;
    let rule = rule_from_row(&row)?;
    let event = audit::mcp_rule_changed(
        kind::MCP_RULE_ADDED,
        org.actor(),
        org.org_id,
        server_id,
        rule.id,
        subject_text(rule.subject_kind)?,
        effect_text(rule.effect)?,
    );
    audit::append(c, org.org_id, &event).await?;
    Ok(rule)
}

#[utoipa::path(
    get,
    path = "/v1/mcp-servers/{server_id}/rules",
    operation_id = "list_mcp_rules",
    tag = "mcp",
    summary = "A server's access rules (expired ones included)",
    params(("server_id" = String, Path, description = "Server id")),
    responses(
        (status = 200, description = "Oldest first", body = McpRuleList),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn rules(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(server_id): ApiPath<Uuid>,
) -> Result<Json<McpRuleList>, ApiError> {
    let items = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let server = load_server(c, server_id, false).await?;
                // A member sees only the rules that cover them: everyone's, every user's agents', their own,
                // their groups', their projects' and their agents'. The rest is the workspace's wiring, which
                // they cannot change.
                let all = power(c, &org, server.steward_group_id).await? != Power::Member;
                let rows = sql::query(concat!(
                    "SELECT ",
                    rule_columns!(),
                    " FROM mcp_access_rules WHERE server_id = $1 AND ($3 OR subject_kind IN \
                       ('everyone', 'user_agents') \
                     OR (subject_kind = 'user' AND user_id = $4) \
                     OR (subject_kind = 'group' AND group_id IN \
                         (SELECT group_id FROM group_members WHERE user_id = $4)) \
                     OR (subject_kind = 'project' AND project_id IN \
                         (SELECT project_id FROM project_members WHERE user_id = $4 OR group_id IN \
                            (SELECT group_id FROM group_members WHERE user_id = $4))) \
                     OR (subject_kind = 'agent' AND agent_id IN \
                         (SELECT agent_id FROM agent_profiles WHERE connected_by = $4))) \
                       AND (request_id IS NULL OR expires_at > now()) \
                     ORDER BY request_id IS NOT NULL, created_at, id LIMIT $2"
                ))
                .bind(server_id)
                .bind(MAX_RULES + MAX_REQUESTED)
                .bind(all)
                .bind(org.user)
                .fetch_all(c)
                .await?;
                rows.iter()
                    .map(rule_from_row)
                    .collect::<Result<Vec<_>, _>>()
            })
        })
        .await?;
    Ok(Json(McpRuleList { items }))
}

#[utoipa::path(
    post,
    path = "/v1/mcp-servers/{server_id}/rules",
    operation_id = "create_mcp_rule",
    tag = "mcp",
    summary = "Add an access rule",
    description = "Owners, admins and the server's stewards add any rule; a project's admins add rules for \
                   their project up to the server's `project_grant_max` (and any deny); a member adds deny or \
                   approve rules for an agent they connected. A group subject is part of the Team plan; an \
                   `approve` rule, which waits for a person to approve each call, is part of the Enterprise plan.",
    params(("server_id" = String, Path, description = "Server id")),
    request_body = NewMcpRuleBody,
    responses(
        (status = 201, description = "Created", body = McpRule),
        CreateErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn create_rule(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(server_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<NewMcpRuleBody>,
) -> Result<Response, ApiError> {
    let access = state.access(org);
    let rule = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let input = input.resolve(c).await?;
                add_rule(c, &access, &org, server_id, input, false).await
            })
        })
        .await?;
    Ok((StatusCode::CREATED, Json(rule)).into_response())
}

/// Removes a rule. Removing an allow takes what adding a deny would; removing a deny or approve takes what adding an
/// allow would, except that a member removes a deny or approve they added on an agent they connected.
#[utoipa::path(
    delete,
    path = "/v1/mcp-servers/{server_id}/rules/{rule_id}",
    operation_id = "delete_mcp_rule",
    tag = "mcp",
    summary = "Remove an access rule",
    params(
        ("server_id" = String, Path, description = "Server id"),
        ("rule_id" = String, Path, description = "Rule id"),
    ),
    responses(
        (status = 204, description = "Removed"),
        DeleteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn delete_rule(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath((server_id, rule_id)): ApiPath<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let access = state.access(org);
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let server = load_server(c, server_id, true).await?;
                let row = sql::query(concat!(
                    "SELECT ",
                    rule_columns!(),
                    " FROM mcp_access_rules WHERE id = $1 AND server_id = $2"
                ))
                .bind(rule_id)
                .bind(server_id)
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                let rule = rule_from_row(&row)?;
                // Removing a deny or approve rule widens access: it takes what adding an allow would. One exception:
                // a member takes back a deny or approve they put on an agent they connected (their own narrowing),
                // which takes what adding it took.
                let own_narrowing = rule.subject_kind == SubjectKind::Agent
                    && rule.effect != RuleEffect::Allow
                    && rule.created_by.is_some()
                    && rule.created_by == org.user;
                let as_new = NewMcpRule {
                    subject_kind: rule.subject_kind,
                    subject_id: rule.subject_id,
                    tools: rule.tools,
                    risk_max: rule.risk_max,
                    tool_names: (rule.tools == ToolsKind::Named).then(|| rule.tool_names.clone()),
                    effect: if own_narrowing {
                        rule.effect
                    } else if rule.effect == RuleEffect::Allow {
                        RuleEffect::Deny
                    } else {
                        RuleEffect::Allow
                    },
                    guardrail: None,
                    expires_at: None,
                    reason: None,
                };
                may_write_rule(c, &access, &org, &server, &as_new).await?;
                sql::query("DELETE FROM mcp_access_rules WHERE id = $1")
                    .bind(rule_id)
                    .execute(&mut *c)
                    .await?;
                let event = audit::mcp_rule_changed(
                    kind::MCP_RULE_REMOVED,
                    org.actor(),
                    org.org_id,
                    server_id,
                    rule_id,
                    subject_text(rule.subject_kind)?,
                    effect_text(rule.effect)?,
                );
                audit::append(c, org.org_id, &event).await?;
                Ok::<_, ApiError>(StatusCode::NO_CONTENT)
            })
        })
        .await
}
