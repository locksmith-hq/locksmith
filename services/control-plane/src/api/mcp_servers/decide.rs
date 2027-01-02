//! Whether a caller may use a tool, decided from the rules.

use super::*;

// ---------------------------------------------------------------------------------------------------------------
// Decisions

/// What an agent gets on one tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = McpToolDecision)]
pub enum ToolDecision {
    Allow,
    /// Listed; each call waits for a person's approval.
    Approve,
    /// Not listed, and refused if called.
    Hide,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ToolAnswer {
    pub name: String,
    pub decision: ToolDecision,
    /// The rule that decided; `null` when none did.
    #[schema(required = true)]
    pub rule_id: Option<Uuid>,
    /// Why: `default` when the server's default access decided an allowed or approved tool; for a hidden tool,
    /// `server_off`, `no_rule` (no exception covers it and the default hides it) or `denied`.
    #[schema(required = true)]
    pub reason: Option<String>,
    /// The tool changed since its review and the server holds this agent's calls for it (`when_tool_changes`): without
    /// that the answer would be another.
    pub held_for_change: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AccessCheck {
    /// Whether the agent sees the server at all.
    pub reachable: bool,
    pub tools: Vec<ToolAnswer>,
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct CheckQuery {
    /// The agent to check.
    pub agent_id: Uuid,
}

/// Who an agent is for the rules: its person, their groups, and the projects it works in.
pub async fn caller_of(
    c: &mut PgConnection,
    source: &Arc<dyn ProjectAccessSource>,
    org_id: Uuid,
    agent_id: Uuid,
) -> Result<mcp_access::Caller, ApiError> {
    callers_of(c, source, org_id, &[agent_id])
        .await?
        .remove(&agent_id)
        .ok_or_else(|| ApiError::validation("`agent_id` is not an agent of this org"))
}

/// [`caller_of`] for many agents: a fixed number of statements whatever their count, and a few for each user who
/// passed access on to one of them. An id that is not an agent of the org is
/// left out.
pub(super) async fn callers_of(
    c: &mut PgConnection,
    source: &Arc<dyn ProjectAccessSource>,
    org_id: Uuid,
    agent_ids: &[Uuid],
) -> Result<std::collections::BTreeMap<Uuid, mcp_access::Caller>, ApiError> {
    use std::collections::BTreeMap;
    let people: Vec<(Uuid, Option<Uuid>, Option<String>)> = sql::query_as(
        "SELECT a.id, p.connected_by, a.limits::text FROM agents a \
         LEFT JOIN agent_profiles p ON p.agent_id = a.id WHERE a.id = ANY($1)",
    )
    .bind(agent_ids)
    .fetch_all(&mut *c)
    .await?;
    let persons: Vec<Uuid> = people.iter().filter_map(|(_, p, _)| *p).collect();
    let memberships: Vec<(Uuid, Uuid)> =
        sql::query_as("SELECT user_id, group_id FROM group_members WHERE user_id = ANY($1)")
            .bind(&persons)
            .fetch_all(&mut *c)
            .await?;
    let mut groups_of: BTreeMap<Uuid, BTreeSet<Uuid>> = BTreeMap::new();
    for (user, group) in &memberships {
        groups_of.entry(*user).or_default().insert(*group);
    }
    let all_groups: Vec<Uuid> = memberships.iter().map(|(_, g)| *g).collect();
    let managers: BTreeSet<Uuid> = sql::query_scalar(
        "SELECT user_id FROM memberships WHERE user_id = ANY($1) AND role IN ('owner', 'admin')",
    )
    .bind(&persons)
    .fetch_all(&mut *c)
    .await?
    .into_iter()
    .collect();
    let ended = policy::ended_with_giver(
        c,
        source,
        org_id,
        policy::Passed {
            agents: Some(agent_ids),
            keys: Some(&[]),
        },
    )
    .await?;
    let scoped: Vec<(Uuid, Uuid)> = sql::query_as(
        "SELECT agent_id, project_id FROM agent_grants WHERE secret_id IS NULL AND agent_id = ANY($1) \
           AND id <> ALL($2) AND (expires_at IS NULL OR expires_at > now())",
    )
    .bind(agent_ids)
    .bind(&ended)
    .fetch_all(&mut *c)
    .await?;
    let members: Vec<(Option<Uuid>, Option<Uuid>, Uuid)> = sql::query_as(
        "SELECT user_id, group_id, project_id FROM project_members \
         WHERE user_id = ANY($1) OR group_id = ANY($2)",
    )
    .bind(&persons)
    .bind(&all_groups)
    .fetch_all(&mut *c)
    .await?;
    let mut out = BTreeMap::new();
    for (agent, person, limits) in people {
        let limits: Option<ls_agent_token::limits::Limits> = limits
            .map(|t| serde_json::from_str(&t))
            .transpose()
            .map_err(|_| ApiError::bare(Kind::Internal))?;
        let groups = person
            .and_then(|p| groups_of.get(&p).cloned())
            .unwrap_or_default();
        let mut projects: BTreeSet<Uuid> = scoped
            .iter()
            .filter(|(a, _)| *a == agent)
            .map(|(_, p)| *p)
            .collect();
        projects.extend(
            members
                .iter()
                .filter(|(u, g, _)| {
                    (u.is_some() && *u == person) || g.is_some_and(|g| groups.contains(&g))
                })
                .map(|(_, _, p)| *p),
        );
        out.insert(
            agent,
            mcp_access::Caller {
                agent,
                person,
                groups,
                projects,
                manager: person.is_some_and(|p| managers.contains(&p)),
                no_servers: limits
                    .is_some_and(|l| l.mcp() == ls_agent_token::limits::McpAccess::Deny),
            },
        );
    }
    Ok(out)
}

/// The user as the caller of any agent of theirs that nothing was decided for in particular.
async fn as_user(c: &mut PgConnection, user: Uuid) -> Result<mcp_access::Caller, ApiError> {
    let groups: Vec<Uuid> =
        sql::query_scalar("SELECT group_id FROM group_members WHERE user_id = $1")
            .bind(user)
            .fetch_all(&mut *c)
            .await?;
    // As `callers_of` puts an agent in projects: its user's, and those of its own whole-project grants.
    let projects: Vec<Uuid> = sql::query_scalar(
        "SELECT project_id FROM project_members WHERE user_id = $1 OR group_id = ANY($2) \
         UNION SELECT g.project_id FROM agent_grants g JOIN agent_profiles p ON p.agent_id = g.agent_id \
         WHERE p.connected_by = $1 AND g.secret_id IS NULL AND (g.expires_at IS NULL OR g.expires_at > now())",
    )
    .bind(user)
    .bind(&groups)
    .fetch_all(&mut *c)
    .await?;
    Ok(mcp_access::Caller {
        // No agent of theirs in particular: a rule on one agent only narrows what its user has.
        agent: Uuid::nil(),
        person: Some(user),
        groups: groups.into_iter().collect(),
        projects: projects.into_iter().collect(),
        manager: false,
        no_servers: false,
    })
}

/// What a yes to an access request would do on a server.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct WouldOpen {
    /// Tools it opens beyond what the server's other rules and its defaults give.
    pub opens: i32,
    /// Tools that stay closed.
    pub closed: i32,
    /// Whether any of them is closed to the agent now, other requests counted.
    pub new: bool,
    /// Whether the agent sees the server now.
    pub reached: bool,
}

/// Whom a request for a server is for: one agent, or any agent of a user.
#[derive(Debug, Clone, Copy)]
pub(crate) enum AskedFor {
    Agent(Uuid),
    User(Uuid),
}

impl AskedFor {
    fn subject(self) -> Subject {
        match self {
            Self::Agent(a) => Subject::Agent(a),
            Self::User(u) => Subject::User(u),
        }
    }
}

/// Whom a request is for, as the caller of a tool. `None` for an agent that is gone.
async fn asked_for(
    c: &mut PgConnection,
    source: &Arc<dyn ProjectAccessSource>,
    org_id: Uuid,
    who: AskedFor,
) -> Result<Option<mcp_access::Caller>, ApiError> {
    Ok(match who {
        AskedFor::Agent(agent) => callers_of(c, source, org_id, &[agent])
            .await?
            .remove(&agent),
        AskedFor::User(user) => Some(as_user(c, user).await?),
    })
}

/// The rules that no access request gave.
fn lasting_rules(rules: &[mcp_access::Rule]) -> Vec<mcp_access::Rule> {
    rules.iter().filter(|r| !r.requested).cloned().collect()
}

/// The rule a yes to a request writes.
fn requested_rule(who: AskedFor, risk: RuleRisk) -> mcp_access::Rule {
    mcp_access::Rule {
        id: Uuid::nil(),
        subject: who.subject(),
        tools: Tools::UpTo(risk.risk()),
        effect: mcp_access::Effect::Allow,
        guardrail: false,
        expires_at: None,
        cap: None,
        requested: true,
    }
}

async fn tools_of(
    c: &mut PgConnection,
    server_id: Uuid,
) -> Result<Vec<mcp_access::StoredTool>, ApiError> {
    sql::query(concat!(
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
    .collect()
}

/// What a rule for `who`, up to `risk`, would open on the server. Nothing for an agent that is gone.
pub(crate) async fn would_open(
    c: &mut PgConnection,
    source: &Arc<dyn ProjectAccessSource>,
    org_id: Uuid,
    server: &McpServer,
    who: AskedFor,
    risk: RuleRisk,
) -> Result<WouldOpen, ApiError> {
    let Some(caller) = asked_for(c, source, org_id, who).await? else {
        return Ok(WouldOpen::default());
    };
    let now = OffsetDateTime::now_utc();
    let current = eval_rules(c, server).await?;
    let lasting = lasting_rules(&current);
    let mut with = lasting.clone();
    with.push(requested_rule(who, risk));
    let enabled = server_on(server) && !caller.no_servers;
    let changes = server.when_tool_changes.eval()?;
    let approvals = approvals_on(c, org_id).await?;
    let tools = tools_of(c, server.id).await?;
    let shut = |rules: &[mcp_access::Rule], tool: &mcp_access::StoredTool| {
        let decides = mcp_access::ServerAccess {
            enabled,
            defaults: &server.default_access,
            rules,
            changes: &changes,
            approvals,
        };
        matches!(
            decides.verdict(&caller, tool, now).decision,
            mcp_access::Decision::Hide { .. }
        )
    };
    let mut out = WouldOpen {
        reached: mcp_access::reachable_with(
            &caller,
            enabled,
            &server.default_access,
            &current,
            now,
        ),
        ..WouldOpen::default()
    };
    for tool in &tools {
        if shut(&with, tool) {
            out.closed += 1;
        } else if shut(&lasting, tool) {
            out.opens += 1;
            out.new |= shut(&current, tool);
        }
    }
    Ok(out)
}

/// Whether the user's own agents may use, by the server's defaults and rules with no end, every tool that a yes to such a
/// request would open to `who`, and as freely: a tool whose calls wait for approval is not theirs to give without it.
/// What a manager may give without being a steward of the server.
pub(crate) async fn has_what_it_opens(
    c: &mut PgConnection,
    source: &Arc<dyn ProjectAccessSource>,
    org_id: Uuid,
    server: &McpServer,
    user: Uuid,
    who: AskedFor,
    risk: RuleRisk,
) -> Result<bool, ApiError> {
    let Some(asker) = asked_for(c, source, org_id, who).await? else {
        return Ok(false);
    };
    let user = as_user(c, user).await?;
    let now = OffsetDateTime::now_utc();
    let lasting = lasting_rules(&eval_rules(c, server).await?);
    let mut with = lasting.clone();
    with.push(requested_rule(who, risk));
    let endless: Vec<mcp_access::Rule> = lasting
        .iter()
        .filter(|r| r.expires_at.is_none())
        .cloned()
        .collect();
    let changes = server.when_tool_changes.eval()?;
    let approvals = approvals_on(c, org_id).await?;
    let strict =
        |caller: &mcp_access::Caller, rules: &[mcp_access::Rule], tool: &mcp_access::StoredTool| {
            let decides = mcp_access::ServerAccess {
                enabled: server_on(server) && !caller.no_servers,
                defaults: &server.default_access,
                rules,
                changes: &changes,
                approvals,
            };
            decides.verdict(caller, tool, now).decision.strictness()
        };
    Ok(tools_of(c, server.id).await?.iter().all(|tool| {
        let given = strict(&asker, &with, tool);
        // A rule of the manager's that ends may narrow what they give, never widen it: the stricter answer counts.
        let own = strict(&user, &lasting, tool).max(strict(&user, &endless, tool));
        given >= strict(&asker, &lasting, tool) || own <= given
    }))
}

/// The server an agent names: by its slug, else by its name.
pub(crate) async fn server_named(
    c: &mut PgConnection,
    name: &str,
) -> Result<Option<Uuid>, ApiError> {
    Ok(sql::query_scalar(
        "SELECT id FROM mcp_servers WHERE slug = lower($1) OR lower(display_name) = lower($1) \
         ORDER BY slug = lower($1) DESC, id LIMIT 1",
    )
    .bind(name)
    .fetch_optional(c)
    .await?)
}

/// Writes the rule that a yes to an access request gives.
pub(crate) async fn give_requested(
    c: &mut PgConnection,
    org: &OrgBinding,
    server_id: Uuid,
    who: AskedFor,
    risk: RuleRisk,
    (request_id, ends): (Uuid, OffsetDateTime),
) -> Result<(), ApiError> {
    let (kind, user, agent) = match who {
        AskedFor::User(u) => (SubjectKind::User, Some(u), None),
        AskedFor::Agent(a) => (SubjectKind::Agent, None, Some(a)),
    };
    let rule: Uuid = sql::query_scalar(
        "INSERT INTO mcp_access_rules (org_id, server_id, subject_kind, user_id, agent_id, tools, risk_max, effect, \
           expires_at, created_by, request_id) \
         VALUES ($1, $2, $3, $4, $5, 'risk', $6, 'allow', $7, $8, $9) RETURNING id",
    )
    .bind(org.org_id)
    .bind(server_id)
    .bind(kind.as_str())
    .bind(user)
    .bind(agent)
    .bind(risk.risk().as_str())
    .bind(ends)
    .bind(org.user)
    .bind(request_id)
    .fetch_one(&mut *c)
    .await?;
    let event = audit::mcp_rule_changed(
        kind::MCP_RULE_ADDED,
        org.actor(),
        org.org_id,
        server_id,
        rule,
        subject_text(kind)?,
        effect_text(RuleEffect::Allow)?,
    );
    audit::append(c, org.org_id, &audit::by_request(event, request_id)).await?;
    Ok(())
}

pub(super) async fn eval_rules(
    c: &mut PgConnection,
    server: &McpServer,
) -> Result<Vec<mcp_access::Rule>, ApiError> {
    let rows = sql::query(concat!(
        "SELECT ",
        rule_columns!(),
        " FROM mcp_access_rules WHERE server_id = $1 AND (request_id IS NULL OR expires_at > now()) \
         ORDER BY request_id IS NOT NULL LIMIT $2"
    ))
    .bind(server.id)
    .bind(MAX_RULES + MAX_REQUESTED)
    .fetch_all(c)
    .await?;
    rows.iter()
        .map(|r| eval_rule(r, server.project_grant_max))
        .collect()
}

/// Which of `servers` the signed-in user may sign in to: those they manage, and those whose rules or defaults open
/// something to the agents they connect. Whether a server is switched on does not matter here.
pub(crate) async fn open_to_me(
    c: &mut PgConnection,
    org: &OrgBinding,
    servers: &[&McpServer],
) -> Result<BTreeSet<Uuid>, ApiError> {
    let all = || servers.iter().map(|s| s.id).collect::<BTreeSet<_>>();
    let Some(me) = org.user else {
        return Ok(BTreeSet::new());
    };
    if servers.is_empty() || workspace_power(org) > Power::Member {
        return Ok(all());
    }
    let caller = as_user(c, me).await?;
    // An access request for one agent of theirs: that agent signs in there with its user's account.
    let my_agents: BTreeSet<Uuid> =
        sql::query_scalar("SELECT agent_id FROM agent_profiles WHERE connected_by = $1")
            .bind(me)
            .fetch_all(&mut *c)
            .await?
            .into_iter()
            .collect();
    let rows = sql::query(concat!(
        "SELECT ",
        rule_columns!(),
        " FROM mcp_access_rules WHERE server_id = ANY($1) AND (request_id IS NULL OR expires_at > now())"
    ))
    .bind(servers.iter().map(|s| s.id).collect::<Vec<_>>())
    .fetch_all(c)
    .await?;
    let mut rules: std::collections::BTreeMap<Uuid, Vec<mcp_access::Rule>> = Default::default();
    for r in &rows {
        let server_id: Uuid = r.try_get("server_id")?;
        if let Some(s) = servers.iter().find(|s| s.id == server_id) {
            let mut rule = eval_rule(r, s.project_grant_max)?;
            if matches!(rule.subject, Subject::Agent(a) if rule.requested && my_agents.contains(&a))
            {
                rule.subject = Subject::User(me);
            }
            rules.entry(server_id).or_default().push(rule);
        }
    }
    let now = OffsetDateTime::now_utc();
    Ok(servers
        .iter()
        .filter(|s| {
            let rules = rules.get(&s.id).map_or(&[][..], Vec::as_slice);
            s.steward_group_id
                .is_some_and(|g| caller.groups.contains(&g))
                || (mcp_access::reachable_with(&caller, true, &s.default_access, rules, now)
                    && !mcp_access::denied_all(&caller, rules, now))
        })
        .map(|s| s.id)
        .collect())
}

pub(super) fn answer(name: String, v: mcp_access::Verdict) -> ToolAnswer {
    let d = v.decision;
    let (decision, reason) = match d {
        mcp_access::Decision::Allow { rule } => (
            ToolDecision::Allow,
            rule.is_none().then(|| "default".to_owned()),
        ),
        mcp_access::Decision::Approve { rule } => (
            ToolDecision::Approve,
            rule.is_none().then(|| "default".to_owned()),
        ),
        mcp_access::Decision::Hide { reason, .. } => {
            (ToolDecision::Hide, Some(reason.as_str().to_owned()))
        }
    };
    ToolAnswer {
        name,
        decision,
        rule_id: d.rule(),
        reason,
        held_for_change: v.held_for_change,
    }
}

/// The decisions for an agent on a server's known tools, for a person checking the rules.
#[utoipa::path(
    get,
    path = "/v1/mcp-servers/{server_id}/check",
    operation_id = "check_mcp_access",
    tag = "mcp",
    summary = "What an agent gets on a server's tools",
    params(
        ("server_id" = String, Path, description = "Server id"),
        CheckQuery,
    ),
    responses(
        (status = 200, description = "OK", body = AccessCheck),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn check(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(server_id): ApiPath<Uuid>,
    ApiQuery(q): ApiQuery<CheckQuery>,
) -> Result<Json<AccessCheck>, ApiError> {
    let source = state.project_access();
    let access = state.access(org);
    let out = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let server = load_server(c, server_id, false).await?;
                // An agent that does not exist answers as one the caller may not see: a `404`, so the answer does
                // not tell a member which agent ids exist. Managers get `caller_of`'s plain validation error.
                if !org.has(Permission::AgentsView)
                    && crate::agent_rights::agent_people(c, q.agent_id)
                        .await?
                        .is_none()
                {
                    return Err(ApiError::not_found());
                }
                let caller = caller_of(c, &source, org.org_id, q.agent_id).await?;
                // The same rule as an agent's access page: managers, the agent's own people, or a member of one of
                // its projects. Anyone else learns nothing about the agent.
                may_see_agent(c, &org, &access, q.agent_id, &caller).await?;
                let rules = eval_rules(c, &server).await?;
                let tools = sql::query(concat!(
                    "SELECT ",
                    stored_tool_columns!(),
                    " FROM mcp_server_tools WHERE server_id = $1 ORDER BY name LIMIT $2"
                ))
                .bind(server_id)
                .bind(MAX_TOOLS as i64)
                .fetch_all(&mut *c)
                .await?;
                let now = OffsetDateTime::now_utc();
                let enabled = server_on(&server);
                let approvals = approvals_on(c, org.org_id).await?;
                let changes = server.when_tool_changes.eval()?;
                let decides = mcp_access::ServerAccess {
                    enabled,
                    defaults: &server.default_access,
                    rules: &rules,
                    changes: &changes,
                    approvals,
                };
                let mut answers = Vec::with_capacity(tools.len());
                for r in &tools {
                    let tool = stored_tool(r)?;
                    let v = decides.verdict(&caller, &tool, now);
                    answers.push(answer(tool.name, v));
                }
                Ok::<_, ApiError>(AccessCheck {
                    reachable: mcp_access::reachable_with(
                        &caller,
                        enabled,
                        &server.default_access,
                        &rules,
                        now,
                    ),
                    tools: answers,
                })
            })
        })
        .await?;
    Ok(Json(out))
}
