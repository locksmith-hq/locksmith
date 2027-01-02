//! What an access rule is: who it is for, which tools, and what it does.

use super::*;

// ---------------------------------------------------------------------------------------------------------------
// Rules

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SubjectKind {
    /// Every agent of the org.
    Everyone,
    /// Every agent a person connected.
    UserAgents,
    /// Every agent no person connected.
    AgentIdentities,
    /// The agents one person connected.
    User,
    /// The agents of a group's members (Team plan).
    Group,
    /// The agents that work in a project.
    Project,
    /// One agent.
    Agent,
}

impl SubjectKind {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Everyone => "everyone",
            Self::UserAgents => "user_agents",
            Self::AgentIdentities => "agent_identities",
            Self::User => "user",
            Self::Group => "group",
            Self::Project => "project",
            Self::Agent => "agent",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        [
            Self::Everyone,
            Self::UserAgents,
            Self::AgentIdentities,
            Self::User,
            Self::Group,
            Self::Project,
            Self::Agent,
        ]
        .into_iter()
        .find(|k| k.as_str() == s)
    }

    pub(super) fn takes_id(self) -> bool {
        matches!(self, Self::User | Self::Group | Self::Project | Self::Agent)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ToolsKind {
    /// Every tool, new ones included.
    All,
    /// Every reviewed tool up to `risk_max`.
    Risk,
    /// The tools in `tool_names`.
    Named,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RuleRisk {
    Read,
    Write,
    Destructive,
}

impl RuleRisk {
    /// As the tables store it.
    pub(crate) fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "read" => Self::Read,
            "write" => Self::Write,
            "destructive" => Self::Destructive,
            _ => return None,
        })
    }

    pub(crate) fn as_str(self) -> &'static str {
        self.risk().as_str()
    }

    pub(super) fn risk(self) -> Risk {
        match self {
            Self::Read => Risk::Read,
            Self::Write => Risk::Write,
            Self::Destructive => Risk::Destructive,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RuleEffect {
    Allow,
    /// Allowed once a person approves the call.
    Approve,
    Deny,
}

impl RuleEffect {
    pub(super) fn effect(self) -> Effect {
        match self {
            Self::Allow => Effect::Allow,
            Self::Approve => Effect::Approve,
            Self::Deny => Effect::Deny,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct McpRule {
    pub id: Uuid,
    pub server_id: Uuid,
    pub subject_kind: SubjectKind,
    /// The person, group, project or agent; `null` for the kinds that name none.
    #[schema(required = true)]
    pub subject_id: Option<Uuid>,
    pub tools: ToolsKind,
    #[schema(required = true)]
    pub risk_max: Option<RuleRisk>,
    pub tool_names: Vec<String>,
    pub effect: RuleEffect,
    /// A deny that wins over every other rule. A deny that is not one is an exception like any other: a more specific
    /// allow carves tools out of it.
    pub guardrail: bool,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime, required = true)]
    pub expires_at: Option<OffsetDateTime>,
    #[schema(required = true)]
    pub reason: Option<String>,
    #[schema(required = true)]
    pub created_by: Option<Uuid>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
    /// The access request that gave it. Such a rule is read last: it opens what no other rule and no default decided,
    /// for its agent or user alone.
    #[schema(required = true)]
    pub request_id: Option<Uuid>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct McpRuleList {
    pub items: Vec<McpRule>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewMcpRule {
    pub subject_kind: SubjectKind,
    /// Required for `user`, `group`, `project` and `agent`.
    pub subject_id: Option<Uuid>,
    pub tools: ToolsKind,
    /// Required for `tools: risk`.
    pub risk_max: Option<RuleRisk>,
    /// Required for `tools: named`: 1 to 200 tool names.
    pub tool_names: Option<Vec<String>>,
    pub effect: RuleEffect,
    /// For a `deny` only, and `true` when left out: the deny wins over every other rule. `false` makes it an exception
    /// like any other, so a more specific allow can carve a tool out of it; only owners, admins and the server's
    /// stewards write such a deny.
    pub guardrail: Option<bool>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub expires_at: Option<OffsetDateTime>,
    pub reason: Option<String>,
}

/// A rule as a client sends it: [`NewMcpRule`] with `subject_id` as text, since a person is named by public id.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewMcpRuleBody {
    pub subject_kind: SubjectKind,
    /// Required for `user`, `group`, `project` and `agent`: the person, group, project or agent's id.
    pub subject_id: Option<String>,
    pub tools: ToolsKind,
    /// Required for `tools: risk`.
    pub risk_max: Option<RuleRisk>,
    /// Required for `tools: named`: 1 to 200 tool names.
    pub tool_names: Option<Vec<String>>,
    pub effect: RuleEffect,
    /// For a `deny` only, and `true` when left out: the deny wins over every other rule. `false` makes it an exception
    /// like any other, so a more specific allow can carve a tool out of it; only owners, admins and the server's
    /// stewards write such a deny.
    pub guardrail: Option<bool>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub expires_at: Option<OffsetDateTime>,
    pub reason: Option<String>,
}

/// A subject's id as a uuid. A person comes by public id (`usr_…`); the other kinds arrive as uuids, since the
/// public-id layer swapped them on the way in.
pub(super) async fn subject_uuid(
    c: &mut PgConnection,
    kind: SubjectKind,
    id: Option<&str>,
) -> Result<Option<Uuid>, ApiError> {
    const BAD: &str = "`subject_id` is not a user, group, project or agent of this org";
    Ok(match id {
        None => None,
        Some(s) => Some(match Uuid::parse_str(s) {
            Ok(id) => id,
            Err(_) if kind == SubjectKind::User => {
                crate::public_id::Kind::User
                    .resolve_input(c, s, BAD)
                    .await?
            }
            Err(_) => return Err(ApiError::validation(BAD)),
        }),
    })
}

impl NewMcpRuleBody {
    /// The rule with its subject as a uuid.
    pub async fn resolve(self, c: &mut PgConnection) -> Result<NewMcpRule, ApiError> {
        let subject_id = subject_uuid(c, self.subject_kind, self.subject_id.as_deref()).await?;
        Ok(NewMcpRule {
            subject_kind: self.subject_kind,
            subject_id,
            tools: self.tools,
            risk_max: self.risk_max,
            tool_names: self.tool_names,
            effect: self.effect,
            guardrail: self.guardrail,
            expires_at: self.expires_at,
            reason: self.reason,
        })
    }
}

pub(super) fn stored_tool(r: &PgRow) -> Result<mcp_access::StoredTool, ApiError> {
    Ok(mcp_access::StoredTool {
        name: r.try_get("name")?,
        risk: risk_of(r, "risk")?,
        changes: mcp_access::Changes {
            description: r.try_get("description_changed")?,
            schema: r.try_get("schema_changed")?,
            hints: r.try_get("hints_changed")?,
        },
    })
}

pub(super) fn rule_from_row(r: &PgRow) -> Result<McpRule, ApiError> {
    let internal = || ApiError::bare(Kind::Internal);
    let subject: String = r.try_get("subject_kind")?;
    let subject_kind = SubjectKind::parse(&subject).ok_or_else(internal)?;
    let subject_id: Option<Uuid> = match subject_kind {
        SubjectKind::User => r.try_get("user_id")?,
        SubjectKind::Group => r.try_get("group_id")?,
        SubjectKind::Project => r.try_get("project_id")?,
        SubjectKind::Agent => r.try_get("agent_id")?,
        _ => None,
    };
    let tools: String = r.try_get("tools")?;
    let risk_max: Option<String> = r.try_get("risk_max")?;
    let effect: String = r.try_get("effect")?;
    Ok(McpRule {
        id: r.try_get("id")?,
        server_id: r.try_get("server_id")?,
        subject_kind,
        subject_id,
        tools: match tools.as_str() {
            "all" => ToolsKind::All,
            "risk" => ToolsKind::Risk,
            "named" => ToolsKind::Named,
            _ => return Err(internal()),
        },
        risk_max: match risk_max.as_deref() {
            None => None,
            Some("read") => Some(RuleRisk::Read),
            Some("write") => Some(RuleRisk::Write),
            Some("destructive") => Some(RuleRisk::Destructive),
            Some(_) => return Err(internal()),
        },
        tool_names: r
            .try_get::<Option<Vec<String>>, _>("tool_names")?
            .unwrap_or_default(),
        effect: match effect.as_str() {
            "allow" => RuleEffect::Allow,
            "approve" => RuleEffect::Approve,
            "deny" => RuleEffect::Deny,
            _ => return Err(internal()),
        },
        guardrail: r.try_get("guardrail")?,
        expires_at: r.try_get("expires_at")?,
        // Stored as `''` when none was given (the column is `NOT NULL`).
        reason: r
            .try_get::<Option<String>, _>("reason")?
            .filter(|s| !s.is_empty()),
        created_by: r.try_get("created_by")?,
        created_at: utc(r, "created_at")?,
        request_id: r.try_get("request_id")?,
    })
}

/// A stored rule as the evaluator reads it. `ceiling` is the server's project ceiling now; a rule a project admin
/// wrote is held to it.
pub(super) fn eval_rule(r: &PgRow, ceiling: GrantMax) -> Result<mcp_access::Rule, ApiError> {
    let rule = rule_from_row(r)?;
    let capped: bool = r.try_get("capped")?;
    // A ceiling of none leaves the rule only its denies: `Unreviewed` covers no reviewed tool.
    eval_of(
        &rule,
        capped.then(|| ceiling.risk().unwrap_or(Risk::Unreviewed)),
    )
}

/// A stored subject as the evaluator reads it.
pub(super) fn subject_of(kind: SubjectKind, id: Option<Uuid>) -> Result<Subject, ApiError> {
    let id = || id.ok_or_else(|| ApiError::bare(Kind::Internal));
    Ok(match kind {
        SubjectKind::Everyone => Subject::Everyone,
        SubjectKind::UserAgents => Subject::UserAgents,
        SubjectKind::AgentIdentities => Subject::AgentIdentities,
        SubjectKind::User => Subject::User(id()?),
        SubjectKind::Group => Subject::Group(id()?),
        SubjectKind::Project => Subject::Project(id()?),
        SubjectKind::Agent => Subject::Agent(id()?),
    })
}
