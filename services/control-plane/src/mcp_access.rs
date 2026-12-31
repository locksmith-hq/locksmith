//! Who may use which tool of an MCP server (design: MCP gateway access model).
//!
//! A pure evaluator over one server's access rules (`mcp_access_rules`) for one agent. The API and the gateway's
//! decisions endpoint load the rules and the agent's memberships, then ask [`decide`] once per tool and
//! [`reachable`] once per server. Nothing here reads the database, so every branch is unit-tested.
//!
//! The order, for one agent, one server and one tool:
//!
//! 1. A server that is off hides every tool.
//! 2. A covering guardrail (a `deny` marked `guardrail`) hides it, whatever else matches. Guardrails are the
//!    workspace's hard limits, like a forbid in other policy engines.
//! 3. Otherwise the rules are exceptions, and the most specific subject level with a covering exception decides:
//!    the agent, then its person, then a group or project, then all user or all agent identities, then everyone.
//!    Within that level a rule that names the tool beats a risk rule, which beats an all-tools rule; with the same
//!    selector `deny` beats `approve`, which beats `allow`. So an ordinary deny for a group can be lifted for one
//!    person, which a guardrail cannot.
//! 4. A tool no exception covers takes the server's default for the agent's kind (user or agent identity) and the
//!    tool's reviewed risk. A tool nobody reviewed is hidden by default. Defaults are a layer of their own, never
//!    rules: changing a default never changes what an exception decides, only the tools and agents no exception
//!    covers.
//! 5. A tool that nothing above opened, only because no exception covers it and the default hides it, is opened by an
//!    approved access request ([`Rule::requested`]) for this agent or its person, up to the risk that was asked for.
//!    Such a rule is read last, so it beats no deny and no `approve`, and the agent's own narrowing still holds.
//!
//! A risk rule never covers a tool nobody reviewed. A tool that changed since anyone reviewed it (its description, a
//! schema that can refuse old calls, the server's hints) is `approve` at best for the callers the server's
//! [`ChangePolicy`] holds, which is everyone until an admin says otherwise: an `allow` (a rule's or a default's) on it
//! waits for a person until someone reviews it again, so access given for what the tool did before never lets it run
//! unseen. A rule a project admin wrote is held to the server's current project ceiling every time it is read, so
//! re-reviewing a tool upward or a lowered ceiling takes back what the rule gave. On a user agent, a rule on the agent itself can only make the
//! answer stricter than what its person would get: it narrows, never widens. The one rule that opens something for a
//! single user agent is an access request's.

use std::collections::BTreeSet;

use time::OffsetDateTime;
use uuid::Uuid;

/// What a rule does to the tools it covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Effect {
    Allow,
    Approve,
    Deny,
}

impl Effect {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "allow" => Self::Allow,
            "approve" => Self::Approve,
            "deny" => Self::Deny,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Approve => "approve",
            Self::Deny => "deny",
        }
    }
}

/// How dangerous a tool is, as an admin reviewed it. Ordered from least to most.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Risk {
    Unreviewed,
    Read,
    Write,
    Destructive,
}

impl Risk {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "unreviewed" => Self::Unreviewed,
            "read" => Self::Read,
            "write" => Self::Write,
            "destructive" => Self::Destructive,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unreviewed => "unreviewed",
            Self::Read => "read",
            Self::Write => "write",
            Self::Destructive => "destructive",
        }
    }
}

/// Which tools a rule covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tools {
    All,
    /// Every reviewed tool up to this risk.
    UpTo(Risk),
    Named(BTreeSet<String>),
}

impl Tools {
    fn covers(&self, tool: &Tool) -> bool {
        match self {
            Self::All => true,
            Self::UpTo(max) => tool.risk != Risk::Unreviewed && tool.risk <= *max,
            Self::Named(names) => names.contains(&tool.name),
        }
    }

    /// Named beats risk beats all.
    fn rank(&self) -> u8 {
        match self {
            Self::All => 0,
            Self::UpTo(_) => 1,
            Self::Named(_) => 2,
        }
    }
}

/// Whom a rule is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Subject {
    Everyone,
    UserAgents,
    AgentIdentities,
    User(Uuid),
    Group(Uuid),
    Project(Uuid),
    Agent(Uuid),
}

impl Subject {
    /// 0 is the most specific level.
    fn level(self) -> u8 {
        match self {
            Self::Agent(_) => 0,
            Self::User(_) => 1,
            Self::Group(_) | Self::Project(_) => 2,
            Self::UserAgents | Self::AgentIdentities => 3,
            Self::Everyone => 4,
        }
    }

    fn matches(self, c: &Caller) -> bool {
        match self {
            Self::Everyone => true,
            Self::UserAgents => c.person.is_some(),
            Self::AgentIdentities => c.person.is_none(),
            Self::User(u) => c.person == Some(u),
            Self::Group(g) => c.groups.contains(&g),
            Self::Project(p) => c.projects.contains(&p),
            Self::Agent(a) => c.agent == a,
        }
    }
}

/// One access rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub id: Uuid,
    pub subject: Subject,
    pub tools: Tools,
    pub effect: Effect,
    /// A `deny` that wins over every other rule (step 2). Ignored on an allow or approve.
    pub guardrail: bool,
    pub expires_at: Option<OffsetDateTime>,
    /// For a rule a project admin wrote: the server's project ceiling now. Such a rule's allow or approve covers
    /// only reviewed tools at or below it; `Some(Risk::Unreviewed)` (a ceiling of none) leaves it only its denies.
    /// `None` for every other rule.
    pub cap: Option<Risk>,
    /// Written by a yes to an access request: read last, and only for what nothing else decides (step 5).
    pub requested: bool,
}

impl Rule {
    fn is_guardrail(&self) -> bool {
        self.guardrail && self.effect == Effect::Deny
    }

    fn live(&self, now: OffsetDateTime) -> bool {
        self.expires_at.is_none_or(|t| t > now)
    }

    fn covers(&self, tool: &Tool) -> bool {
        if !self.tools.covers(tool) {
            return false;
        }
        match self.cap {
            Some(cap) if self.effect != Effect::Deny => {
                tool.risk != Risk::Unreviewed && tool.risk <= cap
            }
            _ => true,
        }
    }

    /// What this rule does to `tool`: an allow on a changed tool waits for a person.
    fn effect_on(&self, tool: &Tool) -> Effect {
        if tool.changed && self.effect == Effect::Allow {
            Effect::Approve
        } else {
            self.effect
        }
    }
}

/// The agent asking, with what it belongs to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Caller {
    pub agent: Uuid,
    /// The person who connected the agent; `None` for an agent identity.
    pub person: Option<Uuid>,
    /// The person's groups.
    pub groups: BTreeSet<Uuid>,
    /// Projects the agent belongs to: through its own scope grants, or its person's membership.
    pub projects: BTreeSet<Uuid>,
    /// The person is an owner or admin of the org: their agents' calls need no approval.
    pub manager: bool,
    /// The agent's own limits deny it every MCP server, whatever a server's rules open.
    pub no_servers: bool,
}

/// One tool the server offers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tool {
    pub name: String,
    pub risk: Risk,
    /// It changed since anyone last reviewed it, in a way this server holds this caller's calls for
    /// ([`ChangePolicy::holds`]).
    pub changed: bool,
}

/// What changed on a tool since anyone last reviewed it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Changes {
    pub description: bool,
    /// Its input schema, in a way that can refuse a call that worked.
    pub schema: bool,
    /// The server's own hints (read-only, destructive): changed, added or taken away.
    pub hints: bool,
}

/// What a change does to an agent's calls until someone reviews the tool again.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Default,
    serde::Serialize,
    serde::Deserialize,
    utoipa::ToSchema,
)]
#[serde(rename_all = "snake_case")]
#[schema(as = McpOnChange)]
pub enum OnChange {
    /// Calls the rules allow wait for a person; without per-call approvals the tool is hidden.
    #[default]
    Hold,
    /// The rules decide as if nothing changed.
    Run,
}

impl OnChange {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "hold" => Self::Hold,
            "run" => Self::Run,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hold => "hold",
            Self::Run => "run",
        }
    }
}

/// An [`OnChange`] for each kind of change. The default holds for all three (owner, 2026-12-24).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ChangeActions {
    pub description: OnChange,
    pub schema: OnChange,
    pub hints: OnChange,
}

impl ChangeActions {
    fn holds(self, changes: Changes) -> bool {
        (changes.description && self.description == OnChange::Hold)
            || (changes.schema && self.schema == OnChange::Hold)
            || (changes.hints && self.hints == OnChange::Hold)
    }
}

/// What a server does when a tool changes: for everyone, and for the subjects that differ.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChangePolicy {
    pub everyone: ChangeActions,
    pub exceptions: Vec<(Subject, ChangeActions)>,
}

impl ChangePolicy {
    /// Whether `changes` hold this caller's calls: the most specific exception for the caller decides, and at one
    /// level (two groups, a group and a project) a hold wins.
    pub fn holds(&self, caller: &Caller, changes: Changes) -> bool {
        if changes == Changes::default() {
            return false;
        }
        let mine = || self.exceptions.iter().filter(|(s, _)| s.matches(caller));
        match mine().map(|(s, _)| s.level()).min() {
            None => self.everyone.holds(changes),
            Some(level) => mine().any(|(s, a)| s.level() == level && a.holds(changes)),
        }
    }
}

/// How a skill's entry among the tools begins. A skill is text an agent follows, so a changed one always waits for a
/// review, whatever the server's settings say.
pub const SKILL_PREFIX: &str = "skill.";

/// A tool as it is stored, before a caller's change settings are applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredTool {
    pub name: String,
    pub risk: Risk,
    pub changes: Changes,
}

/// Everything about one server that decides an agent's calls.
#[derive(Debug, Clone, Copy)]
pub struct ServerAccess<'a> {
    pub enabled: bool,
    pub defaults: &'a Defaults,
    pub rules: &'a [Rule],
    pub changes: &'a ChangePolicy,
    /// The plan approves calls one by one.
    pub approvals: bool,
}

/// The answer an agent gets on one tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verdict {
    pub decision: Decision,
    /// The tool changed since its review, and the server's settings hold this caller for it.
    pub changed: bool,
    /// The tool changed, and that is why this is not what the rules alone give.
    pub held_for_change: bool,
}

impl ServerAccess<'_> {
    /// The final answer for `caller` on `tool`: the rules, the change settings, the plan and the owner's own agents.
    pub fn verdict(&self, caller: &Caller, tool: &StoredTool, now: OffsetDateTime) -> Verdict {
        let decide = |changed: bool| {
            let tool = Tool {
                name: tool.name.clone(),
                risk: tool.risk,
                changed,
            };
            let d = decide_with(caller, self.enabled, self.defaults, self.rules, &tool, now);
            if changed {
                // A change is new to an owner too: their own agent waits like everyone's until someone looks.
                without_approvals(d, self.approvals)
            } else {
                for_caller(d, caller, self.approvals)
            }
        };
        let skill = tool.name.starts_with(SKILL_PREFIX);
        let held = if skill {
            tool.changes != Changes::default()
        } else {
            self.changes.holds(caller, tool.changes)
        };
        let plain = decide(false);
        if !held {
            return Verdict {
                decision: plain,
                changed: false,
                held_for_change: false,
            };
        }
        let mut decision = decide(true);
        if let (true, Decision::Approve { rule }) = (skill, decision) {
            // A skill is read, never called: there is no call to hold, so it is hidden.
            decision = Decision::Hide {
                reason: HideReason::Denied,
                rule,
            };
        }
        Verdict {
            decision,
            changed: true,
            held_for_change: decision.as_str() != plain.as_str(),
        }
    }
}

/// What a server's default gives a tool no exception covers.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Default,
    serde::Serialize,
    serde::Deserialize,
    utoipa::ToSchema,
)]
#[serde(rename_all = "snake_case")]
#[schema(as = McpDefaultEffect)]
pub enum DefaultEffect {
    Allow,
    Approve,
    #[default]
    Hide,
}

impl DefaultEffect {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "allow" => Self::Allow,
            "approve" => Self::Approve,
            "hide" => Self::Hide,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Approve => "approve",
            Self::Hide => "hide",
        }
    }
}

/// A default for each reviewed risk. A tool nobody reviewed is always hidden by default.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Default,
    serde::Serialize,
    serde::Deserialize,
    utoipa::ToSchema,
)]
#[serde(deny_unknown_fields)]
#[schema(as = McpTierDefaults)]
pub struct TierDefaults {
    pub read: DefaultEffect,
    pub write: DefaultEffect,
    pub destructive: DefaultEffect,
}

impl TierDefaults {
    fn for_risk(self, risk: Risk) -> DefaultEffect {
        match risk {
            Risk::Unreviewed => DefaultEffect::Hide,
            Risk::Read => self.read,
            Risk::Write => self.write,
            Risk::Destructive => self.destructive,
        }
    }

    /// Whether some risk gets more here than with `other`.
    pub fn opens_more_than(self, other: Self) -> bool {
        // From the most open to the least, as the enum lists them.
        [
            (self.read, other.read),
            (self.write, other.write),
            (self.destructive, other.destructive),
        ]
        .iter()
        .any(|(mine, theirs)| (*mine as u8) < *theirs as u8)
    }

    pub fn opens_anything(self) -> bool {
        [self.read, self.write, self.destructive]
            .iter()
            .any(|e| *e != DefaultEffect::Hide)
    }
}

/// A server's defaults: what user agents and agent identities get on a tool no exception covers. `Defaults::default()`
/// hides everything: no access until an admin opens it.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Default,
    serde::Serialize,
    serde::Deserialize,
    utoipa::ToSchema,
)]
#[serde(deny_unknown_fields)]
#[schema(as = McpDefaultAccess)]
pub struct Defaults {
    /// Agents a person connected (Claude Code, Cursor and the like).
    pub user_agents: TierDefaults,
    /// Agents that run for the workspace with no person behind them.
    pub agent_identities: TierDefaults,
}

impl Defaults {
    fn of(&self, caller: &Caller) -> TierDefaults {
        if caller.person.is_some() {
            self.user_agents
        } else {
            self.agent_identities
        }
    }
}

/// Why a tool is hidden.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HideReason {
    ServerOff,
    /// No exception covers it and the default hides it.
    NoRule,
    Denied,
}

impl HideReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ServerOff => "server_off",
            Self::NoRule => "no_rule",
            Self::Denied => "denied",
        }
    }
}

/// The answer for one tool, with the rule that decided it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// `rule` is `None` when the server's default decided.
    Allow {
        rule: Option<Uuid>,
    },
    Approve {
        rule: Option<Uuid>,
    },
    Hide {
        reason: HideReason,
        rule: Option<Uuid>,
    },
}

impl Decision {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow { .. } => "allow",
            Self::Approve { .. } => "approve",
            Self::Hide { .. } => "hide",
        }
    }

    pub fn rule(self) -> Option<Uuid> {
        match self {
            Self::Allow { rule } | Self::Approve { rule } | Self::Hide { rule, .. } => rule,
        }
    }

    /// Hide is strictest, then approve, then allow.
    pub(crate) fn strictness(self) -> u8 {
        match self {
            Self::Allow { .. } => 0,
            Self::Approve { .. } => 1,
            Self::Hide { .. } => 2,
        }
    }
}

/// The best rule among `rules` (all covering, all at one level): named over risk over all, then deny over approve
/// over allow.
fn best<'a>(rules: impl Iterator<Item = &'a Rule>, tool: &Tool) -> Option<&'a Rule> {
    rules.max_by_key(|r| {
        let strict = match r.effect_on(tool) {
            Effect::Allow => 0,
            Effect::Approve => 1,
            Effect::Deny => 2,
        };
        (r.tools.rank(), strict)
    })
}

fn from_rule(r: &Rule, tool: &Tool) -> Decision {
    match r.effect_on(tool) {
        Effect::Allow => Decision::Allow { rule: Some(r.id) },
        Effect::Approve => Decision::Approve { rule: Some(r.id) },
        Effect::Deny => Decision::Hide {
            reason: HideReason::Denied,
            rule: Some(r.id),
        },
    }
}

/// The default's answer for a tool no exception covers. An allow on a changed tool waits for a person, as a rule's.
fn from_default(d: TierDefaults, tool: &Tool) -> Decision {
    match d.for_risk(tool.risk) {
        DefaultEffect::Allow if tool.changed => Decision::Approve { rule: None },
        DefaultEffect::Allow => Decision::Allow { rule: None },
        DefaultEffect::Approve => Decision::Approve { rule: None },
        DefaultEffect::Hide => Decision::Hide {
            reason: HideReason::NoRule,
            rule: None,
        },
    }
}

/// The decision without per-call approvals. Approving a call is an Enterprise feature
/// (`Feature::McpApprovals`); a build or plan without it has nobody to ask, so a tool that would wait
/// for a person (an `approve` rule, or an `allow` on a tool held because it changed) is hidden
/// instead, by the same rule: never let it run unseen.
pub fn without_approvals(d: Decision, approvals: bool) -> Decision {
    match d {
        Decision::Approve { rule } if !approvals => Decision::Hide {
            reason: HideReason::Denied,
            rule,
        },
        d => d,
    }
}

/// [`without_approvals`] for one caller. With approvals on, a tool that waits for a person is allowed for the agent of
/// an owner or admin: they may change the rule themselves, so asking them to approve their own agent's call adds
/// nothing (owner, 2026-12-15). An agent identity has no person and always waits.
pub fn for_caller(d: Decision, caller: &Caller, approvals: bool) -> Decision {
    match d {
        Decision::Approve { rule } if approvals && caller.manager && caller.person.is_some() => {
            Decision::Allow { rule }
        }
        d => without_approvals(d, approvals),
    }
}

/// The decision for one tool, with no defaults: what is not covered by a rule is hidden.
pub fn decide(
    caller: &Caller,
    enabled: bool,
    rules: &[Rule],
    tool: &Tool,
    now: OffsetDateTime,
) -> Decision {
    decide_with(caller, enabled, &Defaults::default(), rules, tool, now)
}

/// The decision for one tool, with the server's defaults for what no exception covers.
pub fn decide_with(
    caller: &Caller,
    enabled: bool,
    defaults: &Defaults,
    rules: &[Rule],
    tool: &Tool,
    now: OffsetDateTime,
) -> Decision {
    if !enabled {
        return Decision::Hide {
            reason: HideReason::ServerOff,
            rule: None,
        };
    }
    let covering: Vec<&Rule> = rules
        .iter()
        .filter(|r| r.live(now) && r.subject.matches(caller) && r.covers(tool))
        .collect();
    let (requested, covering): (Vec<&Rule>, Vec<&Rule>) =
        covering.into_iter().partition(|r| r.requested);
    if let Some(guard) = covering.iter().find(|r| r.is_guardrail()) {
        return from_rule(guard, tool);
    }
    let user_agent = caller.person.is_some();
    // For a user agent the agent's own rules only narrow, so the person's answer is decided without them.
    let base_rules = covering
        .iter()
        .copied()
        .filter(|r| !(user_agent && matches!(r.subject, Subject::Agent(_))));
    let base = base_rules
        .clone()
        .map(|r| r.subject.level())
        .min()
        .and_then(|level| best(base_rules.filter(|r| r.subject.level() == level), tool))
        .map_or_else(
            || from_default(defaults.of(caller), tool),
            |r| from_rule(r, tool),
        );
    let base = match base {
        Decision::Hide {
            reason: HideReason::NoRule,
            ..
        } => best(requested.into_iter(), tool).map_or(base, |r| from_rule(r, tool)),
        _ => base,
    };
    if !user_agent {
        return base;
    }
    let Some(own) = best(
        covering
            .iter()
            .copied()
            .filter(|r| matches!(r.subject, Subject::Agent(_))),
        tool,
    ) else {
        return base;
    };
    let own = from_rule(own, tool);
    if own.strictness() > base.strictness() {
        own
    } else {
        base
    }
}

/// Whether the agent may reach the server at all, with no defaults.
pub fn reachable(caller: &Caller, enabled: bool, rules: &[Rule], now: OffsetDateTime) -> bool {
    reachable_with(caller, enabled, &Defaults::default(), rules, now)
}

/// Whether a live guardrail denies the caller every tool, whatever other rules or defaults open.
pub fn denied_all(caller: &Caller, rules: &[Rule], now: OffsetDateTime) -> bool {
    rules.iter().any(|r| {
        r.live(now) && r.is_guardrail() && r.tools == Tools::All && r.subject.matches(caller)
    })
}

/// Whether the agent may reach the server at all: it is on, and some live allow or approve rule is for this agent, an
/// access request gave it something, or the default for its kind opens a risk. Limits that deny the agent MCP servers close them all. A server the agent cannot reach answers 404, so its existence does not
/// leak.
pub fn reachable_with(
    caller: &Caller,
    enabled: bool,
    defaults: &Defaults,
    rules: &[Rule],
    now: OffsetDateTime,
) -> bool {
    enabled
        && !caller.no_servers
        && (defaults.of(caller).opens_anything()
            || rules.iter().any(|r| {
                r.live(now)
                    && r.effect != Effect::Deny
                    && r.cap != Some(Risk::Unreviewed)
                    && r.subject.matches(caller)
                    && (r.requested
                        || !(caller.person.is_some() && matches!(r.subject, Subject::Agent(_))))
            }))
}

#[cfg(test)]
#[path = "mcp_access_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "mcp_access_matrix_tests.rs"]
mod matrix_tests;
