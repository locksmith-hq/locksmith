//! Who may use which tool of an MCP server (design: MCP gateway access model).
//!
//! A pure evaluator over one server's access rules (`mcp_access_rules`) for one agent. The API and the gateway's
//! decisions endpoint load the rules and the agent's memberships, then ask [`decide`] once per tool and
//! [`reachable`] once per server. Nothing here reads the database, so every branch is unit-tested.
//!
//! The order, for one agent, one server and one tool:
//!
//! 1. A server that is off hides every tool.
//! 2. A tool no unexpired rule covers for this agent is hidden (deny by default).
//! 3. Any covering `deny` hides it, whatever else matches.
//! 4. Otherwise the most specific subject level decides: the agent, then its person, then a group or project, then
//!    all user or all service agents, then everyone.
//! 5. Within that level a rule that names the tool beats a risk rule, which beats an all-tools rule; with the same
//!    selector `approve` beats `allow`.
//!
//! A risk rule never covers a tool nobody reviewed. A tool whose description changed since anyone reviewed it is
//! `approve` at best: an `allow` that names it or covers all tools waits for a person until someone reviews it again,
//! so a rule written for what the tool did before never lets it run unseen. A rule a project admin wrote is held to
//! the server's current project ceiling every time it is read, so re-reviewing a tool upward, a tool that changed or
//! a lowered ceiling takes back what the rule gave. On a user agent, a rule on the agent itself can only make the
//! answer stricter than what its person would get: it narrows, never widens.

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
    ServiceAgents,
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
            Self::UserAgents | Self::ServiceAgents => 3,
            Self::Everyone => 4,
        }
    }

    fn matches(self, c: &Caller) -> bool {
        match self {
            Self::Everyone => true,
            Self::UserAgents => c.person.is_some(),
            Self::ServiceAgents => c.person.is_none(),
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
    pub expires_at: Option<OffsetDateTime>,
    /// For a rule a project admin wrote: the server's project ceiling now. Such a rule's allow or approve covers
    /// only reviewed tools at or below it; `Some(Risk::Unreviewed)` (a ceiling of none) leaves it only its denies.
    /// `None` for every other rule.
    pub cap: Option<Risk>,
}

impl Rule {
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
    /// The person who connected the agent; `None` for a service agent.
    pub person: Option<Uuid>,
    /// The person's groups.
    pub groups: BTreeSet<Uuid>,
    /// Projects the agent belongs to: through its own scope grants, or its person's membership.
    pub projects: BTreeSet<Uuid>,
}

/// One tool the server offers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tool {
    pub name: String,
    pub risk: Risk,
    /// Its description changed since anyone last reviewed it.
    pub changed: bool,
}

/// Why a tool is hidden.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HideReason {
    ServerOff,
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
    Allow {
        rule: Uuid,
    },
    Approve {
        rule: Uuid,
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
            Self::Allow { rule } | Self::Approve { rule } => Some(rule),
            Self::Hide { rule, .. } => rule,
        }
    }

    /// Hide is strictest, then approve, then allow.
    fn strictness(self) -> u8 {
        match self {
            Self::Allow { .. } => 0,
            Self::Approve { .. } => 1,
            Self::Hide { .. } => 2,
        }
    }
}

/// The best rule among `rules` (all covering, none deny): named over risk over all, approve over allow.
fn best<'a>(rules: impl Iterator<Item = &'a Rule>, tool: &Tool) -> Option<&'a Rule> {
    rules.max_by_key(|r| (r.tools.rank(), r.effect_on(tool) == Effect::Approve))
}

fn from_rule(r: &Rule, tool: &Tool) -> Decision {
    match r.effect_on(tool) {
        Effect::Allow => Decision::Allow { rule: r.id },
        Effect::Approve => Decision::Approve { rule: r.id },
        Effect::Deny => Decision::Hide {
            reason: HideReason::Denied,
            rule: Some(r.id),
        },
    }
}

/// The decision without per-call approvals. Approving a call is an Enterprise feature
/// (`Feature::McpApprovals`); a build or plan without it has nobody to ask, so a tool that would wait
/// for a person (an `approve` rule, or an `allow` on a tool whose description changed) is hidden
/// instead, by the same rule: never let it run unseen.
pub fn without_approvals(d: Decision, approvals: bool) -> Decision {
    match d {
        Decision::Approve { rule } if !approvals => Decision::Hide {
            reason: HideReason::Denied,
            rule: Some(rule),
        },
        d => d,
    }
}

/// The decision for one tool.
pub fn decide(
    caller: &Caller,
    enabled: bool,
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
    if let Some(deny) = covering.iter().find(|r| r.effect == Effect::Deny) {
        return from_rule(deny, tool);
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
        .map_or(
            Decision::Hide {
                reason: HideReason::NoRule,
                rule: None,
            },
            |r| from_rule(r, tool),
        );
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

/// Whether the agent may reach the server at all: it is on and some live allow or approve rule is for this agent.
/// A server the agent cannot reach answers 404, so its existence does not leak.
pub fn reachable(caller: &Caller, enabled: bool, rules: &[Rule], now: OffsetDateTime) -> bool {
    enabled
        && rules.iter().any(|r| {
            r.live(now)
                && r.effect != Effect::Deny
                && r.cap != Some(Risk::Unreviewed)
                && r.subject.matches(caller)
                && !(caller.person.is_some() && matches!(r.subject, Subject::Agent(_)))
        })
}

#[cfg(test)]
#[path = "mcp_access_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "mcp_access_matrix_tests.rs"]
mod matrix_tests;
