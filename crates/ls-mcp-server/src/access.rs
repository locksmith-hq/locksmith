//! What a person authorizes an app to do on the hub MCP (change m2-hub-authorize).
//!
//! The hub's tools are grouped in [`Area`]s, named as the console names the same things. A person
//! who authorizes an app gives each area a [`Level`]; a tool is listed and may be called only when
//! the area's level covers what the tool [`Need`]s. Each area's highest level also depends on the
//! person's role ([`Area::max_for`]): the Authorize page shows nothing the role cannot grant.

use serde::{Deserialize, Serialize};

/// A group of hub tools, as the Authorize page lists them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Area {
    Projects,
    Secrets,
    AgentAccess,
    /// What an agent needs to work: the agent itself, its secrets, where they are sent, and MCP servers.
    AgentSetup,
    Users,
    AuditLog,
}

/// What a tool does in its area.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Need {
    /// Reads only.
    View,
    /// Changes something.
    Change,
}

/// How much of an area an app may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    None,
    View,
    /// Changes without reading: offered only where [`Area::offers_change_only`].
    ChangeOnly,
    /// Reads and changes.
    Change,
}

/// The workspace role of the person who authorizes, as far as the Authorize page needs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Owner,
    Admin,
    Member,
}

impl Level {
    /// Whether this level lets a tool with `need` run.
    pub const fn allows(self, need: Need) -> bool {
        matches!(
            (self, need),
            (Self::View | Self::Change, Need::View)
                | (Self::ChangeOnly | Self::Change, Need::Change)
        )
    }

    /// The level's stable name (API, storage).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::View => "view",
            Self::ChangeOnly => "change_only",
            Self::Change => "change",
        }
    }

    /// The level from its stable name.
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "none" => Self::None,
            "view" => Self::View,
            "change_only" => Self::ChangeOnly,
            "change" => Self::Change,
            _ => return None,
        })
    }

    /// How the Authorize page names the level.
    pub const fn label(self) -> &'static str {
        match self {
            Self::None => "No access",
            Self::View => "View",
            Self::ChangeOnly => "Change only",
            Self::Change => "View and change",
        }
    }

    /// Whether `self` gives no more than `max` (`ChangeOnly` sits under `Change`, beside `View`).
    pub const fn within(self, max: Self) -> bool {
        matches!(
            (self, max),
            (Self::None, _)
                | (_, Self::Change)
                | (Self::View, Self::View)
                | (Self::ChangeOnly, Self::ChangeOnly)
        )
    }
}

impl Area {
    /// Every area, in the order the Authorize page shows them.
    pub const ALL: [Self; 6] = [
        Self::Projects,
        Self::Secrets,
        Self::AgentAccess,
        Self::AgentSetup,
        Self::Users,
        Self::AuditLog,
    ];

    /// The area's stable name (API, storage).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Projects => "projects",
            Self::Secrets => "secrets",
            Self::AgentAccess => "agent_access",
            Self::AgentSetup => "agent_setup",
            Self::Users => "users",
            Self::AuditLog => "audit_log",
        }
    }

    /// The area from its stable name.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.as_str() == s)
    }

    /// The area's name on the Authorize page (the console's own name for the same things).
    pub const fn title(self) -> &'static str {
        match self {
            Self::Projects => "Projects and environments",
            Self::Secrets => "Secrets",
            Self::AgentAccess => "Agent access",
            Self::AgentSetup => "Agent setup",
            Self::Users => "Users",
            Self::AuditLog => "Audit log",
        }
    }

    /// One line on what the area covers.
    pub const fn summary(self) -> &'static str {
        match self {
            Self::Projects => "Create projects, add or rename environments.",
            Self::Secrets => "Names, versions and new secrets. Values are never shared.",
            Self::AgentAccess => "Which agents reach which secrets, and for how long.",
            Self::AgentSetup => {
                "Add agents, give them secrets, choose the sites secrets go to, connect MCP servers. \
                 Never in production."
            }
            Self::Users => "Who is in the workspace, and inviting members.",
            Self::AuditLog => "Who did what, and when.",
        }
    }

    /// Whether the area's changes give an app more reach than the area itself: the page marks it.
    pub const fn sensitive(self) -> bool {
        matches!(self, Self::AgentAccess | Self::AgentSetup | Self::Users)
    }

    /// Whether "Change only" is offered: an app may add to the area without reading it.
    pub const fn offers_change_only(self) -> bool {
        matches!(self, Self::Secrets)
    }

    /// Whether the area has tools that change something.
    pub const fn has_changes(self) -> bool {
        !matches!(self, Self::AuditLog)
    }

    /// The most a person with `role` can authorize in the area. Changes still pass the API's own
    /// checks (project roles, plan limits) on every call.
    pub const fn max_for(self, role: Role) -> Level {
        match (self, role) {
            (Self::AuditLog, _) => Level::View,
            // Changing agents' access, the agents themselves and who is in the workspace is for the people who manage it.
            (Self::AgentAccess | Self::AgentSetup | Self::Users, Role::Member) => Level::View,
            _ => Level::Change,
        }
    }

    /// The levels the Authorize page offers for the area to a person with `role`, lowest first.
    pub fn levels_for(self, role: Role) -> Vec<Level> {
        let max = self.max_for(role);
        [Level::None, Level::View, Level::ChangeOnly, Level::Change]
            .into_iter()
            .filter(|l| l.within(max))
            .filter(|l| *l != Level::ChangeOnly || self.offers_change_only())
            .filter(|l| !matches!(l, Level::ChangeOnly | Level::Change) || self.has_changes())
            .collect()
    }
}

/// The area and need of each hub tool. A hub tool missing here is in no area: it is always listed
/// (`explain_block`, which reads a static table).
pub const HUB_TOOL_ACCESS: &[(&str, Area, Need)] = &[
    ("list_projects", Area::Projects, Need::View),
    ("create_project", Area::Projects, Need::Change),
    ("update_project", Area::Projects, Need::Change),
    ("create_environment", Area::Projects, Need::Change),
    ("update_environment", Area::Projects, Need::Change),
    ("list_secrets", Area::Secrets, Need::View),
    ("create_secret", Area::Secrets, Need::Change),
    ("list_agents", Area::AgentAccess, Need::View),
    ("list_grants", Area::AgentAccess, Need::View),
    ("revoke_grant", Area::AgentAccess, Need::Change),
    ("list_bindings", Area::AgentSetup, Need::View),
    ("list_mcp_servers", Area::AgentSetup, Need::View),
    ("create_agent", Area::AgentSetup, Need::Change),
    ("create_grant", Area::AgentSetup, Need::Change),
    ("create_binding", Area::AgentSetup, Need::Change),
    ("create_mcp_server", Area::AgentSetup, Need::Change),
    ("list_users", Area::Users, Need::View),
    ("create_invite", Area::Users, Need::Change),
    ("read_activity", Area::AuditLog, Need::View),
];

/// The area and need of hub tool `name`, or `None` for a tool in no area.
pub fn hub_tool_access(name: &str) -> Option<(Area, Need)> {
    HUB_TOOL_ACCESS
        .iter()
        .find(|(n, _, _)| *n == name)
        .map(|(_, a, n)| (*a, *n))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_allow_what_they_say() {
        assert!(Level::View.allows(Need::View));
        assert!(!Level::View.allows(Need::Change));
        assert!(Level::Change.allows(Need::View) && Level::Change.allows(Need::Change));
        assert!(Level::ChangeOnly.allows(Need::Change));
        assert!(!Level::ChangeOnly.allows(Need::View));
        assert!(!Level::None.allows(Need::View) && !Level::None.allows(Need::Change));
    }

    #[test]
    fn names_round_trip() {
        for a in Area::ALL {
            assert_eq!(Area::parse(a.as_str()), Some(a));
        }
        for l in [Level::None, Level::View, Level::ChangeOnly, Level::Change] {
            assert_eq!(Level::parse(l.as_str()), Some(l));
        }
        assert_eq!(Level::parse("write"), None);
    }

    #[test]
    fn a_role_is_offered_only_what_it_can_grant() {
        assert_eq!(
            Area::AgentAccess.levels_for(Role::Member),
            vec![Level::None, Level::View]
        );
        for area in [Area::AgentSetup, Area::Users] {
            assert_eq!(
                area.levels_for(Role::Member),
                vec![Level::None, Level::View]
            );
            assert_eq!(
                area.levels_for(Role::Admin),
                vec![Level::None, Level::View, Level::Change]
            );
        }
        assert_eq!(
            Area::AuditLog.levels_for(Role::Owner),
            vec![Level::None, Level::View]
        );
        assert_eq!(
            Area::Secrets.levels_for(Role::Member),
            vec![Level::None, Level::View, Level::ChangeOnly, Level::Change]
        );
        assert_eq!(
            Area::Projects.levels_for(Role::Admin),
            vec![Level::None, Level::View, Level::Change]
        );
    }

    #[test]
    fn every_hub_tool_but_explain_block_is_in_an_area() {
        for t in crate::hub_tools() {
            if t.name == "explain_block" {
                assert!(hub_tool_access(t.name).is_none());
            } else {
                assert!(hub_tool_access(t.name).is_some(), "{} has no area", t.name);
            }
        }
        for (name, _, _) in HUB_TOOL_ACCESS {
            assert!(
                crate::hub_tools().iter().any(|t| t.name == *name),
                "{name} is not a hub tool"
            );
        }
    }
}
