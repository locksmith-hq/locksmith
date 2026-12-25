//! What each route asks of an API key.
//!
//! [`RULES`] names every operation a key may call. An operation that is not in it refuses keys, so a new route is closed to
//! them until somebody decides. `authz.lock` lists the table, and the owner reviews changes to it.
//!
//! A key acts as its user, and can do less: the request passes this table, then the route's own
//! [`Need`](super::routes::Need) and the handler's checks, with what the user may do now cut down to
//! [`Access::permissions`].
//!
//! A user's key is often kept on a laptop where a coding agent runs. So it never gives access, makes an agent or changes
//! its limits ([`Rule::Agents`]), never sends a value somewhere ([`Rule::SendOut`]), and never approves, signs in, or
//! makes another key (not listed). A service account can be given the first ([`Access::agents`]), off until an admin turns it on;
//! no key has the second yet.
//!
//! A service account's key acts as the account, which holds what its access gives and nothing else
//! ([`Access::service_permissions`]).

use std::collections::BTreeMap;

use ls_mcp_server::access::{Area, Level, Need};

use super::Permission;
use super::roles::PermissionSet;
use crate::problem::ApiError;

/// What an operation asks of a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    /// Any key that works.
    Any,
    /// A level in an area.
    Area(Area, Need),
    /// A level in an area, and every project: the operation is about no single one.
    EveryProject(Area, Need),
    /// Giving access, making agents and changing their limits: a service account with [`Access::agents`], never a user's key.
    Agents,
    /// Deciding where a value goes: whoever controls that can get the value.
    SendOut,
}

const fn view(area: Area) -> Rule {
    Rule::Area(area, Need::View)
}

const fn change(area: Area) -> Rule {
    Rule::Area(area, Need::Change)
}

/// Every operation a key may call, and the ones only a service account could be allowed to.
pub const RULES: &[(Rule, &[&str])] = &[
    (
        Rule::Any,
        &[
            "get_current_api_key",
            "get_current_org",
            "get_entitlements",
            "get_my_permissions",
        ],
    ),
    (
        view(Area::Projects),
        &[
            "get_environment",
            "get_project",
            "list_all_environments",
            "list_environments",
            "list_projects",
        ],
    ),
    (
        change(Area::Projects),
        &[
            "create_environment",
            "delete_environment",
            "delete_project",
            "update_environment",
            "update_project",
        ],
    ),
    (
        Rule::EveryProject(Area::Projects, Need::Change),
        &["create_project"],
    ),
    (
        view(Area::Secrets),
        &[
            "get_secret",
            "get_secret_write",
            "list_all_secrets",
            "list_secret_usages",
            "list_secret_versions",
            "list_secrets",
        ],
    ),
    (
        change(Area::Secrets),
        &[
            "create_sealed_secret_version",
            "create_secret",
            "create_secret_version",
            "delete_secret",
            "get_seal_key",
            "restore_secret_version",
            "update_secret",
        ],
    ),
    (
        view(Area::AgentAccess),
        &[
            "get_agent",
            "get_agent_pause",
            "get_agent_session",
            "list_access_grants",
            "list_agent_grants",
            "list_agent_profiles",
            "list_agent_scope_grants",
            "list_agent_sessions",
            "list_agents",
            "list_all_agent_grants",
            "get_workload_identity",
            "list_workload_identities",
        ],
    ),
    // Only what stops an agent. Removing a grant is not here: a grant can carry limits that hold the agent back.
    (
        change(Area::AgentAccess),
        &[
            "block_agent",
            "revoke_agent_session",
            "revoke_all_agent_sessions",
        ],
    ),
    (
        view(Area::AgentSetup),
        &[
            "get_mcp_server",
            "list_bindings",
            "list_gateway_bindings",
            "list_mcp_rules",
            "list_mcp_server_tools",
            "list_mcp_servers",
        ],
    ),
    (
        view(Area::Users),
        &["get_member", "list_invites", "list_members"],
    ),
    (
        view(Area::AuditLog),
        &["get_audit_ledger", "get_audit_status", "list_audit_events"],
    ),
    (
        Rule::Agents,
        &[
            "create_agent",
            "create_agent_grant",
            "create_workload_identity",
            "delete_agent",
            "delete_agent_grant",
            "delete_workload_identity",
            "give_grants",
            "revoke_agent_scope_grant",
            "rotate_agent_enrollment_secret",
            "set_agent_grant_limits",
            "set_agent_limits",
            // A grant on a whole environment leaves out what is restricted, so ending that gives access.
            "set_environment_restricted",
            "set_secret_restricted",
        ],
    ),
    (
        Rule::SendOut,
        &[
            "create_connection",
            "create_gateway_binding",
            "create_integration_credential",
            "create_kubernetes_cluster",
            "create_share",
            "create_sync",
            "delete_connection",
            "delete_gateway_binding",
            "delete_sync",
            "remove_kubernetes_cluster",
            "replace_gateway_binding",
            "revoke_share",
            "run_sync",
            "update_connection",
            "update_sync",
        ],
    ),
];

/// What operation `id` asks of a key; `None` refuses every key.
pub fn rule_of(id: &str) -> Option<Rule> {
    RULES
        .iter()
        .find(|(_, ops)| ops.contains(&id))
        .map(|(rule, _)| *rule)
}

/// The most a user's key may have in `area`.
pub const fn most(area: Area) -> Level {
    match area {
        Area::Projects | Area::Secrets | Area::AgentAccess => Level::Change,
        Area::AgentSetup | Area::Users | Area::AuditLog => Level::View,
    }
}

/// Whether the area is about single projects, so that a key for chosen projects can have it. The others answer for the
/// whole workspace.
const fn by_project(area: Area) -> bool {
    matches!(area, Area::Projects | Area::Secrets)
}

/// What a user gave their key, or an admin a service account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Access {
    pub levels: BTreeMap<Area, Level>,
    pub all_projects: bool,
    /// [`Rule::Agents`]. For a service account only.
    pub agents: bool,
}

impl Access {
    /// [`Self::check_levels`], and `400` for a key that could do nothing.
    pub fn check(&self) -> Result<(), ApiError> {
        self.check_levels()?;
        if self.levels.values().all(|l| *l == Level::None) {
            return Err(ApiError::validation(
                "`access` must give the key at least one area",
            ));
        }
        Ok(())
    }

    /// `400` for a level no key may have, and for an area of the whole workspace with chosen projects.
    pub fn check_levels(&self) -> Result<(), ApiError> {
        for (area, level) in &self.levels {
            if *level == Level::None {
                continue;
            }
            if !level.within(most(*area)) {
                return Err(ApiError::validation(format!(
                    "`access.{}` may be at most `{}`: an API key never does more there",
                    area.as_str(),
                    most(*area).as_str()
                )));
            }
            if *level == Level::ChangeOnly && !area.offers_change_only() {
                return Err(ApiError::validation(format!(
                    "`access.{}` may be `none`, `view` or `change`",
                    area.as_str()
                )));
            }
            if !self.all_projects && !by_project(*area) {
                return Err(ApiError::validation(format!(
                    "`access.{}` covers the whole workspace: leave it out, or give the key every project",
                    area.as_str()
                )));
            }
        }
        if self.agents && !(self.all_projects && self.level(Area::AgentAccess) == Level::Change) {
            return Err(ApiError::validation(
                "`manage_agents` needs every project and `access.agent_access` at `change`",
            ));
        }
        Ok(())
    }

    fn level(&self, area: Area) -> Level {
        self.levels.get(&area).copied().unwrap_or(Level::None)
    }

    /// Whether a key with this access may call an operation with `rule`.
    pub fn allows(&self, rule: Rule) -> bool {
        match rule {
            Rule::Any => true,
            Rule::Area(area, need) => {
                (self.all_projects || by_project(area)) && self.level(area).allows(need)
            }
            Rule::EveryProject(area, need) => self.all_projects && self.level(area).allows(need),
            Rule::Agents => self.agents,
            Rule::SendOut => false,
        }
    }

    /// What a service account with this access holds. It opens its projects without [`Permission::ProjectsAll`], which
    /// here only lets it change what production protects.
    pub fn service_permissions(&self, production: bool) -> PermissionSet {
        let given = self.permissions();
        PermissionSet::of(Permission::ALL.into_iter().filter(|p| match p {
            Permission::ProjectsAll => production && given.contains(*p),
            // Agent identities only: never an agent a user connected (`agents.others`, `agents.grant`).
            Permission::AgentsManage => self.agents,
            _ => given.contains(*p),
        }))
    }

    /// The most the key may use of what its user holds.
    pub fn permissions(&self) -> PermissionSet {
        let mut allowed = Vec::new();
        // Owners and admins open every project; which ones the key may touch is narrowed where projects are read.
        if self.level(Area::Projects) != Level::None || self.level(Area::Secrets) != Level::None {
            allowed.push(Permission::ProjectsAll);
        }
        for (area, need, permission) in [
            (Area::AgentAccess, Need::View, Permission::AgentsView),
            (Area::AgentAccess, Need::Change, Permission::AgentsStop),
            (Area::Users, Need::View, Permission::MembersView),
            (Area::AuditLog, Need::View, Permission::AuditView),
        ] {
            if self.allows(Rule::Area(area, need)) {
                allowed.push(permission);
            }
        }
        PermissionSet::of(allowed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn access(all_projects: bool, levels: &[(Area, Level)]) -> Access {
        Access {
            levels: levels.iter().copied().collect(),
            all_projects,
            agents: false,
        }
    }

    #[test]
    fn a_key_with_everything_still_gives_no_access_and_sends_nothing_out() {
        let all: Vec<_> = Area::ALL.into_iter().map(|a| (a, most(a))).collect();
        let key = access(true, &all);
        key.check().unwrap();
        assert!(!key.allows(Rule::Agents) && !key.allows(Rule::SendOut));
        for never in [
            Permission::AgentsManage,
            Permission::AgentsApprove,
            Permission::AgentsGrant,
            Permission::AgentsOthers,
            Permission::BindingsManage,
            Permission::ConnectionsManage,
            Permission::MembersInvite,
            Permission::MembersRoles,
            Permission::HoldsManage,
            Permission::PoliciesManage,
            Permission::DecoysView,
            Permission::ApiKeysManage,
        ] {
            assert!(!key.permissions().contains(never), "{}", never.key());
        }
    }

    #[test]
    fn a_service_account_manages_agents_only_with_the_right_for_it() {
        let mut account = access(true, &[(Area::AgentAccess, Level::Change)]);
        let manages = |a: &Access| {
            a.service_permissions(true)
                .contains(Permission::AgentsManage)
        };
        assert!(!account.allows(Rule::Agents) && !manages(&account));
        account.agents = true;
        account.check_levels().unwrap();
        assert!(account.allows(Rule::Agents) && manages(&account));
        assert!(!account.allows(Rule::SendOut));
        for never in [
            Permission::AgentsOthers,
            Permission::AgentsGrant,
            Permission::AgentsApprove,
        ] {
            assert!(
                !account.service_permissions(true).contains(never),
                "{}",
                never.key()
            );
        }
        account.all_projects = false;
        assert!(account.check_levels().is_err());
        let mut viewer = access(true, &[(Area::AgentAccess, Level::View)]);
        viewer.agents = true;
        assert!(viewer.check_levels().is_err());
    }

    #[test]
    fn a_key_for_chosen_projects_has_only_the_areas_a_project_has() {
        for area in Area::ALL {
            let key = access(false, &[(area, Level::View)]);
            let ok = matches!(area, Area::Projects | Area::Secrets);
            assert_eq!(key.check().is_ok(), ok, "{area:?}");
            // Even one stored by mistake.
            assert_eq!(key.allows(view(area)), ok, "{area:?}");
        }
        let key = access(false, &[(Area::Projects, Level::Change)]);
        assert!(key.allows(change(Area::Projects)));
        assert!(!key.allows(Rule::EveryProject(Area::Projects, Need::Change)));
    }

    #[test]
    fn a_level_above_the_most_or_no_level_at_all_is_refused() {
        assert!(
            access(true, &[(Area::Users, Level::Change)])
                .check()
                .is_err()
        );
        assert!(
            access(true, &[(Area::Projects, Level::ChangeOnly)])
                .check()
                .is_err()
        );
        assert!(
            access(true, &[(Area::Secrets, Level::None)])
                .check()
                .is_err()
        );
        assert!(access(true, &[]).check().is_err());
        let blind = access(true, &[(Area::Secrets, Level::ChangeOnly)]);
        blind.check().unwrap();
        assert!(blind.allows(change(Area::Secrets)) && !blind.allows(view(Area::Secrets)));
    }
}
