//! What a user may do in a workspace: one list of named permissions, and one question every check asks,
//! [`OrgBinding::has`] (or [`OrgBinding::require`], [`OrgBinding::require_user`]).
//!
//! A check names the permission it needs, never a role. The built-in roles hold permissions by [`Permission::granted_to`];
//! a member holds none of them, and what a member may do with their own agents, shares and projects is decided where
//! those are read. Project roles are separate ([`crate::project_access`]).
//!
//! Adding a permission:
//! * One entry in [`Permission::ALL`], [`Permission::spec`] and the enum. It starts as [`Holder::Reserved`].
//! * It becomes [`Holder::Grantable`] only once its checks were reviewed for a user who is neither owner nor admin.
//! * A key is never renamed, reused or given a wider meaning: a role that holds it must not gain power by an update. A new
//!   power gets a new key.
//!
//! A member may hold more than their built-in role through a role of another build, and a token may allow less than its user
//! holds: [`roles`].
//!
//! What each route asks for is in [`routes`]. `authz.lock` lists the routes and the checks of every permission.
//!
//! These checks never gate unlock, or reading and writing secrets. Exporting every value of a workspace asks for
//! `workspace.export`, which every owner and admin holds on every plan and during any hold.

pub mod key_access;
pub mod refusals;
pub mod roles;
pub mod routes;

use uuid::Uuid;

use crate::auth::{OrgBinding, OrgRole};
use crate::problem::{ApiError, Kind};

/// Something a user may be allowed to do across a workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Permission {
    WorkspaceSettings,
    WorkspaceDelete,
    DiagnosticsExport,
    NotificationsManage,
    HoldsManage,
    MembersView,
    MembersInvite,
    MembersRemove,
    MembersRoles,
    OwnersManage,
    SignInRecover,
    SignInRules,
    SignInLoosen,
    PoliciesManage,
    AgentsView,
    AgentsStop,
    AgentsManage,
    AgentsApprove,
    AgentsGrant,
    AgentsTrust,
    AgentsOthers,
    ServiceAccountsManage,
    McpRules,
    McpServers,
    BindingsManage,
    ConnectionsManage,
    GithubAppManage,
    CertificatesManage,
    SharesManage,
    DecoysView,
    ScanningView,
    ScanningManage,
    AuditView,
    ProjectsAll,
    ApiKeysManage,
    WorkspaceExport,
    /// One that another build adds ([`roles::RoleSource::permissions`]).
    Registered(&'static roles::Registered),
}

/// Who may hold a permission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Holder {
    /// Owners and admins hold it, and it is safe to give to another user on its own.
    Grantable,
    /// Owners and admins only: it could be turned into more access than it names, or its checks were not reviewed yet.
    Reserved,
    /// Owners only.
    OwnerOnly,
}

/// The part of the workspace a permission is about, to group a list of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Area(pub &'static str);

impl Area {
    pub const WORKSPACE: Self = Self("workspace");
    pub const USERS: Self = Self("users");
    pub const AGENTS: Self = Self("agents");
    pub const SERVICE_ACCOUNTS: Self = Self("service_accounts");
    pub const MCP: Self = Self("mcp");
    pub const SECRETS: Self = Self("secrets");
    pub const AUDIT: Self = Self("audit");
}

/// One permission as the list describes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Spec {
    /// The name it is stored, sent and documented by. Never renamed or reused.
    pub key: &'static str,
    pub area: Area,
    /// What it lets a user do, as a sentence that follows "Can".
    pub description: &'static str,
    /// Whether giving it deserves a warning.
    pub sensitive: bool,
    /// Permissions that make no sense without it, held with it.
    pub includes: &'static [Permission],
    pub holder: Holder,
}

pub const fn grantable(key: &'static str, area: Area, description: &'static str) -> Spec {
    Spec {
        key,
        area,
        description,
        sensitive: false,
        includes: &[],
        holder: Holder::Grantable,
    }
}

pub const fn reserved(key: &'static str, area: Area, description: &'static str) -> Spec {
    Spec {
        sensitive: true,
        holder: Holder::Reserved,
        ..grantable(key, area, description)
    }
}

pub const fn owner_only(key: &'static str, area: Area, description: &'static str) -> Spec {
    Spec {
        holder: Holder::OwnerOnly,
        ..reserved(key, area, description)
    }
}

impl Spec {
    pub const fn sensitive(self) -> Self {
        Self {
            sensitive: true,
            ..self
        }
    }

    pub const fn with(self, includes: &'static [Permission]) -> Self {
        Self { includes, ..self }
    }
}

impl Permission {
    /// Every permission of this repository.
    pub const ALL: [Self; 36] = [
        Self::WorkspaceSettings,
        Self::WorkspaceDelete,
        Self::DiagnosticsExport,
        Self::NotificationsManage,
        Self::HoldsManage,
        Self::MembersView,
        Self::MembersInvite,
        Self::MembersRemove,
        Self::MembersRoles,
        Self::OwnersManage,
        Self::SignInRecover,
        Self::SignInRules,
        Self::SignInLoosen,
        Self::PoliciesManage,
        Self::AgentsView,
        Self::AgentsStop,
        Self::AgentsManage,
        Self::AgentsApprove,
        Self::AgentsGrant,
        Self::AgentsTrust,
        Self::AgentsOthers,
        Self::ServiceAccountsManage,
        Self::McpRules,
        Self::McpServers,
        Self::BindingsManage,
        Self::ConnectionsManage,
        Self::GithubAppManage,
        Self::CertificatesManage,
        Self::SharesManage,
        Self::DecoysView,
        Self::ScanningView,
        Self::ScanningManage,
        Self::AuditView,
        Self::ProjectsAll,
        Self::ApiKeysManage,
        Self::WorkspaceExport,
    ];

    pub const fn spec(self) -> Spec {
        match self {
            Self::Registered(r) => r.spec(),
            Self::WorkspaceSettings => grantable(
                "workspace.settings",
                Area::WORKSPACE,
                "rename the workspace and change its icon, default environments and key defaults",
            ),
            Self::WorkspaceDelete => {
                owner_only("workspace.delete", Area::WORKSPACE, "delete the workspace")
            }
            Self::DiagnosticsExport => grantable(
                "diagnostics.export",
                Area::WORKSPACE,
                "search and export the server's logs",
            ),
            Self::NotificationsManage => grantable(
                "notifications.manage",
                Area::WORKSPACE,
                "change notification rules and channels",
            )
            .sensitive(),
            Self::HoldsManage => reserved(
                "holds.manage",
                Area::WORKSPACE,
                "place and lift a hold on the workspace, and lift a pause or block someone else placed",
            ),
            Self::MembersView => grantable(
                "members.view",
                Area::USERS,
                "open any user's page and see open invites",
            ),
            Self::MembersInvite => {
                grantable("members.invite", Area::USERS, "invite users as members")
                    .with(&[Self::MembersView])
            }
            Self::MembersRemove => grantable(
                "members.remove",
                Area::USERS,
                "remove a user, which deletes their agents",
            )
            .sensitive()
            .with(&[Self::MembersView]),
            Self::MembersRoles => reserved("members.roles", Area::USERS, "change users' roles"),
            Self::OwnersManage => owner_only(
                "owners.manage",
                Area::USERS,
                "make, change, remove and recover owners",
            ),
            Self::SignInRecover => reserved(
                "sign_in.recover",
                Area::USERS,
                "give a user a sign-in pass or a password reset link",
            ),
            Self::SignInRules => reserved(
                "sign_in.rules",
                Area::USERS,
                "tighten how users sign in to the workspace",
            ),
            Self::SignInLoosen => owner_only(
                "sign_in.loosen",
                Area::USERS,
                "turn off the sign-in code or let a sign-in method back in",
            ),
            Self::PoliciesManage => owner_only(
                "policies.manage",
                Area::WORKSPACE,
                "turn the workspace's built-in policies on and off",
            ),
            Self::AgentsView => grantable(
                "agents.view",
                Area::AGENTS,
                "see every agent's sessions, addresses, grants, approvals and MCP access",
            ),
            Self::AgentsStop => grantable(
                "agents.stop",
                Area::AGENTS,
                "end sessions, block agents, pause all agents, and revoke grants and MCP clients",
            )
            .with(&[Self::AgentsView]),
            Self::AgentsManage => grantable(
                "agents.manage",
                Area::AGENTS,
                "enroll and remove agent identities, set their limits, and set how long agents stay signed in",
            )
            .sensitive()
            .with(&[Self::AgentsView]),
            Self::AgentsApprove => grantable(
                "agents.approve",
                Area::AGENTS,
                "approve or deny any agent's held call",
            )
            .sensitive()
            .with(&[Self::AgentsView]),
            Self::AgentsGrant => reserved(
                "agents.grant",
                Area::AGENTS,
                "give a grant to another user's agent",
            ),
            Self::AgentsTrust => reserved(
                "agents.trust",
                Area::AGENTS,
                "trust an outside agent platform",
            ),
            Self::AgentsOthers => reserved(
                "agents.others",
                Area::AGENTS,
                "remove and limit the agents other users connected, and change limits an owner or admin set",
            ),
            Self::ServiceAccountsManage => reserved(
                "service_accounts.manage",
                Area::SERVICE_ACCOUNTS,
                "create, pause and delete service accounts, the identities of CI jobs and servers",
            ),
            Self::McpRules => grantable(
                "mcp.rules",
                Area::MCP,
                "set rules and review tools on every MCP server, and switch the built-in tools",
            )
            .sensitive(),
            Self::McpServers => reserved(
                "mcp.servers",
                Area::MCP,
                "add, remove and repoint MCP servers",
            )
            .with(&[Self::McpRules]),
            Self::BindingsManage => reserved(
                "bindings.manage",
                Area::SECRETS,
                "decide which host the gateway sends a secret to",
            ),
            Self::ConnectionsManage => reserved(
                "connections.manage",
                Area::SECRETS,
                "connect another system to every project",
            ),
            Self::GithubAppManage => reserved(
                "github_app.manage",
                Area::SECRETS,
                "set up the install's GitHub App",
            ),
            Self::CertificatesManage => grantable(
                "certificates.manage",
                Area::SECRETS,
                "create certificate authorities, and issue and revoke certificates",
            )
            .sensitive(),
            Self::SharesManage => grantable(
                "shares.manage",
                Area::SECRETS,
                "see and revoke every share link",
            ),
            Self::DecoysView => {
                reserved("decoys.view", Area::SECRETS, "see which secrets are decoys")
            }
            Self::ScanningView => reserved(
                "scanning.view",
                Area::SECRETS,
                "see where secret scanning found a key",
            ),
            Self::ScanningManage => reserved(
                "scanning.manage",
                Area::SECRETS,
                "choose which repositories are scanned and close findings",
            )
            .with(&[Self::ScanningView]),
            Self::AuditView => grantable(
                "audit.view",
                Area::AUDIT,
                "read all activity and the audit log",
            ),
            Self::ProjectsAll => reserved(
                "projects.all",
                Area::SECRETS,
                "manage every project, production included",
            ),
            Self::ApiKeysManage => reserved(
                "api_keys.manage",
                Area::USERS,
                "see and revoke every user's API keys, and set whether users may have them",
            ),
            Self::WorkspaceExport => reserved(
                "workspace.export",
                Area::SECRETS,
                "export the value of every secret in the workspace",
            ),
        }
    }

    /// The name the permission is stored, sent and documented by.
    pub const fn key(self) -> &'static str {
        self.spec().key
    }

    /// The permission a key names. An unknown key names none, and so gives nothing.
    pub fn parse(key: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.key() == key)
    }

    /// Whether the built-in `role` holds this permission. Owners hold all, admins all but the owners' own, and members
    /// none.
    pub const fn granted_to(self, role: OrgRole) -> bool {
        match role {
            OrgRole::Owner => true,
            OrgRole::Admin => !matches!(self.spec().holder, Holder::OwnerOnly),
            OrgRole::Member => false,
        }
    }

    /// The words of the `403` for a caller who does not hold it, naming who does. A check answers with
    /// [`OrgBinding::refuse`], which also leaves a trace.
    pub fn refusal(self) -> ApiError {
        match self.spec().holder {
            Holder::OwnerOnly => ApiError::new(
                Kind::Forbidden,
                "Only an owner of this workspace can do this.",
            ),
            Holder::Grantable | Holder::Reserved => ApiError::owner_or_admin_only(),
        }
    }
}

impl OrgBinding {
    /// Whether the caller holds `permission`: a signed-in user whose role holds it, through a token that allows it, or
    /// the development caller, or a service account whose access gives it. Any other binding that names no user holds
    /// nothing.
    pub fn has(&self, permission: Permission) -> bool {
        self.dev
            || self.held.service_holds(permission)
            || (self.user.is_some()
                && self.held.user_holds(self.role, permission)
                && self.held.allows(permission))
    }

    /// `403` unless the caller [holds](Self::has) `permission`.
    pub fn require(&self, permission: Permission) -> Result<(), ApiError> {
        if self.has(permission) {
            return Ok(());
        }
        Err(self.refuse(permission))
    }

    /// The `403` for a caller who does not hold `permission`, with its trace.
    pub fn refuse(&self, permission: Permission) -> ApiError {
        let named = self.user.is_some() || self.held.service_account().is_some();
        let error = if named && !self.held.allows(permission) {
            match self.held.key() {
                Some(_) => ApiError::not_with_api_key(),
                None => ApiError::new(Kind::Forbidden, "This app is not authorized to do this."),
            }
        } else {
            permission.refusal()
        };
        self.refused(permission, error)
    }

    /// `error`, for a caller who lacks `permission`, with its trace: a log line, and who was refused what for
    /// [`refusals::record`]. For a check with its own words, or one that asks more than [`Self::has`] (whose agent,
    /// whose membership).
    pub fn refused(&self, permission: Permission, error: ApiError) -> ApiError {
        tracing::info!(
            permission = permission.key(),
            org_id = %self.org_id,
            user_id = self.user.map(tracing::field::display),
            "permission refused"
        );
        match self.user {
            Some(user) => error.with_refused(refusals::Refused {
                org_id: self.org_id,
                user,
                permission,
            }),
            None => error,
        }
    }

    /// The signed-in user, who holds `permission`: `401` for the development caller, which names nobody to hold
    /// accountable, and `403` without the permission.
    pub fn require_user(&self, permission: Permission) -> Result<Uuid, ApiError> {
        let user = self.user.ok_or_else(ApiError::unauthenticated)?;
        self.require(permission)?;
        Ok(user)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::roles::{Held, PermissionSet};
    use super::*;

    fn org(user: bool, role: Option<OrgRole>) -> OrgBinding {
        OrgBinding {
            org_id: Uuid::now_v7(),
            role,
            member: None,
            user: user.then(Uuid::now_v7),
            dev: false,
            held: Held::NONE,
        }
    }

    #[test]
    fn keys_are_unique_and_well_formed() {
        let keys: BTreeSet<_> = Permission::ALL.iter().map(|p| p.key()).collect();
        assert_eq!(keys.len(), Permission::ALL.len());
        for p in Permission::ALL {
            let (area, verb) = p.key().split_once('.').unwrap();
            for part in [area, verb] {
                assert!(!part.is_empty());
                assert!(part.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
            }
            // The audit log names the permission of a refusal by its key.
            assert!(ls_audit::Code::try_new(p.key()).is_ok());
            assert_eq!(Permission::parse(p.key()), Some(p));
            assert!(!p.spec().description.is_empty());
        }
        assert_eq!(Permission::parse("audit.edit"), None);
        assert_eq!(Permission::parse(""), None);
    }

    #[test]
    fn owners_hold_all_admins_all_but_the_owners_own_and_members_none() {
        for p in Permission::ALL {
            assert!(org(true, Some(OrgRole::Owner)).has(p));
            assert_eq!(
                org(true, Some(OrgRole::Admin)).has(p),
                p.spec().holder != Holder::OwnerOnly,
                "{}",
                p.key()
            );
            assert!(!org(true, Some(OrgRole::Member)).has(p));
        }
        let owners: Vec<_> = Permission::ALL
            .into_iter()
            .filter(|p| p.spec().holder == Holder::OwnerOnly)
            .map(Permission::key)
            .collect();
        assert_eq!(
            owners,
            [
                "workspace.delete",
                "owners.manage",
                "sign_in.loosen",
                "policies.manage"
            ]
        );
    }

    #[test]
    fn a_missing_user_or_role_holds_nothing_and_only_the_development_caller_holds_all() {
        for p in Permission::ALL {
            assert!(!org(true, None).has(p));
            assert!(!org(false, None).has(p));
            assert!(!org(false, Some(OrgRole::Owner)).has(p));
            assert!(OrgBinding::dev(Uuid::now_v7()).has(p));
            assert!(OrgBinding::dev(Uuid::now_v7()).require_user(p).is_err());
        }
    }

    /// A call may do what the user holds and the token allows, never what only one of them says.
    #[test]
    fn a_token_only_narrows() {
        for p in Permission::ALL {
            let only = PermissionSet::of([p]);
            for role in [OrgRole::Owner, OrgRole::Admin, OrgRole::Member] {
                let mut org = org(true, Some(role));
                org.held = Held::NONE.limited_to(only);
                assert_eq!(org.has(p), p.granted_to(role), "{}", p.key());
                org.held = Held::NONE.limited_to(PermissionSet::EMPTY);
                assert!(!org.has(p), "{}", p.key());
            }
            let mut member = org(true, Some(OrgRole::Member));
            member.held = Held::extra([p]);
            assert_eq!(member.has(p), p.spec().holder == Holder::Grantable);
            member.held = member.held.limited_to(PermissionSet::EMPTY);
            assert!(!member.has(p));
        }
    }

    /// A permission that can be given never brings one that cannot.
    #[test]
    fn a_grantable_permission_includes_only_grantable_ones() {
        for p in Permission::ALL {
            for i in p.spec().includes {
                assert_ne!(*i, p);
                if p.spec().holder == Holder::Grantable {
                    assert_eq!(i.spec().holder, Holder::Grantable, "{}", p.key());
                }
            }
        }
    }
}
