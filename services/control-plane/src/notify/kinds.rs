//! Every kind of notification, and who may turn it off.

use super::*;

/// The closed set of notifiable events (N1 decision 2), named after the audit kinds they come
/// from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub enum Kind {
    #[serde(rename = "relay.denied")]
    RelayDenied,
    #[serde(rename = "git.denied")]
    GitDenied,
    #[serde(rename = "grant.revoked")]
    GrantRevoked,
    #[serde(rename = "agent.deleted")]
    AgentDeleted,
    #[serde(rename = "honey.triggered")]
    HoneyTriggered,
    #[serde(rename = "agents.paused")]
    AgentsPaused,
    #[serde(rename = "agents.resumed")]
    AgentsResumed,
    #[serde(rename = "session.revoked")]
    SessionRevoked,
    /// An owner or admin let a member in without an email code for 24 hours.
    #[serde(rename = "auth.sign_in_pass.given")]
    SignInPassGiven,
    /// The gateway bound a secret to the first host an agent sent it to (GW-2).
    #[serde(rename = "binding.pinned")]
    BindingPinned,
    /// A detection of the security watch saw a burst of refusals or failed sign-ins.
    #[serde(rename = "security.alert")]
    SecurityAlert,
    /// A hold stopped part or all of the workspace (crate::holds), from any source but the
    /// owners' own agent pause, which has `agents.paused`.
    #[serde(rename = "workspace.held")]
    WorkspaceHeld,
    /// A hold was lifted.
    #[serde(rename = "workspace.released")]
    WorkspaceReleased,
    /// An audit stream destination has refused or missed every batch for an hour (a paid build streams the ledger).
    #[serde(rename = "audit_stream.failing")]
    AuditStreamFailing,
    /// Alerts no longer reach one of the workspace's chat channels (the ledger's `notification_channel.failing`, which a
    /// paid build writes once until one gets through again). Owners and admins are told, never in a chat channel. The
    /// payload names the app (`object_name`) and why (`reason`, a static code).
    #[serde(rename = "notification_channel.failing")]
    NotificationChannelFailing,
    /// What the workspace's identity provider asks over SCIM was refused for an hour and still is (the ledger's
    /// `scim.needs_attention`, which a paid build writes at most once a day). Owners and admins are told. The payload
    /// says how many issues are open (`count`).
    #[serde(rename = "scim.needs_attention")]
    ScimNeedsAttention,
    /// Single sign-on needs an admin (the ledger's `sso.needs_attention`, which a paid build writes): users were refused
    /// for an hour (`reason` `refused`, how many issues in `count`), or the identity provider's signing certificate
    /// ends soon (`reason` `certificate`, its days left in `count`) or ended (`expired`), with the provider's `host` when
    /// it is known. Owners and admins are told.
    #[serde(rename = "sso.needs_attention")]
    SsoNeedsAttention,
    /// An automatic security response blocked an agent and ended its sessions (the ledger's `agent.quarantined`,
    /// which a paid build's security watch writes). The payload names the agent (`object_name`), the rule
    /// (`reason`) and how many sessions ended (`count`).
    #[serde(rename = "agent.quarantined")]
    AgentQuarantined,
    /// A certificate or a certificate authority comes to the end of its validity soon. The ledger's
    /// `certificate.expiring` (`certificate_id` or `ca_id`, `days_left`), which a paid build's expiry alerts write
    /// once for each threshold crossed. The payload names it (`object_name`), says which it is (`reason`:
    /// `certificate` or `authority`) and how many days are left (`count`).
    #[serde(rename = "certificate.expiring")]
    CertificateExpiring,
    /// An MCP server stopped working and someone must fix it (the ledger's `mcp.server_needs_attention`). Owners and
    /// admins are told. The payload names the server (`object_name`) and why (`reason`: `secret_deleted`, or
    /// `disconnected` when agents with access kept failing to reach it).
    #[serde(rename = "mcp.server_needs_attention")]
    McpServerNeedsAttention,
    /// A disconnected MCP server answers again (the ledger's `mcp.server_reconnected`). Owners and admins are told in
    /// the inbox. The payload names the server (`object_name`).
    #[serde(rename = "mcp.server_reconnected")]
    McpServerReconnected,
    /// Someone asked for a new MCP server, for access to one, or for one held tool call to go through (the ledger's
    /// `mcp.request_opened`). The people who may decide it are told: the server's stewards, owners and admins, never
    /// the people who asked. The payload names the server (`object_name`) and what was asked (`reason`: `server`,
    /// `access` or `call`).
    #[serde(rename = "mcp.request_opened")]
    McpRequestOpened,
    /// A request was decided (the ledger's `mcp.request_decided`). The people who asked are told. The payload names the
    /// server (`object_name`) and what became of it (`reason`: `approved`, `denied`, `withdrawn`, `expired` or
    /// `connected`).
    #[serde(rename = "mcp.request_decided")]
    McpRequestDecided,
    /// An MCP client's sign-in for an agent ends soon (the ledger's `agent.sign_in_ending`). The person who connected
    /// the agent is told. The payload names the agent (`object_name`) and the days left (`count`).
    #[serde(rename = "agent.sign_in_ending")]
    AgentSignInEnding,
    /// An agent's call waits for a person's yes (the ledger's `agent.approval_requested`, agent data model v2, V6).
    /// A user's agent asks its person; an agent identity's ask goes to owners and admins. The payload names the agent
    /// (`object_name`) and the key (`secret_name`).
    #[serde(rename = "agent.approval_requested")]
    AgentApprovalRequested,
    /// An approval was decided, or nobody decided it in time (the ledger's `agent.approval_decided`). The agent's
    /// person is told. The payload names the agent (`object_name`) and what became of it (`reason`: `approved`,
    /// `denied` or `expired`).
    #[serde(rename = "agent.approval_decided")]
    AgentApprovalDecided,
    /// A change to a secret waits for approval (the ledger's `secret.change_requested`). The users who may decide it are
    /// told: owners, admins and the project's admins, never the one who asked. The payload names the secret
    /// (`secret_name`) and the change (`reason`: `value`, `restore`, `rename` or `delete`).
    #[serde(rename = "secret.change_requested")]
    SecretChangeRequested,
    /// A waiting change was decided, or closed (the ledger's `secret.change_decided`). The user who asked is told. The
    /// payload names the secret (`secret_name`) and what became of it (`reason`: `approved`, `denied`, `withdrawn`,
    /// `expired` or `outdated`).
    #[serde(rename = "secret.change_decided")]
    SecretChangeDecided,
    /// A waiting change got the approvals of one step and needs those of the next (the ledger's
    /// `secret.change_approval_given` with `next_step`, written by a paid build). Those who approve next are told. The
    /// payload names the secret (`secret_name`).
    #[serde(rename = "secret.change_approval_given")]
    SecretChangeApprovalGiven,
    /// A user applied their own change without the approvals it needs (the ledger's `secret.change_bypassed`, written by a
    /// paid build). Owners, admins and those who approve there are told. The payload names the secret (`secret_name`).
    #[serde(rename = "secret.change_bypassed")]
    SecretChangeBypassed,
    /// An agent asked for access (the ledger's `access_request.opened`). Its user is told: they approve it when they have
    /// the access themselves, or send it on. The payload names the agent (`object_name`) and what it asks for
    /// (`secret_name`: the environment, and the secret or how many).
    #[serde(rename = "access_request.opened")]
    AccessRequestOpened,
    /// A request for access waits for whoever may give it (the ledger's `access_request.sent`): the project's admins,
    /// owners and admins, never the user it is for. The payload names what is asked for (`secret_name`) and the agent it
    /// is for, if any (`object_name`).
    #[serde(rename = "access_request.sent")]
    AccessRequestSent,
    /// A request for access was answered, or closed (the ledger's `access_request.decided`). The user it is for is told.
    /// The payload says as above what it was for, and what became of it (`reason`: `approved`, `denied`, `withdrawn` or
    /// `expired`).
    #[serde(rename = "access_request.decided")]
    AccessRequestDecided,
    /// A project was restored to an earlier moment (the ledger's `project.restored`, which a paid build's
    /// point-in-time recovery writes). Owners are told. The payload names the project (`object_name`) and how many
    /// changes the restore made (`count`).
    #[serde(rename = "project.restored")]
    ProjectRestored,
    /// A sync failed and Locksmith will not try it again on its own (the ledger's `integration.sync_failing`, written
    /// once until a run works again). Owners and admins are told. The payload names the connection the sync writes through
    /// (`object_name`) and why it failed (`reason`, a static code).
    #[serde(rename = "integration.sync_failing")]
    SyncFailing,
    /// The login that a dynamic secret made for an agent could not be removed after several tries, and removing it is
    /// still tried (the ledger's `lease.cleanup_failed`, which a paid build's leases write once for each). Owners and
    /// admins are told. The payload names the secret (`secret_name`) and why (`reason`, a static code).
    #[serde(rename = "lease.cleanup_failed")]
    LeaseCleanupFailed,
    /// A secret's rotation gave up, and the secret keeps the value it had (the ledger's `rotation.failed`, which a paid
    /// build writes). Told, like the two below, to owners, admins and the project's admins. The payload names the
    /// secret (`secret_name`) and why (`reason`, a static code).
    #[serde(rename = "rotation.failed")]
    RotationFailed,
    /// The value a rotation replaced was due to end and still works (the ledger's `rotation.old_value_kept`). The
    /// payload names the secret (`secret_name`) and why (`reason`, a static code).
    #[serde(rename = "rotation.old_value_kept")]
    RotationOldValueKept,
    /// A secret is due to be replaced by hand (the ledger's `rotation.due`). The payload names it (`secret_name`).
    #[serde(rename = "rotation.due")]
    RotationDue,
    /// A custom role was created, changed or deleted (the ledger's `role.*`, which a paid build writes). Every owner is
    /// told, whatever the rules say ([`Kind::always_told`]).
    #[serde(rename = "role.created")]
    RoleCreated,
    #[serde(rename = "role.changed")]
    RoleChanged,
    #[serde(rename = "role.deleted")]
    RoleDeleted,
    /// A member got a custom role, another one, or lost it (the ledger's `member.custom_role_changed`). Every owner is
    /// told, whatever the rules say. The payload names the member (`object_name`) and what happened (`reason`:
    /// `given`, `changed` or `removed`).
    #[serde(rename = "member.custom_role_changed")]
    MemberCustomRoleChanged,
    /// A member became an owner, an admin or a plain member (the ledger's `member.role_changed`). Every owner is told,
    /// whatever the rules say. The payload names the member (`object_name`) and the role they have now (`reason`), or
    /// `appointed` for an owner someone outside the workspace appointed (a paid build), which admins are told of too.
    #[serde(rename = "member.role_changed")]
    MemberRoleChanged,
    /// A user or a group got production access on a project (the ledger's `production_access.given`). Every owner is
    /// told, whatever the rules say. The payload names the user or the group (`object_name`).
    #[serde(rename = "production_access.given")]
    ProductionAccessGiven,
    /// The workspace's sign-in rules changed (the ledger's `org.sign_in_rules_changed`). Every owner is told, whatever
    /// the rules say, like the five below. The payload says what changed (`reason`: `code_off`, `code_on`,
    /// `method_on` or `method_off`; none on an event from before it was recorded).
    #[serde(rename = "org.sign_in_rules_changed")]
    SignInRulesChanged,
    /// Someone on the server put the sign-in rules back (`locksmith sign-in-rules reset`).
    #[serde(rename = "org.sign_in_rules_reset")]
    SignInRulesReset,
    /// A single sign-on connection was added, changed or removed, or the rules about using it changed (the ledger's
    /// `sso.*`, which a paid build writes). The payload names the provider's host when it is known.
    #[serde(rename = "sso.connection_added")]
    SsoConnectionAdded,
    #[serde(rename = "sso.connection_changed")]
    SsoConnectionChanged,
    #[serde(rename = "sso.connection_removed")]
    SsoConnectionRemoved,
    #[serde(rename = "sso.settings_changed")]
    SsoSettingsChanged,
    /// A user's API key now ends sooner, because an admin made the workspace's longest expiration shorter (the ledger's
    /// `api_key.shortened`). The key's user is told. The payload names the key (`object_name`) and the days left
    /// (`count`).
    #[serde(rename = "api_key.shortened")]
    ApiKeyShortened,
    /// An API key ends in 30, 7 or 1 days (the ledger's `api_key.ending`). The key's user is told, or for a service
    /// account's key the owners and admins. The payload names the key (`object_name`), the days left (`count`) and, for
    /// an account's key, `reason` `service_account`.
    #[serde(rename = "api_key.ending")]
    ApiKeyEnding,
    /// An owner's test email; no rule names it, so the fan-out never writes one.
    #[serde(rename = "notification.test")]
    Test,
}

impl Kind {
    pub const ALL: [Self; 54] = [
        Self::RelayDenied,
        Self::GitDenied,
        Self::GrantRevoked,
        Self::AgentDeleted,
        Self::HoneyTriggered,
        Self::AgentsPaused,
        Self::AgentsResumed,
        Self::SessionRevoked,
        Self::SignInPassGiven,
        Self::BindingPinned,
        Self::SecurityAlert,
        Self::WorkspaceHeld,
        Self::WorkspaceReleased,
        Self::AuditStreamFailing,
        Self::NotificationChannelFailing,
        Self::ScimNeedsAttention,
        Self::SsoNeedsAttention,
        Self::AgentQuarantined,
        Self::CertificateExpiring,
        Self::McpServerNeedsAttention,
        Self::McpServerReconnected,
        Self::McpRequestOpened,
        Self::McpRequestDecided,
        Self::AgentSignInEnding,
        Self::AgentApprovalRequested,
        Self::AgentApprovalDecided,
        Self::SecretChangeRequested,
        Self::SecretChangeDecided,
        Self::SecretChangeApprovalGiven,
        Self::SecretChangeBypassed,
        Self::AccessRequestOpened,
        Self::AccessRequestSent,
        Self::AccessRequestDecided,
        Self::ProjectRestored,
        Self::SyncFailing,
        Self::LeaseCleanupFailed,
        Self::RotationFailed,
        Self::RotationOldValueKept,
        Self::RotationDue,
        Self::RoleCreated,
        Self::RoleChanged,
        Self::RoleDeleted,
        Self::MemberCustomRoleChanged,
        Self::MemberRoleChanged,
        Self::ProductionAccessGiven,
        Self::SignInRulesChanged,
        Self::SignInRulesReset,
        Self::SsoConnectionAdded,
        Self::SsoConnectionChanged,
        Self::SsoConnectionRemoved,
        Self::SsoSettingsChanged,
        Self::ApiKeyShortened,
        Self::ApiKeyEnding,
        Self::Test,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::RelayDenied => "relay.denied",
            Self::GitDenied => "git.denied",
            Self::GrantRevoked => "grant.revoked",
            Self::AgentDeleted => "agent.deleted",
            Self::HoneyTriggered => "honey.triggered",
            Self::AgentsPaused => "agents.paused",
            Self::AgentsResumed => "agents.resumed",
            Self::SessionRevoked => "session.revoked",
            Self::SignInPassGiven => "auth.sign_in_pass.given",
            Self::BindingPinned => "binding.pinned",
            Self::SecurityAlert => "security.alert",
            Self::WorkspaceHeld => "workspace.held",
            Self::WorkspaceReleased => "workspace.released",
            Self::AuditStreamFailing => "audit_stream.failing",
            Self::NotificationChannelFailing => "notification_channel.failing",
            Self::ScimNeedsAttention => "scim.needs_attention",
            Self::SsoNeedsAttention => "sso.needs_attention",
            Self::AgentQuarantined => "agent.quarantined",
            Self::CertificateExpiring => "certificate.expiring",
            Self::McpServerNeedsAttention => "mcp.server_needs_attention",
            Self::McpServerReconnected => "mcp.server_reconnected",
            Self::McpRequestOpened => "mcp.request_opened",
            Self::McpRequestDecided => "mcp.request_decided",
            Self::AgentSignInEnding => "agent.sign_in_ending",
            Self::AgentApprovalRequested => "agent.approval_requested",
            Self::AgentApprovalDecided => "agent.approval_decided",
            Self::SecretChangeRequested => "secret.change_requested",
            Self::SecretChangeDecided => "secret.change_decided",
            Self::SecretChangeApprovalGiven => "secret.change_approval_given",
            Self::SecretChangeBypassed => "secret.change_bypassed",
            Self::AccessRequestOpened => "access_request.opened",
            Self::AccessRequestSent => "access_request.sent",
            Self::AccessRequestDecided => "access_request.decided",
            Self::ProjectRestored => "project.restored",
            Self::SyncFailing => "integration.sync_failing",
            Self::LeaseCleanupFailed => "lease.cleanup_failed",
            Self::RotationFailed => "rotation.failed",
            Self::RotationOldValueKept => "rotation.old_value_kept",
            Self::RotationDue => "rotation.due",
            Self::RoleCreated => "role.created",
            Self::RoleChanged => "role.changed",
            Self::RoleDeleted => "role.deleted",
            Self::MemberCustomRoleChanged => "member.custom_role_changed",
            Self::MemberRoleChanged => "member.role_changed",
            Self::ProductionAccessGiven => "production_access.given",
            Self::SignInRulesChanged => "org.sign_in_rules_changed",
            Self::SignInRulesReset => "org.sign_in_rules_reset",
            Self::SsoConnectionAdded => "sso.connection_added",
            Self::SsoConnectionChanged => "sso.connection_changed",
            Self::SsoConnectionRemoved => "sso.connection_removed",
            Self::SsoSettingsChanged => "sso.settings_changed",
            Self::ApiKeyShortened => "api_key.shortened",
            Self::ApiKeyEnding => "api_key.ending",
            Self::Test => "notification.test",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == s)
    }

    /// Kinds that say who may do what in the workspace, or how its users sign in. Every owner is told of them in the inbox and by email, the one
    /// who acted included, and no rule turns that off: someone who can change the rules must not be able to hide a
    /// change of access. An API key that ends soon or sooner is told the same way, to
    /// whoever looks after the key.
    pub fn always_told(self) -> bool {
        matches!(
            self,
            Self::RoleCreated
                | Self::RoleChanged
                | Self::RoleDeleted
                | Self::MemberCustomRoleChanged
                | Self::MemberRoleChanged
                | Self::ProductionAccessGiven
                | Self::SignInRulesChanged
                | Self::SignInRulesReset
                | Self::SsoConnectionAdded
                | Self::SsoConnectionChanged
                | Self::SsoConnectionRemoved
                | Self::SsoSettingsChanged
                | Self::ApiKeyShortened
                | Self::ApiKeyEnding
        )
    }

    /// [`Self::link`], or for a service account's key the page where owners and admins see every key.
    pub(crate) fn link_for(self, reason: Option<&str>) -> &'static str {
        match (self, reason) {
            (Self::ApiKeyEnding, Some("service_account")) => "/api-keys",
            _ => self.link(),
        }
    }

    /// Where the console shows this kind (a route without the `#`).
    pub fn link(self) -> &'static str {
        match self {
            Self::AgentsPaused
            | Self::AgentsResumed
            | Self::AgentDeleted
            | Self::AgentQuarantined
            | Self::AgentSignInEnding => "/access/agents",
            Self::SessionRevoked => "/access/sessions",
            Self::GrantRevoked => "/access/grants",
            Self::RelayDenied | Self::GitDenied => "/access/activity/blocked",
            Self::BindingPinned => "/access/bindings",
            Self::HoneyTriggered => "/app/scan/decoys",
            Self::SecurityAlert => "/app/scan/detections",
            Self::SignInPassGiven
            | Self::RoleCreated
            | Self::RoleChanged
            | Self::RoleDeleted
            | Self::MemberCustomRoleChanged
            | Self::MemberRoleChanged => "/members",
            // The project's Access page: the fan-out names the project in the link.
            Self::ProductionAccessGiven => "/projects",
            Self::SignInRulesChanged | Self::SignInRulesReset => "/settings/sign-in",
            Self::SsoConnectionAdded
            | Self::SsoConnectionChanged
            | Self::SsoConnectionRemoved
            | Self::SsoSettingsChanged
            | Self::SsoNeedsAttention => "/settings/sso",
            Self::ScimNeedsAttention => "/settings/scim",
            Self::ApiKeyShortened | Self::ApiKeyEnding => "/account",
            // The console names a hold where every page shows it; the overview is its home.
            Self::WorkspaceHeld | Self::WorkspaceReleased => "/",
            // Settings > Audit, where the streams are (self-host trial 22).
            Self::AuditStreamFailing => "/settings/audit",
            Self::NotificationChannelFailing => "/notifications/channels",
            Self::CertificateExpiring => "/app/certs/certificates",
            Self::McpServerNeedsAttention | Self::McpServerReconnected => "/access/mcp-servers",
            Self::McpRequestOpened | Self::McpRequestDecided => "/access/mcp-requests",
            Self::AgentApprovalRequested | Self::AgentApprovalDecided => "/access/approvals",
            // The project's Approvals page: the fan-out names the project in the link.
            Self::SecretChangeRequested
            | Self::SecretChangeDecided
            | Self::SecretChangeApprovalGiven
            | Self::SecretChangeBypassed => "/secrets",
            Self::AccessRequestOpened | Self::AccessRequestSent | Self::AccessRequestDecided => {
                "/approvals"
            }
            // The project's History, where the restore is listed: the fan-out names the project in the link.
            Self::ProjectRestored => "/secrets",
            // The project's Syncs page: the fan-out names the project in the link.
            Self::SyncFailing => "/secrets",
            // The project's Dynamic secrets page: the fan-out names the project in the link.
            Self::LeaseCleanupFailed => "/secrets",
            // The project's Rotation page: the fan-out names the project in the link.
            Self::RotationFailed | Self::RotationOldValueKept | Self::RotationDue => "/secrets",
            Self::Test => "/notifications",
        }
    }
}
