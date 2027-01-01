//! Notifications (N1): what is worth telling an owner about, who is told, and the words.
//!
//! [`fanout`] turns committed ledger rows into inbox rows and pending deliveries, [`delivery`]
//! sends the pending email through a [`mailer`], [`email`] writes that email, and the handlers
//! are in `api::notifications`. Everything a notification says comes from the allow-listed
//! [`Payload`]: typed ledger columns and names looked up by id, never a copy of an event body,
//! so no secret value can reach an inbox or an email.

pub mod account;
#[cfg(test)]
mod catalog;
pub mod channel;
pub mod delivery;
pub mod email;
pub mod fanout;
pub mod mailer;
pub mod told;

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::db::Database;
use crate::db::sql;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum Channel {
    Inbox,
    Email,
    Slack,
}

impl Channel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Inbox => "inbox",
            Self::Email => "email",
            Self::Slack => "slack",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [Self::Inbox, Self::Email, Self::Slack]
            .into_iter()
            .find(|c| c.as_str() == s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum ActorType {
    User,
    Agent,
    /// Locksmith itself, or a service account (a CI job, a server or Terraform): the name says which.
    Service,
}

/// Who acted: a person (their email), an agent or a service account (its name) or Locksmith itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PayloadActor {
    #[serde(rename = "type")]
    pub kind: ActorType,
    pub id: String,
    pub name: String,
}

/// The allow-listed payload (N1 decision 6). Adding a field is a reviewed act: a stored payload
/// with any other field is not shown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Payload {
    pub kind: Kind,
    pub actor: Option<PayloadActor>,
    /// What it acted on, by name (an agent's name), or null when the org itself was the target.
    pub object_name: Option<String>,
    /// How many sessions a revoke-all ended.
    pub count: Option<u64>,
    /// The secret a gateway event was about, by name (`production / STRIPE_KEY`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub secret_name: Option<String>,
    /// The upstream host a gateway event names, when the gateway recorded one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub host: Option<String>,
    /// Why the gateway refused a request: what refused it (`rate_limited`, `approval_required`), else the ledger's
    /// outcome code (`no_grant`, `denied`, `denied_address`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub reason: Option<String>,
    /// A hold's key (`billing.suspension`), for `workspace.held` and `workspace.released`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub hold: Option<String>,
    /// What a hold stops: `changes`, `agents`, `relay`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub stops: Option<Vec<String>>,
    /// RFC 3339, UTC.
    pub occurred_at: String,
    /// A console route (`#/...` without the hash), never an external URL.
    pub link: String,
}

/// How urgent an item reads: `urgent` needs someone now, `action` may need someone, `info` is
/// for the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Info,
    Action,
    Urgent,
}

/// The words of a notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Described {
    pub title: String,
    pub body: String,
    pub level: Level,
    /// The product area it belongs to, for the console's icon.
    pub product: &'static str,
}

const GATEWAY: &str = "Agent Gateway";

/// "3 issues have been open": what SCIM or single sign-on refused, as the start of a sentence.
fn open_issues(count: Option<u64>) -> String {
    match count {
        Some(n) if n > 1 => format!("{n} issues have been open"),
        _ => "An issue has been open".to_owned(),
    }
}

/// Who a hold came from, by its key's owner: a hold is named for the service that placed it.
fn hold_source<'a>(hold: Option<&str>, who: &'a str) -> &'a str {
    match hold.and_then(|k| k.split_once('.')).map(|(owner, _)| owner) {
        Some("billing") => "Billing",
        Some("security") => "Security",
        Some("admin") => who,
        _ => "Locksmith",
    }
}

/// The words of a notification, from its payload only. Used for the inbox and every email, so
/// both say the same thing.
pub fn describe(p: &Payload) -> Described {
    let who = match &p.actor {
        Some(a) => a.name.as_str(),
        None => "Someone",
    };
    let agent = p.object_name.as_deref().unwrap_or("an agent");
    let acting_agent = |otherwise: &'static str| match &p.actor {
        Some(a) if a.kind == ActorType::Agent => a.name.as_str(),
        _ => otherwise,
    };
    let words = |title: String, body: String, level, product| Described {
        title,
        body,
        level,
        product,
    };
    match p.kind {
        Kind::AgentsPaused => words(
            "All agents are paused".into(),
            format!(
                "{who} paused every agent in this workspace. Locksmith refuses all of their requests until someone resumes them."
            ),
            Level::Urgent,
            GATEWAY,
        ),
        Kind::AgentsResumed => words(
            "Agents are running again".into(),
            format!("{who} resumed the agents in this workspace. Their grants apply again."),
            Level::Info,
            GATEWAY,
        ),
        Kind::SessionRevoked if p.object_name.is_some() => words(
            format!("A session of {agent} was revoked"),
            format!(
                "{who} ended one live session of {agent}. Its token is refused from now on; the agent keeps its grants."
            ),
            Level::Action,
            GATEWAY,
        ),
        Kind::SessionRevoked => words(
            "Every live agent session was revoked".into(),
            format!(
                "{who} ended {} live {}. Agents keep their grants and can start new sessions.",
                p.count.unwrap_or(0),
                if p.count == Some(1) {
                    "session"
                } else {
                    "sessions"
                }
            ),
            Level::Action,
            GATEWAY,
        ),
        Kind::AgentDeleted => words(
            format!("{} was deleted", p.object_name.as_deref().unwrap_or("An agent")),
            format!("{who} deleted the agent. Its tokens and grants no longer work."),
            Level::Info,
            GATEWAY,
        ),
        Kind::GrantRevoked => words(
            format!("A grant of {agent} was revoked"),
            format!(
                "{who} revoked one of its grants. Requests that relied on it are refused from now on."
            ),
            Level::Info,
            GATEWAY,
        ),
        Kind::RelayDenied => words(
            match (&p.secret_name, &p.host) {
                (Some(secret), Some(host)) => format!(
                    "{} was blocked from sending {secret} to {host}",
                    acting_agent("An agent")
                ),
                (Some(secret), None) => {
                    format!("{} was blocked from using {secret}", acting_agent("An agent"))
                }
                _ => format!("A request from {} was blocked", acting_agent("an agent")),
            },
            format!(
                "{} No secret left Locksmith.",
                refusal(p.reason.as_deref())
            ),
            relay_denied_level(p.reason.as_deref()),
            GATEWAY,
        ),
        Kind::BindingPinned => words(
            format!(
                "{} was bound to {} on first use",
                p.secret_name.as_deref().unwrap_or("A secret"),
                p.host.as_deref().unwrap_or("a new host")
            ),
            format!(
                "{} sent it there first, so Locksmith now sends this secret only to that host. If that is not the secret's real service, delete the binding and bind it to the right one.",
                acting_agent("An agent")
            ),
            Level::Action,
            GATEWAY,
        ),
        Kind::GitDenied => words(
            format!("A git request from {} was blocked", acting_agent("an agent")),
            "The gateway refused it, so no credential left Locksmith. Check the agent's grants if it should have worked.".into(),
            Level::Info,
            GATEWAY,
        ),
        Kind::SignInRulesChanged => {
            let (title, effect, level) = match p.reason.as_deref() {
                Some("code_off") => (
                    "Two-factor authentication is no longer required",
                    "Users can now sign in without a second factor.",
                    Level::Action,
                ),
                Some("code_on") => (
                    "Two-factor authentication is now required",
                    "Every user now needs a second factor to sign in.",
                    Level::Info,
                ),
                Some("method_on") => (
                    "Users can sign in another way",
                    "A sign-in method that was off is on again.",
                    Level::Action,
                ),
                Some("method_off") => (
                    "A sign-in method was turned off",
                    "Users who sign in that way need another one.",
                    Level::Info,
                ),
                _ => (
                    "The sign-in rules changed",
                    "If nobody planned it, check them now.",
                    Level::Action,
                ),
            };
            words(
                title.into(),
                format!("{who} changed the sign-in rules of this workspace. {effect}"),
                level,
                "Security",
            )
        }
        Kind::SignInRulesReset => words(
            "The sign-in rules were reset".into(),
            "Someone with access to the server reset them: every sign-in method is on, and two-factor \
             authentication is no longer required. If nobody planned it, check who can reach the server."
                .into(),
            Level::Action,
            "Security",
        ),
        Kind::SsoConnectionAdded | Kind::SsoConnectionChanged | Kind::SsoConnectionRemoved => {
            let (title, did) = match p.kind {
                Kind::SsoConnectionAdded => ("Single sign-on was added", "added a"),
                Kind::SsoConnectionRemoved => ("Single sign-on was removed", "removed the"),
                _ => ("Single sign-on changed", "changed the"),
            };
            words(
                title.into(),
                format!(
                    "{who} {did} single sign-on connection of this workspace. If nobody planned it, check it now."
                ),
                Level::Action,
                "Security",
            )
        }
        Kind::SsoSettingsChanged => words(
            "The single sign-on rules changed".into(),
            format!(
                "{who} changed who has to use single sign-on in this workspace. If nobody planned it, check it now."
            ),
            Level::Action,
            "Security",
        ),
        Kind::SignInPassGiven => words(
            format!(
                "{} can sign in without a code",
                p.object_name.as_deref().unwrap_or("A member")
            ),
            format!(
                "{who} gave them a sign-in pass: for 24 hours they get into this workspace without the code we email. If nobody asked for it, check with them."
            ),
            Level::Action,
            "Security",
        ),
        Kind::WorkspaceHeld => {
            let stops = p.stops.as_deref().unwrap_or_default();
            let stopped: Vec<&str> = stops
                .iter()
                .filter_map(|s| match s.as_str() {
                    "changes" => Some("nothing in it can be changed"),
                    "agents" => Some("its agents are stopped"),
                    "relay" => Some("the gateway relays no requests"),
                    _ => None,
                })
                .collect();
            let what = match stopped.as_slice() {
                [] => "part of it is stopped".to_owned(),
                [one] => (*one).to_owned(),
                [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
            };
            let whole = stops.iter().any(|s| s == "changes" || s == "agents");
            words(
                "Activity is paused in this workspace".into(),
                format!(
                    "{} paused activity in this workspace: {what}. Everything can still be read and exported, and nothing is deleted. It resumes when the reason is solved.",
                    hold_source(p.hold.as_deref(), who)
                ),
                if whole { Level::Urgent } else { Level::Action },
                "Organization",
            )
        }
        Kind::WorkspaceReleased => words(
            "Activity resumed in this workspace".into(),
            format!(
                "{} ended the pause, so what it stopped works again.",
                hold_source(p.hold.as_deref(), who)
            ),
            Level::Info,
            "Organization",
        ),
        Kind::AuditStreamFailing => words(
            match &p.host {
                Some(host) => format!("Audit streaming to {host} is failing"),
                None => "Audit streaming is failing".into(),
            },
            "For an hour, every batch of audit events sent to this destination was refused or got no answer. Locksmith keeps retrying from where it stopped, so nothing is lost; after a week of failures the destination is paused. Check its address and its credential in Settings > Audit.".into(),
            Level::Action,
            "Organization",
        ),
        Kind::NotificationChannelFailing => {
            let app = p.object_name.as_deref().unwrap_or("a chat channel");
            let why = match p.reason.as_deref() {
                Some("removed") => "The channel, or the Locksmith app in it, was removed. Connect it again to get alerts there.",
                Some("refused") => "It refuses messages from Locksmith. The channel may be archived, or an admin may have limited who can post in it.",
                _ => "For an hour, no message got through. Locksmith keeps trying, and pauses the channel after a week.",
            };
            words(
                format!("Alerts no longer reach {app}"),
                format!("{why} The inbox and email alerts still work. Notifications > Channels shows which channel it is."),
                Level::Action,
                "Organization",
            )
        }
        Kind::ScimNeedsAttention => words(
            "SCIM provisioning needs attention".into(),
            format!(
                "{} for over an hour, and your identity provider keeps trying. Until that is fixed, some users or groups here differ from your directory. The SCIM page shows what was refused and how to fix it.",
                open_issues(p.count)
            ),
            Level::Action,
            "Organization",
        ),
        Kind::SsoNeedsAttention if matches!(p.reason.as_deref(), Some("certificate" | "expired")) => words(
            {
                let whose = match &p.host {
                    Some(host) => format!("The single sign-on certificate of {host}"),
                    None => "A single sign-on certificate".into(),
                };
                match p.count {
                    _ if p.reason.as_deref() == Some("expired") => format!("{whose} has expired"),
                    Some(0) => format!("{whose} expires today"),
                    Some(1) => format!("{whose} expires tomorrow"),
                    Some(d) => format!("{whose} expires in {d} days"),
                    None => format!("{whose} expires soon"),
                }
            },
            "Your identity provider signs every sign-in with it, and nobody gets in through this connection with an expired one. Renew it at the identity provider, then update the connection on the single sign-on page.".into(),
            if p.count.is_none_or(|d| d <= 7) {
                Level::Urgent
            } else {
                Level::Action
            },
            "Organization",
        ),
        Kind::SsoNeedsAttention => words(
            "Users are refused at single sign-on".into(),
            format!(
                "{} for over an hour. The single sign-on page shows who was refused, why, and how to fix it.",
                open_issues(p.count)
            ),
            Level::Action,
            "Organization",
        ),
        Kind::AgentQuarantined => words(
            format!(
                "{} was quarantined",
                p.object_name.as_deref().unwrap_or("An agent")
            ),
            format!(
                "An automatic security response blocked it{}{}, so it can use no secret until an admin unblocks it. Check what it was asked to do before you unblock it.",
                match p.reason.as_deref() {
                    Some("denied_burst") => " after a burst of refused requests",
                    Some("sign_in_failures") => " after repeated failed sign-ins",
                    _ => "",
                },
                // Only when the event says how many: an absent count is not zero.
                match p.count {
                    Some(n) => format!(" and ended {n} of its sessions"),
                    None => String::new(),
                }
            ),
            Level::Urgent,
            "Security",
        ),
        Kind::CertificateExpiring => {
            let what = if p.reason.as_deref() == Some("authority") {
                "certificate authority"
            } else {
                "certificate"
            };
            let name = p.object_name.as_deref();
            let title = match (name, p.count) {
                (Some(n), Some(0)) => format!("The {what} {n} expires today"),
                (Some(n), Some(1)) => format!("The {what} {n} expires tomorrow"),
                (Some(n), Some(d)) => format!("The {what} {n} expires in {d} days"),
                (Some(n), None) => format!("The {what} {n} expires soon"),
                (None, Some(d)) if d > 1 => format!("A {what} expires in {d} days"),
                (None, _) => format!("A {what} expires soon"),
            };
            let body = if what == "certificate" {
                "Issue a new certificate before it expires, so whatever uses it keeps working. Locksmith does not renew it on its own."
            } else {
                "Certificates it signed stop being trusted once it expires. Set up a new authority and move issuing to it before then."
            };
            words(
                title,
                body.into(),
                if p.count.is_some_and(|d| d <= 7) {
                    Level::Urgent
                } else {
                    Level::Action
                },
                "Certificates",
            )
        }
        Kind::McpServerNeedsAttention if p.reason.as_deref() == Some("credential_refused") => words(
            format!(
                "{} refused its credential",
                p.object_name.as_deref().unwrap_or("An MCP server")
            ),
            "The server keeps refusing the token Locksmith holds for it, so its sign-in probably expired or was revoked at the vendor. That is the server's own sign-in, separate from your agents' sign-in to Smith MCP, and no agent can fix it. Put a new token in its secret in the server's settings and agents get its tools again.".into(),
            Level::Urgent,
            "Agent Gateway",
        ),
        Kind::McpServerNeedsAttention if p.reason.as_deref() == Some("skill_withheld") => words(
            format!(
                "A skill on {} holds its credential",
                p.object_name.as_deref().unwrap_or("an MCP server")
            ),
            "One of the server's skill files contains the token Locksmith holds for it, so the gateway withholds that file from every agent. Remove the token from the skill at the server, and rotate it, since anyone who can read the server's skills has seen it.".into(),
            Level::Urgent,
            "Agent Gateway",
        ),
        Kind::McpServerNeedsAttention if p.reason.as_deref() == Some("disconnected") => words(
            format!(
                "{} is disconnected",
                p.object_name.as_deref().unwrap_or("An MCP server")
            ),
            "Agents that have access kept failing to reach it for over a minute: no connection, no answer in time, or an error status. Its page says what failed; it is connected again once a call or Check now works.".into(),
            Level::Urgent,
            "Agent Gateway",
        ),
        Kind::SyncFailing => {
            let title = match p.object_name.as_deref() {
                Some(c) => format!("A sync to {c} is failing"),
                None => "A sync is failing".to_owned(),
            };
            let why = match p.reason.as_deref() {
                Some("auth") => "The other system refused the connection's sign-in, so it probably expired or was revoked. Sign in again on the connection.",
                Some("not_found") => "The place it writes to is gone or was renamed. Pick it again in the sync's settings.",
                Some("egress_denied") => "The gateway is not allowed to reach that system's address.",
                Some("too_many_entries") => "The place it writes to holds more entries than one sync can check, so nothing was written. Point it at a narrower path or prefix.",
                Some("some_keys_failed") => "Some keys were not written. The sync's last run lists which ones and why.",
                Some("not_configured") => "This server is not set up to sign in to that system.",
                _ => "Its last run lists what went wrong.",
            };
            words(
                title,
                format!(
                    "{why} Locksmith does not retry it on its own. Once that is fixed, run it again from the project's Syncs page."
                ),
                Level::Action,
                "Secret Management",
            )
        }
        Kind::LeaseCleanupFailed => {
            let secret = p.secret_name.as_deref().unwrap_or("a dynamic secret");
            let why = match p.reason.as_deref() {
                Some("unreachable") => "The gateway cannot connect to the target. Check that it is up and that its address and firewall did not change.",
                Some("sign_in") => "The target refused the admin login. Check its name and the secret that holds its password.",
                Some("not_allowed") => "The admin login is no longer allowed to remove logins.",
                Some("missing") => "Something the settings name is gone from the target.",
                Some("in_use") => "Something at the target still depends on the login.",
                Some("credential") => "The admin password could not be opened. Check that its secret has a value.",
                _ => "The target refused it. Its own log says why.",
            };
            words(
                format!("A login of {secret} could not be removed"),
                format!(
                    "It was made for an agent whose use of it is over. {why} Locksmith tries again every hour, and the project's Dynamic secrets page shows the login."
                ),
                Level::Action,
                "Secret Management",
            )
        }
        Kind::RotationFailed => {
            let secret = p.secret_name.as_deref().unwrap_or("a secret");
            let why = match p.reason.as_deref() {
                Some("auth") => "The provider refused the sign-in Locksmith uses to make new values. Check that the role still trusts Locksmith, or that the password is still right.",
                Some("not_configured") => "This server is not set up to sign in to that provider.",
                Some("not_allowed") => "The sign-in may not make or remove this credential. Check its permissions.",
                Some("not_found") => "The user or account it belongs to is gone at the provider.",
                Some("limit") => "The provider holds as many of these credentials as it allows. Remove the one nobody uses, then rotate again.",
                Some("changed_outside") => "The stored value is not one the provider knows, so it was probably replaced outside Locksmith. Save the value in use, then rotate again.",
                Some("changed") => "Someone saved a new value while it ran, and that value was kept.",
                Some("test_failed") => "The new value did not work when it was tested, so it was removed.",
                Some("secret_deleted") => "A secret it writes was deleted.",
                Some("unreachable") => "The provider did not answer after several tries.",
                Some("address") => "The gateway may not connect to that address.",
                Some("in_use") => "Something is signed in with the login that waits for its turn. Stop it, then rotate again.",
                Some("different_rights") => "The two logins do not act as the same role, so your apps would lose access.",
                Some("any_password") => "The server lets the login in with any password, so a new one protects nothing.",
                _ => "The project's Rotation page shows the last run.",
            };
            words(
                format!("{secret} was not rotated"),
                format!("{why} The value the secret has now was not changed."),
                Level::Action,
                "Secret Management",
            )
        }
        Kind::RotationOldValueKept => {
            let secret = p.secret_name.as_deref().unwrap_or("a secret");
            let why = match p.reason.as_deref() {
                Some("in_use") => "Something still uses it. Move it to the new value: later the old one ends even if it is still used.",
                Some("sync_failing") => "A sync has not delivered the new value yet. Fix the sync, or end the old value yourself.",
                Some("changed") => "The secret was given another value meanwhile, so Locksmith did not end anything. End the old value at the provider if nobody uses it.",
                _ => "The provider did not end it. Locksmith tries again.",
            };
            words(
                format!("The old value of {secret} still works"),
                format!("It was replaced and was due to end. {why}"),
                Level::Action,
                "Secret Management",
            )
        }
        Kind::RotationDue => words(
            format!(
                "{} is due to be replaced",
                p.secret_name.as_deref().unwrap_or("A secret")
            ),
            "Make a new value where it comes from and save it in Locksmith. The next reminder counts from that day.".into(),
            Level::Action,
            "Secret Management",
        ),
        Kind::RoleCreated | Kind::RoleChanged | Kind::RoleDeleted => {
            let (what, then) = match p.kind {
                Kind::RoleCreated => (
                    "created",
                    "Nobody has it until an owner or admin gives it to a user.",
                ),
                Kind::RoleChanged => (
                    "changed",
                    "What its users may do changed with it, from their next request.",
                ),
                _ => ("deleted", "Users who had it are plain members now."),
            };
            words(
                format!("A custom role was {what}"),
                format!("{who} {what} a custom role. {then} Activity has the details."),
                Level::Action,
                "Security",
            )
        }
        Kind::MemberCustomRoleChanged => {
            let member = p.object_name.as_deref().unwrap_or("a user");
            let (title, body) = match p.reason.as_deref() {
                Some("given") => (
                    format!("{member} got a custom role"),
                    format!("{who} gave {member} a custom role."),
                ),
                Some("removed") => (
                    format!("{member} no longer has a custom role"),
                    format!("{who} took the custom role of {member} away."),
                ),
                _ => (
                    format!("The custom role of {member} changed"),
                    format!("{who} changed the custom role of {member}."),
                ),
            };
            words(
                title,
                format!("{body} Activity has the details."),
                Level::Action,
                "Security",
            )
        }
        Kind::MemberRoleChanged if p.reason.as_deref() == Some("appointed") => {
            let member = p.object_name.as_deref().unwrap_or("A user");
            words(
                format!("{member} is now an owner"),
                format!(
                    "{who} made {member} an owner here. The main workspace's owners can do this, and owners can do \
                     everything in the workspace. Activity has the reason."
                ),
                Level::Action,
                "Security",
            )
        }
        Kind::MemberRoleChanged => {
            let member = p.object_name.as_deref().unwrap_or("A user");
            let (title, then) = match p.reason.as_deref() {
                Some("owner") => ("is now an owner", "Owners can do everything in the workspace."),
                Some("admin") => (
                    "is now an admin",
                    "Admins manage the workspace's users, projects and agents.",
                ),
                Some("member") => (
                    "is now a member",
                    "Members have only the access given to them.",
                ),
                _ => ("has another role", "Activity has the details."),
            };
            words(
                format!("{member} {title}"),
                format!("{who} changed the role of {member}. {then}"),
                Level::Action,
                "Security",
            )
        }
        Kind::ApiKeyShortened => {
            let key = p.object_name.as_deref().unwrap_or("An API key");
            words(
                match p.count {
                    Some(1) => format!("{key} now ends tomorrow"),
                    Some(d) => format!("{key} now ends in {d} days"),
                    None => format!("{key} now ends sooner"),
                },
                "The workspace allows API keys for a shorter time than before, so yours ends sooner. Replace it in your user settings before then, and put the new key where this one is used.".into(),
                Level::Action,
                "API keys",
            )
        }
        Kind::ApiKeyEnding => {
            let key = p.object_name.as_deref().unwrap_or("An API key");
            words(
                match p.count {
                    Some(1) => format!("{key} ends within a day"),
                    Some(d) => format!("{key} ends in {d} days"),
                    None => format!("{key} ends soon"),
                },
                if p.reason.as_deref() == Some("service_account") {
                    "This API key of a service account stops working then. Make a new key for the account before that, and put it where this one is used.".into()
                } else {
                    "Your API key stops working then. Replace it in your user settings before that, and put the new key where this one is used.".into()
                },
                Level::Action,
                "API keys",
            )
        }
        Kind::ProductionAccessGiven => {
            let given_to = p.object_name.as_deref().unwrap_or("Someone");
            words(
                format!("{given_to} got production access"),
                format!(
                    "{who} gave {given_to} access to the production environments of a project. Open the project to see \
                     it or take it away."
                ),
                Level::Action,
                "Security",
            )
        }
        Kind::ProjectRestored => {
            let project = p.object_name.as_deref().unwrap_or("A project");
            let changes = match p.count {
                Some(1) => "1 change".to_owned(),
                Some(n) => format!("{n} changes"),
                None => "its changes".to_owned(),
            };
            words(
                format!("{project} was restored to an earlier moment"),
                format!(
                    "{who} restored {changes} in {project}. Any access that came back is listed in the restore's Activity entry; a restore can be undone from the project's History."
                ),
                Level::Action,
                "Secret Management",
            )
        }
        Kind::McpServerReconnected => words(
            format!(
                "{} is connected again",
                p.object_name.as_deref().unwrap_or("An MCP server")
            ),
            "A check got an answer again, so agents get its tools as before.".into(),
            Level::Info,
            "Agent Gateway",
        ),
        Kind::McpServerNeedsAttention => words(
            format!(
                "{} needs a new secret",
                p.object_name.as_deref().unwrap_or("An MCP server")
            ),
            format!(
                "{}, so agents get none of its tools. Pick another secret in its settings and it is active again.",
                if p.reason.as_deref() == Some("secret_deleted") {
                    "The secret it signed in with was deleted"
                } else {
                    "It stopped working"
                }
            ),
            Level::Urgent,
            "Agent Gateway",
        ),
        Kind::McpRequestOpened => {
            let server = p.object_name.as_deref();
            let (title, body) = match (p.reason.as_deref(), server) {
                (Some("call"), Some(s)) => (
                    format!("{who} wants to run a tool on {s}"),
                    "The tool needs approval, so the call waits. Approve it once or for a while, or deny it, on the request; the agent then tries again.".to_owned(),
                ),
                (Some("call"), None) => (
                    format!("{who} wants to run a tool that needs approval"),
                    "The call waits. Approve it once or for a while, or deny it, on the request; the agent then tries again.".to_owned(),
                ),
                (Some("server"), Some(s)) => (
                    format!("{who} asked to connect {s}"),
                    "Nothing is connected until an owner or admin approves it and picks how it signs in.".to_owned(),
                ),
                (Some("server"), None) => (
                    format!("{who} asked for a new MCP server"),
                    "Nothing is connected until an owner or admin approves it and picks how it signs in.".to_owned(),
                ),
                (_, Some(s)) => (
                    format!("{who} asked for access to {s}"),
                    "Nobody gets access until it is approved. Approve or deny it on the request.".to_owned(),
                ),
                (_, None) => (
                    format!("{who} asked for access to an MCP server"),
                    "Nobody gets access until it is approved. Approve or deny it on the request.".to_owned(),
                ),
            };
            words(title, body, Level::Action, GATEWAY)
        }
        Kind::McpRequestDecided => {
            let what = match p.object_name.as_deref() {
                Some(s) => format!("Your request for {s}"),
                None => "Your MCP request".to_owned(),
            };
            let (title, body, level) = match p.reason.as_deref() {
                Some("approved") => (
                    format!("{what} was approved"),
                    format!("{who} approved it. Your agents can use what you asked for now; a held call goes through when the agent tries it again."),
                    Level::Info,
                ),
                Some("connected") => (
                    format!("{what} is connected"),
                    format!("{who} connected the server you asked for. Your agents get its tools as the access rules allow."),
                    Level::Info,
                ),
                Some("denied") => (
                    format!("{what} was denied"),
                    format!("{who} denied it. The request says why when they left a note; ask again if something changed."),
                    Level::Action,
                ),
                Some("expired") => (
                    format!("{what} expired"),
                    "Nobody decided it in time, so it closed. Ask again if you still need it.".to_owned(),
                    Level::Info,
                ),
                _ => (
                    format!("{what} was withdrawn"),
                    format!("{who} withdrew it, so nobody needs to decide it."),
                    Level::Info,
                ),
            };
            words(title, body, level, GATEWAY)
        }
        Kind::AgentSignInEnding => words(
            match p.count {
                Some(1) => format!("The sign-in of {agent} ends tomorrow"),
                Some(d) => format!("The sign-in of {agent} ends in {d} days"),
                None => format!("The sign-in of {agent} ends soon"),
            },
            "Its MCP client then stops getting tokens. Sign the agent in again from that client before then, and it keeps working; its access and rules stay as they are.".into(),
            Level::Action,
            GATEWAY,
        ),
        Kind::AgentApprovalRequested => words(
            match p.secret_name.as_deref() {
                Some(k) => format!("{agent} is waiting for your yes to use {k}"),
                None => format!("{agent} is waiting for your yes"),
            },
            "One of its limits asks a person before this call. Approve it once or for a while, or deny it; the agent then tries again. Nobody answering in a day closes it.".into(),
            Level::Action,
            GATEWAY,
        ),
        Kind::AgentApprovalDecided => {
            let (title, body, level) = match p.reason.as_deref() {
                Some("approved") => (
                    format!("{who} let a call of {agent} through"),
                    "The held call goes through when the agent tries it again.".to_owned(),
                    Level::Info,
                ),
                Some("denied") => (
                    format!("{who} refused a call of {agent}"),
                    "The same call is refused for an hour. The approval says why when they left a note.".to_owned(),
                    Level::Action,
                ),
                _ => (
                    format!("A call of {agent} was not approved in time"),
                    "Nobody decided it within a day, so it closed. The agent asks again when it tries the call again.".to_owned(),
                    Level::Info,
                ),
            };
            words(title, body, level, GATEWAY)
        }
        Kind::SecretChangeRequested => {
            let secret = p.secret_name.as_deref().unwrap_or("a secret");
            let title = match p.reason.as_deref() {
                Some("restore") => format!("{who} wants to restore an older version of {secret}"),
                Some("rename") => format!("{who} wants to rename {secret}"),
                Some("delete") => format!("{who} wants to delete {secret}"),
                _ => format!("{who} wants to change the value of {secret}"),
            };
            words(
                title,
                "Changes there need approval. Nothing changes until it is approved, and it closes if nobody decides in time.".into(),
                Level::Action,
                "Secret Management",
            )
        }
        Kind::SecretChangeDecided => {
            let secret = p.secret_name.as_deref().unwrap_or("a secret");
            let (title, body, level) = match p.reason.as_deref() {
                Some("approved") => (
                    format!("{who} approved your change to {secret}"),
                    "It is in effect now.",
                    Level::Info,
                ),
                Some("denied") => (
                    format!("{who} denied your change to {secret}"),
                    "Nothing changed. The change says why when they left a note.",
                    Level::Action,
                ),
                Some("outdated") => (
                    format!("Your change to {secret} is out of date"),
                    "The secret changed or was deleted before yours was approved, so yours was not applied. Save it again if you still need it.",
                    Level::Action,
                ),
                _ => (
                    format!("Your change to {secret} was not approved in time"),
                    "It did not get its approval in time, so it closed and nothing changed. Save it again if you still need it.",
                    Level::Action,
                ),
            };
            words(title, body.to_owned(), level, "Secret Management")
        }
        Kind::SecretChangeApprovalGiven => {
            let secret = p.secret_name.as_deref().unwrap_or("a secret");
            words(
                format!("A change to {secret} needs your approval next"),
                format!("{who} approved it. Nothing changes until every step is approved."),
                Level::Action,
                "Secret Management",
            )
        }
        Kind::SecretChangeBypassed => {
            let secret = p.secret_name.as_deref().unwrap_or("a secret");
            words(
                format!("{who} changed {secret} without approval"),
                "They used the emergency bypass, so the change is in effect. The reason they gave is with it."
                    .to_owned(),
                Level::Action,
                "Secret Management",
            )
        }
        Kind::AccessRequestOpened => {
            let what = p.secret_name.as_deref().unwrap_or("a secret");
            words(
                format!("{agent} asks for access to {what}"),
                "It gets nothing until you answer. If you have this access yourself, you can approve it. If not, you can send the request to someone who can.".to_owned(),
                Level::Action,
                GATEWAY,
            )
        }
        Kind::AccessRequestSent => {
            let what = p.secret_name.as_deref().unwrap_or("a secret");
            // An agent with no user asks in its own name.
            let for_agent = match (&p.object_name, p.actor.as_ref().map(|a| a.kind)) {
                (Some(name), Some(ActorType::User)) => format!(" for {name}"),
                _ => String::new(),
            };
            words(
                format!("{who} asks for access to {what}{for_agent}"),
                "They get nothing until someone approves it. Without an answer in time, the request closes by itself.".to_owned(),
                Level::Action,
                "Secret Management",
            )
        }
        Kind::AccessRequestDecided => {
            let what = p.secret_name.as_deref().unwrap_or("a secret");
            let whose = match &p.object_name {
                Some(name) => format!("{name}'s request for {what}"),
                None => format!("your request for {what}"),
            };
            let (title, body, level) = match p.reason.as_deref() {
                Some("approved") => (
                    format!("{who} approved {whose}"),
                    "The access works now and ends by itself. The request says when.",
                    Level::Info,
                ),
                Some("denied") => (
                    format!("{who} denied {whose}"),
                    "Nothing changed. The request says why when they left a note.",
                    Level::Action,
                ),
                Some("withdrawn") => (
                    format!("Nobody needs to answer {whose} any more"),
                    "It was taken back.",
                    Level::Info,
                ),
                _ => (
                    format!("Nobody answered {whose} in time"),
                    "It closed and nothing changed. Ask again if it is still needed.",
                    Level::Action,
                ),
            };
            words(title, body.to_owned(), level, "Secret Management")
        }
        Kind::Test => words(
            "Email alerts work".into(),
            "This is the test you asked for. Security alerts for this workspace will reach this address.".into(),
            Level::Info,
            "Organization",
        ),
        Kind::SecurityAlert if p.reason.as_deref() == Some("sign_in_failures") => words(
            format!(
                "Repeated failed sign-ins for {}",
                p.object_name.as_deref().unwrap_or("your account")
            ),
            format!(
                "{} sign-in codes for this account were used up by wrong guesses in a short time. If it was not you, someone may be trying to sign in as you: keep your email account safe.",
                p.count.unwrap_or(0)
            ),
            Level::Urgent,
            "Security",
        ),
        Kind::SecurityAlert if p.reason.as_deref() == Some("denied_burst") => words(
            format!(
                "{} keeps being refused",
                p.object_name.as_deref().unwrap_or("An agent")
            ),
            format!(
                "Locksmith refused {} of its requests in a short time. It may be probing for secrets it has no grant to. No secret left Locksmith; check what it was asked to do, and block it if that is not expected.",
                p.count.unwrap_or(0)
            ),
            Level::Urgent,
            "Security",
        ),
        Kind::SecurityAlert if p.reason.as_deref() == Some("permission_refusals") => words(
            format!(
                "{} keeps trying changes their role does not allow",
                p.object_name.as_deref().unwrap_or("A user")
            ),
            format!(
                "Locksmith refused {} changes by this user in a short time, and none of them happened. Ask them about it. If it was not them, someone may be using their account: remove their access until they have it back.",
                p.count.unwrap_or(0)
            ),
            Level::Urgent,
            "Security",
        ),
        Kind::SecurityAlert if p.reason.as_deref() == Some("leaked_key") => {
            let place = p.object_name.as_deref().unwrap_or("a repository");
            // A long report comes in parts and the first one with a new key sends this, so its count is not the total.
            let (title, keys, them, each) = match p.count.unwrap_or(0) {
                0 | 1 => (format!("A key was found in {place}"), "a key", "it", "it"),
                _ => (format!("New keys were found in {place}"), "keys", "them", "each"),
            };
            words(
                title,
                format!(
                    "A scan found {keys} that it had not seen there before. Everyone who can read the repository can read {them}, in its history too. Create a new key where {each} was issued, turn the old one off, then mark the finding as resolved."
                ),
                Level::Urgent,
                "Security",
            )
        }
        Kind::SecurityAlert if p.reason.as_deref() == Some(fanout::SECRET_SENT) => {
            let site = p.host.as_deref().unwrap_or("another site");
            words(
                format!("{} sent a secret to {site}", acting_agent("An agent")),
                "If the secret is not meant for that site, replace it now. The recording shows why the agent sent it."
                    .to_owned(),
                Level::Urgent,
                "Security",
            )
        }
        Kind::SecurityAlert if fanout::of_a_computer(p.reason.as_deref()) => {
            let on = p.object_name.as_deref().unwrap_or("a computer");
            let (title, body) = match p.reason.as_deref() {
                Some("secret_read") => (
                    format!("An agent read secrets on {on}"),
                    "It opened a file that holds secrets, so treat them as known to the agent and to the service that runs its model. Open the recording to see which file and why. If the agent did not need it, replace those secrets.",
                ),
                Some("secret_refused") => (
                    format!("An agent tried to read secrets on {on}"),
                    "The computer refused it, so nothing was read. Open the recording to see which file it wanted and what it was doing.",
                ),
                Some("recording_changed") => (
                    format!("A recording was changed on {on}"),
                    "The file on the computer no longer matches what arrived here. Somebody edited, cut short or deleted it. Locksmith keeps what arrived first.",
                ),
                Some("recording_cut") => (
                    format!("Recording was stopped on {on} while an agent worked"),
                    "What the agent did after that is not known. Ask who stopped it, and start it again.",
                ),
                _ => (
                    format!(
                        "{} has not sent anything for a week",
                        p.object_name.as_deref().unwrap_or("A computer")
                    ),
                    "What agents do there may not be recorded. Check that the computer is in use and that recording still runs on it.",
                ),
            };
            words(title, body.to_owned(), Level::Urgent, "Security")
        }
        // A rule this build has no words for: say what is known and send them to the page.
        Kind::SecurityAlert => words(
            match p.object_name.as_deref() {
                Some(name) => format!("Security alert about {name}"),
                None => "Security alert".into(),
            },
            "A security rule saw unusual activity in this workspace. Open the security page to see what happened.".into(),
            Level::Urgent,
            "Security",
        ),
        Kind::HoneyTriggered => words(
            "A decoy was used".into(),
            format!(
                "{} used a decoy secret{}. Treat it as a leak: whoever holds it should not.",
                acting_agent("Someone"),
                p.object_name
                    .as_deref()
                    .map(|n| format!(" ({n})"))
                    .unwrap_or_default()
            ),
            Level::Urgent,
            "Security",
        ),
    }
}

/// How much a refused call needs someone. A key on its way to a host it is not for, or to an internal address, is worth a
/// look; any other refusal (no grant, a limit, a pause) is the gateway doing its job.
fn relay_denied_level(reason: Option<&str>) -> Level {
    match reason {
        Some("denied" | "denied_address") => Level::Action,
        _ => Level::Info,
    }
}

/// Why the gateway refused a request, in words, from the event's reason.
fn refusal(reason: Option<&str>) -> &'static str {
    match reason {
        Some("no_grant") => "The agent has no grant for this secret.",
        Some("denied_address") => {
            "The host is on a private or internal address, which only a binding to one of this install's internal hosts may reach."
        }
        Some("grants_unavailable") => "The gateway could not read the agent's grants.",
        Some("denied") => {
            "The URL's host is not the one this secret is bound to, or the secret has no binding."
        }
        Some("limit_denied") => "The limits set for this agent do not allow the request.",
        Some("rate_limited") => {
            "The agent used up the number of requests its limits allow for now."
        }
        Some("approval_required") => "Its limits ask for a person's approval first.",
        Some("approval_denied") => "A person denied this request.",
        Some("approvals_busy") => {
            "It needs approval, and too many of its requests are waiting for one already."
        }
        Some("binding_required") => {
            "The secret is in a production environment and has no binding yet. An owner or admin binds it to a host first."
        }
        Some("binding_unavailable") => {
            "The secret's first binding could not be saved. The agent can try again."
        }
        _ => "The gateway refused it. Check the agent's grants if it should have worked.",
    }
}

/// A time as the console's JavaScript wrote it: `2026-12-03T10:00:00.000Z`.
pub fn iso_millis(at: time::OffsetDateTime) -> String {
    let at = at.to_offset(time::UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        at.year(),
        u8::from(at.month()),
        at.day(),
        at.hour(),
        at.minute(),
        at.second(),
        at.millisecond()
    )
}

/// Brings one org up to date: fan-out, then the email that is due. Never fails: a failure is
/// logged by name inside each step. Answers how far the fan-out got.
pub async fn catch_up(
    db: &Database,
    org_id: Uuid,
    mailer: Option<&Arc<dyn mailer::Mailer>>,
    console_url: Option<&str>,
) -> fanout::Reached {
    let reached = fanout::run_org(db, org_id, mailer.is_some()).await;
    if let (Some(mailer), true) = (mailer, reached != fanout::Reached::Deleted) {
        crate::api::members::remind_invited(db, org_id, mailer.as_ref(), console_url).await;
        delivery::deliver_org(db, org_id, mailer.as_ref(), console_url).await;
    }
    reached
}

/// Orgs one pass brings up to date at the same time.
const PARALLEL: usize = 4;

/// One pass over every org: what a long-running server does every minute, so email goes out
/// while nobody has the console open. (Where the process sleeps between requests, the console's
/// inbox reads do the same per org.)
pub async fn run_all(
    db: &Database,
    mailer: Option<&Arc<dyn mailer::Mailer>>,
    console_url: Option<&str>,
) {
    use futures_util::StreamExt as _;
    // The cursor table is listable with no org bound (migration 0020); everything else needs one.
    let orgs: Result<Vec<Uuid>, sql::Error> = db
        .without_org(|c| {
            Box::pin(async move {
                sql::query_scalar("SELECT org_id FROM notification_cursors ORDER BY org_id")
                    .fetch_all(c)
                    .await
            })
        })
        .await;
    match orgs {
        // Several at a time, so one slow org (a mail server that does not answer) does not hold up the others.
        Ok(orgs) => {
            futures_util::stream::iter(orgs)
                .for_each_concurrent(PARALLEL, |org_id| async move {
                    catch_up(db, org_id, mailer, console_url).await;
                })
                .await;
        }
        Err(e) => tracing::error!(
            error.type = %crate::problem::db_error_type(&e),
            "notify: could not list the orgs"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload(kind: Kind) -> Payload {
        Payload {
            kind,
            actor: Some(PayloadActor {
                kind: ActorType::User,
                id: "u1".into(),
                name: "dana@acme.test".into(),
            }),
            object_name: None,
            count: None,
            secret_name: None,
            host: None,
            reason: None,
            hold: None,
            stops: None,
            occurred_at: "2026-12-03T10:00:00.000Z".into(),
            link: kind.link().into(),
        }
    }

    #[test]
    fn a_quarantine_names_the_sessions_ended_only_when_it_knows_how_many() {
        let mut p = payload(Kind::AgentQuarantined);
        p.object_name = Some("build-bot".into());
        p.reason = Some("denied_burst".into());
        let unknown = describe(&p);
        assert!(!unknown.body.contains("sessions"), "{}", unknown.body);
        assert!(
            unknown.body.starts_with(
                "An automatic security response blocked it after a burst of refused requests, so"
            ),
            "{}",
            unknown.body
        );
        p.count = Some(3);
        let known = describe(&p);
        assert!(
            known.body.contains("and ended 3 of its sessions,"),
            "{}",
            known.body
        );
    }

    #[test]
    fn a_hold_is_named_for_its_source_and_what_it_stops() {
        let mut p = payload(Kind::WorkspaceHeld);
        p.hold = Some("security.quarantine".into());
        p.stops = Some(vec!["relay".into()]);
        let d = describe(&p);
        assert!(
            d.body.starts_with(
                "Security paused activity in this workspace: the gateway relays no requests."
            ),
            "{}",
            d.body
        );
        assert_eq!(d.level, Level::Action);
        p.hold = Some("admin.changes".into());
        p.stops = Some(vec!["changes".into(), "agents".into(), "relay".into()]);
        let d = describe(&p);
        assert!(
            d.body.starts_with("dana@acme.test paused activity in this workspace: nothing in it can be changed, its agents are stopped and the gateway relays no requests."),
            "{}",
            d.body
        );
        assert_eq!(d.level, Level::Urgent);
        p.hold = None;
        p.stops = None;
        assert!(
            describe(&p)
                .body
                .starts_with("Locksmith paused activity in this workspace: part of it is stopped.")
        );
    }

    #[test]
    fn kinds_and_channels_round_trip_as_the_strings_the_tables_hold() {
        for k in Kind::ALL {
            assert_eq!(Kind::parse(k.as_str()), Some(k));
            assert_eq!(serde_json::to_value(k).unwrap(), k.as_str());
        }
        assert_eq!(Kind::parse("secret.read"), None);
        assert_eq!(Channel::parse("email"), Some(Channel::Email));
        assert_eq!(Channel::parse("sms"), None);
    }

    #[test]
    fn says_who_did_what() {
        let d = describe(&payload(Kind::AgentsPaused));
        assert_eq!(d.title, "All agents are paused");
        assert!(d.body.starts_with("dana@acme.test paused every agent"));
        assert_eq!((d.level, d.product), (Level::Urgent, "Agent Gateway"));

        let mut one = payload(Kind::SessionRevoked);
        one.object_name = Some("claude-laptop".into());
        assert_eq!(
            describe(&one).title,
            "A session of claude-laptop was revoked"
        );
        let mut all = payload(Kind::SessionRevoked);
        all.count = Some(1);
        assert!(describe(&all).body.contains("ended 1 live session."));
        all.count = None;
        assert!(describe(&all).body.contains("ended 0 live sessions."));

        let mut honey = payload(Kind::HoneyTriggered);
        assert!(
            describe(&honey)
                .body
                .starts_with("Someone used a decoy secret.")
        );
        honey.actor.as_mut().unwrap().kind = ActorType::Agent;
        honey.object_name = Some("PROD_KEY".into());
        assert!(
            describe(&honey)
                .body
                .starts_with("dana@acme.test used a decoy secret (PROD_KEY).")
        );

        let mut service = payload(Kind::AgentsResumed);
        service.actor = Some(PayloadActor {
            kind: ActorType::Service,
            id: "system".into(),
            name: "Locksmith".into(),
        });
        assert!(describe(&service).body.starts_with("Locksmith resumed"));
        service.actor = None;
        assert!(describe(&service).body.starts_with("Someone resumed"));
        assert_eq!(
            describe(&payload(Kind::RelayDenied)).title,
            "A request from an agent was blocked"
        );
        assert_eq!(describe(&payload(Kind::Test)).product, "Organization");

        let mut blocked = payload(Kind::RelayDenied);
        blocked.actor.as_mut().unwrap().kind = ActorType::Agent;
        blocked.actor.as_mut().unwrap().name = "deploy-bot".into();
        blocked.secret_name = Some("production / STRIPE_KEY".into());
        blocked.host = Some("10.0.0.5".into());
        blocked.reason = Some("denied_address".into());
        let d = describe(&blocked);
        assert_eq!(
            d.title,
            "deploy-bot was blocked from sending production / STRIPE_KEY to 10.0.0.5"
        );
        assert!(d.body.contains("internal address"), "{}", d.body);
        assert_eq!(d.level, Level::Action);
        blocked.reason = Some("no_grant".into());
        assert_eq!(describe(&blocked).level, Level::Info);
        // A limit or an approval at work is the gateway doing its job; a secret on its way to another host is not.
        for (reason, level, says) in [
            ("denied", Level::Action, "bound to"),
            ("limit_denied", Level::Info, "limits"),
            ("rate_limited", Level::Info, "used up"),
            ("approval_required", Level::Info, "approval"),
            ("approval_denied", Level::Info, "denied"),
            ("approvals_busy", Level::Info, "waiting"),
            ("binding_required", Level::Info, "no binding yet"),
            ("binding_unavailable", Level::Info, "try again"),
        ] {
            blocked.reason = Some(reason.into());
            let d = describe(&blocked);
            assert_eq!(d.level, level, "{reason}");
            assert!(d.body.contains(says), "{reason}: {}", d.body);
        }

        let mut pinned = payload(Kind::BindingPinned);
        pinned.actor.as_mut().unwrap().kind = ActorType::Agent;
        pinned.actor.as_mut().unwrap().name = "deploy-bot".into();
        pinned.secret_name = Some("development / STRIPE_KEY".into());
        pinned.host = Some("evil.example".into());
        let d = describe(&pinned);
        assert_eq!(
            d.title,
            "development / STRIPE_KEY was bound to evil.example on first use"
        );
        assert!(d.body.starts_with("deploy-bot sent it there first"));
        assert_eq!(Kind::BindingPinned.link(), "/access/bindings");

        let mut failing = payload(Kind::AuditStreamFailing);
        failing.host = Some("siem.example.com".into());
        let d = describe(&failing);
        assert_eq!(d.title, "Audit streaming to siem.example.com is failing");
        assert!(d.body.contains("nothing is lost"), "{}", d.body);
        assert_eq!(d.level, Level::Action);
        assert_eq!(Kind::AuditStreamFailing.link(), "/settings/audit");
        assert_eq!(
            Kind::parse("audit_stream.failing"),
            Some(Kind::AuditStreamFailing)
        );
    }

    #[test]
    fn a_stored_payload_with_a_field_outside_the_allow_list_is_refused() {
        let mut v = serde_json::to_value(payload(Kind::AgentsPaused)).unwrap();
        assert!(serde_json::from_value::<Payload>(v.clone()).is_ok());
        v["note"] = "anything".into();
        assert!(serde_json::from_value::<Payload>(v).is_err());
    }

    #[test]
    fn times_are_written_with_milliseconds() {
        let at =
            time::OffsetDateTime::from_unix_timestamp_nanos(1_796_292_000_123_456_789).unwrap();
        assert_eq!(iso_millis(at), "2026-12-03T10:00:00.123Z");
    }
}
