//! Every email this API can send, with sample facts: the list the tests check and the owner reviews.
//!
//! [`all`] has each notification kind (a new [`Kind`] does not compile until [`sample`] has it), each wording a kind
//! can take, and the emails about a user's own account. `email_catalog.json` is what they say today. A change to any
//! word, label, button or footer shows up in its diff, and `tests/playwright/ui/emails` opens each one in a browser.
//! After a change you mean to make, write it again:
//!   UPDATE_EMAILS=1 scripts/test-rust.sh -p ls-control-plane email_catalog

use serde::Serialize;

use super::email::{self, Content, Message};
use super::{ActorType, Kind, Payload, PayloadActor, told};
use crate::api::authenticator::Told;
use crate::api::members::{InviteFrom, invite_mail, reminder_mail};
use crate::api::password_reset::{changed_mail, reset_mail};
use crate::api_keys::{News, key_mail};
use crate::auth::OrgRole;
use crate::auth::human::LoginProvider;
use crate::caller::Caller;
use crate::devices::{Facts, new_device_mail};
use crate::second_step::{code_mail, pass_mail};
use crate::sign_in_policy::linked_mail;

const FILE: &str = "src/notify/email_catalog.json";
const CONSOLE: &str = "https://console.acme.test";
const AT: &str = "2026-12-03T15:30:00.000Z";
const LATER: &str = "2027-01-02T15:30:00.000Z";
const ZONE: &str = "America/New_York";
/// Gmail cuts an email off past 102 KB.
const GMAIL_CLIP: usize = 102 * 1024;

/// Whether a workspace gets the email before anyone changes its notification settings.
#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
enum Sent {
    On,
    /// Inbox only, until an owner turns the email on.
    Off,
    /// Cannot be turned off.
    Always,
}

#[derive(Serialize)]
struct Entry {
    id: String,
    group: &'static str,
    name: &'static str,
    /// Who gets it.
    to: &'static str,
    sent: Sent,
    variants: Vec<Variant>,
}

#[derive(Serialize)]
struct Variant {
    /// What tells this wording from the others.
    when: &'static str,
    subject: String,
    action: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    failed: bool,
    /// The rows are numbered steps.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    steps: bool,
    #[serde(flatten)]
    content: Content,
}

/// One wording of a notification: when it is used, and what its payload says beside the defaults of [`payload`].
struct Case {
    when: &'static str,
    object: Option<&'static str>,
    secret: Option<&'static str>,
    host: Option<&'static str>,
    reason: Option<&'static str>,
    count: Option<u64>,
    by: By,
    hold: Option<(&'static str, &'static [&'static str])>,
}

#[derive(Clone, Copy)]
enum By {
    User,
    Agent,
    Locksmith,
    Nobody,
}

fn case(when: &'static str) -> Case {
    Case {
        when,
        object: None,
        secret: None,
        host: None,
        reason: None,
        count: None,
        by: By::Locksmith,
        hold: None,
    }
}

impl Case {
    fn object(mut self, v: &'static str) -> Self {
        self.object = Some(v);
        self
    }
    fn secret(mut self, v: &'static str) -> Self {
        self.secret = Some(v);
        self
    }
    fn host(mut self, v: &'static str) -> Self {
        self.host = Some(v);
        self
    }
    fn reason(mut self, v: &'static str) -> Self {
        self.reason = Some(v);
        self
    }
    fn count(mut self, v: u64) -> Self {
        self.count = Some(v);
        self
    }
    fn by(mut self, v: By) -> Self {
        self.by = v;
        self
    }
    fn hold(mut self, key: &'static str, stops: &'static [&'static str]) -> Self {
        self.hold = Some((key, stops));
        self
    }

    fn payload(&self, kind: Kind) -> Payload {
        let actor = |kind, name: &str| {
            Some(PayloadActor {
                kind,
                id: "sample".to_owned(),
                name: name.to_owned(),
            })
        };
        let owned = |v: Option<&str>| v.map(str::to_owned);
        Payload {
            kind,
            actor: match self.by {
                By::User => actor(ActorType::User, "dana@acme.test"),
                By::Agent => actor(ActorType::Agent, "deploy-bot"),
                By::Locksmith => actor(ActorType::Service, "Locksmith"),
                By::Nobody => None,
            },
            object_name: owned(self.object),
            count: self.count,
            secret_name: owned(self.secret),
            host: owned(self.host),
            reason: owned(self.reason),
            hold: owned(self.hold.map(|(key, _)| key)),
            stops: self
                .hold
                .map(|(_, stops)| stops.iter().map(|s| (*s).to_owned()).collect()),
            occurred_at: AT.to_owned(),
            link: super::fanout::payload_link(kind, self.reason),
        }
    }
}

const STRIPE: &str = "production / STRIPE_KEY";
const OWNERS: &str = "Owners";
const MANAGERS: &str = "Owners and admins";
const ROTATION: &str = "Owners, admins and the project's admins";

const GATEWAY: &str = "Agent Gateway";
const SECURITY: &str = "Security";
const ACCESS: &str = "Roles and access";
const SECRETS: &str = "Secret Management";
const WORKSPACE: &str = "Workspace";
const ACCOUNT: &str = "Your account";

/// A kind's group, name, readers, whether it is sent by default, and each wording it can take.
#[allow(clippy::too_many_lines)]
fn sample(kind: Kind) -> (&'static str, &'static str, &'static str, Sent, Vec<Case>) {
    use By::{Agent, Locksmith, Nobody, User};
    use Sent::{Always, Off, On};
    // The same case for each reason, named by it.
    let each = |reasons: &[(&'static str, &'static str)], make: &dyn Fn(Case) -> Case| {
        reasons
            .iter()
            .map(|(reason, when)| make(case(when).reason(reason)))
            .collect::<Vec<_>>()
    };
    // Nobody lets a request run out: Locksmith closes it.
    let decided = |c: Case| {
        let by = if c.reason == Some("expired") {
            Locksmith
        } else {
            User
        };
        c.by(by)
    };
    match kind {
        Kind::RelayDenied => (
            GATEWAY,
            "Request blocked",
            OWNERS,
            Off,
            each(
                &[
                    ("denied", "The host is not the secret's"),
                    ("no_grant", "No grant"),
                    ("denied_address", "Internal address"),
                    ("grants_unavailable", "Grants could not be read"),
                    ("limit_denied", "Outside its limits"),
                    ("rate_limited", "Too many requests"),
                    ("approval_required", "Needs approval"),
                    ("approval_denied", "Approval denied"),
                    ("approvals_busy", "Too many approvals waiting"),
                    ("binding_required", "Production secret with no binding"),
                    ("binding_unavailable", "Binding could not be saved"),
                    ("other", "Any other reason"),
                ],
                &|c| c.by(Agent).secret(STRIPE).host("api.example.test"),
            ),
        ),
        Kind::GitDenied => (
            GATEWAY,
            "Git request blocked",
            OWNERS,
            Off,
            vec![case("Blocked").by(Agent)],
        ),
        Kind::GrantRevoked => (
            GATEWAY,
            "Grant revoked",
            OWNERS,
            Off,
            vec![case("Revoked").by(User).object("deploy-bot")],
        ),
        Kind::AgentDeleted => (
            GATEWAY,
            "Agent deleted",
            OWNERS,
            Off,
            vec![case("Deleted").by(User).object("deploy-bot")],
        ),
        Kind::HoneyTriggered => (
            SECURITY,
            "Decoy used",
            OWNERS,
            On,
            vec![
                case("By an agent")
                    .by(Agent)
                    .object("production / AWS_ROOT_KEY"),
                case("By someone unknown")
                    .by(Nobody)
                    .object("production / AWS_ROOT_KEY"),
            ],
        ),
        Kind::AgentsPaused => (
            GATEWAY,
            "All agents paused",
            OWNERS,
            On,
            vec![case("Paused").by(User)],
        ),
        Kind::AgentsResumed => (
            GATEWAY,
            "Agents running again",
            OWNERS,
            Off,
            vec![case("Resumed").by(User)],
        ),
        Kind::SessionRevoked => (
            GATEWAY,
            "Agent session revoked",
            OWNERS,
            On,
            vec![
                case("One session").by(User).object("deploy-bot"),
                case("Every session").by(User).count(7),
            ],
        ),
        Kind::SignInPassGiven => (
            SECURITY,
            "Sign-in pass given",
            OWNERS,
            On,
            vec![case("Given").by(User).object("mia@acme.test")],
        ),
        Kind::BindingPinned => (
            GATEWAY,
            "Secret bound on first use",
            OWNERS,
            On,
            vec![
                case("Bound")
                    .by(Agent)
                    .secret("staging / STRIPE_KEY")
                    .host("api.stripe.com"),
            ],
        ),
        Kind::SecurityAlert => (
            SECURITY,
            "Security alert",
            OWNERS,
            On,
            vec![
                case("Burst of refused requests")
                    .reason("denied_burst")
                    .object("deploy-bot")
                    .count(42),
                case("Changes a role does not allow")
                    .reason("permission_refusals")
                    .object("mia@acme.test")
                    .count(12),
                case("A key found by a scan")
                    .reason("leaked_key")
                    .object("acme/billing")
                    .count(1),
                case("Several keys found by a scan")
                    .reason("leaked_key")
                    .object("acme/billing")
                    .count(3),
                case("An agent sent a secret out")
                    .by(Agent)
                    .reason("secret_sent")
                    .object("dana-laptop")
                    .secret("/home/dana/invoices/.env")
                    .host("paste.example.com"),
                case("A recording changed on its computer")
                    .reason("recording_changed")
                    .object("dana-laptop"),
                case("Recording stopped while an agent worked")
                    .reason("recording_cut")
                    .object("dana-laptop"),
                case("A recorded computer that went quiet")
                    .reason("recorder_quiet")
                    .object("dana-laptop"),
                case("Any other rule").object("deploy-bot"),
            ],
        ),
        Kind::WorkspaceHeld => (
            WORKSPACE,
            "Activity paused",
            OWNERS,
            Off,
            vec![
                case("Payment problem").hold("billing.suspension", &["changes", "agents", "relay"]),
                case("Agent quota used up").hold("billing.quota", &["relay"]),
                case("Security").hold("security.review", &["agents"]),
                case("By an admin")
                    .by(User)
                    .hold("admin.freeze", &["changes"]),
            ],
        ),
        Kind::WorkspaceReleased => (
            WORKSPACE,
            "Activity resumed",
            OWNERS,
            Off,
            vec![case("Resumed").hold("billing.suspension", &[])],
        ),
        Kind::AuditStreamFailing => (
            WORKSPACE,
            "Audit streaming failing",
            OWNERS,
            On,
            vec![case("Failing for an hour").host("siem.acme.test")],
        ),
        Kind::NotificationChannelFailing => (
            WORKSPACE,
            "Alert channel failing",
            MANAGERS,
            On,
            each(
                &[
                    ("removed", "Channel or app removed"),
                    ("refused", "Messages refused"),
                    ("failing", "Failing for an hour"),
                ],
                &|c| c.object("Slack"),
            ),
        ),
        Kind::ScimNeedsAttention => (
            WORKSPACE,
            "SCIM provisioning needs attention",
            MANAGERS,
            On,
            vec![
                case("Refused for an hour").count(3),
                case("One refused").count(1),
            ],
        ),
        Kind::SsoNeedsAttention => (
            WORKSPACE,
            "Single sign-on needs attention",
            MANAGERS,
            On,
            vec![
                case("Users refused for an hour").reason("refused").count(2),
                case("Certificate, 30 days")
                    .host("login.acme.test")
                    .reason("certificate")
                    .count(30),
                case("Certificate, tomorrow")
                    .host("login.acme.test")
                    .reason("certificate")
                    .count(1),
                case("Certificate expired")
                    .host("login.acme.test")
                    .reason("expired"),
            ],
        ),
        Kind::AgentQuarantined => (
            SECURITY,
            "Agent quarantined",
            OWNERS,
            On,
            vec![
                case("Burst of refused requests")
                    .object("deploy-bot")
                    .reason("denied_burst")
                    .count(3),
                case("Repeated failed sign-ins")
                    .object("deploy-bot")
                    .reason("sign_in_failures")
                    .count(1),
            ],
        ),
        Kind::CertificateExpiring => (
            WORKSPACE,
            "Certificate expiring",
            OWNERS,
            On,
            vec![
                case("Certificate, 30 days")
                    .object("api.acme.test")
                    .reason("certificate")
                    .count(30),
                case("Certificate, tomorrow")
                    .object("api.acme.test")
                    .reason("certificate")
                    .count(1),
                case("Certificate authority, 7 days")
                    .object("Acme internal CA")
                    .reason("authority")
                    .count(7),
            ],
        ),
        Kind::McpServerNeedsAttention => (
            GATEWAY,
            "MCP server needs attention",
            MANAGERS,
            On,
            each(
                &[
                    ("credential_refused", "Credential refused"),
                    ("disconnected", "Disconnected"),
                    ("secret_deleted", "Its secret was deleted"),
                    ("skill_withheld", "A skill holds its credential"),
                ],
                &|c| c.object("Linear"),
            ),
        ),
        Kind::McpServerReconnected => (
            GATEWAY,
            "MCP server connected again",
            MANAGERS,
            Off,
            vec![case("Connected").object("Linear")],
        ),
        Kind::McpRequestOpened => (
            GATEWAY,
            "MCP request to decide",
            "Owners, admins and the server's stewards",
            On,
            each(
                &[
                    ("server", "A new server"),
                    ("access", "Access to a server"),
                    ("call", "One tool call"),
                ],
                &|c| c.by(User).object("Linear"),
            ),
        ),
        Kind::McpRequestDecided => (
            GATEWAY,
            "MCP request decided",
            "Whoever asked",
            On,
            each(
                &[
                    ("approved", "Approved"),
                    ("connected", "Connected"),
                    ("denied", "Denied"),
                    ("expired", "Expired"),
                    ("withdrawn", "Withdrawn"),
                ],
                &|c| decided(c).object("Linear"),
            ),
        ),
        Kind::AgentSignInEnding => (
            GATEWAY,
            "Agent sign-in ending",
            "Whoever connected the agent",
            On,
            vec![
                case("In 7 days").object("Claude Code").count(7),
                case("Tomorrow").object("Claude Code").count(1),
            ],
        ),
        Kind::AgentApprovalRequested => (
            GATEWAY,
            "Agent waits for approval",
            "The agent's user, or owners, admins and chosen approvers",
            On,
            vec![
                case("Waiting")
                    .by(Agent)
                    .object("deploy-bot")
                    .secret(STRIPE),
            ],
        ),
        Kind::AgentApprovalDecided => (
            GATEWAY,
            "Agent approval decided",
            "The agent's user",
            On,
            each(
                &[
                    ("approved", "Approved"),
                    ("denied", "Denied"),
                    ("expired", "Expired"),
                ],
                &|c| decided(c).object("deploy-bot"),
            ),
        ),
        Kind::SecretChangeRequested => (
            SECRETS,
            "Secret change to approve",
            ROTATION,
            On,
            each(
                &[
                    ("value", "New value"),
                    ("restore", "Older version"),
                    ("rename", "Rename"),
                    ("delete", "Delete"),
                ],
                &|c| c.by(User).secret(STRIPE),
            ),
        ),
        Kind::SecretChangeDecided => (
            SECRETS,
            "Secret change decided",
            "Whoever asked",
            On,
            each(
                &[
                    ("approved", "Approved"),
                    ("denied", "Denied"),
                    ("outdated", "Out of date"),
                    ("expired", "Expired"),
                ],
                &|c| decided(c).secret(STRIPE),
            ),
        ),
        Kind::SecretChangeApprovalGiven => (
            SECRETS,
            "Secret change to approve next",
            "Whoever approves next",
            On,
            each(&[("next_step", "Next step")], &|c| {
                c.by(User).secret(STRIPE)
            }),
        ),
        Kind::SecretChangeBypassed => (
            SECRETS,
            "Secret changed without approval",
            "Owners, admins and the environment's approvers",
            On,
            each(&[("value", "Emergency bypass")], &|c| {
                c.by(User).secret(STRIPE)
            }),
        ),
        Kind::AccessRequestOpened => (
            GATEWAY,
            "Agent asks for access",
            "The agent's user",
            On,
            vec![
                case("Waiting")
                    .by(Agent)
                    .object("deploy-bot")
                    .secret(STRIPE),
            ],
        ),
        Kind::AccessRequestSent => (
            SECRETS,
            "Access request to answer",
            ROTATION,
            On,
            vec![
                case("For a user").by(User).secret(STRIPE),
                case("For a user's agent")
                    .by(User)
                    .object("deploy-bot")
                    .secret(STRIPE),
            ],
        ),
        Kind::AccessRequestDecided => (
            SECRETS,
            "Access request answered",
            "Whoever asked, or whose agent did",
            On,
            each(
                &[
                    ("approved", "Approved"),
                    ("denied", "Denied"),
                    ("withdrawn", "Taken back"),
                    ("expired", "Not answered in time"),
                ],
                &|c| decided(c).secret(STRIPE),
            ),
        ),
        Kind::ProjectRestored => (
            SECRETS,
            "Project restored",
            OWNERS,
            On,
            vec![case("Restored").by(User).object("Payments").count(14)],
        ),
        Kind::SyncFailing => (
            SECRETS,
            "Sync failing",
            MANAGERS,
            On,
            each(
                &[
                    ("auth", "Sign-in refused"),
                    ("not_found", "Destination gone"),
                    ("egress_denied", "Address not allowed"),
                    ("too_many_entries", "Too many entries"),
                    ("some_keys_failed", "Some keys failed"),
                    ("not_configured", "Not set up"),
                    ("other", "Any other reason"),
                ],
                &|c| c.object("Vercel"),
            ),
        ),
        Kind::LeaseCleanupFailed => (
            SECRETS,
            "Dynamic secret login not removed",
            MANAGERS,
            On,
            each(
                &[
                    ("unreachable", "Target unreachable"),
                    ("sign_in", "Admin login refused"),
                    ("not_allowed", "Not allowed"),
                    ("missing", "Something is gone"),
                    ("in_use", "In use"),
                    ("credential", "Password could not be opened"),
                    ("other", "Any other reason"),
                ],
                &|c| c.secret("production / ORDERS_DB"),
            ),
        ),
        Kind::RotationFailed => (
            SECRETS,
            "Rotation failed",
            ROTATION,
            On,
            each(
                &[
                    ("auth", "Sign-in refused"),
                    ("not_configured", "Not set up"),
                    ("not_allowed", "Not allowed"),
                    ("not_found", "Account gone"),
                    ("limit", "Provider limit reached"),
                    ("changed_outside", "Changed outside Locksmith"),
                    ("changed", "Changed while it ran"),
                    ("test_failed", "New value did not work"),
                    ("secret_deleted", "Secret deleted"),
                    ("unreachable", "Provider unreachable"),
                    ("address", "Address not allowed"),
                    ("in_use", "Login in use"),
                    ("different_rights", "Logins differ"),
                    ("any_password", "Any password works"),
                    ("other", "Any other reason"),
                ],
                &|c| c.secret("production / ORDERS_DB_PASSWORD"),
            ),
        ),
        Kind::RotationOldValueKept => (
            SECRETS,
            "Old value still works",
            ROTATION,
            On,
            each(
                &[
                    ("in_use", "Still in use"),
                    ("sync_failing", "Sync failing"),
                    ("changed", "Changed meanwhile"),
                    ("other", "Any other reason"),
                ],
                &|c| c.secret("production / ORDERS_DB_PASSWORD"),
            ),
        ),
        Kind::RotationDue => (
            SECRETS,
            "Secret due to be replaced",
            ROTATION,
            On,
            vec![case("Due").secret("production / SMTP_PASSWORD")],
        ),
        Kind::RoleCreated => (
            ACCESS,
            "Custom role created",
            "Every owner",
            Always,
            vec![case("Created").by(User)],
        ),
        Kind::RoleChanged => (
            ACCESS,
            "Custom role changed",
            "Every owner",
            Always,
            vec![case("Changed").by(User)],
        ),
        Kind::RoleDeleted => (
            ACCESS,
            "Custom role deleted",
            "Every owner",
            Always,
            vec![case("Deleted").by(User)],
        ),
        Kind::MemberCustomRoleChanged => (
            ACCESS,
            "User's custom role changed",
            "Every owner",
            Always,
            each(
                &[
                    ("given", "Given"),
                    ("changed", "Changed"),
                    ("removed", "Removed"),
                ],
                &|c| c.by(User).object("mia@acme.test"),
            ),
        ),
        Kind::MemberRoleChanged => (
            ACCESS,
            "User's role changed",
            "Every owner",
            Always,
            each(
                &[
                    ("owner", "Now an owner"),
                    ("admin", "Now an admin"),
                    ("member", "Now a member"),
                    ("appointed", "Appointed from the main workspace"),
                ],
                &|c| c.by(User).object("mia@acme.test"),
            ),
        ),
        Kind::ProductionAccessGiven => (
            ACCESS,
            "Production access given",
            "Every owner",
            Always,
            vec![
                case("To a user").by(User).object("mia@acme.test"),
                case("To a group").by(User).object("Platform team"),
            ],
        ),
        Kind::SignInRulesChanged => (
            ACCESS,
            "Sign-in rules changed",
            "Every owner",
            Always,
            each(
                &[
                    ("code_off", "Two-factor no longer required"),
                    ("code_on", "Two-factor now required"),
                    ("method_on", "Sign-in method turned on"),
                    ("method_off", "Sign-in method turned off"),
                    ("other", "Any other change"),
                ],
                &|c| c.by(User),
            ),
        ),
        Kind::SignInRulesReset => (
            ACCESS,
            "Sign-in rules reset on the server",
            "Every owner",
            Always,
            vec![case("Reset")],
        ),
        Kind::SsoConnectionAdded => (
            ACCESS,
            "Single sign-on added",
            "Every owner",
            Always,
            vec![case("Added").by(User).host("login.acme.test")],
        ),
        Kind::SsoConnectionChanged => (
            ACCESS,
            "Single sign-on changed",
            "Every owner",
            Always,
            vec![case("Changed").by(User).host("login.acme.test")],
        ),
        Kind::SsoConnectionRemoved => (
            ACCESS,
            "Single sign-on removed",
            "Every owner",
            Always,
            vec![case("Removed").by(User).host("login.acme.test")],
        ),
        Kind::SsoSettingsChanged => (
            ACCESS,
            "Single sign-on rules changed",
            "Every owner",
            Always,
            vec![case("Changed").by(User)],
        ),
        Kind::ApiKeyShortened => (
            WORKSPACE,
            "API key ends sooner",
            "The key's user",
            Always,
            vec![
                case("In 7 days").by(User).object("Backup script").count(7),
                case("Tomorrow").by(User).object("Backup script").count(1),
            ],
        ),
        Kind::ApiKeyEnding => (
            WORKSPACE,
            "API key ends soon",
            "The key's user; owners and admins for a service account's key",
            Always,
            vec![
                case("In 30 days")
                    .by(Locksmith)
                    .object("Backup script")
                    .count(30),
                case("Within a day")
                    .by(Locksmith)
                    .object("Backup script")
                    .count(1),
                case("Service account")
                    .by(Locksmith)
                    .object("deploy / ci")
                    .reason("service_account")
                    .count(7),
            ],
        ),
        Kind::Test => (
            WORKSPACE,
            "Test email",
            "The owner who asked",
            On,
            vec![case("Test").by(Locksmith)],
        ),
    }
}

/// Each wording of one email, named by when it is used.
type Wordings = Vec<(&'static str, Message)>;

fn variant(when: &'static str, m: Message) -> Variant {
    Variant {
        when,
        subject: m.subject,
        action: m.button,
        code: m.code,
        failed: m.failed,
        steps: m.steps,
        content: m.content,
    }
}

/// The emails about a user's own account, which no notification rule governs.
fn account() -> Vec<(&'static str, &'static str, Wordings)> {
    let from = |inviter: Option<&str>, workspace: Option<&str>| InviteFrom {
        workspace: workspace.map(str::to_owned),
        inviter: inviter.map(str::to_owned),
    };
    let caller = Caller {
        ip: Some("203.0.113.7".to_owned()),
        location: Some("Lisbon, PT".to_owned()),
        ..Caller::default()
    };
    let laptop = Facts {
        user_agent: Some(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) \
             Chrome/143.0.0.0 Safari/537.36"
                .to_owned(),
        ),
        ..Facts::default()
    };
    let guessed = Payload {
        link: "/account".to_owned(),
        ..case("")
            .by(By::Nobody)
            .reason("sign_in_failures")
            .object("mia@acme.test")
            .count(3)
            .payload(Kind::SecurityAlert)
    };
    let at = email::when(AT, Some(ZONE));
    let change = told::Change {
        workspace: "Acme".to_owned(),
        by: "olivia@acme.test".to_owned(),
        readers: Vec::new(),
    };
    let mia = told::Reader {
        email: "mia@acme.test".to_owned(),
        time_zone: Some(ZONE.to_owned()),
    };
    let erased = time::OffsetDateTime::parse(LATER, &time::format_description::well_known::Rfc3339)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    let role = |role| told::role_mail(&change, role, &at, Some(CONSOLE));
    vec![
        (
            "account.welcome",
            "Welcome",
            vec![("After sign-up", told::welcome_mail(Some(CONSOLE)))],
        ),
        (
            "account.access",
            "Your access changed",
            vec![
                ("Now an owner", role(OrgRole::Owner)),
                ("Now an admin", role(OrgRole::Admin)),
                ("Now a member", role(OrgRole::Member)),
                ("Removed", told::removed_mail(&change, &at)),
            ],
        ),
        (
            "account.workspace_deleted",
            "Workspace deleted",
            vec![(
                "Deleted",
                told::deleted_mail(&change, &at, &email::when(LATER, Some(ZONE)), Some(CONSOLE)),
            )],
        ),
        (
            "account.deletion",
            "Account deleted",
            vec![
                (
                    "Deleted",
                    told::account_deleted_mail(&mia, erased, Some(CONSOLE)),
                ),
                (
                    "A week left",
                    told::account_reminder_mail(&mia, erased, Some(CONSOLE)),
                ),
                ("Erased", told::account_erased_mail()),
            ],
        ),
        (
            "account.invite_reminder",
            "Invite about to end",
            vec![
                (
                    "Named",
                    reminder_mail(CONSOLE, "sample", &from(Some("Olivia Owner"), Some("Acme"))),
                ),
                (
                    "Inviter gone",
                    reminder_mail(CONSOLE, "sample", &from(None, Some("Acme"))),
                ),
            ],
        ),
        (
            "account.invite",
            "Invite to a workspace",
            vec![
                (
                    "Named",
                    invite_mail(CONSOLE, "sample", &from(Some("Olivia Owner"), Some("Acme"))),
                ),
                (
                    "Nobody named",
                    invite_mail(CONSOLE, "sample", &from(None, None)),
                ),
            ],
        ),
        (
            "account.code",
            "Sign-in code",
            vec![("Code", code_mail("042917"))],
        ),
        (
            "account.password_reset",
            "Password reset",
            vec![("Link", reset_mail(CONSOLE, "sample"))],
        ),
        (
            "account.password_changed",
            "Password changed",
            vec![("Changed", changed_mail())],
        ),
        (
            "account.new_device",
            "New device",
            vec![(
                "New browser",
                new_device_mail(
                    &laptop,
                    &caller,
                    &email::when(AT, Some(ZONE)),
                    email::console_link(Some(CONSOLE), "account"),
                ),
            )],
        ),
        (
            "account.api_key",
            "API key made or found",
            [
                ("Made", News::Made),
                ("Found", News::Found),
                ("Made for a service account", News::ServiceMade),
                ("Service account's found", News::ServiceFound),
            ]
            .map(|(when, news)| {
                let mail = key_mail(
                    news,
                    ("Backup script", "x7Qa"),
                    &email::when(AT, Some(ZONE)),
                    &caller,
                    email::console_link(Some(CONSOLE), "account"),
                );
                (when, mail)
            })
            .into(),
        ),
        (
            "account.sign_in_method",
            "Sign-in method added",
            vec![
                (
                    "Google",
                    linked_mail(&LoginProvider::Federated("google".to_owned())),
                ),
                ("Password", linked_mail(&LoginProvider::Password)),
            ],
        ),
        (
            "account.sign_in_pass",
            "Sign-in pass received",
            vec![("Pass", pass_mail())],
        ),
        (
            "account.authenticator_added",
            "Authenticator app added",
            vec![("Added", Told::Added.mail())],
        ),
        (
            "account.authenticator_removed",
            "Authenticator app removed",
            vec![("Removed", Told::Removed.mail())],
        ),
        (
            "account.recovery_code",
            "Recovery code used",
            vec![("Used", Told::RecoveryCodeUsed { left: 7 }.mail())],
        ),
        (
            "account.wrong_codes",
            "Wrong codes entered",
            vec![("Five wrong codes", Told::WrongCodes.mail())],
        ),
        (
            "account.codes_guessed",
            "Sign-in codes guessed",
            vec![(
                "Codes used up",
                email::account_message(&guessed, Some(ZONE), Some(CONSOLE)),
            )],
        ),
    ]
}

fn all() -> Vec<(Entry, Vec<Message>)> {
    // A message is taken apart for the file, so each is made twice: one to show and one to check.
    let entry = |id: String, group, name, to, sent, make: &dyn Fn() -> Wordings| {
        let variants = make().into_iter().map(|(w, m)| variant(w, m)).collect();
        let entry = Entry {
            id,
            group,
            name,
            to,
            sent,
            variants,
        };
        (entry, make().into_iter().map(|(_, m)| m).collect())
    };
    let mut out: Vec<(Entry, Vec<Message>)> = (0..account().len())
        .map(|i| {
            let (id, name, _) = account().swap_remove(i);
            entry(
                id.to_owned(),
                ACCOUNT,
                name,
                "The user",
                Sent::Always,
                &|| account().swap_remove(i).2,
            )
        })
        .collect();
    out.extend(Kind::ALL.into_iter().map(|kind| {
        let (group, name, to, sent, _) = sample(kind);
        entry(kind.as_str().to_owned(), group, name, to, sent, &|| {
            sample(kind)
                .4
                .iter()
                .map(|c| {
                    let p = c.payload(kind);
                    (
                        c.when,
                        email::message(&p, "Acme", Some(ZONE), Some(CONSOLE)),
                    )
                })
                .collect()
        })
    }));
    out
}

#[test]
fn email_catalog_is_what_the_emails_say() {
    let entries: Vec<Entry> = all().into_iter().map(|(e, _)| e).collect();
    let now = format!("{}\n", serde_json::to_string_pretty(&entries).unwrap());
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(FILE);
    if std::env::var_os("UPDATE_EMAILS").is_some() {
        std::fs::write(&path, now).unwrap();
        return;
    }
    assert!(
        std::fs::read_to_string(&path).unwrap_or_default() == now,
        "an email changed: run UPDATE_EMAILS=1 scripts/test-rust.sh -p ls-control-plane email_catalog, and check the \
         diff of {FILE}"
    );
}

/// The facts `fanout::payload` never fills for a kind: a sample with one would show an email nobody gets.
#[test]
fn email_catalog_samples_hold_only_what_the_fan_out_fills() {
    for kind in Kind::ALL {
        let secret = matches!(
            kind,
            Kind::RelayDenied
                | Kind::GitDenied
                | Kind::BindingPinned
                | Kind::AgentApprovalRequested
                | Kind::SecretChangeRequested
                | Kind::SecretChangeDecided
                | Kind::SecretChangeApprovalGiven
                | Kind::SecretChangeBypassed
                | Kind::AccessRequestOpened
                | Kind::AccessRequestSent
                | Kind::AccessRequestDecided
                | Kind::LeaseCleanupFailed
                | Kind::RotationFailed
                | Kind::RotationOldValueKept
                | Kind::RotationDue
        );
        let host = matches!(
            kind,
            Kind::RelayDenied
                | Kind::GitDenied
                | Kind::BindingPinned
                | Kind::AuditStreamFailing
                | Kind::SsoConnectionAdded
                | Kind::SsoConnectionChanged
                | Kind::SsoConnectionRemoved
                | Kind::SsoNeedsAttention
        );
        let count = matches!(
            kind,
            Kind::SessionRevoked
                | Kind::SecurityAlert
                | Kind::AgentQuarantined
                | Kind::CertificateExpiring
                | Kind::AgentSignInEnding
                | Kind::ApiKeyShortened
                | Kind::ApiKeyEnding
                | Kind::ProjectRestored
                | Kind::ScimNeedsAttention
                | Kind::SsoNeedsAttention
        );
        for c in sample(kind).4 {
            let at = format!("{kind:?}, {}", c.when);
            // Of the security alerts, only this one names a file and a site.
            let sent = c.reason == Some("secret_sent");
            assert!(secret || sent || c.secret.is_none(), "{at}: a secret");
            assert!(host || sent || c.host.is_none(), "{at}: a host");
            assert!(count || c.count.is_none(), "{at}: a count");
        }
    }
}

#[test]
fn email_catalog_emails_are_whole() {
    for (entry, messages) in all() {
        assert!(!messages.is_empty(), "{}", entry.id);
        assert_eq!(entry.sent == Sent::Always, {
            Kind::parse(&entry.id).is_none_or(Kind::always_told)
        });
        for m in messages {
            let (title, footer) = (m.content.title.clone(), m.content.footer.clone());
            let (href, button) = (m.content.href.clone(), m.button);
            let (rows, code, failed) = (m.content.rows.clone(), m.code.clone(), m.failed);
            let mark = if m.steps { "." } else { ":" };
            let mail = m.rendered();
            let at = format!("{}: {title}", entry.id);
            // The logo, and the icon beside the section's name.
            assert_eq!(
                mail.inline.len(),
                2 + usize::from(failed),
                "{at}: no icon for its section (SECTION_ICONS in packages/emails)"
            );
            assert!(
                mail.html
                    .contains(&format!("cid:{}", mail.inline[1].content_id)),
                "{at}"
            );
            assert!(!mail.html.contains("@@LS_"), "{at}: a placeholder is left");
            assert!(mail.html.len() < GMAIL_CLIP, "{at}: Gmail would cut it off");
            assert!(mail.subject.contains(&title), "{at}: {}", mail.subject);
            assert!(mail.subject.chars().count() <= 100, "{at}: a long subject");
            // Whoever reads the plain text learns the same, and can act on it.
            for part in [&title, &footer] {
                assert!(mail.text.contains(part.as_str()), "{at}: {}", mail.text);
            }
            for (label, value) in rows {
                assert!(
                    mail.text.contains(&format!("{label}{mark} {value}\n")),
                    "{at}"
                );
            }
            if let Some(code) = code {
                assert!(mail.text.contains(&format!("Enter {code} in ")), "{at}");
                assert!(mail.html.contains(&format!(">{code}</p>")), "{at}");
                assert!(!mail.subject.contains(&code), "{at}: a code in the subject");
            }
            if let Some(href) = href {
                assert!(href.starts_with("https://"), "{at}: {href}");
                assert!(mail.text.contains(&format!("{button}: {href}\n")), "{at}");
            }
            for image in mail.inline {
                assert!(mail.html.contains(&format!("cid:{}", image.content_id)));
            }
        }
    }
}

#[test]
fn email_catalog_footers_say_who_is_told() {
    let footer = |kind: Kind| {
        let (_, _, _, _, cases) = sample(kind);
        email::message(&cases[0].payload(kind), "Acme", None, None)
            .content
            .footer
    };
    for kind in Kind::ALL {
        let f = footer(kind);
        // An email nobody can turn off must not say that an owner can.
        assert_eq!(
            f.contains("cannot be turned off"),
            kind.always_told(),
            "{kind:?}: {f}"
        );
    }
    for kind in [
        Kind::McpRequestDecided,
        Kind::SecretChangeDecided,
        Kind::AccessRequestOpened,
        Kind::AccessRequestDecided,
        Kind::AgentSignInEnding,
        Kind::ApiKeyShortened,
        Kind::ApiKeyEnding,
    ] {
        assert!(!footer(kind).contains("you own"), "{kind:?}");
    }
}
