//! One sample of every email, as the fan-out would fill it.

use super::*;

const STRIPE: &str = "production / STRIPE_KEY";

const OWNERS: &str = "Owners";

const MANAGERS: &str = "Owners and admins";

const ROTATION: &str = "Owners, admins and the project's admins";

const GATEWAY: &str = "Agent Gateway";

const SECURITY: &str = "Security";

const ACCESS: &str = "Roles and access";

const SECRETS: &str = "Secret Management";

const WORKSPACE: &str = "Workspace";

pub(super) const ACCOUNT: &str = "Your account";

/// A kind's group, name, readers, whether it is sent by default, and each wording it can take.
#[allow(clippy::too_many_lines)]
pub(super) fn sample(kind: Kind) -> (&'static str, &'static str, &'static str, Sent, Vec<Case>) {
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
