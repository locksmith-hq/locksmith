//! What an organization may use: its plan, paid features and limits.
//!
//! This crate is the seam between the open-source core and paid code, which is not in this repository. The
//! core asks an [`EntitlementSource`]; with no license the answer is [`FreeTier`]. A paid source
//! in the private repository implements the same trait. Nothing in this repository depends on paid code.
//!
//! Rule (AGENTS.md): licensing never blocks unlock or export. [`Entitlements::allows`] makes that
//! structural: core operations are not features, so no plan can gate them.

use std::collections::BTreeSet;
use std::fmt;

/// A paid capability, by the stable key stored in a plan's `features` (the `plans` table of the
/// API). Which plan includes which feature is data, not code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Feature {
    Groups,
    Approvals,
    NotificationChannels,
    SamlSso,
    SecretRotation,
    PointInTimeRecovery,
    IpAllowlist,
    Scim,
    CustomRoles,
    ApprovalPolicies,
    DynamicSecrets,
    AuditStreaming,
    OwnKey,
    DedicatedDatabase,
    LinkedWorkspaces,
    /// Security watch (Team): decoy secrets, the alerts when one is touched or a person's sign-in codes are
    /// guessed, and the security page.
    SecurityWatch,
    /// Security response (Enterprise): the probing-agent detection, tuning, signed webhooks and automatic
    /// quarantine.
    SecurityResponse,
    /// Stewards and access requests for MCP servers (Enterprise). Separate from [`Feature::Approvals`],
    /// which gates approvals for secrets.
    McpApprovals,
    /// Certificates about to expire: the inventory and the alerts (Team).
    CertificateAlerts,
    /// A certificate authority whose certificate an outside root signs (Enterprise).
    ExternalCertificateAuthority,
    /// Workspace limits on what apps authorized on the hub MCP may be given, with a separate limit for
    /// production (Team).
    McpAppLimits,
    /// Changes by authorized hub apps, in production or in chosen areas, wait for a person to approve them
    /// (Enterprise).
    McpChangeApprovals,
}

impl Feature {
    pub const ALL: [Feature; 22] = [
        Feature::Groups,
        Feature::Approvals,
        Feature::NotificationChannels,
        Feature::SamlSso,
        Feature::SecretRotation,
        Feature::PointInTimeRecovery,
        Feature::IpAllowlist,
        Feature::Scim,
        Feature::CustomRoles,
        Feature::ApprovalPolicies,
        Feature::DynamicSecrets,
        Feature::AuditStreaming,
        Feature::OwnKey,
        Feature::DedicatedDatabase,
        Feature::LinkedWorkspaces,
        Feature::SecurityWatch,
        Feature::SecurityResponse,
        Feature::McpApprovals,
        Feature::CertificateAlerts,
        Feature::ExternalCertificateAuthority,
        Feature::McpAppLimits,
        Feature::McpChangeApprovals,
    ];

    /// The name people read, to start a sentence with.
    pub fn label(self) -> &'static str {
        match self {
            Feature::Groups => "Groups",
            Feature::Approvals => "Approval of secret changes",
            Feature::NotificationChannels => "Notification channels",
            Feature::SamlSso => "Single sign-on (SSO)",
            Feature::SecretRotation => "Secret rotation",
            Feature::PointInTimeRecovery => "Point-in-time recovery",
            Feature::IpAllowlist => "IP allowlist",
            Feature::Scim => "SCIM provisioning",
            Feature::CustomRoles => "Custom roles",
            Feature::ApprovalPolicies => "Approval policies",
            Feature::DynamicSecrets => "Dynamic secrets",
            Feature::AuditStreaming => "Audit log streaming",
            Feature::OwnKey => "Bring your own key",
            Feature::DedicatedDatabase => "Dedicated database",
            Feature::LinkedWorkspaces => "Linked workspaces",
            Feature::SecurityWatch => "Security monitoring",
            Feature::SecurityResponse => "Security response",
            Feature::McpApprovals => "Approval of MCP server access",
            Feature::CertificateAlerts => "Certificate expiry alerts",
            Feature::ExternalCertificateAuthority => "External certificate authorities",
            Feature::McpAppLimits => "Limits for connected apps",
            Feature::McpChangeApprovals => "Approval of changes by connected apps",
        }
    }

    /// Stable wire name, used in plan rows, license files and error messages.
    pub fn key(self) -> &'static str {
        match self {
            Feature::Groups => "groups",
            Feature::Approvals => "approvals",
            Feature::NotificationChannels => "notification_channels",
            Feature::SamlSso => "saml_sso",
            Feature::SecretRotation => "secret_rotation",
            Feature::PointInTimeRecovery => "point_in_time_recovery",
            Feature::IpAllowlist => "ip_allowlist",
            Feature::Scim => "scim",
            Feature::CustomRoles => "custom_roles",
            Feature::ApprovalPolicies => "approval_policies",
            Feature::DynamicSecrets => "dynamic_secrets",
            Feature::AuditStreaming => "audit_streaming",
            Feature::OwnKey => "own_key",
            Feature::DedicatedDatabase => "dedicated_database",
            Feature::LinkedWorkspaces => "linked_workspaces",
            Feature::SecurityWatch => "security_watch",
            Feature::SecurityResponse => "security_response",
            Feature::McpApprovals => "mcp_approvals",
            Feature::CertificateAlerts => "certificate_alerts",
            Feature::ExternalCertificateAuthority => "external_certificate_authority",
            Feature::McpAppLimits => "mcp_app_limits",
            Feature::McpChangeApprovals => "mcp_change_approvals",
        }
    }

    pub fn from_key(key: &str) -> Option<Feature> {
        Feature::ALL.into_iter().find(|f| f.key() == key)
    }
}

/// What a plan may cap, by the stable key stored in a plan's `limits`. A plan with no number
/// for a limit is unlimited. A limit only refuses creating one more: nothing that exists is
/// removed, locked or hidden.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Limit {
    Users,
    Projects,
    EnvironmentsPerProject,
    Agents,
    WorkloadIdentities,
    /// Identities of CI jobs and servers.
    ServiceAccounts,
    RelayedRequestsPerMonth,
    AuditDays,
    /// Decoy secrets in a workspace.
    Decoys,
    /// Keys in the key management service, across the workspace.
    KmsKeys,
    /// Successful operations on those keys (encrypt, sign, MAC...) in a calendar month (UTC).
    KmsOperationsPerMonth,
    /// Single sign-on connections of a workspace. The open build has none; the paid build counts them.
    SsoConnections,
    /// How far back a project can be restored to an earlier moment (point-in-time recovery), in days.
    RestoreDays,
    /// Repositories scanned for secrets.
    ScanRepositories,
    /// Workspaces linked to this one. The open build links none; the paid build counts them.
    LinkedWorkspaces,
    /// Share links that still open, across the workspace.
    ShareLinks,
    /// The longest a new share link may live, in days. A plan that names it makes no link without an end.
    ShareLinkDays,
    /// The most times a new share link may open. A plan that names it makes no link without a view limit.
    ShareLinkViews,
    /// Invites the workspace may send in a day, under the cap every server keeps.
    InvitesPerDay,
    /// Syncs of an environment to another system.
    Syncs,
    /// Connected MCP servers, under the cap every server keeps.
    McpServers,
    /// Certificate authorities that are not disabled.
    CertificateAuthorities,
    /// Certificates that are neither revoked nor past their end. Renewing one counts once.
    ActiveCertificates,
    /// What each user adds to the workspace's monthly key operations, pooled.
    KmsOperationsPerUser,
    /// What each user adds to the workspace's monthly relayed requests, pooled.
    RelayedRequestsPerUser,
    /// Gigabytes of recordings each user adds to what the workspace keeps. The open build keeps none.
    RecordingGigabytesPerUser,
}

impl Limit {
    pub const ALL: [Limit; 26] = [
        Limit::Users,
        Limit::Projects,
        Limit::EnvironmentsPerProject,
        Limit::Agents,
        Limit::WorkloadIdentities,
        Limit::ServiceAccounts,
        Limit::RelayedRequestsPerMonth,
        Limit::AuditDays,
        Limit::Decoys,
        Limit::KmsKeys,
        Limit::KmsOperationsPerMonth,
        Limit::SsoConnections,
        Limit::RestoreDays,
        Limit::ScanRepositories,
        Limit::LinkedWorkspaces,
        Limit::ShareLinks,
        Limit::ShareLinkDays,
        Limit::ShareLinkViews,
        Limit::InvitesPerDay,
        Limit::Syncs,
        Limit::McpServers,
        Limit::CertificateAuthorities,
        Limit::ActiveCertificates,
        Limit::KmsOperationsPerUser,
        Limit::RelayedRequestsPerUser,
        Limit::RecordingGigabytesPerUser,
    ];

    pub fn key(self) -> &'static str {
        match self {
            Limit::Users => "users",
            Limit::Projects => "projects",
            Limit::EnvironmentsPerProject => "environments_per_project",
            Limit::Agents => "agents",
            Limit::WorkloadIdentities => "workload_identities",
            Limit::ServiceAccounts => "service_accounts",
            Limit::RelayedRequestsPerMonth => "relayed_requests_per_month",
            Limit::AuditDays => "audit_days",
            Limit::Decoys => "decoys",
            Limit::KmsKeys => "kms_keys",
            Limit::KmsOperationsPerMonth => "kms_operations_per_month",
            Limit::SsoConnections => "sso_connections",
            Limit::RestoreDays => "restore_days",
            Limit::ScanRepositories => "scan_repositories",
            Limit::LinkedWorkspaces => "linked_workspaces",
            Limit::ShareLinks => "share_links",
            Limit::ShareLinkDays => "share_link_days",
            Limit::ShareLinkViews => "share_link_views",
            Limit::InvitesPerDay => "invites_per_day",
            Limit::Syncs => "syncs",
            Limit::McpServers => "mcp_servers",
            Limit::CertificateAuthorities => "certificate_authorities",
            Limit::ActiveCertificates => "active_certificates",
            Limit::KmsOperationsPerUser => "kms_operations_per_user",
            Limit::RelayedRequestsPerUser => "relayed_requests_per_user",
            Limit::RecordingGigabytesPerUser => "recording_gigabytes_per_user",
        }
    }

    pub fn from_key(key: &str) -> Option<Limit> {
        Limit::ALL.into_iter().find(|l| l.key() == key)
    }
}

/// Core operations. Deliberately separate from [`Feature`]: they cannot be gated by a plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoreOp {
    Unlock,
    Export,
    Read,
    Write,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Plan {
    Free,
    Enterprise,
}

/// Caps on an organization. `None` is unlimited. The free tier has no caps yet: the owner sets
/// them when the first paid plan ships.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Limits {
    pub members: Option<u32>,
    pub identities: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entitlements {
    plan: Plan,
    features: BTreeSet<Feature>,
    limits: Limits,
}

/// The feature is not part of the organization's plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotEntitled(pub Feature);

impl fmt::Display for NotEntitled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} is not included in this plan", self.0.label())
    }
}

impl std::error::Error for NotEntitled {}

impl Entitlements {
    /// No license: no paid features, no caps.
    pub fn free() -> Self {
        Entitlements {
            plan: Plan::Free,
            features: BTreeSet::new(),
            limits: Limits::default(),
        }
    }

    pub fn enterprise(features: impl IntoIterator<Item = Feature>, limits: Limits) -> Self {
        Entitlements {
            plan: Plan::Enterprise,
            features: features.into_iter().collect(),
            limits,
        }
    }

    pub fn plan(&self) -> Plan {
        self.plan
    }

    pub fn limits(&self) -> Limits {
        self.limits
    }

    pub fn has(&self, feature: Feature) -> bool {
        self.features.contains(&feature)
    }

    /// Call at the top of a paid code path.
    pub fn require(&self, feature: Feature) -> Result<(), NotEntitled> {
        if self.has(feature) {
            Ok(())
        } else {
            Err(NotEntitled(feature))
        }
    }

    /// Core operations are always allowed, whatever the plan (including a lapsed license).
    pub fn allows(&self, _op: CoreOp) -> bool {
        true
    }
}

/// Where an organization's entitlements come from.
pub trait EntitlementSource: Send + Sync {
    /// Never fails: a source that cannot answer returns [`Entitlements::free`].
    fn entitlements(&self, org: &str) -> Entitlements;
}

/// The open-source default.
#[derive(Clone, Copy, Debug, Default)]
pub struct FreeTier;

impl EntitlementSource for FreeTier {
    fn entitlements(&self, _org: &str) -> Entitlements {
        Entitlements::free()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn free_has_no_paid_feature_and_no_caps() {
        let e = FreeTier.entitlements("org");
        assert_eq!(e.plan(), Plan::Free);
        assert_eq!(e.limits(), Limits::default());
        for f in Feature::ALL {
            assert!(!e.has(f));
            assert_eq!(e.require(f), Err(NotEntitled(f)));
        }
    }

    #[test]
    fn enterprise_grants_exactly_what_it_lists() {
        let e = Entitlements::enterprise(
            [Feature::Scim],
            Limits {
                members: Some(50),
                identities: None,
            },
        );
        assert!(e.has(Feature::Scim) && e.require(Feature::Scim).is_ok());
        assert!(!e.has(Feature::SamlSso));
        assert_eq!(e.limits().members, Some(50));
    }

    #[test]
    fn core_operations_are_allowed_on_every_plan() {
        for e in [
            Entitlements::free(),
            Entitlements::enterprise([], Limits::default()),
        ] {
            for op in [CoreOp::Unlock, CoreOp::Export, CoreOp::Read, CoreOp::Write] {
                assert!(e.allows(op));
            }
        }
    }

    #[test]
    fn feature_keys_round_trip_and_are_unique() {
        let mut seen = BTreeSet::new();
        for f in Feature::ALL {
            assert_eq!(Feature::from_key(f.key()), Some(f));
            assert!(seen.insert(f.key()));
        }
        assert_eq!(Feature::from_key("nope"), None);
    }

    #[test]
    fn limit_keys_round_trip_and_are_unique() {
        let mut seen = BTreeSet::new();
        for l in Limit::ALL {
            assert_eq!(Limit::from_key(l.key()), Some(l));
            assert!(seen.insert(l.key()));
        }
        assert_eq!(Limit::from_key("nope"), None);
    }

    #[test]
    fn not_entitled_names_the_feature() {
        assert_eq!(
            NotEntitled(Feature::SamlSso).to_string(),
            "Single sign-on (SSO) is not included in this plan"
        );
    }

    /// A user reads the refusal: each feature has a name of its own, in words, that starts the sentence.
    #[test]
    fn every_feature_is_refused_by_a_name_people_read() {
        let names: std::collections::BTreeSet<&str> =
            Feature::ALL.iter().map(|f| f.label()).collect();
        assert_eq!(names.len(), Feature::ALL.len());
        for name in names {
            assert!(name.starts_with(|c: char| c.is_ascii_uppercase()), "{name}");
            assert!(!name.contains('_'), "{name}");
        }
    }
}
