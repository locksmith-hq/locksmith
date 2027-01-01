//! What a workspace's plan allows (roadmap T12, decision PL-1): the one place in the API that
//! reads a plan. Every route that needs to know asks here.
//!
//! The plans and their features and limits are rows (migration 0042), so a price or limit
//! change needs no release. The keys are [`ls_entitlements::Feature`] and
//! [`ls_entitlements::Limit`].
//!
//! The rules this keeps (AGENTS.md, decision OC-1):
//! - Unlock, export, read and write never ask: nothing here takes a core operation, and no
//!   secret route calls this module.
//! - A limit only refuses creating one more. Nothing that exists is removed, locked or hidden.
//! - A workspace with no plan row, or whose plan has ended, is on Free. A plan with no number
//!   for a limit is unlimited, which is every limit in the open build: self-hosted has no
//!   limits. A paid build fills the numbers in; nothing in this repository depends on it.
//!
//! Every function runs in the request's tenant transaction, bound to the workspace it asks
//! about.

use ls_entitlements::{Feature, Limit};
use serde::Serialize;
use time::{OffsetDateTime, UtcOffset};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::db::sql::{self, PgConnection, Row};
use crate::problem::{ApiError, Kind};

/// A plan of the catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct Plan {
    /// `free`, `team`, `business` or `enterprise`.
    pub id: String,
    pub name: String,
    /// Higher includes more.
    pub rank: i32,
}

/// Who set the workspace's plan. `default` when the workspace has no plan of its own (Free).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    Default,
    Assigned,
    Trial,
    Billing,
    /// Another workspace's plan, which this one is linked to.
    Linked,
}

/// One entry per limit key. Null is unlimited.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, ToSchema)]
pub struct Limits {
    #[schema(required = true)]
    pub users: Option<i64>,
    #[schema(required = true)]
    pub projects: Option<i64>,
    #[schema(required = true)]
    pub environments_per_project: Option<i64>,
    #[schema(required = true)]
    pub agents: Option<i64>,
    #[schema(required = true)]
    pub workload_identities: Option<i64>,
    /// Identities of CI jobs and servers.
    #[schema(required = true)]
    pub service_accounts: Option<i64>,
    #[schema(required = true)]
    pub relayed_requests_per_month: Option<i64>,
    #[schema(required = true)]
    pub audit_days: Option<i64>,
    #[schema(required = true)]
    pub decoys: Option<i64>,
    #[schema(required = true)]
    pub kms_keys: Option<i64>,
    #[schema(required = true)]
    pub kms_operations_per_month: Option<i64>,
    /// Single sign-on connections (counted by the paid build, which has them).
    #[schema(required = true)]
    pub sso_connections: Option<i64>,
    /// How far back a project can be restored, in days (point-in-time recovery, paid build).
    #[schema(required = true)]
    pub restore_days: Option<i64>,
    /// Repositories scanned for secrets.
    #[schema(required = true)]
    pub scan_repositories: Option<i64>,
    /// Workspaces linked to this one (counted by the paid build, which has them).
    #[schema(required = true)]
    pub linked_workspaces: Option<i64>,
    /// Share links that still open, across the workspace.
    #[schema(required = true)]
    pub share_links: Option<i64>,
    /// The longest a new share link may live, in days. A plan that names it makes no link without an end.
    #[schema(required = true)]
    pub share_link_days: Option<i64>,
    /// The most times a new share link may open. A plan that names it makes no link without a view limit.
    #[schema(required = true)]
    pub share_link_views: Option<i64>,
    /// Invites the workspace may send in a day, under the cap every server keeps.
    #[schema(required = true)]
    pub invites_per_day: Option<i64>,
    /// Syncs of an environment to another system.
    #[schema(required = true)]
    pub syncs: Option<i64>,
    /// Connected MCP servers, under the cap every server keeps.
    #[schema(required = true)]
    pub mcp_servers: Option<i64>,
    /// Certificate authorities that are not disabled.
    #[schema(required = true)]
    pub certificate_authorities: Option<i64>,
    /// Certificates that are neither revoked nor past their end. Renewing one counts once.
    #[schema(required = true)]
    pub active_certificates: Option<i64>,
    /// What each user adds to the workspace's monthly key operations, pooled.
    #[schema(required = true)]
    pub kms_operations_per_user: Option<i64>,
    /// What each user adds to the workspace's monthly relayed requests, pooled.
    #[schema(required = true)]
    pub relayed_requests_per_user: Option<i64>,
    /// Gigabytes of recordings each user adds to what the workspace keeps. The open build keeps none.
    #[schema(required = true)]
    pub recording_gigabytes_per_user: Option<i64>,
}

impl Limits {
    pub fn get(&self, limit: Limit) -> Option<i64> {
        match limit {
            Limit::Users => self.users,
            Limit::Projects => self.projects,
            Limit::EnvironmentsPerProject => self.environments_per_project,
            Limit::Agents => self.agents,
            Limit::WorkloadIdentities => self.workload_identities,
            Limit::ServiceAccounts => self.service_accounts,
            Limit::RelayedRequestsPerMonth => self.relayed_requests_per_month,
            Limit::AuditDays => self.audit_days,
            Limit::Decoys => self.decoys,
            Limit::KmsKeys => self.kms_keys,
            Limit::KmsOperationsPerMonth => self.kms_operations_per_month,
            Limit::SsoConnections => self.sso_connections,
            Limit::RestoreDays => self.restore_days,
            Limit::ScanRepositories => self.scan_repositories,
            Limit::LinkedWorkspaces => self.linked_workspaces,
            Limit::ShareLinks => self.share_links,
            Limit::ShareLinkDays => self.share_link_days,
            Limit::ShareLinkViews => self.share_link_views,
            Limit::InvitesPerDay => self.invites_per_day,
            Limit::Syncs => self.syncs,
            Limit::McpServers => self.mcp_servers,
            Limit::CertificateAuthorities => self.certificate_authorities,
            Limit::ActiveCertificates => self.active_certificates,
            Limit::KmsOperationsPerUser => self.kms_operations_per_user,
            Limit::RelayedRequestsPerUser => self.relayed_requests_per_user,
            Limit::RecordingGigabytesPerUser => self.recording_gigabytes_per_user,
        }
    }

    fn slot(&mut self, limit: Limit) -> &mut Option<i64> {
        match limit {
            Limit::Users => &mut self.users,
            Limit::Projects => &mut self.projects,
            Limit::EnvironmentsPerProject => &mut self.environments_per_project,
            Limit::Agents => &mut self.agents,
            Limit::WorkloadIdentities => &mut self.workload_identities,
            Limit::ServiceAccounts => &mut self.service_accounts,
            Limit::RelayedRequestsPerMonth => &mut self.relayed_requests_per_month,
            Limit::AuditDays => &mut self.audit_days,
            Limit::Decoys => &mut self.decoys,
            Limit::KmsKeys => &mut self.kms_keys,
            Limit::KmsOperationsPerMonth => &mut self.kms_operations_per_month,
            Limit::SsoConnections => &mut self.sso_connections,
            Limit::RestoreDays => &mut self.restore_days,
            Limit::ScanRepositories => &mut self.scan_repositories,
            Limit::LinkedWorkspaces => &mut self.linked_workspaces,
            Limit::ShareLinks => &mut self.share_links,
            Limit::ShareLinkDays => &mut self.share_link_days,
            Limit::ShareLinkViews => &mut self.share_link_views,
            Limit::InvitesPerDay => &mut self.invites_per_day,
            Limit::Syncs => &mut self.syncs,
            Limit::McpServers => &mut self.mcp_servers,
            Limit::CertificateAuthorities => &mut self.certificate_authorities,
            Limit::ActiveCertificates => &mut self.active_certificates,
            Limit::KmsOperationsPerUser => &mut self.kms_operations_per_user,
            Limit::RelayedRequestsPerUser => &mut self.relayed_requests_per_user,
            Limit::RecordingGigabytesPerUser => &mut self.recording_gigabytes_per_user,
        }
    }

    /// A workspace's own limits (`org_plans.limits`, an Enterprise contract's quota) over its plan's: a key it names
    /// replaces the plan's value, `null` making it unlimited; a key it leaves out keeps the plan's. Anything that is not
    /// a non-negative whole number or `null` is ignored.
    pub fn apply_overrides(&mut self, text: &str) {
        let Ok(serde_json::Value::Object(map)) = serde_json::from_str(text) else {
            return;
        };
        for limit in Limit::ALL {
            match map.get(limit.key()) {
                Some(serde_json::Value::Null) => *self.slot(limit) = None,
                Some(v) => {
                    if let Some(n) = v.as_i64().filter(|n| *n >= 0) {
                        *self.slot(limit) = Some(n);
                    }
                }
                None => {}
            }
        }
    }

    /// From a plan's `limits` column. A key that is absent, or whose value is not a whole
    /// number of zero or more, is unlimited; an unknown key is ignored.
    pub fn from_json(text: &str) -> Self {
        let mut limits = Self::default();
        let Ok(serde_json::Value::Object(map)) = serde_json::from_str(text) else {
            return limits;
        };
        for limit in Limit::ALL {
            *limits.slot(limit) = map
                .get(limit.key())
                .and_then(serde_json::Value::as_i64)
                .filter(|n| *n >= 0);
        }
        limits
    }

    /// Whether a monthly limit grows with the users: the plan names what each user adds, and no number for the month.
    fn pools(&self) -> bool {
        POOLED
            .iter()
            .any(|(month, each)| self.get(*month).is_none() && self.get(*each).is_some())
    }

    /// Fills in each monthly limit that grows with the users, for `users` of them. A number the plan names for the month
    /// stays.
    fn pool(&mut self, users: i64) {
        for (month, each) in POOLED {
            if self.get(month).is_none()
                && let Some(n) = self.get(each)
            {
                *self.slot(month) = Some(n.saturating_mul(users.max(1)));
            }
        }
    }
}

/// The monthly limits that can grow with the users, and the limit that says by how much.
const POOLED: [(Limit, Limit); 2] = [
    (Limit::KmsOperationsPerMonth, Limit::KmsOperationsPerUser),
    (
        Limit::RelayedRequestsPerMonth,
        Limit::RelayedRequestsPerUser,
    ),
];

/// A workspace's plan and what it includes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct Entitlements {
    pub plan: Plan,
    pub source: Source,
    /// The seats bought, for a plan sold per seat. When set, it is the user limit.
    #[schema(required = true)]
    pub seats: Option<i32>,
    /// When the plan ends; after it the workspace is on Free.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime, required = true)]
    pub ends_at: Option<OffsetDateTime>,
    /// The paid features the plan includes, by key.
    pub features: Vec<String>,
    pub limits: Limits,
}

impl Entitlements {
    /// Free with no limits: the answer when the catalog itself cannot be read.
    fn free() -> Self {
        Self {
            plan: Plan {
                id: "free".to_owned(),
                name: "Free".to_owned(),
                rank: 0,
            },
            source: Source::Default,
            seats: None,
            ends_at: None,
            features: Vec::new(),
            limits: Limits::default(),
        }
    }

    pub fn has(&self, feature: Feature) -> bool {
        self.features.iter().any(|f| f == feature.key())
    }
}

/// What a limit counts when something is created.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Counted {
    /// People in the workspace, and the invites still open: each would add one.
    Users,
    Projects,
    /// The environments of one project.
    EnvironmentsIn(Uuid),
    Agents,
    WorkloadIdentities,
    ServiceAccounts,
    /// Decoy secrets in the workspace.
    Decoys,
    /// Keys in the key management service.
    KmsKeys,
    /// Repositories scanned for secrets.
    ScanRepositories,
    /// Share links that still open.
    ShareLinks,
    Syncs,
    McpServers,
    /// Certificate authorities that are not disabled.
    CertificateAuthorities,
    /// Certificates that are neither revoked nor past their end.
    ActiveCertificates,
}

impl Counted {
    pub fn limit(self) -> Limit {
        match self {
            Counted::Users => Limit::Users,
            Counted::Projects => Limit::Projects,
            Counted::EnvironmentsIn(_) => Limit::EnvironmentsPerProject,
            Counted::Agents => Limit::Agents,
            Counted::WorkloadIdentities => Limit::WorkloadIdentities,
            Counted::ServiceAccounts => Limit::ServiceAccounts,
            Counted::Decoys => Limit::Decoys,
            Counted::KmsKeys => Limit::KmsKeys,
            Counted::ScanRepositories => Limit::ScanRepositories,
            Counted::ShareLinks => Limit::ShareLinks,
            Counted::Syncs => Limit::Syncs,
            Counted::McpServers => Limit::McpServers,
            Counted::CertificateAuthorities => Limit::CertificateAuthorities,
            Counted::ActiveCertificates => Limit::ActiveCertificates,
        }
    }
}

/// The user limit of a workspace with `seats` bought on a plan whose user limit is `plan`: the seats, never more than
/// the plan allows (Team is sold per seat up to its user limit); the plan's limit when no seats are set.
pub fn seat_limit(seats: Option<i32>, plan: Option<i64>) -> Option<i64> {
    match (seats.map(i64::from), plan) {
        (Some(s), Some(cap)) => Some(s.min(cap)),
        (Some(s), None) => Some(s),
        (None, cap) => cap,
    }
}

/// The plan of the workspace `org_id`, which `c` must be bound to.
pub async fn read(c: &mut PgConnection, org_id: Uuid) -> Result<Entitlements, ApiError> {
    // The workspace's own plan while it runs, else Free.
    let row = sql::query(
        "SELECT p.id, p.name, p.rank::int4 AS rank, p.features, p.limits::text AS limits, \
                op.seats, op.source, op.ends_at, coalesce(op.limits, '{}'::jsonb)::text AS own_limits \
         FROM plans p \
         LEFT JOIN org_plans op ON op.plan_id = p.id AND op.org_id = $1 \
              AND (op.ends_at IS NULL OR op.ends_at > now()) \
         WHERE op.org_id IS NOT NULL OR p.id = 'free' \
         ORDER BY (op.org_id IS NOT NULL) DESC LIMIT 1",
    )
    .bind(org_id)
    .fetch_optional(&mut *c)
    .await?;
    let Some(row) = row else {
        return Ok(Entitlements::free());
    };
    let source = match row.try_get::<Option<String>, _>("source")?.as_deref() {
        None => Source::Default,
        Some("trial") => Source::Trial,
        Some("billing") => Source::Billing,
        Some("linked") => Source::Linked,
        Some(_) => Source::Assigned,
    };
    let seats: Option<i32> = row.try_get("seats")?;
    let mut limits = Limits::from_json(&row.try_get::<String, _>("limits")?);
    // The workspace's own limits (an Enterprise contract's quota) over the plan's. What each user adds goes in first, so
    // the month is counted from it; a number of its own for the month, or none, stands.
    let own: String = row.try_get("own_limits")?;
    let mut with_own = limits;
    with_own.apply_overrides(&own);
    for (_, each) in POOLED {
        *limits.slot(each) = with_own.get(each);
    }
    if limits.pools() {
        limits.pool(people(c, seats).await?);
    }
    limits.apply_overrides(&own);
    // A plan sold per seat: the seats bought are the user limit, up to what the plan allows.
    limits.users = seat_limit(seats, limits.users);
    let features: Vec<String> = row.try_get("features")?;
    Ok(Entitlements {
        plan: Plan {
            id: row.try_get("id")?,
            name: row.try_get("name")?,
            rank: row.try_get("rank")?,
        },
        source,
        seats,
        ends_at: row
            .try_get::<Option<OffsetDateTime>, _>("ends_at")?
            .map(|t| t.to_offset(UtcOffset::UTC)),
        features: features
            .into_iter()
            .filter(|f| Feature::from_key(f).is_some())
            .collect(),
        limits,
    })
}

/// The users a limit that grows with them counts: the seats bought, or else the workspace's members.
pub async fn people(c: &mut PgConnection, seats: Option<i32>) -> sql::Result<i64> {
    match seats {
        Some(n) => Ok(i64::from(n)),
        None => {
            sql::query_scalar("SELECT count(*) FROM memberships")
                .fetch_one(c)
                .await
        }
    }
}

/// Call at the top of a paid code path that creates or changes something: `403 plan-feature`
/// when the workspace's plan does not include `feature`.
pub async fn require(c: &mut PgConnection, org_id: Uuid, feature: Feature) -> Result<(), ApiError> {
    if read(c, org_id).await?.has(feature) {
        return Ok(());
    }
    Err(ApiError::new(
        Kind::PlanFeature,
        format!("{} is not included in this plan", feature.label()),
    ))
}

/// How many the workspace has of what a limit counts.
pub async fn used(c: &mut PgConnection, what: Counted) -> Result<i64, ApiError> {
    let n: i64 = match what {
        Counted::Users => {
            sql::query_scalar(
                "SELECT (SELECT count(*) FROM memberships) + (SELECT count(*) FROM invites \
                 WHERE accepted_at IS NULL AND revoked_at IS NULL AND expires_at > now()) \
                 + seats_held_elsewhere()",
            )
            .fetch_one(c)
            .await?
        }
        Counted::Projects => {
            sql::query_scalar("SELECT count(*) FROM projects")
                .fetch_one(c)
                .await?
        }
        Counted::EnvironmentsIn(project_id) => {
            sql::query_scalar("SELECT count(*) FROM environments WHERE project_id = $1")
                .bind(project_id)
                .fetch_one(c)
                .await?
        }
        // A removed member's agents are refused and left out of every list, so they do not use
        // up the limit either.
        Counted::Agents => {
            sql::query_scalar(concat!(
                "SELECT count(*) FROM agents a WHERE NOT ",
                crate::agent_rights::agent_person_left!()
            ))
            .fetch_one(c)
            .await?
        }
        Counted::WorkloadIdentities => {
            sql::query_scalar("SELECT count(*) FROM workload_identities")
                .fetch_one(c)
                .await?
        }
        Counted::ServiceAccounts => {
            sql::query_scalar("SELECT count(*) FROM service_accounts")
                .fetch_one(c)
                .await?
        }
        Counted::Decoys => {
            sql::query_scalar("SELECT count(*) FROM secrets WHERE kind = 'honey'")
                .fetch_one(c)
                .await?
        }
        // A key waiting to be deleted still counts until it is gone for good: it can come back.
        Counted::KmsKeys => {
            sql::query_scalar(concat!(
                "SELECT count(*) FROM kms_keys WHERE ",
                crate::api::kms::key_exists!()
            ))
            .fetch_one(c)
            .await?
        }
        Counted::ScanRepositories => {
            sql::query_scalar("SELECT count(*) FROM scan_sources")
                .fetch_one(c)
                .await?
        }
        // One that never got its key opens nothing, and is counted only while it may still get it.
        Counted::ShareLinks => {
            sql::query_scalar(
                "SELECT count(*) FROM secret_shares WHERE revoked_at IS NULL \
                   AND (expires_at IS NULL OR expires_at > now()) AND (max_views IS NULL OR views < max_views) \
                   AND (wrapped_dek IS NOT NULL OR created_at > now() - interval '1 minute')",
            )
            .fetch_one(c)
            .await?
        }
        Counted::Syncs => {
            sql::query_scalar("SELECT count(*) FROM integration_syncs")
                .fetch_one(c)
                .await?
        }
        Counted::McpServers => {
            sql::query_scalar("SELECT count(*) FROM mcp_servers")
                .fetch_one(c)
                .await?
        }
        Counted::CertificateAuthorities => {
            sql::query_scalar("SELECT count(*) FROM certificate_authorities WHERE status <> 'disabled'")
                .fetch_one(c)
                .await?
        }
        // The old and the new certificate of a renewal have the same names, and count once.
        Counted::ActiveCertificates => {
            sql::query_scalar(
                "SELECT count(DISTINCT (subject, alt_names)) FROM certificates \
                 WHERE revoked_at IS NULL AND not_after > now()",
            )
            .fetch_one(c)
            .await?
        }
    };
    Ok(n)
}

/// Successful KMS operations this calendar month (UTC), in the bound workspace.
pub async fn kms_operations_this_month(c: &mut PgConnection) -> Result<i64, ApiError> {
    let n: Option<i64> = sql::query_scalar(
        "SELECT operations FROM kms_usage \
         WHERE month = date_trunc('month', now() AT TIME ZONE 'UTC')::date",
    )
    .fetch_optional(c)
    .await?;
    Ok(n.unwrap_or(0))
}

/// Count one more successful KMS operation this month, in workspace `org_id`.
pub async fn count_kms_operation(c: &mut PgConnection, org_id: Uuid) -> Result<(), ApiError> {
    sql::query(
        "INSERT INTO kms_usage (org_id, month, operations) \
         VALUES ($1, date_trunc('month', now() AT TIME ZONE 'UTC')::date, 1) \
         ON CONFLICT (org_id, month) DO UPDATE SET operations = kms_usage.operations + 1",
    )
    .bind(org_id)
    .execute(c)
    .await?;
    Ok(())
}

/// The `403 plan-limit` answer. Its detail names the plan and the limit, never request data.
pub fn over(plan: &Plan, limit: Limit, max: i64) -> ApiError {
    let (one, many) = match limit {
        Limit::Users => ("user", "users"),
        Limit::Projects => ("project", "projects"),
        Limit::EnvironmentsPerProject => ("environment in a project", "environments in a project"),
        Limit::Agents => ("agent", "agents"),
        Limit::WorkloadIdentities => ("workload identity", "workload identities"),
        Limit::ServiceAccounts => ("service account", "service accounts"),
        Limit::RelayedRequestsPerMonth => ("relayed request a month", "relayed requests a month"),
        Limit::AuditDays => ("day of audit history", "days of audit history"),
        Limit::Decoys => ("decoy secret", "decoy secrets"),
        Limit::KmsKeys => ("key", "keys"),
        Limit::KmsOperationsPerMonth => ("key operation a month", "key operations a month"),
        Limit::SsoConnections => ("single sign-on connection", "single sign-on connections"),
        Limit::RestoreDays => (
            "day of project history to restore",
            "days of project history to restore",
        ),
        Limit::ScanRepositories => ("scanned repository", "scanned repositories"),
        Limit::LinkedWorkspaces => ("linked workspace", "linked workspaces"),
        Limit::ShareLinks => ("open share link", "open share links"),
        Limit::ShareLinkDays => ("day for a share link", "days for a share link"),
        Limit::ShareLinkViews => ("view of a share link", "views of a share link"),
        Limit::InvitesPerDay => ("invite a day", "invites a day"),
        Limit::Syncs => ("sync", "syncs"),
        Limit::McpServers => ("MCP server", "MCP servers"),
        Limit::CertificateAuthorities => ("certificate authority", "certificate authorities"),
        Limit::ActiveCertificates => ("active certificate", "active certificates"),
        Limit::KmsOperationsPerUser => (
            "key operation a user a month",
            "key operations a user a month",
        ),
        Limit::RelayedRequestsPerUser => (
            "relayed request a user a month",
            "relayed requests a user a month",
        ),
        Limit::RecordingGigabytesPerUser => (
            "gigabyte of recordings a user",
            "gigabytes of recordings a user",
        ),
    };
    let noun = if max == 1 { one } else { many };
    // Users and open invites share the limit, and a licence's limit can be above its seats (the
    // 10% margin), so the users message names the room rather than a number to compare with seats.
    if limit == Limit::Users {
        return ApiError::new(
            Kind::PlanLimit,
            format!(
                "This workspace has room for {max} {noun} on the {} plan, and users and open invites both count. Remove a user or cancel an invite to make room.",
                plan.name
            ),
        );
    }
    ApiError::new(
        Kind::PlanLimit,
        format!("The {} plan includes {max} {noun}", plan.name),
    )
}

/// Refuses creating one more of `what` when the plan's limit would be passed: `403
/// plan-limit`. Unlimited answers at once without counting. Two creates in the same workspace
/// wait for each other here (a transaction-scoped advisory lock), so they cannot both take the
/// last free place. Neither can two workspaces that share their seats.
pub async fn room(c: &mut PgConnection, org_id: Uuid, what: Counted) -> Result<(), ApiError> {
    room_or_seat(c, org_id, what, None).await
}

/// [`room`] for one more user, by email. A user who already has a seat in a workspace that shares its seats with this
/// one takes no other, so they are let in even when every seat is taken.
pub async fn room_for_user(
    c: &mut PgConnection,
    org_id: Uuid,
    email: &str,
) -> Result<(), ApiError> {
    room_or_seat(c, org_id, Counted::Users, Some(email)).await
}

/// Refuses a setting above what the plan allows, or with no end where the plan names one: `403 plan-limit`. `asked` is
/// `None` for no end.
pub async fn within(
    c: &mut PgConnection,
    org_id: Uuid,
    limit: Limit,
    asked: Option<i64>,
) -> Result<(), ApiError> {
    let plan = read(c, org_id).await?;
    match plan.limits.get(limit) {
        Some(max) if asked.is_none_or(|n| n > max) => Err(over(&plan.plan, limit, max)),
        _ => Ok(()),
    }
}

async fn room_or_seat(
    c: &mut PgConnection,
    org_id: Uuid,
    what: Counted,
    email: Option<&str>,
) -> Result<(), ApiError> {
    let plan = read(&mut *c, org_id).await?;
    let limit = what.limit();
    let Some(max) = plan.limits.get(limit) else {
        return Ok(());
    };
    // Users wait on the workspace whose seats this one uses; everything else on this one.
    sql::query(
        "SELECT pg_advisory_xact_lock(hashtextextended( \
           'plan-limit:' || CASE WHEN $2 = 'users' THEN seat_pool() ELSE $1 END || ':' || $2, 0))",
    )
    .bind(org_id)
    .bind(limit.key())
    .execute(&mut *c)
    .await?;
    if used(c, what).await? < max {
        return Ok(());
    }
    if let Some(email) = email {
        let held: bool = sql::query_scalar("SELECT seat_already_held($1)")
            .bind(email)
            .fetch_one(&mut *c)
            .await?;
        if held {
            return Ok(());
        }
    }
    Err(over(&plan.plan, limit, max))
}

#[cfg(test)]
mod tests {
    #[test]
    fn seats_are_the_user_limit_up_to_the_plans() {
        use super::seat_limit;
        assert_eq!(seat_limit(Some(5), Some(10)), Some(5));
        assert_eq!(seat_limit(Some(15), Some(10)), Some(10));
        assert_eq!(seat_limit(Some(200), None), Some(200));
        assert_eq!(seat_limit(None, Some(3)), Some(3));
        assert_eq!(seat_limit(None, None), None);
    }

    #[test]
    fn a_workspaces_own_limits_replace_the_plans_named_keys_only() {
        use super::Limits;
        let mut l = Limits::from_json(r#"{"users": 10, "projects": 5, "audit_days": 90}"#);
        l.apply_overrides(r#"{"users": 250, "projects": null, "agents": -1, "audit_days": "x"}"#);
        assert_eq!(l.users, Some(250));
        assert_eq!(l.projects, None);
        assert_eq!(l.agents, None);
        assert_eq!(l.audit_days, Some(90));
    }

    use super::*;

    #[test]
    fn a_missing_or_odd_limit_is_unlimited() {
        let l = Limits::from_json(
            r#"{"projects": 3, "users": -1, "agents": 2.5, "audit_days": "7", "nope": 1}"#,
        );
        assert_eq!(l.projects, Some(3));
        assert_eq!(
            (l.users, l.agents, l.audit_days, l.workload_identities),
            (None, None, None, None)
        );
        assert_eq!(Limits::from_json("[]"), Limits::default());
        assert_eq!(Limits::from_json("not json"), Limits::default());
        assert_eq!(Limits::from_json(r#"{"agents": 0}"#).agents, Some(0));
    }

    #[test]
    fn the_refusal_names_the_plan_and_the_limit() {
        let free = Entitlements::free().plan;
        assert_eq!(
            over(&free, Limit::Projects, 2).detail.as_deref(),
            Some("The Free plan includes 2 projects")
        );
        assert_eq!(
            over(&free, Limit::Agents, 1).detail.as_deref(),
            Some("The Free plan includes 1 agent")
        );
        let users = over(&free, Limit::Users, 5);
        assert_eq!(users.kind, Kind::PlanLimit);
        // Shown as it is on the invite form, so it ends as a sentence (self-host trial 14).
        assert!(users.detail.as_deref().is_some_and(|d| d.ends_with('.')));
    }

    #[test]
    fn only_known_features_count() {
        let mut e = Entitlements::free();
        assert!(!e.has(Feature::Groups));
        e.features.push("groups".to_owned());
        assert!(e.has(Feature::Groups) && !e.has(Feature::Scim));
    }
}
