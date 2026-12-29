//! Public ids (owner decision 2026-12-07): the API names a row only by its public id, a short type prefix, an
//! underscore and 14 random characters of `[A-Za-z0-9]` (`usr_83nuRe423j3Xn4`). The uuid `id` stays the primary
//! key and every foreign key, and never leaves the server. The database makes a public id on insert
//! (`new_public_id`, migration 0056); nothing in Rust makes or changes one.
//!
//! A handler takes a public id from its path or body as a `String`, turns it into the row's uuid with
//! [`Kind::resolve`] (inside the org-bound transaction, so another org's id is a plain `404`), works with the uuid,
//! and answers with the row's `public_id` column.
//!
//! The ids that stay uuids are the cryptographic bindings: seal keys and sealed values, share links, agent tokens
//! and enrollment secrets, and the audit chain's hashed encoding (its export). Those are opaque to a client.

use std::collections::HashMap;

use sqlx_core::sql_str::AssertSqlSafe;
use uuid::Uuid;

use crate::db::sql::{self, PgConnection};
use crate::problem::ApiError;

/// How many random characters follow the prefix.
pub const RANDOM_CHARS: usize = 14;

/// The kinds of row with a public id, with their prefix and table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    Org,
    User,
    Session,
    Event,
    VerifyRun,
    Project,
    Environment,
    Secret,
    Agent,
    Grant,
    ScopeGrant,
    AccessGrant,
    ProductionAccess,
    Group,
    Invite,
    Share,
    Notification,
    Announcement,
    McpClient,
    WorkloadIdentity,
    ProjectMember,
    Binding,
    Connection,
    Sync,
    KmsKey,
    KmsGrant,
    McpServer,
    McpRule,
    McpRequest,
    Approval,
    CertificateAuthority,
    Certificate,
    HubConnection,
    HubCallApproval,
    SecretChange,
    AccessRequest,
    KubernetesCluster,
    McpAccount,
    OAuthFlow,
    Device,
    ServiceAccount,
    ServiceAccountTrust,
    ScanSource,
    ScanFinding,
    ApiKey,
    ServiceAccountGrant,
    WorkspaceExport,
}

/// The kinds the API already names by public id. Each later slice adds its kinds; the audit log translates the ids
/// of these kinds in an event's actor, target and attributes, and leaves the rest as they are until their slice.
pub const IN_API: &[Kind] = &[
    Kind::Org,
    Kind::User,
    Kind::Session,
    Kind::Event,
    Kind::VerifyRun,
    Kind::Invite,
    Kind::CertificateAuthority,
    Kind::Certificate,
];

impl Kind {
    pub const ALL: [Self; 47] = [
        Self::Org,
        Self::User,
        Self::Session,
        Self::Event,
        Self::VerifyRun,
        Self::Project,
        Self::Environment,
        Self::Secret,
        Self::Agent,
        Self::Grant,
        Self::ScopeGrant,
        Self::AccessGrant,
        Self::ProductionAccess,
        Self::Group,
        Self::Invite,
        Self::Share,
        Self::Notification,
        Self::Announcement,
        Self::McpClient,
        Self::WorkloadIdentity,
        Self::ProjectMember,
        Self::Binding,
        Self::Connection,
        Self::Sync,
        Self::KmsKey,
        Self::KmsGrant,
        Self::McpServer,
        Self::McpRule,
        Self::McpRequest,
        Self::Approval,
        Self::CertificateAuthority,
        Self::Certificate,
        Self::HubConnection,
        Self::HubCallApproval,
        Self::SecretChange,
        Self::AccessRequest,
        Self::KubernetesCluster,
        Self::McpAccount,
        Self::OAuthFlow,
        Self::Device,
        Self::ServiceAccount,
        Self::ServiceAccountTrust,
        Self::ScanSource,
        Self::ScanFinding,
        Self::ApiKey,
        Self::ServiceAccountGrant,
        Self::WorkspaceExport,
    ];

    /// The prefix before the underscore.
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Org => "org",
            Self::User => "usr",
            Self::Session => "se",
            Self::Event => "evt",
            Self::VerifyRun => "avr",
            Self::Project => "prj",
            Self::Environment => "env",
            Self::Secret => "sec",
            Self::Agent => "agt",
            Self::Grant => "grt",
            Self::ScopeGrant => "sgr",
            Self::AccessGrant => "acg",
            Self::ProductionAccess => "pra",
            Self::Group => "grp",
            Self::Invite => "inv",
            Self::Share => "shr",
            Self::Notification => "ntf",
            Self::Announcement => "ann",
            Self::McpClient => "mcl",
            Self::WorkloadIdentity => "wid",
            Self::ProjectMember => "pmb",
            Self::Binding => "bnd",
            Self::Connection => "cnx",
            Self::Sync => "syn",
            Self::KmsKey => "kms",
            Self::KmsGrant => "kgr",
            Self::McpServer => "mcs",
            Self::McpRule => "mcr",
            Self::McpRequest => "mrq",
            Self::Approval => "apv",
            Self::CertificateAuthority => "ca",
            Self::Certificate => "crt",
            Self::HubConnection => "hcn",
            Self::HubCallApproval => "hap",
            Self::SecretChange => "chg",
            Self::AccessRequest => "acr",
            Self::KubernetesCluster => "kcl",
            Self::McpAccount => "mca",
            Self::OAuthFlow => "oaf",
            Self::Device => "dev",
            Self::ServiceAccount => "svc",
            Self::ServiceAccountTrust => "sat",
            Self::ScanSource => "scs",
            Self::ScanFinding => "fnd",
            Self::ApiKey => "key",
            Self::ServiceAccountGrant => "sag",
            Self::WorkspaceExport => "wex",
        }
    }

    /// The table that holds this kind (a fixed name: safe to put in SQL text).
    pub const fn table(self) -> &'static str {
        match self {
            Self::Org => "orgs",
            Self::User => "users",
            Self::Session => "agent_sessions",
            Self::Event => "audit_events",
            Self::VerifyRun => "audit_verify_runs",
            Self::Project => "projects",
            Self::Environment => "environments",
            Self::Secret => "secrets",
            Self::Agent => "agents",
            Self::Grant => "agent_grants",
            // Merged into `agent_grants` (agent data model v2, V4); its rows keep their `sgr_` ids.
            Self::ScopeGrant => "agent_grants",
            Self::AccessGrant => "access_grants",
            Self::ProductionAccess => "production_access",
            Self::Group => "groups",
            Self::Invite => "invites",
            Self::Share => "secret_shares",
            Self::Notification => "notifications",
            Self::Announcement => "announcements",
            Self::McpClient => "mcp_clients",
            Self::WorkloadIdentity => "workload_identities",
            Self::ProjectMember => "project_members",
            Self::Binding => "gateway_binding_defs",
            Self::Connection => "integration_connections",
            Self::Sync => "integration_syncs",
            Self::KmsKey => "kms_keys",
            Self::KmsGrant => "kms_key_grants",
            Self::McpServer => "mcp_servers",
            Self::McpRule => "mcp_access_rules",
            Self::McpRequest => "mcp_requests",
            Self::Approval => "agent_approvals",
            Self::CertificateAuthority => "certificate_authorities",
            Self::Certificate => "certificates",
            Self::HubConnection => "hub_connections",
            Self::HubCallApproval => "hub_call_approvals",
            Self::SecretChange => "secret_changes",
            Self::AccessRequest => "access_requests",
            Self::KubernetesCluster => "kubernetes_clusters",
            Self::McpAccount => "mcp_server_accounts",
            Self::OAuthFlow => "integration_oauth_flows",
            Self::Device => "user_devices",
            Self::ServiceAccount => "service_accounts",
            Self::ServiceAccountTrust => "service_account_trusts",
            Self::ScanSource => "scan_sources",
            Self::ScanFinding => "scan_findings",
            Self::ApiKey => "api_keys",
            Self::ServiceAccountGrant => "service_account_grants",
            Self::WorkspaceExport => "workspace_exports",
        }
    }

    /// The kind whose shape `s` has, if any.
    pub fn of_public(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.is(s))
    }

    /// Whether `s` has this kind's shape: its prefix, `_`, then 14 characters of `[A-Za-z0-9]`.
    pub fn is(self, s: &str) -> bool {
        s.strip_prefix(self.prefix())
            .and_then(|rest| rest.strip_prefix('_'))
            .is_some_and(|tail| {
                tail.len() == RANDOM_CHARS && tail.bytes().all(|b| b.is_ascii_alphanumeric())
            })
    }

    /// The uuid of the row named by public id `s`. `404` when `s` is not this kind's shape or no row the bound org
    /// can see has it: the same answer as for a row of another org.
    pub async fn resolve(self, c: &mut PgConnection, s: &str) -> Result<Uuid, ApiError> {
        if !self.is(s) {
            return Err(ApiError::not_found());
        }
        // The table name is one of `Kind::table`'s fixed names, never input.
        let sql = AssertSqlSafe(format!(
            "SELECT id FROM {} WHERE public_id = $1",
            self.table()
        ));
        sql::query_scalar::<_, Uuid>(sql)
            .bind(s)
            .fetch_optional(c)
            .await?
            .ok_or_else(ApiError::not_found)
    }

    /// Like [`Kind::resolve`] for an optional value: `None` stays `None`.
    pub async fn resolve_opt(
        self,
        c: &mut PgConnection,
        s: Option<&str>,
    ) -> Result<Option<Uuid>, ApiError> {
        match s {
            Some(s) => self.resolve(c, s).await.map(Some),
            None => Ok(None),
        }
    }

    /// Like [`Kind::resolve`] for a value in a request body or query: `400` with `message` when there is no such row.
    pub async fn resolve_input(
        self,
        c: &mut PgConnection,
        s: &str,
        message: &str,
    ) -> Result<Uuid, ApiError> {
        match self.resolve(c, s).await {
            Err(e) if e.kind == crate::problem::Kind::NotFound => {
                Err(ApiError::validation(message.to_owned()))
            }
            other => other,
        }
    }

    /// The public ids of many rows of this kind, for a filter: `422` naming the first value that is not one.
    pub async fn resolve_all(
        self,
        c: &mut PgConnection,
        values: &[String],
        what: &str,
    ) -> Result<Vec<Uuid>, ApiError> {
        let mut out = Vec::with_capacity(values.len());
        for v in values {
            match self.resolve(c, v).await {
                Ok(id) => out.push(id),
                Err(e) if e.kind == crate::problem::Kind::NotFound => {
                    return Err(ApiError::validation(format!("{what}: unknown id {v:?}")));
                }
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }

    /// The public id of the row with uuid `id`, live or deleted. `None` when the bound org cannot see it.
    pub async fn of(self, c: &mut PgConnection, id: Uuid) -> Result<Option<String>, ApiError> {
        Ok(lookup(c, &[id], &[self]).await?.remove(&id))
    }
}

impl Kind {
    /// The kind an audit reference type names (`user` in `user:<id>`), when it names one.
    pub fn of_ref_type(t: &str) -> Option<Self> {
        Some(match t {
            "user" => Self::User,
            "org" => Self::Org,
            "agent" => Self::Agent,
            "secret" => Self::Secret,
            "grant" => Self::Grant,
            "workload" => Self::WorkloadIdentity,
            "serviceaccount" => Self::ServiceAccount,
            _ => return None,
        })
    }

    /// The kind an audit attribute names by its key (`session_id`), when it names one.
    pub fn of_attr(key: &str) -> Option<Self> {
        Some(match key {
            "member_id" | "user_id" => Self::User,
            "org_id" => Self::Org,
            "session_id" => Self::Session,
            "trust_id" | "via_trust_id" => Self::ServiceAccountTrust,
            "api_key_id" | "new_api_key_id" | "via_key_id" => Self::ApiKey,
            "invite_id" => Self::Invite,
            "agent_id" => Self::Agent,
            "secret_id" => Self::Secret,
            "grant_id" => Self::Grant,
            "group_id" => Self::Group,
            "project_id" => Self::Project,
            "environment_id" => Self::Environment,
            "share_id" => Self::Share,
            "cluster_id" => Self::KubernetesCluster,
            "scan_source_id" => Self::ScanSource,
            "finding_id" => Self::ScanFinding,
            "export_id" => Self::WorkspaceExport,
            "ca_id" | "parent_id" => Self::CertificateAuthority,
            "certificate_id" => Self::Certificate,
            _ => return None,
        })
    }

    /// Whether the API names this kind by public id yet ([`IN_API`]).
    pub fn in_api(self) -> bool {
        IN_API.contains(&self)
    }
}

/// A uuid that sealing binds a value to, as the browser gets it (owner choice, 2026-12-08: the crypto stays bound to
/// internal ids, which travel only as opaque sealing data): its 16 bytes in base64url without padding. Fields that
/// carry one end in `_ref`; the edge layer neither reads nor changes them.
pub fn to_ref(id: Uuid) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(id.as_bytes())
}

/// The uuid in a `_ref` value ([`to_ref`]).
pub fn from_ref(s: &str) -> Option<Uuid> {
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .ok()?;
    Uuid::from_slice(&bytes).ok()
}

/// The public ids of `ids`, live rows of the `kinds` tables first, then rows of the bound org kept in
/// `deleted_rows`. A uuid the bound org cannot see is not in the map.
pub async fn lookup(
    c: &mut PgConnection,
    ids: &[Uuid],
    kinds: &[Kind],
) -> Result<HashMap<Uuid, String>, ApiError> {
    let mut out = HashMap::new();
    if ids.is_empty() || kinds.is_empty() {
        return Ok(out);
    }
    let mut parts: Vec<String> = kinds
        .iter()
        .map(|k| format!("SELECT id, public_id FROM {} WHERE id = ANY($1)", k.table()))
        .collect();
    parts.push("SELECT id, public_id FROM deleted_public_ids($1)".to_owned());
    // Fixed table names only (`Kind::table`); the ids are a bound parameter.
    let sql = AssertSqlSafe(parts.join(" UNION ALL "));
    let rows: Vec<(Uuid, String)> = sql::query_as(sql).bind(ids).fetch_all(c).await?;
    for (id, public) in rows {
        // A deleted row's id only counts when its prefix is one of the kinds asked for.
        let wanted = kinds.iter().any(|k| k.is(&public));
        if wanted {
            out.entry(id).or_insert(public);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shape() {
        assert!(Kind::User.is("usr_83nuRe423j3Xn4"));
        assert!(Kind::Session.is("se_93Ab49c4239Zq1"));
        assert!(!Kind::User.is("usr_83nuRe423j3Xn"), "13 characters");
        assert!(!Kind::User.is("usr_83nuRe423j3Xn45"), "15 characters");
        assert!(!Kind::User.is("org_83nuRe423j3Xn4"), "another kind");
        assert!(!Kind::User.is("usr-83nuRe423j3Xn4"));
        assert!(!Kind::User.is("usr_83nuRe423j3X-4"));
        assert!(
            !Kind::Session.is("sec_83nuRe423j3Xn4"),
            "se is not a prefix of sec"
        );
        assert!(!Kind::User.is("0198c0de-0000-7000-8000-000000000001"));
    }

    #[test]
    fn prefixes_are_distinct_and_unambiguous() {
        for a in Kind::ALL {
            for b in Kind::ALL {
                if a != b {
                    assert_ne!(a.prefix(), b.prefix());
                    // Scope grants live in `agent_grants` since agent data model v2, V4, and keep their prefix.
                    let merged =
                        [a, b].contains(&Kind::Grant) && [a, b].contains(&Kind::ScopeGrant);
                    if !merged {
                        assert_ne!(a.table(), b.table());
                    }
                }
            }
        }
    }

    /// The prefixes in migrations 0056 and 0057 are these, and 0057 registers every kind's table.
    #[test]
    fn migration_uses_the_same_prefixes() {
        let first = include_str!("../migrations/0056_public_ids.sql");
        let registry = include_str!("../migrations/0057_public_id_registry.sql");
        // Tables made later give themselves a public id and register it in their own migration.
        let later = [
            include_str!("../migrations/0065_integrations.sql"),
            include_str!("../migrations/0073_kms_keys.sql"),
            include_str!("../migrations/0074_mcp_servers.sql"),
            include_str!("../migrations/0077_certificates.sql"),
            include_str!("../migrations/0117_agent_approvals.sql"),
            include_str!("../migrations/0133_hub_connections.sql"),
            include_str!("../migrations/0135_hub_call_approvals.sql"),
            include_str!("../migrations/0146_secret_changes.sql"),
            include_str!("../migrations/0152_kubernetes_clusters.sql"),
            include_str!("../migrations/0113_integration_oauth.sql"),
            include_str!("../migrations/0157_mcp_oauth.sql"),
            include_str!("../migrations/0170_user_devices.sql"),
            include_str!("../migrations/0174_service_accounts.sql"),
            include_str!("../migrations/0180_service_account_trusts.sql"),
            include_str!("../migrations/0175_secret_scanning.sql"),
            include_str!("../migrations/0176_api_keys.sql"),
            include_str!("../migrations/0182_service_account_grants.sql"),
            include_str!("../migrations/0188_workspace_exports.sql"),
            include_str!("../migrations/0198_access_requests.sql"),
        ];
        for k in Kind::ALL {
            // Scope grants were made in `agent_scope_grants` and moved into `agent_grants` (migration `agent_grants_one_table`).
            let table = if k == Kind::ScopeGrant {
                "agent_scope_grants"
            } else {
                k.table()
            };
            let own = format!("DEFAULT new_public_id('{}')", k.prefix());
            if later.iter().any(|m| {
                m.contains(&format!("CREATE TABLE {} (", table))
                    && m.contains(&own)
                    && m.contains("register_public_id()")
            }) {
                continue;
            }
            let pair = format!("('{}', '{}')", table, k.prefix());
            let column = format!(
                "ALTER TABLE {} ADD COLUMN public_id text NOT NULL DEFAULT new_public_id('{}')",
                table,
                k.prefix()
            );
            assert!(
                first.contains(&pair) || registry.contains(&column),
                "no migration gives {} its prefix",
                table
            );
            assert!(
                registry.contains(&format!("'{}'", table)),
                "0057 does not register {}",
                table
            );
        }
    }
}
