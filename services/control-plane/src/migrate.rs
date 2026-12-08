//! Schema migrations, run through the owner pool (design decision 4, A0-4): at startup by default,
//! or only by `locksmith-migrate` at deploy time when `LOCKSMITH_MIGRATE_ON_START=0`.
//!
//! The owner pool (`DATABASE_OWNER_URL`) exists only for the duration of [`run`] and is closed
//! before it returns; the request path never sees it. Migrations are embedded in the binary.
//! sqlx's migrator takes a Postgres advisory lock, so replicas starting together do not race.

use std::borrow::Cow;
use std::sync::Arc;
use std::time::Duration;

use sqlx_core::migrate::{MigrateError, Migration, MigrationType, Migrator};
use sqlx_core::sql_str::SqlSafeStr;
use sqlx_postgres::{PgConnectOptions, PgPoolOptions};

use crate::db::DbReadiness;

/// The embedded migrations, in `migrations/`. A test checks this list matches the directory.
const MIGRATIONS: &[(i64, &str, &str)] = &[
    (1, "roles", include_str!("../migrations/0001_roles.sql")),
    (
        2,
        "tenancy schema",
        include_str!("../migrations/0002_tenancy_schema.sql"),
    ),
    (
        3,
        "secret versions",
        include_str!("../migrations/0003_secret_versions.sql"),
    ),
    (
        4,
        "gateway audit",
        include_str!("../migrations/0004_gateway_audit.sql"),
    ),
    (
        5,
        "gateway audit version and caller",
        include_str!("../migrations/0005_gateway_audit_version_caller.sql"),
    ),
    (6, "agents", include_str!("../migrations/0006_agents.sql")),
    (
        7,
        "gateway audit agent id",
        include_str!("../migrations/0007_gateway_audit_agent.sql"),
    ),
    (
        8,
        "audit ledger",
        include_str!("../migrations/0008_audit_ledger.sql"),
    ),
    (
        9,
        "gateway audit read only",
        include_str!("../migrations/0009_gateway_audit_read_only.sql"),
    ),
    (
        10,
        "audit checkpoint jobs",
        include_str!("../migrations/0010_audit_checkpoint_jobs.sql"),
    ),
    (11, "users", include_str!("../migrations/0011_users.sql")),
    (12, "mcp", include_str!("../migrations/0012_mcp.sql")),
    (
        13,
        "workload_identities",
        include_str!("../migrations/0013_workload_identities.sql"),
    ),
    (
        14,
        "gateway bindings",
        include_str!("../migrations/0014_gateway_bindings.sql"),
    ),
    (
        15,
        "grant delegate",
        include_str!("../migrations/0015_grant_delegate.sql"),
    ),
    (
        16,
        "mcp upstream outcome unique",
        include_str!("../migrations/0016_mcp_upstream_outcome_unique.sql"),
    ),
    (
        17,
        "agent budget usage",
        include_str!("../migrations/0017_agent_budget_usage.sql"),
    ),
    (
        18,
        "audit stream",
        include_str!("../migrations/0018_audit_stream.sql"),
    ),
    (
        19,
        "oauth connections",
        include_str!("../migrations/0019_oauth_connections.sql"),
    ),
    (
        20,
        "notifications",
        include_str!("../migrations/0020_notifications.sql"),
    ),
    (
        21,
        "honey tokens",
        include_str!("../migrations/0021_honey_tokens.sql"),
    ),
    (
        22,
        "honey notification defaults",
        include_str!("../migrations/0022_honey_notification_defaults.sql"),
    ),
    (
        23,
        "memberships",
        include_str!("../migrations/0023_memberships.sql"),
    ),
    (
        24,
        "org member read",
        include_str!("../migrations/0024_org_member_read.sql"),
    ),
    (
        25,
        "member emails",
        include_str!("../migrations/0025_member_emails.sql"),
    ),
    (
        26,
        "agent sessions",
        include_str!("../migrations/0026_agent_sessions.sql"),
    ),
    (
        27,
        "org deleted at",
        include_str!("../migrations/0027_org_deleted_at.sql"),
    ),
    (
        28,
        "deleted rows",
        include_str!("../migrations/0028_deleted_rows.sql"),
    ),
    (
        29,
        "aws kms wrapped deks",
        include_str!("../migrations/0029_aws_kms_wrapped_deks.sql"),
    ),
    (
        30,
        "environment seal keys",
        include_str!("../migrations/0030_environment_seal_keys.sql"),
    ),
    (
        31,
        "default environments",
        include_str!("../migrations/0031_default_environments.sql"),
    ),
    (
        32,
        "production tag and default environments",
        include_str!("../migrations/0032_production_and_default_environments.sql"),
    ),
    (
        33,
        "workspace icon",
        include_str!("../migrations/0033_org_icon.sql"),
    ),
    (
        34,
        "notification agent controls",
        include_str!("../migrations/0034_notification_agent_controls.sql"),
    ),
    (
        35,
        "groups and project roles",
        include_str!("../migrations/0035_groups_and_project_roles.sql"),
    ),
    (
        36,
        "drop gateway role",
        include_str!("../migrations/0036_drop_gateway_role.sql"),
    ),
    (
        37,
        "gateway binding defs",
        include_str!("../migrations/0037_gateway_binding_defs.sql"),
    ),
    (
        38,
        "binding source",
        include_str!("../migrations/0038_binding_source.sql"),
    ),
    (
        39,
        "agent oauth codes",
        include_str!("../migrations/0039_agent_oauth_codes.sql"),
    ),
    (
        40,
        "agent profiles",
        include_str!("../migrations/0040_agent_profiles.sql"),
    ),
    (
        41,
        "agent blocks",
        include_str!("../migrations/0041_agent_blocks.sql"),
    ),
    (
        42,
        "plans and limits",
        include_str!("../migrations/0042_plans_and_limits.sql"),
    ),
    (
        43,
        "grant policies",
        include_str!("../migrations/0043_grant_policies.sql"),
    ),
    (
        44,
        "agent people",
        include_str!("../migrations/0044_agent_people.sql"),
    ),
    (
        45,
        "access grants",
        include_str!("../migrations/0045_access_grants.sql"),
    ),
    (
        46,
        "session events",
        include_str!("../migrations/0046_session_events.sql"),
    ),
    (
        47,
        "member agent blocks",
        include_str!("../migrations/0047_member_agent_blocks.sql"),
    ),
    (
        48,
        "post-quantum seal keys",
        include_str!("../migrations/0048_post_quantum_seal_keys.sql"),
    ),
    (
        49,
        "pictures",
        include_str!("../migrations/0049_pictures.sql"),
    ),
    (
        50,
        "reseal x25519 data keys",
        include_str!("../migrations/0050_reseal_x25519_deks.sql"),
    ),
    (
        51,
        "secret shares",
        include_str!("../migrations/0051_secret_shares.sql"),
    ),
    (
        52,
        "hybrid audit checkpoints",
        include_str!("../migrations/0052_hybrid_audit_checkpoints.sql"),
    ),
    (
        53,
        "secret shares per project",
        include_str!("../migrations/0053_secret_shares_per_project.sql"),
    ),
    (
        54,
        "announcements",
        include_str!("../migrations/0054_announcements.sql"),
    ),
    (
        55,
        "scope grants",
        include_str!("../migrations/0055_scope_grants.sql"),
    ),
    (
        56,
        "public ids",
        include_str!("../migrations/0056_public_ids.sql"),
    ),
    (
        57,
        "public id registry",
        include_str!("../migrations/0057_public_id_registry.sql"),
    ),
    (
        58,
        "install admission",
        include_str!("../migrations/0058_install_admission.sql"),
    ),
];

/// The migrator over the embedded migrations.
pub fn migrator() -> Migrator {
    Migrator::with_migrations(
        MIGRATIONS
            .iter()
            .map(|&(version, description, sql)| {
                Migration::new(
                    version,
                    Cow::Borrowed(description),
                    MigrationType::Simple,
                    sql.into_sql_str(),
                    false,
                )
            })
            .collect(),
    )
}

/// Apply every pending migration as the owner role, then close the owner pool.
pub async fn run(owner: PgConnectOptions) -> Result<(), MigrateError> {
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(10))
        .connect_with(owner)
        .await?;
    let result = migrator().run(&pool).await;
    pool.close().await;
    result
}

/// Why [`run_and_set_app_password`] failed. Holds no connection detail and no password.
#[derive(Debug)]
pub enum AppPasswordError {
    Migrate(MigrateError),
    /// The password is not URL-safe base64 text (it is inlined in `ALTER ROLE`, which takes no parameters).
    BadPassword,
    /// The owner URL's role may not change `locksmith_app` (it needs `CREATEROLE`, as the database's bootstrap user has).
    Alter(sqlx_core::Error),
}

impl std::fmt::Display for AppPasswordError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Migrate(e) => write!(f, "migrations failed: {e}"),
            Self::BadPassword => f.write_str("the app role password is not URL-safe base64"),
            Self::Alter(_) => f.write_str(
                "could not set the locksmith_app password: the owner URL's role needs CREATEROLE (use the database's bootstrap user)",
            ),
        }
    }
}

/// A self-hosted install (self-host-docker.md S6): apply the migrations, then give `locksmith_app` the install's
/// own password, so the request role never keeps migration 0001's development password. The password is checked to
/// be URL-safe base64 (as `locksmith serve` makes it) before it is inlined.
pub async fn run_and_set_app_password(
    owner: PgConnectOptions,
    password: &secrecy::SecretString,
) -> Result<(), AppPasswordError> {
    use secrecy::ExposeSecret as _;
    let pw = password.expose_secret();
    if pw.len() < 32
        || !pw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(AppPasswordError::BadPassword);
    }
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(10))
        // The ALTER ROLE text holds the password: no statement of this pool is ever logged.
        .connect_with(sqlx_core::connection::ConnectOptions::disable_statement_logging(owner))
        .await
        .map_err(|e| AppPasswordError::Migrate(MigrateError::from(e)))?;
    let result = async {
        migrator()
            .run(&pool)
            .await
            .map_err(AppPasswordError::Migrate)?;
        let alter = sqlx_core::sql_str::AssertSqlSafe(format!(
            "ALTER ROLE locksmith_app WITH PASSWORD '{pw}'"
        ));
        sqlx_core::query::query(alter)
            .execute(&pool)
            .await
            .map_err(AppPasswordError::Alter)?;
        Ok(())
    }
    .await;
    pool.close().await;
    result
}

/// Retry [`run`] with backoff (1 s doubling to 30 s) until it succeeds, then mark `readiness`
/// migrated. Errors are logged without connection details.
pub async fn run_until_done(owner: PgConnectOptions, readiness: Arc<DbReadiness>) {
    let mut delay = Duration::from_secs(1);
    loop {
        match run(owner.clone()).await {
            Ok(()) => {
                readiness.set_migrated();
                tracing::info!("database migrations applied; owner pool closed");
                return;
            }
            Err(e) => {
                tracing::warn!(error = %e, retry_in_s = delay.as_secs(), "database migrations failed");
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(30));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_migrations_match_the_directory() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
        let mut on_disk: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".sql"))
            .collect();
        on_disk.sort();
        assert_eq!(
            on_disk.len(),
            MIGRATIONS.len(),
            "embed every migration file"
        );
        for (name, &(version, _, sql)) in on_disk.iter().zip(MIGRATIONS) {
            assert!(name.starts_with(&format!("{version:04}_")), "{name}");
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("migrations")
                .join(name);
            assert_eq!(std::fs::read_to_string(path).unwrap(), sql, "{name}");
        }
    }

    /// No plaintext column anywhere. Only `secret_versions` (S2, decision 6) and the sealed tables named below may
    /// hold ciphertext, and only as `ciphertext` / `wrapped_dek` bytea.
    #[test]
    fn no_value_column_anywhere() {
        for &(version, _, sql) in MIGRATIONS {
            let code: String = sql
                .lines()
                .filter(|l| !l.trim_start().starts_with("--"))
                .collect::<Vec<_>>()
                .join("\n")
                .to_lowercase();
            for banned in ["value ", "plaintext"] {
                assert!(!code.contains(banned), "migration defines `{banned}`");
            }
            // 19: C1 `oauth_token_material`, sealed OAuth token sets (gateway role only).
            // 51: `secret_shares`, values sealed to a link key only the link holds.
            if !matches!(version, 3 | 19 | 51) {
                assert!(!code.contains("ciphertext"), "migration {version}");
            }
        }
    }
}
