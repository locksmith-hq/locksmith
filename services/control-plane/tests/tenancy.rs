//! Tasks 2.1-2.4: schema, roles and tenant isolation on a throwaway `postgres:18` container
//! (testcontainers; needs a Docker daemon). Each test starts its own container.

mod common;

use common::{Pg, sqlstate};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use ls_control_plane::app::{self, AppState};
use ls_control_plane::db::sql::PgConnection;
use ls_control_plane::db::{Database, DbReadiness, PoolSettings, sql};
use ls_control_plane::migrate;
use ls_control_plane::readiness::Readiness;
use ls_pg_test::OWNER_PASSWORD;
use sqlx_core::connection::Connection;
use tower::ServiceExt;
use uuid::Uuid;

#[path = "tenancy/indexes.rs"]
mod indexes;
#[path = "tenancy/versions.rs"]
mod versions;

/// Design decision 7: generate a v7 id, bind it as the org, and insert through RLS.
async fn create_org(db: &Database, name: &str) -> Uuid {
    let id = Uuid::now_v7();
    let name = name.to_owned();
    db.with_org(id, move |c| {
        Box::pin(async move {
            sql::query("INSERT INTO orgs (id, name) VALUES ($1, $2)")
                .bind(id)
                .bind(name)
                .execute(c)
                .await
                .map(|_| ())
        })
    })
    .await
    .expect("create org");
    id
}

async fn create_project(db: &Database, org: Uuid, name: &str) -> Uuid {
    let name = name.to_owned();
    db.with_org(org, move |c| {
        Box::pin(async move {
            sql::query_scalar::<_, Uuid>(
                "INSERT INTO projects (org_id, name) VALUES ($1, $2) RETURNING id",
            )
            .bind(org)
            .bind(name)
            .fetch_one(c)
            .await
        })
    })
    .await
    .expect("create project")
}

async fn create_env(db: &Database, org: Uuid, project: Uuid, name: &str) -> sql::Result<Uuid> {
    let name = name.to_owned();
    db.with_org(org, move |c| {
        Box::pin(async move {
            sql::query_scalar::<_, Uuid>(
                "INSERT INTO environments (org_id, project_id, name) VALUES ($1, $2, $3) RETURNING id",
            )
            .bind(org)
            .bind(project)
            .bind(name)
            .fetch_one(c)
            .await
        })
    })
    .await
}

/// The number of migration files in `migrations/`.
/// The version of every migration file (`0042_name.sql` is 42), in order. Numbers are handed out per pull
/// request, so the list may skip some.
fn migration_versions() -> Vec<i64> {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/migrations");
    let mut versions: Vec<i64> = std::fs::read_dir(dir)
        .expect("read migrations folder")
        .filter_map(|e| {
            let name = e.ok()?.file_name().to_string_lossy().into_owned();
            name.strip_suffix(".sql")?.split('_').next()?.parse().ok()
        })
        .collect();
    versions.sort_unstable();
    versions
}

/// Scenario: fresh database, then restart (applies nothing). Tables are owned by
/// locksmith_owner with FORCE RLS, and there is no value column anywhere.
#[tokio::test]
async fn migrations_apply_once_and_restart_as_owner_applies_nothing() {
    let pg = Pg::migrated().await;
    let mut admin = pg.admin().await;
    let applied: Vec<i64> =
        sql::query_scalar("SELECT version FROM _sqlx_migrations WHERE success ORDER BY version")
            .fetch_all(&mut admin)
            .await
            .unwrap();
    // Every migration file is applied, in order. Counted from the folder, so two PRs that each add a migration
    // don't break main when both merge.
    assert_eq!(applied, migration_versions());

    // Restart: once the roles exist, locksmith_owner itself can run the (no-op) migrations.
    migrate::run(pg.options("locksmith_owner", OWNER_PASSWORD))
        .await
        .expect("restart applies nothing");
    let count: i64 = sql::query_scalar("SELECT count(*) FROM _sqlx_migrations")
        .fetch_one(&mut admin)
        .await
        .unwrap();
    assert_eq!(count, applied.len() as i64);

    let tables: Vec<(String, String, bool, bool)> = sql::query_as(
        "SELECT c.relname::text, pg_get_userbyid(c.relowner)::text, c.relrowsecurity, c.relforcerowsecurity
         FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname = 'public' AND c.relkind = 'r' AND c.relname <> '_sqlx_migrations'
         ORDER BY 1",
    )
    .fetch_all(&mut admin)
    .await
    .unwrap();
    let names: Vec<&str> = tables.iter().map(|t| t.0.as_str()).collect();
    assert_eq!(
        names,
        [
            "access_grants",
            "access_request_items",
            "access_requests",
            "account_events",
            "account_heads",
            "agent_approvals",
            "agent_budget_usage",
            "agent_credentials",
            "agent_grants",
            "agent_oauth_codes",
            "agent_profiles",
            "agent_sessions",
            "agents",
            "announcements",
            "api_key_projects",
            "api_keys",
            "audit_checkpoint_jobs",
            "audit_checkpoints",
            "audit_events",
            "audit_heads",
            "audit_stream_cursor",
            "audit_stream_destinations",
            "audit_verify_runs",
            "authenticators",
            "certificate_authorities",
            "certificate_issuances",
            "certificates",
            "changed_rows",
            "default_environments",
            "deleted_rows",
            "email_codes",
            "environment_seal_keys",
            "environments",
            "erasure_rules",
            "gateway_audit",
            "gateway_binding_defs",
            "gateway_bindings",
            "group_members",
            "groups",
            "hub_access_limits",
            "hub_call_approvals",
            "hub_connection_codes",
            "hub_connection_places",
            "hub_connection_tokens",
            "hub_connections",
            "identity_token_uses",
            "integration_checks",
            "integration_connection_projects",
            "integration_connections",
            "integration_credentials",
            "integration_oauth_flows",
            "integration_sync_jobs",
            "integration_syncs",
            "invites",
            "kms_key_grants",
            "kms_key_versions",
            "kms_keys",
            "kms_usage",
            "kubernetes_cluster_keys",
            "kubernetes_clusters",
            "mcp_access_rules",
            "mcp_account_agents",
            "mcp_change_exceptions",
            "mcp_clients",
            "mcp_oauth_clients",
            "mcp_registry_servers",
            "mcp_request_askers",
            "mcp_requests",
            "mcp_server_accounts",
            "mcp_server_check_jobs",
            "mcp_server_checks",
            "mcp_server_tools",
            "mcp_servers",
            "mcp_tool_settings",
            "member_roles",
            "memberships",
            "notification_cursors",
            "notification_deliveries",
            "notification_rules",
            "notifications",
            "oauth_connection_grants",
            "oauth_connections",
            "oauth_flows",
            "oauth_providers",
            "oauth_token_material",
            "org_plans",
            "orgs",
            "password_resets",
            "plans",
            "platform_access",
            "platform_agents",
            "policy_settings",
            "production_access",
            "project_members",
            "projects",
            "proven_sign_ins",
            "public_ids",
            "purged_ids",
            "scan_findings",
            "scan_settings",
            "scan_sources",
            "secret_changes",
            "secret_marks",
            "secret_shares",
            "secret_versions",
            "secrets",
            "service_account_grants",
            "service_account_projects",
            "service_account_trusts",
            "service_accounts",
            "setup_progress",
            "sign_in_passes",
            "user_devices",
            "user_identities",
            "user_sign_ins",
            "users",
            "version_restores",
            "workload_identities",
            "workspace_exports",
            "workspace_holds"
        ]
    );
    for (name, owner, rls, force) in tables.iter().cloned() {
        assert_eq!(owner, "locksmith_owner", "{name}");
        assert!(rls && force, "{name} must FORCE ROW LEVEL SECURITY");
    }
    let policies: i64 = sql::query_scalar(
        "SELECT count(*) FROM pg_policies WHERE schemaname = 'public' AND policyname = 'tenant_isolation'",
    )
    .fetch_one(&mut admin)
    .await
    .unwrap();
    assert_eq!(policies, 112);

    let value_like: Vec<String> = sql::query_scalar(
        "SELECT table_name || '.' || column_name FROM information_schema.columns
         WHERE table_schema = 'public'
           AND (column_name ILIKE '%value%' OR column_name ILIKE '%cipher%' OR column_name ILIKE '%plain%')
         ORDER BY 1",
    )
    .fetch_all(&mut admin)
    .await
    .unwrap();
    // Only envelope ciphertext is allowed (S2 decision 6; C1 `oauth_token_material`, sealed token
    // sets readable by the gateway role alone; share links, sealed to a key only the link holds; a connection's
    // typed-in token, sealed in the browser to an environment's key; a new value that waits for approval, sealed in the
    // browser); never a plaintext column.
    assert_eq!(
        value_like,
        [
            "integration_credentials.ciphertext",
            "oauth_token_material.ciphertext",
            "secret_changes.ciphertext",
            "secret_shares.ciphertext",
            "secret_versions.ciphertext"
        ],
        "value-like columns: {value_like:?}"
    );
    let version_cols: Vec<(String, String)> = sql::query_as(
        "SELECT column_name::text, data_type::text FROM information_schema.columns
         WHERE table_schema = 'public' AND table_name = 'secret_versions' ORDER BY ordinal_position",
    )
    .fetch_all(&mut admin)
    .await
    .unwrap();
    let version_cols: Vec<(&str, &str)> = version_cols
        .iter()
        .map(|(c, t)| (c.as_str(), t.as_str()))
        .collect();
    assert_eq!(
        version_cols,
        [
            ("org_id", "uuid"),
            ("secret_id", "uuid"),
            ("version", "integer"),
            ("ciphertext", "bytea"),
            ("wrapped_dek", "bytea"),
            ("key_id", "text"),
            ("created_at", "timestamp with time zone"),
            // The client's own name for the write, never the value.
            ("client_ref", "text"),
        ]
    );

    let server: String = sql::query_scalar("SHOW server_version")
        .fetch_one(&mut admin)
        .await
        .unwrap();
    assert!(
        server.starts_with("18."),
        "expected Postgres 18, got {server}"
    );
    admin.close().await.unwrap();
}

/// Architecture review B3 (AR-3): the gateway has no database role. 0019 created
/// `locksmith_gateway`; 0036 takes its privileges back and drops it, so no login but the app and
/// owner roles can reach the OAuth token tables.
#[tokio::test]
async fn the_gateway_has_no_database_role() {
    let pg = Pg::migrated().await;
    let mut admin = pg.admin().await;
    let roles: i64 =
        sql::query_scalar("SELECT count(*) FROM pg_roles WHERE rolname = 'locksmith_gateway'")
            .fetch_one(&mut admin)
            .await
            .unwrap();
    assert_eq!(roles, 0, "locksmith_gateway must not exist");
}

/// Scenario: the app role cannot bypass isolation.
#[tokio::test]
async fn app_role_is_not_superuser_not_bypassrls_and_owns_nothing() {
    let pg = Pg::migrated().await;
    let mut admin = pg.admin().await;
    let (sup, bypass, createrole, createdb): (bool, bool, bool, bool) = sql::query_as(
        "SELECT rolsuper, rolbypassrls, rolcreaterole, rolcreatedb FROM pg_roles WHERE rolname = 'locksmith_app'",
    )
    .fetch_one(&mut admin)
    .await
    .unwrap();
    assert!(!sup, "locksmith_app must not be superuser");
    assert!(!bypass, "locksmith_app must not have BYPASSRLS");
    assert!(!createrole && !createdb);

    let owned: Vec<String> = sql::query_scalar(
        "SELECT relname::text FROM pg_class WHERE relowner = 'locksmith_app'::regrole
         UNION ALL SELECT nspname::text FROM pg_namespace WHERE nspowner = 'locksmith_app'::regrole
         UNION ALL SELECT proname::text FROM pg_proc WHERE proowner = 'locksmith_app'::regrole",
    )
    .fetch_all(&mut admin)
    .await
    .unwrap();
    assert!(owned.is_empty(), "locksmith_app owns {owned:?}");

    // Not a member of any role that could lend it ownership or bypass.
    let member_of: i64 = sql::query_scalar(
        "SELECT count(*) FROM pg_auth_members WHERE member = 'locksmith_app'::regrole",
    )
    .fetch_one(&mut admin)
    .await
    .unwrap();
    assert_eq!(member_of, 0);
    admin.close().await.unwrap();

    // The request pool really logs in as locksmith_app.
    let db = pg.app_db(PoolSettings {
        max_connections: 1,
        ..PoolSettings::default()
    });
    let who: String = db
        .without_org(|c| {
            Box::pin(async move {
                sql::query_scalar("SELECT current_user::text")
                    .fetch_one(c)
                    .await
            })
        })
        .await
        .unwrap();
    assert_eq!(who, "locksmith_app");
    db.close().await;
}

/// Migration 0200: a company's directory may name a group with up to 256 characters.
#[tokio::test]
async fn a_group_name_takes_256_characters_and_no_more() {
    let pg = Pg::migrated().await;
    let mut admin = pg.admin().await;
    for (name, fits) in [
        ("é".repeat(256), true),
        ("a".repeat(257), false),
        ("  ".into(), false),
    ] {
        let mut tx = admin.begin().await.unwrap();
        let org: Uuid = sql::query_scalar("INSERT INTO orgs (name) VALUES ('Acme') RETURNING id")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        let made = sql::query("INSERT INTO groups (org_id, name) VALUES ($1, $2)")
            .bind(org)
            .bind(&name)
            .execute(&mut *tx)
            .await;
        assert_eq!(made.is_ok(), fits, "{} characters", name.chars().count());
        tx.rollback().await.unwrap();
    }
    admin.close().await.unwrap();
}

/// Scenarios: cross-org read and cross-org list return nothing; cross-org writes touch nothing.
#[tokio::test]
async fn cross_org_read_and_list_return_nothing() {
    let pg = Pg::migrated().await;
    let db = pg.app_db(PoolSettings {
        max_connections: 4,
        ..PoolSettings::default()
    });
    let a = create_org(&db, "org-a").await;
    let b = create_org(&db, "org-b").await;
    let pa = create_project(&db, a, "shared-name").await;
    let pb = create_project(&db, b, "shared-name").await;
    create_env(&db, b, pb, "dev").await.unwrap();

    let (by_id, listed, orgs, envs, updated, deleted) = db
        .with_org(a, move |c| {
            Box::pin(async move {
                let by_id: Option<Uuid> =
                    sql::query_scalar("SELECT id FROM projects WHERE id = $1")
                        .bind(pb)
                        .fetch_optional(&mut *c)
                        .await?;
                let listed: Vec<Uuid> = sql::query_scalar("SELECT id FROM projects ORDER BY id")
                    .fetch_all(&mut *c)
                    .await?;
                let orgs: Vec<Uuid> = sql::query_scalar("SELECT id FROM orgs")
                    .fetch_all(&mut *c)
                    .await?;
                let envs: i64 = sql::query_scalar("SELECT count(*) FROM environments")
                    .fetch_one(&mut *c)
                    .await?;
                let updated = sql::query("UPDATE projects SET name = 'stolen' WHERE id = $1")
                    .bind(pb)
                    .execute(&mut *c)
                    .await?
                    .rows_affected();
                let deleted = sql::query("DELETE FROM projects WHERE id = $1")
                    .bind(pb)
                    .execute(&mut *c)
                    .await?
                    .rows_affected();
                Ok::<_, sql::Error>((by_id, listed, orgs, envs, updated, deleted))
            })
        })
        .await
        .unwrap();
    assert_eq!(by_id, None, "org A read org B's project");
    assert_eq!(listed, [pa], "org A's list must hold only its own project");
    assert_eq!(orgs, [a]);
    assert_eq!(envs, 0);
    assert_eq!((updated, deleted), (0, 0));

    // Org B's data is intact.
    let b_name: String = db
        .with_org(b, move |c| {
            Box::pin(async move {
                sql::query_scalar("SELECT name FROM projects WHERE id = $1")
                    .bind(pb)
                    .fetch_one(c)
                    .await
            })
        })
        .await
        .unwrap();
    assert_eq!(b_name, "shared-name");

    // A child under another org's parent fails the composite FK; a row carrying another org's
    // id fails RLS.
    let err = create_env(&db, a, pb, "planted")
        .await
        .expect_err("org A attached a row to org B's project");
    assert_eq!(sqlstate(&err).as_deref(), Some("23503"), "{err}");
    let err = db
        .with_org(a, move |c| {
            Box::pin(async move {
                sql::query("INSERT INTO projects (org_id, name) VALUES ($1, 'planted')")
                    .bind(b)
                    .execute(c)
                    .await
            })
        })
        .await
        .expect_err("insert with another org's org_id");
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"));
    db.close().await;
}

/// Scenario: a child cannot point at another org's parent (composite FK on org_id), even
/// though foreign-key checks ignore RLS.
#[tokio::test]
async fn cross_org_parent_fk_fails() {
    let pg = Pg::migrated().await;
    let db = pg.app_db(PoolSettings {
        max_connections: 2,
        ..PoolSettings::default()
    });
    let a = create_org(&db, "org-a").await;
    let b = create_org(&db, "org-b").await;
    let pa = create_project(&db, a, "a-proj").await;
    let pb = create_project(&db, b, "b-proj").await;
    let ea = create_env(&db, a, pa, "dev").await.unwrap();
    let eb = create_env(&db, b, pb, "dev").await.unwrap();

    // Environment in org A under org B's project, reusing a name B already has there: the FK
    // fails (not a duplicate key, which would reveal that B has that name).
    let err = create_env(&db, a, pb, "dev")
        .await
        .expect_err("env under another org's project");
    assert_eq!(sqlstate(&err).as_deref(), Some("23503"), "{err}");

    // Secret in org A pointing at org B's environment, or at an environment of another project.
    let pa2 = create_project(&db, a, "a-proj-2").await;
    for (project, env) in [(pa, eb), (pb, eb), (pa2, ea)] {
        let err = db
            .with_org(a, move |c| {
                Box::pin(async move {
                    sql::query(
                        "INSERT INTO secrets (org_id, project_id, environment_id, name)
                         VALUES ($1, $2, $3, 'STRIPE_KEY')",
                    )
                    .bind(a)
                    .bind(project)
                    .bind(env)
                    .execute(c)
                    .await
                })
            })
            .await
            .expect_err("secret under a foreign parent");
        assert_eq!(sqlstate(&err).as_deref(), Some("23503"), "{err}");
    }

    // The valid tree works, and names are unique per parent.
    let ok = db
        .with_org(a, move |c| {
            Box::pin(async move {
                sql::query(
                    "INSERT INTO secrets (org_id, project_id, environment_id, name)
                     VALUES ($1, $2, $3, 'STRIPE_KEY')",
                )
                .bind(a)
                .bind(pa)
                .bind(ea)
                .execute(c)
                .await
            })
        })
        .await
        .unwrap();
    assert_eq!(ok.rows_affected(), 1);
    let dup = create_env(&db, a, pa, "dev")
        .await
        .expect_err("duplicate env name");
    assert_eq!(sqlstate(&dup).as_deref(), Some("23505"));
    db.close().await;
}

/// Scenario: pooled-connection reuse (pool size 1) sees no org.
#[tokio::test]
async fn pooled_connection_reuse_with_pool_size_1_sees_no_org() {
    let pg = Pg::migrated().await;
    let db = pg.app_db(PoolSettings {
        max_connections: 1,
        ..PoolSettings::default()
    });
    let a = create_org(&db, "org-a").await;
    let pid_1: i32 = db
        .with_org(a, move |c| {
            Box::pin(async move {
                sql::query("INSERT INTO projects (org_id, name) VALUES ($1, 'p')")
                    .bind(a)
                    .execute(&mut *c)
                    .await?;
                let seen: i64 = sql::query_scalar("SELECT count(*) FROM projects")
                    .fetch_one(&mut *c)
                    .await?;
                assert_eq!(seen, 1);
                sql::query_scalar("SELECT pg_backend_pid()")
                    .fetch_one(&mut *c)
                    .await
            })
        })
        .await
        .unwrap();

    let (pid_2, setting, visible, insert_err) = db
        .without_org(move |c| {
            Box::pin(async move {
                let pid: i32 = sql::query_scalar("SELECT pg_backend_pid()")
                    .fetch_one(&mut *c)
                    .await?;
                let setting: Option<String> =
                    sql::query_scalar("SELECT current_setting('app.org_id', true)")
                        .fetch_one(&mut *c)
                        .await?;
                let visible: i64 = sql::query_scalar(
                    "SELECT (SELECT count(*) FROM orgs) + (SELECT count(*) FROM projects)
                          + (SELECT count(*) FROM environments) + (SELECT count(*) FROM secrets)",
                )
                .fetch_one(&mut *c)
                .await?;
                // Savepoint so the failed insert does not abort the transaction.
                sql::query("SAVEPOINT s").execute(&mut *c).await?;
                let insert_err = sql::query("INSERT INTO projects (org_id, name) VALUES ($1, 'x')")
                    .bind(a)
                    .execute(&mut *c)
                    .await
                    .err()
                    .and_then(|e| sqlstate(&e));
                sql::query("ROLLBACK TO SAVEPOINT s")
                    .execute(&mut *c)
                    .await?;
                Ok::<_, sql::Error>((pid, setting, visible, insert_err))
            })
        })
        .await
        .unwrap();
    assert_eq!(pid_1, pid_2, "a pool of one must reuse the connection");
    assert_eq!(setting.as_deref().unwrap_or(""), "", "org context leaked");
    assert_eq!(visible, 0, "tenant rows visible without an org");
    assert_eq!(insert_err.as_deref(), Some("42501"));
    db.close().await;
}

/// A closure error rolls the whole transaction back.
#[tokio::test]
async fn closure_error_rolls_back() {
    let pg = Pg::migrated().await;
    let db = pg.app_db(PoolSettings {
        max_connections: 1,
        ..PoolSettings::default()
    });
    let a = create_org(&db, "org-a").await;
    let err = db
        .with_org(a, move |c| {
            Box::pin(async move {
                sql::query("INSERT INTO projects (org_id, name) VALUES ($1, 'rolled-back')")
                    .bind(a)
                    .execute(&mut *c)
                    .await?;
                Err::<(), _>(sql::Error::RowNotFound)
            })
        })
        .await;
    assert!(matches!(err, Err(sql::Error::RowNotFound)));
    let n: i64 = db
        .with_org(a, |c| {
            Box::pin(async move {
                sql::query_scalar("SELECT count(*) FROM projects")
                    .fetch_one(c)
                    .await
            })
        })
        .await
        .unwrap();
    assert_eq!(n, 0);
    db.close().await;
}

async fn readyz(state: &AppState) -> StatusCode {
    app::build(state.clone())
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
        .status()
}

async fn wait_for(cond: impl Fn() -> bool, within: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + within;
    while tokio::time::Instant::now() < deadline {
        if cond() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    cond()
}

/// `/readyz` is 503 until migrated, 200 after, and 503 within 5 s of Postgres stopping.
#[tokio::test]
async fn readyz_follows_migrations_and_database() {
    let pg = Pg::start().await;
    let readiness = Arc::new(DbReadiness::new());
    let db = pg.app_db(PoolSettings {
        max_connections: 2,
        ..PoolSettings::default()
    });
    let probe =
        db.spawn_readiness_probe(readiness.clone(), Duration::from_millis(200), false, true);
    let state = AppState::new(false, readiness.clone(), db.clone());

    // Not migrated: the app role does not even exist yet.
    assert_eq!(readyz(&state).await, StatusCode::SERVICE_UNAVAILABLE);

    migrate::run_until_done(pg.bootstrap(), readiness.clone())
        .await
        .expect("migrations apply");
    let r = readiness.clone();
    assert!(wait_for(move || r.is_ready(), Duration::from_secs(10)).await);
    assert_eq!(readyz(&state).await, StatusCode::OK);

    pg.container
        .as_ref()
        .expect("Pg::start owns its container")
        .stop()
        .await
        .unwrap();
    let r = readiness.clone();
    assert!(
        wait_for(move || !r.is_ready(), Duration::from_secs(5)).await,
        "readiness must drop within 5 s of Postgres stopping"
    );
    assert_eq!(readyz(&state).await, StatusCode::SERVICE_UNAVAILABLE);
    probe.abort();
}

/// With an on-demand database (`LOCKSMITH_DB_ON_DEMAND=1`), `/readyz` still turns ready after migrations with no
/// request at all: a probe that runs at start goes on until it has reached the database once, and only then waits for
/// requests.
#[tokio::test]
async fn an_on_demand_probe_turns_ready_without_a_request() {
    let pg = Pg::start().await;
    let readiness = Arc::new(DbReadiness::new());
    let db = pg.app_db(PoolSettings {
        max_connections: 2,
        ..PoolSettings::default()
    });
    let probe = db.spawn_readiness_probe(readiness.clone(), Duration::from_millis(200), true, true);
    let state = AppState::new(false, readiness.clone(), db.clone());

    migrate::run_until_done(pg.bootstrap(), readiness.clone())
        .await
        .expect("migrations apply");
    let r = readiness.clone();
    assert!(wait_for(move || r.is_ready(), Duration::from_secs(10)).await);
    assert_eq!(readyz(&state).await, StatusCode::OK);
    assert!(
        !db.used_within(ls_control_plane::db::ON_DEMAND_WINDOW),
        "the probe is not a use"
    );
    probe.abort();
}

/// The request that wakes a paused database (one that takes the connection and answers seconds later) is answered with
/// the on-demand settings, even past the usual limit of a request, and is refused with the usual ones.
#[tokio::test]
async fn a_request_waits_for_an_on_demand_database_that_is_waking() {
    let pg = Pg::migrated().await;
    let org = create_org(&pg.app_db(PoolSettings::default()), "Asleep").await;
    let real = pg.app();
    let upstream = (real.get_host().to_owned(), real.get_port());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let awake_at = tokio::time::Instant::now() + app::REQUEST_TIMEOUT + Duration::from_secs(1);
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let upstream = upstream.clone();
            tokio::spawn(async move {
                tokio::time::sleep_until(awake_at).await;
                let mut server = tokio::net::TcpStream::connect(upstream).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
            });
        }
    });
    let ask = |settings| {
        let db = Database::connect_lazy(pg.app().host("127.0.0.1").port(port), settings);
        async move {
            let app = app::build(AppState::new(true, Arc::new(DbReadiness::new()), db));
            let asked = Request::get("/v1/projects").header("x-locksmith-dev-org", org.to_string());
            app.oneshot(asked.body(Body::empty()).unwrap())
                .await
                .unwrap()
                .status()
        }
    };
    let (usual, on_demand) =
        tokio::join!(ask(PoolSettings::default()), ask(PoolSettings::on_demand()));
    assert_eq!(usual, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(on_demand, StatusCode::OK);
}
