//! Tasks 2.1-2.4: schema, roles and tenant isolation on a throwaway `postgres:18` container
//! (testcontainers; needs a Docker daemon). Each test starts its own container.

mod common;

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::Pg;
use ls_control_plane::app::{self, AppState};
use ls_control_plane::db::sql::PgConnection;
use ls_control_plane::db::{Database, DbReadiness, PoolSettings, sql};
use ls_control_plane::migrate;
use ls_control_plane::readiness::Readiness;
use ls_pg_test::OWNER_PASSWORD;
use sqlx_core::connection::Connection;
use tower::ServiceExt;
use uuid::Uuid;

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

fn sqlstate(e: &sql::Error) -> Option<String> {
    e.as_database_error()
        .and_then(|d| d.code())
        .map(|c| c.into_owned())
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

/// Task 3.1 (design decision 6): `secret_versions` is tenant-isolated, can only name a secret
/// of its own org, and is append-only for the app role. Deleting the secret cascades.
#[tokio::test]
async fn secret_versions_are_isolated_append_only_and_cascade() {
    let pg = Pg::migrated().await;
    let db = pg.app_db(PoolSettings {
        max_connections: 2,
        ..PoolSettings::default()
    });
    let a = create_org(&db, "org-a").await;
    let b = create_org(&db, "org-b").await;
    let pa = create_project(&db, a, "p").await;
    let pb = create_project(&db, b, "p").await;
    let ea = create_env(&db, a, pa, "dev").await.unwrap();
    let eb = create_env(&db, b, pb, "dev").await.unwrap();
    let secret = |org: Uuid, project: Uuid, env: Uuid| {
        let db = db.clone();
        async move {
            db.with_org(org, move |c| {
                Box::pin(async move {
                    sql::query_scalar::<_, Uuid>(
                        "INSERT INTO secrets (org_id, project_id, environment_id, name)
                         VALUES ($1, $2, $3, 'K') RETURNING id",
                    )
                    .bind(org)
                    .bind(project)
                    .bind(env)
                    .fetch_one(c)
                    .await
                })
            })
            .await
            .unwrap()
        }
    };
    let sa = secret(a, pa, ea).await;
    let sb = secret(b, pb, eb).await;

    // Shaped like real blobs; contents are irrelevant to the schema.
    let insert = |org: Uuid, secret_id: Uuid, version: i32| {
        let db = db.clone();
        async move {
            db.with_org(org, move |c| {
                Box::pin(async move {
                    sql::query(
                        "INSERT INTO secret_versions
                         (org_id, secret_id, version, ciphertext, wrapped_dek, key_id)
                         VALUES ($1, $2, $3, $4, $5, 'gateway:v1')",
                    )
                    .bind(org)
                    .bind(secret_id)
                    .bind(version)
                    .bind(vec![0u8; 50])
                    .bind(vec![0u8; 80])
                    .execute(c)
                    .await
                    .map(|_| ())
                })
            })
            .await
        }
    };
    insert(a, sa, 1).await.unwrap();
    insert(a, sa, 2).await.unwrap();
    // Version unique per secret.
    let err = insert(a, sa, 2).await.expect_err("duplicate version");
    assert_eq!(sqlstate(&err).as_deref(), Some("23505"));
    // A version in org A naming org B's secret: composite FK fails.
    let err = insert(a, sb, 1)
        .await
        .expect_err("version under a foreign secret");
    assert_eq!(sqlstate(&err).as_deref(), Some("23503"), "{err}");
    // A row claiming org B while bound to org A: RLS WITH CHECK refuses.
    let err = db
        .with_org(a, move |c| {
            Box::pin(async move {
                sql::query(
                    "INSERT INTO secret_versions
                     (org_id, secret_id, version, ciphertext, wrapped_dek, key_id)
                     VALUES ($1, $2, 1, $3, $4, 'gateway:v1')",
                )
                .bind(b)
                .bind(sb)
                .bind(vec![0u8; 50])
                .bind(vec![0u8; 80])
                .execute(c)
                .await
            })
        })
        .await
        .expect_err("cross-org insert");
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");

    // Org B sees none of org A's versions.
    let seen_by_b: i64 = db
        .with_org(b, |c| {
            Box::pin(async move {
                sql::query_scalar("SELECT count(*) FROM secret_versions")
                    .fetch_one(c)
                    .await
            })
        })
        .await
        .unwrap();
    assert_eq!(seen_by_b, 0);

    // Append-only: the app role may not UPDATE or DELETE versions.
    for stmt in [
        "UPDATE secret_versions SET key_id = 'x' WHERE secret_id = $1",
        "DELETE FROM secret_versions WHERE secret_id = $1",
    ] {
        let err = db
            .with_org(a, move |c| {
                Box::pin(async move { sql::query(stmt).bind(sa).execute(c).await })
            })
            .await
            .expect_err(stmt);
        assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{stmt}: {err}");
    }

    // Deleting the secret removes its versions (referential action, not an app-role DELETE).
    let left: i64 = db
        .with_org(a, move |c| {
            Box::pin(async move {
                sql::query("DELETE FROM secrets WHERE id = $1")
                    .bind(sa)
                    .execute(&mut *c)
                    .await?;
                sql::query_scalar("SELECT count(*) FROM secret_versions")
                    .fetch_one(&mut *c)
                    .await
            })
        })
        .await
        .unwrap();
    assert_eq!(left, 0);

    // Data rule: the secret and its version are kept in `deleted_rows`, sealed as stored, under
    // their own org. The cascade is covered, not only the statement.
    let mut admin = pg.admin().await;
    let kept: Vec<(String, Uuid, bool)> = sql::query_as(
        "SELECT table_name, org_id, row ? 'ciphertext' FROM deleted_rows ORDER BY table_name COLLATE \"C\"",
    )
    .fetch_all(&mut admin)
    .await
    .unwrap();
    assert_eq!(
        kept,
        [
            ("secret_versions".to_owned(), a, true),
            ("secret_versions".to_owned(), a, true),
            ("secrets".to_owned(), a, false)
        ]
    );
    // Every product table keeps its deleted rows; a table added later must join this list.
    let covered: Vec<String> = sql::query_scalar(
        "SELECT event_object_table::text FROM information_schema.triggers
         WHERE trigger_name = 'keep_deleted_row' ORDER BY event_object_table::text COLLATE \"C\"",
    )
    .fetch_all(&mut admin)
    .await
    .unwrap();
    assert_eq!(
        covered,
        [
            "access_grants",
            "access_request_items",
            "access_requests",
            "agent_approvals",
            "agent_budget_usage",
            "agent_credentials",
            "agent_grants",
            "agent_oauth_codes",
            "agent_profiles",
            "agent_sessions",
            "agents",
            "api_key_projects",
            "api_keys",
            "audit_stream_destinations",
            "authenticators",
            "certificate_authorities",
            "certificate_issuances",
            "certificates",
            "default_environments",
            "email_codes",
            "environment_seal_keys",
            "environments",
            "gateway_audit",
            "gateway_binding_defs",
            "group_members",
            "groups",
            "hub_access_limits",
            "hub_call_approvals",
            "hub_connection_codes",
            "hub_connection_places",
            "hub_connection_tokens",
            "hub_connections",
            "integration_checks",
            "integration_connection_projects",
            "integration_connections",
            "integration_credentials",
            "integration_oauth_flows",
            "integration_syncs",
            "kms_key_grants",
            "kms_key_versions",
            "kms_keys",
            "kms_usage",
            "kubernetes_cluster_keys",
            "kubernetes_clusters",
            "mcp_access_rules",
            "mcp_account_agents",
            "mcp_change_exceptions",
            "mcp_oauth_clients",
            "mcp_request_askers",
            "mcp_requests",
            "mcp_server_accounts",
            "mcp_server_checks",
            "mcp_server_tools",
            "mcp_servers",
            "member_roles",
            "memberships",
            "notification_rules",
            "oauth_connection_grants",
            "oauth_connections",
            "oauth_token_material",
            "org_plans",
            "password_resets",
            "platform_access",
            "platform_agents",
            "policy_settings",
            "production_access",
            "project_members",
            "projects",
            "proven_sign_ins",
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
            "version_restores",
            "workload_identities",
            "workspace_exports",
            "workspace_holds"
        ]
    );
    admin.close().await.unwrap();

    // The app role can neither read the kept rows nor remove or forge one.
    for stmt in [
        "SELECT count(*) FROM deleted_rows",
        "DELETE FROM deleted_rows",
        "INSERT INTO deleted_rows (org_id, table_name, row) SELECT current_org_id(), 'secrets', '{}'",
    ] {
        let err = db
            .with_org(a, move |c| {
                Box::pin(async move { sql::query(stmt).execute(c).await })
            })
            .await
            .expect_err(stmt);
        assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{stmt}: {err}");
    }
    db.close().await;
}

/// Point-in-time recovery P0 (migration 0105): an update of a restorable table keeps the old row in
/// `changed_rows`, and every kept row (changed or deleted, cascades included) names its project and the
/// transaction that made the change. Bookkeeping-only updates are not kept.
#[tokio::test]
async fn updates_are_kept_with_project_and_transaction() {
    let pg = Pg::migrated().await;
    let db = pg.app_db(PoolSettings {
        max_connections: 2,
        ..PoolSettings::default()
    });
    let a = create_org(&db, "org-a").await;
    let pa = create_project(&db, a, "p").await;
    let ea = create_env(&db, a, pa, "dev").await.unwrap();
    let sa: Uuid = db
        .with_org(a, move |c| {
            Box::pin(async move {
                let id: Uuid = sql::query_scalar(
                    "INSERT INTO secrets (org_id, project_id, environment_id, name)
                     VALUES ($1, $2, $3, 'K') RETURNING id",
                )
                .bind(a)
                .bind(pa)
                .bind(ea)
                .fetch_one(&mut *c)
                .await?;
                sql::query(
                    "INSERT INTO secret_versions (org_id, secret_id, version, ciphertext, wrapped_dek, key_id)
                     VALUES ($1, $2, 1, $3, $4, 'gateway:v1')",
                )
                .bind(a)
                .bind(id)
                .bind(vec![0u8; 50])
                .bind(vec![0u8; 80])
                .execute(&mut *c)
                .await?;
                Ok::<Uuid, sql::Error>(id)
            })
        })
        .await
        .unwrap();

    // One transaction renames the environment and describes the secret; it also stamps a use, and
    // re-saves the environment's name unchanged. Only the two real changes are kept.
    let rename_xact: String = db
        .with_org(a, move |c| {
            Box::pin(async move {
                sql::query("UPDATE environments SET name = 'qa' WHERE id = $1")
                    .bind(ea)
                    .execute(&mut *c)
                    .await?;
                sql::query("UPDATE environments SET name = 'qa' WHERE id = $1")
                    .bind(ea)
                    .execute(&mut *c)
                    .await?;
                sql::query("UPDATE secrets SET description = 'payments' WHERE id = $1")
                    .bind(sa)
                    .execute(&mut *c)
                    .await?;
                sql::query_scalar("SELECT pg_current_xact_id()::text")
                    .fetch_one(&mut *c)
                    .await
            })
        })
        .await
        .unwrap();
    // A use of the secret, in its own transaction: bookkeeping only.
    db.with_org(a, move |c| {
        Box::pin(async move {
            sql::query("UPDATE secrets SET last_used_at = now(), updated_at = now() WHERE id = $1")
                .bind(sa)
                .execute(c)
                .await
                .map(|_| ())
        })
    })
    .await
    .unwrap();

    let mut admin = pg.admin().await;
    let changed: Vec<(String, Option<Uuid>, Option<String>, String)> = sql::query_as(
        "SELECT table_name, project_id, row->>'name', xact_id::text FROM changed_rows ORDER BY id",
    )
    .fetch_all(&mut admin)
    .await
    .unwrap();
    assert_eq!(
        changed,
        [
            (
                "environments".to_owned(),
                Some(pa),
                Some("dev".to_owned()),
                rename_xact.clone()
            ),
            (
                "secrets".to_owned(),
                Some(pa),
                Some("K".to_owned()),
                rename_xact.clone()
            ),
        ],
        "the old rows, under their project and transaction"
    );

    // A sync's runs write only bookkeeping columns, which are not kept; a change to its settings is.
    db.with_org(a, move |c| {
            Box::pin(async move {
                let conn: Uuid = sql::query_scalar(
                    "INSERT INTO integration_connections (org_id, project_id, name, provider, auth_method)
                     VALUES ($1, $2, 'gh', 'github', 'token') RETURNING id",
                )
                .bind(a)
                .bind(pa)
                .fetch_one(&mut *c)
                .await?;
                let sync: Uuid = sql::query_scalar(
                    "INSERT INTO integration_syncs (org_id, project_id, environment_id, connection_id, name)
                     VALUES ($1, $2, $3, $4, 'to gh') RETURNING id",
                )
                .bind(a)
                .bind(pa)
                .bind(ea)
                .bind(conn)
                .fetch_one(&mut *c)
                .await?;
                sql::query(
                    "UPDATE integration_syncs SET state = 'ok', stale = false, stale_since = NULL,
                            last_run_at = now(), last_error = NULL, last_report = '{\"created\": 1}',
                            attempts = attempts + 1, retry_at = NULL, managed = '[\"A\"]', updated_at = now()
                      WHERE id = $1",
                )
                .bind(sync)
                .execute(&mut *c)
                .await?;
                sql::query("UPDATE integration_syncs SET options = '{\"prefix\": \"APP_\"}' WHERE id = $1")
                    .bind(sync)
                    .execute(&mut *c)
                    .await?;
                Ok::<(), sql::Error>(())
            })
        })
        .await
        .unwrap();
    let syncs: Vec<(String, String)> = sql::query_as(
        "SELECT row->>'options', row->>'state' FROM changed_rows WHERE table_name = 'integration_syncs'",
    )
    .fetch_all(&mut admin)
    .await
    .unwrap();
    assert_eq!(
        syncs,
        [("{}".to_owned(), "ok".to_owned())],
        "a run keeps nothing; a settings change keeps the row before it"
    );

    // Deleting the project keeps the project, its environment, secret and version, each under the
    // project and the one transaction, though the cascade removed the secret before its version.
    let delete_xact: String = db
        .with_org(a, move |c| {
            Box::pin(async move {
                // Its secrets (the cascade takes their versions), its environments, then the project.
                sql::query("DELETE FROM secrets WHERE project_id = $1")
                    .bind(pa)
                    .execute(&mut *c)
                    .await?;
                sql::query("DELETE FROM environments WHERE project_id = $1")
                    .bind(pa)
                    .execute(&mut *c)
                    .await?;
                sql::query("DELETE FROM projects WHERE id = $1")
                    .bind(pa)
                    .execute(&mut *c)
                    .await?;
                sql::query_scalar("SELECT pg_current_xact_id()::text")
                    .fetch_one(&mut *c)
                    .await
            })
        })
        .await
        .unwrap();
    let deleted: Vec<(String, Option<Uuid>, Option<String>)> = sql::query_as(
        "SELECT table_name, project_id, xact_id::text FROM deleted_rows
         WHERE table_name IN ('projects', 'environments', 'secrets', 'secret_versions')
         ORDER BY table_name COLLATE \"C\"",
    )
    .fetch_all(&mut admin)
    .await
    .unwrap();
    let x = Some(delete_xact);
    assert_eq!(
        deleted,
        [
            ("environments".to_owned(), Some(pa), x.clone()),
            ("projects".to_owned(), Some(pa), x.clone()),
            ("secret_versions".to_owned(), Some(pa), x.clone()),
            ("secrets".to_owned(), Some(pa), x.clone()),
        ]
    );

    // Every restorable table keeps its updates; a table added later that a restore brings back joins this list.
    let covered: Vec<String> = sql::query_scalar(
        "SELECT event_object_table::text FROM information_schema.triggers
         WHERE trigger_name = 'keep_changed_row' ORDER BY event_object_table::text COLLATE \"C\"",
    )
    .fetch_all(&mut admin)
    .await
    .unwrap();
    assert_eq!(
        covered,
        [
            "access_grants",
            "agent_grants",
            "default_environments",
            "environment_seal_keys",
            "environments",
            "gateway_binding_defs",
            "gateway_bindings",
            "integration_connections",
            "integration_syncs",
            "policy_settings",
            "production_access",
            "project_members",
            "projects",
            "secrets"
        ]
    );
    admin.close().await.unwrap();

    // The app role can neither read the kept rows nor remove or forge one.
    for stmt in [
        "SELECT count(*) FROM changed_rows",
        "DELETE FROM changed_rows",
        "INSERT INTO changed_rows (org_id, table_name, row) SELECT current_org_id(), 'secrets', '{}'",
    ] {
        let err = db
            .with_org(a, move |c| {
                Box::pin(async move { sql::query(stmt).execute(c).await })
            })
            .await
            .expect_err(stmt);
        assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{stmt}: {err}");
    }
    db.close().await;
}

/// S3 task 2.1 (design decision 8), S5 task 3.1 (design decision 6): `gateway_audit` is
/// read-only legacy. Rows written before S5 stay tenant-isolated for the app role, which may no
/// longer INSERT (migration 0009), UPDATE or DELETE.
#[tokio::test]
async fn gateway_audit_is_isolated_and_read_only() {
    let pg = Pg::migrated().await;
    let db = pg.app_db(PoolSettings {
        max_connections: 2,
        ..PoolSettings::default()
    });
    let a = create_org(&db, "org-a").await;
    let b = create_org(&db, "org-b").await;
    let secret = Uuid::now_v7();
    // A legacy row, written as the bootstrap superuser (as the pre-S5 gateway would have).
    let mut admin = pg.admin().await;
    sql::query(
        "INSERT INTO gateway_audit (org_id, secret_id, method, scheme, host, path, outcome, status)
         VALUES ($1, $2, 'GET', 'https', 'api.example.com', '/v1/x', 'ok', 200)",
    )
    .bind(a)
    .bind(secret)
    .execute(&mut admin)
    .await
    .unwrap();

    let count = |org: Uuid| {
        let db = db.clone();
        async move {
            db.with_org(org, |c| {
                Box::pin(async move {
                    sql::query_scalar::<_, i64>("SELECT count(*) FROM gateway_audit")
                        .fetch_one(c)
                        .await
                })
            })
            .await
            .unwrap()
        }
    };
    assert_eq!(count(a).await, 1, "legacy rows stay readable");
    assert_eq!(count(b).await, 0, "and tenant-isolated");

    for stmt in [
        "INSERT INTO gateway_audit (org_id, secret_id, method, scheme, host, path, outcome, status)
         VALUES (current_org_id(), gen_random_uuid(), 'GET', 'https', 'h', '/', 'ok', 200)",
        "UPDATE gateway_audit SET outcome = 'x'",
        "DELETE FROM gateway_audit",
    ] {
        let err = db
            .with_org(a, move |c| {
                Box::pin(async move { sql::query(stmt).execute(c).await })
            })
            .await
            .expect_err(stmt);
        assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{stmt}: {err}");
    }
    assert_eq!(count(a).await, 1);
    db.close().await;
}

/// Indexes of row-secured tables that a query of the app role can never search, because row-level security lets
/// Postgres evaluate only leakproof functions and operators before the tenant policy has passed. Each entry says why
/// the index is still right. To look rows up by a computed value, store it in a (generated) column and index that.
const NOT_SEARCHED_BY_THE_APP: &[(&str, &str)] = &[
    (
        "deleted_rows_xact_idx",
        "searched by its leading columns; the row's id only filters within one transaction",
    ),
    (
        "gateway_binding_defs_secret",
        "keeps one binding of a kind per secret; a lookup by secret reads the workspace's bindings",
    ),
    (
        "mcp_registry_servers_live_idx",
        "the public catalog's policy is `true`, which holds nothing back",
    ),
];

/// Under row-level security an index on `lower(email)` or `attrs ->> 'x'` looks right, works as a superuser and is
/// ignored for the app role: the query then reads every row of the workspace, and slows down as the table grows. The
/// catalog says which indexes are like that, so no data or query plan is needed.
#[tokio::test]
async fn every_index_of_a_row_secured_table_can_be_searched_by_the_app() {
    let pg = Pg::migrated().await;
    let mut admin = pg.admin().await;
    let found = not_searchable_by_the_app(&mut admin).await;
    let unexpected: Vec<_> = found
        .iter()
        .filter(|(_, index, _)| !NOT_SEARCHED_BY_THE_APP.iter().any(|(i, _)| i == index))
        .collect();
    assert!(
        unexpected.is_empty(),
        "row-level security keeps the app from searching these indexes (table, index, functions): {unexpected:#?}"
    );
    for (index, _) in NOT_SEARCHED_BY_THE_APP {
        assert!(
            found.iter().any(|(_, i, _)| i == index),
            "{index} is listed but can be searched, or is gone: take it off the list"
        );
    }
}

/// The indexes of row-secured tables the app role cannot search: table, index and the functions that are not leakproof.
async fn not_searchable_by_the_app(admin: &mut PgConnection) -> Vec<(String, String, String)> {
    sql::query_as(
        "WITH ix AS (
             SELECT i.indexrelid, i.indrelid, i.indclass, i.indnkeyatts, i.indexprs::text AS exprs
             FROM pg_index i
             JOIN pg_class t ON t.oid = i.indrelid
             JOIN pg_namespace n ON n.oid = t.relnamespace
             WHERE n.nspname = 'public' AND t.relrowsecurity
         ), used (indexrelid, fn) AS (
             -- The functions and operators an indexed expression computes.
             SELECT indexrelid, (regexp_matches(exprs, ':funcid (\\d+)', 'g'))[1]::oid FROM ix
             UNION
             SELECT x.indexrelid, o.oprcode::oid
             FROM (SELECT indexrelid, (regexp_matches(exprs, ':opno (\\d+)', 'g'))[1]::oid AS op FROM ix) x
             JOIN pg_operator o ON o.oid = x.op
             UNION
             -- A cast through text and a subscript name no function, and neither is leakproof.
             SELECT indexrelid, 'textin(cstring)'::regprocedure::oid FROM ix
             WHERE exprs LIKE '%{COERCEVIAIO %' OR exprs LIKE '%{SUBSCRIPTINGREF %'
             UNION
             -- The operators a search of the index uses. A btree or hash index is searched with its own type; the
             -- others also with a different one, as `tsvector @@ tsquery` is.
             SELECT ix.indexrelid, o.oprcode::oid
             FROM ix, unnest(ix.indclass::oid[]) AS c (opclass)
             JOIN pg_opclass oc ON oc.oid = c.opclass
             JOIN pg_am a ON a.oid = oc.opcmethod
             JOIN pg_amop am ON am.amopfamily = oc.opcfamily AND am.amoplefttype = oc.opcintype
                            AND am.amoppurpose = 's'
                            AND (am.amoprighttype = oc.opcintype OR a.amname NOT IN ('btree', 'hash'))
             JOIN pg_operator o ON o.oid = am.amopopr
         )
         SELECT ix.indrelid::regclass::text, ix.indexrelid::regclass::text,
                string_agg(DISTINCT p.proname, ', ' ORDER BY p.proname)
         FROM ix JOIN used USING (indexrelid) JOIN pg_proc p ON p.oid = used.fn
         WHERE NOT p.proleakproof
         GROUP BY 1, 2 ORDER BY 1, 2",
    )
    .fetch_all(admin)
    .await
    .unwrap()
}

/// The check above sees every way to write such an index, not only the ones a migration has used so far.
#[tokio::test]
async fn the_index_check_finds_each_kind_the_app_cannot_search() {
    let pg = Pg::migrated().await;
    let mut admin = pg.admin().await;
    sqlx_core::raw_sql::raw_sql(
        "CREATE TABLE probe (id uuid, name text, attrs jsonb, words tsvector);
         ALTER TABLE probe ENABLE ROW LEVEL SECURITY;
         CREATE INDEX probe_ok ON probe (id);
         CREATE INDEX probe_ok_hash ON probe USING hash (name);
         CREATE INDEX probe_function ON probe (lower(name));
         CREATE INDEX probe_operator ON probe ((attrs ->> 'x'));
         CREATE INDEX probe_subscript ON probe ((attrs['x']));
         CREATE INDEX probe_cast ON probe ((id::text));
         CREATE INDEX probe_words ON probe USING gin (words)",
    )
    .execute(&mut admin)
    .await
    .unwrap();
    let found: Vec<String> = not_searchable_by_the_app(&mut admin)
        .await
        .into_iter()
        .filter(|(table, ..)| table == "probe")
        .map(|(_, index, _)| index)
        .collect();
    assert_eq!(
        found,
        [
            "probe_cast",
            "probe_function",
            "probe_operator",
            "probe_subscript",
            "probe_words"
        ]
    );
}

/// A first sign-in looks for a user with its verified address across the whole install. It must search an index as the
/// app role, or signing up slows down with every user there is.
#[tokio::test]
async fn a_first_sign_in_searches_users_by_an_index() {
    let pg = Pg::migrated().await;
    let mut c = pg.admin().await;
    let mut tx = c.begin().await.unwrap();
    sql::query(
        "SELECT set_config('role', 'locksmith_app', true), set_config('enable_seqscan', 'off', true), \
                set_config('app.login_email', 'ada@acme.test', true)",
    )
    .execute(&mut *tx)
    .await
    .unwrap();
    let plan: Vec<String> = sql::query_scalar(
        "EXPLAIN SELECT id FROM users \
         WHERE email_verified AND links_by_email AND email_key = lower('Ada@Acme.test') \
         ORDER BY created_at, id LIMIT 1",
    )
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    let plan = plan.join("\n");
    assert!(
        plan.contains("users_verified_email_idx")
            && plan.contains("Index Cond: (email_key = 'ada@acme.test'::text)"),
        "{plan}"
    );
}
