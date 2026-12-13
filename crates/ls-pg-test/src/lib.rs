//! Test support: one throwaway `postgres:18` container per test (testcontainers; needs a Docker
//! daemon), with the dev role passwords from `services/control-plane/migrations/0001_roles.sql`
//! and `0008_audit_ledger.sql`.
//!
//! When `LS_PG_TEST_PORT` names a Postgres already listening on 127.0.0.1 (CI starts one per
//! runner; `just pg-test-server` starts one locally), a migrated test gets its own fresh database
//! there instead, cloned from a template that the first test migrates (`CREATE DATABASE ...
//! TEMPLATE`, milliseconds against a new container plus every migration). The server's bootstrap
//! password must be [`BOOTSTRAP_PASSWORD`]. [`Pg::start`] always starts its own container, for
//! the tests that change the server itself (roles, passwords, the migrations run step by step).
//!
//! Shared by the control-plane, gateway and `ls-audit` integration tests so the container setup
//! exists once. Only ever a dev-dependency.

use std::hash::{DefaultHasher, Hash, Hasher};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sqlx_core::connection::Connection;
use sqlx_core::migrate::{MigrateError, Migrator};
use sqlx_postgres::{PgConnectOptions, PgConnection, PgPoolOptions};
use testcontainers::core::error::{ClientError, TestcontainersError};
use testcontainers::core::{IntoContainerPort, WaitFor};
use testcontainers::runners::AsyncRunner;
use testcontainers::{ContainerAsync, GenericImage, ImageExt};

/// How many times [`Pg::start`] tries a container whose image pull failed.
const PULL_ATTEMPTS: u32 = 4;

// Test-only values; the container is local and discarded after the test.
pub const BOOTSTRAP_USER: &str = "postgres";
pub const BOOTSTRAP_PASSWORD: &str = "bootstrap-test-only";
// Dev-only role passwords from the control plane's migrations (listed in
// infra/compose/.env.example).
pub const OWNER_PASSWORD: &str = "locksmith-owner-dev-only";
pub const APP_PASSWORD: &str = "locksmith-app-dev-only";
pub const VERIFIER_PASSWORD: &str = "locksmith-audit-verifier-dev-only";

/// The control plane's migration directory (the schema every service shares).
pub fn control_plane_migrations() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../services/control-plane/migrations")
}

/// The environment variable that names a shared test server's port on 127.0.0.1.
pub const SHARED_PORT_VAR: &str = "LS_PG_TEST_PORT";

/// Settings that make a throwaway server faster and are only safe for one: nothing survives a
/// crash, which a test never needs.
const FAST_FLAGS: [&str; 6] = [
    "-c",
    "fsync=off",
    "-c",
    "synchronous_commit=off",
    "-c",
    "full_page_writes=off",
];

/// A throwaway Postgres database: a container of its own, or a fresh database on the shared test
/// server (see the crate docs).
pub struct Pg {
    pub container: Option<ContainerAsync<GenericImage>>,
    pub port: u16,
    /// The database the connect options name: `postgres` in a container of its own, a fresh
    /// one on the shared server.
    pub database: String,
}

impl Drop for Pg {
    fn drop(&mut self) {
        // A container goes with its handle; a database on the shared server is dropped here, so
        // a runner's thousands of tests don't fill its disk.
        if self.container.is_some() || self.database == "postgres" {
            return;
        }
        let admin = shared_admin(self.port);
        let sql = format!("DROP DATABASE IF EXISTS \"{}\" WITH (FORCE)", self.database);
        // Drop runs inside the test's runtime, which can't be blocked on; use a runtime of its own.
        let _ = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .ok()?;
            rt.block_on(async {
                let mut c = PgConnection::connect_with(&admin).await.ok()?;
                sqlx_core::query::query(sqlx_core::sql_str::AssertSqlSafe(sql))
                    .execute(&mut c)
                    .await
                    .ok()?;
                c.close().await.ok()
            })
        })
        .join();
    }
}

/// The shared test server's port, when [`SHARED_PORT_VAR`] names one.
fn shared_port() -> Option<u16> {
    let v = std::env::var(SHARED_PORT_VAR).ok()?;
    let v = v.trim();
    if v.is_empty() {
        return None;
    }
    Some(
        v.parse()
            .unwrap_or_else(|_| panic!("{SHARED_PORT_VAR}={v:?} is not a port")),
    )
}

/// The bootstrap superuser on the shared server's `postgres` database.
fn shared_admin(port: u16) -> PgConnectOptions {
    PgConnectOptions::new()
        .host("127.0.0.1")
        .port(port)
        .database("postgres")
        .username(BOOTSTRAP_USER)
        .password(BOOTSTRAP_PASSWORD)
}

/// A hash of every file in the control plane's migration directory, so a changed migration gets
/// a new template instead of a stale one.
fn migrations_hash() -> u64 {
    let dir = control_plane_migrations();
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("read {}: {e}", dir.display()))
        .map(|e| e.unwrap().path())
        .collect();
    files.sort();
    let mut h = DefaultHasher::new();
    for f in files {
        f.file_name().hash(&mut h);
        std::fs::read(&f).unwrap().hash(&mut h);
    }
    h.finish()
}

/// Run one statement built from names this crate made (no outside input).
async fn exec(c: &mut PgConnection, sql: String) {
    sqlx_core::query::query(sqlx_core::sql_str::AssertSqlSafe(sql.clone()))
        .execute(c)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"));
}

/// A database name no other test process uses.
fn fresh_name() -> String {
    static N: AtomicU32 = AtomicU32::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!(
        "t_{}_{}_{}",
        std::process::id(),
        nanos,
        N.fetch_add(1, Ordering::Relaxed)
    )
}

impl Pg {
    /// Start the container and wait until TCP logins work. Not migrated.
    pub async fn start() -> Self {
        // On a cold runner many tests pull `postgres:18` at once, and a pull can be cut off
        // mid-stream ("bytes remaining on stream", seen in CI on 2026-11-20). Retry pull
        // failures only; any other error still fails the test at once.
        let mut attempt = 1;
        let container = loop {
            let started = GenericImage::new("postgres", "18")
                .with_exposed_port(5432.tcp())
                .with_wait_for(WaitFor::message_on_stderr(
                    "database system is ready to accept connections",
                ))
                .with_env_var("POSTGRES_PASSWORD", BOOTSTRAP_PASSWORD)
                .with_cmd(FAST_FLAGS)
                .with_startup_timeout(Duration::from_secs(120))
                .start()
                .await;
            match started {
                Ok(c) => break c,
                Err(TestcontainersError::Client(ClientError::PullImage { .. }))
                    if attempt < PULL_ATTEMPTS =>
                {
                    tokio::time::sleep(Duration::from_secs(2 * u64::from(attempt))).await;
                    attempt += 1;
                }
                Err(e) => panic!("start postgres:18 (is Docker running?): {e:?}"),
            }
        };
        let port = container.get_host_port_ipv4(5432.tcp()).await.unwrap();
        let pg = Self {
            container: Some(container),
            port,
            database: "postgres".to_owned(),
        };
        // The image restarts the server once after init; wait until TCP logins work.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        loop {
            match PgConnection::connect_with(&pg.bootstrap()).await {
                Ok(c) => {
                    c.close().await.unwrap();
                    break;
                }
                Err(e) if tokio::time::Instant::now() > deadline => panic!("postgres: {e}"),
                Err(_) => tokio::time::sleep(Duration::from_millis(200)).await,
            }
        }
        pg
    }

    /// Start a container and apply the control plane's migrations from their directory as the
    /// bootstrap superuser, as on a first `just up`. The control plane's own tests use its
    /// embedded migrator instead; a unit test there keeps the two identical.
    pub async fn migrated() -> Self {
        Self::from_template(async |pg: &Pg| {
            pg.migrate_dir(&control_plane_migrations())
                .await
                .expect("migrations apply");
        })
        .await
    }

    /// A database that `migrate` has run on. With a shared server, `migrate` runs once per set of
    /// migration files, on the one template that every later call clones, whichever migrator
    /// built it (the control plane's embedded migrator and the directory are kept identical by a
    /// unit test there). One template means one build: roles belong to the whole server, and the
    /// migrations create and later drop some (`locksmith_gateway`, 0019 and 0036), so a second
    /// build running beside a test would change what that test sees. Without a shared server, a
    /// container of its own is started and migrated.
    pub async fn from_template(migrate: impl AsyncFnOnce(&Pg)) -> Self {
        let Some(port) = shared_port() else {
            let pg = Self::start().await;
            migrate(&pg).await;
            return pg;
        };
        let template = format!("tpl_{:016x}", migrations_hash());
        let mut admin = PgConnection::connect_with(&shared_admin(port))
            .await
            .unwrap_or_else(|e| panic!("connect to the shared test Postgres on {port}: {e}"));
        // One process builds the template; the others wait on the lock, then find it built.
        let mut key = DefaultHasher::new();
        template.hash(&mut key);
        let key = key.finish() as i64;
        sqlx_core::query::query("SELECT pg_advisory_lock($1)")
            .bind(key)
            .execute(&mut admin)
            .await
            .unwrap();
        let ready: Option<bool> = sqlx_core::query_scalar::query_scalar(
            "SELECT datistemplate FROM pg_database WHERE datname = $1",
        )
        .bind(&template)
        .fetch_optional(&mut admin)
        .await
        .unwrap();
        if ready != Some(true) {
            // A template left half built by a test that died is built again.
            exec(
                &mut admin,
                format!("DROP DATABASE IF EXISTS \"{template}\" WITH (FORCE)"),
            )
            .await;
            exec(&mut admin, format!("CREATE DATABASE \"{template}\"")).await;
            let building = Self {
                container: None,
                port,
                database: template.clone(),
            };
            migrate(&building).await;
            // Not dropped: the template stays for the next test.
            std::mem::forget(building);
            // A template can't be copied while anyone is connected to it.
            sqlx_core::query::query(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
                 WHERE datname = $1 AND pid <> pg_backend_pid()",
            )
            .bind(&template)
            .execute(&mut admin)
            .await
            .unwrap();
            exec(
                &mut admin,
                format!(
                    "ALTER DATABASE \"{template}\" WITH IS_TEMPLATE true ALLOW_CONNECTIONS false"
                ),
            )
            .await;
        }
        sqlx_core::query::query("SELECT pg_advisory_unlock($1)")
            .bind(key)
            .execute(&mut admin)
            .await
            .unwrap();
        let database = fresh_name();
        exec(
            &mut admin,
            format!("CREATE DATABASE \"{database}\" TEMPLATE \"{template}\""),
        )
        .await;
        admin.close().await.unwrap();
        Self {
            container: None,
            port,
            database,
        }
    }

    /// Apply the migrations in `dir` as the bootstrap superuser.
    pub async fn migrate_dir(&self, dir: &Path) -> Result<(), MigrateError> {
        let migrator = Migrator::new(dir.to_path_buf()).await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect_with(self.bootstrap())
            .await?;
        let result = migrator.run(&pool).await;
        pool.close().await;
        result
    }

    pub fn options(&self, user: &str, password: &str) -> PgConnectOptions {
        PgConnectOptions::new()
            .host("127.0.0.1")
            .port(self.port)
            .database(&self.database)
            .username(user)
            .password(password)
    }

    pub fn bootstrap(&self) -> PgConnectOptions {
        self.options(BOOTSTRAP_USER, BOOTSTRAP_PASSWORD)
    }

    /// `locksmith_owner`: owns the schema (and can rewrite rows, which the tamper tests need).
    pub fn owner(&self) -> PgConnectOptions {
        self.options("locksmith_owner", OWNER_PASSWORD)
    }

    /// `locksmith_app`: the request role (RLS applies).
    pub fn app(&self) -> PgConnectOptions {
        self.options("locksmith_app", APP_PASSWORD)
    }

    /// `audit_verifier`: SELECT plus BYPASSRLS, used only by the audit CLI.
    pub fn verifier(&self) -> PgConnectOptions {
        self.options("audit_verifier", VERIFIER_PASSWORD)
    }

    /// A single connection as the bootstrap superuser.
    pub async fn admin(&self) -> PgConnection {
        PgConnection::connect_with(&self.bootstrap()).await.unwrap()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn migration_dir_exists() {
        let dir = super::control_plane_migrations();
        assert!(dir.join("0001_roles.sql").is_file(), "{}", dir.display());
    }
}
