//! Upgrades (self-host-docker.md S7) on Postgres: migrations at start take sqlx's advisory lock, so replicas starting
//! together wait for each other, and a database migrated by a newer version is refused, never downgraded. Needs
//! Docker (`ls-pg-test`).

use std::sync::Arc;
use std::time::Duration;

use ls_control_plane::db::DbReadiness;
use ls_control_plane::migrate::{self, NewerSchema, RunError};
use ls_control_plane::readiness::Readiness as _;
use ls_pg_test::{BOOTSTRAP_PASSWORD, BOOTSTRAP_USER, Pg};
use sqlx_core::migrate::Migrate as _;
use sqlx_core::query::query;
use sqlx_core::query_scalar::query_scalar;

/// How many migrations the database records, and the newest.
async fn applied(pg: &Pg) -> (i64, Option<i64>) {
    let mut c = pg.admin().await;
    sqlx_core::query_as::query_as("SELECT count(*), max(version) FROM _sqlx_migrations")
        .fetch_one(&mut c)
        .await
        .unwrap()
}

async fn table_exists(pg: &Pg) -> bool {
    let mut c = pg.admin().await;
    query_scalar("SELECT to_regclass('_sqlx_migrations') IS NOT NULL")
        .fetch_one(&mut c)
        .await
        .unwrap()
}

/// Two replicas start while a third session holds the migration lock: neither touches the schema until it is
/// released, then both succeed and every migration is applied once.
#[tokio::test]
async fn migrations_at_start_wait_for_the_advisory_lock() {
    let pg = Pg::start().await;
    let mut holder = pg.admin().await;
    holder.lock().await.expect("take sqlx's migration lock");

    let a = tokio::spawn(migrate::run(pg.bootstrap()));
    let b = tokio::spawn(migrate::run(pg.bootstrap()));
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        !a.is_finished() && !b.is_finished(),
        "both wait for the lock"
    );
    assert!(
        !table_exists(&pg).await,
        "nothing ran while the lock was held"
    );

    holder.unlock().await.expect("release the lock");
    for run in [a, b] {
        tokio::time::timeout(Duration::from_secs(60), run)
            .await
            .expect("finishes once the lock is free")
            .unwrap()
            .expect("migrations apply");
    }
    let latest = migrate::latest_version();
    let (count, max) = applied(&pg).await;
    assert_eq!(max, Some(latest));
    assert_eq!(
        count,
        migrate::migrator().iter().count() as i64,
        "each applied once"
    );
}

/// A database that a newer version migrated: every way in refuses at once with both versions, and nothing is
/// rolled back or applied.
#[tokio::test]
async fn a_newer_schema_is_refused_and_never_downgraded() {
    let pg = Pg::start().await;
    migrate::run(pg.bootstrap())
        .await
        .expect("migrations apply");
    let latest = migrate::latest_version();
    let newer = latest + 1;
    let mut c = pg.admin().await;
    query(
        "INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time) \
         VALUES ($1, 'from a newer version', true, '\\x00'::bytea, 0)",
    )
    .bind(newer)
    .execute(&mut c)
    .await
    .unwrap();
    // A table only the newer version knows stays as it is.
    query("CREATE TABLE from_a_newer_version (id int)")
        .execute(&mut c)
        .await
        .unwrap();
    let before = applied(&pg).await;

    let expected = NewerSchema {
        database: newer,
        binary: latest,
    };
    match migrate::run(pg.bootstrap()).await {
        Err(RunError::NewerSchema(n)) => {
            assert_eq!(n, expected);
            let message = n.to_string();
            assert!(message.contains(&format!("migration {newer}")), "{message}");
            assert!(message.contains(&format!("up to {latest}")), "{message}");
            assert!(message.contains("newer image"), "{message}");
            assert!(message.contains("restore"), "{message}");
        }
        other => panic!("expected a refusal, got {other:?}"),
    }

    // The API's migrations at start stop instead of retrying.
    let readiness = Arc::new(DbReadiness::new());
    let refused = tokio::time::timeout(
        Duration::from_secs(30),
        migrate::run_until_done(pg.bootstrap(), readiness.clone()),
    )
    .await
    .expect("not retried");
    assert_eq!(refused, Err(expected));
    assert!(!readiness.is_ready());

    // `locksmith serve` (owner URL only) refuses before it serves.
    let owner = format!(
        "postgres://{BOOTSTRAP_USER}:{BOOTSTRAP_PASSWORD}@127.0.0.1:{}/postgres",
        pg.port
    );
    let lookup: ls_server::self_hosted::Lookup = Arc::new(move |k: &str| match k {
        ls_control_plane::config::ENV_DATABASE_OWNER_URL => Some(owner.clone()),
        ls_server::app_role::ENV_APP_DB_PASSWORD => {
            Some("a".repeat(43)) // test-only, never a real password
        }
        _ => None,
    });
    let prepared = tokio::time::timeout(
        Duration::from_secs(30),
        ls_server::app_role::prepare(lookup),
    )
    .await
    .expect("not retried");
    assert!(prepared.is_err());

    assert_eq!(applied(&pg).await, before, "nothing applied or removed");
    let kept: bool = query_scalar("SELECT to_regclass('from_a_newer_version') IS NOT NULL")
        .fetch_one(&mut c)
        .await
        .unwrap();
    assert!(kept, "never downgraded");
}
