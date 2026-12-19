//! The database roles of a self-hosted install (gap C-7) on Postgres: a fresh start never sets the public development
//! passwords, an upgrade from a database that has them takes them away, an operator's verifier login survives a
//! restart, and a server whose own `DATABASE_URL` still uses the public app password refuses to start. Each test has a
//! Postgres container of its own: roles belong to the whole server. Needs Docker (`ls-pg-test`).

use std::sync::Arc;

use ls_control_plane::config::{ENV_DATABASE_OWNER_URL, ENV_DATABASE_URL};
use ls_control_plane::db::sql::PgConnection;
use ls_control_plane::db_roles::{self, APP, OWNER, PUBLIC_PASSWORDS, VERIFIER};
use ls_control_plane::migrate;
use ls_pg_test::{BOOTSTRAP_PASSWORD, BOOTSTRAP_USER, Pg};
use ls_server::app_role::{ENV_APP_DB_PASSWORD, prepare};
use ls_server::self_hosted::Lookup;
use sqlx_core::connection::Connection as _;
use sqlx_core::query_scalar::query_scalar;

/// Test-only install password (43 URL-safe characters, as `locksmith serve` makes them).
fn install_password() -> String {
    "t".repeat(43)
}

fn owner_url(pg: &Pg) -> String {
    format!(
        "postgres://{BOOTSTRAP_USER}:{BOOTSTRAP_PASSWORD}@127.0.0.1:{}/postgres",
        pg.port
    )
}

fn lookup(vars: Vec<(&'static str, String)>) -> Lookup {
    Arc::new(move |k: &str| vars.iter().find(|(n, _)| *n == k).map(|(_, v)| v.clone()))
}

async fn logs_in(pg: &Pg, role: &str, password: &str) -> bool {
    match PgConnection::connect_with(&pg.options(role, password)).await {
        Ok(c) => {
            c.close().await.unwrap();
            true
        }
        Err(_) => false,
    }
}

async fn can_log_in(pg: &Pg, role: &str) -> bool {
    let mut c = pg.admin().await;
    query_scalar("SELECT rolcanlogin FROM pg_roles WHERE rolname = $1")
        .bind(role)
        .fetch_one(&mut c)
        .await
        .unwrap()
}

async fn assert_no_public_login(pg: &Pg) {
    for (role, password) in PUBLIC_PASSWORDS {
        assert!(
            !logs_in(pg, role, password).await,
            "{role} still logs in with its public password"
        );
    }
}

/// A fresh database: the roles exist with the migrations' grants, only `locksmith_app` logs in, with the install's
/// password, and the public passwords never work.
#[tokio::test]
async fn a_fresh_install_never_has_a_public_login() {
    let pg = Pg::start().await;
    let prepared = prepare(lookup(vec![
        (ENV_DATABASE_OWNER_URL, owner_url(&pg)),
        (ENV_APP_DB_PASSWORD, install_password()),
    ]))
    .await
    .expect("starts");
    assert!(prepared(ENV_DATABASE_URL).is_some());

    assert_no_public_login(&pg).await;
    assert!(!can_log_in(&pg, OWNER).await, "the owner never logs in");
    assert!(
        !can_log_in(&pg, VERIFIER).await,
        "the verifier is closed until asked for"
    );
    assert!(logs_in(&pg, APP, &install_password()).await);

    // The verifier role still has what `locksmith-audit` needs once it is given a login.
    let mut c = pg.admin().await;
    let bypass: bool =
        query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'audit_verifier'")
            .fetch_one(&mut c)
            .await
            .unwrap();
    assert!(bypass);
}

/// A database an earlier version migrated (every role with its public password, as v0.1.x left them): the next
/// start takes every public login away, and a second start changes nothing more.
#[tokio::test]
async fn an_upgrade_takes_the_public_passwords_away() {
    let pg = Pg::start().await;
    migrate::run(pg.bootstrap())
        .await
        .expect("old-style migrate");
    for (role, password) in PUBLIC_PASSWORDS {
        assert!(
            logs_in(&pg, role, password).await,
            "{role} before the upgrade"
        );
    }

    let vars = vec![
        (ENV_DATABASE_OWNER_URL, owner_url(&pg)),
        (ENV_APP_DB_PASSWORD, install_password()),
    ];
    prepare(lookup(vars.clone())).await.expect("starts");
    assert_no_public_login(&pg).await;
    assert!(!can_log_in(&pg, OWNER).await);
    assert!(!can_log_in(&pg, VERIFIER).await);

    prepare(lookup(vars)).await.expect("restarts");
    assert_no_public_login(&pg).await;
    assert!(logs_in(&pg, APP, &install_password()).await);
}

/// `locksmith audit-login on`: the verifier's own password works, and a restart keeps it (only the public password is
/// ever taken away); `off` closes it.
#[tokio::test]
async fn an_operator_verifier_login_survives_a_restart() {
    let pg = Pg::start().await;
    let vars = vec![
        (ENV_DATABASE_OWNER_URL, owner_url(&pg)),
        (ENV_APP_DB_PASSWORD, install_password()),
    ];
    prepare(lookup(vars.clone())).await.expect("starts");

    let pool = db_roles::admin_pool(&pg.bootstrap()).await.unwrap();
    let own = "v".repeat(43); // test-only
    db_roles::set_password(&pool, VERIFIER, &secrecy::SecretString::from(own.clone()))
        .await
        .unwrap();
    assert!(logs_in(&pg, VERIFIER, &own).await);

    prepare(lookup(vars)).await.expect("restarts");
    assert!(logs_in(&pg, VERIFIER, &own).await, "kept across a restart");

    db_roles::disable_login(&pool, VERIFIER).await.unwrap();
    assert!(!logs_in(&pg, VERIFIER, &own).await);
    pool.close().await;
}

/// An operator's own `DATABASE_URL` with the public app password: the server does not start, whether or not it also
/// has the owner URL. With a password of their own, it starts.
#[tokio::test]
async fn a_public_app_password_in_database_url_is_refused() {
    let pg = Pg::start().await;
    migrate::run(pg.bootstrap())
        .await
        .expect("old-style migrate");
    let public_app = PUBLIC_PASSWORDS.iter().find(|(r, _)| *r == APP).unwrap().1;
    let app_url = |pw: &str| format!("postgres://{APP}:{pw}@127.0.0.1:{}/postgres", pg.port);

    let alone = prepare(lookup(vec![(ENV_DATABASE_URL, app_url(public_app))])).await;
    assert!(alone.is_err(), "DATABASE_URL alone");

    let with_owner = prepare(lookup(vec![
        (ENV_DATABASE_URL, app_url(public_app)),
        (ENV_DATABASE_OWNER_URL, owner_url(&pg)),
    ]))
    .await;
    assert!(with_owner.is_err(), "with the owner URL");
    // The owner URL still closed the owner's and the verifier's public logins on the way.
    assert!(!logs_in(&pg, OWNER, "locksmith-owner-dev-only").await);

    let own = "o".repeat(43); // test-only
    let pool = db_roles::admin_pool(&pg.bootstrap()).await.unwrap();
    db_roles::set_password(&pool, APP, &secrecy::SecretString::from(own.clone()))
        .await
        .unwrap();
    pool.close().await;
    prepare(lookup(vec![(ENV_DATABASE_URL, app_url(&own))]))
        .await
        .expect("starts with the operator's own password");
}
