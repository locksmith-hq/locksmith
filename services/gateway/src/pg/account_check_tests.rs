//! The check against a real PostgreSQL server, with the binding and the sealed password served by a stand-in control
//! plane.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use ls_pg_test::Pg;
use secrecy::SecretString;
use serde_json::json;
use tower::ServiceExt;
use url::Url;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::*;
use crate::decrypt::testkit::{FakeKms, seal};
use crate::internal_hosts::InternalHosts;

const TOKEN: &str = "test-only-gateway-service-token-0123456789";
const ORG: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000000d1);
const SECRET: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000000d2);
const OTHER: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000000d3);
const PASSWORD: &str = "canary-check-Rt9w";

/// The route for a workspace that saved `user` on `host`:`port`.
async fn app(host: &str, port: u16, database: &str, user: &str, internal: &str) -> Router {
    let cp = MockServer::start().await;
    let sealed = seal(ORG, SECRET, 1, PASSWORD.as_bytes());
    let document = json!({"org_id": ORG, "pg": [{
        "name": "shop", "secret_id": SECRET, "version": 1, "host": host, "port": port, "user": user,
        "database": database, "tls": "verify-full", "read_only": true,
    }]});
    for (at, body) in [
        ("/internal/v1/gateway/org-bindings".to_owned(), document),
        (
            format!("/internal/v1/secrets/{SECRET}/versions/1/material"),
            sealed.json(SECRET, 1),
        ),
    ] {
        Mock::given(method("GET"))
            .and(path(at))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&cp)
            .await;
    }
    let url = Url::parse(&cp.uri()).unwrap();
    // The stand-in must outlive the call.
    std::mem::forget(cp);
    let control_plane = ControlPlane::new(url, Uuid::nil(), SecretString::from(TOKEN)).unwrap();
    router(AccountCheckState {
        control_plane: Arc::new(control_plane),
        unwrapper: Arc::new(FakeKms {
            dek: Some(sealed.dek),
            calls: Default::default(),
        }),
        databases: Arc::new(
            PgClients::new(Arc::new(InternalHosts::parse(internal).unwrap())).unwrap(),
        ),
        fixed_org: None,
        local_test_database: true,
    })
}

async fn call(app: Router, secret: Uuid, token: &str) -> (StatusCode, Option<Checked>) {
    let req = Request::post(format!("/internal/v1/database-checks/{secret}/run"))
        .header("x-locksmith-org", ORG.to_string())
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let text = String::from_utf8(body.to_vec()).unwrap();
    assert!(!text.contains("canary"), "{text}");
    (status, serde_json::from_str(&text).ok())
}

async fn error(app: Router, secret: Uuid) -> String {
    let (status, checked) = call(app, secret, TOKEN).await;
    assert_eq!(status, StatusCode::OK);
    let checked = checked.unwrap();
    assert_eq!(checked.account, None);
    checked.error.unwrap()
}

#[tokio::test]
async fn only_the_control_plane_may_ask() {
    let app = app("127.0.0.1", 1, "shop", "agent", "").await;
    let (status, checked) = call(app, SECRET, "not-the-token").await;
    assert_eq!((status, checked), (StatusCode::UNAUTHORIZED, None));
}

#[tokio::test]
async fn a_secret_of_no_database_and_a_private_address_are_refused() {
    let private = || app("127.0.0.1", 5432, "shop", "agent", "");
    assert_eq!(error(private().await, OTHER).await, "not_found");
    assert_eq!(error(private().await, SECRET).await, "address_refused");
}

#[tokio::test]
async fn it_says_what_each_user_may_do() {
    let pg = Pg::start().await;
    let hosts = || "127.0.0.1".to_owned();
    let admin = PgClients::new(Arc::new(InternalHosts::parse(&hosts()).unwrap())).unwrap();
    let server = PgServer {
        host: "127.0.0.1".to_owned(),
        port: pg.port,
        tls: PgTls::Disable,
    };
    let password =
        ls_envelope::SecretBytes::new(ls_pg_test::BOOTSTRAP_PASSWORD.as_bytes().to_vec());
    let mut admin = admin
        .open(&server, &pg.database, ls_pg_test::BOOTSTRAP_USER, &password)
        .await
        .unwrap();
    // Roles belong to the whole server, which other tests may share.
    let role = |name: &str| format!("{name}_{}", pg.database);
    let (reader, column, writer, boss) =
        (role("reader"), role("col"), role("writer"), role("boss"));
    let (root, deputy) = (role("root"), role("deputy"));
    let login = format!("LOGIN PASSWORD '{PASSWORD}'");
    admin
        .run(&format!(
            "CREATE TABLE a (x int, y int); CREATE TABLE b (x int);
             CREATE SCHEMA hidden; CREATE TABLE hidden.c (x int); GRANT ALL ON hidden.c TO PUBLIC;
             CREATE ROLE {reader} {login}; GRANT SELECT ON a, b TO {reader};
             CREATE ROLE {column} {login}; GRANT SELECT (x), UPDATE (y) ON a TO {column};
             CREATE ROLE {writer} {login} CREATEDB; ALTER TABLE b OWNER TO {writer};
             CREATE ROLE {boss} {login} NOINHERIT; GRANT {writer}, pg_read_server_files TO {boss};
             CREATE ROLE {root} {login} SUPERUSER; CREATE ROLE {deputy} {login}; GRANT {root} TO {deputy}"
        ))
        .await
        .unwrap();
    let plain = || Account {
        superuser: false,
        become_superuser: false,
        create_role: false,
        create_db: false,
        bypass_rls: false,
        replication: false,
        server_files: false,
        readable: 0,
        writable: 0,
    };
    for (user, expected) in [
        (
            &reader,
            Account {
                readable: 2,
                ..plain()
            },
        ),
        (
            &column,
            Account {
                readable: 1,
                writable: 1,
                ..plain()
            },
        ),
        (
            &writer,
            Account {
                create_db: true,
                readable: 1,
                writable: 1,
                ..plain()
            },
        ),
        // What it may do after `SET ROLE` counts too.
        (
            &boss,
            Account {
                create_db: true,
                server_files: true,
                readable: 1,
                writable: 1,
                ..plain()
            },
        ),
    ] {
        let app = app("127.0.0.1", pg.port, &pg.database, user, &hosts()).await;
        let (_, checked) = call(app, SECRET, TOKEN).await;
        let checked = checked.unwrap();
        assert_eq!(checked.error, None, "{user}");
        assert_eq!(checked.account.unwrap(), expected, "{user}");
    }

    // A superuser is refused by `query_database`; one who may only become a superuser is not, so the two differ.
    for (user, expected) in [(&root, (true, false)), (&deputy, (false, true))] {
        let app = app("127.0.0.1", pg.port, &pg.database, user, &hosts()).await;
        let account = call(app, SECRET, TOKEN).await.1.unwrap().account.unwrap();
        // A superuser counts as a member of every role, and this server has other superusers.
        let become_superuser = account.become_superuser && !account.superuser;
        assert_eq!((account.superuser, become_superuser), expected, "{user}");
        assert!(account.server_files || user == &deputy);
        assert_eq!((account.readable, account.writable), (3, 3), "{user}");
    }

    let missing = app("127.0.0.1", pg.port, "no_such_db", &reader, &hosts()).await;
    assert_eq!(error(missing, SECRET).await, "database_missing");
    let nobody = app("127.0.0.1", pg.port, &pg.database, "nobody_here", &hosts()).await;
    assert_eq!(error(nobody, SECRET).await, "sign_in_refused");
    let nowhere = app("127.0.0.1", 1, &pg.database, &reader, &hosts()).await;
    assert_eq!(error(nowhere, SECRET).await, "unreachable");

    // The server stopped a slow statement: it did answer as PostgreSQL does.
    let slow = "BEGIN; SET LOCAL statement_timeout = 1; SELECT pg_sleep(5)";
    assert_eq!(admin.run(slow).await.map_err(slug).err(), Some("timeout"));

    admin
        .run(&format!(
            "ROLLBACK; ALTER TABLE b OWNER TO CURRENT_USER;
             DROP OWNED BY {reader}, {column}, {writer}, {boss}; DROP ROLE {boss}, {reader}, {column}, {writer};
             DROP ROLE {deputy}, {root}"
        ))
        .await
        .unwrap();
    admin.close().await;
}
