//! The gateway's own session, against a real Postgres.

use std::time::Duration;

use ls_pg_test::Pg;
use ls_proxy::db::scram;

use super::*;

const PASSWORD: &str = "canary-client-Zt5/m+R2=";

fn clients(internal: &str) -> PgClients {
    PgClients::new(Arc::new(InternalHosts::parse(internal).unwrap())).unwrap()
}

/// Where the test server is, and its database.
fn server(pg: &Pg, tls: PgTls) -> (PgServer, String) {
    let o = pg.bootstrap();
    (
        PgServer {
            host: "127.0.0.1".to_owned(),
            port: o.get_port(),
            tls,
        },
        o.get_database().unwrap().to_owned(),
    )
}

async fn admin(pg: &Pg) -> PgClient {
    let (server, database) = server(pg, PgTls::Disable);
    let password = SecretBytes::new(ls_pg_test::BOOTSTRAP_PASSWORD.as_bytes().to_vec());
    clients("127.0.0.1")
        .open(&server, &database, "postgres", &password)
        .await
        .unwrap()
}

#[tokio::test]
async fn statements_answer_rows_or_a_code() {
    let pg = Pg::start().await;
    let mut c = admin(&pg).await;
    assert_eq!(
        c.run("SELECT 1, NULL, 'a''b'; SELECT 'second'").await,
        Ok(vec![
            vec![Some("1".into()), None, Some("a'b".into())],
            vec![Some("second".into())]
        ])
    );
    // A refused statement leaves the session usable, and its transaction undone.
    let e = c
        .run("CREATE TABLE client_t (id int); SELECT 1/0")
        .await
        .unwrap_err();
    assert!(matches!(e, PgClientError::Statement(s) if s.as_str() == "22012"));
    assert_eq!(
        c.run("SELECT to_regclass('client_t')").await,
        Ok(vec![vec![None]])
    );
    // Whatever is quoted stays one value.
    let odd = r#"it's "odd" \' $$; --"#;
    assert_eq!(
        c.run(&format!(
            "SELECT {} AS {}",
            quote_literal(odd),
            quote_ident(odd)
        ))
        .await,
        Ok(vec![vec![Some(odd.into())]])
    );
    // A call given up halfway leaves an answer nobody read: the session is over.
    let slow = tokio::time::timeout(Duration::from_millis(50), c.run("SELECT pg_sleep(1)")).await;
    assert!(slow.is_err());
    assert_eq!(c.run("SELECT 1").await, Err(PgClientError::Broken));
}

#[tokio::test]
async fn a_login_made_with_a_verifier_signs_in_with_its_password() {
    let pg = Pg::start().await;
    let (server, database) = server(&pg, PgTls::Disable);
    let login = format!("client_{}", uuid::Uuid::new_v4().simple());
    let mut c = admin(&pg).await;
    let verifier = scram::verifier(PASSWORD.as_bytes());
    c.run(&format!(
        "CREATE ROLE {} LOGIN PASSWORD {}",
        quote_ident(&login),
        quote_literal(&verifier)
    ))
    .await
    .unwrap();

    let all = clients("127.0.0.1");
    let right = SecretBytes::new(PASSWORD.as_bytes().to_vec());
    let mut own = all.open(&server, &database, &login, &right).await.unwrap();
    assert_eq!(
        own.run("SELECT current_user").await,
        Ok(vec![vec![Some(login.clone())]])
    );
    own.close().await;
    let wrong = SecretBytes::new(b"wrong".to_vec());
    let refused = all.open(&server, &database, &login, &wrong).await;
    assert!(
        matches!(refused, Err(PgClientError::SignIn(Some(s))) if s.as_str() == "28P01"),
        "{refused:?}"
    );
    c.run(&format!("DROP ROLE {}", quote_ident(&login)))
        .await
        .unwrap();
}

#[tokio::test]
async fn only_allowed_addresses_and_the_asked_tls_are_used() {
    let pg = Pg::start().await;
    let (plain, database) = server(&pg, PgTls::Disable);
    let password = SecretBytes::new(PASSWORD.as_bytes().to_vec());
    let open = async |internal: &str, server: &PgServer| {
        clients(internal)
            .open(server, &database, "postgres", &password)
            .await
            .err()
    };
    assert_eq!(open("", &plain).await, Some(PgClientError::Address));
    let metadata = PgServer {
        host: "169.254.169.254".to_owned(),
        ..plain.clone()
    };
    assert_eq!(
        open("169.254.0.0/24", &metadata).await,
        Some(PgClientError::Address)
    );
    // The test server offers no TLS: there is no fallback to a plain connection.
    let tls = PgServer {
        tls: PgTls::Require,
        ..plain
    };
    assert_eq!(
        open("127.0.0.1", &tls).await,
        Some(PgClientError::Unreachable)
    );
}

#[test]
fn a_code_is_read_and_text_is_not() {
    let body = b"SERROR\0VERROR\0C42710\0Mrole \"C\" has PASSWORD 'x'\0\0";
    assert_eq!(SqlState::of(body).unwrap().as_str(), "42710");
    assert_eq!(SqlState::of(b"SERROR\0Mno code\0\0"), None);
    assert_eq!(SqlState::of(b"C4271'\0\0"), None);
}

#[test]
fn a_cut_or_padded_row_is_refused() {
    assert_eq!(row(&[0, 1, 0, 0, 0, 1, b'x']), Some(vec![Some("x".into())]));
    assert_eq!(row(&[0, 1, 0, 0, 0, 2, b'x']), None);
    assert_eq!(row(&[0, 1, 0, 0, 0, 1, b'x', 0]), None);
    assert_eq!(row(&[0, 1, 0xff, 0xff, 0xff, 0xfe]), None);
}
