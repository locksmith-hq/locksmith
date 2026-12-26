//! One statement of an agent, against a real Postgres.

use std::sync::Arc;

use ls_envelope::SecretBytes;
use ls_pg_test::Pg;

use super::*;
use crate::config::PgTls;
use crate::internal_hosts::InternalHosts;
use crate::pg::client::{PgClients, PgServer};

const PASSWORD: &str = "canary-query-Vb7/n+K4=";

struct Db {
    clients: PgClients,
    server: PgServer,
    pg: Pg,
}

impl Db {
    /// A server with a user that owns the table `t` (one row) and is no superuser.
    async fn start() -> Self {
        let pg = Pg::start().await;
        let hosts = Arc::new(InternalHosts::parse("127.0.0.1").unwrap());
        let this = Self {
            clients: PgClients::new(hosts).unwrap(),
            server: PgServer {
                host: "127.0.0.1".to_owned(),
                port: pg.port,
                tls: PgTls::Disable,
            },
            pg,
        };
        let mut admin = this.open("postgres", ls_pg_test::BOOTSTRAP_PASSWORD).await;
        admin
            .run(&format!(
                "CREATE ROLE agent LOGIN PASSWORD '{PASSWORD}'; CREATE SCHEMA app AUTHORIZATION agent; \
                 ALTER ROLE agent SET search_path = app; SET ROLE agent; SET search_path = app; \
                 CREATE TABLE t (id int PRIMARY KEY, note text); INSERT INTO t VALUES (1, 'first')"
            ))
            .await
            .unwrap();
        this
    }

    async fn open(&self, user: &str, password: &str) -> PgClient {
        let password = SecretBytes::new(password.as_bytes().to_vec());
        self.clients
            .open(&self.server, &self.pg.database, user, &password)
            .await
            .unwrap()
    }

    async fn ask(&self, statement: Statement<'_>) -> Result<Answer, QueryError> {
        let client = self.open("agent", PASSWORD).await;
        client.query(&statement, &SessionStats::default()).await
    }

    async fn read(&self, sql: &str) -> Result<Answer, QueryError> {
        self.ask(statement(sql)).await
    }

    async fn write(&self, sql: &str) -> Result<Answer, QueryError> {
        self.ask(Statement {
            write: true,
            ..statement(sql)
        })
        .await
    }

    async fn ids(&self) -> Vec<String> {
        let rows = self
            .read("SELECT id FROM t ORDER BY id")
            .await
            .ok()
            .unwrap();
        rows.rows.into_iter().flatten().flatten().collect()
    }
}

fn statement(sql: &str) -> Statement<'_> {
    Statement {
        sql,
        max_rows: 3,
        timeout: Duration::from_secs(10),
        write: false,
    }
}

fn code(answer: Result<Answer, QueryError>) -> String {
    match answer {
        Ok(a) => format!("{a:?}"),
        Err(QueryError::Server(e)) => e.code,
        Err(QueryError::Copy) => "copy".into(),
        Err(QueryError::Superuser) => "superuser".into(),
        Err(QueryError::Timeout) => "timeout".into(),
        Err(QueryError::Broken) => "broken".into(),
        Err(QueryError::Unknown) => "unknown".into(),
    }
}

fn some(texts: &[&str]) -> Vec<Option<String>> {
    texts.iter().map(|t| Some((*t).to_owned())).collect()
}

#[tokio::test]
async fn a_query_answers_names_and_rows_up_to_its_limits() {
    let db = Db::start().await;
    let a = db
        .read("SELECT 1 AS n, NULL AS n, 'a''b' AS \"odd name\", true")
        .await
        .ok()
        .unwrap();
    assert_eq!(a.columns, ["n", "n", "odd name", "?column?"]);
    assert_eq!(
        a.rows,
        [vec![
            Some("1".into()),
            None,
            Some("a'b".into()),
            Some("t".into())
        ]]
    );
    assert_eq!(
        (a.truncated, a.command.as_deref()),
        (None, Some("SELECT 1"))
    );

    // As many rows as asked for is all of them; one more says so.
    let a = db.read("SELECT generate_series(1, 3)").await.ok().unwrap();
    assert_eq!((a.rows.len(), a.truncated), (3, None));
    let a = db.read("SELECT generate_series(1, 4)").await.ok().unwrap();
    assert_eq!((a.rows.len(), a.truncated), (3, Some(Truncated::Rows)));

    // Too much text: the rows that fit, whether one row is too long or many add up.
    let a = db
        .read("SELECT repeat('x', 400000) FROM generate_series(1, 3)")
        .await
        .ok()
        .unwrap();
    assert_eq!((a.rows.len(), a.truncated), (2, Some(Truncated::Size)));
    let a = db.read("SELECT repeat('x', 5000000)").await.ok().unwrap();
    assert_eq!((a.rows.len(), a.truncated), (0, Some(Truncated::Size)));

    // Nothing to answer with.
    assert_eq!(db.read("-- nothing").await.ok(), Some(Answer::default()));
    let slow = Statement {
        timeout: Duration::from_millis(100),
        ..statement("SELECT pg_sleep(30)")
    };
    assert_eq!(code(db.ask(slow).await), "57014");
    let e = db.read("SELECT nope FROM t").await.err();
    let Some(QueryError::Server(e)) = e else {
        panic!("not refused by the server")
    };
    assert_eq!((e.code.as_str(), e.position), ("42703", Some(8)));
    assert!(e.message.contains("nope"), "{}", e.message);
}

#[tokio::test]
async fn a_read_changes_nothing_however_it_is_written() {
    let db = Db::start().await;
    for (sql, refused) in [
        ("INSERT INTO t VALUES (2)", "25006"),
        (
            "WITH x AS (DELETE FROM t RETURNING id) SELECT * FROM x",
            "25006",
        ),
        // A second statement never gets in.
        ("COMMIT; DROP SCHEMA app CASCADE", "42601"),
        ("SELECT 1; DELETE FROM t", "42601"),
        // The transaction can't be made to write, or ended from inside.
        ("SET TRANSACTION READ WRITE", "25001"),
        (
            "DO $$ BEGIN SET TRANSACTION READ WRITE; DELETE FROM app.t; END $$",
            "25001",
        ),
        (
            "DO $$ BEGIN PERFORM set_config('transaction_read_only', 'off', false); DELETE FROM app.t; END $$",
            "25001",
        ),
        ("DO $$ BEGIN COMMIT; DELETE FROM app.t; END $$", "2D000"),
        ("COPY t TO STDOUT", "copy"),
        ("COPY t FROM STDIN", "25006"),
        ("SELECT $1::int", "08P01"),
    ] {
        assert_eq!(code(db.read(sql).await), refused, "{sql}");
    }
    // Ending the transaction is all that such a statement does.
    assert!(db.read("COMMIT").await.is_ok());
    assert_eq!(db.ids().await, ["1"]);

    let admin = db.open("postgres", ls_pg_test::BOOTSTRAP_PASSWORD).await;
    let answer = admin
        .query(&statement("SELECT 1"), &SessionStats::default())
        .await;
    assert_eq!(code(answer), "superuser");
}

#[tokio::test]
async fn a_write_is_saved_whole_or_not_at_all() {
    let db = Db::start().await;
    let a = db
        .write("INSERT INTO t VALUES (2), (3)")
        .await
        .ok()
        .unwrap();
    assert_eq!(
        (a.command.as_deref(), a.rows.len()),
        (Some("INSERT 0 2"), 0)
    );
    // More rows come back than are shown: all of them are saved.
    let a = db
        .write("INSERT INTO t SELECT generate_series(4, 9) RETURNING id")
        .await
        .ok()
        .unwrap();
    assert_eq!(a.rows, [some(&["4"]), some(&["5"]), some(&["6"])]);
    assert_eq!(a.truncated, Some(Truncated::Rows));
    let a = db
        .write("UPDATE t SET note = repeat('x', 600000) WHERE id < 4 RETURNING note")
        .await
        .ok()
        .unwrap();
    assert_eq!((a.rows.len(), a.truncated), (1, Some(Truncated::Size)));
    assert_eq!(
        db.read("SELECT count(*) FROM t WHERE length(note) = 600000")
            .await
            .ok()
            .unwrap()
            .rows,
        [some(&["3"])]
    );
    assert_eq!(
        db.read("SELECT count(*) FROM t").await.ok().unwrap().rows,
        [some(&["9"])]
    );

    // A SELECT that writes through a function runs for every row too, not only for the ones that are shown.
    db.write("CREATE TABLE seen (id int)").await.ok().unwrap();
    db.write(
        "CREATE FUNCTION see(n int) RETURNS int LANGUAGE sql VOLATILE AS 'INSERT INTO seen VALUES (n) RETURNING id'",
    )
    .await
    .ok()
    .unwrap();
    let a = db
        .write("SELECT see(n) FROM generate_series(1, 50) n")
        .await
        .ok()
        .unwrap();
    assert_eq!((a.rows.len(), a.truncated), (3, Some(Truncated::Rows)));
    assert_eq!(a.command.as_deref(), Some("SELECT 50"));
    assert_eq!(
        db.read("SELECT count(*) FROM seen")
            .await
            .ok()
            .unwrap()
            .rows,
        [some(&["50"])]
    );

    assert_eq!(
        code(db.write("INSERT INTO t VALUES (10), (1)").await),
        "23505"
    );
    assert_eq!(code(db.write("DELETE FROM t; SELECT 1").await), "42601");
    assert_eq!(code(db.write("VACUUM t").await), "25001");
    assert_eq!(code(db.write("COPY t FROM STDIN").await), "copy");
    let gone = "WITH d AS (DELETE FROM t RETURNING id) SELECT pg_terminate_backend(pg_backend_pid()) FROM d";
    assert_eq!(code(db.write(gone).await), "broken");
    assert_eq!(
        db.read("SELECT count(*) FROM t").await.ok().unwrap().rows,
        [some(&["9"])]
    );

    // Refused, or cut off, only when it is saved.
    db.write(
        "CREATE TABLE late (id int, CONSTRAINT once UNIQUE (id) DEFERRABLE INITIALLY DEFERRED)",
    )
    .await
    .ok()
    .unwrap();
    assert_eq!(
        code(db.write("INSERT INTO late VALUES (1), (1)").await),
        "23505"
    );
    db.write(
        "CREATE FUNCTION cut() RETURNS trigger LANGUAGE plpgsql AS \
         $$ BEGIN PERFORM pg_terminate_backend(pg_backend_pid()); RETURN NULL; END $$",
    )
    .await
    .ok()
    .unwrap();
    db.write(
        "CREATE CONSTRAINT TRIGGER cut AFTER INSERT ON late DEFERRABLE INITIALLY DEFERRED \
         FOR EACH ROW EXECUTE FUNCTION cut()",
    )
    .await
    .ok()
    .unwrap();
    assert_eq!(
        code(db.write("INSERT INTO late VALUES (2)").await),
        "unknown"
    );
}

#[test]
fn a_cut_or_padded_message_is_refused() {
    assert_eq!(row(&[0, 1, 0, 0, 0, 1, b'x']), Some(vec![Some("x".into())]));
    assert_eq!(row(&[0, 1, 0, 0, 0, 1, 0xff]), Some(some(&["\u{fffd}"])));
    for bad in [
        &[0, 1, 0, 0, 0, 2, b'x'][..],
        &[0, 1, 0, 0, 0, 1, b'x', 0],
        &[0, 1, 0xff, 0xff, 0xff, 0xfe],
        &[0],
    ] {
        assert_eq!(row(bad), None);
    }
    let mut one = vec![0, 1, b'n', 0];
    one.extend_from_slice(&[0; 18]);
    assert_eq!(columns(&one), Some(vec!["n".to_owned()]));
    assert_eq!(columns(&one[..20]), None);
    assert_eq!(columns(&[&one[..], &[0]].concat()), None);
}

#[test]
fn the_size_counted_is_the_size_in_json() {
    for text in ["", "plain", "\"q\" \\ \n\t\r", "\u{1}\u{1f}", "é😀"] {
        let json = serde_json::to_string(text).unwrap();
        assert_eq!(written(text), json.len() + 1, "{json}");
    }
}
