//! `query_database` through the relay's own checks: who is refused, what is recorded, and that the password stays here.

use std::sync::atomic::AtomicUsize;

use ls_envelope::SecretBytes;
use ls_pg_test::Pg;
use uuid::Uuid;

use super::*;
use crate::approvals::testkit::{APPROVAL, StubApprovals, limits};
use crate::approvals::{Held, Status};
use crate::audit::{CloseReason, EventKind, MemoryAudit, Outcome};
use crate::auth::testkit::StubJwks;
use crate::auth::{AgentAuth, JwksSettings};
use crate::config::{Bindings, PgBinding, PgTls};
use crate::decrypt::testkit::{FakeKms, FakeMaterial, seal};
use crate::decrypt::{CacheSettings, Decryptor, DekCache};
use crate::egress::testkit::StubResolver;
use crate::grants::testkit::StubGrants;
use crate::grants::{Grant, MODE_RELAY};
use crate::pg::{PgClients, PgServer};
use crate::relay::RelayOptions;

const ORG: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000f1);
const AGENT: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000f2);
const DB: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000f3);
const OTHER: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000f4);
const PASSWORD: &str = "canary-tool-Rt9/w+J3=";

fn grant(secret_id: Uuid) -> Grant {
    Grant {
        grant_id: Uuid::now_v7(),
        secret_id,
        secret_public_id: None,
        secret_name: "DB".to_owned(),
        project_name: None,
        environment_name: None,
        mode: MODE_RELAY.to_owned(),
        expires_at: None,
        current_version: None,
        limits: Vec::new(),
        agent_docs: 0,
        limit_grants: Vec::new(),
        scope: None,
    }
}

struct Setup {
    relay: Arc<Relay>,
    grants: Arc<StubGrants>,
    approvals: Arc<StubApprovals>,
    audit: Arc<MemoryAudit>,
}

/// A workspace with the databases `orders` (granted, at `port`), `other` (not granted) and `inside` (granted, at an
/// address the gateway does not reach).
fn setup(port: u16, user: &str, password: &str, audit: MemoryAudit) -> Setup {
    let sealed = seal(ORG, DB, 1, password.as_bytes());
    let dek = sealed.dek;
    let material = Arc::new(FakeMaterial {
        sealed,
        secret: DB,
        version: 1,
        fetches: AtomicUsize::new(0),
    });
    let kms = Arc::new(FakeKms {
        dek: Some(dek),
        calls: AtomicUsize::new(0),
    });
    let cache = Arc::new(DekCache::new(CacheSettings::default()));
    let binding = |name: &str, secret_id, allow_private_hosts| PgBinding {
        read_only: false,
        name: name.to_owned(),
        secret_id,
        version: 1,
        host: "db.test".to_owned(),
        port,
        user: user.to_owned(),
        database: "postgres".to_owned(),
        tls: PgTls::Disable,
        allow_private_hosts,
    };
    let bindings = Bindings {
        org_id: ORG,
        bindings: Vec::new(),
        aws_bindings: Vec::new(),
        gcp_bindings: Vec::new(),
        ssh_bindings: Vec::new(),
        pg: vec![
            binding("orders", DB, true),
            binding("other", OTHER, true),
            binding("inside", DB, false),
            PgBinding {
                read_only: true,
                ..binding("reports", DB, true)
            },
        ],
        git_bindings: Vec::new(),
        mcp_upstreams: Vec::new(),
    };
    let grants = Arc::new(StubGrants::default());
    grants.set(AGENT, vec![grant(DB)]);
    let (audit, approvals) = (Arc::new(audit), Arc::new(StubApprovals::default()));
    let auth = AgentAuth::new(
        ORG,
        Arc::new(StubJwks::with(Vec::new())),
        JwksSettings::default(),
    );
    let connector = Connector::new(ls_http::tls_config().unwrap()).unwrap();
    let relay = Relay::new(
        Arc::new(auth),
        grants.clone(),
        bindings,
        Decryptor::new(ORG, material, kms, cache),
        Arc::new(StubResolver::with(&[(
            "db.test",
            "127.0.0.1".parse().unwrap(),
        )])),
        audit.clone(),
        RelayOptions::default(),
    )
    .with_approvals(approvals.clone())
    .with_console_links(crate::approvals::testkit::console())
    .with_databases(Databases {
        watch_interval: Duration::from_millis(100),
        ..Databases::new(Arc::new(connector))
    });
    Setup {
        relay: Arc::new(relay),
        grants,
        approvals,
        audit,
    }
}

impl Setup {
    async fn call(&self, args: Value) -> Result<CallToolResult, McpError> {
        let agent = AgentIdentity {
            agent_id: AGENT,
            org_id: ORG,
            session: Default::default(),
        };
        let args = args.as_object().cloned();
        crate::mcp_tools::call(Some(&self.relay), &agent, "query_database", args).await
    }

    async fn error(&self, args: Value) -> Value {
        let result = self.call(args).await.unwrap();
        ls_mcp_server::error_body(&result).expect("an error")["error"].clone()
    }

    async fn code(&self, sql: &str) -> Value {
        let args = json!({"database": "orders", "sql": sql, "write": true});
        self.error(args).await["code"].clone()
    }

    async fn rows(&self, sql: &str) -> Value {
        let result = self
            .call(json!({"database": "orders", "sql": sql}))
            .await
            .unwrap();
        result.structured_content.expect("an answer")["rows"].clone()
    }

    fn kinds(&self) -> Vec<EventKind> {
        self.audit.events().into_iter().map(|e| e.kind).collect()
    }
}

/// The table `t`, and the user `agent` who may use it.
async fn prepare(pg: &Pg, table: &str) {
    let hosts = crate::internal_hosts::InternalHosts::parse("127.0.0.1").unwrap();
    let server = PgServer {
        host: "127.0.0.1".to_owned(),
        port: pg.port,
        tls: PgTls::Disable,
    };
    let password = SecretBytes::new(ls_pg_test::BOOTSTRAP_PASSWORD.as_bytes().to_vec());
    let mut admin = PgClients::new(Arc::new(hosts))
        .unwrap()
        .open(&server, &pg.database, "postgres", &password)
        .await
        .unwrap();
    let sql =
        format!("CREATE ROLE agent LOGIN PASSWORD '{PASSWORD}'; {table}; GRANT ALL ON t TO agent");
    admin.run(&sql).await.unwrap();
}

/// A port nobody listens on: a test that reaches it fails as `upstream_unreachable`.
const NOWHERE: u16 = 1;

#[tokio::test]
async fn an_agent_without_access_reaches_nothing() {
    let s = setup(NOWHERE, "agent", PASSWORD, MemoryAudit::default());
    let ask = |database: &str| json!({"database": database, "sql": "SELECT 1"});
    let e = s.error(ask("nope")).await;
    assert_eq!(
        (&e["code"], &e["status"]),
        (&json!("unknown_database"), &json!(404))
    );
    assert!(s.kinds().is_empty(), "no secret to name in the audit log");
    assert_eq!(s.error(ask("other")).await["code"], "no_grant");
    assert_eq!(s.error(ask("inside")).await["code"], "denied");
    assert_eq!(
        s.kinds(),
        [
            EventKind::DbDenied(Outcome::NoGrant),
            EventKind::DbDenied(Outcome::DeniedAddress)
        ]
    );

    // The agent learns the name to ask for, and where it leads.
    let agent = AgentIdentity {
        agent_id: AGENT,
        org_id: ORG,
        session: Default::default(),
    };
    let keys = crate::mcp_tools::call(Some(&s.relay), &agent, "list_my_keys", None).await;
    let key = keys.unwrap().structured_content.unwrap()["items"][0].clone();
    assert_eq!(key["database"], "orders");
    assert_eq!(
        key["allowed_origin"],
        "postgresql://agent@db.test:1/postgres"
    );

    // Arguments that can't be right are refused before anything is read.
    for bad in [
        json!({"database": "orders"}),
        json!({"database": "orders", "sql": " \n"}),
        json!({"database": "orders", "sql": "SELECT '\u{0}'"}),
        json!({"database": "orders", "sql": "x".repeat(MAX_SQL + 1)}),
        json!({"database": "orders", "sql": "SELECT 1", "max_rows": 0}),
        json!({"database": "orders", "sql": "SELECT 1", "max_rows": 1001}),
        json!({"database": "orders", "sql": "SELECT 1", "host": "elsewhere"}),
    ] {
        assert!(s.call(bad).await.is_err());
    }
    assert_eq!(s.kinds().len(), 2);
}

#[tokio::test]
async fn a_limit_that_asks_a_person_holds_the_database() {
    let s = setup(NOWHERE, "agent", PASSWORD, MemoryAudit::default());
    let mut held = grant(DB);
    held.limits = vec![limits("allow", "approve", "allow")];
    s.grants.set(AGENT, vec![held]);
    let ask = json!({"database": "orders", "sql": "SELECT 1"});
    s.approvals.answers(Held::Waiting);
    let e = s.error(ask.clone()).await;
    assert_eq!(
        (&e["code"], &e["approval_id"]),
        (&json!("approval_required"), &json!(APPROVAL))
    );
    assert!(e["approval_url"].as_str().unwrap().contains(APPROVAL));
    s.approvals.answers(Held::Denied);
    assert_eq!(s.error(ask.clone()).await["code"], "approval_denied");
    assert!(
        s.kinds()
            .iter()
            .all(|k| *k == EventKind::DbDenied(Outcome::Denied))
    );
    // Approved, it goes on to the database, which is not there.
    s.approvals.answers(Held::Pass);
    *s.approvals.status.lock().unwrap() = Some(Status::Approved);
    assert_eq!(s.error(ask).await["code"], "upstream_unreachable");
    let opened = s
        .audit
        .events()
        .into_iter()
        .find(|e| e.kind == EventKind::DbOpened);
    assert_eq!(opened.unwrap().approval_id.as_deref(), Some(APPROVAL));
}

#[tokio::test]
async fn nothing_runs_that_the_gateway_cannot_record_or_keep_secret() {
    let audit = MemoryAudit {
        fail: true,
        ..MemoryAudit::default()
    };
    let s = setup(NOWHERE, "agent", PASSWORD, audit);
    assert_eq!(s.code("SELECT 1").await, "audit_unavailable");
    let s = setup(NOWHERE, "agent", "short", MemoryAudit::default());
    assert_eq!(s.code("SELECT 1").await, "secret_too_short");
    assert!(s.kinds().is_empty());

    let s = setup(NOWHERE, "agent", PASSWORD, MemoryAudit::default());
    let slots = s.relay.databases().unwrap().slots.clone();
    let taken = slots.try_acquire_many(MAX_RUNNING as u32).unwrap();
    assert_eq!(s.code("SELECT 1").await, "too_many_queries");
    drop(taken);
    assert_eq!(s.code("SELECT 1").await, "upstream_unreachable");
    // A database that agents only read refuses to write before anything is opened.
    let opened = s.kinds().len();
    let write = json!({"database": "reports", "sql": "DELETE FROM t", "write": true});
    assert_eq!(s.error(write).await["code"], "read_only_database");
    assert_eq!(s.kinds().len(), opened);
}

#[tokio::test]
async fn an_agent_queries_and_writes_with_a_login_it_never_sees() {
    let pg = Pg::start().await;
    let admin = setup(
        pg.port,
        "postgres",
        ls_pg_test::BOOTSTRAP_PASSWORD,
        MemoryAudit::default(),
    );
    assert_eq!(admin.code("SELECT 1").await, "superuser_refused");
    prepare(&pg, "CREATE TABLE t (id int PRIMARY KEY, note text)").await;
    let wrong = setup(pg.port, "agent", "wrong-password", MemoryAudit::default());
    assert_eq!(wrong.code("SELECT 1").await, "sign_in_refused");

    // The secret may be the whole URL an application uses. Only its password counts.
    let url = "postgresql://someone:canary-tool-Rt9%2Fw+J3=@elsewhere.test/other";
    let s = setup(pg.port, "agent", url, MemoryAudit::default());
    let insert = "INSERT INTO t VALUES (1, 'a'), (2, NULL)";
    let e = s.error(json!({"database": "orders", "sql": insert})).await;
    assert_eq!(
        (&e["code"], &e["sqlstate"]),
        (&json!("query_failed"), &json!("25006"))
    );
    assert!(e["next_step"].as_str().unwrap().contains("write"));
    let saved = s
        .call(json!({"database": "orders", "sql": insert, "write": true}))
        .await
        .unwrap()
        .structured_content
        .unwrap();
    assert_eq!(
        (&saved["rows_affected"], &saved["saved"]),
        (&json!(2), &json!(true))
    );
    assert_eq!(
        s.rows("SELECT * FROM t ORDER BY id").await,
        json!([["1", "a"], ["2", null]])
    );

    // The server repeats what it is told; the password does not come back in it.
    let echo = format!("SELECT '{PASSWORD}' AS \"{PASSWORD}\", 'kept'");
    let answer = s
        .call(json!({"database": "orders", "sql": echo}))
        .await
        .unwrap();
    let text = serde_json::to_string(&answer).unwrap();
    assert!(text.contains("kept") && !text.contains("canary-tool"));
    let e = s
        .error(json!({"database": "orders", "sql": format!("SELECT '{PASSWORD}'::int")}))
        .await;
    assert_eq!(e["sqlstate"], "22P02");
    assert!(!e.to_string().contains("canary-tool"));

    // Each of the queries is one session in the audit log, ended.
    let kinds = s.kinds();
    assert_eq!(kinds.len(), 10);
    for pair in kinds.chunks(2) {
        assert_eq!(pair[0], EventKind::DbOpened);
        let EventKind::DbClosed(end) = &pair[1] else {
            panic!("{pair:?}")
        };
        assert_eq!(end.reason, CloseReason::ClientClosed);
        assert!(end.bytes_in > 0 && end.bytes_out > 0);
    }
}

#[tokio::test]
async fn taking_access_away_ends_a_running_write_unsaved() {
    let pg = Pg::start().await;
    prepare(&pg, "CREATE TABLE t (id int)").await;
    let s = setup(pg.port, "agent", PASSWORD, MemoryAudit::default());
    let slow = s.code("WITH x AS (INSERT INTO t VALUES (1)) SELECT pg_sleep(3)");
    let revoke = async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        s.grants.set(AGENT, Vec::new());
    };
    assert_eq!(tokio::join!(slow, revoke).0, "access_ended");
    assert!(matches!(
        s.kinds()[..],
        [EventKind::DbOpened, EventKind::DbClosed(end)] if end.reason == CloseReason::Revoked
    ));
    tokio::time::sleep(Duration::from_secs(4)).await;
    s.grants.set(AGENT, vec![grant(DB)]);
    assert_eq!(s.rows("SELECT count(*) FROM t").await, json!([["0"]]));
}
