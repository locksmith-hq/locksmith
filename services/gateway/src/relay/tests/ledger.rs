//! The ledger hears of a call before the secret is used.

use super::*;

/// Spec "Ledger unavailable": the attempt cannot be appended, so the call is refused with
/// `503` before any material fetch, unwrap or upstream call. A refusal is still a refusal.
#[tokio::test]
async fn attempt_append_failure_is_503_before_unwrap() {
    for setup in [
        Setup {
            attempt_fails: true,
            ..Setup::default()
        },
        Setup {
            audit_fails: true,
            ..Setup::default()
        },
    ] {
        let h = harness(setup).await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("fine"))
            .mount(&h.upstream)
            .await;
        let (status, raw) = h.relay_get(SECRET, &format!("{}/x", h.origin())).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(String::from_utf8_lossy(&raw).contains("\"audit_unavailable\""));
        assert_eq!(h.kms_calls().await, 0, "no KMS decrypt call");
        assert_eq!(Harness::hits(&h.cp).await, 0, "no material fetch");
        assert_eq!(Harness::hits(&h.upstream).await, 0, "no upstream call");
        assert!(
            h.audit
                .events()
                .iter()
                .all(|e| e.kind != EventKind::Attempt)
        );
        let (status, _) = h.relay_get(SECRET, "http://evil.test/x").await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
}

/// The outcome is retried (3 times) and lands once; past the retries a successful response
/// is withheld and the attempt stays open in the ledger.
#[tokio::test]
async fn outcome_append_is_retried_then_withholds() {
    let h = harness(Setup {
        outcome_fails_first: 3,
        ..Setup::default()
    })
    .await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_string("fine"))
        .mount(&h.upstream)
        .await;
    let (status, _) = h.relay_get(SECRET, &format!("{}/x", h.origin())).await;
    assert_eq!(status, StatusCode::OK, "third retry succeeds");
    assert_eq!(
        h.audit.tries(),
        1 + 4,
        "attempt, then outcome tried 4 times"
    );
    assert_eq!(h.outcomes(), ["ok"]);
    h.assert_audit_clean();

    let h = harness(Setup {
        outcome_fails_first: 4,
        ..Setup::default()
    })
    .await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_string("fine"))
        .mount(&h.upstream)
        .await;
    let (status, raw) = h.relay_get(SECRET, &format!("{}/x", h.origin())).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(String::from_utf8_lossy(&raw).contains("audit_failed"));
    assert!(!String::from_utf8_lossy(&raw).contains("fine"));
    assert_eq!(h.audit.tries(), 1 + 4, "no fifth outcome try");
    assert_eq!(
        h.audit.events().iter().map(|e| e.kind).collect::<Vec<_>>(),
        [EventKind::Attempt],
        "the attempt stays open"
    );
}

// S5 task 3.2: the relay against the real control plane and its Postgres ledger.

/// Test-only service token shared by the gateway and the in-process control plane.
const SERVICE_TOKEN: &str = "test-only-gateway-service-token-0123456789";

/// A migrated `postgres:18` (ls-pg-test; needs Docker) with [`ORG`] created, and the control
/// plane serving it on a local port with [`SERVICE_TOKEN`].
pub(super) struct Ledger {
    pg: ls_pg_test::Pg,
    db: Database,
    url: Url,
    server: tokio::task::JoinHandle<()>,
}

impl Ledger {
    pub(super) async fn start() -> Self {
        let pg = ls_pg_test::Pg::start().await;
        ls_control_plane::migrate::run(pg.bootstrap())
            .await
            .expect("migrate");
        let mut admin = pg.admin().await;
        sql::query("INSERT INTO orgs (id, name) VALUES ($1, 'ledger-org')")
            .bind(ORG)
            .execute(&mut admin)
            .await
            .unwrap();
        let db = Database::connect_lazy(pg.app(), PoolSettings::default());
        let state =
            ls_control_plane::app::AppState::new(false, Arc::new(ReadyFlag::new(true)), db.clone())
                .with_service_token(ServiceToken::new(SecretString::from(SERVICE_TOKEN)));
        let app = ls_control_plane::app::build(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Self {
            pg,
            db,
            url,
            server,
        }
    }

    pub(super) fn sink(&self) -> Arc<dyn AuditSink> {
        http_sink(self.url.clone())
    }

    /// [`ORG`]'s ledger as the app role (RLS applies).
    pub(super) async fn records(&self) -> Vec<ls_audit::Record> {
        self.db
            .with_org(ORG, |c| {
                Box::pin(async move { ls_audit::pg::records_in_tx(c, ORG).await })
            })
            .await
            .unwrap()
    }

    /// `gateway_audit` rows in every org, as the bootstrap superuser (no RLS).
    async fn legacy_rows(&self) -> i64 {
        let mut admin = self.pg.admin().await;
        sql::query_scalar("SELECT count(*) FROM gateway_audit")
            .fetch_one(&mut admin)
            .await
            .unwrap()
    }

    /// Every stored ledger row as text, as the bootstrap superuser.
    pub(super) async fn ledger_text(&self) -> String {
        let mut admin = self.pg.admin().await;
        let text: Option<String> =
            sql::query_scalar("SELECT string_agg(t::text, E'\\n') FROM audit_events t")
                .fetch_one(&mut admin)
                .await
                .unwrap();
        text.unwrap_or_default()
    }
}

impl Drop for Ledger {
    fn drop(&mut self) {
        self.server.abort();
    }
}

fn http_sink(base: Url) -> Arc<dyn AuditSink> {
    Arc::new(HttpAudit::new(Arc::new(
        ControlPlane::new(base, ORG, SERVICE_TOKEN.to_owned().into()).unwrap(),
    )))
}

pub(super) fn attr<'a>(r: &'a ls_audit::Record, key: &str) -> Option<&'a str> {
    r.attrs
        .as_ref()?
        .entries()
        .iter()
        .find(|(k, _, _)| k == key)
        .map(|(_, _, v)| v.as_str())
}

/// Spec "Audit events per call": an allowed call appends `relay.attempt` and
/// `relay.outcome` (`ok`), a refused call appends `relay.denied`, the chain is intact,
/// `gateway_audit` gains no rows and no event holds the canary.
#[tokio::test]
async fn relay_events_land_in_the_ledger() {
    let l = Ledger::start().await;
    let h = harness(Setup {
        audit: Some(l.sink()),
        ..Setup::default()
    })
    .await;
    Mock::given(method("GET"))
        .and(path("/v1/charge"))
        .respond_with(ResponseTemplate::new(200).set_body_string(injected()))
        .mount(&h.upstream)
        .await;
    let (status, raw) = h
        .relay_get(SECRET, &format!("{}/v1/charge?q=1", h.origin()))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_clean("allowed response", &raw);
    let evil = format!("http://{}.evil.test/x", hex(VALUE));
    let (status, _) = h.relay_get(SECRET, &evil).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let rows = l.records().await;
    let got: Vec<(&str, &str)> = rows
        .iter()
        .map(|r| (r.kind.as_str(), r.outcome.as_str()))
        .collect();
    assert_eq!(
        got,
        [
            ("relay.attempt", "pending"),
            ("relay.outcome", "ok"),
            ("relay.denied", "denied"),
        ]
    );
    for r in &rows {
        assert_eq!(r.actor, format!("agent:{AGENT}"));
        assert_eq!(r.target.as_deref(), Some(&*format!("secret:{SECRET}")));
        assert_eq!(attr(r, "version"), Some("1"));
        assert_eq!(attr(r, "method"), Some("get"));
    }
    let port = h.upstream.address().port().to_string();
    assert_eq!(attr(&rows[0], "host"), Some("upstream.test"));
    assert_eq!(attr(&rows[0], "port"), Some(port.as_str()));
    assert_eq!(attr(&rows[1], "status"), Some("200"));
    let attempt_id = rows[0].id.to_string();
    assert_eq!(attr(&rows[1], "attempt_id"), Some(attempt_id.as_str()));
    assert_eq!(
        attr(&rows[2], "host"),
        None,
        "a refused host is not recorded"
    );
    let walk = ls_audit::verify(rows.iter().map(ls_audit::Record::link), &[]);
    assert!(walk.ok(), "{walk:?}");

    assert_eq!(l.legacy_rows().await, 0, "no legacy rows");
    let text = l.ledger_text().await;
    assert!(
        !text.contains("evil"),
        "no caller-chosen host in the ledger"
    );
    assert_clean("ledger", text.as_bytes());
}

/// Spec "Ledger unavailable": the append endpoint is unreachable or answers `5xx`, so the
/// relay is `503` with no KMS decrypt call, no material fetch and no upstream request.
#[tokio::test]
async fn unreachable_ledger_is_503_before_unwrap() {
    let failing = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&failing)
        .await;
    let dead = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}/", l.local_addr().unwrap())
    };
    for base in [dead, failing.uri()] {
        let h = harness(Setup {
            audit: Some(http_sink(base.parse().unwrap())),
            ..Setup::default()
        })
        .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("fine"))
            .mount(&h.upstream)
            .await;
        let (status, raw) = h.relay_get(SECRET, &format!("{}/x", h.origin())).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{base}");
        assert!(String::from_utf8_lossy(&raw).contains("\"audit_unavailable\""));
        assert_clean("503 response", &raw);
        assert_eq!(h.kms_calls().await, 0, "no KMS decrypt call");
        assert_eq!(Harness::hits(&h.cp).await, 0, "no material fetch");
        assert_eq!(Harness::hits(&h.upstream).await, 0, "no upstream request");
    }
    assert_eq!(
        Harness::hits(&failing).await,
        1,
        "the attempt is tried once, not retried"
    );
}

/// The outcome is idempotent on its attempt id through the real endpoint: a resend returns
/// the stored event, a different outcome for the same attempt is refused, an outcome
/// without an attempt id is refused.
#[tokio::test]
async fn outcome_resend_is_idempotent() {
    let l = Ledger::start().await;
    let sink = l.sink();
    let base = RelayEvent {
        kind: EventKind::Attempt,
        agent_id: AGENT,
        secret_id: SECRET,
        version: 1,
        method: Some(Method::Get),
        host: Some("upstream.test".to_owned()),
        port: None,
        status: None,
        attempt_id: None,
        issued: None,
        session: crate::session::Session {
            jti: Some(Uuid::from_u128(9)),
            said: None,
        },
        internal: false,
        refused_by: None,
        approval_id: None,
    };
    let attempt = sink.append(base.clone()).await.unwrap();
    let outcome = RelayEvent {
        kind: EventKind::Outcome(Outcome::Ok),
        status: Some(200),
        attempt_id: Some(attempt),
        ..base.clone()
    };
    let first = sink.append(outcome.clone()).await.unwrap();
    let again = sink.append(outcome.clone()).await.unwrap();
    assert_eq!(first, again, "a resend returns the stored outcome");
    let other = RelayEvent {
        status: Some(500),
        ..outcome.clone()
    };
    assert_eq!(
        sink.append(other).await,
        Err(crate::audit::AuditError::Rejected)
    );
    let unkeyed = RelayEvent {
        attempt_id: None,
        ..outcome
    };
    assert_eq!(
        sink.append(unkeyed).await,
        Err(crate::audit::AuditError::Rejected)
    );
    assert_eq!(l.records().await.len(), 2, "one attempt, one outcome");
}
