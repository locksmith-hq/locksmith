//! Decoy secrets are never served, and security alerts read well, against a real Postgres as the app
//! role (row-level security applies; testcontainers, needs Docker). Planting decoys and the
//! detections are paid features: here a decoy is planted the way a paid build stores one, and an alert
//! is written to the ledger the way a paid build writes one.

mod common;

use std::sync::Arc;

use axum::http::StatusCode;
use common::people::{Person, World};
use ls_audit::{Actor, Attrs, Code, Event, Target, attr, kind, outcome};
use ls_control_plane::audit;
use ls_control_plane::auth::ServiceToken;
use ls_control_plane::db::sql;
use ls_control_plane::kms::DekWrapper;
use ls_envelope::{
    Binding, DataKey, Header, KeyWrapper, Purpose, SecretKey32, WrapError, WrapKeyId, WrappedDek,
};
use secrecy::SecretString;
use serde_json::{Value, json};
use uuid::Uuid;

// Test-only token value.
const TOKEN: &str = "test-only-gateway-service-token-0123456789";

/// A KMS that wraps into a well-formed blob it cannot unwrap.
struct FakeKms;

impl KeyWrapper for FakeKms {
    fn wrap(
        &self,
        _dek: &DataKey,
        binding: &Binding,
    ) -> impl Future<Output = Result<WrappedDek, WrapError>> + Send {
        assert_eq!(binding.purpose, Purpose::DekWrap);
        let key = WrapKeyId::new("gateway", 1).unwrap();
        let mut blob = Header::v1(key.to_key_id()).encode().to_vec();
        blob.extend_from_slice(&[0x5a; 60]);
        async move { WrappedDek::from_bytes(blob) }
    }

    async fn unwrap(
        &self,
        _wrapped: &WrappedDek,
        _binding: &Binding,
    ) -> Result<SecretKey32, WrapError> {
        Err(WrapError::Denied)
    }
}

struct Setup {
    w: World,
    bob: Person,
    agent: Uuid,
    project: Uuid,
    env: Uuid,
    /// A real (standard) secret with one version.
    real: Uuid,
}

async fn setup() -> Setup {
    let kms: Arc<dyn DekWrapper> = Arc::new(FakeKms);
    let w = World::start_with(|s| {
        s.with_kms(kms)
            .with_service_token(ServiceToken::new(SecretString::from(TOKEN)))
    })
    .await;
    let bob = w.person("bob").await;
    let (agent, project, env, real) = (
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
    );
    w.exec(
        "INSERT INTO agents (org_id, id, name) \
         VALUES ($1, $2, 'deploy-bot')",
        &[bob.org, agent],
    )
    .await;
    w.exec(
        "INSERT INTO projects (org_id, id, name) VALUES ($1, $2, 'payments')",
        &[bob.org, project],
    )
    .await;
    w.exec(
        "INSERT INTO environments (org_id, project_id, id, name) VALUES ($1, $2, $3, 'development')",
        &[bob.org, project, env],
    )
    .await;
    w.exec(
        "INSERT INTO secrets (org_id, project_id, environment_id, id, name) \
         VALUES ($1, $2, $3, $4, 'STRIPE_KEY')",
        &[bob.org, project, env, real],
    )
    .await;
    w.exec(
        "INSERT INTO secret_versions (org_id, secret_id, version, ciphertext, wrapped_dek, key_id) \
         VALUES ($1, $2, 1, decode(repeat('01', 48), 'hex'), decode(repeat('09', 80), 'hex'), 'gateway:v1')",
        &[bob.org, real],
    )
    .await;
    Setup {
        w,
        bob,
        agent,
        project,
        env,
        real,
    }
}

async fn ledger(w: &World, org: Uuid, event: Event) {
    w.pg.app_db(Default::default())
        .with_org(org, move |c| {
            Box::pin(async move { audit::append(c, org, &event).await.map(|_| ()) })
        })
        .await
        .map_err(|e: sql::Error| e)
        .unwrap();
}

async fn inbox(w: &World) -> Value {
    w.as_("bob")
        .get("/v1/notifications")
        .await
        .expect(StatusCode::OK)
        .body
}

fn of_kind<'a>(page: &'a Value, kind: &str) -> Vec<&'a Value> {
    page["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|i| i["kind"] == kind)
        .collect()
}

fn count(ledger: &[(String, String, Option<String>, String)], kind: &str) -> usize {
    ledger.iter().filter(|e| e.0 == kind).count()
}

/// A decoy as a paid build stores one: a honey secret with one sealed version.
async fn plant(s: &Setup, name: &str, template: &str) -> Uuid {
    let id = Uuid::now_v7();
    s.w.pg
        .app_db(Default::default())
        .with_org(s.bob.org, {
            let (org, project, env, name, template) = (
                s.bob.org,
                s.project,
                s.env,
                name.to_owned(),
                template.to_owned(),
            );
            move |c| {
                Box::pin(async move {
                    sql::query(
                        "INSERT INTO secrets (org_id, project_id, environment_id, id, name, kind, honey_template) \
                         VALUES ($1, $2, $3, $4, $5, 'honey', $6)",
                    )
                    .bind(org)
                    .bind(project)
                    .bind(env)
                    .bind(id)
                    .bind(name)
                    .bind(template)
                    .execute(&mut *c)
                    .await?;
                    sql::query(
                        "INSERT INTO secret_versions (org_id, secret_id, version, ciphertext, wrapped_dek, key_id) \
                         VALUES ($1, $2, 1, decode(repeat('02', 48), 'hex'), decode(repeat('09', 80), 'hex'), 'gateway:v1')",
                    )
                    .bind(org)
                    .bind(id)
                    .execute(&mut *c)
                    .await?;
                    Ok::<_, sql::Error>(())
                })
            }
        })
        .await
        .unwrap();
    id
}

async fn internal_get(w: &World, org: Uuid, uri: &str) -> common::people::Reply {
    w.anonymous()
        .header("authorization", &format!("Bearer {TOKEN}"))
        .header("x-locksmith-org", &org.to_string())
        .get(uri)
        .await
}

async fn internal_post(w: &World, org: Uuid, uri: &str, body: Value) -> common::people::Reply {
    w.anonymous()
        .header("authorization", &format!("Bearer {TOKEN}"))
        .header("x-locksmith-org", &org.to_string())
        .post(uri, body)
        .await
}

#[tokio::test]
async fn an_agent_reaching_for_a_decoy_is_refused_named_and_reported_once() {
    let s = setup().await;
    let decoy = plant(&s, "GITHUB_TOKEN", "github_pat").await;
    let attempt = json!({
        "kind": "relay.attempt", "outcome": "pending",
        "agent_id": s.agent, "secret_id": decoy, "version": 1,
        "method": "GET", "host": "api.github.com",
    });
    internal_post(
        &s.w,
        s.bob.org,
        "/internal/v1/audit/events",
        attempt.clone(),
    )
    .await
    .expect(StatusCode::CREATED);
    let material = format!("/internal/v1/secrets/{decoy}/versions/1/material");
    let r = internal_get(&s.w, s.bob.org, &material).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    assert!(r.body.get("ciphertext").is_none());

    let l = s.w.ledger(s.bob.org).await;
    let trips: Vec<_> = l.iter().filter(|e| e.0 == "honey.triggered").collect();
    assert_eq!(
        trips.len(),
        1,
        "the material refusal does not report it twice"
    );
    assert_eq!(trips[0].1, format!("agent:{}", s.agent));
    assert_eq!(
        trips[0].2.as_deref(),
        Some(format!("secret:{decoy}").as_str())
    );
    assert!(trips[0].3.contains("relay.attempt"));

    // Every touch is a trip: a second call in the quiet window is counted, as a repeat (`count`).
    // Its material fetch is the same touch and adds nothing.
    internal_post(
        &s.w,
        s.bob.org,
        "/internal/v1/audit/events",
        attempt.clone(),
    )
    .await
    .expect(StatusCode::CREATED);
    let r = internal_get(&s.w, s.bob.org, &material).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    internal_post(&s.w, s.bob.org, "/internal/v1/audit/events", attempt)
        .await
        .expect(StatusCode::CREATED);
    let l = s.w.ledger(s.bob.org).await;
    let trips: Vec<_> = l.iter().filter(|e| e.0 == "honey.triggered").collect();
    assert_eq!(trips.len(), 3, "each touch is a trip");
    assert!(!trips[0].3.contains("\"count\""), "{}", trips[0].3);
    assert!(
        trips[1].3.contains(r#""count": {"int": 2}"#),
        "{}",
        trips[1].3
    );
    assert!(
        trips[2].3.contains(r#""count": {"int": 3}"#),
        "{}",
        trips[2].3
    );

    // A real secret's material is still served.
    let real = format!("/internal/v1/secrets/{}/versions/1/material", s.real);
    internal_get(&s.w, s.bob.org, &real)
        .await
        .expect(StatusCode::OK);

    // The owner hears about it, by the decoy's name and the agent's.
    let page = inbox(&s.w).await;
    let honey = of_kind(&page, "honey.triggered");
    assert_eq!(honey.len(), 1, "a run of touches is told once");
    assert_eq!(honey[0]["payload"]["link"], "/app/scan/decoys");
    let body = honey[0]["body"].as_str().unwrap();
    assert!(
        body.starts_with("deploy-bot used a decoy secret (development / GITHUB_TOKEN)."),
        "{body}"
    );
}

#[tokio::test]
async fn a_material_fetch_alone_trips_as_the_gateway() {
    let s = setup().await;
    let decoy = plant(&s, "SLACK_BOT_TOKEN", "slack_token").await;
    let material = format!("/internal/v1/secrets/{decoy}/versions/1/material");
    for _ in 0..3 {
        let r = internal_get(&s.w, s.bob.org, &material).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    }
    let l = s.w.ledger(s.bob.org).await;
    let trips: Vec<_> = l.iter().filter(|e| e.0 == "honey.triggered").collect();
    assert_eq!(trips.len(), 1);
    assert_eq!(trips[0].1, "service:gateway");
    assert!(trips[0].3.contains("material"));
}

fn alert(org: Uuid, rule: &'static str, subject: &str, count: i64) -> Event {
    let target = match subject.split_once(':') {
        Some(("agent", id)) => Target::Agent(id.parse().unwrap()),
        _ => Target::Org(org),
    };
    Event {
        kind: kind::SECURITY_ALERT,
        actor: Actor::Service(ls_audit::service::SECURITY),
        target: Some(target),
        outcome: outcome::OK,
        attrs: Attrs::new()
            .code(attr::RULE, Code::new(rule))
            .int(attr::COUNT, count)
            .int(attr::THRESHOLD, 2)
            .int(attr::WINDOW_MINUTES, 10)
            .text(attr::SUBJECT, ls_audit::Text::parse(subject).unwrap()),
    }
}

#[tokio::test]
async fn a_security_alert_reaches_the_owner_by_name_and_says_what_to_do() {
    let s = setup().await;
    let agent = format!("agent:{}", s.agent);
    ledger(
        &s.w,
        s.bob.org,
        alert(s.bob.org, "denied_burst", &agent, 12),
    )
    .await;
    let person = format!("user:{}", s.bob.id);
    ledger(
        &s.w,
        s.bob.org,
        alert(s.bob.org, "sign_in_failures", &person, 2),
    )
    .await;
    ledger(
        &s.w,
        s.bob.org,
        alert(s.bob.org, "permission_refusals", &person, 20),
    )
    .await;
    // A rule the open build does not know is still notified, without its words.
    ledger(&s.w, s.bob.org, alert(s.bob.org, "made_up", &agent, 3)).await;

    let page = inbox(&s.w).await;
    let alerts = of_kind(&page, "security.alert");
    assert_eq!(alerts.len(), 4, "{page}");
    let titles: Vec<&str> = alerts
        .iter()
        .map(|a| a["title"].as_str().unwrap())
        .collect();
    assert!(
        titles.contains(&"deploy-bot keeps being refused"),
        "{titles:?}"
    );
    assert!(
        titles.contains(&"Repeated failed sign-ins for bob@acme.test"),
        "{titles:?}"
    );
    assert!(
        titles.contains(&"bob@acme.test keeps trying changes their role does not allow"),
        "{titles:?}"
    );
    assert!(
        titles.contains(&"Security alert about deploy-bot"),
        "{titles:?}"
    );
    for a in &alerts {
        assert_eq!(a["payload"]["link"], "/app/scan/detections");
        assert_eq!(a["level"], "urgent");
    }
    let burst = alerts
        .iter()
        .find(|a| a["title"] == "deploy-bot keeps being refused")
        .unwrap();
    assert!(
        burst["body"]
            .as_str()
            .unwrap()
            .starts_with("Locksmith refused 12 of its requests in a short time."),
        "{burst}"
    );
}

#[tokio::test]
async fn an_agent_that_read_secrets_is_told_with_its_computer_and_a_link_to_the_recording() {
    let s = setup().await;
    let text = |v: &str| ls_audit::Text::parse(v).unwrap();
    for (rule, recording) in [
        ("secret_read", Some("rcd_12ab")),
        ("secret_refused", Some("../../account")),
        ("recorder_quiet", None),
    ] {
        let mut attrs = Attrs::new()
            .code(attr::RULE, Code::new(rule))
            .text(Code::new("computer"), text("dana-laptop"));
        if let Some(id) = recording {
            attrs = attrs.text(Code::new("recording_id"), text(id));
        }
        let event = Event {
            kind: kind::SECURITY_ALERT,
            actor: Actor::Service(ls_audit::service::SECURITY),
            target: Some(Target::Org(s.bob.org)),
            outcome: outcome::OK,
            attrs,
        };
        ledger(&s.w, s.bob.org, event).await;
    }
    let page = inbox(&s.w).await;
    let mut got: Vec<(&str, &str)> = of_kind(&page, "security.alert")
        .into_iter()
        .map(|a| {
            (
                a["title"].as_str().unwrap(),
                a["payload"]["link"].as_str().unwrap(),
            )
        })
        .collect();
    got.sort_unstable();
    assert_eq!(
        got,
        [
            (
                "An agent read secrets on dana-laptop",
                "/access/recordings/rcd_12ab"
            ),
            (
                "An agent tried to read secrets on dana-laptop",
                "/access/computers"
            ),
            (
                "dana-laptop has not sent anything for a week",
                "/access/computers"
            ),
        ]
    );
}

#[tokio::test]
async fn a_secret_that_an_agent_sent_out_is_told_with_its_file_site_and_agent() {
    let s = setup().await;
    let text = |v: &str| ls_audit::Text::parse(v).unwrap();
    let event = Event {
        kind: kind::SECURITY_ALERT,
        actor: Actor::Service(ls_audit::service::SECURITY),
        target: Some(Target::Org(s.bob.org)),
        outcome: outcome::OK,
        attrs: Attrs::new()
            .code(attr::RULE, Code::new("secret_sent"))
            .text(Code::new("computer"), text("dana-laptop"))
            .text(Code::new("agent"), text("Claude Code"))
            .text(Code::new("file"), text("/p/.env"))
            .text(attr::HOST, text("paste.example.com"))
            .text(Code::new("recording_id"), text("rcd_12ab")),
    };
    ledger(&s.w, s.bob.org, event).await;
    let page = inbox(&s.w).await;
    let alerts = of_kind(&page, "security.alert");
    assert_eq!(alerts.len(), 1, "{page}");
    let a = alerts[0];
    assert_eq!(a["title"], "Claude Code sent a secret to paste.example.com");
    assert_eq!(a["level"], "urgent");
    let p = &a["payload"];
    assert_eq!(p["object_name"], "dana-laptop");
    assert_eq!(p["secret_name"], "/p/.env");
    assert_eq!(p["host"], "paste.example.com");
    assert_eq!(p["link"], "/access/recordings/rcd_12ab");
}

#[tokio::test]
async fn a_failing_audit_stream_reaches_the_owner_with_its_host() {
    let s = setup().await;
    let failing = Event {
        kind: kind::AUDIT_STREAM_FAILING,
        actor: Actor::Service(ls_audit::service::AUDIT_STREAM),
        target: Some(Target::Org(s.bob.org)),
        outcome: outcome::ERROR,
        attrs: Attrs::new()
            .id(attr::STREAM_ID, Uuid::new_v4())
            .host(
                attr::HOST,
                ls_audit::Host::parse("siem.example.com").unwrap(),
            )
            .int(attr::STATUS, 401),
    };
    ledger(&s.w, s.bob.org, failing).await;

    let page = inbox(&s.w).await;
    let items = of_kind(&page, "audit_stream.failing");
    assert_eq!(items.len(), 1, "{page}");
    assert_eq!(
        items[0]["title"],
        "Audit streaming to siem.example.com is failing"
    );
    assert_eq!(items[0]["payload"]["host"], "siem.example.com");
    assert_eq!(items[0]["payload"]["link"], "/settings/audit");
    assert_eq!(items[0]["level"], "action");
}

/// `(name, decoy)` of each secret in the setup's environment, listed by `who` in Bob's workspace.
async fn decoy_flags(s: &Setup, who: &str) -> Vec<(String, bool)> {
    let page =
        s.w.as_(who)
            .org(s.bob.org)
            .get(&format!(
                "/v1/projects/{}/environments/{}/secrets",
                s.project, s.env
            ))
            .await
            .expect(StatusCode::OK)
            .body;
    let mut seen: Vec<(String, bool)> = page["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| {
            (
                i["name"].as_str().unwrap().to_owned(),
                i["decoy"].as_bool().unwrap(),
            )
        })
        .collect();
    seen.sort();
    seen
}

#[tokio::test]
async fn only_owners_and_admins_are_told_which_secret_is_a_decoy() {
    let s = setup().await;
    plant(&s, "GITHUB_TOKEN", "github_pat").await;
    let flagged = [
        ("GITHUB_TOKEN".to_owned(), true),
        ("STRIPE_KEY".to_owned(), false),
    ];
    assert_eq!(decoy_flags(&s, "bob").await, flagged);
    let admin = s.w.person("ada").await;
    s.w.plant(s.bob.org, admin.id, "admin").await;
    assert_eq!(decoy_flags(&s, "ada").await, flagged);
    // To a member a decoy reads like any real secret, so it cannot be stepped around.
    let member = s.w.person("mia").await;
    s.w.plant(s.bob.org, member.id, "member").await;
    assert_eq!(
        decoy_flags(&s, "mia").await,
        [
            ("GITHUB_TOKEN".to_owned(), false),
            ("STRIPE_KEY".to_owned(), false)
        ]
    );
}

#[tokio::test]
async fn a_relay_call_that_tries_to_pin_a_decoy_is_one_trip() {
    let s = setup().await;
    let decoy = plant(&s, "GITHUB_TOKEN", "github_pat").await;
    // The gateway's order for a secret with no binding: `relay.attempt`, then the first-use pin.
    let touch = || async {
        internal_post(
            &s.w,
            s.bob.org,
            "/internal/v1/audit/events",
            json!({
                "kind": "relay.attempt", "outcome": "pending",
                "agent_id": s.agent, "secret_id": decoy, "version": 1,
                "method": "GET", "host": "api.github.com",
            }),
        )
        .await
        .expect(StatusCode::CREATED);
        let r = internal_post(
            &s.w,
            s.bob.org,
            "/internal/v1/gateway/org-bindings/pin",
            json!({
                "agent_id": s.agent, "secret_id": decoy, "origin": "https://api.github.com",
                "header": "Authorization", "template": "Bearer {secret}",
            }),
        )
        .await;
        assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.body);
    };
    touch().await;
    touch().await;
    let l = s.w.ledger(s.bob.org).await;
    let trips: Vec<_> = l.iter().filter(|e| e.0 == "honey.triggered").collect();
    assert_eq!(trips.len(), 2, "two calls, two trips: {trips:?}");
    assert!(trips.iter().all(|t| t.3.contains("relay.attempt")));
}

#[tokio::test]
async fn a_decoy_is_never_pinned_on_first_use_and_the_try_trips_it() {
    let s = setup().await;
    let decoy = plant(&s, "GITHUB_TOKEN", "github_pat").await;
    let pin = json!({
        "agent_id": s.agent, "secret_id": decoy, "origin": "https://api.github.com",
        "header": "Authorization", "template": "Bearer {secret}",
    });
    let r = internal_post(
        &s.w,
        s.bob.org,
        "/internal/v1/gateway/org-bindings/pin",
        pin,
    )
    .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.body);
    assert_eq!(
        s.w.count("gateway_binding_defs", s.bob.org, "true").await,
        0
    );
    let l = s.w.ledger(s.bob.org).await;
    assert_eq!(count(&l, "binding.pinned"), 0);
    let trips: Vec<_> = l.iter().filter(|e| e.0 == "honey.triggered").collect();
    assert_eq!(trips.len(), 1);
    assert_eq!(trips[0].1, format!("agent:{}", s.agent));
}

#[tokio::test]
async fn an_expiring_certificate_reaches_the_owner_with_its_days_left() {
    let s = setup().await;
    let expiring = |attrs: Attrs| Event {
        kind: kind::CERTIFICATE_EXPIRING,
        actor: Actor::Service(ls_audit::service::CONTROL_PLANE),
        target: Some(Target::Org(s.bob.org)),
        outcome: outcome::OK,
        attrs,
    };
    ledger(
        &s.w,
        s.bob.org,
        expiring(
            Attrs::new()
                .id(attr::CERTIFICATE_ID, Uuid::new_v4())
                .int(attr::DAYS_LEFT, 14),
        ),
    )
    .await;
    ledger(
        &s.w,
        s.bob.org,
        expiring(
            Attrs::new()
                .id(attr::CA_ID, Uuid::new_v4())
                .int(attr::DAYS_LEFT, 3),
        ),
    )
    .await;

    let page = inbox(&s.w).await;
    let items = of_kind(&page, "certificate.expiring");
    assert_eq!(items.len(), 2, "{page}");
    let titles: Vec<&str> = items.iter().filter_map(|i| i["title"].as_str()).collect();
    assert!(
        titles.contains(&"A certificate expires in 14 days"),
        "{titles:?}"
    );
    assert!(
        titles.contains(&"A certificate authority expires in 3 days"),
        "{titles:?}"
    );
    // An authority is replaced on its own tab (PR review).
    for i in &items {
        let tab = if i["payload"]["reason"] == "authority" {
            "/app/certs/authorities"
        } else {
            "/app/certs/certificates"
        };
        assert_eq!(i["payload"]["link"], tab);
    }
    let ca = items
        .iter()
        .find(|i| i["payload"]["reason"] == "authority")
        .unwrap();
    assert_eq!(ca["payload"]["count"], 3);
    assert_eq!(ca["level"], "urgent");
    let cert = items
        .iter()
        .find(|i| i["payload"]["reason"] == "certificate")
        .unwrap();
    assert_eq!(cert["level"], "action");
}

#[tokio::test]
async fn a_quarantined_agent_reaches_the_owner() {
    let s = setup().await;
    let quarantined = Event {
        kind: kind::AGENT_QUARANTINED,
        actor: Actor::Service(ls_audit::service::SECURITY),
        target: Some(Target::Org(s.bob.org)),
        outcome: outcome::OK,
        attrs: Attrs::new()
            .code(attr::RULE, Code::new("denied_burst"))
            .int(attr::SESSIONS_REVOKED, 2),
    };
    ledger(&s.w, s.bob.org, quarantined).await;

    let page = inbox(&s.w).await;
    let items = of_kind(&page, "agent.quarantined");
    assert_eq!(items.len(), 1, "{page}");
    assert_eq!(items[0]["title"], "An agent was quarantined");
    assert!(
        items[0]["body"]
            .as_str()
            .unwrap()
            .starts_with("An automatic security response blocked it after a burst of refused requests and ended 2 of its sessions"),
        "{}",
        items[0]
    );
    assert_eq!(items[0]["payload"]["link"], "/access/agents");
    assert_eq!(items[0]["level"], "urgent");
}
