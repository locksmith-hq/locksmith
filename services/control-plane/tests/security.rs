//! Security watch: decoy secrets that trip, detections that raise alerts, and the overview, against a
//! real Postgres as the app role (row-level security applies; testcontainers, needs Docker).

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
        "INSERT INTO agents (org_id, id, name, enrollment_hash) \
         VALUES ($1, $2, 'deploy-bot', '$argon2id$stub')",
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

fn denied(agent: Uuid, secret: Uuid) -> Event {
    Event {
        kind: kind::RELAY_DENIED,
        actor: Actor::Agent(agent),
        target: Some(Target::Secret(secret)),
        outcome: Code::new("no_grant"),
        attrs: Attrs::new()
            .id(attr::AGENT_ID, agent)
            .id(attr::SECRET_ID, secret),
    }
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

async fn plant(s: &Setup, name: &str, template: &str) -> common::people::Reply {
    s.w.as_("bob")
        .post(
            &format!("/v1/projects/{}/environments/{}/decoys", s.project, s.env),
            json!({ "name": name, "template": template }),
        )
        .await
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
async fn a_planted_decoy_looks_like_any_secret_and_only_managers_see_it_as_one() {
    let s = setup().await;
    let r = plant(&s, "AWS_ACCESS_KEY_ID", "aws_access_key")
        .await
        .expect(StatusCode::CREATED);
    let decoy: Uuid = r.body["id"].as_str().unwrap().parse().unwrap();
    assert_eq!(r.body["template"], "aws_access_key");
    assert_eq!(r.body["location"], "payments / development");
    assert_eq!(r.body["trips"], 0);
    assert!(r.body.get("value").is_none(), "{}", r.body);
    assert!(
        !r.body.to_string().contains("AKIA"),
        "the value never leaves"
    );

    // To the secret routes it is just a secret, with one version.
    let list =
        s.w.as_("bob")
            .get(&format!(
                "/v1/projects/{}/environments/{}/secrets",
                s.project, s.env
            ))
            .await
            .expect(StatusCode::OK)
            .body;
    let row = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["name"] == "AWS_ACCESS_KEY_ID")
        .expect("listed like any secret");
    assert_eq!(row["version_count"], 1);
    assert!(row.get("kind").is_none() && row.get("template").is_none());

    // Its value is sealed in secret_versions like any other.
    let stored =
        s.w.count(
            "secret_versions",
            s.bob.org,
            &format!("secret_id = '{decoy}' AND key_id = 'gateway:v1'"),
        )
        .await;
    assert_eq!(stored, 1);
    let l = s.w.ledger(s.bob.org).await;
    assert_eq!(count(&l, "decoy.created"), 1);
    let created = l.iter().find(|e| e.0 == "decoy.created").unwrap();
    assert_eq!(created.1, format!("user:{}", s.bob.id));
    assert_eq!(
        created.2.as_deref(),
        Some(format!("secret:{decoy}").as_str())
    );
    assert!(created.3.contains("aws_access_key"));

    let decoys =
        s.w.as_("bob")
            .get("/v1/security/decoys")
            .await
            .expect(StatusCode::OK)
            .body;
    assert_eq!(decoys["items"].as_array().unwrap().len(), 1);
    assert_eq!(decoys["items"][0]["name"], "AWS_ACCESS_KEY_ID");

    // Every template plants; an unknown one is refused.
    for t in ["github_pat", "slack_token", "generic_api_key"] {
        plant(&s, &format!("DECOY_{t}"), t)
            .await
            .expect(StatusCode::CREATED);
    }
    assert_eq!(
        plant(&s, "NOPE", "ssh_key").await.status,
        StatusCode::BAD_REQUEST
    );

    // A member of the workspace neither plants nor lists them.
    let alice = s.w.person("alice").await;
    s.w.plant(s.bob.org, alice.id, "member").await;
    let r =
        s.w.as_("alice")
            .org(s.bob.org)
            .get("/v1/security/decoys")
            .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    let r =
        s.w.as_("alice")
            .org(s.bob.org)
            .get("/v1/security/overview")
            .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    let r =
        s.w.as_("alice")
            .org(s.bob.org)
            .post(
                &format!("/v1/projects/{}/environments/{}/decoys", s.project, s.env),
                json!({ "name": "X", "template": "github_pat" }),
            )
            .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
}

#[tokio::test]
async fn an_agent_reaching_for_a_decoy_is_refused_named_and_reported_once() {
    let s = setup().await;
    let r = plant(&s, "GITHUB_TOKEN", "github_pat")
        .await
        .expect(StatusCode::CREATED);
    let decoy: Uuid = r.body["id"].as_str().unwrap().parse().unwrap();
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

    // A retry loop is one trip.
    internal_post(&s.w, s.bob.org, "/internal/v1/audit/events", attempt)
        .await
        .expect(StatusCode::CREATED);
    assert_eq!(count(&s.w.ledger(s.bob.org).await, "honey.triggered"), 1);

    // A real secret's material is still served.
    let real = format!("/internal/v1/secrets/{}/versions/1/material", s.real);
    internal_get(&s.w, s.bob.org, &real)
        .await
        .expect(StatusCode::OK);

    // The owner hears about it, by the decoy's name and the agent's.
    let page = inbox(&s.w).await;
    let honey = of_kind(&page, "honey.triggered");
    assert_eq!(honey.len(), 1);
    assert_eq!(honey[0]["payload"]["link"], "/security");
    let body = honey[0]["body"].as_str().unwrap();
    assert!(
        body.starts_with("deploy-bot used a decoy secret (development / GITHUB_TOKEN)."),
        "{body}"
    );

    let overview =
        s.w.as_("bob")
            .get("/v1/security/overview")
            .await
            .expect(StatusCode::OK)
            .body;
    assert_eq!(overview["decoys"], 1);
    assert_eq!(overview["trips_7d"], 1);
    assert_eq!(overview["recent"][0]["kind"], "honey.triggered");
    assert_eq!(overview["recent"][0]["detail"], "relay.attempt");
    let decoys =
        s.w.as_("bob")
            .get("/v1/security/decoys")
            .await
            .expect(StatusCode::OK)
            .body;
    assert_eq!(decoys["items"][0]["trips"], 1);
    assert!(decoys["items"][0]["last_tripped_at"].is_string());
}

#[tokio::test]
async fn a_material_fetch_alone_trips_as_the_gateway() {
    let s = setup().await;
    let r = plant(&s, "SLACK_BOT_TOKEN", "slack_token")
        .await
        .expect(StatusCode::CREATED);
    let decoy: Uuid = r.body["id"].as_str().unwrap().parse().unwrap();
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

#[tokio::test]
async fn a_burst_of_refusals_raises_one_alert_naming_the_agent() {
    let s = setup().await;
    // The first pass starts the watch at the head.
    inbox(&s.w).await;
    for _ in 0..9 {
        ledger(&s.w, s.bob.org, denied(s.agent, s.real)).await;
    }
    assert!(
        of_kind(&inbox(&s.w).await, "security.alert").is_empty(),
        "nine is under the threshold"
    );
    ledger(&s.w, s.bob.org, denied(s.agent, s.real)).await;
    let page = inbox(&s.w).await;
    let alerts = of_kind(&page, "security.alert");
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0]["title"], "deploy-bot keeps being refused");
    assert!(
        alerts[0]["body"]
            .as_str()
            .unwrap()
            .contains("refused 10 of its requests")
    );
    assert_eq!(alerts[0]["level"], "urgent");

    // The burst going on is the same alert.
    for _ in 0..5 {
        ledger(&s.w, s.bob.org, denied(s.agent, s.real)).await;
    }
    assert_eq!(of_kind(&inbox(&s.w).await, "security.alert").len(), 1);

    let l = s.w.ledger(s.bob.org).await;
    let alert = l.iter().find(|e| e.0 == "security.alert").unwrap();
    assert_eq!(alert.1, "service:security");
    assert_eq!(
        alert.2.as_deref(),
        Some(format!("agent:{}", s.agent).as_str())
    );
    assert!(alert.3.contains("denied_burst"), "{}", alert.3);

    let overview =
        s.w.as_("bob")
            .get("/v1/security/overview")
            .await
            .expect(StatusCode::OK)
            .body;
    assert_eq!(overview["alerts_7d"], 1);
    assert_eq!(overview["recent"][0]["detail"], "denied_burst");
    assert_eq!(overview["recent"][0]["count"], 10);
}

#[tokio::test]
async fn history_from_before_the_watch_raises_nothing() {
    let s = setup().await;
    for _ in 0..12 {
        ledger(&s.w, s.bob.org, denied(s.agent, s.real)).await;
    }
    assert!(of_kind(&inbox(&s.w).await, "security.alert").is_empty());
    assert!(of_kind(&inbox(&s.w).await, "security.alert").is_empty());
}

#[tokio::test]
async fn failed_sign_ins_raise_an_alert_naming_the_person() {
    let s = setup().await;
    inbox(&s.w).await;
    for _ in 0..5 {
        let e = audit::auth_email_code(
            kind::AUTH_EMAIL_CODE_FAILED,
            s.bob.id,
            s.bob.org,
            "id.example.test",
        );
        ledger(&s.w, s.bob.org, e).await;
    }
    let page = inbox(&s.w).await;
    let alerts = of_kind(&page, "security.alert");
    assert_eq!(alerts.len(), 1, "{page}");
    assert_eq!(
        alerts[0]["title"],
        "Repeated failed sign-ins for bob@acme.test"
    );
    assert!(
        alerts[0]["body"]
            .as_str()
            .unwrap()
            .starts_with("5 sign-in codes for this account")
    );
}

#[tokio::test]
async fn a_stored_setting_switches_a_detection_off_or_tunes_it() {
    let s = setup().await;
    inbox(&s.w).await;
    let mut c = s.w.pg.admin().await;
    sql::query(
        "INSERT INTO security_rule_settings (org_id, rule, enabled, threshold, window_minutes) \
         VALUES ($1, 'denied_burst', false, 10, 10)",
    )
    .bind(s.bob.org)
    .execute(&mut c)
    .await
    .unwrap();
    for _ in 0..12 {
        ledger(&s.w, s.bob.org, denied(s.agent, s.real)).await;
    }
    assert!(
        of_kind(&inbox(&s.w).await, "security.alert").is_empty(),
        "switched off"
    );

    sql::query(
        "UPDATE security_rule_settings SET enabled = true, threshold = 3, window_minutes = 5 \
         WHERE org_id = $1",
    )
    .bind(s.bob.org)
    .execute(&mut c)
    .await
    .unwrap();
    let overview =
        s.w.as_("bob")
            .get("/v1/security/overview")
            .await
            .expect(StatusCode::OK)
            .body;
    let rule = overview["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["rule"] == "denied_burst")
        .unwrap();
    assert_eq!(rule["threshold"], 3);
    assert_eq!(rule["customized"], true);
    // A new event wakes the rule; the window already holds 12.
    ledger(&s.w, s.bob.org, denied(s.agent, s.real)).await;
    let page = inbox(&s.w).await;
    let alerts = of_kind(&page, "security.alert");
    assert_eq!(alerts.len(), 1);
    assert!(alerts[0]["body"].as_str().unwrap().contains("refused 13"));
}

#[tokio::test]
async fn a_plan_limits_the_decoys_and_nothing_planted_is_removed() {
    let s = setup().await;
    let mut c = s.w.pg.admin().await;
    sql::query("UPDATE plans SET limits = '{\"decoys\": 1}' WHERE id = 'free'")
        .execute(&mut c)
        .await
        .unwrap();
    plant(&s, "ONE", "generic_api_key")
        .await
        .expect(StatusCode::CREATED);
    let r = plant(&s, "TWO", "generic_api_key").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    assert_eq!(r.body["type"], "urn:locksmith:problem:plan-limit");
    assert_eq!(r.body["detail"], "The Free plan includes 1 decoy secret");
    let decoys =
        s.w.as_("bob")
            .get("/v1/security/decoys")
            .await
            .expect(StatusCode::OK)
            .body;
    assert_eq!(decoys["items"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn the_overview_reports_ledger_and_post_quantum_health() {
    let s = setup().await;
    let o =
        s.w.as_("bob")
            .get("/v1/security/overview")
            .await
            .expect(StatusCode::OK)
            .body;
    assert_eq!(o["decoys"], 0);
    assert!(o["ledger"]["events"].as_i64().unwrap() >= 0);
    assert_eq!(o["ledger"]["hybrid_checkpoints"], 0);
    assert!(o["ledger"]["last_verify_ok"].is_null());
    assert_eq!(o["quantum"]["classic_sealed_versions"], 0);
    assert_eq!(o["rules"].as_array().unwrap().len(), 2);
    for r in o["rules"].as_array().unwrap() {
        assert_eq!(r["customized"], false);
        assert_eq!(r["enabled"], true);
    }
    let _ = outcome::OK;
}
