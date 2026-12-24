//! Google Cloud access for agents with no stored key: what the customer's project must trust, which bindings can use a
//! cloud role, what the gateway reads, and the test before the binding is saved.

mod common;

use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use common::people::World;
use ls_control_plane::app::AgentOAuth;
use ls_control_plane::auth::ServiceToken;
use ls_control_plane::db::sql;
use ls_control_plane::integration_check::{CheckError, CheckFuture, IntegrationCheck, Outcome};
use serde_json::{Value, json};
use uuid::Uuid;

const TOKEN: &str = "test-only-gateway-service-token-0123456789";
const PROVIDER: &str =
    "projects/123/locations/global/workloadIdentityPools/agents/providers/locksmith";
const ACCOUNT: &str = "reports@acme-prod.iam.gserviceaccount.com";

/// Answers a test with `next`, once, and as passed after it.
#[derive(Default)]
struct FakeGateway {
    asked: Mutex<Vec<Uuid>>,
    next: Mutex<Option<Result<Outcome, CheckError>>>,
}

impl IntegrationCheck for FakeGateway {
    fn run(&self, _: Uuid, check_id: Uuid) -> CheckFuture<'_> {
        self.asked.lock().unwrap().push(check_id);
        let next = self.next.lock().unwrap().take();
        Box::pin(async move { next.unwrap_or(Ok(Outcome::Passed)) })
    }
}

struct Setup {
    w: World,
    gateway: Arc<FakeGateway>,
    org: Uuid,
    org_public: String,
    /// The environment's secrets.
    secrets: String,
    /// A secret with a value.
    key: String,
    /// A cloud role, by id and by the id its tokens name.
    role: String,
    role_public: String,
}

async fn setup(gateway_url: &str) -> Setup {
    let gateway = Arc::new(FakeGateway::default());
    let checker = gateway.clone();
    let mut oauth = AgentOAuth::new("https://console.example", None);
    oauth.gateway_url = Some(gateway_url.to_owned());
    let w = World::start_with(|s| {
        s.with_service_token(ServiceToken::new(TOKEN.into()))
            .with_agent_oauth(oauth)
            .with_integration_check(checker)
    })
    .await;
    let created = w
        .anonymous()
        .post("/v1/orgs", json!({ "name": "google" }))
        .await
        .expect(StatusCode::CREATED);
    let org = w.internal_id(created.body["id"].as_str().unwrap()).await;
    let org_public = w.public_id("orgs", org).await;
    let (place, key) = {
        let mut m = w.pg.make(org).await;
        let at = m.place("p", "e").await;
        (at, m.secret(at.env, "key").await)
    };
    let secrets = format!(
        "/v1/projects/{}/environments/{}/secrets",
        place.project, place.env
    );
    let role = w
        .anonymous()
        .dev(org)
        .post(&secrets, json!({ "name": "GOOGLE", "cloud_role": true }))
        .await
        .expect(StatusCode::CREATED)
        .body;
    let role = role["id"].as_str().unwrap().to_owned();
    let role_public = w.public_id("secrets", w.internal_id(&role).await).await;
    Setup {
        w,
        gateway,
        org,
        org_public,
        secrets,
        key: key.to_string(),
        role,
        role_public,
    }
}

impl Setup {
    async fn served(&self, path: &str) -> Value {
        self.w
            .anonymous()
            .header("authorization", &format!("Bearer {TOKEN}"))
            .header(common::people::ORG, &self.org.to_string())
            .get(path)
            .await
            .expect(StatusCode::OK)
            .body
    }
}

#[tokio::test]
async fn the_project_trusts_the_workspace_s_issuer_and_one_cloud_role() {
    let s = setup("https://gateway.example/").await;
    let me = || s.w.anonymous().dev(s.org);
    let r = me()
        .get(&format!("{}/{}/gcp-access", s.secrets, s.role))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(r["available"], true);
    let issuer = r["issuer"].as_str().unwrap();
    assert!(issuer.starts_with("https://gateway.example/v1/workload/"));
    assert_eq!(r["subject"], s.role.as_str());
    me().get(&format!("{}/{}/gcp-access", s.secrets, s.key))
        .await
        .expect(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_gateway_google_cannot_reach_is_not_offered() {
    let s = setup("http://localhost:8081").await;
    let r =
        s.w.anonymous()
            .dev(s.org)
            .get(&format!("{}/{}/gcp-access", s.secrets, s.role))
            .await
            .expect(StatusCode::OK)
            .body;
    assert_eq!(r["available"], false);
    assert!(r.get("issuer").is_none());
}

#[tokio::test]
async fn a_binding_signs_in_as_its_own_cloud_role_until_it_is_deleted() {
    let s = setup("https://gateway.example").await;
    let me = || s.w.anonymous().dev(s.org);
    let bind = async |kind: &str, name: &str, spec: Value| {
        me().post(
            "/v1/gateway-bindings",
            json!({ "kind": kind, "name": name, "spec": spec }),
        )
        .await
    };
    let document = "/internal/v1/gateway/org-bindings";
    // A gateway older than Google bindings refuses the field, so it is not there until it is used.
    assert!(s.served(document).await.get("gcp_binding").is_none());

    for spec in [
        json!({ "secret_id": s.key, "provider": PROVIDER }),
        json!({ "secret_id": s.role, "provider": "projects/acme" }),
        json!({ "secret_id": s.role, "provider": PROVIDER, "subject": "sec_other" }),
    ] {
        let r = bind("gcp", "google", spec.clone()).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{spec}: {}", r.body);
    }
    let good = json!({ "secret_id": s.role, "provider": PROVIDER, "service_account": ACCOUNT });
    let made = bind("gcp", "google", good)
        .await
        .expect(StatusCode::CREATED)
        .body;
    assert_eq!(made["kind"], "gcp");
    // One cloud role, one cloud.
    let aws = json!({ "secret_id": s.role, "sign_in": "role", "region": "eu-west-1",
        "role_arn": "arn:aws:iam::123456789012:role/deploy" });
    bind("aws", "aws", aws).await.expect(StatusCode::CONFLICT);

    let internal = s.w.internal_id(&s.role).await.to_string();
    assert_eq!(
        s.served(document).await["gcp_binding"],
        json!([{
            "secret_id": internal, "provider": PROVIDER, "service_account": ACCOUNT,
            "workspace": s.org_public, "subject": s.role_public,
        }])
    );

    // Editing it is not binding it to a second cloud.
    let id = made["id"].as_str().unwrap();
    me().put(
        &format!("/v1/gateway-bindings/{id}"),
        json!({ "name": "google", "spec": { "secret_id": s.role, "provider": PROVIDER } }),
    )
    .await
    .expect(StatusCode::OK);

    me().delete(&format!("{}/{}", s.secrets, s.role))
        .await
        .expect(StatusCode::NO_CONTENT);
    assert!(s.served(document).await.get("gcp_binding").is_none());
}

#[tokio::test]
async fn access_is_tested_before_it_is_used() {
    let s = setup("https://gateway.example").await;
    let me = || s.w.anonymous().dev(s.org);
    let test = format!("{}/{}/gcp-access/test", s.secrets, s.role);
    let good = json!({ "provider": PROVIDER, "service_account": ACCOUNT });
    for bad in [
        json!({ "provider": "projects/acme" }),
        json!({ "provider": PROVIDER, "service_account": "me@example.com" }),
        json!({ "provider": PROVIDER, "subject": "sec_other" }),
    ] {
        me().post(&test, bad).await.expect(StatusCode::BAD_REQUEST);
    }
    me().post(
        &format!("{}/{}/gcp-access/test", s.secrets, s.key),
        good.clone(),
    )
    .await
    .expect(StatusCode::NOT_FOUND);
    assert!(s.gateway.asked.lock().unwrap().is_empty());

    let r = me().post(&test, good.clone()).await.expect(StatusCode::OK);
    assert_eq!(r.body, json!({ "project_number": "123" }));

    // What the gateway reads while the check waits for its answer.
    let check = s.gateway.asked.lock().unwrap()[0];
    let mut admin = s.w.pg.admin().await;
    sql::query("UPDATE integration_checks SET outcome = NULL WHERE id = $1")
        .bind(check)
        .execute(&mut admin)
        .await
        .unwrap();
    let served = s
        .served(&format!("/internal/v1/integration-checks/{check}"))
        .await;
    assert_eq!(served["provider"], ls_providers::AGENT_GCP_ACCESS);
    assert_eq!(served["org_public_id"], s.org_public.as_str());
    assert_eq!(
        served["config"],
        json!({ "provider": PROVIDER, "service_account": ACCOUNT, "subject": s.role_public })
    );

    for (reason, says) in [
        ("auth", "issuer this cloud role shows"),
        ("account", "Workload Identity User"),
        ("not_configured", "LOCKSMITH_GATEWAY_ISSUER_KEY"),
        ("unsupported", "update it"),
        ("transient", "try again"),
    ] {
        *s.gateway.next.lock().unwrap() = Some(Ok(Outcome::Failed(reason.into())));
        let r = me()
            .post(&test, good.clone())
            .await
            .expect(StatusCode::UNPROCESSABLE_ENTITY);
        assert!(
            r.body["detail"].as_str().unwrap().contains(says),
            "{reason}: {}",
            r.body
        );
    }
}
