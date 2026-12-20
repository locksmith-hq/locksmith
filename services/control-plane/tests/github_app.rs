//! The install's own GitHub App (slice S4c): owners and admins read it and start GitHub's manifest flow, which the
//! gateway runs; this API relays and never sees the app's key or secrets.

mod common;

use std::sync::Arc;

use axum::http::StatusCode;
use common::people::World;
use ls_control_plane::oauth_apps::GatewayOAuthApps;
use secrecy::SecretString;
use serde_json::json;
use uuid::Uuid;
use wiremock::matchers::{body_string_contains, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const TOKEN: &str = "test-only-gateway-service-token-0123456789";
const STATE: &str = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_abcde";

async fn world(gateway: &MockServer) -> World {
    let apps = GatewayOAuthApps::new(
        &gateway.uri(),
        "https://gw.example/",
        &SecretString::from(TOKEN),
    )
    .unwrap();
    World::start_with(move |s| s.with_oauth_apps(Arc::new(apps))).await
}

async fn new_org(w: &World, name: &str) -> Uuid {
    let r = w
        .anonymous()
        .post("/v1/orgs", json!({ "name": name }))
        .await;
    w.internal_id(r.expect(StatusCode::CREATED).body["id"].as_str().unwrap())
        .await
}

#[tokio::test]
async fn an_admin_reads_the_install_app_and_starts_making_one_through_the_gateway() {
    let gateway = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/internal/v1/github-app"))
        .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "app": null, "can_create": true })),
        )
        .mount(&gateway)
        .await;
    Mock::given(method("POST"))
        .and(path("/internal/v1/github-app/setups"))
        .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
        .and(body_string_contains("\"organization\":\"acme\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "state": STATE })))
        .expect(1)
        .mount(&gateway)
        .await;
    let w = world(&gateway).await;
    let org = new_org(&w, "gh-app").await;

    let status = w
        .anonymous()
        .dev(org)
        .get("/v1/integrations/github-app")
        .await;
    assert_eq!(
        status.expect(StatusCode::OK).body,
        json!({ "app": null, "can_create": true })
    );

    let r = w
        .anonymous()
        .dev(org)
        .post(
            "/v1/integrations/github-app/setups",
            json!({ "organization": "acme" }),
        )
        .await
        .expect(StatusCode::CREATED);
    assert_eq!(
        r.body["start_url"],
        format!("https://gw.example/oauth/github-app/new?state={STATE}")
    );
    let binding = r.body["binding"].as_str().unwrap();
    assert_eq!(binding.len(), 43);
    // The gateway got only the binding's hash.
    let sent = gateway.received_requests().await.unwrap();
    let setup = sent
        .iter()
        .find(|r| r.url.path() == "/internal/v1/github-app/setups")
        .unwrap();
    let body = String::from_utf8(setup.body.clone()).unwrap();
    assert!(!body.contains(binding));

    let kinds: Vec<String> = w.ledger(org).await.into_iter().map(|e| e.0).collect();
    assert!(kinds.contains(&"integration.github_app_setup_started".to_owned()));
}

#[tokio::test]
async fn members_cannot_and_a_bad_organization_or_an_install_with_an_app_is_refused() {
    let gateway = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/internal/v1/github-app/setups"))
        .respond_with(ResponseTemplate::new(409))
        .mount(&gateway)
        .await;
    let w = world(&gateway).await;
    let org = new_org(&w, "gh-app-refused").await;
    let mia = w.person("mia").await;
    w.plant(org, mia.id, "member").await;
    w.as_("mia")
        .org(org)
        .get("/v1/integrations/github-app")
        .await
        .expect(StatusCode::FORBIDDEN);
    w.as_("mia")
        .org(org)
        .post("/v1/integrations/github-app/setups", json!({}))
        .await
        .expect(StatusCode::FORBIDDEN);

    for bad in ["-acme", "a/b", "acme--co"] {
        w.anonymous()
            .dev(org)
            .post(
                "/v1/integrations/github-app/setups",
                json!({ "organization": bad }),
            )
            .await
            .expect(StatusCode::BAD_REQUEST);
    }
    w.anonymous()
        .dev(org)
        .post("/v1/integrations/github-app/setups", json!({}))
        .await
        .expect(StatusCode::CONFLICT);
}
