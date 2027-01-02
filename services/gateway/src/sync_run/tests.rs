use super::*;
use crate::decrypt::testkit::{self, TOKEN};
use axum::body::Body;
use axum::http::Request;
use axum::http::StatusCode;
use std::collections::BTreeMap;
use std::sync::Mutex;
use tower::ServiceExt;
use wiremock::matchers::{header, method, path, path_regex};
use wiremock::{Mock, MockServer, Respond, ResponseTemplate};

mod cloud_role;

const ORG: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000000a1);
const SECRET: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000000b2);
const SYNC: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000000d4);

/// A provider that keeps what it is sent: key -> value.
#[derive(Clone, Default)]
struct Store(Arc<Mutex<BTreeMap<String, String>>>);

impl Respond for Store {
    fn respond(&self, req: &wiremock::Request) -> ResponseTemplate {
        let mut s = self.0.lock().unwrap();
        let key = req
            .url
            .path()
            .rsplit('/')
            .next()
            .unwrap_or_default()
            .to_owned();
        match req.method.as_str() {
                "GET" => ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "items": s.iter().map(|(k, v)| serde_json::json!({ "name": k, "value": v })).collect::<Vec<_>>(),
                })),
                "PUT" => {
                    let b: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                    s.insert(key, b["value"].as_str().unwrap().to_owned());
                    ResponseTemplate::new(200)
                }
                "DELETE" => {
                    s.remove(&key);
                    ResponseTemplate::new(204)
                }
                _ => ResponseTemplate::new(400),
            }
    }
}

/// The fake provider; `values` makes it one whose listing returns values (as GitLab's does).
fn manifest_of(values: bool) -> Arc<Manifest> {
    let text = if values {
        FAKE.replace("write_only = true", "import = true")
            .replace("key = \"$.name\"", "key = \"$.name\"\nvalue = \"$.value\"")
    } else {
        FAKE.to_owned()
    };
    Arc::new(Manifest::parse(&text).unwrap())
}

const FAKE: &str = r#"
id = "fake"
name = "Fake"
category = "hosting"
egress = ["config:url"]
base_url = "{{config.url}}"
config = [{ name = "url", label = "URL" }]
scope = { fields = [{ name = "app", label = "App" }] }

[capabilities]
sync_out = true
delete = true
write_only = true

[[auth]]
method = "api-key"
fields = [{ name = "token", label = "Token", secret = true }]
headers = { Authorization = "Bearer {{auth.token}}" }

[[auth]]
method = "oauth2"
fields = [{ name = "token", label = "Sign-in", secret = true }]
headers = { Authorization = "Bearer {{auth.token}}" }
authorization_url = "https://fake.test/authorize"
token_url = "https://fake.test/token"

[ops.check]
request = { path = "/apps/{{scope.app}}/env" }

[[ops.options]]
field = "app"
request = { path = "/apps" }
items = "$.apps[*]"
value = "$.id"
label = "$.name"

[ops.list]
request = { path = "/apps/{{scope.app}}/env" }
items = "$.items[*]"
key = "$.name"

[ops.put]
request = { method = "PUT", path = "/apps/{{scope.app}}/env/{{key}}", body = { value = "{{value}}" } }

[ops.delete]
request = { method = "DELETE", path = "/apps/{{scope.app}}/env/{{key}}" }
"#;

/// The control plane (spec and material) and the provider, on one fake server; the token secret and one value.
async fn app(server: &MockServer, provider_url: &str, managed: &[&str]) -> (Router, Store) {
    app_with(server, provider_url, managed, false).await
}

async fn app_with(
    server: &MockServer,
    provider_url: &str,
    managed: &[&str],
    values: bool,
) -> (Router, Store) {
    // One sealed value serves as both the sign-in token and the synced secret: the fake KMS has one key.
    let sealed = testkit::seal(ORG, SECRET, 2, b"canary-sync-value");
    Mock::given(method("GET"))
        .and(path(format!("/internal/v1/syncs/{SYNC}/spec")))
        .and(header("x-locksmith-org", ORG.to_string().as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "sync_id": SYNC,
            "provider": "fake",
            "auth_method": "api-key",
            "config": { "url": provider_url },
            "credentials": [{ "field": "token", "secret_id": SECRET, "version": 2 }],
            "scope": { "app": "web" },
            "options": { "prefix": "{env}_" },
            "environment_name": "PROD",
            "project_name": "shop",
            "entries": [{ "name": "API_KEY", "secret_id": SECRET, "version": 2 }],
            "managed": managed,
        })))
        .mount(server)
        .await;
    testkit::mount_material(server, &sealed, SECRET, 2).await;
    let store = Store::default();
    Mock::given(path_regex("^/apps/web/env.*"))
        .and(header("authorization", "Bearer canary-sync-value"))
        .respond_with(store.clone())
        .mount(server)
        .await;
    let cp = testkit::control_plane(&server.uri());
    let mut state = SyncState::new(cp, Arc::new(testkit::FakeKms::opening(&sealed)), None);
    state.manifests = Arc::new(move |id| (id == "fake").then(|| manifest_of(values)));
    state.local_test_provider = true;
    (router(state), store)
}

fn request(token: Option<&str>) -> Request<Body> {
    let mut b = Request::post(format!("/internal/v1/syncs/{SYNC}/run"))
        .header("x-locksmith-org", ORG.to_string());
    if let Some(t) = token {
        b = b.header("authorization", format!("Bearer {t}"));
    }
    b.body(Body::empty()).unwrap()
}

async fn report(app: Router) -> serde_json::Value {
    let resp = app.oneshot(request(Some(TOKEN))).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let text = String::from_utf8(body.to_vec()).unwrap();
    assert!(
        !text.contains("canary-sync-value"),
        "the answer carries no value"
    );
    serde_json::from_str(&text).unwrap()
}

#[tokio::test]
async fn writes_the_environment_and_deletes_what_it_managed_and_no_longer_has() {
    let server = MockServer::start().await;
    let (app, store) = app(&server, &server.uri(), &["PROD_OLD"]).await;
    store
        .0
        .lock()
        .unwrap()
        .insert("PROD_OLD".into(), "x".into());
    store.0.lock().unwrap().insert("THEIRS".into(), "y".into());
    let r = report(app).await;
    assert_eq!(r["error"], serde_json::Value::Null);
    assert_eq!(
        (r["created"].as_u64(), r["deleted"].as_u64()),
        (Some(1), Some(1))
    );
    assert_eq!(r["managed"], serde_json::json!(["PROD_API_KEY"]));
    let s = store.0.lock().unwrap();
    assert_eq!(
        s.get("PROD_API_KEY").map(String::as_str),
        Some("canary-sync-value")
    );
    assert!(!s.contains_key("PROD_OLD"));
    assert_eq!(
        s.get("THEIRS").map(String::as_str),
        Some("y"),
        "an entry it did not write stays"
    );
}

const CHECK: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000000e5);

/// Serves check `CHECK` signing in with `credential` (a secret by id, or a plain text field).
async fn check_answer(
    server: &MockServer,
    credential: serde_json::Value,
    url: &str,
) -> serde_json::Value {
    spec_answer(server, credential, url, None).await
}

async fn spec_answer(
    server: &MockServer,
    credential: serde_json::Value,
    url: &str,
    options_field: Option<&str>,
) -> serde_json::Value {
    Mock::given(method("GET"))
        .and(path(format!("/internal/v1/integration-checks/{CHECK}")))
        .and(header("x-locksmith-org", ORG.to_string().as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "check_id": CHECK,
            "org_public_id": "org_test",
            "provider": "fake",
            "auth_method": "api-key",
            "config": { "url": url },
            "credentials": [credential],
            "scope": { "app": "web" },
            "options_field": options_field,
        })))
        .mount(server)
        .await;
    let (app, store) = app(server, url, &[]).await;
    // Anything the right token does not open is refused, as a provider refuses a wrong token.
    Mock::given(path_regex("^/apps/"))
        .respond_with(ResponseTemplate::new(401))
        .mount(server)
        .await;
    let resp = app
        .oneshot(
            Request::post(format!("/internal/v1/integration-checks/{CHECK}/run"))
                .header("x-locksmith-org", ORG.to_string())
                .header("authorization", format!("Bearer {TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let text = String::from_utf8(body.to_vec()).unwrap();
    assert!(
        !text.contains("canary-sync-value"),
        "the answer carries no value"
    );
    assert!(store.0.lock().unwrap().is_empty(), "a check writes nothing");
    serde_json::from_str(&text).unwrap()
}

#[tokio::test]
async fn a_picker_lists_choices_with_the_sealed_credential() {
    let server = MockServer::start().await;
    let uri = server.uri();
    Mock::given(method("GET"))
        .and(path("/apps"))
        .and(header("authorization", "Bearer canary-sync-value"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "apps": [{ "id": "a2", "name": "web" }, { "id": "a1", "name": "api" }]
        })))
        .mount(&server)
        .await;
    let r = spec_answer(
        &server,
        serde_json::json!({ "field": "token", "secret_id": SECRET, "version": 2 }),
        &uri,
        Some("app"),
    )
    .await;
    assert_eq!(
        r,
        serde_json::json!({ "check_id": CHECK, "choices": [
                { "value": "a1", "label": "api" }, { "value": "a2", "label": "web" }
            ] })
    );
}

#[tokio::test]
async fn an_oauth_sign_in_signs_in_with_the_access_token_of_its_sealed_token_set() {
    let server = MockServer::start().await;
    let uri = server.uri();
    let set = br#"{"access_token":"canary-oauth-access","refresh_token":"canary-refresh","expires_at":99999999999}"#;
    let sealed = testkit::seal(ORG, SECRET, 1, set);
    Mock::given(method("GET"))
        .and(path(format!("/internal/v1/integration-checks/{CHECK}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "check_id": CHECK,
            "provider": "fake",
            "auth_method": "oauth2",
            "config": { "url": uri },
            "credentials": [{ "field": "token", "secret_id": SECRET, "version": 1 }],
            "scope": { "app": "web" },
            "connection_id": Uuid::from_u128(77),
        })))
        .mount(&server)
        .await;
    testkit::mount_material(&server, &sealed, SECRET, 1).await;
    Mock::given(path("/apps/web/env"))
        .and(header("authorization", "Bearer canary-oauth-access"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({ "items": [] })))
        .expect(1)
        .mount(&server)
        .await;
    let cp = testkit::control_plane(&uri);
    let mut state = SyncState::new(cp, Arc::new(testkit::FakeKms::opening(&sealed)), None);
    state.manifests = Arc::new(|_: &str| Some(manifest_of(false)));
    state.local_test_provider = true;
    let resp = router(state)
        .oneshot(
            Request::post(format!("/internal/v1/integration-checks/{CHECK}/run"))
                .header("x-locksmith-org", ORG.to_string())
                .header("authorization", format!("Bearer {TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
        serde_json::json!({ "check_id": CHECK }),
        "a token that is not about to expire is used as it is, with no refresh"
    );
}

/// Azure Key Vault, from the sealed app secret to the written value: the vault sees only the token the app got.
#[tokio::test]
async fn an_app_registration_syncs_to_a_key_vault_with_a_short_lived_token() {
    let server = MockServer::start().await;
    let uri = server.uri();
    let sealed = testkit::seal(ORG, SECRET, 2, b"canary-sync-value");
    Mock::given(method("GET"))
        .and(path(format!("/internal/v1/syncs/{SYNC}/spec")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "sync_id": SYNC,
            "provider": "azure-key-vault",
            "auth_method": "oauth2-client-credentials",
            "config": {},
            "credentials": [
                { "field": "tenant_id", "text": "11111111-2222-3333-4444-555555555555" },
                { "field": "client_id", "text": "app-1" },
                { "field": "client_secret", "secret_id": SECRET, "version": 2 },
            ],
            "scope": { "vault": "acme-production" },
            "options": {},
            "environment_name": "PROD",
            "project_name": "shop",
            "entries": [{ "name": "API_KEY", "secret_id": SECRET, "version": 2 }],
            "managed": [],
        })))
        .mount(&server)
        .await;
    testkit::mount_material(&server, &sealed, SECRET, 2).await;
    Mock::given(method("POST"))
        .and(path(
            "/11111111-2222-3333-4444-555555555555/oauth2/v2.0/token",
        ))
        .and(wiremock::matchers::body_string_contains(
            "client_secret=canary-sync-value",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "vault-token", "expires_in": 3599
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/secrets"))
        .and(header("authorization", "Bearer vault-token"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "value": [], "nextLink": null })),
        )
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/secrets/API-KEY"))
        .and(header("authorization", "Bearer vault-token"))
        .and(wiremock::matchers::body_json(
            serde_json::json!({ "value": "canary-sync-value" }),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
        .expect(1)
        .mount(&server)
        .await;
    let source = ls_providers::registry::BUILTIN
        .iter()
        .find(|(id, _)| *id == "azure-key-vault")
        .unwrap()
        .1
        .replace(
            "https://login.microsoftonline.com/{{",
            &format!("{uri}/{{{{"),
        )
        .replace("https://{{scope.vault}}.vault.azure.net", &uri)
        .replace("*.vault.azure.net", "127.0.0.1");
    let manifest = Arc::new(Manifest::parse(&source).unwrap());
    let cp = testkit::control_plane(&uri);
    let mut state = SyncState::new(cp, Arc::new(testkit::FakeKms::opening(&sealed)), None);
    state.manifests = Arc::new(move |_: &str| Some(manifest.clone()));
    state.local_test_provider = true;
    let r = report(router(state)).await;
    assert_eq!(r["error"], serde_json::Value::Null, "{r}");
    assert_eq!(r["created"], 1, "{r}");
    assert_eq!(r["managed"], serde_json::json!(["API-KEY"]));
}

/// A Google Cloud check, from the sealed key file: Secret Manager sees only the token the key got.
#[tokio::test]
async fn a_service_account_key_signs_in_to_google_cloud_with_a_short_lived_token() {
    let server = MockServer::start().await;
    let uri = server.uri();
    let pem = std::process::Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
        ])
        .output()
        .unwrap();
    let file = serde_json::json!({
        "type": "service_account",
        "private_key": String::from_utf8(pem.stdout).unwrap(),
        "client_email": "sync@acme-production.iam.gserviceaccount.com",
    })
    .to_string();
    let sealed = testkit::seal(ORG, SECRET, 1, file.as_bytes());
    Mock::given(method("GET"))
        .and(path(format!("/internal/v1/integration-checks/{CHECK}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "check_id": CHECK,
            "provider": "gcp-secret-manager",
            "auth_method": "gcp-service-account-key",
            "credentials": [{ "field": "service_account_key", "secret_id": SECRET, "version": 1 }],
            "scope": {},
        })))
        .mount(&server)
        .await;
    testkit::mount_material(&server, &sealed, SECRET, 1).await;
    Mock::given(method("POST"))
        .and(path("/google/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "google-token", "expires_in": 3599
        })))
        .expect(1)
        .mount(&server)
        .await;
    let source = ls_providers::registry::BUILTIN
        .iter()
        .find(|(id, _)| *id == "gcp-secret-manager")
        .unwrap()
        .1
        .replace("https://secretmanager.googleapis.com", &uri)
        .replace("*.rep.googleapis.com", "127.0.0.1");
    let manifest = Arc::new(Manifest::parse(&source).unwrap());
    let cp = testkit::control_plane(&uri);
    let mut state = SyncState::new(cp, Arc::new(testkit::FakeKms::opening(&sealed)), None);
    state.gcp_trust.google.token_url = format!("{uri}/google/token");
    state.manifests = Arc::new(move |_: &str| Some(manifest.clone()));
    state.local_test_provider = true;
    let resp = router(state)
        .oneshot(
            Request::post(format!("/internal/v1/integration-checks/{CHECK}/run"))
                .header("x-locksmith-org", ORG.to_string())
                .header("authorization", format!("Bearer {TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
        serde_json::json!({ "check_id": CHECK })
    );
}

#[tokio::test]
async fn a_check_signs_in_with_the_sealed_credential_and_writes_nothing() {
    let server = MockServer::start().await;
    let uri = server.uri();
    let r = check_answer(
        &server,
        serde_json::json!({ "field": "token", "secret_id": SECRET, "version": 2 }),
        &uri,
    )
    .await;
    assert_eq!(r, serde_json::json!({ "check_id": CHECK }));
}

#[tokio::test]
async fn a_check_reports_a_refused_credential_and_a_private_address() {
    let server = MockServer::start().await;
    let uri = server.uri();
    let r = check_answer(
        &server,
        serde_json::json!({ "field": "token", "text": "wrong" }),
        &uri,
    )
    .await;
    assert_eq!(r["error"], "auth");

    let server = MockServer::start().await;
    let r = check_answer(
        &server,
        serde_json::json!({ "field": "token", "secret_id": SECRET, "version": 2 }),
        "http://169.254.169.254",
    )
    .await;
    assert_eq!(r["error"], "egress_denied");
}

#[tokio::test]
async fn refuses_without_the_token_and_reports_a_private_settings_address() {
    let server = MockServer::start().await;
    let (first, _) = app(&server, &server.uri(), &[]).await;
    let resp = first.oneshot(request(None)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    let server = MockServer::start().await;
    let (metadata, _) = app(&server, "http://169.254.169.254", &[]).await;
    assert_eq!(report(metadata).await["error"], "egress_denied");
}

#[tokio::test]
async fn the_public_only_client_refuses_loopback_names() {
    let server = MockServer::start().await;
    let url = server.uri().replace("127.0.0.1", "localhost");
    let refused = Arc::new(AtomicBool::new(false));
    let resp = client(false, Arc::new(InternalHosts::default()), refused.clone())
        .unwrap()
        .get(url)
        .send()
        .await;
    assert!(resp.is_err());
    assert!(
        refused.load(Ordering::Relaxed),
        "the refusal is noted, so the run says egress_denied"
    );
}

#[tokio::test]
async fn an_internal_host_is_reached_only_for_a_connection_an_owner_or_admin_pointed_there() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/internal/v1/syncs/{SYNC}/spec")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "sync_id": SYNC,
            "provider": "fake",
            "auth_method": "api-key",
            "config": { "url": "https://10.9.0.5" },
            "environment_name": "PROD",
            "project_name": "shop",
            "internal_allowed": false,
        })))
        .mount(&server)
        .await;
    let cp = testkit::control_plane(&server.uri());
    let mut state = SyncState::new(
        cp,
        Arc::new(testkit::FakeKms {
            dek: None,
            calls: Default::default(),
        }),
        None,
    )
    .with_internal_hosts(Arc::new(InternalHosts::parse("10.9.0.0/16").unwrap()));
    state.manifests = Arc::new(|id| (id == "fake").then(|| manifest_of(false)));
    // A member saved the connection: the listed host is refused, as for a public-only client.
    assert_eq!(report(router(state)).await["error"], "egress_denied");
}

#[test]
fn internal_hosts_are_reachable_for_syncs_too() {
    let none = InternalHosts::default();
    let listed = InternalHosts::parse("git.corp.example, 10.9.0.0/16").unwrap();
    let private: IpAddr = "10.1.2.3".parse().unwrap();
    assert!(!sync_address_allowed(
        private,
        Some("git.corp.example"),
        false,
        &none
    ));
    assert!(sync_address_allowed(
        private,
        Some("git.corp.example"),
        false,
        &listed
    ));
    assert!(!sync_address_allowed(
        private,
        Some("wiki.corp.example"),
        false,
        &listed
    ));
    assert!(!sync_address_allowed(
        "169.254.169.254".parse().unwrap(),
        Some("git.corp.example"),
        false,
        &listed
    ));
    let config = BTreeMap::from([("instance_url".to_owned(), "https://10.9.0.5".to_owned())]);
    assert!(!config_hosts_allowed(&config, false, &none));
    assert!(config_hosts_allowed(&config, false, &listed));
}

#[tokio::test]
async fn a_value_the_provider_already_holds_is_not_written_again() {
    let server = MockServer::start().await;
    let (app, store) = app_with(&server, &server.uri(), &[], true).await;
    let first = report(app.clone()).await;
    assert_eq!(first["created"].as_u64(), Some(1));
    // The secret written is named by id and version for the ledger.
    assert_eq!(
        first["written"],
        serde_json::json!([{ "secret_id": SECRET, "version": 2, "change": "created" }])
    );
    let puts = |server_reqs: Vec<wiremock::Request>| {
        server_reqs
            .iter()
            .filter(|r| r.method.as_str() == "PUT")
            .count()
    };
    assert_eq!(puts(server.received_requests().await.unwrap()), 1);
    // The second run is told it manages the key now, as the control plane would.
    let server2 = MockServer::start().await;
    let (again, store2) = app_with(&server2, &server2.uri(), &["PROD_API_KEY"], true).await;
    let held = store.0.lock().unwrap().clone();
    *store2.0.lock().unwrap() = held;
    let second = report(again).await;
    assert_eq!(second["error"], serde_json::Value::Null);
    assert_eq!(
        (second["updated"].as_u64(), second["unchanged"].as_u64()),
        (Some(0), Some(1))
    );
    assert_eq!(
        puts(server2.received_requests().await.unwrap()),
        0,
        "nothing rewritten"
    );
    assert_eq!(second["written"], serde_json::json!([]));
}

#[test]
fn a_blob_names_every_secret_it_holds() {
    let entries = vec![
        SpecSecret {
            name: "A".into(),
            secret_id: Uuid::from_u128(1),
            version: 3,
        },
        SpecSecret {
            name: "B".into(),
            secret_id: Uuid::from_u128(2),
            version: 1,
        },
    ];
    let one = runtime::Written {
        remote: "PREFIX_B".into(),
        local: Some("B".into()),
        created: false,
    };
    let blob = runtime::Written {
        remote: "ALL".into(),
        local: None,
        created: true,
    };
    let w = written_secrets(&[one], &entries);
    assert_eq!(
        w.iter()
            .map(|w| (w.secret_id, w.version, w.change))
            .collect::<Vec<_>>(),
        vec![(Uuid::from_u128(2), 1, "updated")]
    );
    let w = written_secrets(&[blob], &entries);
    assert_eq!(
        w.iter()
            .map(|w| (w.secret_id, w.change))
            .collect::<Vec<_>>(),
        vec![
            (Uuid::from_u128(1), "created"),
            (Uuid::from_u128(2), "created")
        ]
    );
}

#[tokio::test]
async fn an_import_seals_the_new_keys_to_the_environment_and_leaves_unchanged_ones() {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as B64;
    use ls_envelope::{
        Binding, DataKey, Header, Purpose, SealKeyKind, SealPrivateKey, open_dek_hpke, open_version,
    };
    const ENV: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000000e1);
    const SEAL_KEY: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000000e2);
    let server = MockServer::start().await;
    let sealed = testkit::seal(ORG, SECRET, 2, b"canary-sync-value");
    Mock::given(method("GET"))
        .and(path(format!("/internal/v1/syncs/{SYNC}/spec")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "sync_id": SYNC,
            "provider": "fake",
            "auth_method": "api-key",
            "config": { "url": server.uri() },
            "credentials": [{ "field": "token", "secret_id": SECRET, "version": 2 }],
            "scope": { "app": "web" },
            "options": { "prefix": "{env}_" },
            "environment_name": "PROD",
            "project_name": "shop",
            "entries": [{ "name": "API_KEY", "secret_id": SECRET, "version": 2 }],
            "managed": [],
            "import": "overwrite",
            "environment_id": ENV,
        })))
        .mount(&server)
        .await;
    testkit::mount_material(&server, &sealed, SECRET, 2).await;
    Mock::given(method("GET"))
        .and(path(format!("/internal/v1/environments/{ENV}/reseal-key")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "key_id": SEAL_KEY,
            "environment_id": ENV,
            "wrap_key_id": testkit::key().to_string(),
            "wrapped_key": B64.encode(&sealed.wrapped),
        })))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path(format!("/internal/v1/syncs/{SYNC}/imported")))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;
    let store = Store::default();
    Mock::given(path_regex("^/apps/web/env.*"))
        .and(header("authorization", "Bearer canary-sync-value"))
        .respond_with(store.clone())
        .mount(&server)
        .await;
    {
        let mut s = store.0.lock().unwrap();
        // The same value as ours: unchanged. A new one: imported. One without the prefix: not this sync's.
        s.insert("PROD_API_KEY".into(), "canary-sync-value".into());
        s.insert("PROD_NEW_KEY".into(), "canary-imported-value".into());
        s.insert("DEV_OTHER".into(), "canary-other-value".into());
    }
    let cp = testkit::control_plane(&server.uri());
    let mut state = SyncState::new(cp, Arc::new(testkit::FakeKms::opening(&sealed)), None);
    state.manifests = Arc::new(move |id| (id == "fake").then(|| manifest_of(true)));
    state.local_test_provider = true;
    let r = report(router(state)).await;
    assert_eq!(r["error"], serde_json::Value::Null, "{r}");
    assert_eq!(
        (
            r["created"].as_u64(),
            r["unchanged"].as_u64(),
            r["updated"].as_u64()
        ),
        (Some(1), Some(1), Some(0))
    );
    // Nothing was written to the other system.
    assert_eq!(store.0.lock().unwrap().len(), 3);

    let put = server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.method.as_str() == "PUT" && r.url.path().ends_with("/imported"))
        .unwrap();
    let text = String::from_utf8(put.body.clone()).unwrap();
    assert!(!text.contains("canary-"), "only sealed values leave");
    let body: serde_json::Value = serde_json::from_str(&text).unwrap();
    let entries = body["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    let e = &entries[0];
    assert_eq!(
        (e["name"].as_str(), e["version"].as_u64()),
        (Some("NEW_KEY"), Some(1))
    );
    assert_eq!(e["key_id"], SEAL_KEY.to_string());
    let secret: Uuid = e["secret_id"].as_str().unwrap().parse().unwrap();
    assert_ne!(secret, SECRET);
    // The environment key opens it, bound to the new secret's first version.
    let bound = |purpose| Binding {
        org_id: *ORG.as_bytes(),
        secret_id: *secret.as_bytes(),
        version: 1,
        purpose,
    };
    let private = SealPrivateKey::from_secret(
        SealKeyKind::XWing,
        ls_envelope::SecretKey32::from_bytes(sealed.dek),
    );
    let wrapped = B64.decode(e["wrapped_dek"].as_str().unwrap()).unwrap();
    let ciphertext = B64.decode(e["ciphertext"].as_str().unwrap()).unwrap();
    let dek = open_dek_hpke(&private, &bound(Purpose::DekWrap), &wrapped).unwrap();
    let key = DataKey::from_parts(Header::parse(&ciphertext).unwrap().key_id, dek);
    let value = open_version(&key, &bound(Purpose::SecretPayload), &ciphertext).unwrap();
    assert_eq!(value.expose(), b"canary-imported-value");
}
