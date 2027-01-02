use super::*;
use crate::decrypt::testkit::{self, TOKEN};
use crate::decrypt::{CacheSettings, DekCache};
use axum::body::Body;
use axum::http::Request;
use ls_envelope::{DataKey, Header, open_version};
use tower::ServiceExt;
use wiremock::matchers::{body_string_contains, header as has_header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[path = "oauth_broker_tests/github.rs"]
mod github;
#[path = "oauth_broker_tests/mcp.rs"]
mod mcp;

use mcp::*;

const ORG: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000002a1);
const ENV: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000002e1);
const FLOW: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000002f1);
const SEAL_KEY: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000002d4);
const CONNECTION: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000002c1);
const CREDENTIAL: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000002b1);
const NEXT: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000002b2);

fn state_of(org: Uuid) -> String {
    let mut b = org.as_bytes().to_vec();
    b.extend_from_slice(&[9u8; 32]);
    B64URL.encode(b)
}

/// A provider whose OAuth endpoints are the fake server's.
fn manifest(provider_url: &str) -> Arc<Manifest> {
    Arc::new(
        Manifest::parse(&format!(
            r#"
id = "demo"
name = "Demo"
category = "ci"
egress = ["api.demo.test"]
base_url = "https://api.demo.test"

[capabilities]
sync_out = true

[[auth]]
method = "oauth2"
fields = [{{ name = "token", label = "Demo sign-in", secret = true }}]
headers = {{ Authorization = "Bearer {{{{auth.token}}}}" }}
authorization_url = "https://demo.test/oauth/authorize"
token_url = "{provider_url}/token"
scopes = ["api", "write"]

[ops.check]
request = {{ path = "/me" }}

[ops.list]
request = {{ path = "/vars" }}
items = "$[*]"
key = "$.key"

[ops.put]
request = {{ method = "PUT", path = "/vars/{{{{key}}}}", body = {{ value = "{{{{value}}}}" }} }}
"#
        ))
        .unwrap(),
    )
}

fn test_http() -> reqwest::Client {
    crate::http_client::build(Duration::from_secs(2), Duration::from_secs(5), None).unwrap()
}

fn cp(server: &MockServer) -> Arc<ControlPlane> {
    testkit::control_plane(&server.uri())
}

/// The environment's X-Wing key, which the fake KMS "unwraps" to `dek`.
async fn mount_seal_key(server: &MockServer, sealed: &testkit::Sealed) {
    Mock::given(method("GET"))
        .and(path(format!("/internal/v1/environments/{ENV}/reseal-key")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "key_id": SEAL_KEY,
            "environment_id": ENV,
            "wrap_key_id": testkit::key().to_string(),
            "wrapped_key": B64.encode(&sealed.wrapped),
        })))
        .mount(server)
        .await;
}

fn broker(server: &MockServer, dek: [u8; 32], public: Option<&str>) -> Router {
    broker_with(server, dek, public, McpApps::default())
}

fn broker_with(server: &MockServer, dek: [u8; 32], public: Option<&str>, mcp: McpApps) -> Router {
    let mut apps = Apps::default().with("demo", "client-1", "test-only-client-secret");
    apps.mcp = Arc::new(mcp);
    let provider = server.uri();
    router(BrokerState {
        control_plane: cp(server),
        unwrapper: Arc::new(testkit::FakeKms {
            dek: Some(dek),
            calls: Default::default(),
        }),
        apps: Arc::new(apps),
        public_url: public.map(|p| Url::parse(p).unwrap()),
        console_url: Some(Url::parse("https://console.example/app").unwrap()),
        fixed_org: None,
        manifests: Arc::new(move |id: &str| (id == "demo").then(|| manifest(&provider))),
        http: test_http(),
        local_test_provider: true,
    })
}

async fn send(app: &Router, uri: &str) -> Response {
    app.clone()
        .oneshot(Request::get(uri).body(Body::empty()).unwrap())
        .await
        .unwrap()
}

/// `uri` opened with `cookie`.
async fn send_with(app: &Router, uri: &str, cookie: &str) -> Response {
    let req = Request::get(uri).header(header::COOKIE, cookie);
    app.clone()
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

/// The provider's answer at `uri`, in the browser that started the sign-in of [`ORG`].
async fn come_back(app: &Router, uri: &str) -> Response {
    let public = Url::parse("https://gw.example").unwrap();
    let cookie = format!("{}=1", flow_cookie(&public, &state_of(ORG)));
    send_with(app, uri, &cookie).await
}

async fn text(resp: Response) -> String {
    let b = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    String::from_utf8(b.to_vec()).unwrap()
}

fn open(sealed: &testkit::Sealed, credential: Uuid, ciphertext: &[u8], wrapped: &[u8]) -> Vec<u8> {
    let b = |purpose| Binding {
        org_id: *ORG.as_bytes(),
        secret_id: *credential.as_bytes(),
        version: 1,
        purpose,
    };
    let private = SealPrivateKey::from_secret(
        SealKeyKind::XWing,
        ls_envelope::SecretKey32::from_bytes(sealed.dek),
    );
    let dek = open_dek_hpke(&private, &b(Purpose::DekWrap), wrapped).unwrap();
    let key = DataKey::from_parts(Header::parse(ciphertext).unwrap().key_id, dek);
    open_version(&key, &b(Purpose::SecretPayload), ciphertext)
        .unwrap()
        .expose()
        .to_vec()
}

#[test]
fn apps_come_in_pairs_from_the_environment() {
    assert_eq!(env_prefix("gitlab"), "LOCKSMITH_OAUTH_GITLAB");
    assert_eq!(
        env_prefix("cloudflare-workers"),
        "LOCKSMITH_OAUTH_CLOUDFLARE_WORKERS"
    );
    let vars: BTreeMap<&str, &str> = [
        ("LOCKSMITH_OAUTH_GITLAB_CLIENT_ID", "gl-id"),
        ("LOCKSMITH_OAUTH_GITLAB_CLIENT_SECRET", "gl-secret"),
    ]
    .into();
    let apps = Apps::from_lookup(|k| vars.get(k).map(|v| (*v).to_owned())).unwrap();
    assert_eq!(apps.ids(), ["gitlab"]);
    assert_eq!(apps.get("gitlab").unwrap().client_id, "gl-id");
    let half: BTreeMap<&str, &str> = [("LOCKSMITH_OAUTH_BITBUCKET_CLIENT_ID", "bb-id")].into();
    assert_eq!(
        Apps::from_lookup(|k| half.get(k).map(|v| (*v).to_owned()))
            .err()
            .as_deref(),
        Some("LOCKSMITH_OAUTH_BITBUCKET_CLIENT_SECRET")
    );
    assert!(Apps::from_lookup(|_| None).unwrap().is_empty());
}

#[test]
fn a_state_names_its_org() {
    assert_eq!(org_of(&state_of(ORG)), Some(ORG));
    assert_eq!(org_of(""), None);
    assert_eq!(org_of("not-a-state"), None);
    assert_eq!(org_of(&state_of(Uuid::nil())), None);
    assert_eq!(org_of(&B64URL.encode([1u8; 20])), None);
}

#[tokio::test]
async fn the_app_list_needs_the_service_token_and_a_public_url() {
    let server = MockServer::start().await;
    let app = broker(&server, [1; 32], Some("https://gw.example"));
    let list = |token: Option<&str>| {
        let mut b = Request::get(APPS_PATH);
        if let Some(t) = token {
            b = b.header("authorization", format!("Bearer {t}"));
        }
        b.body(Body::empty()).unwrap()
    };
    let resp = app.clone().oneshot(list(None)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let resp = app.clone().oneshot(list(Some("wrong"))).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let resp = app.oneshot(list(Some(TOKEN))).await.unwrap();
    assert_eq!(text(resp).await, r#"{"providers":["demo","mcp"]}"#);
    let none = broker(&server, [1; 32], None);
    let resp = none.oneshot(list(Some(TOKEN))).await.unwrap();
    assert_eq!(text(resp).await, r#"{"providers":[]}"#);
}

async fn open_with(app: &Router, origin: Option<&str>, body: serde_json::Value) -> Response {
    let mut req = Request::post(START_PATH).header(header::CONTENT_TYPE, "application/json");
    if let Some(o) = origin {
        req = req.header(header::ORIGIN, o);
    }
    app.clone()
        .oneshot(req.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap()
}

#[tokio::test]
async fn the_start_page_waits_for_the_consoles_binding_and_names_no_provider() {
    let server = MockServer::start().await;
    let app = broker(&server, [1; 32], Some("https://gw.example/"));
    let s = state_of(ORG);
    let resp = send(&app, &format!("{START_PATH}?state={s}")).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
    let csp = resp.headers()[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(csp.contains("connect-src 'self'"), "{csp}");
    let page = text(resp).await;
    // It takes the binding only from the console's origin and the window that opened it, and asks for it there.
    assert!(page.contains(r#""https://console.example""#));
    assert!(page.contains("e.source!==window.opener"));
    assert!(page.contains("locksmith-oauth-ready"));
    assert!(!page.contains("demo.test"));
    // The browser must keep the cookie the answer to its `POST` sets.
    assert!(page.contains("credentials:'same-origin'"));
    // Opening the page claims nothing.
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn start_with_the_binding_sends_the_browser_to_the_provider_with_pkce() {
    let server = MockServer::start().await;
    let s = state_of(ORG);
    Mock::given(method("POST"))
        .and(path("/internal/v1/oauth-flows/start"))
        .and(has_header("x-locksmith-org", ORG.to_string().as_str()))
        .and(body_string_contains(s.as_str()))
        .and(body_string_contains("binding-from-the-console"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "flow_id": FLOW,
            "provider": "demo",
            "code_challenge": "challenge-abc",
        })))
        .mount(&server)
        .await;
    let app = broker(&server, [1; 32], Some("https://gw.example/"));
    let body = serde_json::json!({ "state": s, "binding": "binding-from-the-console" });
    // Only the gateway's own page may ask.
    for origin in [
        None,
        Some("https://evil.example"),
        Some("https://console.example"),
    ] {
        assert_eq!(
            open_with(&app, origin, body.clone()).await.status(),
            StatusCode::FORBIDDEN
        );
    }
    let resp = open_with(&app, Some("https://gw.example"), body).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
    let v: serde_json::Value = serde_json::from_str(&text(resp).await).unwrap();
    let to = Url::parse(v["location"].as_str().unwrap()).unwrap();
    assert_eq!(to.host_str(), Some("demo.test"));
    let q: BTreeMap<String, String> = to.query_pairs().into_owned().collect();
    assert_eq!(q["response_type"], "code");
    assert_eq!(q["client_id"], "client-1");
    assert_eq!(q["redirect_uri"], "https://gw.example/oauth/callback");
    assert_eq!(q["scope"], "api write");
    assert_eq!(q["state"], s);
    assert_eq!(q["code_challenge"], "challenge-abc");
    assert_eq!(q["code_challenge_method"], "S256");
    assert!(!to.as_str().contains("test-only-client-secret"));
}

#[tokio::test]
async fn a_wrong_binding_a_used_or_old_state_and_another_orgs_state_on_a_fixed_gateway_start_nothing()
 {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/internal/v1/oauth-flows/start"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;
    let app = broker(&server, [1; 32], Some("https://gw.example"));
    let open = |state: String| serde_json::json!({ "state": state, "binding": "forwarded-link" });
    let resp = open_with(&app, Some("https://gw.example"), open(state_of(ORG))).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        open_with(&app, Some("https://gw.example"), open("nope".into()))
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    // A state that does not read as one gets the expired page, with no handshake.
    let resp = send(&app, &format!("{START_PATH}?state=nope")).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    let csp = resp.headers()[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(
        csp.starts_with("default-src 'none'; script-src 'sha256-"),
        "{csp}"
    );
    let page = text(resp).await;
    assert!(page.contains("expired"));
    assert!(
        page.contains(r#""https://console.example""#),
        "posts to the console's origin only"
    );

    let fixed = router(BrokerState {
        control_plane: cp(&server),
        unwrapper: Arc::new(testkit::FakeKms {
            dek: Some([1; 32]),
            calls: Default::default(),
        }),
        apps: Arc::new(Apps::default()),
        public_url: Some(Url::parse("https://gw.example").unwrap()),
        console_url: None,
        fixed_org: Some(Uuid::from_u128(5)),
        manifests: Arc::new(|_: &str| None),
        http: test_http(),
        local_test_provider: true,
    });
    let resp = open_with(&fixed, Some("https://gw.example"), open(state_of(ORG))).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    // Without a console origin no start page is served.
    let resp = send(
        &fixed,
        &format!("{START_PATH}?state={}", state_of(Uuid::from_u128(5))),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    // Only the first 404 above reached the control plane: the fixed gateway asked nothing.
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn the_callback_exchanges_the_code_and_stores_the_token_set_sealed_to_the_environment() {
    let server = MockServer::start().await;
    let sealed = testkit::seal(ORG, ENV, 0, b"unused");
    let s = state_of(ORG);
    Mock::given(method("POST"))
        .and(path("/internal/v1/oauth-flows/exchange"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "flow_id": FLOW,
            "provider": "demo",
            "environment_id": ENV,
            "code_verifier": "verifier-xyz",
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/token"))
        // HTTP Basic client authentication: client-1:test-only-client-secret.
        .and(has_header(
            "authorization",
            format!("Basic {}", B64.encode("client-1:test-only-client-secret")).as_str(),
        ))
        .and(body_string_contains("grant_type=authorization_code"))
        .and(body_string_contains("code=code-123"))
        .and(body_string_contains("code_verifier=verifier-xyz"))
        .and(body_string_contains(
            "redirect_uri=https%3A%2F%2Fgw.example%2Foauth%2Fcallback",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "canary-access",
            "refresh_token": "canary-refresh",
            "expires_in": 7200,
            "token_type": "bearer",
        })))
        .mount(&server)
        .await;
    mount_seal_key(&server, &sealed).await;
    Mock::given(method("PUT"))
        .and(path(format!("/internal/v1/oauth-flows/{FLOW}")))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;
    let app = broker(&server, sealed.dek, Some("https://gw.example"));
    let resp = come_back(&app, &format!("{CALLBACK_PATH}?state={s}&code=code-123")).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let page = text(resp).await;
    assert!(!page.contains(&FLOW.to_string()) && page.contains(r#""ok":true"#));
    assert!(!page.contains("canary"));

    let put = server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.method.as_str() == "PUT")
        .unwrap();
    let raw = String::from_utf8(put.body.clone()).unwrap();
    assert!(
        !raw.contains("canary"),
        "the control plane gets sealed blobs only"
    );
    let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let set = &body["token_set"];
    assert_eq!(set["key_id"], SEAL_KEY.to_string());
    let credential: Uuid = set["credential_id"].as_str().unwrap().parse().unwrap();
    let ciphertext = B64.decode(set["ciphertext"].as_str().unwrap()).unwrap();
    let wrapped = B64.decode(set["wrapped_dek"].as_str().unwrap()).unwrap();
    let value: serde_json::Value =
        serde_json::from_slice(&open(&sealed, credential, &ciphertext, &wrapped)).unwrap();
    assert_eq!(value["access_token"], "canary-access");
    assert_eq!(value["refresh_token"], "canary-refresh");
    let at = value["expires_at"].as_i64().unwrap();
    assert!((now_secs() + 7100..=now_secs() + 7200).contains(&at));
}

#[tokio::test]
async fn a_refused_consent_is_stored_as_denied_and_nothing_is_exchanged() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/internal/v1/oauth-flows/exchange"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "flow_id": FLOW,
            "provider": "demo",
            "environment_id": ENV,
            "code_verifier": "verifier-xyz",
        })))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path(format!("/internal/v1/oauth-flows/{FLOW}")))
        .and(body_string_contains(r#"{"reason":"denied"}"#))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;
    let app = broker(&server, [1; 32], Some("https://gw.example"));
    let resp = come_back(
        &app,
        &format!(
            "{CALLBACK_PATH}?state={}&error=access_denied",
            state_of(ORG)
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert!(text(resp).await.contains(r#""reason":"denied""#));
    assert!(
        !server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .any(|r| r.url.path() == "/token")
    );
}

/// The `Set-Cookie` of `resp`.
fn set_cookie(resp: &Response) -> String {
    let v = resp.headers().get(header::SET_COOKIE).expect("a cookie");
    v.to_str().unwrap().to_owned()
}

#[tokio::test]
async fn a_sign_in_ends_only_in_the_browser_that_started_it() {
    let (server, sealed) = mcp_world_with_client().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "access_token": "canary-access" })),
        )
        .expect(1)
        .mount(&server)
        .await;
    let app = broker(&server, sealed.dek, Some("https://gw.example"));
    let s = state_of(ORG);
    let body = serde_json::json!({ "state": s, "binding": "binding-from-the-console" });
    let started = open_with(&app, Some("https://gw.example"), body).await;
    let set = set_cookie(&started);
    assert!(set.starts_with("__Host-ls_oauth_"), "{set}");
    for part in ["; Path=/", "; HttpOnly", "; Secure", "; SameSite=Lax"] {
        assert!(set.contains(part), "{set}");
    }
    assert!(!set.contains(&s), "the cookie does not give the state away");
    let cookie = set.split(';').next().unwrap();

    let asked = server.received_requests().await.unwrap().len();
    let back = format!(
        "{CALLBACK_PATH}?state={s}&code=code-123&iss={}",
        server.uri()
    );
    let public = Url::parse("https://gw.example").unwrap();
    let other = format!("{}=1", flow_cookie(&public, &state_of(Uuid::from_u128(5))));
    for (held, resp) in [
        ("none", send(&app, &back).await),
        ("another sign-in's", send_with(&app, &back, &other).await),
        (
            "a refusal",
            send(
                &app,
                &format!("{CALLBACK_PATH}?state={s}&error=access_denied"),
            )
            .await,
        ),
    ] {
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{held}");
        let page = text(resp).await;
        assert!(page.contains(r#""reason":"other_browser""#), "{held}");
        assert!(
            !page.contains("window.close"),
            "{held}: the reason stays readable"
        );
    }
    // Nothing was claimed, exchanged or stored, so the sign-in still waits for its own browser.
    assert_eq!(server.received_requests().await.unwrap().len(), asked);

    let resp = send_with(&app, &back, &format!("a=b; {other}; {cookie}")).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let cleared = set_cookie(&resp);
    let name = cookie.split_once('=').unwrap().0;
    assert!(cleared.starts_with(&format!("{name}=;")), "{cleared}");
    assert!(cleared.contains("Max-Age=0"), "{cleared}");
}

#[tokio::test]
async fn a_gateway_on_plain_http_sets_a_cookie_its_browser_keeps() {
    let (server, sealed) = mcp_world_with_client().await;
    let app = broker(&server, sealed.dek, Some("http://localhost:8099"));
    let body = serde_json::json!({ "state": state_of(ORG), "binding": "b" });
    let set = set_cookie(&open_with(&app, Some("http://localhost:8099"), body).await);
    assert!(
        set.starts_with("ls_oauth_") && !set.contains("Secure"),
        "{set}"
    );
}

fn stored(access: &str, refresh: Option<&str>, expires_at: Option<i64>) -> SecretBytes {
    SecretBytes::new(
        serde_json::to_vec(&serde_json::json!({
            "access_token": access,
            "refresh_token": refresh,
            "expires_at": expires_at,
        }))
        .unwrap(),
    )
}

struct Run {
    cp: Arc<ControlPlane>,
    kms: Arc<testkit::FakeKms>,
    decryptor: Decryptor,
    apps: Apps,
    manifest: Arc<Manifest>,
    http: reqwest::Client,
}

fn run_for(server: &MockServer, dek: [u8; 32]) -> Run {
    let cp = Arc::new(cp(server).for_org(ORG));
    let kms = Arc::new(testkit::FakeKms {
        dek: Some(dek),
        calls: Default::default(),
    });
    Run {
        decryptor: Decryptor::new(
            ORG,
            cp.clone(),
            kms.clone(),
            Arc::new(DekCache::new(CacheSettings::default())),
        ),
        cp,
        kms,
        apps: Apps::default().with("demo", "client-1", "test-only-client-secret"),
        manifest: manifest(&server.uri()),
        http: test_http(),
    }
}

impl Run {
    fn refresher(&self, connection_id: Option<Uuid>) -> Refresher<'_> {
        Refresher {
            cp: &self.cp,
            unwrapper: self.kms.as_ref(),
            decryptor: &self.decryptor,
            vendor: Vendor::Provider {
                apps: &self.apps,
                manifest: &self.manifest,
            },
            org: ORG,
            holder: connection_id.map(Holder::Connection),
            http: &self.http,
        }
    }
}

#[tokio::test]
async fn a_token_that_is_not_about_to_expire_is_used_as_it_is() {
    let server = MockServer::start().await;
    let run = run_for(&server, [1; 32]);
    let later = now_secs() + 3600;
    for set in [
        stored("fresh", Some("r"), Some(later)),
        stored("no-expiry", Some("r"), None),
        // Expired with no refresh token: used, and the provider decides.
        stored("expired-no-refresh", None, Some(now_secs() - 10)),
    ] {
        let raw: Vec<u8> = set.expose().to_vec();
        let want = TokenSet::parse(&raw).unwrap().access_token.to_string();
        let got = access_token(&run.refresher(Some(CONNECTION)), CREDENTIAL, set)
            .await
            .unwrap();
        assert_eq!(*got, want);
    }
    assert!(server.received_requests().await.unwrap().is_empty());
    assert!(
        access_token(
            &run.refresher(None),
            CREDENTIAL,
            SecretBytes::new(b"not json".to_vec())
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn an_expiring_token_is_refreshed_under_the_lease_and_takes_the_old_ones_place() {
    let server = MockServer::start().await;
    let sealed = testkit::seal(ORG, ENV, 0, b"unused");
    Mock::given(method("POST"))
        .and(path(format!(
            "/internal/v1/connections/{CONNECTION}/oauth-refresh"
        )))
        .and(body_string_contains(to_ref(CREDENTIAL).as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "granted",
            "environment_id": ENV,
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("grant_type=refresh_token"))
        .and(body_string_contains("refresh_token=canary-old-refresh"))
        // This provider keeps the refresh token: its answer has none.
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "canary-new-access",
            "expires_in": 3600,
        })))
        .expect(1)
        .mount(&server)
        .await;
    mount_seal_key(&server, &sealed).await;
    Mock::given(method("PUT"))
        .and(path(format!(
            "/internal/v1/connections/{CONNECTION}/oauth-credential"
        )))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;
    let run = run_for(&server, sealed.dek);
    let got = access_token(
        &run.refresher(Some(CONNECTION)),
        CREDENTIAL,
        stored(
            "canary-old-access",
            Some("canary-old-refresh"),
            Some(now_secs() + 30),
        ),
    )
    .await
    .unwrap();
    assert_eq!(*got, "canary-new-access");

    let put = server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.method.as_str() == "PUT")
        .unwrap();
    let raw = String::from_utf8(put.body.clone()).unwrap();
    assert!(!raw.contains("canary"));
    let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(body["replaces"], to_ref(CREDENTIAL));
    let set = &body["token_set"];
    let credential: Uuid = set["credential_id"].as_str().unwrap().parse().unwrap();
    let value: serde_json::Value = serde_json::from_slice(&open(
        &sealed,
        credential,
        &B64.decode(set["ciphertext"].as_str().unwrap()).unwrap(),
        &B64.decode(set["wrapped_dek"].as_str().unwrap()).unwrap(),
    ))
    .unwrap();
    assert_eq!(value["access_token"], "canary-new-access");
    assert_eq!(
        value["refresh_token"], "canary-old-refresh",
        "kept when the provider sent none"
    );
}

#[tokio::test]
async fn a_run_that_finds_the_lease_held_waits_and_signs_in_with_the_other_runs_token_set() {
    let server = MockServer::start().await;
    let next = testkit::seal(
        ORG,
        NEXT,
        1,
        br#"{"access_token":"canary-other-run","expires_at":99999999999}"#,
    );
    Mock::given(method("POST"))
        .and(path(format!(
            "/internal/v1/connections/{CONNECTION}/oauth-refresh"
        )))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "status": "busy" })),
        )
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!(
            "/internal/v1/connections/{CONNECTION}/oauth-refresh"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "replaced",
            "credential_ref": to_ref(NEXT),
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/internal/v1/secrets/{NEXT}/versions/1/material"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(next.json(NEXT, 1)))
        .mount(&server)
        .await;
    let run = run_for(&server, next.dek);
    let got = access_token(
        &run.refresher(Some(CONNECTION)),
        CREDENTIAL,
        stored("old", Some("canary-old-refresh"), Some(now_secs() - 5)),
    )
    .await
    .unwrap();
    assert_eq!(*got, "canary-other-run");
    assert!(
        !server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .any(|r| r.url.path() == "/token"),
        "only one run spends the refresh token"
    );
}

#[tokio::test]
async fn a_revoked_refresh_token_is_an_auth_failure() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(format!(
            "/internal/v1/connections/{CONNECTION}/oauth-refresh"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "granted",
            "environment_id": ENV,
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(
            ResponseTemplate::new(400)
                .set_body_json(serde_json::json!({ "error": "invalid_grant" })),
        )
        .mount(&server)
        .await;
    let run = run_for(&server, [1; 32]);
    let got = access_token(
        &run.refresher(Some(CONNECTION)),
        CREDENTIAL,
        stored("old", Some("revoked"), Some(now_secs())),
    )
    .await;
    assert_eq!(got.err(), Some("auth"));
}

#[tokio::test]
async fn a_failed_refresh_gives_the_lease_up() {
    let server = MockServer::start().await;
    let lease = format!("/internal/v1/connections/{CONNECTION}/oauth-refresh");
    Mock::given(method("POST"))
        .and(path(lease.clone()))
        .and(body_string_contains("\"release\":true"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "released",
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(lease))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "granted",
            "environment_id": ENV,
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&server)
        .await;
    let run = run_for(&server, [1; 32]);
    let got = access_token(
        &run.refresher(Some(CONNECTION)),
        CREDENTIAL,
        stored("old", Some("refresh-1"), Some(now_secs())),
    )
    .await;
    assert!(got.is_err());
    server.verify().await;
}
