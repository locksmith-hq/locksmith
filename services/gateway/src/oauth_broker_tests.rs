use super::*;
use crate::decrypt::testkit;
use crate::decrypt::{CacheSettings, DekCache};
use axum::body::Body;
use axum::http::Request;
use ls_envelope::{DataKey, Header, open_version};
use tower::ServiceExt;
use wiremock::matchers::{body_string_contains, header as has_header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const TOKEN: &str = "test-only-gateway-service-token-0123456789";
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
    Arc::new(
        ControlPlane::new(
            Url::parse(&server.uri()).unwrap(),
            Uuid::nil(),
            SecretString::from(TOKEN),
        )
        .unwrap(),
    )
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

// --- GitHub App installs (github_app.rs) ---

const INSTALLATION: u64 = 4242;
const APP_ID: u64 = 777;

/// A fresh 2048-bit RSA key (PKCS#8 PEM), or `None` where `openssl` is not installed.
fn rsa_key() -> Option<String> {
    let out = std::process::Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
        ])
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8(out.stdout).ok())
        .flatten()
}

fn github_app(server: &MockServer, key: &str) -> GithubApp {
    let base = Url::parse(&server.uri()).unwrap();
    GithubApp::new(
        APP_ID,
        "locksmith-test",
        "Iv1.client",
        "test-only-app-secret",
        key,
    )
    .at(base.clone(), base)
}

fn github_broker(server: &MockServer, dek: [u8; 32], key: &str) -> Router {
    router(BrokerState {
        control_plane: cp(server),
        unwrapper: Arc::new(testkit::FakeKms {
            dek: Some(dek),
            calls: Default::default(),
        }),
        apps: Arc::new(Apps::default().with_github(github_app(server, key))),
        public_url: Some(Url::parse("https://gw.example").unwrap()),
        console_url: Some(Url::parse("https://console.example/app").unwrap()),
        fixed_org: None,
        manifests: Arc::new(|id: &str| ls_providers::registry::find(id)),
        http: test_http(),
        local_test_provider: true,
    })
}

#[test]
fn the_github_app_is_all_or_nothing_from_the_environment() {
    let Some(key) = rsa_key() else {
        return;
    };
    let one_line = key.replace('\n', "\\n");
    let env = |pairs: &[(&str, &str)]| {
        let pairs: Vec<(String, String)> = pairs
            .iter()
            .map(|(k, v)| ((*k).into(), (*v).into()))
            .collect();
        move |k: &str| pairs.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone())
    };
    assert!(GithubApp::from_lookup(env(&[])).unwrap().is_none());
    let full = [
        ("LOCKSMITH_GITHUB_APP_ID", "777"),
        ("LOCKSMITH_GITHUB_APP_SLUG", "locksmith-dev"),
        ("LOCKSMITH_GITHUB_APP_CLIENT_ID", "Iv1.client"),
        ("LOCKSMITH_GITHUB_APP_CLIENT_SECRET", "test-only-app-secret"),
        ("LOCKSMITH_GITHUB_APP_PRIVATE_KEY", one_line.as_str()),
    ];
    let app = GithubApp::from_lookup(env(&full)).unwrap().unwrap();
    assert!(
        app.install_url("st")
            .unwrap()
            .starts_with("https://github.com/apps/locksmith-dev/installations/new?state=st")
    );
    assert_eq!(
        GithubApp::from_lookup(env(&full[..4])).err().as_deref(),
        Some("LOCKSMITH_GITHUB_APP_PRIVATE_KEY")
    );
    let mut bad = full;
    bad[0].1 = "seven";
    assert_eq!(
        GithubApp::from_lookup(env(&bad)).err().as_deref(),
        Some("LOCKSMITH_GITHUB_APP_ID")
    );
    let mut bad = full;
    bad[4].1 = "not a key";
    assert_eq!(
        GithubApp::from_lookup(env(&bad)).err().as_deref(),
        Some("LOCKSMITH_GITHUB_APP_PRIVATE_KEY")
    );
    let mut bad = full;
    bad[1].1 = "../evil";
    assert_eq!(
        GithubApp::from_lookup(env(&bad)).err().as_deref(),
        Some("LOCKSMITH_GITHUB_APP_SLUG")
    );
    // The app makes `github` one of the gateway's sign-ins.
    let apps = Apps::from_lookup(env(&full)).unwrap();
    assert_eq!(apps.ids(), vec!["github".to_owned()]);
}

#[tokio::test]
async fn a_github_flow_sends_the_browser_to_install_the_app_with_the_state() {
    let Some(key) = rsa_key() else {
        return;
    };
    let server = MockServer::start().await;
    let s = state_of(ORG);
    Mock::given(method("POST"))
        .and(path("/internal/v1/oauth-flows/start"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "flow_id": FLOW,
            "provider": "github",
            "code_challenge": "unused-by-github",
        })))
        .mount(&server)
        .await;
    let app = github_broker(&server, [1; 32], &key);
    let resp = open_with(
        &app,
        Some("https://gw.example"),
        serde_json::json!({ "state": s, "binding": "b" }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(set_cookie(&resp).starts_with("__Host-ls_oauth_"));
    let v: serde_json::Value = serde_json::from_str(&text(resp).await).unwrap();
    let to = Url::parse(v["location"].as_str().unwrap()).unwrap();
    assert_eq!(to.path(), "/apps/locksmith-test/installations/new");
    let q: BTreeMap<String, String> = to.query_pairs().into_owned().collect();
    assert_eq!(q, BTreeMap::from([("state".to_owned(), s)]));
}

async fn mount_github_exchange(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/internal/v1/oauth-flows/exchange"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "flow_id": FLOW,
            "provider": "github",
            "environment_id": ENV,
            "code_verifier": "unused",
        })))
        .mount(server)
        .await;
    Mock::given(method("PUT"))
        .and(path(format!("/internal/v1/oauth-flows/{FLOW}")))
        .respond_with(ResponseTemplate::new(204))
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/login/oauth/access_token"))
        .and(body_string_contains("client_id=Iv1.client"))
        .and(body_string_contains("client_secret=test-only-app-secret"))
        .and(body_string_contains("code=code-123"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "canary-user-token",
            "token_type": "bearer",
        })))
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/login/oauth/access_token"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "error": "bad_verification_code" })),
        )
        .mount(server)
        .await;
    // The user reaches this app's installations 4242 (on acme, which they own), 6161 (on their own account), 7171 (on
    // beta, where they are a member only), 8181 (on another user's account) and another app's 5151.
    Mock::given(method("GET"))
        .and(path("/user/installations"))
        .and(has_header("authorization", "Bearer canary-user-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 5,
            "installations": [
                { "id": 5151, "app_id": 1, "account": { "login": "acme", "type": "Organization" } },
                { "id": INSTALLATION, "app_id": APP_ID, "account": { "login": "acme", "type": "Organization" } },
                { "id": 6161, "app_id": APP_ID, "account": { "login": "Octo-Cat", "type": "User" } },
                { "id": 7171, "app_id": APP_ID, "account": { "login": "beta", "type": "Organization" } },
                { "id": 8181, "app_id": APP_ID, "account": { "login": "someone-else", "type": "User" } },
            ],
        })))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/user"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "login": "octo-cat" })),
        )
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/user/memberships/orgs/acme"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "state": "active", "role": "admin" })),
        )
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/user/memberships/orgs/beta"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "state": "active", "role": "member" })),
        )
        .mount(server)
        .await;
}

/// The body of the flow's finish, as the control plane got it.
async fn finished(server: &MockServer) -> serde_json::Value {
    let put = server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.method.as_str() == "PUT")
        .unwrap();
    serde_json::from_slice(&put.body).unwrap()
}

#[tokio::test]
async fn an_install_keeps_an_installation_of_this_app_on_an_organization_the_user_owns() {
    let Some(key) = rsa_key() else {
        return;
    };
    let server = MockServer::start().await;
    let sealed = testkit::seal(ORG, ENV, 0, b"unused");
    mount_github_exchange(&server).await;
    mount_seal_key(&server, &sealed).await;
    let app = github_broker(&server, sealed.dek, &key);
    let s = state_of(ORG);
    let resp = come_back(
        &app,
        &format!("{CALLBACK_PATH}?state={s}&code=code-123&installation_id={INSTALLATION}&setup_action=install"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(!text(resp).await.contains("canary"));
    let body = finished(&server).await;
    assert!(!body.to_string().contains("canary"));
    let set = &body["token_set"];
    let credential: Uuid = set["credential_id"].as_str().unwrap().parse().unwrap();
    let ciphertext = B64.decode(set["ciphertext"].as_str().unwrap()).unwrap();
    let wrapped = B64.decode(set["wrapped_dek"].as_str().unwrap()).unwrap();
    let value = open(&sealed, credential, &ciphertext, &wrapped);
    assert_eq!(github_app::installation_of(&value), Some(INSTALLATION));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&value).unwrap(),
        serde_json::json!({ "github_installation_id": INSTALLATION })
    );
}

#[tokio::test]
async fn an_install_on_the_users_own_account_is_kept() {
    let Some(key) = rsa_key() else {
        return;
    };
    let server = MockServer::start().await;
    let sealed = testkit::seal(ORG, ENV, 0, b"unused");
    mount_github_exchange(&server).await;
    mount_seal_key(&server, &sealed).await;
    let app = github_broker(&server, sealed.dek, &key);
    let s = state_of(ORG);
    let resp = come_back(
        &app,
        &format!(
            "{CALLBACK_PATH}?state={s}&code=code-123&installation_id=6161&setup_action=install"
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(finished(&server).await.get("token_set").is_some());
}

#[tokio::test]
async fn an_installation_the_user_cannot_reach_or_administer_another_apps_a_bad_code_or_a_request_keep_nothing()
 {
    let Some(key) = rsa_key() else {
        return;
    };
    for (query, reason) in [
        (
            "code=code-123&installation_id=9999&setup_action=install",
            "not_installed",
        ),
        (
            "code=code-123&installation_id=5151&setup_action=install",
            "not_this_app",
        ),
        // A member of the organization who can reach the installation, and an installation on another user's account.
        (
            "code=code-123&installation_id=7171&setup_action=install",
            "not_admin",
        ),
        (
            "code=code-123&installation_id=8181&setup_action=install",
            "not_admin",
        ),
        (
            "code=stolen&installation_id=4242&setup_action=install",
            "exchange",
        ),
        ("code=code-123&setup_action=request", "requested"),
        (
            "code=code-123&installation_id=x&setup_action=install",
            "provider_error",
        ),
    ] {
        let server = MockServer::start().await;
        let sealed = testkit::seal(ORG, ENV, 0, b"unused");
        mount_github_exchange(&server).await;
        mount_seal_key(&server, &sealed).await;
        let app = github_broker(&server, sealed.dek, &key);
        let s = state_of(ORG);
        let resp = come_back(&app, &format!("{CALLBACK_PATH}?state={s}&{query}")).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{query}");
        assert_eq!(
            finished(&server).await,
            serde_json::json!({ "reason": reason }),
            "{query}"
        );
    }
}

#[tokio::test]
async fn an_installation_token_is_minted_with_the_apps_key_and_kept() {
    let Some(key) = rsa_key() else {
        return;
    };
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(format!(
            "/app/installations/{INSTALLATION}/access_tokens"
        )))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "token": "ghs_test_only_installation",
            "expires_at": "2099-01-01T00:00:00Z",
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/app/installations/1/access_tokens"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;
    let app = github_app(&server, &key);
    let http = test_http();
    for _ in 0..2 {
        let t = app.installation_token(&http, INSTALLATION).await.unwrap();
        assert_eq!(t.as_str(), "ghs_test_only_installation");
    }
    // An uninstalled app's installation reads as a refused sign-in.
    assert_eq!(app.installation_token(&http, 1).await.err(), Some("auth"));
    // Signed as the app: an RS256 JWT whose issuer is the app's id.
    let req = server.received_requests().await.unwrap().remove(0);
    let auth = req.headers["authorization"].to_str().unwrap();
    let jwt = auth.strip_prefix("Bearer ").unwrap();
    let claims: serde_json::Value =
        serde_json::from_slice(&B64URL.decode(jwt.split('.').nth(1).unwrap()).unwrap()).unwrap();
    assert_eq!(claims["iss"], APP_ID);
}

// ---------------------------------------------------------------------------------------------------------------
// MCP servers

/// The control plane, the MCP server at `/mcp` and its authorization server, all one fake.
async fn mcp_world(client: serde_json::Value) -> (MockServer, testkit::Sealed) {
    let server = MockServer::start().await;
    // The workspace's own key seals what belongs to an MCP server.
    let sealed = testkit::seal(ORG, ORG, 0, b"unused");
    let at = server.uri();
    let json = |b: serde_json::Value| ResponseTemplate::new(200).set_body_json(b);
    let mcp = serde_json::json!({
        "url": format!("{at}/mcp"), "client": client,
        "manual_client_id": null, "manual_client_confidential": false,
    });
    for (verb, to, answer) in [
        (
            "POST",
            "/internal/v1/oauth-flows/start".to_owned(),
            json(serde_json::json!({
                "flow_id": FLOW, "provider": "mcp", "code_challenge": "challenge-abc", "mcp": mcp,
            })),
        ),
        (
            "POST",
            "/internal/v1/oauth-flows/exchange".to_owned(),
            json(serde_json::json!({
                "flow_id": FLOW, "provider": "mcp", "environment_id": ORG, "code_verifier": "verifier-xyz",
                "mcp": mcp,
            })),
        ),
        (
            "GET",
            format!("/internal/v1/environments/{ORG}/reseal-key"),
            json(serde_json::json!({
                "key_id": SEAL_KEY, "environment_id": ORG,
                "wrap_key_id": testkit::key().to_string(), "wrapped_key": B64.encode(&sealed.wrapped),
            })),
        ),
        (
            "PUT",
            format!("/internal/v1/oauth-flows/{FLOW}/mcp-client"),
            ResponseTemplate::new(204),
        ),
        (
            "PUT",
            format!("/internal/v1/oauth-flows/{FLOW}"),
            ResponseTemplate::new(204),
        ),
    ] {
        Mock::given(method(verb))
            .and(path(to))
            .respond_with(answer)
            .mount(&server)
            .await;
    }
    (server, sealed)
}

/// The authorization server's metadata, with registration when `registers`.
async fn mount_metadata(server: &MockServer, registers: bool) {
    let at = server.uri();
    Mock::given(method("GET"))
        .and(path("/.well-known/oauth-authorization-server"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "issuer": at,
            "authorization_endpoint": format!("{at}/authorize"),
            "token_endpoint": format!("{at}/token"),
            "registration_endpoint": registers.then(|| format!("{at}/register")),
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["client_secret_basic"],
        })))
        .mount(server)
        .await;
}

fn mcp_client(server: &MockServer) -> serde_json::Value {
    let at = server.uri();
    serde_json::json!({
        "issuer": at, "authorization_endpoint": format!("{at}/authorize"),
        "token_endpoint": format!("{at}/token"), "client_id": "c-1", "token_auth": "none",
        "secret_credential_id": null, "scope": null, "resource": format!("{at}/mcp"),
        "iss_required": true, "redirect_uri": "https://gw.example/oauth/callback", "manual": false,
    })
}

/// [`mcp_world`] whose flow already has a client there.
async fn mcp_world_with_client() -> (MockServer, testkit::Sealed) {
    mcp_world_with(serde_json::json!({})).await
}

/// ...with these fields of it changed.
async fn mcp_world_with(fields: serde_json::Value) -> (MockServer, testkit::Sealed) {
    let (server, sealed) = mcp_world(serde_json::Value::Null).await;
    let mut client = mcp_client(&server);
    client
        .as_object_mut()
        .unwrap()
        .extend(fields.as_object().unwrap().clone());
    let mcp = serde_json::json!({
        "url": format!("{}/mcp", server.uri()), "client": client,
        "manual_client_id": null, "manual_client_confidential": false,
    });
    for (to, extra) in [
        ("start", serde_json::json!({ "code_challenge": "ch" })),
        (
            "exchange",
            serde_json::json!({ "environment_id": ORG, "code_verifier": "verifier-xyz" }),
        ),
    ] {
        let mut body = serde_json::json!({ "flow_id": FLOW, "provider": "mcp", "mcp": mcp });
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        Mock::given(method("POST"))
            .and(path(format!("/internal/v1/oauth-flows/{to}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .with_priority(1)
            .mount(&server)
            .await;
    }
    (server, sealed)
}

async fn puts(server: &MockServer) -> Vec<(String, serde_json::Value)> {
    server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r.method.as_str() == "PUT")
        .map(|r| {
            let raw = String::from_utf8(r.body).unwrap();
            assert!(!raw.contains("canary"), "sealed blobs only");
            (r.url.path().to_owned(), serde_json::from_str(&raw).unwrap())
        })
        .collect()
}

async fn go(app: &Router) -> Url {
    let body = serde_json::json!({ "state": state_of(ORG), "binding": "binding-from-the-console" });
    let resp = open_with(app, Some("https://gw.example"), body).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let j: serde_json::Value = serde_json::from_str(&text(resp).await).unwrap();
    Url::parse(j["location"].as_str().unwrap()).unwrap()
}

#[tokio::test]
async fn the_first_sign_in_to_an_mcp_server_registers_locksmith_there() {
    let (server, sealed) = mcp_world(serde_json::Value::Null).await;
    mount_metadata(&server, true).await;
    Mock::given(method("POST"))
        .and(path("/register"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "client_id": "c-new", "client_secret": "canary-client-secret",
        })))
        .expect(1)
        .mount(&server)
        .await;
    let app = broker(&server, sealed.dek, Some("https://gw.example"));
    let to = go(&app).await;
    assert_eq!(to.path(), "/authorize");
    let q: std::collections::HashMap<_, _> = to.query_pairs().into_owned().collect();
    assert_eq!(q["client_id"], "c-new");
    assert_eq!(q["state"], state_of(ORG));
    assert_eq!(q["code_challenge"], "challenge-abc");
    assert_eq!(q["resource"], format!("{}/mcp", server.uri()));

    let puts = puts(&server).await;
    assert_eq!(puts.len(), 1);
    let (at, kept) = &puts[0];
    assert!(at.ends_with("/mcp-client"));
    assert_eq!(kept["source"], "registered");
    assert_eq!(kept["token_auth"], "basic");
    assert_eq!(kept["redirect_uri"], "https://gw.example/oauth/callback");
    let set = &kept["secret"];
    let secret = open_for(&sealed, set);
    assert_eq!(secret, b"canary-client-secret");
}

fn open_for(sealed: &testkit::Sealed, set: &serde_json::Value) -> Vec<u8> {
    open(
        sealed,
        set["credential_id"].as_str().unwrap().parse().unwrap(),
        &B64.decode(set["ciphertext"].as_str().unwrap()).unwrap(),
        &B64.decode(set["wrapped_dek"].as_str().unwrap()).unwrap(),
    )
}

#[tokio::test]
async fn a_server_that_offers_no_way_in_ends_the_sign_in_with_the_reason() {
    for (metadata, reason) in [(None, "no_oauth"), (Some(false), "needs_client")] {
        let (server, sealed) = mcp_world(serde_json::Value::Null).await;
        if let Some(registers) = metadata {
            mount_metadata(&server, registers).await;
        }
        let app = broker(&server, sealed.dek, Some("https://gw.example"));
        let to = go(&app).await;
        assert_eq!(
            to.as_str(),
            format!("https://gw.example/oauth/ended?reason={reason}")
        );
        assert_eq!(
            puts(&server).await,
            [(
                format!("/internal/v1/oauth-flows/{FLOW}"),
                serde_json::json!({ "reason": reason })
            )]
        );
        let page = send(&app, &format!("{ENDED_PATH}?reason={reason}")).await;
        assert_eq!(page.status(), StatusCode::BAD_REQUEST);
        assert!(text(page).await.contains(reason));
    }
    // Nothing else is repeated on the page.
    let server = MockServer::start().await;
    let app = broker(&server, [1; 32], Some("https://gw.example"));
    let page = text(send(&app, &format!("{ENDED_PATH}?reason=%3Cb%3Ehello")).await).await;
    assert!(!page.contains("hello") && page.contains("provider_error"));
}

#[tokio::test]
async fn the_next_sign_in_uses_the_client_it_has() {
    let (server, sealed) = mcp_world_with_client().await;
    let app = broker(&server, sealed.dek, Some("https://gw.example"));
    let to = go(&app).await;
    assert!(to.query().unwrap().contains("client_id=c-1"));
    assert!(puts(&server).await.is_empty());
}

/// The install's own app at the fake vendor.
fn own_app(server: &MockServer) -> McpApps {
    let app = App {
        client_id: "own-1".to_owned(),
        client_secret: SecretString::from("canary-own-secret"),
    };
    McpApps::default().with(&server.uri(), &server.uri(), app)
}

#[tokio::test]
async fn a_vendor_that_registers_nobody_is_signed_in_to_with_the_installs_app() {
    // Nothing kept yet, or a client of an app the install has since replaced.
    for (server, sealed) in [
        mcp_world(serde_json::Value::Null).await,
        mcp_world_with(serde_json::json!({ "install_app": true, "client_id": "own-0" })).await,
    ] {
        mount_metadata(&server, false).await;
        let gw = Some("https://gw.example");
        let app = broker_with(&server, sealed.dek, gw, own_app(&server));
        let to = go(&app).await;
        assert_eq!(to.path(), "/authorize");
        assert!(to.query().unwrap().contains("client_id=own-1"));
        let puts = puts(&server).await;
        assert_eq!(puts.len(), 1);
        assert_eq!(puts[0].1["source"], "install_app");
        assert_eq!(puts[0].1["token_auth"], "post");
        assert_eq!(puts[0].1.get("secret"), None);
        let install = format!("{}/install", server.uri());
        assert_eq!(puts[0].1["install_url"], install);
    }
}

#[tokio::test]
async fn the_installs_app_finishes_a_sign_in_with_the_gateways_secret() {
    let kept = serde_json::json!({
        "install_app": true, "client_id": "own-1", "token_auth": "post", "iss_required": false,
    });
    for (answer, reason) in [
        (serde_json::json!({ "access_token": "canary-access" }), None),
        // GitHub says no with a `200`.
        (
            serde_json::json!({ "error": "bad_verification_code" }),
            Some("exchange"),
        ),
        (
            serde_json::json!({ "error": "incorrect_client_credentials" }),
            Some("not_configured"),
        ),
    ] {
        let (server, sealed) = mcp_world_with(kept.clone()).await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .and(body_string_contains("client_id=own-1"))
            .and(body_string_contains("client_secret=canary-own-secret"))
            .respond_with(ResponseTemplate::new(200).set_body_json(answer))
            .expect(1)
            .mount(&server)
            .await;
        let gw = Some("https://gw.example");
        let back = format!("{CALLBACK_PATH}?state={}&code=c", state_of(ORG));
        let app = broker_with(&server, sealed.dek, gw, own_app(&server));
        come_back(&app, &back).await;
        let ended = puts(&server).await.remove(0).1;
        assert_eq!(ended["reason"].as_str(), reason);
        assert_eq!(ended["token_set"].is_object(), reason.is_none());

        // The install has no such app any more: the next sign-in finds another client.
        let app = broker(&server, sealed.dek, gw);
        come_back(&app, &back).await;
        assert_eq!(puts(&server).await[1].1["reason"], "client_refused");
    }
}

#[tokio::test]
async fn an_mcp_sign_in_comes_back_and_its_tokens_are_sealed_to_the_workspace() {
    let (server, sealed) = mcp_world_with_client().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("client_id=c-1"))
        .and(body_string_contains("code=code-123"))
        .and(body_string_contains("code_verifier=verifier-xyz"))
        .and(body_string_contains("resource=http"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "canary-access", "refresh_token": "canary-refresh", "expires_in": 60,
        })))
        .expect(1)
        .mount(&server)
        .await;
    let app = broker(&server, sealed.dek, Some("https://gw.example"));
    let back = |iss: &str| format!("{CALLBACK_PATH}?state={}&code=code-123{iss}", state_of(ORG));
    // An answer from another authorization server, or from nobody when this one always signs: nothing is exchanged.
    for iss in ["", "&iss=https%3A%2F%2Fevil.example"] {
        let resp = come_back(&app, &back(iss)).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{iss}");
    }
    let resp = come_back(&app, &back(&format!("&iss={}", server.uri()))).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let puts = puts(&server).await;
    assert_eq!(puts[0].1, serde_json::json!({ "reason": "provider_error" }));
    let set: serde_json::Value =
        serde_json::from_slice(&open_for(&sealed, &puts[2].1["token_set"])).unwrap();
    assert_eq!(set["access_token"], "canary-access");
}

#[tokio::test]
async fn a_client_the_server_forgot_is_told_apart_from_a_bad_code() {
    for (error, reason) in [
        ("invalid_client", "client_refused"),
        ("invalid_grant", "exchange"),
    ] {
        let (server, sealed) = mcp_world_with_client().await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(
                ResponseTemplate::new(400).set_body_json(serde_json::json!({ "error": error })),
            )
            .mount(&server)
            .await;
        let app = broker(&server, sealed.dek, Some("https://gw.example"));
        let to = format!(
            "{CALLBACK_PATH}?state={}&code=c&iss={}",
            state_of(ORG),
            server.uri()
        );
        come_back(&app, &to).await;
        assert_eq!(
            puts(&server).await[0].1,
            serde_json::json!({ "reason": reason })
        );
    }
}

#[tokio::test]
async fn the_client_document_says_who_locksmith_is() {
    let server = MockServer::start().await;
    let app = broker(&server, [1; 32], Some("https://gw.example/"));
    let resp = send(&app, mcp_oauth::CLIENT_PATH).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()[header::CONTENT_TYPE], "application/json");
    let doc: serde_json::Value = serde_json::from_str(&text(resp).await).unwrap();
    assert_eq!(doc["client_id"], "https://gw.example/oauth/client.json");
    assert_eq!(
        doc["redirect_uris"],
        serde_json::json!(["https://gw.example/oauth/callback"])
    );
    assert_eq!(doc["token_endpoint_auth_method"], "none");
    let app = broker(&server, [1; 32], None);
    assert_eq!(
        send(&app, mcp_oauth::CLIENT_PATH).await.status(),
        StatusCode::NOT_FOUND
    );
}
