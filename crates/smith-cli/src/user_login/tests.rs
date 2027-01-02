use super::*;
use std::sync::Mutex;
use wiremock::matchers::{body_string_contains, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const BASE: &str = "/realms/locksmith/protocol/openid-connect";

#[derive(Default)]
struct Mem(Mutex<Option<(String, Option<String>, About)>>);
impl TokenStore for Mem {
    fn save(&self, t: &TokenSet) -> Result<(), Fail> {
        *self.0.lock().unwrap() = Some((
            t.access.expose_secret().to_owned(),
            t.refresh.as_ref().map(|r| r.expose_secret().to_owned()),
            t.about.clone(),
        ));
        Ok(())
    }
    fn load(&self) -> Result<Option<TokenSet>, Fail> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .clone()
            .map(|(a, r, about)| TokenSet {
                access: a.into(),
                refresh: r.map(Into::into),
                about,
            }))
    }
    fn clear(&self) -> Result<(), Fail> {
        *self.0.lock().unwrap() = None;
        Ok(())
    }
}

/// The issuer's discovery document, with `extra` fields.
async fn discovery(s: &MockServer, extra: serde_json::Value) {
    let issuer = format!("{}/realms/locksmith", s.uri());
    let mut doc = json!({
        "issuer": issuer, "token_endpoint": format!("{}{BASE}/token", s.uri()),
    });
    doc.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    Mock::given(method("GET"))
        .and(path("/realms/locksmith/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(doc))
        .mount(s)
        .await;
}

/// A store holding a sign-in whose access token ends in `secs` seconds.
fn signed_in(s: &MockServer, secs: i64) -> std::sync::Arc<Mem> {
    let about = About {
        server: Some("https://vault.acme.test".into()),
        issuer: format!("{}/realms/locksmith", s.uri()),
        client_id: "smith-cli".into(),
        expires_at: now() + secs,
    };
    std::sync::Arc::new(Mem(Mutex::new(Some((
        "OLD_ACCESS".into(),
        Some("OLD_REFRESH".into()),
        about,
    )))))
}

async fn run_fresh(store: &std::sync::Arc<Mem>) -> Result<Option<TokenSet>, Fail> {
    let st = store.clone();
    tokio::task::spawn_blocking(move || fresh(&*st))
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_that_still_works_is_used_as_it_is() {
    let s = MockServer::start().await; // answers 404 to anything asked of it
    let Ok(Some(t)) = run_fresh(&signed_in(&s, 120)).await else {
        panic!()
    };
    assert_eq!(t.access.expose_secret(), "OLD_ACCESS");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_expired_token_is_renewed_and_stored() {
    let s = MockServer::start().await;
    discovery(&s, json!({})).await;
    Mock::given(method("POST"))
        .and(path(format!("{BASE}/token")))
        .and(body_string_contains("grant_type=refresh_token"))
        .and(body_string_contains("refresh_token=OLD_REFRESH"))
        .and(body_string_contains("client_id=smith-cli"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "NEW_ACCESS", "token_type": "Bearer", "expires_in": 300
        })))
        .expect(1)
        .mount(&s)
        .await;
    let store = signed_in(&s, 10);
    let Ok(Some(t)) = run_fresh(&store).await else {
        panic!()
    };
    assert_eq!(t.access.expose_secret(), "NEW_ACCESS");
    let (access, refresh, about) = store.0.lock().unwrap().clone().unwrap();
    assert_eq!(access, "NEW_ACCESS");
    // The issuer sent no new refresh token, so the old one is kept.
    assert_eq!(refresh.as_deref(), Some("OLD_REFRESH"));
    assert_eq!(about.server.as_deref(), Some("https://vault.acme.test"));
    assert!(about.expires_at > now() + 200);
    // The next command finds it good and asks for nothing (`expect(1)`).
    assert!(run_fresh(&store).await.is_ok());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_the_issuer_ended_says_to_sign_in_again() {
    let s = MockServer::start().await;
    discovery(&s, json!({})).await;
    Mock::given(method("POST"))
        .and(path(format!("{BASE}/token")))
        .respond_with(
            ResponseTemplate::new(400).set_body_json(
                json!({"error": "invalid_grant", "error_description": "BODY_CANARY"}),
            ),
        )
        .mount(&s)
        .await;
    let Err(Fail(_, msg)) = run_fresh(&signed_in(&s, 0)).await else {
        panic!()
    };
    assert_eq!(msg, "your sign-in has ended: run smith login --user again");
}

#[tokio::test(flavor = "multi_thread")]
async fn signing_out_forgets_the_tokens_and_ends_the_sign_in() {
    let s = MockServer::start().await;
    let revoke = format!("{}{BASE}/revoke", s.uri());
    discovery(&s, json!({ "revocation_endpoint": revoke })).await;
    Mock::given(method("POST"))
        .and(path(format!("{BASE}/revoke")))
        .and(body_string_contains("token=OLD_REFRESH"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&s)
        .await;
    let store = signed_in(&s, 120);
    let out = |st: std::sync::Arc<Mem>| async move {
        tokio::task::spawn_blocking(move || sign_out_of(&*st))
            .await
            .unwrap()
    };
    assert!(matches!(out(store.clone()).await, Ok(true)));
    assert!(store.0.lock().unwrap().is_none());
    assert!(matches!(out(store).await, Ok(false)));
    // The tokens go even when the issuer cannot be asked.
    let gone = signed_in(&s, 120);
    gone.0.lock().unwrap().as_mut().unwrap().2.issuer = "http://127.0.0.1:1".into();
    assert!(matches!(out(gone.clone()).await, Ok(true)));
    assert!(gone.0.lock().unwrap().is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_issuer_without_device_sign_in_or_with_another_name_is_refused() {
    let s = MockServer::start().await;
    discovery(&s, json!({})).await;
    let store = std::sync::Arc::new(Mem::default());
    let (r, shown) = run_sign_in(cfg(&s), store.clone()).await;
    let Err(Fail(_, msg)) = r else { panic!() };
    assert!(msg.contains("does not offer the device sign-in"), "{msg}");
    assert!(shown.is_empty());

    let other = MockServer::start().await;
    discovery(&other, json!({ "issuer": "https://elsewhere.test" })).await;
    let (r, _) = run_sign_in(cfg(&other), store).await;
    assert!(r.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn no_keystore_fails_before_the_code_is_shown() {
    struct Broken;
    impl TokenStore for Broken {
        fn save(&self, _: &TokenSet) -> Result<(), Fail> {
            panic!("must not get this far")
        }
        fn load(&self) -> Result<Option<TokenSet>, Fail> {
            Err(fail("no keystore"))
        }
        fn clear(&self) -> Result<(), Fail> {
            Ok(())
        }
    }
    let s = MockServer::start().await;
    device_ok(&s).await;
    let cfg = cfg(&s);
    let r = tokio::task::spawn_blocking(move || {
        sign_in(&cfg, &Broken, &|_| panic!("no code yet"), &|_| {})
    })
    .await
    .unwrap();
    let Err(Fail(_, msg)) = r else { panic!() };
    assert_eq!(msg, "no keystore");
}

fn cfg(server: &MockServer) -> Config {
    Config {
        issuer: format!("{}/realms/locksmith", server.uri()),
        client_id: "smith-cli".into(),
        server: None,
    }
}

/// Discovery that offers the device sign-in.
async fn device_offered(s: &MockServer) {
    let url = format!("{}{BASE}/auth/device", s.uri());
    discovery(s, json!({ "device_authorization_endpoint": url })).await;
}

async fn device_ok(s: &MockServer) {
    device_offered(s).await;
    Mock::given(method("POST"))
        .and(path(format!("{BASE}/auth/device")))
        .and(body_string_contains("client_id=smith-cli"))
        .and(body_string_contains("code_challenge_method=S256"))
        .and(body_string_contains("code_challenge="))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "device_code": "DEVICE_CODE_CANARY",
            "user_code": "WDJB-MJHT",
            "verification_uri": "https://issuer.test/device",
            "verification_uri_complete": "https://issuer.test/device?user_code=WDJB-MJHT",
            "expires_in": 600,
            "interval": 1
        })))
        .mount(s)
        .await;
}

async fn run_sign_in(cfg: Config, store: std::sync::Arc<Mem>) -> (Result<(), Fail>, Vec<String>) {
    tokio::task::spawn_blocking(move || {
        let shown = Mutex::new(Vec::new());
        let r = sign_in(
            &cfg,
            &*store,
            &|p| {
                shown
                    .lock()
                    .unwrap()
                    .push(format!("{} {}", p.verification_uri, p.user_code))
            },
            &|_| {},
        );
        (r, shown.into_inner().unwrap())
    })
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn pending_then_approved_stores_tokens() {
    let s = MockServer::start().await;
    device_ok(&s).await;
    // First poll: authorization_pending; then the tokens.
    Mock::given(method("POST"))
        .and(path(format!("{BASE}/token")))
        .and(body_string_contains("device_code=DEVICE_CODE_CANARY"))
        .and(body_string_contains("grant_type=urn"))
        .and(body_string_contains("code_verifier="))
        .respond_with(
            ResponseTemplate::new(400).set_body_json(json!({"error": "authorization_pending"})),
        )
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&s)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("{BASE}/token")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "ACCESS_CANARY", "refresh_token": "REFRESH_CANARY",
            "token_type": "Bearer", "expires_in": 300
        })))
        .with_priority(2)
        .mount(&s)
        .await;
    let store = std::sync::Arc::new(Mem::default());
    let (r, shown) = run_sign_in(cfg(&s), store.clone()).await;
    assert!(r.is_ok());
    assert_eq!(shown, ["https://issuer.test/device WDJB-MJHT"]);
    let saved = store.0.lock().unwrap().clone().unwrap();
    assert_eq!(saved.0, "ACCESS_CANARY");
    assert_eq!(saved.1.as_deref(), Some("REFRESH_CANARY"));
}

#[tokio::test(flavor = "multi_thread")]
async fn denied_stores_nothing_and_leaks_nothing() {
    let s = MockServer::start().await;
    device_ok(&s).await;
    Mock::given(method("POST"))
        .and(path(format!("{BASE}/token")))
        .respond_with(
            ResponseTemplate::new(400).set_body_json(
                json!({"error": "access_denied", "error_description": "BODY_CANARY"}),
            ),
        )
        .mount(&s)
        .await;
    let store = std::sync::Arc::new(Mem::default());
    let (r, _) = run_sign_in(cfg(&s), store.clone()).await;
    let Err(Fail(code, msg)) = r else {
        panic!("expected failure")
    };
    assert_eq!(code, ExitCode::Failure);
    assert_eq!(msg, "sign-in was denied");
    assert!(store.0.lock().unwrap().is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn expired_code_is_reported() {
    let s = MockServer::start().await;
    device_ok(&s).await;
    Mock::given(method("POST"))
        .and(path(format!("{BASE}/token")))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({"error": "expired_token"})))
        .mount(&s)
        .await;
    let store = std::sync::Arc::new(Mem::default());
    let (r, _) = run_sign_in(cfg(&s), store.clone()).await;
    let Err(Fail(_, msg)) = r else { panic!() };
    assert!(msg.contains("expired"), "{msg}");
    assert!(store.0.lock().unwrap().is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn device_endpoint_refusal_does_not_echo_body() {
    let s = MockServer::start().await;
    device_offered(&s).await;
    Mock::given(method("POST"))
        .and(path(format!("{BASE}/auth/device")))
        .respond_with(ResponseTemplate::new(400).set_body_json(
            json!({"error": "unauthorized_client", "error_description": "BODY_CANARY"}),
        ))
        .mount(&s)
        .await;
    let store = std::sync::Arc::new(Mem::default());
    let (r, _) = run_sign_in(cfg(&s), store.clone()).await;
    let Err(Fail(_, msg)) = r else { panic!() };
    assert!(!msg.contains("BODY_CANARY"), "{msg}");
    assert!(store.0.lock().unwrap().is_none());
}

#[test]
fn issuer_must_be_https_or_loopback() {
    let Err(Fail(_, msg)) = config(
        Some("http://issuer.example.com/realms/x".into()),
        None,
        None,
    ) else {
        panic!()
    };
    assert!(msg.contains("http://issuer.example.com/realms/x"), "{msg}");
    let Ok(c) = config(
        Some("https://issuer.example.com/realms/x/".into()),
        None,
        None,
    ) else {
        panic!()
    };
    assert_eq!(c.issuer, "https://issuer.example.com/realms/x");
    assert_eq!(c.client_id, "smith-cli");
}

#[test]
fn no_issuer_and_no_server_is_a_usage_error() {
    let Err(Fail(code, msg)) = config(None, None, None) else {
        panic!()
    };
    assert_eq!(code, ExitCode::Usage);
    assert!(msg.contains("--control-plane-url"), "{msg}");
}

#[tokio::test(flavor = "multi_thread")]
async fn issuer_comes_from_the_server() {
    let s = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/config.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "apiUrl": "/", "oidcIssuer": "https://auth.example.com/realms/locksmith"
        })))
        .mount(&s)
        .await;
    let uri = s.uri();
    let c = tokio::task::spawn_blocking(move || config(None, None, Some(uri)))
        .await
        .unwrap();
    let Ok(c) = c else { panic!() };
    assert_eq!(c.issuer, "https://auth.example.com/realms/locksmith");
    assert_eq!(c.client_id, "smith-cli");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_without_an_issuer_is_named() {
    let s = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/config.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"apiUrl": "/"})))
        .mount(&s)
        .await;
    let uri = s.uri();
    let u2 = uri.clone();
    let r = tokio::task::spawn_blocking(move || config(None, None, Some(u2)))
        .await
        .unwrap();
    let Err(Fail(_, msg)) = r else { panic!() };
    assert!(msg.contains(&uri) && msg.contains("--issuer"), "{msg}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unreachable_issuer_is_named() {
    // A port nothing listens on.
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    let cfg = Config {
        issuer: format!("http://127.0.0.1:{port}/realms/locksmith"),
        client_id: "smith-cli".into(),
        server: None,
    };
    let issuer = cfg.issuer.clone();
    let store = std::sync::Arc::new(Mem::default());
    let (r, _) = run_sign_in(cfg, store).await;
    let Err(Fail(_, msg)) = r else { panic!() };
    assert_eq!(
        msg,
        format!("could not reach the sign-in service at {issuer}")
    );
}
