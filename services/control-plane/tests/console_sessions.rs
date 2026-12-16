//! The console's cookie sign-in (design console-sessions-bff-redis, step 2): login, callback,
//! the cookie standing in for the bearer token, CSRF, refresh and sign-out, against a mock issuer
//! (wiremock token endpoint) and the in-memory session store.

mod common;

use std::sync::{Arc, Mutex};

use axum::http::{Method, StatusCode};
use base64::Engine as _;
use common::people::{Reply, World};
use ls_control_plane::console_sessions::MemorySessions;
use ls_control_plane::console_sessions::web::{ClientConfig, ConsoleSessions};
use ls_control_plane::notify::mailer::{MailFuture, Mailer, OutboundMail};
use serde_json::json;
use sha2::Digest as _;
use url::Url;
use wiremock::matchers::{body_string_contains, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const CONSOLE: &str = "https://console.test";

struct Setup {
    world: World,
    idp: MockServer,
    outbox: Arc<Outbox>,
}

/// A mailer that keeps what it was given (the 2FA code mail).
#[derive(Default)]
struct Outbox(Mutex<Vec<OutboundMail>>);

impl Outbox {
    fn last_code(&self) -> String {
        let mail = self.0.lock().unwrap().pop().expect("an email was sent");
        let at = mail.text.find("Enter ").expect("the code sentence") + "Enter ".len();
        mail.text[at..at + 6].to_owned()
    }
}

impl Mailer for Outbox {
    fn kind(&self) -> &'static str {
        "test"
    }

    fn send<'a>(&'a self, mail: &'a OutboundMail) -> MailFuture<'a> {
        Box::pin(async move {
            self.0.lock().unwrap().push(mail.clone());
            Ok(())
        })
    }
}

async fn setup() -> Setup {
    let idp = MockServer::start().await;
    let token_url = format!("{}/token", idp.uri());
    let revoke_url = format!("{}/revoke", idp.uri());
    let outbox = Arc::new(Outbox::default());
    let mailer: Arc<dyn Mailer> = outbox.clone();
    let world = World::start_with(move |state| {
        let sessions = ConsoleSessions::new(
            Arc::new(MemorySessions::default()),
            ClientConfig {
                client_id: "locksmith-web".to_owned(),
                client_secret: Some("client-secret-test-only".into()),
                authorize_url: "https://id.example.test/authorize".to_owned(),
                token_url,
                revoke_url: Some(revoke_url),
                resource: Some("https://api.test".to_owned()),
            },
            CONSOLE,
        )
        .unwrap();
        state.with_console_sessions(sessions).with_mailer(mailer)
    })
    .await;
    Setup { world, idp, outbox }
}

impl Setup {
    /// The issuer answers every code and refresh with a token for `subject`, valid `life` seconds.
    async fn issue(&self, subject: &str, life: i64) {
        self.idp.reset().await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                // One sign-in at the issuer: its marker stays the same across refreshes.
                "access_token": self.world.token_with(subject, json!({ "sid": "issuer-session-1" })),
                "refresh_token": "refresh-test-only",
                "expires_in": life,
                "token_type": "Bearer",
            })))
            .mount(&self.idp)
            .await;
        Mock::given(method("POST"))
            .and(path("/revoke"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&self.idp)
            .await;
    }

    /// Signs `subject` in through login and callback; returns the cookie pair (`name=value`).
    async fn sign_in(&self, subject: &str) -> String {
        self.issue(subject, 600).await;
        let state = self.login("/secrets").await;
        let r = self
            .world
            .anonymous()
            .get(&format!("/v1/auth/callback?code=c0de&state={state}"))
            .await
            .expect(StatusCode::FOUND);
        assert_eq!(r.headers["location"], "/secrets");
        cookie_of(&r)
    }

    /// Starts a sign-in; returns its `state`.
    async fn login(&self, return_to: &str) -> String {
        let r = self
            .world
            .anonymous()
            .get(&format!("/v1/auth/login?return_to={return_to}"))
            .await
            .expect(StatusCode::FOUND);
        let to = Url::parse(r.headers["location"].to_str().unwrap()).unwrap();
        to.query_pairs()
            .find(|(k, _)| k == "state")
            .map(|(_, v)| v.into_owned())
            .unwrap()
    }

    async fn with_cookie(&self, cookie: &str, verb: Method, uri: &str, csrf: bool) -> Reply {
        let mut call = self.world.anonymous().header("cookie", cookie);
        if csrf {
            call = call.header("x-locksmith-csrf", "1");
        }
        let body = (verb != Method::GET).then(|| json!({}));
        call.send(verb, uri, body).await
    }
}

fn cookie_of(r: &Reply) -> String {
    let set = r.headers["set-cookie"].to_str().unwrap();
    assert!(set.contains("HttpOnly") && set.contains("Secure"), "{set}");
    set.split(';').next().unwrap().to_owned()
}

#[tokio::test]
async fn sign_in_with_a_cookie_then_use_it_like_a_bearer_token() {
    let s = setup().await;
    s.issue("alice", 600).await;
    let r = s
        .world
        .anonymous()
        .get(
            "/v1/auth/login?return_to=/secrets&identity_provider=Google&login_hint=alice@acme.test",
        )
        .await
        .expect(StatusCode::FOUND);
    let to = Url::parse(r.headers["location"].to_str().unwrap()).unwrap();
    assert!(
        to.as_str()
            .starts_with("https://id.example.test/authorize?")
    );
    let q: std::collections::HashMap<_, _> = to.query_pairs().into_owned().collect();
    assert_eq!(q["client_id"], "locksmith-web");
    assert_eq!(q["redirect_uri"], format!("{CONSOLE}/v1/auth/callback"));
    assert_eq!(q["code_challenge_method"], "S256");
    assert_eq!(q["resource"], "https://api.test");
    assert_eq!(q["identity_provider"], "Google");
    assert_eq!(q["login_hint"], "alice@acme.test");
    assert!(!r.text.contains("secret"));

    let r = s
        .world
        .anonymous()
        .get(&format!("/v1/auth/callback?code=c0de&state={}", q["state"]))
        .await
        .expect(StatusCode::FOUND);
    let cookie = cookie_of(&r);
    assert!(cookie.starts_with("__Host-ls_session="));

    // The code went to the issuer with the verifier that matches the challenge, and the secret.
    let sent = &s.idp.received_requests().await.unwrap()[0];
    let form: std::collections::HashMap<_, _> = url::form_urlencoded::parse(&sent.body)
        .into_owned()
        .collect();
    assert_eq!(form["grant_type"], "authorization_code");
    assert_eq!(form["code"], "c0de");
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(sha2::Sha256::digest(form["code_verifier"].as_bytes()));
    assert_eq!(challenge, q["code_challenge"]);
    assert!(
        sent.headers.get("authorization").is_some(),
        "client secret sent"
    );

    // The cookie stands in for the bearer token: same person, same org.
    let by_cookie = s
        .with_cookie(&cookie, Method::GET, "/v1/orgs/current", false)
        .await
        .expect(StatusCode::OK);
    let by_bearer = s
        .world
        .as_("alice")
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
    assert_eq!(by_cookie.body["id"], by_bearer.body["id"]);
}

#[tokio::test]
async fn a_sign_in_state_works_once() {
    let s = setup().await;
    s.issue("alice", 600).await;
    let state = s.login("/").await;
    let callback = format!("/v1/auth/callback?code=c0de&state={state}");
    s.world
        .anonymous()
        .get(&callback)
        .await
        .expect(StatusCode::FOUND);
    s.world
        .anonymous()
        .get(&callback)
        .await
        .expect(StatusCode::BAD_REQUEST);
    s.world
        .anonymous()
        .get("/v1/auth/callback?code=c0de&state=made-up")
        .await
        .expect(StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn the_return_path_stays_on_the_console() {
    let s = setup().await;
    for bad in ["//evil.example", "https://evil.example", "/%5Cevil.example"] {
        s.world
            .anonymous()
            .get(&format!("/v1/auth/login?return_to={bad}"))
            .await
            .expect(StatusCode::BAD_REQUEST);
    }
    s.world
        .anonymous()
        .get("/v1/auth/login?prompt=none")
        .await
        .expect(StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_refused_code_signs_nobody_in() {
    let s = setup().await;
    let state = s.login("/").await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({"error": "invalid_grant"})))
        .mount(&s.idp)
        .await;
    let r = s
        .world
        .anonymous()
        .get(&format!("/v1/auth/callback?code=bad&state={state}"))
        .await
        .expect(StatusCode::UNAUTHORIZED);
    assert!(r.headers.get("set-cookie").is_none());
}

#[tokio::test]
async fn a_cookie_and_a_bearer_token_together_are_refused() {
    let s = setup().await;
    let cookie = s.sign_in("alice").await;
    s.world
        .as_("alice")
        .header("cookie", &cookie)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_change_by_cookie_needs_the_csrf_header() {
    let s = setup().await;
    let cookie = s.sign_in("alice").await;
    s.with_cookie(&cookie, Method::POST, "/v1/auth/sign-in", false)
        .await
        .expect(StatusCode::FORBIDDEN);
    s.with_cookie(&cookie, Method::POST, "/v1/auth/sign-in", true)
        .await
        .expect(StatusCode::NO_CONTENT);
    s.with_cookie(&cookie, Method::POST, "/v1/auth/logout", false)
        .await
        .expect(StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn an_ended_cookie_is_refused_never_downgraded() {
    let s = setup().await;
    let cookie = s.sign_in("alice").await;
    let alice = s.world.person("alice").await;
    let r = s
        .with_cookie(&cookie, Method::POST, "/v1/auth/logout", true)
        .await
        .expect(StatusCode::NO_CONTENT);
    assert!(
        r.headers["set-cookie"]
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
    assert!(
        s.idp
            .received_requests()
            .await
            .unwrap()
            .iter()
            .any(|q| q.url.path() == "/revoke"),
        "refresh token revoked at the issuer"
    );
    // Dev auth is on in this world: an ended cookie still does not fall back to the dev header.
    let r = s
        .world
        .anonymous()
        .header("cookie", &cookie)
        .dev(alice.org)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::UNAUTHORIZED);
    assert!(
        r.headers["set-cookie"]
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
    // A made-up cookie too.
    s.world
        .anonymous()
        .header("cookie", "__Host-ls_session=nope")
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn sign_out_everywhere_ends_every_session() {
    let s = setup().await;
    let one = s.sign_in("alice").await;
    let two = s.sign_in("alice").await;
    let bob = s.sign_in("bob").await;
    s.with_cookie(&one, Method::POST, "/v1/auth/logout-all", true)
        .await
        .expect(StatusCode::NO_CONTENT);
    for c in [&one, &two] {
        s.with_cookie(c, Method::GET, "/v1/orgs/current", false)
            .await
            .expect(StatusCode::UNAUTHORIZED);
    }
    s.with_cookie(&bob, Method::GET, "/v1/orgs/current", false)
        .await
        .expect(StatusCode::OK);
}

#[tokio::test]
async fn an_expiring_token_is_refreshed_and_a_refused_refresh_signs_out() {
    let s = setup().await;
    s.issue("alice", 30).await;
    let state = s.login("/").await;
    let r = s
        .world
        .anonymous()
        .get(&format!("/v1/auth/callback?code=c0de&state={state}"))
        .await;
    let cookie = cookie_of(&r);
    s.with_cookie(&cookie, Method::GET, "/v1/orgs/current", false)
        .await
        .expect(StatusCode::OK);
    let refreshes = s
        .idp
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|q| String::from_utf8_lossy(&q.body).contains("grant_type=refresh_token"))
        .count();
    assert_eq!(refreshes, 1, "under two minutes left: refreshed first");

    // The issuer ends the refresh token: the session ends with it.
    s.idp.reset().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("refresh_token"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({"error": "invalid_grant"})))
        .mount(&s.idp)
        .await;
    s.with_cookie(&cookie, Method::GET, "/v1/orgs/current", false)
        .await
        .expect(StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn without_a_client_the_routes_are_absent_and_cookies_ignored() {
    let world = World::start().await;
    world
        .anonymous()
        .get("/v1/auth/login")
        .await
        .expect(StatusCode::NOT_FOUND);
    // A bearer request with a stray cookie is just a bearer request.
    world
        .as_("alice")
        .header("cookie", "__Host-ls_session=whatever")
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
}

#[tokio::test]
async fn the_2fa_code_moves_the_session_to_a_new_id() {
    let s = setup().await;
    let cookie = s.sign_in("alice").await;
    s.with_cookie(&cookie, Method::POST, "/v1/me/sign-in-code", true)
        .await
        .expect(StatusCode::OK);
    let r = s
        .world
        .anonymous()
        .header("cookie", &cookie)
        .header("x-locksmith-csrf", "1")
        .post(
            "/v1/me/sign-in-code/verify",
            json!({ "code": s.outbox.last_code() }),
        )
        .await
        .expect(StatusCode::OK);
    assert_eq!(r.body["proven"], json!(true));
    let moved = cookie_of(&r);
    assert_ne!(moved, cookie);
    s.with_cookie(&cookie, Method::GET, "/v1/orgs/current", false)
        .await
        .expect(StatusCode::UNAUTHORIZED);
    s.with_cookie(&moved, Method::GET, "/v1/orgs/current", false)
        .await
        .expect(StatusCode::OK);
}
