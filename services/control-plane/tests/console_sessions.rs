//! The console's cookie sign-in (design console-sessions-bff-redis, step 2): login, callback,
//! the cookie standing in for the bearer token, CSRF, refresh and sign-out, against a mock issuer
//! (wiremock token endpoint) and the in-memory session store.

mod common;

use common::mail::Outbox;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use axum::http::{Method, StatusCode};
use base64::Engine as _;
use common::people::{Reply, World};
use ls_control_plane::app::AppState;
use ls_control_plane::auth::human::HumanIdentity;
use ls_control_plane::console_sessions::web::{ClientConfig, ConsoleSessions};
use ls_control_plane::console_sessions::{
    Live, MemorySessions, Session, SessionId, SessionStore, Unavailable,
};
use ls_control_plane::db::Database;
use ls_control_plane::install::SingleWorkspace;
use ls_control_plane::notify::mailer::{Mailer, OutboundMail};
use ls_control_plane::sign_in_policy::{PolicyFuture, SignInPolicy};
use serde_json::json;
use sha2::Digest as _;
use url::Url;
use wiremock::matchers::{body_string_contains, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[path = "console_sessions/devices.rs"]
mod devices;

const CONSOLE: &str = "https://console.test";

struct Setup {
    world: World,
    idp: MockServer,
    outbox: Arc<Outbox>,
}

impl Outbox {
    fn last_code(&self) -> String {
        let mail = self.0.lock().unwrap().pop().expect("an email was sent");
        let at = mail.text.find("Enter ").expect("the code sentence") + "Enter ".len();
        mail.text[at..at + 6].to_owned()
    }
}

async fn setup() -> Setup {
    setup_with(|s| s).await
}

async fn setup_with(extra: impl FnOnce(AppState) -> AppState) -> Setup {
    setup_on(Arc::new(MemorySessions::default()), extra).await
}

async fn setup_on(store: Arc<dyn SessionStore>, extra: impl FnOnce(AppState) -> AppState) -> Setup {
    let idp = MockServer::start().await;
    let token_url = format!("{}/token", idp.uri());
    let revoke_url = format!("{}/revoke", idp.uri());
    let outbox = Arc::new(Outbox::default());
    let mailer: Arc<dyn Mailer> = outbox.clone();
    let world = World::start_with(move |state| {
        let sessions = ConsoleSessions::new(
            store,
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
        extra(state.with_console_sessions(sessions).with_mailer(mailer))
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
        let started = self.login("/secrets").await;
        let r = self
            .callback(&started, "c0de")
            .await
            .expect(StatusCode::FOUND);
        assert_eq!(r.headers["location"], "/secrets");
        cookie_of(&r)
    }

    /// Starts a sign-in; returns it.
    async fn login(&self, return_to: &str) -> Started {
        let r = self
            .world
            .anonymous()
            .get(&format!("/v1/auth/login?return_to={return_to}"))
            .await
            .expect(StatusCode::FOUND);
        Started::of(&r)
    }

    /// The issuer sends the browser that started `started` back with `code`.
    async fn callback(&self, started: &Started, code: &str) -> Reply {
        self.world
            .anonymous()
            .header("cookie", &started.browser)
            .get(&format!(
                "/v1/auth/callback?code={code}&state={}",
                started.state
            ))
            .await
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

/// A sign-in in progress: its OAuth state and the sign-in cookie its browser got.
struct Started {
    state: String,
    /// `__Host-ls_signin=<value>`
    browser: String,
}

impl Started {
    fn of(login: &Reply) -> Self {
        let to = Url::parse(login.headers["location"].to_str().unwrap()).unwrap();
        let state = to
            .query_pairs()
            .find(|(k, _)| k == "state")
            .map(|(_, v)| v.into_owned())
            .unwrap();
        let set = login.headers["set-cookie"].to_str().unwrap();
        assert!(
            set.starts_with("__Host-ls_signin=") && set.contains("HttpOnly"),
            "{set}"
        );
        Self {
            state,
            browser: set.split(';').next().unwrap().to_owned(),
        }
    }
}

/// A callback that signed nobody in: back to the console's start page, with no session cookie.
fn refused(r: &Reply) {
    assert_eq!(r.status, StatusCode::FOUND, "{}", r.text);
    assert_eq!(r.headers["location"], "/?sign_in=failed");
    assert!(
        r.headers
            .get_all("set-cookie")
            .iter()
            .all(|v| !v.to_str().unwrap().starts_with("__Host-ls_session=")),
        "no session"
    );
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

    let started = Started::of(&r);
    assert_eq!(started.state, q["state"]);
    let r = s.callback(&started, "c0de").await.expect(StatusCode::FOUND);
    let cookie = r
        .headers
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap())
        .find(|c| c.starts_with("__Host-ls_session="))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    assert!(
        r.headers
            .get_all("set-cookie")
            .iter()
            .any(|v| v.to_str().unwrap().starts_with("__Host-ls_signin=;")),
        "the sign-in cookie is cleared"
    );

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
    let started = s.login("/").await;
    s.callback(&started, "c0de").await.expect(StatusCode::FOUND);
    refused(&s.callback(&started, "c0de").await);
    let made_up = Started {
        state: "made-up".to_owned(),
        browser: started.browser.clone(),
    };
    refused(&s.callback(&made_up, "c0de").await);
}

#[tokio::test]
async fn a_callback_link_signs_in_only_the_browser_that_started_it() {
    let s = setup().await;
    s.issue("mallory", 600).await;
    // Mallory starts a sign-in to her own account and sends the callback link to someone else.
    let hers = s.login("/").await;
    let victim = Started {
        state: hers.state.clone(),
        browser: "__Host-ls_signin=someone-elses".to_owned(),
    };
    refused(&s.callback(&victim, "c0de").await);
    // No sign-in cookie at all: refused too.
    let hers = s.login("/").await;
    refused(
        &s.world
            .anonymous()
            .get(&format!("/v1/auth/callback?code=c0de&state={}", hers.state))
            .await,
    );
    assert!(
        s.idp
            .received_requests()
            .await
            .unwrap()
            .iter()
            .all(|q| q.url.path() != "/token"),
        "no code was exchanged"
    );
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
    let started = s.login("/").await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({"error": "invalid_grant"})))
        .mount(&s.idp)
        .await;
    refused(&s.callback(&started, "bad").await);
}

#[tokio::test]
async fn a_cookie_and_a_bearer_token_together_are_refused() {
    let s = setup().await;
    let cookie = s.sign_in("alice").await;
    let r = s
        .world
        .as_("alice")
        .header("cookie", &cookie)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::UNAUTHORIZED);
    // The cookie is cleared, so a console back on bearer tokens recovers on its next request.
    assert!(
        r.headers["set-cookie"]
            .to_str()
            .unwrap()
            .starts_with("__Host-ls_session=;")
    );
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

/// Signs `subject` in with an access token that has `life` seconds left.
async fn signed_in_for(s: &Setup, subject: &str, life: i64) -> String {
    s.issue(subject, life).await;
    let started = s.login("/").await;
    cookie_of(&s.callback(&started, "c0de").await.expect(StatusCode::FOUND))
}

fn refreshes(requests: &[wiremock::Request]) -> usize {
    requests
        .iter()
        .filter(|q| String::from_utf8_lossy(&q.body).contains("grant_type=refresh_token"))
        .count()
}

#[tokio::test]
async fn an_expiring_token_is_refreshed_first() {
    let s = setup().await;
    let cookie = signed_in_for(&s, "alice", 30).await;
    s.with_cookie(&cookie, Method::GET, "/v1/orgs/current", false)
        .await
        .expect(StatusCode::OK);
    assert_eq!(
        refreshes(&s.idp.received_requests().await.unwrap()),
        1,
        "under two minutes left: refreshed first"
    );
}

#[tokio::test]
async fn parallel_refreshes_with_a_rotating_issuer_keep_the_session() {
    let s = setup().await;
    let cookie = signed_in_for(&s, "alice", 30).await;
    // The issuer rotates refresh tokens: the first refresh wins, the same token again is refused.
    s.idp.reset().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": s.world.token_with("alice", json!({ "sid": "issuer-session-1" })),
            "refresh_token": "refresh-rotated-test-only",
            "expires_in": 600,
        })))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&s.idp)
        .await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({"error": "invalid_grant"})))
        .with_priority(2)
        .mount(&s.idp)
        .await;
    let (a, b, c) = tokio::join!(
        s.with_cookie(&cookie, Method::GET, "/v1/orgs/current", false),
        s.with_cookie(&cookie, Method::GET, "/v1/orgs/current", false),
        s.with_cookie(&cookie, Method::GET, "/v1/orgs/current", false),
    );
    for r in [a, b, c] {
        r.expect(StatusCode::OK);
    }
    s.with_cookie(&cookie, Method::GET, "/v1/orgs/current", false)
        .await
        .expect(StatusCode::OK);
}

#[tokio::test]
async fn a_refused_refresh_of_an_expired_token_signs_out() {
    let s = setup().await;
    let cookie = signed_in_for(&s, "alice", 0).await;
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
async fn a_store_or_issuer_outage_is_not_a_sign_out() {
    let s = setup().await;
    let cookie = signed_in_for(&s, "alice", 0).await;
    // The token has expired and the issuer is down: 503, and the cookie stays.
    s.idp.reset().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&s.idp)
        .await;
    let r = s
        .with_cookie(&cookie, Method::GET, "/v1/orgs/current", false)
        .await
        .expect(StatusCode::SERVICE_UNAVAILABLE);
    assert!(r.headers.get("set-cookie").is_none());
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

#[tokio::test]
async fn the_mcp_consent_takes_the_cookie_and_the_agent_sign_in_does_not() {
    let s = setup().await;
    let cookie = s.sign_in("alice").await;
    // The consent is the person's: signed in by the cookie, it gets past authentication (an empty body is a
    // validation error, not a 401).
    let r = s
        .with_cookie(&cookie, Method::POST, "/v1/oauth/authorize", true)
        .await;
    assert!(
        r.status.is_client_error() && r.status != StatusCode::UNAUTHORIZED,
        "{}",
        r.status
    );
    // The agent sign-in routes ignore the cookie.
    let r = s
        .with_cookie(&cookie, Method::POST, "/v1/oauth/token", false)
        .await;
    assert_ne!(
        r.status,
        StatusCode::FORBIDDEN,
        "no CSRF check: the cookie is not read there"
    );
}

/// A self-hosted install nobody has set up yet, and its setup token.
async fn fresh_install() -> (Setup, serde_json::Value) {
    let single = Arc::new(SingleWorkspace::new("Acme vault".into()));
    let token = serde_json::to_value(single.open_setup().unwrap()).unwrap();
    (
        setup_with(move |s| s.with_single_workspace(single)).await,
        token,
    )
}

impl Setup {
    async fn post_with_cookie(&self, cookie: &str, uri: &str, body: serde_json::Value) -> Reply {
        self.world
            .anonymous()
            .header("cookie", cookie)
            .header("x-locksmith-csrf", "1")
            .post(uri, body)
            .await
    }
}

#[tokio::test]
async fn a_setup_link_signs_its_first_owner_in_by_cookie() {
    let (s, token) = fresh_install().await;
    s.issue("ada", 600).await;
    let started = s.login("/%23/setup/tok-1").await;
    let r = s.callback(&started, "c0de").await.expect(StatusCode::FOUND);
    assert_eq!(r.headers["location"], "/#/setup/tok-1");
    let cookie = cookie_of(&r);
    // Not admitted yet: only the link's own route lets them in.
    s.with_cookie(&cookie, Method::GET, "/v1/me", false)
        .await
        .expect(StatusCode::FORBIDDEN);
    s.post_with_cookie(&cookie, "/v1/setup", json!({ "token": token }))
        .await
        .expect(StatusCode::OK);
    s.with_cookie(&cookie, Method::GET, "/v1/me", false)
        .await
        .expect(StatusCode::OK);
}

#[tokio::test]
async fn an_invite_link_lets_an_unverified_address_in_by_cookie() {
    let (s, token) = fresh_install().await;
    let done = s
        .world
        .as_("ada")
        .post("/v1/setup", json!({ "token": token }))
        .await
        .expect(StatusCode::OK);
    let org = s
        .world
        .internal_id(done.body["org_id"].as_str().unwrap())
        .await;
    let made = s
        .world
        .as_("ada")
        .org(org)
        .post(
            "/v1/orgs/current/invites",
            json!({ "email": "xbob@acme.test", "role": "member" }),
        )
        .await
        .expect(StatusCode::CREATED);
    let invite = made.body["token"].as_str().unwrap().to_owned();
    // `x` subjects have an address the issuer did not verify: only the link admits them.
    s.issue("xbob", 600).await;
    let started = s.login(&format!("/%23/invite/{invite}")).await;
    let r = s.callback(&started, "c0de").await.expect(StatusCode::FOUND);
    assert_eq!(r.headers["location"], format!("/#/invite/{invite}"));
    let cookie = cookie_of(&r);
    s.post_with_cookie(&cookie, "/v1/invites/accept", json!({ "token": invite }))
        .await
        .expect(StatusCode::OK);
    s.with_cookie(&cookie, Method::GET, "/v1/me", false)
        .await
        .expect(StatusCode::OK);
}

#[tokio::test]
async fn a_refused_sign_in_goes_back_to_the_console_with_its_reason() {
    let (s, token) = fresh_install().await;
    s.world
        .as_("ada")
        .post("/v1/setup", json!({ "token": token }))
        .await
        .expect(StatusCode::OK);
    s.issue("carol", 600).await;
    let started = s.login("/").await;
    let r = s.callback(&started, "c0de").await.expect(StatusCode::FOUND);
    assert_eq!(r.headers["location"], "/?sign_in=not-invited");
    assert!(
        r.headers
            .get_all("set-cookie")
            .iter()
            .all(|v| !v.to_str().unwrap().starts_with("__Host-ls_session=")),
        "no session"
    );

    let s = setup().await;
    s.issue("xcarol", 600).await;
    let started = s.login("/").await;
    let r = s.callback(&started, "c0de").await.expect(StatusCode::FOUND);
    assert_eq!(r.headers["location"], "/?sign_in=email-unverified");
}

/// A policy with one connection that is not in use yet, and what it was told went wrong there.
#[derive(Default)]
struct Draft(Mutex<Vec<(String, Option<String>)>>);

impl SignInPolicy for Draft {
    fn only_tests<'a>(
        &'a self,
        _db: &'a Database,
        identity: &'a HumanIdentity,
    ) -> PolicyFuture<'a, bool> {
        let test = identity.subject == "tess";
        Box::pin(async move { Ok(test) })
    }

    fn test_failed<'a>(
        &'a self,
        _db: &'a Database,
        provider: &'a str,
        why: Option<&'a str>,
    ) -> PolicyFuture<'a, bool> {
        let told = (provider.to_owned(), why.map(str::to_owned));
        self.0.lock().unwrap().push(told);
        Box::pin(async move { Ok(provider == "ws-acme-1") })
    }
}

fn starts_a_session(r: &Reply) -> bool {
    r.headers
        .get_all("set-cookie")
        .iter()
        .any(|v| v.to_str().unwrap().starts_with("__Host-ls_session="))
}

#[tokio::test]
async fn a_test_of_a_connection_says_how_it_went_and_starts_no_session() {
    let policy = Arc::new(Draft::default());
    let installed: Arc<dyn SignInPolicy> = policy.clone();
    let s = setup_with(move |state| state.with_sign_in_policy(installed)).await;
    s.issue("tess", 600).await;
    let started = s.login("/").await;
    let r = s.callback(&started, "c0de").await.expect(StatusCode::FOUND);
    assert_eq!(r.headers["location"], "/?sign_in=tested");
    assert!(!starts_a_session(&r));

    // The issuer sends the browser back with an error: the policy hears of the provider it was sent to, and why.
    let failed = async |provider: &str, browser: Option<&str>| {
        let login = s
            .world
            .anonymous()
            .get(&format!("/v1/auth/login?identity_provider={provider}"))
            .await
            .expect(StatusCode::FOUND);
        let started = Started::of(&login);
        let r = s
            .world
            .anonymous()
            .header("cookie", browser.unwrap_or(&started.browser))
            .get(&format!(
                "/v1/auth/callback?error=invalid_request&error_description=No+email+claim&state={}",
                started.state
            ))
            .await
            .expect(StatusCode::FOUND);
        assert!(!starts_a_session(&r));
        r.headers["location"].to_str().unwrap().to_owned()
    };
    assert_eq!(failed("ws-acme-1", None).await, "/?sign_in=test-failed");
    assert_eq!(failed("Google", None).await, "/?sign_in=failed");
    let why = Some("No email claim".to_owned());
    assert_eq!(
        *policy.0.lock().unwrap(),
        [
            ("ws-acme-1".to_owned(), why.clone()),
            ("Google".to_owned(), why)
        ]
    );
    // Another browser says nothing about it.
    policy.0.lock().unwrap().clear();
    let other = failed("ws-acme-1", Some("__Host-ls_signin=another")).await;
    assert_eq!(other, "/?sign_in=failed");
    assert!(policy.0.lock().unwrap().is_empty());
}
