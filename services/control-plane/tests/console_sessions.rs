//! The console's cookie sign-in (design console-sessions-bff-redis, step 2): login, callback,
//! the cookie standing in for the bearer token, CSRF, refresh and sign-out, against a mock issuer
//! (wiremock token endpoint) and the in-memory session store.

mod common;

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
use ls_control_plane::notify::mailer::{MailFuture, Mailer, OutboundMail};
use ls_control_plane::sign_in_policy::{PolicyFuture, SignInPolicy};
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

// The user's devices (design signed-in-devices).

const MAC: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) \
                   Chrome/143.0.0.0 Safari/537.36";
const PHONE: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) \
                     Version/26.0 Mobile/15E148 Safari/604.1";

/// A browser: what it calls itself, the cookies it holds and the issuer's session in it.
struct Browser {
    user_agent: &'static str,
    /// The issuer's session (`sid`), and when the password was entered in it.
    sid: &'static str,
    auth_time: i64,
    device: Option<String>,
    session: Option<String>,
}

impl Browser {
    fn new(user_agent: &'static str, sid: &'static str) -> Self {
        Self {
            user_agent,
            sid,
            auth_time: unix_now() - 60,
            device: None,
            session: None,
        }
    }

    /// Goes through the sign-in as `subject`, following the issuer's answer once.
    async fn open(&mut self, s: &Setup, subject: &str, claims: serde_json::Value) -> Reply {
        let started = s.login("/secrets").await;
        self.come_back(s, &started, subject, claims).await
    }

    async fn come_back(
        &mut self,
        s: &Setup,
        started: &Started,
        subject: &str,
        claims: serde_json::Value,
    ) -> Reply {
        self.issue(s, subject, claims, 600).await;
        let cookies = [Some(started.browser.clone()), self.device.clone()];
        let r = s
            .world
            .anonymous()
            .header(
                "cookie",
                &cookies.into_iter().flatten().collect::<Vec<_>>().join("; "),
            )
            .header("user-agent", self.user_agent)
            .get(&format!(
                "/v1/auth/callback?code=c0de&state={}",
                started.state
            ))
            .await
            .expect(StatusCode::FOUND);
        if let Some(c) = set_by(&r, "__Host-ls_session=") {
            self.session = Some(c);
        }
        if let Some(c) = set_by(&r, "__Host-ls_device=") {
            self.device = Some(c);
        }
        r
    }

    /// The issuer answers with a token of this browser's sign-in.
    async fn issue(&self, s: &Setup, subject: &str, extra: serde_json::Value, life: i64) {
        let mut claims = json!({ "sid": self.sid, "auth_time": self.auth_time });
        for (k, v) in extra.as_object().unwrap() {
            claims[k] = v.clone();
        }
        s.idp.reset().await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "access_token": s.world.token_with(subject, claims),
                "refresh_token": "refresh-test-only",
                "expires_in": life,
            })))
            .mount(&s.idp)
            .await;
    }

    fn cookie(&self) -> &str {
        self.session.as_deref().expect("signed in")
    }

    async fn call(&self, s: &Setup, verb: Method, uri: &str) -> Reply {
        s.with_cookie(self.cookie(), verb, uri, true).await
    }

    async fn devices(&self, s: &Setup) -> Vec<serde_json::Value> {
        let r = self
            .call(s, Method::GET, "/v1/me/devices")
            .await
            .expect(StatusCode::OK);
        r.body["items"].as_array().unwrap().clone()
    }

    async fn is_in(&self, s: &Setup) -> bool {
        self.call(s, Method::GET, "/v1/me").await.status == StatusCode::OK
    }

    /// Enters an emailed code, for the changes that ask for a recent one.
    async fn enter_code(&mut self, s: &Setup) {
        self.call(s, Method::POST, "/v1/me/sign-in-code/step-up")
            .await
            .expect(StatusCode::OK);
        let r = s
            .post_with_cookie(
                self.cookie(),
                "/v1/me/sign-in-code/verify",
                json!({ "code": s.outbox.last_code() }),
            )
            .await
            .expect(StatusCode::OK);
        self.session = Some(cookie_of(&r));
    }
}

fn unix_now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

fn set_by(r: &Reply, start: &str) -> Option<String> {
    r.headers
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap())
        .find(|c| c.starts_with(start))
        .map(|c| c.split(';').next().unwrap().to_owned())
}

/// The subjects of the emails sent so far, taken out of the outbox.
fn mails(s: &Setup) -> Vec<OutboundMail> {
    std::mem::take(&mut *s.outbox.0.lock().unwrap())
}

const NEW_DEVICE: &str = "New sign-in to your Locksmith account";

/// Alice, signed in on a computer and on a phone, with a code just entered on the computer.
async fn two_devices(s: &Setup) -> (Browser, Browser) {
    let mut mac = Browser::new(MAC, "kc-mac");
    mac.open(s, "alice", json!({})).await;
    let mut phone = Browser::new(PHONE, "kc-phone");
    phone.open(s, "alice", json!({})).await;
    mac.enter_code(s).await;
    mails(s);
    (mac, phone)
}

#[tokio::test]
async fn a_sign_in_puts_the_browser_on_the_users_list_and_a_new_one_is_emailed() {
    let s = setup().await;
    let mut mac = Browser::new(MAC, "kc-mac");
    mac.open(&s, "alice", json!({})).await;
    assert!(mails(&s).is_empty(), "nothing to compare the first with");
    let list = mac.devices(&s).await;
    assert_eq!(list.len(), 1);
    let d = &list[0];
    assert_eq!(
        (&d["kind"], &d["browser"], &d["os"]),
        (&json!("computer"), &json!("Chrome"), &json!("macOS"))
    );
    assert_eq!(
        (&d["current"], &d["signed_in"]),
        (&json!(true), &json!(true))
    );

    let mut phone = Browser::new(PHONE, "kc-phone");
    phone.open(&s, "alice", json!({})).await;
    let sent = mails(&s);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].subject, NEW_DEVICE);
    assert_eq!(sent[0].to, "alice@acme.test");
    assert!(
        sent[0].text.contains("Device: Safari on iOS"),
        "{}",
        sent[0].text
    );

    // The same browser again is the same device, and no news.
    mac.open(&s, "alice", json!({})).await;
    assert!(mails(&s).is_empty());
    let list = phone.devices(&s).await;
    assert_eq!(list.len(), 2);
    assert_eq!(
        (&list[0]["kind"], &list[0]["current"]),
        (&json!("phone"), &json!(true))
    );
    assert_eq!(
        (&list[1]["kind"], &list[1]["current"]),
        (&json!("computer"), &json!(false))
    );

    // Someone else on the same computer: a device of their own, and nobody hears about it.
    let mut bob = Browser {
        device: mac.device.clone(),
        ..Browser::new(MAC, "kc-bob")
    };
    bob.open(&s, "bob", json!({})).await;
    assert!(mails(&s).is_empty());
    let theirs = bob.devices(&s).await;
    assert_eq!(theirs.len(), 1);
    assert!(list.iter().all(|d| d["id"] != theirs[0]["id"]));

    let alice = s.world.person("alice").await;
    let added = s.world.account_log(alice.id).await;
    assert_eq!(
        added.iter().filter(|e| e.0 == "auth.device.added").count(),
        2
    );
}

#[tokio::test]
async fn a_tablet_is_what_the_console_says_it_is() {
    let s = setup().await;
    s.world
        .anonymous()
        .get("/v1/auth/login?device=toaster")
        .await
        .expect(StatusCode::BAD_REQUEST);
    let started = Started::of(
        &s.world
            .anonymous()
            .get("/v1/auth/login?return_to=/&device=tablet")
            .await
            .expect(StatusCode::FOUND),
    );
    let mut ipad = Browser::new(MAC, "kc-ipad");
    ipad.come_back(&s, &started, "alice", json!({})).await;
    let d = &ipad.devices(&s).await[0];
    assert_eq!((&d["kind"], &d["os"]), (&json!("tablet"), &json!("iPadOS")));
}

#[tokio::test]
async fn a_device_signed_out_from_another_needs_the_password_to_come_back() {
    let s = setup().await;
    let mut mac = Browser::new(MAC, "kc-mac");
    mac.open(&s, "alice", json!({})).await;
    let mut phone = Browser::new(PHONE, "kc-phone");
    phone.open(&s, "alice", json!({})).await;
    let list = mac.devices(&s).await;
    let (own, other) = (list[0]["id"].clone(), list[1]["id"].clone());
    let uri = |id: &serde_json::Value| format!("/v1/me/devices/{}", id.as_str().unwrap());

    // A stolen session cannot push the owner out: a code is asked for first.
    let r = mac
        .call(&s, Method::DELETE, &uri(&other))
        .await
        .expect(StatusCode::FORBIDDEN);
    assert!(r.text.contains("step-up-required"), "{}", r.text);
    assert!(phone.is_in(&s).await);
    mac.enter_code(&s).await;
    mac.call(&s, Method::DELETE, &uri(&own))
        .await
        .expect(StatusCode::BAD_REQUEST);
    mac.call(&s, Method::DELETE, "/v1/me/devices/dev_aaaaaaaaaaaaaa")
        .await
        .expect(StatusCode::NOT_FOUND);
    let mut bob = Browser::new(MAC, "kc-bob");
    bob.open(&s, "bob", json!({})).await;
    bob.enter_code(&s).await;
    bob.call(&s, Method::DELETE, &uri(&other))
        .await
        .expect(StatusCode::NOT_FOUND);
    assert!(phone.is_in(&s).await);

    mails(&s);
    mac.call(&s, Method::DELETE, &uri(&other))
        .await
        .expect(StatusCode::NO_CONTENT);
    assert!(!phone.is_in(&s).await, "ended at once");
    assert!(mac.is_in(&s).await);
    assert_eq!(mac.devices(&s).await.len(), 1, "forgotten");
    mac.call(&s, Method::DELETE, &uri(&other))
        .await
        .expect(StatusCode::NOT_FOUND);

    // The issuer still knows the phone and would let it in with no password: it is sent back to be asked for one.
    phone.session = None;
    let r = phone.open(&s, "alice", json!({})).await;
    let to = r.headers["location"].to_str().unwrap().to_owned();
    assert!(to.starts_with("https://id.example.test/authorize?"), "{to}");
    assert!(to.contains("prompt=login"), "{to}");
    assert!(phone.session.is_none());
    // An issuer that does not ask: refused, not sent round in circles.
    let r = phone
        .come_back(&s, &Started::of(&r), "alice", json!({}))
        .await;
    refused(&r);
    assert!(phone.session.is_none() && mails(&s).is_empty());

    // The password entered, in the same session at the issuer: in again, as a new device.
    phone.auth_time = unix_now() + 1;
    let r = phone.open(&s, "alice", json!({})).await;
    assert_eq!(r.headers["location"], "/secrets");
    assert!(phone.is_in(&s).await);
    assert_eq!(mails(&s)[0].subject, NEW_DEVICE);
    let back = mac.devices(&s).await;
    assert_eq!(back.len(), 2);
    assert!(back.iter().all(|d| d["id"] != other));

    let alice = s.world.person("alice").await;
    let log = s.world.account_log(alice.id).await;
    assert!(log.iter().any(|e| e.0 == "auth.device.signed_out"));
}

#[tokio::test]
async fn signing_out_the_others_reaches_every_way_to_sign_in() {
    let s = setup().await;
    let mut mac = Browser::new(MAC, "kc-mac");
    mac.open(&s, "alice", json!({})).await;
    let mut phone = Browser::new(PHONE, "kc-phone");
    // The same user by GitHub: linked by the verified email.
    let github = json!({ "email": "alice@acme.test", "identity_provider": "github" });
    phone.open(&s, "alice-gh", github.clone()).await;
    assert_eq!(mac.devices(&s).await.len(), 2, "one list for one user");
    mac.call(&s, Method::POST, "/v1/me/devices/sign-out-others")
        .await
        .expect(StatusCode::FORBIDDEN);
    mac.enter_code(&s).await;
    mac.call(&s, Method::POST, "/v1/me/devices/sign-out-others")
        .await
        .expect(StatusCode::NO_CONTENT);
    assert!(mac.is_in(&s).await);
    assert!(!phone.is_in(&s).await);
    let list = mac.devices(&s).await;
    assert_eq!(list.len(), 2, "still known, no longer signed in");
    assert_eq!(list[1]["signed_in"], json!(false));

    // Sign out everywhere does too, this browser included.
    phone.auth_time = unix_now() + 1;
    phone.open(&s, "alice-gh", github).await;
    assert!(phone.is_in(&s).await);
    mac.call(&s, Method::POST, "/v1/auth/logout-all")
        .await
        .expect(StatusCode::NO_CONTENT);
    assert!(!mac.is_in(&s).await);
    assert!(!phone.is_in(&s).await);
}

#[tokio::test]
async fn a_session_whose_sign_in_was_revoked_ends_at_its_next_refresh() {
    let s = setup().await;
    let (_mac, mut phone) = two_devices(&s).await;
    let started = s.login("/").await;
    phone.issue(&s, "alice", json!({}), 30).await;
    // A session that slipped in while its device was being signed out: revoked in the database, live in the store.
    let r = s
        .world
        .anonymous()
        .header(
            "cookie",
            &format!("{}; {}", started.browser, phone.device.as_ref().unwrap()),
        )
        .header("user-agent", PHONE)
        .get(&format!(
            "/v1/auth/callback?code=c0de&state={}",
            started.state
        ))
        .await;
    phone.session = Some(cookie_of(&r));
    assert!(phone.is_in(&s).await);
    s.world
        .exec("UPDATE user_sign_ins SET revoked_at = now()", &[])
        .await;
    assert!(!phone.is_in(&s).await);
}

#[tokio::test]
async fn a_user_let_in_by_an_invite_link_gets_their_device_too() {
    let (s, token) = fresh_install().await;
    let started = s.login("/%23/setup/tok-1").await;
    let mut mac = Browser::new(MAC, "kc-mac");
    mac.come_back(&s, &started, "alice", json!({})).await;
    let both = format!("{}; {}", mac.cookie(), mac.device.as_ref().unwrap());
    s.post_with_cookie(&both, "/v1/setup", json!({ "token": token }))
        .await;
    assert!(
        mac.devices(&s).await.is_empty(),
        "no user when it signed in"
    );
    for _ in 0..2 {
        s.with_cookie(&both, Method::POST, "/v1/auth/sign-in", true)
            .await
            .expect(StatusCode::NO_CONTENT);
        let list = mac.devices(&s).await;
        assert_eq!(list.len(), 1);
        assert_eq!(list[0]["current"], json!(true));
    }
}

#[tokio::test]
async fn an_outage_while_signing_a_device_out_leaves_it_on_the_list() {
    let store = Arc::new(Flaky::default());
    let s = setup_on(store.clone(), |s| s).await;
    let (mac, phone) = two_devices(&s).await;
    let id = mac.devices(&s).await[1]["id"].as_str().unwrap().to_owned();
    let uri = format!("/v1/me/devices/{id}");
    store.down.store(true, Ordering::Relaxed);
    mac.call(&s, Method::DELETE, &uri)
        .await
        .expect(StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(mac.devices(&s).await.len(), 2);
    store.down.store(false, Ordering::Relaxed);
    mac.call(&s, Method::DELETE, &uri)
        .await
        .expect(StatusCode::NO_CONTENT);
    assert!(!phone.is_in(&s).await);
}

#[tokio::test]
async fn signing_out_everywhere_can_be_asked_again_after_an_outage() {
    let store = Arc::new(Flaky::default());
    let s = setup_on(store.clone(), |s| s).await;
    let (mac, phone) = two_devices(&s).await;
    let mut tablet = Browser::new(MAC, "kc-tablet");
    let github = json!({ "email": "alice@acme.test", "identity_provider": "github" });
    tablet.open(&s, "alice-gh", github).await;
    store.down.store(true, Ordering::Relaxed);
    mac.call(&s, Method::POST, "/v1/auth/logout-all")
        .await
        .expect(StatusCode::SERVICE_UNAVAILABLE);
    assert!(mac.is_in(&s).await, "still in, to ask again");
    store.down.store(false, Ordering::Relaxed);
    mac.call(&s, Method::POST, "/v1/auth/logout-all")
        .await
        .expect(StatusCode::NO_CONTENT);
    for browser in [&mac, &phone, &tablet] {
        assert!(!browser.is_in(&s).await);
    }
}

#[tokio::test]
async fn a_forgotten_device_that_is_still_signed_in_can_be_signed_out() {
    let s = setup().await;
    let (mac, phone) = two_devices(&s).await;
    let id = mac.devices(&s).await[1]["id"].as_str().unwrap().to_owned();
    let uri = format!("/v1/me/devices/{id}");
    // Its session was made while another request was forgetting the device.
    s.world
        .exec(
            "UPDATE user_devices SET forgotten_at = now() WHERE ua_mobile OR user_agent LIKE '%iPhone%'",
            &[],
        )
        .await;
    let list = mac.devices(&s).await;
    assert_eq!((list.len(), &list[1]["signed_in"]), (2, &json!(true)));
    mac.call(&s, Method::DELETE, &uri)
        .await
        .expect(StatusCode::NO_CONTENT);
    assert!(!phone.is_in(&s).await);
    assert_eq!(mac.devices(&s).await.len(), 1);
    mac.call(&s, Method::DELETE, &uri)
        .await
        .expect(StatusCode::NOT_FOUND);
}

/// The in-memory store, which can stop ending sessions.
#[derive(Default)]
struct Flaky {
    inner: MemorySessions,
    down: AtomicBool,
}

type Kept<T> = Result<T, Unavailable>;
type Time = time::OffsetDateTime;

#[async_trait::async_trait]
impl SessionStore for Flaky {
    async fn create(&self, user: uuid::Uuid, payload: &[u8], now: Time) -> Kept<SessionId> {
        self.inner.create(user, payload, now).await
    }
    async fn touch(&self, id: &SessionId, now: Time) -> Kept<Option<Session>> {
        self.inner.touch(id, now).await
    }
    async fn update(&self, id: &SessionId, old: &Session, p: &[u8], now: Time) -> Kept<bool> {
        self.inner.update(id, old, p, now).await
    }
    async fn rotate(
        &self,
        id: &SessionId,
        old: &Session,
        p: &[u8],
        now: Time,
    ) -> Kept<Option<SessionId>> {
        self.inner.rotate(id, old, p, now).await
    }
    async fn end(&self, id: &SessionId) -> Kept<()> {
        self.inner.end(id).await
    }
    async fn list(&self, user: uuid::Uuid, now: Time) -> Kept<Vec<Live>> {
        self.inner.list(user, now).await
    }
    fn handle(&self, id: &SessionId) -> String {
        self.inner.handle(id)
    }
    async fn end_listed(&self, user: uuid::Uuid, handle: &str) -> Kept<()> {
        if self.down.load(Ordering::Relaxed) {
            return Err(Unavailable);
        }
        self.inner.end_listed(user, handle).await
    }
    async fn end_all(&self, user: uuid::Uuid) -> Kept<usize> {
        if self.down.load(Ordering::Relaxed) {
            return Err(Unavailable);
        }
        self.inner.end_all(user).await
    }
    async fn put_sign_in(&self, state: &str, p: &[u8], now: Time) -> Kept<bool> {
        self.inner.put_sign_in(state, p, now).await
    }
    async fn take_sign_in(&self, state: &str, now: Time) -> Kept<Option<ls_crypto::SecretBytes>> {
        self.inner.take_sign_in(state, now).await
    }
}
