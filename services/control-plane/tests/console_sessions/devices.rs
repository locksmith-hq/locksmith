//! The user's devices (design signed-in-devices).

use super::*;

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
