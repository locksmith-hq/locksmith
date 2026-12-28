//! `GET /v1/live/stream`: who hears of a change, when, and what the message says.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{Body, BodyDataStream};
use axum::http::{Request, StatusCode};
use common::people::{ORG, World};
use futures_util::StreamExt as _;
use ls_audit::{Code, kind};
use ls_control_plane::auth::ServiceToken;
use ls_control_plane::live::{
    AccountChange, Change, LiveBus, LiveUpdates, Publisher, Publishing, Topic, notify_on_change,
};
use secrecy::SecretString;
use serde_json::{Value, json};
use tower::ServiceExt as _;
use uuid::Uuid;

const SERVICE: &str = "test-only-live-service-token-0123456789ab";

async fn world() -> (World, LiveBus) {
    let bus = LiveBus::default();
    let given = bus.clone();
    let w = World::start_on(
        |s| s.with_service_token(ServiceToken::new(SecretString::from(SERVICE))),
        move |pg| pg.app_db(Default::default()).with_live(given),
    )
    .await;
    (w, bus)
}

/// An open stream, read one message at a time.
struct Ear(BodyDataStream);

impl Ear {
    async fn open(w: &World, who: &str, org: Uuid) -> Self {
        let req = Request::get("/v1/live/stream")
            .header("authorization", format!("Bearer {}", w.token(who)))
            .header(ORG, w.public_id("orgs", org).await)
            .body(Body::empty())
            .unwrap();
        let res = w.app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(res.headers()["content-type"], "text/event-stream");
        assert_eq!(res.headers()["x-accel-buffering"], "no");
        let mut ear = Self(res.into_body().into_data_stream());
        assert_eq!(ear.next().await, Some(json!({ "v": 1, "topics": [] })));
        ear
    }

    /// The next message, or `None` when the stream ended.
    async fn next(&mut self) -> Option<Value> {
        let chunk = tokio::time::timeout(Duration::from_secs(5), self.0.next())
            .await
            .expect("no message within 5 seconds")?
            .unwrap();
        let text = std::str::from_utf8(&chunk).unwrap();
        let data = text.strip_prefix("data: ").unwrap().trim_end();
        Some(serde_json::from_str(data).unwrap())
    }

    /// Asserts nothing is waiting: every message of a request is sent before the request is answered.
    async fn hears_nothing(&mut self) {
        let next = tokio::time::timeout(Duration::from_millis(200), self.0.next()).await;
        assert!(next.is_err(), "{next:?}");
    }
}

#[tokio::test]
async fn a_change_is_told_to_its_workspace_only_and_names_a_topic_and_nothing_else() {
    let (w, _) = world().await;
    let (alice, bob) = (w.person("alice").await, w.person("bob").await);
    let carol = w.person("carol").await;
    w.plant(alice.org, bob.id, "member").await;
    let mut hers = Ear::open(&w, "alice", alice.org).await;
    let mut his = Ear::open(&w, "bob", alice.org).await;
    let mut elsewhere = Ear::open(&w, "carol", carol.org).await;

    w.as_("alice")
        .org(alice.org)
        .post("/v1/projects", json!({ "name": "shop" }))
        .await
        .expect(StatusCode::CREATED);
    let told = json!({ "v": 1, "topics": ["access"] });
    assert_eq!(hers.next().await, Some(told.clone()));
    assert_eq!(his.next().await, Some(told));
    elsewhere.hears_nothing().await;

    // A refused change is rolled back, and nobody hears of it.
    w.as_("alice")
        .org(alice.org)
        .post("/v1/projects", json!({ "name": "shop" }))
        .await
        .expect(StatusCode::CONFLICT);
    hers.hears_nothing().await;
}

#[tokio::test]
async fn a_removed_user_hears_nothing_more_and_the_others_stay() {
    let (w, _) = world().await;
    let (alice, bob) = (w.person("alice").await, w.person("bob").await);
    w.plant(alice.org, bob.id, "member").await;
    let mut hers = Ear::open(&w, "alice", alice.org).await;
    let mut his = Ear::open(&w, "bob", alice.org).await;
    let id = w.user_public(bob.id).await;
    w.as_("alice")
        .org(alice.org)
        .delete(&format!("/v1/orgs/current/members/{id}"))
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(his.next().await, None);
    assert_eq!(
        hers.next().await,
        Some(json!({ "v": 1, "topics": ["sessions", "access"] }))
    );
}

#[tokio::test]
async fn a_session_that_opens_is_heard_once() {
    let (w, _) = world().await;
    let alice = w.person("alice").await;
    let agent = w.pg.make(alice.org).await.agent("bot").await;
    let mut hers = Ear::open(&w, "alice", alice.org).await;
    let used = json!({ "items": [{ "agent_id": agent, "token_jti": Uuid::now_v7(), "conversation": "c-1",
                                   "kind": "mcp", "slug": "agent" }] });
    let report = async || {
        w.anonymous()
            .header("authorization", &format!("Bearer {SERVICE}"))
            .header("x-locksmith-org", &alice.org.to_string())
            .post("/internal/v1/agent-sessions", used.clone())
            .await
            .expect(StatusCode::NO_CONTENT);
    };
    report().await;
    assert_eq!(
        hers.next().await,
        Some(json!({ "v": 1, "topics": ["sessions"] }))
    );
    report().await;
    hers.hears_nothing().await;
}

#[tokio::test]
async fn a_notification_reaches_the_inbox_of_its_user_without_anyone_reading() {
    let (w, bus) = world().await;
    let (alice, bob) = (w.person("alice").await, w.person("bob").await);
    w.plant(alice.org, bob.id, "member").await;
    let db = w.pg.app_db(Default::default()).with_live(bus.clone());
    let pass = tokio::spawn(notify_on_change(db, bus, None, None));
    let mut hers = Ear::open(&w, "alice", alice.org).await;
    let mut his = Ear::open(&w, "bob", alice.org).await;

    w.as_("alice")
        .org(alice.org)
        .put("/v1/orgs/current/agent-pause", json!({ "paused": true }))
        .await
        .expect(StatusCode::OK);
    let holds = json!({ "v": 1, "topics": ["holds"] });
    assert_eq!(hers.next().await, Some(holds.clone()));
    assert_eq!(his.next().await, Some(holds));
    // Owners are told of a pause: alice's inbox, not bob's.
    let inbox = json!({ "v": 1, "topics": ["inbox"] });
    assert_eq!(hers.next().await, Some(inbox.clone()));
    his.hears_nothing().await;

    // Read in one tab, and her others hear it.
    w.as_("alice")
        .org(alice.org)
        .post("/v1/notifications/read-all", json!({}))
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(hers.next().await, Some(inbox));
    his.hears_nothing().await;
    pass.abort();
}

#[tokio::test]
async fn a_stopping_server_ends_its_streams() {
    let (w, bus) = world().await;
    let alice = w.person("alice").await;
    let mut hers = Ear::open(&w, "alice", alice.org).await;
    bus.close();
    assert_eq!(hers.next().await, None);
}

#[tokio::test]
async fn me_says_whether_the_server_offers_it_and_one_that_does_not_answers_404() {
    let (w, _) = world().await;
    w.person("alice").await;
    let me = w.as_("alice").get("/v1/me").await.expect(StatusCode::OK);
    assert_eq!(me.body["live_updates"], "stream");
    w.anonymous()
        .get("/v1/live/stream")
        .await
        .expect(StatusCode::UNAUTHORIZED);

    let without = World::start().await;
    without.person("alice").await;
    let me = without.as_("alice").get("/v1/me").await;
    assert_eq!(me.body["live_updates"], Value::Null);
    without
        .as_("alice")
        .get("/v1/live/stream")
        .await
        .expect(StatusCode::NOT_FOUND);
}

/// Stands in for a hosting build: keeps what it was given to send, and can be told to never finish.
#[derive(Default)]
struct Sent {
    changes: Mutex<Vec<Change>>,
    accounts: Mutex<Vec<AccountChange>>,
    hang: std::sync::atomic::AtomicBool,
}

impl Publisher for Sent {
    fn publish(&self, changes: Vec<Change>) -> Publishing<'_> {
        Box::pin(async move {
            // Kept after a wait, so a request that did not wait for it would be answered first.
            tokio::time::sleep(Duration::from_millis(20)).await;
            if self.hang.load(std::sync::atomic::Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            self.changes.lock().unwrap().extend(changes);
        })
    }

    fn follows(&self, kind: Code) -> bool {
        [kind::MEMBER_PERMISSION_REFUSED, kind::AUTH_VERIFY_FAILED].contains(&kind)
    }

    fn publish_accounts(&self, accounts: Vec<AccountChange>) -> Publishing<'_> {
        self.accounts.lock().unwrap().extend(accounts);
        Box::pin(std::future::ready(()))
    }

    fn offers(&self) -> Option<LiveUpdates> {
        Some(LiveUpdates::Ticket)
    }
}

impl Sent {
    fn take(&self) -> Vec<Change> {
        std::mem::take(&mut self.changes.lock().unwrap())
    }
}

#[tokio::test]
async fn a_hosting_build_sends_changes_its_own_way_before_the_request_is_answered() {
    let sent = Arc::new(Sent::default());
    let publisher: Arc<dyn Publisher> = sent.clone();
    let w = World::start_on(
        |s| s,
        move |pg| pg.app_db(Default::default()).with_publisher(publisher),
    )
    .await;
    let alice = w.person("alice").await;
    let me = w.as_("alice").get("/v1/me").await.expect(StatusCode::OK);
    assert_eq!(me.body["live_updates"], "ticket");
    w.as_("alice")
        .get("/v1/live/stream")
        .await
        .expect(StatusCode::NOT_FOUND);

    let mut m = w.pg.make(alice.org).await;
    let place = m.place("shop", "dev").await;
    let secret = m.secret(place.env, "PAY_KEY").await;
    let path = format!(
        "/v1/projects/{}/environments/{}/secrets/{}",
        w.public_id("projects", place.project).await,
        w.public_id("environments", place.env).await,
        w.public_id("secrets", secret).await,
    );
    sent.take();

    // A pause is worth telling people about, and no sync depends on it.
    w.as_("alice")
        .org(alice.org)
        .put("/v1/orgs/current/agent-pause", json!({ "paused": true }))
        .await
        .expect(StatusCode::OK);
    let told = sent.take();
    assert_eq!(told.len(), 1, "{told:?}");
    assert_eq!(told[0].org_id, alice.org);
    assert!(told[0].topics.contains(&Topic::Holds));
    assert!(told[0].notify && !told[0].syncs);
    w.as_("alice")
        .org(alice.org)
        .put("/v1/orgs/current/agent-pause", json!({ "paused": false }))
        .await
        .expect(StatusCode::OK);
    sent.take();

    // A new name goes to the synced places too. A description does not.
    w.as_("alice")
        .org(alice.org)
        .patch(&path, json!({ "name": "PAY_KEY_2" }))
        .await
        .expect(StatusCode::OK);
    assert!(sent.take().iter().any(|c| c.syncs));
    w.as_("alice")
        .org(alice.org)
        .patch(&path, json!({ "description": "for the shop" }))
        .await
        .expect(StatusCode::OK);
    assert!(!sent.take().iter().any(|c| c.syncs));

    // A sender that hangs does not hold the change back.
    sent.hang.store(true, std::sync::atomic::Ordering::SeqCst);
    w.as_("alice")
        .org(alice.org)
        .patch(&path, json!({ "name": "PAY_KEY_3" }))
        .await
        .expect(StatusCode::OK);
}

#[tokio::test]
async fn a_hosting_build_hears_of_the_events_it_follows_even_ones_on_no_page() {
    let sent = Arc::new(Sent::default());
    let publisher: Arc<dyn Publisher> = sent.clone();
    let w = World::start_on(
        |s| s,
        move |pg| pg.app_db(Default::default()).with_publisher(publisher),
    )
    .await;
    let (alice, bob) = (w.person("alice").await, w.person("bob").await);
    w.plant(alice.org, bob.id, "member").await;
    sent.take();

    // A member's refused change is in the ledger and on no page.
    w.as_("bob")
        .org(alice.org)
        .put("/v1/orgs/current/agent-pause", json!({ "paused": true }))
        .await
        .expect(StatusCode::FORBIDDEN);
    let told = sent.take();
    assert_eq!(told.len(), 1, "{told:?}");
    assert_eq!(told[0].org_id, alice.org);
    assert_eq!(told[0].events, [kind::MEMBER_PERMISSION_REFUSED].into());
    assert!(told[0].topics.is_empty() && !told[0].notify && !told[0].syncs);

    // A refused sign-in is the user's own business: it names no workspace.
    sent.accounts.lock().unwrap().clear();
    let refused = w
        .as_with("bob", json!({ "email_verified": false }))
        .get("/v1/me")
        .await;
    assert!(refused.status.is_client_error(), "{}", refused.status);
    assert_eq!(
        *sent.accounts.lock().unwrap(),
        [AccountChange {
            user: bob.id,
            events: [kind::AUTH_VERIFY_FAILED].into()
        }]
    );
    assert!(sent.take().is_empty());
}
