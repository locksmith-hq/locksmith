//! Suspending an account and lifting it (migration 0201), against a real Postgres as the app role: whatever acts for the
//! user is refused while it lasts, nothing is lost, and nobody else is touched.

mod common;

use axum::http::StatusCode;
use common::people::{Call, World};
use ls_audit::Actor;
use ls_control_plane::account_suspension;
use ls_control_plane::app::AppState;
use ls_control_plane::auth::ServiceToken;
use ls_control_plane::problem::ApiError;
use serde_json::{Value, json};
use uuid::Uuid;

const GATEWAY: &str = "gateway-token-gateway-token-gateway-token";
const BY: Actor = Actor::Service(ls_audit::service::CONTROL_PLANE);

async fn world() -> (World, AppState) {
    let mut kept = None;
    let w = World::start_with(|s| {
        let s = s.with_service_token(ServiceToken::new(secrecy::SecretString::from(GATEWAY)));
        kept = Some(s.clone());
        s
    })
    .await;
    (w, kept.unwrap())
}

async fn set(state: &AppState, user: Uuid, on: bool) -> bool {
    let changed: Result<bool, ApiError> = state
        .db()
        .with_account(user, move |c| {
            Box::pin(async move {
                if on {
                    account_suspension::suspend(c, user, BY).await
                } else {
                    account_suspension::lift(c, user, BY).await
                }
            })
        })
        .await;
    changed.unwrap()
}

async fn blocked(w: &World, org: Uuid) -> Vec<Value> {
    listed(w, org, "blocked_agents").await
}

async fn listed(w: &World, org: Uuid, list: &str) -> Vec<Value> {
    let r = w
        .anonymous()
        .header("authorization", &format!("Bearer {GATEWAY}"))
        .header("x-locksmith-org", &org.to_string())
        .get("/internal/v1/agent-access")
        .await
        .expect(StatusCode::OK);
    r.body[list].as_array().unwrap().clone()
}

#[tokio::test]
async fn a_suspended_user_is_refused_everywhere_until_it_is_lifted() {
    let (w, state) = world().await;
    let alice = w.person("alice").await;
    let bob = w.person("bob").await;
    w.plant(alice.org, bob.id, "member").await;
    let key = w
        .as_("bob")
        .org(alice.org)
        .post(
            "/v1/api-keys",
            json!({ "name": "ci", "access": { "projects": "view" }, "all_projects": true }),
        )
        .await
        .expect(StatusCode::CREATED);
    let key = format!("Bearer {}", key.body["key"].as_str().unwrap());
    let with_key = || -> Call<'_> { w.anonymous().header("authorization", &key) };
    let mut m = w.pg.make(alice.org).await;
    let his = m.user_agent("bobs", bob.id).await;
    let hers = m.user_agent("alices", alice.id).await;
    with_key()
        .get("/v1/api-keys/current")
        .await
        .expect(StatusCode::OK);
    assert!(blocked(&w, alice.org).await.is_empty());

    assert!(set(&state, bob.id, true).await);
    assert!(!set(&state, bob.id, true).await, "already suspended");
    for path in ["/v1/me", "/v1/orgs", "/v1/projects"] {
        let r = w.as_("bob").org(alice.org).get(path).await;
        let r = r.expect(StatusCode::FORBIDDEN);
        assert_eq!(
            r.body["type"], "urn:locksmith:problem:account-suspended",
            "{path}"
        );
    }
    w.as_("bob")
        .post("/v1/auth/sign-in", json!({}))
        .await
        .expect(StatusCode::FORBIDDEN);
    // The key is good, so its caller is told why instead of being sent to replace it.
    let r = with_key().get("/v1/api-keys/current").await;
    let r = r.expect(StatusCode::FORBIDDEN);
    assert_eq!(r.body["type"], "urn:locksmith:problem:account-suspended");
    assert_eq!(blocked(&w, alice.org).await, [json!(his)]);
    assert_eq!(
        listed(&w, alice.org, "suspended_agents").await,
        [json!(his)]
    );

    // Nobody else is touched, and the membership is still there.
    w.as_("alice")
        .org(alice.org)
        .get("/v1/projects")
        .await
        .expect(StatusCode::OK);
    assert!(!blocked(&w, alice.org).await.contains(&json!(hers)));
    assert_eq!(
        w.role_of(alice.org, bob.id).await.as_deref(),
        Some("member")
    );

    assert!(set(&state, bob.id, false).await);
    assert!(!set(&state, bob.id, false).await, "already lifted");
    w.as_("bob")
        .org(alice.org)
        .get("/v1/projects")
        .await
        .expect(StatusCode::OK);
    with_key()
        .get("/v1/api-keys/current")
        .await
        .expect(StatusCode::OK);
    assert!(blocked(&w, alice.org).await.is_empty());

    let log = w.account_log(bob.id).await;
    let said: Vec<_> = log
        .iter()
        .filter(|e| e.0.starts_with("account.sus") || e.0.starts_with("account.rein"))
        .map(|e| (e.0.as_str(), e.1.as_str()))
        .collect();
    assert_eq!(
        said,
        [
            ("account.suspended", "service:control_plane"),
            ("account.reinstated", "service:control_plane")
        ]
    );
}

#[tokio::test]
async fn a_suspended_user_can_neither_undo_a_deletion_nor_link_another_sign_in() {
    let (w, state) = world().await;
    let bob = w.person("bob").await;
    w.as_("bob")
        .post("/v1/me/deletion", json!({ "confirm": "bob@acme.test" }))
        .await;
    set(&state, bob.id, true).await;
    let r = w.as_("bob").delete("/v1/me/deletion").await;
    let r = r.expect(StatusCode::FORBIDDEN);
    assert_eq!(r.body["type"], "urn:locksmith:problem:account-suspended");

    // The same verified address through another way of signing in finds the same suspended account.
    let r = w
        .as_with("bob-on-google", json!({ "email": "bob@acme.test" }))
        .post("/v1/auth/sign-in", json!({}))
        .await;
    assert!(r.status.is_client_error(), "{}", r.status);
    let users: i64 = {
        let mut c = w.pg.admin().await;
        ls_control_plane::db::sql::query_scalar(
            "SELECT count(*) FROM users WHERE lower(email) = 'bob@acme.test'",
        )
        .fetch_one(&mut c)
        .await
        .unwrap()
    };
    assert_eq!(users, 1);
}
