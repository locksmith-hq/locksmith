//! Launch gap C-6 on a server shared by many workspaces: the cap on workspaces one person owns, invites emailed and
//! capped per day, and plan limits that follow seats (up to the plan's user limit) and a workspace's own limits (an
//! Enterprise contract). Through the API with signed tokens, as the app role against a real Postgres (Docker).

mod common;

use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use common::people::World;
use ls_control_plane::app::AgentOAuth;
use ls_control_plane::notify::mailer::{MailFuture, Mailer, OutboundMail};
use serde_json::json;

const INVITES: &str = "/v1/orgs/current/invites";

/// A mailer that keeps what it was given.
#[derive(Default)]
struct Outbox(Mutex<Vec<OutboundMail>>);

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

#[tokio::test]
async fn one_person_owns_at_most_the_capped_number_of_workspaces() {
    let w = World::start_with(|s| s.with_max_owned_workspaces(2)).await;
    let ada = w.person("ada").await;
    // Personal is the first; one more is allowed.
    w.as_("ada")
        .post("/v1/orgs", json!({ "name": "Acme" }))
        .await
        .expect(StatusCode::CREATED);
    let refused = w
        .as_("ada")
        .post("/v1/orgs", json!({ "name": "Acme two" }))
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(
        refused.body["type"], "urn:locksmith:problem:plan-limit",
        "{:?}",
        refused.body
    );
    // A workspace someone else owns, where ada is only a member, does not count.
    let ben = w.person("ben").await;
    w.plant(ben.org, ada.id, "member").await;
    w.as_("ben")
        .post("/v1/orgs", json!({ "name": "Ben's" }))
        .await
        .expect(StatusCode::CREATED);
}

#[tokio::test]
async fn without_a_cap_a_person_creates_workspaces_freely() {
    let w = World::start().await;
    w.person("ada").await;
    for name in ["One", "Two", "Three"] {
        w.as_("ada")
            .post("/v1/orgs", json!({ "name": name }))
            .await
            .expect(StatusCode::CREATED);
    }
}

#[tokio::test]
async fn a_shared_server_that_sends_email_mails_the_invite_link() {
    let outbox = Arc::new(Outbox::default());
    let mailer: Arc<dyn Mailer> = outbox.clone();
    let w = World::start_with(move |s| {
        s.with_mailer(mailer)
            .with_agent_oauth(AgentOAuth::new("https://console.example.test", None))
    })
    .await;
    w.person("ada").await;
    let res = w
        .as_("ada")
        .post(
            INVITES,
            json!({ "email": "ben@acme.test", "role": "member" }),
        )
        .await
        .expect(StatusCode::CREATED);
    assert_eq!(res.body["emailed"], json!(true));
    let sent = outbox.0.lock().unwrap().clone();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].to, "ben@acme.test");
    let token = res.body["token"].as_str().unwrap();
    assert!(
        sent[0]
            .text
            .contains(&format!("https://console.example.test/#/invite/{token}"))
    );
}

#[tokio::test]
async fn a_workspace_makes_at_most_a_hundred_invites_a_day() {
    let w = World::start().await;
    let ada = w.person("ada").await;
    // 99 invites made today, all revoked (so no seat is held).
    w.exec(
        "INSERT INTO invites (org_id, email, role, token_hash, invited_by, expires_at, revoked_at) \
         SELECT $1, 'x' || n || '@acme.test', 'member', sha256(('t' || n)::bytea), $2, now() + interval '7 days', now() \
         FROM generate_series(1, 99) n",
        &[ada.org, ada.id],
    )
    .await;
    // Five at once with room for one: exactly one gets through.
    let calls = (0..5).map(|i| {
        w.as_("ada").post(
            INVITES,
            json!({ "email": format!("c{i}@acme.test"), "role": "member" }),
        )
    });
    let statuses: Vec<StatusCode> = futures_util::future::join_all(calls)
        .await
        .into_iter()
        .map(|r| r.status)
        .collect();
    let created = statuses
        .iter()
        .filter(|s| **s == StatusCode::CREATED)
        .count();
    let refused = statuses
        .iter()
        .filter(|s| **s == StatusCode::TOO_MANY_REQUESTS)
        .count();
    assert_eq!((created, refused), (1, 4), "{statuses:?}");
    let refused = w
        .as_("ada")
        .post(
            INVITES,
            json!({ "email": "ben@acme.test", "role": "member" }),
        )
        .await
        .expect(StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        refused.body["type"],
        "urn:locksmith:problem:too-many-requests"
    );
    // Yesterday's do not count (the one made above is moved back too).
    w.exec(
        "UPDATE invites SET created_at = now() - interval '2 days' WHERE org_id = $1",
        &[ada.org],
    )
    .await;
    w.as_("ada")
        .post(
            INVITES,
            json!({ "email": "ben@acme.test", "role": "member" }),
        )
        .await
        .expect(StatusCode::CREATED);
}

async fn limits_of(w: &World, org: uuid::Uuid) -> serde_json::Value {
    w.as_("ada")
        .org(org)
        .get("/v1/entitlements")
        .await
        .expect(StatusCode::OK)
        .body["limits"]
        .clone()
}

#[tokio::test]
async fn seats_are_the_user_limit_up_to_the_plans_and_a_contract_sets_its_own_limits() {
    let w = World::start().await;
    let ada = w.person("ada").await;
    w.exec(
        r#"UPDATE plans SET limits = '{"users": 10, "relayed_requests_per_month": 250000}' WHERE id = 'team'"#,
        &[],
    )
    .await;

    // Team with 5 seats: 5 users. Bought past the plan's 10: still 10.
    w.exec(
        "INSERT INTO org_plans (org_id, plan_id, seats) VALUES ($1, 'team', 5)",
        &[ada.org],
    )
    .await;
    assert_eq!(limits_of(&w, ada.org).await["users"], json!(5));
    w.exec(
        "UPDATE org_plans SET seats = 15 WHERE org_id = $1",
        &[ada.org],
    )
    .await;
    assert_eq!(limits_of(&w, ada.org).await["users"], json!(10));

    // An Enterprise contract: its seats and its own relayed quota; what it leaves out keeps the plan's.
    w.exec(
        r#"UPDATE org_plans SET plan_id = 'enterprise', seats = 200,
             limits = '{"relayed_requests_per_month": 5000000, "projects": null}' WHERE org_id = $1"#,
        &[ada.org],
    )
    .await;
    let limits = limits_of(&w, ada.org).await;
    assert_eq!(limits["users"], json!(200));
    assert_eq!(limits["relayed_requests_per_month"], json!(5_000_000));
    assert_eq!(limits["projects"], json!(null));
}
