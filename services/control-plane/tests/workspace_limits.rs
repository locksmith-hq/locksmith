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
    // The first workspace, made at sign-up, counts; one more is allowed.
    let me = w.as_("ada").get("/v1/me").await.expect(StatusCode::OK);
    assert_eq!(
        (
            &me.body["workspaces_created"],
            &me.body["max_created_workspaces"]
        ),
        (&json!(1), &json!(2))
    );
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
    let me = w.as_("ada").get("/v1/me").await.expect(StatusCode::OK);
    assert_eq!(me.body["workspaces_created"], json!(2));
    // A workspace someone else owns, where ada is only a member, does not count.
    let ben = w.person("ben").await;
    w.plant(ben.org, ada.id, "member").await;
    w.as_("ben")
        .post("/v1/orgs", json!({ "name": "Ben's" }))
        .await
        .expect(StatusCode::CREATED);
}

#[tokio::test]
async fn invites_never_count_even_once_the_invited_user_owns_the_workspace() {
    let w = World::start_with(|s| s.with_max_owned_workspaces(2)).await;
    let ada = w.person("ada").await;
    let ben = w.person("ben").await;
    let cy = w.person("cy").await;
    // Ben and Cy hand ada ownership of the workspaces they created: she still created only her first one.
    w.plant(ben.org, ada.id, "owner").await;
    w.plant(cy.org, ada.id, "owner").await;
    let me = w.as_("ada").get("/v1/me").await.expect(StatusCode::OK);
    assert_eq!(me.body["workspaces_created"], json!(1));
    w.as_("ada")
        .post("/v1/orgs", json!({ "name": "Acme" }))
        .await
        .expect(StatusCode::CREATED);
    // Ben created his first workspace and still owns it: it counts for him, not for ada.
    let me = w.as_("ben").get("/v1/me").await.expect(StatusCode::OK);
    assert_eq!(me.body["workspaces_created"], json!(1));
}

#[tokio::test]
async fn a_deleted_or_handed_over_workspace_frees_its_place() {
    let w = World::start_with(|s| s.with_max_owned_workspaces(2)).await;
    let ada = w.person("ada").await;
    let ben = w.person("ben").await;
    let made = w
        .as_("ada")
        .post("/v1/orgs", json!({ "name": "Acme" }))
        .await
        .expect(StatusCode::CREATED);
    let acme = w.pg.internal_id(made.body["id"].as_str().unwrap()).await;
    // Handed to ben, who becomes its owner, and ada leaves it: no longer one ada owns.
    w.plant(acme, ben.id, "owner").await;
    w.exec(
        "DELETE FROM memberships WHERE org_id = $1 AND user_id = $2",
        &[acme, ada.id],
    )
    .await;
    let me = w.as_("ada").get("/v1/me").await.expect(StatusCode::OK);
    assert_eq!(me.body["workspaces_created"], json!(1));
    let made = w
        .as_("ada")
        .post("/v1/orgs", json!({ "name": "Acme two" }))
        .await
        .expect(StatusCode::CREATED);
    let two = w.pg.internal_id(made.body["id"].as_str().unwrap()).await;
    // A deleted workspace frees its place too.
    w.exec("UPDATE orgs SET deleted_at = now() WHERE id = $1", &[two])
        .await;
    w.as_("ada")
        .post("/v1/orgs", json!({ "name": "Acme three" }))
        .await
        .expect(StatusCode::CREATED);
    // Who created a workspace never changes.
    let mut c = w.pg.admin().await;
    let changed = ls_control_plane::db::sql::query("UPDATE orgs SET created_by = $1 WHERE id = $2")
        .bind(ben.id)
        .bind(ada.org)
        .execute(&mut c)
        .await;
    assert!(changed.is_err(), "created_by changed");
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

#[tokio::test]
async fn a_plan_can_allow_fewer_invites_a_day_and_never_more_than_the_cap() {
    let w = World::start().await;
    w.person("ada").await;
    let invite = async |to: &str| {
        let body = json!({ "email": format!("{to}@acme.test"), "role": "member" });
        w.as_("ada").post(INVITES, body).await
    };
    w.exec(
        r#"UPDATE plans SET limits = '{"invites_per_day": 2}' WHERE id = 'free'"#,
        &[],
    )
    .await;
    invite("ben").await.expect(StatusCode::CREATED);
    invite("dora").await.expect(StatusCode::CREATED);
    let refused = invite("cleo").await.expect(StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        refused.body["detail"],
        "a workspace can send at most 2 invites a day; try again tomorrow"
    );
    w.exec(
        r#"UPDATE plans SET limits = '{"invites_per_day": 100000}' WHERE id = 'free'"#,
        &[],
    )
    .await;
    w.exec(
        "INSERT INTO invites (org_id, email, role, token_hash, invited_by, expires_at, revoked_at) \
         SELECT i.org_id, 'x' || n || '@acme.test', 'member', sha256(('t' || n)::bytea), i.invited_by, now(), now() \
         FROM invites i, generate_series(1, 99) n WHERE i.email = 'ben@acme.test'",
        &[],
    )
    .await;
    invite("cleo").await.expect(StatusCode::TOO_MANY_REQUESTS);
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
