//! Decision WA-2 (roadmap `docs/design/workspaces-and-accounts.md`): one kind of workspace. Sign-up makes the first
//! workspace, except for an address that already has an invite; a request that names no workspace acts in the one the
//! user last named; a user in none is told to create one. Through the API with signed tokens, as the app role against
//! a real Postgres (Docker).

mod common;

use axum::http::StatusCode;
use common::people::World;
use ls_control_plane::db::sql::Row as _;
use serde_json::json;
use uuid::Uuid;

const INVITES: &str = "/v1/orgs/current/invites";
const ACCEPT: &str = "/v1/invites/accept";

async fn last_org(w: &World, subject: &str) -> Option<Uuid> {
    w.row("SELECT last_org_id FROM users WHERE subject = $1", subject)
        .await
        .get("last_org_id")
}

#[tokio::test]
async fn sign_up_makes_a_first_workspace_named_for_the_user() {
    let w = World::start().await;
    let ada = w.person("ada").await;
    let r = w.as_("ada").get("/v1/orgs").await.expect(StatusCode::OK);
    let items = r.body["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["name"], json!("Ada's workspace"));
    assert_eq!(items[0]["role"], json!("owner"));
    assert!(
        items[0].get("personal").is_none(),
        "no workspace kind: {items:?}"
    );
    // It counts as one Ada created, toward the workspace limit.
    let created: Option<Uuid> = w
        .row(
            "SELECT created_by FROM orgs WHERE id = (SELECT last_org_id FROM users WHERE subject = $1)",
            "ada",
        )
        .await
        .get("created_by");
    assert_eq!(created, Some(ada.id));
    let me = w.as_("ada").get("/v1/me").await.expect(StatusCode::OK);
    assert_eq!(me.body["workspaces_created"], json!(1));
}

#[tokio::test]
async fn an_invited_address_gets_no_workspace_of_its_own_and_lands_in_the_inviting_one() {
    let w = World::start().await;
    let alice = w.person("alice").await;
    let r = w
        .as_("alice")
        .org(alice.org)
        .post(
            INVITES,
            json!({ "email": "bea@acme.test", "role": "member" }),
        )
        .await
        .expect(StatusCode::CREATED);
    let token = r.body["token"].as_str().unwrap().to_owned();

    // Bea signs up before she follows the link: no workspace is made for her, and she is told so.
    let none = w
        .as_("bea")
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::CONFLICT);
    assert_eq!(
        none.body["type"],
        json!("urn:locksmith:problem:no-workspace")
    );
    let listed = w.as_("bea").get("/v1/orgs").await.expect(StatusCode::OK);
    assert_eq!(listed.body["items"], json!([]));
    let orgs: i64 = w
        .row(
            "SELECT count(*) AS n FROM orgs WHERE name = $1",
            "Bea's workspace",
        )
        .await
        .get("n");
    assert_eq!(orgs, 0);

    // She accepts and lands in Alice's workspace with no header.
    w.as_("bea")
        .post(ACCEPT, json!({ "token": token }))
        .await
        .expect(StatusCode::OK);
    assert_eq!(last_org(&w, "bea").await, Some(alice.org));
    let current = w
        .as_("bea")
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
    let public = w.public_id("orgs", alice.org).await;
    assert_eq!(current.body["id"], json!(public));
    // The workspace she joined does not count toward what she created.
    let me = w.as_("bea").get("/v1/me").await.expect(StatusCode::OK);
    assert_eq!(me.body["workspaces_created"], json!(0));
}

#[tokio::test]
async fn a_request_with_no_header_acts_in_the_workspace_switched_to_and_falls_back_when_it_is_gone()
{
    let w = World::start().await;
    let alice = w.person("alice").await;
    let team = w
        .as_("alice")
        .post("/v1/orgs", json!({ "name": "Team" }))
        .await
        .expect(StatusCode::CREATED);
    let team_public = team.body["id"].as_str().unwrap().to_owned();
    let team_id = w.internal_id(&team_public).await;

    // Naming the team in a request does not move the default: an agent's calls that name none stay put.
    w.as_("alice")
        .org(team_id)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
    assert_eq!(last_org(&w, "alice").await, Some(alice.org));
    // Switching to it does.
    w.as_("alice")
        .put("/v1/me/workspace", json!({ "workspace": team_public }))
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(last_org(&w, "alice").await, Some(team_id));
    // Not to a workspace she is not in.
    let bob = w.person("bob").await;
    let bobs = w.public_id("orgs", bob.org).await;
    w.as_("alice")
        .put("/v1/me/workspace", json!({ "workspace": bobs }))
        .await
        .expect(StatusCode::NOT_FOUND);
    let current = w
        .as_("alice")
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
    assert_eq!(current.body["id"], json!(team_public));

    // Once the team is deleted, a request that names none acts in a workspace she is still in.
    w.as_("alice")
        .org(team_id)
        .delete(&format!("/v1/orgs/{team_public}"))
        .await
        .expect(StatusCode::NO_CONTENT);
    let current = w
        .as_("alice")
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
    assert_eq!(
        current.body["id"],
        json!(w.public_id("orgs", alice.org).await)
    );

    // With her first workspace gone too, she is in none.
    let first = w.public_id("orgs", alice.org).await;
    w.as_("alice")
        .org(alice.org)
        .delete(&format!("/v1/orgs/{first}"))
        .await
        .expect(StatusCode::NO_CONTENT);
    w.as_("alice")
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::CONFLICT);
    // She can create a new one.
    w.as_("alice")
        .post("/v1/orgs", json!({ "name": "Again" }))
        .await
        .expect(StatusCode::CREATED);
    w.as_("alice")
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
}
