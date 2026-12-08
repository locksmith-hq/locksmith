//! Self-hosted installs with one workspace (self-host-docker.md S5): the one-time setup link makes the first owner
//! and the workspace, sign-up is invite-only after that, and no other org can be created. Needs a Docker daemon
//! (throwaway `postgres:18`).

mod common;

use std::sync::Arc;

use axum::http::StatusCode;
use common::people::World;
use ls_control_plane::db::sql::Row as _;
use ls_control_plane::install::SingleWorkspace;
use serde_json::{Value, json};

const SETUP: &str = "/v1/setup";

/// A single-workspace install and its setup token's text, as the startup log prints it.
async fn install() -> (World, String) {
    let single = Arc::new(SingleWorkspace::new("Acme vault".into()));
    let token = single.open_setup().unwrap();
    let text = serde_json::to_value(&token)
        .unwrap()
        .as_str()
        .unwrap()
        .to_owned();
    let world = World::start_with(move |s| s.with_single_workspace(single)).await;
    (world, text)
}

async fn orgs(w: &World, who: &str) -> Vec<Value> {
    let r = w.as_(who).get("/v1/orgs").await.expect(StatusCode::OK);
    r.body["items"].as_array().unwrap().clone()
}

fn workspace_of(items: &[Value]) -> &Value {
    items
        .iter()
        .find(|o| o["personal"] == json!(false))
        .expect("the workspace is listed")
}

#[tokio::test]
async fn install_nobody_gets_in_before_the_setup_link_and_the_link_works_once() {
    let (w, token) = install().await;

    let early = w
        .as_("ada")
        .get("/v1/orgs")
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(
        early.body["type"],
        json!("urn:locksmith:problem:not-invited")
    );
    let users: i64 = w
        .row("SELECT count(*) AS n FROM users WHERE subject = $1", "ada")
        .await
        .get("n");
    assert_eq!(users, 0, "a refusal writes nothing");

    let wrong = "A".repeat(43);
    w.as_("ada")
        .post(SETUP, json!({ "token": wrong }))
        .await
        .expect(StatusCode::NOT_FOUND);
    w.anonymous()
        .post(SETUP, json!({ "token": token }))
        .await
        .expect(StatusCode::UNAUTHORIZED);

    let done = w
        .as_("ada")
        .post(SETUP, json!({ "token": token }))
        .await
        .expect(StatusCode::OK);
    let items = orgs(&w, "ada").await;
    let workspace = workspace_of(&items);
    assert_eq!(workspace["id"], done.body["org_id"]);
    assert_eq!(workspace["name"], json!("Acme vault"));
    assert_eq!(workspace["role"], json!("owner"));

    w.as_("bob")
        .post(SETUP, json!({ "token": token }))
        .await
        .expect(StatusCode::NOT_FOUND);
    w.as_("ada")
        .post(SETUP, json!({ "token": token }))
        .await
        .expect(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn install_only_invited_people_get_in_and_their_first_sign_in_joins_the_workspace() {
    let (w, token) = install().await;
    let done = w
        .as_("ada")
        .post(SETUP, json!({ "token": token }))
        .await
        .expect(StatusCode::OK);
    let workspace = w.internal_id(done.body["org_id"].as_str().unwrap()).await;

    w.as_("bob")
        .get("/v1/orgs")
        .await
        .expect(StatusCode::FORBIDDEN);

    let invite = w
        .as_("ada")
        .org(workspace)
        .post(
            "/v1/orgs/current/invites",
            json!({ "email": "bob@acme.test", "role": "member" }),
        )
        .await
        .expect(StatusCode::CREATED);
    let link = invite.body["token"].as_str().unwrap().to_owned();

    // Bob opens the console without the link: his first sign-in accepts the invite.
    let items = orgs(&w, "bob").await;
    let joined = workspace_of(&items);
    assert_eq!(joined["id"], done.body["org_id"]);
    assert_eq!(joined["role"], json!("member"));

    // Then the console sends the link's token too: the same answer, nothing new.
    let again = w
        .as_("bob")
        .post("/v1/invites/accept", json!({ "token": link }))
        .await
        .expect(StatusCode::OK);
    assert_eq!(
        again.body,
        json!({ "org_id": done.body["org_id"], "role": "member" })
    );
    // Nobody else can replay it.
    w.as_("ada")
        .post("/v1/invites/accept", json!({ "token": link }))
        .await
        .expect(StatusCode::NOT_FOUND);

    let ledger = w.ledger(workspace).await;
    assert!(
        ledger.iter().any(|e| e.0 == "invite.accepted"),
        "{ledger:?}"
    );
}

#[tokio::test]
async fn install_has_one_workspace() {
    let (w, token) = install().await;
    w.as_("ada")
        .post(SETUP, json!({ "token": token }))
        .await
        .expect(StatusCode::OK);
    w.as_("ada")
        .post("/v1/orgs", json!({ "name": "Another" }))
        .await
        .expect(StatusCode::CONFLICT);
}

#[tokio::test]
async fn install_a_shared_install_has_no_setup_and_open_sign_up() {
    let w = World::start().await;
    w.as_("ada")
        .post(SETUP, json!({ "token": "A".repeat(43) }))
        .await
        .expect(StatusCode::NOT_FOUND);
    w.as_("bob").get("/v1/orgs").await.expect(StatusCode::OK);
}

#[tokio::test]
async fn install_links_prove_the_email_when_the_issuer_did_not() {
    // Subjects starting with `x` have an email the issuer did not verify (no mail server).
    let (w, token) = install().await;
    let done = w
        .as_("xada")
        .post(SETUP, json!({ "token": token }))
        .await
        .expect(StatusCode::OK);
    let workspace = w.internal_id(done.body["org_id"].as_str().unwrap()).await;
    assert_eq!(
        workspace_of(&orgs(&w, "xada").await)["role"],
        json!("owner")
    );

    let invite = w
        .as_("xada")
        .org(workspace)
        .post(
            "/v1/orgs/current/invites",
            json!({ "email": "xbob@acme.test", "role": "admin" }),
        )
        .await
        .expect(StatusCode::CREATED);
    let link = invite.body["token"].as_str().unwrap().to_owned();

    // Without the link an unverified address proves nothing.
    w.as_("xbob")
        .get("/v1/orgs")
        .await
        .expect(StatusCode::FORBIDDEN);
    // Someone else's link does not work for another address.
    w.as_("xcarol")
        .post("/v1/invites/accept", json!({ "token": link }))
        .await
        .expect(StatusCode::NOT_FOUND);
    // With it, bob gets in and joins as invited, then keeps signing in.
    let joined = w
        .as_("xbob")
        .post("/v1/invites/accept", json!({ "token": link }))
        .await
        .expect(StatusCode::OK);
    assert_eq!(
        joined.body,
        json!({ "org_id": done.body["org_id"], "role": "admin" })
    );
    assert_eq!(
        workspace_of(&orgs(&w, "xbob").await)["role"],
        json!("admin")
    );
    // The link is spent.
    w.as_("xcarol")
        .post("/v1/invites/accept", json!({ "token": link }))
        .await
        .expect(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn install_a_shared_install_still_needs_a_verified_email() {
    let w = World::start().await;
    w.as_("xdan")
        .get("/v1/orgs")
        .await
        .expect(StatusCode::FORBIDDEN);
}
