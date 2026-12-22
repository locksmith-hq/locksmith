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
    items.first().expect("the workspace is listed")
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

/// An install with Ada as owner and Mia as a member of its workspace.
async fn with_member() -> (World, uuid::Uuid, String) {
    let (w, token) = install().await;
    let done = w
        .as_("ada")
        .post(SETUP, json!({ "token": token }))
        .await
        .expect(StatusCode::OK);
    let public = done.body["org_id"].as_str().unwrap().to_owned();
    let workspace = w.internal_id(&public).await;
    w.as_("ada")
        .org(workspace)
        .post(
            "/v1/orgs/current/invites",
            json!({ "email": "mia@acme.test", "role": "member" }),
        )
        .await
        .expect(StatusCode::CREATED);
    w.as_("mia").get("/v1/orgs").await.expect(StatusCode::OK);
    (w, workspace, public)
}

#[tokio::test]
async fn install_the_workspace_cannot_be_deleted() {
    let (w, workspace, public) = with_member().await;
    let refused = w
        .as_("ada")
        .org(workspace)
        .delete(&format!("/v1/orgs/{public}"))
        .await
        .expect(StatusCode::CONFLICT);
    assert!(
        refused.body["detail"]
            .as_str()
            .unwrap()
            .contains("cannot be deleted"),
        "{}",
        refused.body
    );
    // Still the install's workspace, and still served.
    w.as_("mia")
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
}

#[tokio::test]
async fn install_every_request_acts_in_the_workspace_never_another_org() {
    let (w, workspace, public) = with_member().await;

    // Without the header Mia acts in the workspace, as the member she is.
    let current = w
        .as_("mia")
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
    assert_eq!(current.body["id"], json!(public));
    let items = orgs(&w, "mia").await;
    assert_eq!(items.len(), 1, "only the workspace is listed: {items:?}");
    assert_eq!(items[0]["role"], json!("member"));

    // Naming another org Mia owns, which the install does not serve, is the same as naming an org that does not exist.
    let mia = other_org(&w, "mia").await;
    assert_ne!(mia, workspace);
    w.as_("mia")
        .org(mia)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::NOT_FOUND);
    w.as_("mia")
        .org(mia)
        .post("/v1/projects", json!({ "name": "hidden" }))
        .await
        .expect(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn install_a_member_cannot_invite_anyone_with_or_without_the_header() {
    let (w, workspace, _) = with_member().await;
    let mia = other_org(&w, "mia").await;
    let outsider = json!({ "email": "outsider@evil.test", "role": "owner" });

    // The trial's path: no header, so it used to land in another org she owns.
    w.as_("mia")
        .post("/v1/orgs/current/invites", outsider.clone())
        .await
        .expect(StatusCode::FORBIDDEN);
    w.as_("mia")
        .org(workspace)
        .post("/v1/orgs/current/invites", outsider.clone())
        .await
        .expect(StatusCode::FORBIDDEN);
    w.as_("mia")
        .org(mia)
        .post("/v1/orgs/current/invites", outsider)
        .await
        .expect(StatusCode::NOT_FOUND);
    let invites: i64 = w
        .row(
            "SELECT count(*) AS n FROM invites WHERE email = $1",
            "outsider@evil.test",
        )
        .await
        .get("n");
    assert_eq!(invites, 0);
    w.as_("outsider")
        .get("/v1/orgs")
        .await
        .expect(StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn install_an_invite_to_another_org_admits_nobody() {
    let (w, _, _) = with_member().await;
    other_org(&w, "mia").await;
    // An invite made into another org of Mia's (an older release let a member do it).
    let link = "L".repeat(43);
    w.row(
        "INSERT INTO invites (org_id, email, role, token_hash, invited_by, expires_at) \
         SELECT m.org_id, 'outsider@acme.test', 'owner', sha256(convert_to($1, 'UTF8')), u.id, \
                now() + interval '1 day' \
         FROM users u JOIN memberships m ON m.user_id = u.id JOIN orgs o ON o.id = m.org_id \
         WHERE u.subject = 'mia' AND NOT o.is_install_workspace RETURNING id",
        &link,
    )
    .await;

    // The outsider follows the link: refused, and no user is left behind.
    w.as_("outsider")
        .post("/v1/invites/accept", json!({ "token": link }))
        .await
        .expect(StatusCode::NOT_FOUND);
    w.as_("outsider")
        .get("/v1/orgs")
        .await
        .expect(StatusCode::FORBIDDEN);
    let users: i64 = w
        .row(
            "SELECT count(*) AS n FROM users WHERE subject = $1",
            "outsider",
        )
        .await
        .get("n");
    assert_eq!(users, 0);
}

#[tokio::test]
async fn install_someone_let_in_through_another_org_is_refused_everywhere() {
    let (w, _, _) = with_member().await;
    other_org(&w, "mia").await;
    // Carol got a user and a membership in another org of Mia's through an older release's hole.
    w.as_("ada").get("/v1/orgs").await.expect(StatusCode::OK);
    w.exec(
        "WITH c AS (INSERT INTO users (issuer, subject, email, email_verified, last_org_id) \
                    SELECT u.issuer, 'carol', 'carol@acme.test', true, o.id \
                    FROM users u JOIN memberships m ON m.user_id = u.id JOIN orgs o ON o.id = m.org_id \
                    WHERE u.subject = 'mia' AND NOT o.is_install_workspace RETURNING id, last_org_id) \
         INSERT INTO memberships (org_id, user_id, role) SELECT last_org_id, id, 'member' FROM c",
        &[],
    )
    .await;
    w.as_("carol")
        .get("/v1/orgs")
        .await
        .expect(StatusCode::FORBIDDEN);
    w.as_("carol")
        .get("/v1/projects")
        .await
        .expect(StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn install_an_invite_link_shows_its_address_workspace_and_role_until_it_is_used() {
    let (w, token) = install().await;
    let done = w
        .as_("ada")
        .post(SETUP, json!({ "token": token }))
        .await
        .expect(StatusCode::OK);
    let workspace = w.internal_id(done.body["org_id"].as_str().unwrap()).await;
    let invite = w
        .as_("ada")
        .org(workspace)
        .post(
            "/v1/orgs/current/invites",
            json!({ "email": "Bob@Acme.test", "role": "member" }),
        )
        .await
        .expect(StatusCode::CREATED);
    let link = invite.body["token"].as_str().unwrap().to_owned();

    // No sign-in needed: the sign-in page asks before anyone has an account.
    let seen = w
        .anonymous()
        .post("/v1/invites/preview", json!({ "token": link }))
        .await
        .expect(StatusCode::OK);
    assert_eq!(
        seen.body,
        json!({ "email": "bob@acme.test", "workspace": "Acme vault", "role": "member" })
    );
    for wrong in ["A".repeat(43), "short".into()] {
        w.anonymous()
            .post("/v1/invites/preview", json!({ "token": wrong }))
            .await
            .expect(StatusCode::NOT_FOUND);
    }

    // Once used, the link shows nothing.
    w.as_("bob")
        .post("/v1/invites/accept", json!({ "token": link }))
        .await
        .expect(StatusCode::OK);
    w.anonymous()
        .post("/v1/invites/preview", json!({ "token": link }))
        .await
        .expect(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn install_owners_and_admins_see_a_newer_release_members_do_not() {
    use ls_control_plane::update_check::UpdateCheck;
    let check = UpdateCheck::new("0.1.0").unwrap();
    let list = json!([
        { "tag_name": "v0.3.0-beta.1", "draft": false, "prerelease": true },
        { "tag_name": "v0.2.0", "draft": false, "prerelease": true },
    ]);
    check
        .record(
            &serde_json::to_vec(&list).unwrap(),
            time::OffsetDateTime::UNIX_EPOCH,
        )
        .unwrap();
    let single = Arc::new(SingleWorkspace::new("Acme vault".into()));
    let token = serde_json::to_value(single.open_setup().unwrap()).unwrap();
    let w =
        World::start_with(move |s| s.with_single_workspace(single).with_update_check(check)).await;
    w.as_("ada")
        .post(SETUP, json!({ "token": token }))
        .await
        .expect(StatusCode::OK);

    let seen = w
        .as_("ada")
        .get("/v1/install/update")
        .await
        .expect(StatusCode::OK);
    assert_eq!(seen.body["current"], json!("0.1.0"));
    assert_eq!(seen.body["checking"], json!(true));
    assert_eq!(seen.body["latest"], json!("0.3.0-beta.1"));
    assert_eq!(
        seen.body["url"],
        json!("https://github.com/locksmith-hq/locksmith/releases/tag/v0.3.0-beta.1")
    );
    assert_eq!(seen.body["checked_at"], json!("1970-01-01T00:00:00Z"));
    assert_eq!(seen.body["failed_at"], json!(null));

    w.as_("ada")
        .post(
            "/v1/orgs/current/invites",
            json!({ "email": "mia@acme.test", "role": "member" }),
        )
        .await
        .expect(StatusCode::CREATED);
    w.as_("mia")
        .get("/v1/install/update")
        .await
        .expect(StatusCode::FORBIDDEN);
    w.anonymous()
        .get("/v1/install/update")
        .await
        .expect(StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn install_a_shared_install_does_not_check_for_updates() {
    let w = World::start().await;
    let seen = w
        .as_("ada")
        .get("/v1/install/update")
        .await
        .expect(StatusCode::OK);
    assert_eq!(seen.body["checking"], json!(false));
    assert_eq!(seen.body["latest"], json!(null));
    assert_eq!(seen.body["current"], json!(env!("CARGO_PKG_VERSION")));
    assert_eq!(seen.body["failed_at"], json!(null));
}

#[tokio::test]
async fn install_says_when_the_release_list_could_not_be_read() {
    use ls_control_plane::update_check::UpdateCheck;
    // An install with no way out to GitHub: the check is on, nothing was read, and the console learns that it failed
    // instead of waiting for an answer forever.
    let check = UpdateCheck::new("0.1.0").unwrap();
    check.failed(time::OffsetDateTime::UNIX_EPOCH);
    let single = Arc::new(SingleWorkspace::new("Acme vault".into()));
    let token = serde_json::to_value(single.open_setup().unwrap()).unwrap();
    let w =
        World::start_with(move |s| s.with_single_workspace(single).with_update_check(check)).await;
    w.as_("ada")
        .post(SETUP, json!({ "token": token }))
        .await
        .expect(StatusCode::OK);
    let seen = w
        .as_("ada")
        .get("/v1/install/update")
        .await
        .expect(StatusCode::OK);
    assert_eq!(seen.body["checking"], json!(true));
    assert_eq!(seen.body["latest"], json!(null));
    assert_eq!(seen.body["checked_at"], json!(null));
    assert_eq!(seen.body["failed_at"], json!("1970-01-01T00:00:00Z"));
}

/// Another org `subject` owns, which the install does not serve (an older release could leave one).
async fn other_org(w: &World, subject: &str) -> uuid::Uuid {
    let org: uuid::Uuid = w
        .row(
            "WITH o AS (INSERT INTO orgs (name) VALUES ('Other') RETURNING id), \
                  m AS (INSERT INTO memberships (org_id, user_id, role) \
                        SELECT o.id, u.id, 'owner' FROM o, users u WHERE u.subject = $1 RETURNING org_id) \
             SELECT org_id FROM m",
            subject,
        )
        .await
        .get("org_id");
    org
}
