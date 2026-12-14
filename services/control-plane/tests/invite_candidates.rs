//! Invite users by search (owner, 2026-12-13): an owner or admin finds, by name or email, the users they share another
//! workspace with and the addresses of this workspace's lapsed invites; never anyone else, never a member.

mod common;

use axum::http::StatusCode;
use common::people::World;
use serde_json::{Value, json};

const FIND: &str = "/v1/orgs/current/invite-candidates";

fn emails(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|c| c["email"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn an_owner_finds_only_the_users_they_share_a_workspace_with() {
    let w = World::start().await;
    let alice = w.person("alice").await;
    let bob = w.person("bob").await;
    let carol = w.person("carol").await;
    let dave = w.person("dave").await;
    let erin = w.person("erin").await;
    // Bob's workspace has alice, carol and erin; erin is also already in alice's. Dave shares nothing with alice.
    w.plant(bob.org, alice.id, "member").await;
    w.plant(bob.org, carol.id, "member").await;
    w.plant(bob.org, erin.id, "member").await;
    w.plant(alice.org, erin.id, "member").await;
    w.exec(
        "UPDATE users SET display_name = 'Carol Diaz' WHERE id = $1",
        &[carol.id],
    )
    .await;
    let _ = dave;

    let all = w.as_("alice").get(FIND).await.expect(StatusCode::OK);
    assert_eq!(emails(&all.body), ["bob@acme.test", "carol@acme.test"]);
    assert_eq!(all.body[1]["name"], "Carol Diaz");

    // By part of the name or the address, any case.
    let by_name = w
        .as_("alice")
        .get(&format!("{FIND}?q=DIAZ"))
        .await
        .expect(StatusCode::OK);
    assert_eq!(emails(&by_name.body), ["carol@acme.test"]);
    let by_email = w
        .as_("alice")
        .get(&format!("{FIND}?q=bob%40"))
        .await
        .expect(StatusCode::OK);
    assert_eq!(emails(&by_email.body), ["bob@acme.test"]);
    let nobody = w
        .as_("alice")
        .get(&format!("{FIND}?q=dave"))
        .await
        .expect(StatusCode::OK);
    assert_eq!(nobody.body, json!([]));

    // A workspace that was deleted shares nothing any more.
    w.exec(
        "UPDATE orgs SET deleted_at = now() WHERE id = $1",
        &[bob.org],
    )
    .await;
    let gone = w.as_("alice").get(FIND).await.expect(StatusCode::OK);
    assert_eq!(gone.body, json!([]));
}

#[tokio::test]
async fn an_expired_invite_is_found_and_an_open_or_revoked_one_is_not() {
    let w = World::start().await;
    let alice = w.person("alice").await;
    for email in ["frank@acme.test", "gina@acme.test", "hank@acme.test"] {
        w.as_("alice")
            .post(
                "/v1/orgs/current/invites",
                json!({ "email": email, "role": "member" }),
            )
            .await
            .expect(StatusCode::CREATED);
    }
    w.exec(
        "UPDATE invites SET expires_at = now() - interval '1 day' \
          WHERE org_id = $1 AND email = 'frank@acme.test'",
        &[alice.org],
    )
    .await;
    // An invite an owner revoked was cancelled on purpose: it is never suggested again.
    w.exec(
        "UPDATE invites SET revoked_at = now(), expires_at = now() - interval '1 day' \
          WHERE org_id = $1 AND email = 'hank@acme.test'",
        &[alice.org],
    )
    .await;
    let found = w.as_("alice").get(FIND).await.expect(StatusCode::OK);
    assert_eq!(emails(&found.body), ["frank@acme.test"]);

    // Invited again: the open invite stands, so the lapsed one is no longer suggested.
    w.as_("alice")
        .post(
            "/v1/orgs/current/invites",
            json!({ "email": "frank@acme.test", "role": "member" }),
        )
        .await
        .expect(StatusCode::CREATED);
    let found = w.as_("alice").get(FIND).await.expect(StatusCode::OK);
    assert_eq!(found.body, json!([]));
}

#[tokio::test]
async fn only_owners_and_admins_search() {
    let w = World::start().await;
    let alice = w.person("alice").await;
    let bob = w.person("bob").await;
    w.plant(alice.org, bob.id, "member").await;
    w.as_("bob")
        .org(alice.org)
        .get(FIND)
        .await
        .expect(StatusCode::FORBIDDEN);
    w.plant(alice.org, bob.id, "admin").await;
    w.as_("bob")
        .org(alice.org)
        .get(FIND)
        .await
        .expect(StatusCode::OK);
    let long = "a".repeat(101);
    w.as_("alice")
        .get(&format!("{FIND}?q={long}"))
        .await
        .expect(StatusCode::BAD_REQUEST);
}
