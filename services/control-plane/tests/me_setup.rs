//! Locksmith Setup progress (`/v1/me/setup`), against a real Postgres as the app role: one row
//! per user, workspace and track, the track picked from the caller's role, ids only ever added,
//! and nobody reads another user's progress.

mod common;

use axum::http::StatusCode;
use common::people::World;
use serde_json::json;

#[tokio::test]
async fn progress_starts_empty_and_is_saved() {
    let w = World::start().await;
    w.person("alice").await;
    let fresh = w
        .as_("alice")
        .get("/v1/me/setup")
        .await
        .expect(StatusCode::OK)
        .body;
    // The workspace sign-up made is owned like any other: the owner's track (decision WA-2).
    assert_eq!(fresh["track"], json!("workspace"));
    assert_eq!(fresh["panel"], json!("open"));
    assert_eq!(fresh["chapter"], json!(0));
    assert_eq!(fresh["celebrated"], json!([]));
    assert_eq!(fresh["tours"], json!([]));
    assert_eq!(fresh["audit_opened_at"], json!(null));

    let saved = w
        .as_("alice")
        .patch(
            "/v1/me/setup",
            json!({ "panel": "folded", "chapter": 1, "celebrated": ["project"], "audit_opened": true }),
        )
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(saved["panel"], json!("folded"));
    assert_eq!(saved["chapter"], json!(1));
    assert_eq!(saved["celebrated"], json!(["project"]));
    let opened = saved["audit_opened_at"].clone();
    assert!(opened.is_string());

    // Ids are added once and never removed; the first audit visit is kept.
    let again = w
        .as_("alice")
        .patch(
            "/v1/me/setup",
            json!({ "celebrated": ["project", "secret"], "tours": ["call"], "audit_opened": true }),
        )
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(again["celebrated"], json!(["project", "secret"]));
    assert_eq!(again["tours"], json!(["call"]));
    assert_eq!(again["audit_opened_at"], opened);
    assert_eq!(again["panel"], json!("folded"));

    let read = w
        .as_("alice")
        .get("/v1/me/setup")
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(read, again);
}

#[tokio::test]
async fn the_track_follows_the_role_in_the_workspace() {
    let w = World::start().await;
    let alice = w.person("alice").await;
    let bob = w.person("bob").await;
    w.plant(bob.org, alice.id, "admin").await;

    let admin = w
        .as_("alice")
        .org(bob.org)
        .patch("/v1/me/setup", json!({ "chapter": 2 }))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(admin["track"], json!("workspace"));
    assert_eq!(admin["chapter"], json!(2));

    // A role change swaps the track on the next load; the old track's row stays.
    w.plant(bob.org, alice.id, "member").await;
    let member = w
        .as_("alice")
        .org(bob.org)
        .get("/v1/me/setup")
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(member["track"], json!("member"));
    assert_eq!(member["chapter"], json!(0));
    assert_eq!(
        w.count("setup_progress", bob.org, "track = 'workspace'")
            .await,
        1
    );

    // Alice's own workspace keeps its own progress.
    let personal = w
        .as_("alice")
        .org(alice.org)
        .get("/v1/me/setup")
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(personal["track"], json!("workspace"));
    assert_eq!(personal["chapter"], json!(0));
}

#[tokio::test]
async fn bad_input_is_refused() {
    let w = World::start().await;
    let alice = w.person("alice").await;
    for body in [
        json!({ "chapter": 16 }),
        json!({ "chapter": -1 }),
        json!({ "celebrated": ["Bad"] }),
        json!({ "tours": ["a b"] }),
        json!({ "track": "workspace" }),
        json!({ "panel": "hidden" }),
    ] {
        w.as_("alice")
            .patch("/v1/me/setup", body.clone())
            .await
            .expect(StatusCode::BAD_REQUEST);
    }
    assert_eq!(w.count("setup_progress", alice.org, "true").await, 0);
    // The dev header names nobody.
    w.anonymous()
        .dev(alice.org)
        .get("/v1/me/setup")
        .await
        .expect(StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn nobody_reads_another_users_progress() {
    let w = World::start().await;
    let alice = w.person("alice").await;
    let bob = w.person("bob").await;
    w.plant(alice.org, bob.id, "admin").await;
    w.as_("alice")
        .patch(
            "/v1/me/setup",
            json!({ "chapter": 3, "celebrated": ["project"] }),
        )
        .await
        .expect(StatusCode::OK);
    let theirs = w
        .as_("bob")
        .org(alice.org)
        .get("/v1/me/setup")
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(theirs["chapter"], json!(0));
    assert_eq!(theirs["celebrated"], json!([]));
}

#[tokio::test]
async fn two_devices_saving_at_once_keep_both_ids() {
    let w = World::start().await;
    w.person("alice").await;
    for round in 0..5 {
        let (a, b) = (format!("a{round}"), format!("b{round}"));
        let (x, y) = tokio::join!(
            w.as_("alice")
                .patch("/v1/me/setup", json!({ "celebrated": [a.clone()] })),
            w.as_("alice").patch(
                "/v1/me/setup",
                json!({ "tours": [b.clone()], "celebrated": [b.clone()] })
            ),
        );
        x.expect(StatusCode::OK);
        y.expect(StatusCode::OK);
        let now = w
            .as_("alice")
            .get("/v1/me/setup")
            .await
            .expect(StatusCode::OK)
            .body;
        let celebrated = now["celebrated"].as_array().unwrap();
        assert!(celebrated.contains(&json!(a)) && celebrated.contains(&json!(b)));
    }
}
