//! The signed-in user's own profile (`/v1/me`) and a project's picture, against a real Postgres
//! as the app role: email is read-only, the display name and picture change only the caller's
//! own row, and other members see them in the member list.

mod common;

use axum::http::StatusCode;
use common::people::World;
use serde_json::json;

const PNG: &str = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAE=";
const JPEG: &str = "data:image/jpeg;base64,/9j/4AAQ";

#[tokio::test]
async fn me_shows_the_profile_and_how_the_user_signed_in() {
    let w = World::start().await;
    let alice = w.person("alice").await;
    let me = w
        .as_("alice")
        .get("/v1/me")
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(me["user_id"], json!(w.user_public(alice.id).await));
    assert_eq!(me["email"], json!("alice@acme.test"));
    assert_eq!(me["email_verified"], json!(true));
    assert_eq!(me["display_name"], json!(null));
    assert_eq!(me["avatar"], json!(null));
    // The test issuer brokers nothing: the issuer's own email and password.
    assert_eq!(
        me["login"],
        json!({ "kind": "password", "name": "Email and password" })
    );
    // The dev header names nobody.
    w.anonymous()
        .dev(alice.org)
        .get("/v1/me")
        .await
        .expect(StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_email_cannot_be_changed() {
    let w = World::start().await;
    w.person("alice").await;
    for body in [
        json!({ "email": "mallory@evil.test" }),
        json!({ "email": null }),
        json!({ "display_name": "Alice", "email": "alice@else.test" }),
    ] {
        let r = w
            .as_("alice")
            .patch("/v1/me", body)
            .await
            .expect(StatusCode::FORBIDDEN);
        assert!(r.body["detail"].as_str().unwrap().contains("email"));
    }
    let me = w
        .as_("alice")
        .get("/v1/me")
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(me["email"], json!("alice@acme.test"));
    assert_eq!(me["display_name"], json!(null), "nothing half-saved");
}

#[tokio::test]
async fn the_display_name_and_picture_change_only_the_callers_row() {
    let w = World::start().await;
    let alice = w.person("alice").await;
    let bob = w.person("bob").await;
    w.plant(alice.org, bob.id, "member").await;

    let me = w
        .as_("alice")
        .patch("/v1/me", json!({ "display_name": "  Alice Liddell " }))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(me["display_name"], json!("Alice Liddell"));
    for bad in [
        json!(""),
        json!("   "),
        json!("a".repeat(101)),
        json!("a\u{7}b"),
    ] {
        w.as_("alice")
            .patch("/v1/me", json!({ "display_name": bad }))
            .await
            .expect(StatusCode::BAD_REQUEST);
    }
    let me = w
        .as_("alice")
        .put("/v1/me/avatar", json!({ "avatar": PNG }))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(me["avatar"], json!(PNG));
    for bad in [
        "data:image/svg+xml;base64,PHN2Zy8+",
        "data:image/png;base64,PGh0bWw+PHNjcmlwdD4=",
        "https://example.com/a.png",
    ] {
        w.as_("alice")
            .put("/v1/me/avatar", json!({ "avatar": bad }))
            .await
            .expect(StatusCode::BAD_REQUEST);
    }

    // Bob, a member of alice's org, sees her name and picture in the member list.
    let list = w
        .as_("bob")
        .org(alice.org)
        .get("/v1/orgs/current/members")
        .await
        .expect(StatusCode::OK)
        .body;
    let alice_public = w.user_public(alice.id).await;
    let row = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["user_id"] == json!(alice_public))
        .unwrap()
        .clone();
    assert_eq!(row["display_name"], json!("Alice Liddell"));
    assert_eq!(row["avatar"], json!(PNG));

    // Bob's own row is untouched.
    let bobs = w.as_("bob").get("/v1/me").await.expect(StatusCode::OK).body;
    assert_eq!(bobs["display_name"], json!(null));
    assert_eq!(bobs["avatar"], json!(null));

    // Removing the picture and the name clears them.
    let me = w
        .as_("alice")
        .delete("/v1/me/avatar")
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(me["avatar"], json!(null));
    let me = w
        .as_("alice")
        .patch("/v1/me", json!({ "display_name": null }))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(me["display_name"], json!(null));
}

#[tokio::test]
async fn a_project_admin_sets_the_projects_picture() {
    let w = World::start().await;
    let alice = w.person("alice").await;
    let project = w
        .as_("alice")
        .post("/v1/projects", json!({ "name": "web" }))
        .await
        .expect(StatusCode::CREATED)
        .body;
    assert_eq!(project["avatar"], json!(null));
    let uri = format!("/v1/projects/{}/avatar", project["id"].as_str().unwrap());
    let set = w
        .as_("alice")
        .put(&uri, json!({ "avatar": JPEG }))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(set["avatar"], json!(JPEG));
    let list = w
        .as_("alice")
        .get("/v1/projects")
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(list["items"][0]["avatar"], json!(JPEG));
    w.as_("alice")
        .put(
            &uri,
            json!({ "avatar": "data:image/svg+xml;base64,PHN2Zy8+" }),
        )
        .await
        .expect(StatusCode::BAD_REQUEST);
    // The field must be sent; null removes the picture.
    w.as_("alice")
        .put(&uri, json!({}))
        .await
        .expect(StatusCode::BAD_REQUEST);
    let cleared = w
        .as_("alice")
        .put(&uri, json!({ "avatar": null }))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(cleared["avatar"], json!(null));
    // Someone outside the org cannot see the project to change it.
    w.person("mallory").await;
    let r = w
        .as_("mallory")
        .org(alice.org)
        .put(&uri, json!({ "avatar": PNG }))
        .await;
    assert!(
        r.status == StatusCode::FORBIDDEN || r.status == StatusCode::NOT_FOUND,
        "{}",
        r.status
    );
}

#[tokio::test]
async fn the_browsers_time_zone_is_saved_checked_and_cleared() {
    let w = World::start().await;
    w.person("alice").await;

    let me = w
        .as_("alice")
        .get("/v1/me")
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(me["time_zone"], json!(null));
    let me = w
        .as_("alice")
        .patch("/v1/me", json!({ "time_zone": "Asia/Jerusalem" }))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(me["time_zone"], json!("Asia/Jerusalem"));
    assert_eq!(me["display_name"], json!(null), "the name is left alone");
    for bad in [json!("Mars/Olympus"), json!(""), json!("a b"), json!(3)] {
        w.as_("alice")
            .patch("/v1/me", json!({ "time_zone": bad }))
            .await
            .expect(StatusCode::BAD_REQUEST);
    }
    let me = w
        .as_("alice")
        .patch("/v1/me", json!({ "display_name": "Alice" }))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(
        me["time_zone"],
        json!("Asia/Jerusalem"),
        "the zone is left alone"
    );
    let me = w
        .as_("alice")
        .patch("/v1/me", json!({ "time_zone": null }))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(me["time_zone"], json!(null));
}

#[tokio::test]
async fn terms_acceptance_is_recorded_with_its_version_and_time() {
    let w = World::start_with(|s| {
        s.with_terms(ls_control_plane::terms::Terms {
            version: "2027-02-01".into(),
            url: "https://www.withlocksmith.com/terms/".into(),
        })
    })
    .await;
    w.person("alice").await;
    let me = w
        .as_("alice")
        .get("/v1/me")
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(
        me["terms"],
        json!({
            "version": "2027-02-01",
            "url": "https://www.withlocksmith.com/terms/",
            "accepted": false,
            "accepted_version": null,
            "accepted_at": null,
        })
    );
    // An older or made-up version is not the one on show: nothing is recorded.
    w.as_("alice")
        .post("/v1/me/terms", json!({ "version": "2026-01-01" }))
        .await
        .expect(StatusCode::CONFLICT);
    let me = w
        .as_("alice")
        .post("/v1/me/terms", json!({ "version": "2027-02-01" }))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(me["terms"]["accepted"], json!(true));
    assert_eq!(me["terms"]["accepted_version"], json!("2027-02-01"));
    assert!(me["terms"]["accepted_at"].is_string());
    // Bob has his own row.
    w.person("bob").await;
    let bob = w.as_("bob").get("/v1/me").await.expect(StatusCode::OK).body;
    assert_eq!(bob["terms"]["accepted"], json!(false));
}

#[tokio::test]
async fn an_install_without_terms_asks_nothing() {
    let w = World::start().await;
    w.person("alice").await;
    let me = w
        .as_("alice")
        .get("/v1/me")
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(me["terms"], json!(null));
    w.as_("alice")
        .post("/v1/me/terms", json!({ "version": "1" }))
        .await
        .expect(StatusCode::NOT_FOUND);
}
