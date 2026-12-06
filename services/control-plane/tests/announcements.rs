//! Announcements (migration 0054) against a real Postgres as the app role: an operator writes
//! them through `ls_control_plane::announcements`, users read them by their workspace's plan
//! (`GET /v1/announcements`) and mark them seen (`POST /v1/announcements/seen`).

mod common;

use axum::http::StatusCode;
use common::people::World;
use ls_control_plane::announcements::{self, AnnouncementInput, OperatorAnnouncement};
use ls_control_plane::db::{Database, PoolSettings, sql};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

fn input(title: &str, plans: &[&str]) -> AnnouncementInput {
    AnnouncementInput {
        title: title.to_owned(),
        body: String::new(),
        link_url: None,
        link_label: None,
        plans: plans.iter().map(|p| (*p).to_owned()).collect(),
        publish_at: None,
        expires_at: None,
    }
}

fn app_db(w: &World) -> Database {
    w.pg.app_db(PoolSettings {
        max_connections: 2,
        ..PoolSettings::default()
    })
}

/// Writes one as the operator routes do: through the app role, with no org bound.
async fn create(db: &Database, a: AnnouncementInput) -> OperatorAnnouncement {
    let checked = a.check().expect("valid");
    db.without_org(move |c| Box::pin(async move { announcements::create(c, checked).await }))
        .await
        .expect("create")
}

fn titles(body: &Value) -> Vec<&str> {
    body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["title"].as_str().unwrap())
        .collect()
}

#[tokio::test]
async fn users_see_what_is_live_for_their_plan() {
    let w = World::start().await;
    let alice = w.person("alice").await;
    let bob = w.person("bob").await;
    w.exec(
        "INSERT INTO org_plans (org_id, plan_id) VALUES ($1, 'team')",
        &[bob.org],
    )
    .await;
    let db = app_db(&w);
    let now = OffsetDateTime::now_utc();

    let mut everyone = input("Groups are here", &[]);
    everyone.body = "Give a group access once.\n\nIt applies to every member.".to_owned();
    everyone.link_url = Some("https://locksmith.dev/changelog".to_owned());
    everyone.publish_at = Some(now - Duration::hours(2));
    create(&db, everyone).await;
    let mut team = input("Team: SSO", &["team", "enterprise"]);
    team.publish_at = Some(now - Duration::hours(1));
    create(&db, team).await;
    let mut later = input("Not yet", &[]);
    later.publish_at = Some(now + Duration::days(1));
    create(&db, later).await;
    let mut ended = input("Ended", &[]);
    ended.publish_at = Some(now - Duration::days(2));
    ended.expires_at = Some(now - Duration::days(1));
    create(&db, ended).await;
    let gone = create(&db, input("Removed", &[])).await;
    let id = gone.announcement.id;
    let removed = db
        .without_org(move |c| Box::pin(async move { announcements::remove(c, id).await }))
        .await
        .unwrap();
    assert!(removed);

    // Alice is on Free: everyone's only.
    let a = w
        .as_("alice")
        .get("/v1/announcements")
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(titles(&a), ["Groups are here"]);
    assert_eq!(a["unread_count"], json!(1));
    assert_eq!(a["seen_at"], Value::Null);
    let first = &a["items"][0];
    assert_eq!(first["link_url"], json!("https://locksmith.dev/changelog"));
    assert_eq!(first["link_label"], Value::Null);
    assert!(first["body"].as_str().unwrap().contains("\n\n"));
    assert!(
        first.get("plans").is_none(),
        "who it is for is the operator's"
    );

    // Bob's workspace is on Team: both, newest first.
    let b = w
        .as_("bob")
        .get("/v1/announcements")
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(titles(&b), ["Team: SSO", "Groups are here"]);
    assert_eq!(b["unread_count"], json!(2));

    // In alice's Free workspace, bob sees what Free sees.
    w.plant(alice.org, bob.id, "member").await;
    let b = w
        .as_("bob")
        .org(alice.org)
        .get("/v1/announcements")
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(titles(&b), ["Groups are here"]);

    // The dev header names nobody.
    w.anonymous()
        .dev(alice.org)
        .get("/v1/announcements")
        .await
        .expect(StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn seen_follows_the_user_into_every_workspace() {
    let w = World::start().await;
    let alice = w.person("alice").await;
    let bob = w.person("bob").await;
    w.plant(alice.org, bob.id, "member").await;
    let db = app_db(&w);
    let mut old = input("Old news", &[]);
    old.publish_at = Some(OffsetDateTime::now_utc() - Duration::minutes(5));
    create(&db, old).await;

    // Bob opens the list while in alice's workspace: his own row changes, nobody else's.
    let seen = w
        .as_("bob")
        .org(alice.org)
        .post("/v1/announcements/seen", json!({}))
        .await
        .expect(StatusCode::OK)
        .body;
    assert!(seen["seen_at"].is_string());
    let b = w
        .as_("bob")
        .get("/v1/announcements")
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(b["unread_count"], json!(0));
    assert_eq!(b["seen_at"], seen["seen_at"]);
    let a = w
        .as_("alice")
        .get("/v1/announcements")
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(a["unread_count"], json!(1));

    // A new one is new to bob again.
    create(&db, input("Fresh", &[])).await;
    let b = w
        .as_("bob")
        .get("/v1/announcements")
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(titles(&b), ["Fresh", "Old news"]);
    assert_eq!(b["unread_count"], json!(1));
}

#[tokio::test]
async fn the_operator_edits_and_removes_but_nothing_is_deleted() {
    let w = World::start().await;
    w.person("alice").await;
    let db = app_db(&w);
    let made = create(&db, input("Draft title", &["team"])).await;
    let id = made.announcement.id;
    assert_eq!(made.plans, ["team"]);
    assert_eq!(made.deleted_at, None);

    let mut change = input("Final title", &[]);
    change.link_url = Some("https://locksmith.dev/x".to_owned());
    change.link_label = Some("Read the post".to_owned());
    let checked = change.check().unwrap();
    let edited = db
        .without_org(move |c| Box::pin(async move { announcements::update(c, id, checked).await }))
        .await
        .unwrap()
        .expect("found");
    assert_eq!(edited.announcement.title, "Final title");
    assert!(edited.plans.is_empty());
    assert_eq!(
        edited.announcement.publish_at, made.announcement.publish_at,
        "publish time kept when left out"
    );

    let removed = db
        .without_org(move |c| Box::pin(async move { announcements::remove(c, id).await }))
        .await
        .unwrap();
    assert!(removed);
    let again = db
        .without_org(move |c| Box::pin(async move { announcements::remove(c, id).await }))
        .await
        .unwrap();
    assert!(!again, "already removed");
    let checked = input("Too late", &[]).check().unwrap();
    let edit_removed = db
        .without_org(move |c| Box::pin(async move { announcements::update(c, id, checked).await }))
        .await
        .unwrap();
    assert!(edit_removed.is_none());
    let unknown = Uuid::now_v7();
    let none = db
        .without_org(move |c| Box::pin(async move { announcements::remove(c, unknown).await }))
        .await
        .unwrap();
    assert!(!none);

    // The operator still lists it, marked removed; users no longer see it.
    let all = db
        .without_org(|c| Box::pin(async move { announcements::list_all(c).await }))
        .await
        .unwrap();
    assert_eq!(all.len(), 1);
    assert!(all[0].deleted_at.is_some());
    let a = w
        .as_("alice")
        .get("/v1/announcements")
        .await
        .expect(StatusCode::OK)
        .body;
    assert!(titles(&a).is_empty());

    // The app role cannot delete a row for real.
    let denied = db
        .without_org(move |c| {
            Box::pin(async move {
                sql::query("DELETE FROM announcements WHERE id = $1")
                    .bind(id)
                    .execute(c)
                    .await
            })
        })
        .await;
    assert!(denied.is_err(), "no DELETE grant");
}
