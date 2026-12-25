//! Service accounts, the identities of CI jobs and servers (slice R1): who manages them, that a name is unique, that a
//! pause and a delete are recorded, and that another workspace never sees them.

mod common;

use axum::http::{Method, StatusCode};
use common::people::World;
use ls_control_plane::db::sql;
use serde_json::{Value, json};
use uuid::Uuid;

const URL: &str = "/v1/service-accounts";

struct Setup {
    w: World,
    org: Uuid,
}

impl Setup {
    /// A workspace of alice's with an admin and a member in it.
    async fn new() -> Self {
        let w = World::start().await;
        let org = w.person("alice").await.org;
        for (name, role) in [("adam", "admin"), ("mia", "member")] {
            let p = w.person(name).await;
            w.plant(org, p.id, role).await;
        }
        Self { w, org }
    }

    async fn call(
        &self,
        who: &str,
        m: Method,
        url: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let r = self.w.as_(who).org(self.org).send(m, url, body).await;
        (r.status, r.body)
    }

    async fn make(&self, name: &str) -> String {
        let (s, b) = self
            .call("alice", Method::POST, URL, Some(json!({ "name": name })))
            .await;
        assert_eq!(s, StatusCode::CREATED, "{b}");
        b["id"].as_str().unwrap().to_owned()
    }
}

#[tokio::test]
async fn only_owners_and_admins_manage_service_accounts() {
    let s = Setup::new().await;
    let id = s.make("deploy").await;
    let one = format!("{URL}/{id}");
    let pause = format!("{one}/pause");
    let name = || Some(json!({ "name": "other" }));
    for (m, url, body) in [
        (Method::POST, URL, name()),
        (Method::GET, URL, None),
        (Method::GET, one.as_str(), None),
        (Method::PATCH, one.as_str(), name()),
        (Method::PUT, pause.as_str(), None),
        (Method::DELETE, pause.as_str(), None),
        (Method::DELETE, one.as_str(), None),
    ] {
        let (status, _) = s.call("mia", m.clone(), url, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{m} {url}");
    }
    let (status, b) = s.call("adam", Method::GET, &one, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(b["name"], "deploy");
}

#[tokio::test]
async fn an_account_is_listed_renamed_paused_and_deleted() {
    let s = Setup::new().await;
    let id = s.make("  deploy  ").await;
    let public = s.w.public_id("service_accounts", id.parse().unwrap()).await;
    assert!(public.starts_with("svc_"), "{public}");
    let one = format!("{URL}/{id}");
    let pause = format!("{one}/pause");

    let (_, b) = s.call("alice", Method::GET, URL, None).await;
    assert_eq!(b["items"][0]["id"], id);
    assert_eq!(b["items"][0]["name"], "deploy");
    assert_eq!(b["items"][0]["last_used_at"], Value::Null);
    let (_, b) = s.call("alice", Method::GET, "/v1/entitlements", None).await;
    assert_eq!(b["usage"]["service_accounts"], 1);
    assert_eq!(b["limits"]["service_accounts"], Value::Null);

    let (status, b) = s
        .call(
            "alice",
            Method::PATCH,
            &one,
            Some(json!({ "name": "release" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(b["name"], "release");

    // Pausing twice keeps the first time and is one event.
    let (_, first) = s.call("alice", Method::PUT, &pause, None).await;
    let (_, second) = s.call("alice", Method::PUT, &pause, None).await;
    assert!(first["paused_at"].is_string());
    assert_eq!(first["paused_at"], second["paused_at"]);
    let (_, b) = s.call("alice", Method::DELETE, &pause, None).await;
    assert_eq!(b["paused_at"], Value::Null);

    let (status, _) = s.call("alice", Method::DELETE, &one, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = s.call("alice", Method::GET, &one, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    for (m, url) in [
        (Method::DELETE, one.as_str()),
        (Method::PUT, pause.as_str()),
    ] {
        let (status, _) = s.call("alice", m, url, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{url}");
    }

    let events = s.w.ledger(s.org).await;
    let events: Vec<_> = events
        .iter()
        .filter(|e| e.0.starts_with("service_account."))
        .collect();
    let kinds: Vec<&str> = events.iter().map(|e| e.0.as_str()).collect();
    assert_eq!(
        kinds,
        [
            "service_account.created",
            "service_account.renamed",
            "service_account.paused",
            "service_account.resumed",
            "service_account.deleted",
        ]
    );
    for (_, actor, target, _) in events {
        let target = target.as_deref().unwrap();
        assert!(actor.starts_with("user:"), "{actor}");
        assert!(target.starts_with("serviceaccount:"), "{target}");
    }
    // The activity names the account by its public id, also once it is deleted.
    let (_, b) = s
        .call(
            "alice",
            Method::GET,
            "/v1/audit/events?kind=service_account.deleted",
            None,
        )
        .await;
    assert_eq!(b["items"][0]["target"], format!("serviceaccount:{id}"));
}

#[tokio::test]
async fn a_name_is_unique_in_its_workspace_and_must_say_something() {
    let s = Setup::new().await;
    s.make("deploy").await;
    let second = s.make("release").await;
    let taken = Some(json!({ "name": "deploy" }));
    let (status, _) = s.call("alice", Method::POST, URL, taken.clone()).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = s
        .call("alice", Method::PATCH, &format!("{URL}/{second}"), taken)
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    for name in ["", "   ", &"a".repeat(201)] {
        let (status, _) = s
            .call("alice", Method::POST, URL, Some(json!({ "name": name })))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name:?}");
    }
}

#[tokio::test]
async fn another_workspace_never_sees_an_account() {
    let s = Setup::new().await;
    let id = s.make("deploy").await;
    let bob = s.w.person("bob").await;
    let r = s.w.as_("bob").org(bob.org).get(URL).await;
    assert_eq!(r.body["items"], json!([]));
    let one = format!("{URL}/{id}");
    for m in [Method::GET, Method::DELETE] {
        let r = s.w.as_("bob").org(bob.org).send(m, &one, None).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND);
    }
    // The name is free there.
    let r =
        s.w.as_("bob")
            .org(bob.org)
            .post(URL, json!({ "name": "deploy" }))
            .await;
    assert_eq!(r.status, StatusCode::CREATED);
}

#[tokio::test]
async fn the_plans_limit_refuses_one_more_and_keeps_the_rest() {
    let s = Setup::new().await;
    sql::query("UPDATE plans SET limits = limits || '{\"service_accounts\": 1}' WHERE id = 'free'")
        .execute(&mut s.w.pg.admin().await)
        .await
        .unwrap();
    let id = s.make("deploy").await;
    let (status, b) = s
        .call("alice", Method::POST, URL, Some(json!({ "name": "two" })))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{b}");
    let (status, _) = s
        .call("alice", Method::GET, &format!("{URL}/{id}"), None)
        .await;
    assert_eq!(status, StatusCode::OK);
}
