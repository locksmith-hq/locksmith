//! A refused change leaves one event in the workspace's audit log: who asked, and which permission it needs.

mod common;

use axum::http::StatusCode;
use common::people::{Reply, World};
use serde_json::json;
use uuid::Uuid;

const KIND: &str = "member.permission_refused";

/// Olga's workspace with mia, a member who holds no permission.
async fn start() -> (World, Uuid, Uuid) {
    let w = World::start().await;
    let olga = w.person("olga").await;
    let mia = w.person("mia").await;
    w.plant(olga.org, mia.id, "member").await;
    (w, olga.org, mia.id)
}

async fn org_path(w: &World, org: Uuid) -> String {
    format!("/v1/orgs/{}", w.public_id("orgs", org).await)
}

/// Mia tries to rename the workspace.
async fn rename(w: &World, org: Uuid) -> Reply {
    w.as_("mia")
        .org(org)
        .patch(&org_path(w, org).await, json!({ "name": "a name of mine" }))
        .await
}

async fn refusals(w: &World, org: Uuid) -> Vec<(String, String, Option<String>, String)> {
    let mut events = w.ledger(org).await;
    events.retain(|e| e.0 == KIND);
    events
}

#[tokio::test]
async fn a_refused_change_is_in_the_audit_log_with_the_permission_and_nothing_else() {
    let (w, org, mia) = start().await;
    let r = rename(&w, org).await.expect(StatusCode::FORBIDDEN);
    assert_eq!(
        r.body["detail"],
        "Only an owner or admin of this workspace can do this."
    );
    assert_eq!(
        refusals(&w, org).await,
        [(
            KIND.to_owned(),
            format!("user:{mia}"),
            Some(format!("org:{org}")),
            r#"{"permission": {"code": "workspace.settings"}}"#.to_owned(),
        )]
    );
    assert_eq!(
        w.count(
            "audit_events",
            org,
            "kind = 'member.permission_refused' AND outcome = 'denied'"
        )
        .await,
        1
    );
    // An owner reads it in the Activity page's list.
    let page = w
        .as_("olga")
        .org(org)
        .get("/v1/audit/events?kind=member.permission_refused")
        .await
        .expect(StatusCode::OK);
    assert!(page.body.to_string().contains(KIND), "{}", page.body);
}

#[tokio::test]
async fn a_refused_read_an_allowed_change_and_the_development_caller_leave_none() {
    let (w, org, _) = start().await;
    w.as_("mia")
        .org(org)
        .get("/v1/audit/ledger")
        .await
        .expect(StatusCode::FORBIDDEN);
    w.as_("olga")
        .org(org)
        .patch(&org_path(&w, org).await, json!({ "name": "Acme" }))
        .await
        .expect(StatusCode::OK);
    // Refused for the request itself, not for a permission.
    w.as_("olga")
        .org(org)
        .patch(&org_path(&w, org).await, json!({ "name": "" }))
        .await;
    assert!(refusals(&w, org).await.is_empty());
}

#[tokio::test]
async fn one_user_cannot_fill_the_audit_log_with_refusals() {
    let (w, org, _) = start().await;
    for _ in 0..46 {
        rename(&w, org).await.expect(StatusCode::FORBIDDEN);
    }
    // The last ones at the same time: they must not all count before any is written.
    let r = || rename(&w, org);
    let last: [Reply; 8] = tokio::join!(r(), r(), r(), r(), r(), r(), r(), r()).into();
    for reply in last {
        reply.expect(StatusCode::FORBIDDEN);
    }
    assert_eq!(refusals(&w, org).await.len(), 50);
    // Another user's refusals are still recorded.
    let nora = w.person("nora").await;
    w.plant(org, nora.id, "member").await;
    w.as_("nora")
        .org(org)
        .patch(&org_path(&w, org).await, json!({ "name": "mine" }))
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(refusals(&w, org).await.len(), 51);
}
