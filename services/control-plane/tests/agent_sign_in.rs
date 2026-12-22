//! How long an agent's sign-in lasts (owner decision 2026-12-15): an owner or admin picks one of a few standard
//! periods, counted from the moment the agent signs in; the person who connected it hears a week before it ends.

mod common;

use axum::http::StatusCode;
use common::mcp::*;
use common::people::World;
use ls_control_plane::db::sql;
use serde_json::{Value, json};
use uuid::Uuid;

const SETTING: &str = "/v1/orgs/current/agent-sign-in";

async fn ending(w: &World, who: &str, org: Uuid) -> Vec<Value> {
    let page = as_in(w, who, org)
        .get("/v1/notifications")
        .await
        .expect(StatusCode::OK)
        .body;
    page["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|i| i["kind"] == "agent.sign_in_ending")
        .cloned()
        .collect()
}

async fn signed_in_for(w: &World, agent: Uuid, days: i32) {
    let mut c = w.pg.admin().await;
    sql::query(
        "UPDATE agent_credentials SET kind = 'oauth', expires_at = now() + make_interval(days => $2) \
         WHERE agent_id = $1 AND revoked_at IS NULL",
    )
    .bind(agent)
    .bind(days)
    .execute(&mut c)
    .await
    .unwrap();
}

#[tokio::test]
async fn owners_and_admins_pick_a_standard_period_and_nothing_else() {
    let w = world().await;
    let x = workspace(&w, "length").await;
    member(&w, x.id, "adam", "admin").await;
    member(&w, x.id, "carol", "member").await;

    let read = as_in(&w, "carol", x.id)
        .get(SETTING)
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(
        read,
        json!({
            "days": 90, "presets": [30, 60, 90, 180, 365], "default_days": 90, "remind_days": 7,
            "idle_days": 30, "idle_presets": [14, 30, 60, 90],
            "agent_identity_credential_days": 365, "agent_identity_credential_presets": [90, 180, 365, 730],
        })
    );

    // A member reads it but cannot change it.
    let r = as_in(&w, "carol", x.id)
        .put(SETTING, json!({ "days": 30 }))
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{:?}", r.body);
    // Only the standard periods: no single day, no odd lengths, nothing past a year.
    for days in [0, 1, 7, 45, 91, 366, 3650] {
        let r = as_in(&w, "adam", x.id)
            .put(SETTING, json!({ "days": days }))
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{days}: {:?}", r.body);
    }
    for days in [30, 60, 90, 180, 365] {
        let r = as_in(&w, "adam", x.id)
            .put(SETTING, json!({ "days": days }))
            .await
            .expect(StatusCode::OK)
            .body;
        assert_eq!(r["days"], days);
    }
    assert_eq!(
        as_in(&w, "olga", x.id)
            .get(SETTING)
            .await
            .expect(StatusCode::OK)
            .body["days"],
        365
    );
    let ledger = w.ledger(x.id).await;
    assert_eq!(
        ledger
            .iter()
            .filter(|e| e.0 == "org.agent_sign_in_changed")
            .count(),
        5
    );
}

/// Agent data model v2, slice V2b: idle sign-out (14, 30, 60, 90 or off) and the service secret length (90, 180, 365
/// or 730), each set on its own, audited, and the other fields kept.
#[tokio::test]
async fn idle_sign_out_and_agent_identity_secret_length_take_standard_values() {
    let w = world().await;
    let x = workspace(&w, "limits").await;
    member(&w, x.id, "adam", "admin").await;
    for body in [
        json!({ "idle_days": 7 }),
        json!({ "idle_days": 365 }),
        json!({ "agent_identity_credential_days": 30 }),
        json!({ "agent_identity_credential_days": 0 }),
        json!({ "agent_identity_credential_days": 1000 }),
    ] {
        let r = as_in(&w, "adam", x.id).put(SETTING, body.clone()).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{body}: {:?}", r.body);
    }
    let r = as_in(&w, "adam", x.id)
        .put(SETTING, json!({ "idle_days": 0 }))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(
        (r["idle_days"].clone(), r["days"].clone()),
        (Value::Null, json!(90))
    );
    let r = as_in(&w, "adam", x.id)
        .put(
            SETTING,
            json!({ "idle_days": 14, "agent_identity_credential_days": 90 }),
        )
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(r["idle_days"], 14);
    assert_eq!(r["agent_identity_credential_days"], 90);
    let ledger = w.ledger(x.id).await;
    let count = |k: &str| ledger.iter().filter(|e| e.0 == k).count();
    assert_eq!(count("org.agent_idle_changed"), 2);
    assert_eq!(count("org.credential_days_changed"), 1);
    assert_eq!(count("org.agent_sign_in_changed"), 0);
}

#[tokio::test]
async fn the_person_who_connected_an_agent_hears_a_week_before_its_sign_in_ends() {
    let w = world().await;
    let x = workspace(&w, "reminder").await;
    let carol = member(&w, x.id, "carol", "member").await;
    let soon = agent(&w, x.id, "laptop", Some(carol)).await;
    let later = agent(&w, x.id, "desktop", Some(carol)).await;
    signed_in_for(&w, soon, 3).await;
    signed_in_for(&w, later, 30).await;

    let n = ending(&w, "carol", x.id).await;
    assert_eq!(n.len(), 1, "{n:?}");
    assert_eq!(n[0]["title"], "The sign-in of laptop ends in 3 days");
    assert_eq!(n[0]["payload"]["link"], "/access/agents");
    // Once only, and nobody else hears it.
    assert_eq!(ending(&w, "carol", x.id).await.len(), 1);
    assert!(ending(&w, "olga", x.id).await.is_empty());

    // Signing in again starts a new period, so a later end is told again.
    let mut c = w.pg.admin().await;
    sql::query(
        "UPDATE agent_credentials SET expires_at = now() + interval '1 day', reminded_at = NULL \
         WHERE agent_id = $1 AND revoked_at IS NULL",
    )
    .bind(soon)
    .execute(&mut c)
    .await
    .unwrap();
    let n = ending(&w, "carol", x.id).await;
    assert_eq!(n.len(), 2, "{n:?}");
    assert!(
        n.iter()
            .any(|i| i["title"] == "The sign-in of laptop ends tomorrow")
    );
}
