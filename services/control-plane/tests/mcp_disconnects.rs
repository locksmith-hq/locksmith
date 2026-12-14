//! A broken MCP server is reported the moment it lets someone down, with no scheduled checks (owner decision
//! 2026-12-14): when the gateway says an agent that has access could not reach the server, or Check now fails, the
//! server is disconnected and owners and admins are told (inbox and email). The first answer that works again (Check
//! now, or an agent's tool list) ends it and tells them it is back. A server that keeps dropping out is told about
//! at most once every six hours.

mod common;

use std::sync::Arc;

use axum::http::StatusCode;
use common::mcp::*;
use common::people::World;
use ls_control_plane::db::sql;
use serde_json::{Value, json};
use uuid::Uuid;

async fn told(w: &World, who: &str, org: Uuid, kind: &str) -> Vec<Value> {
    let page = as_in(w, who, org)
        .get("/v1/notifications")
        .await
        .expect(StatusCode::OK)
        .body;
    page["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|i| i["kind"] == kind)
        .cloned()
        .collect()
}

/// What the gateway sends when `agent` could not reach `server`.
async fn cannot_reach(w: &World, org: Uuid, server: Uuid, agent: Uuid, reason: &str) -> StatusCode {
    gateway(w, org)
        .post(
            &format!("/internal/v1/gateway/mcp-servers/{server}/link-failures"),
            json!({ "agent_id": agent, "reason": reason }),
        )
        .await
        .status
}

/// Moves the server's last news back by `mins`, as if that much time had passed.
async fn later(w: &World, server: Uuid, mins: i32) {
    let mut c = w.pg.admin().await;
    sql::query(
        "UPDATE mcp_servers SET checked_at = checked_at - make_interval(mins => $2) WHERE id = $1",
    )
    .bind(server)
    .bind(mins)
    .execute(&mut c)
    .await
    .unwrap();
}

#[tokio::test]
async fn an_agent_with_access_that_cannot_reach_a_server_disconnects_it_and_tells_owners_and_admins()
 {
    let check = Arc::new(FakeCheck::default());
    let w = world_checked(check.clone()).await;
    let x = workspace(&w, "disconnects").await;
    let [s1, _, _] = x.secrets;
    member(&w, x.id, "adam", "admin").await;
    member(&w, x.id, "carol", "member").await;
    check.lists(&["get_issue"]);
    let server = connect(&w, x.id, custom("linear", s1)).await;
    let ci = agent(&w, x.id, "ci", None).await;
    let other = agent(&w, x.id, "other", None).await;
    rule(
        &w,
        x.id,
        server,
        json!({ "subject_kind": "agent", "subject_id": ci, "tools": "named", "tool_names": ["get_issue"],
                "effect": "allow" }),
    )
    .await;
    let w = &w;
    let read = || async move {
        as_in(w, "olga", x.id)
            .get(&format!("{SERVERS}/{server}"))
            .await
            .expect(StatusCode::OK)
            .body
    };
    let count = |kind: &'static str| async move { told(w, "olga", x.id, kind).await.len() };

    // An agent the rules keep away from the server is not someone it let down: nothing changes.
    assert_eq!(
        cannot_reach(w, x.id, server, other, "upstream_unreachable").await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(read().await["status"], "active");
    assert_eq!(count("mcp.server_needs_attention").await, 0);

    // One tool's error is not the server's: the gateway never sends it, and it is refused.
    assert_eq!(
        cannot_reach(w, x.id, server, ci, "upstream_error").await,
        StatusCode::BAD_REQUEST
    );

    // The agent with access could not reach it: disconnected at once, and owners and admins are told once.
    assert_eq!(
        cannot_reach(w, x.id, server, ci, "upstream_unreachable").await,
        StatusCode::NO_CONTENT
    );
    let r = read().await;
    assert_eq!(r["status"], "failing");
    assert_ne!(r["disconnected_at"], Value::Null);
    for who in ["olga", "adam"] {
        let n = told(w, who, x.id, "mcp.server_needs_attention").await;
        assert_eq!(n.len(), 1, "{who}: {n:?}");
        assert_eq!(n[0]["title"], "linear is disconnected");
        assert_eq!(n[0]["level"], "urgent");
        assert_eq!(
            n[0]["payload"]["link"],
            format!("/access/mcp-servers/{server}")
        );
    }
    assert!(
        told(w, "carol", x.id, "mcp.server_needs_attention")
            .await
            .is_empty()
    );

    // More failed calls, now and later: no second alert, and the time it went down stays.
    let since = r["disconnected_at"].clone();
    cannot_reach(w, x.id, server, ci, "upstream_unreachable").await;
    later(w, server, 5).await;
    cannot_reach(w, x.id, server, ci, "upstream_timeout").await;
    assert_eq!(read().await["disconnected_at"], since);
    assert_eq!(count("mcp.server_needs_attention").await, 1);

    // An agent lists its tools through the gateway: it works, so it is connected and they hear it is back.
    decisions(w, x.id, server, ci, json!([seen("get_issue", 'a')])).await;
    let r = read().await;
    assert_eq!(r["status"], "active");
    assert_eq!(r["disconnected_at"], Value::Null);
    for who in ["olga", "adam"] {
        let n = told(w, who, x.id, "mcp.server_reconnected").await;
        assert_eq!(n.len(), 1, "{who}: {n:?}");
        assert_eq!(n[0]["title"], "linear is connected again");
    }
    let kinds: Vec<String> = w.ledger(x.id).await.into_iter().map(|e| e.0).collect();
    assert_eq!(
        kinds
            .iter()
            .filter(|k| *k == "mcp.server_needs_attention")
            .count(),
        1
    );
    assert_eq!(
        kinds
            .iter()
            .filter(|k| *k == "mcp.server_reconnected")
            .count(),
        1
    );
}

/// Check now also disconnects a server on its first failure and ends it when it works. A server that keeps
/// dropping out is told about at most once every six hours, and a disconnect that was not told has no reconnect note.
#[tokio::test]
async fn check_now_disconnects_and_reconnects_and_a_flapping_server_is_told_about_once_in_six_hours()
 {
    let check = Arc::new(FakeCheck::default());
    let w = world_checked(check.clone()).await;
    let x = workspace(&w, "flapping").await;
    let [s1, _, _] = x.secrets;
    check.lists(&["get_issue"]);
    let server = connect(&w, x.id, custom("linear", s1)).await;
    let w = &w;
    let check_now = |answer: Option<&'static str>| {
        let check = check.clone();
        async move {
            match answer {
                Some(reason) => check.fails(reason),
                None => check.lists(&["get_issue"]),
            }
            as_in(w, "olga", x.id)
                .post(&format!("{SERVERS}/{server}/connection-check"), json!({}))
                .await
                .expect(StatusCode::OK)
                .body
        }
    };
    let count = |kind: &'static str| async move { told(w, "olga", x.id, kind).await.len() };

    let r = check_now(Some("upstream_unreachable")).await;
    assert_ne!(r["disconnected_at"], Value::Null);
    assert_eq!(count("mcp.server_needs_attention").await, 1);
    let r = check_now(None).await;
    assert_eq!(r["disconnected_at"], Value::Null);
    assert_eq!(count("mcp.server_reconnected").await, 1);

    // It drops out again within six hours, and comes back: no second alert, and no reconnect note for it.
    check_now(Some("upstream_timeout")).await;
    assert_eq!(check_now(None).await["disconnected_at"], Value::Null);
    assert_eq!(count("mcp.server_needs_attention").await, 1);
    assert_eq!(count("mcp.server_reconnected").await, 1);

    // A deleted secret is not a disconnect: owners and admins already heard about the secret.
    let r = check_now(Some("secret_unavailable")).await;
    assert_eq!(r["disconnected_at"], Value::Null);
    check_now(None).await;

    // Six hours after the last alert, a new disconnect is told again.
    let mut c = w.pg.admin().await;
    sql::query(
        "UPDATE mcp_servers SET disconnect_alerted_at = disconnect_alerted_at - interval '7 hours' WHERE id = $1",
    )
    .bind(server)
    .execute(&mut c)
    .await
    .unwrap();
    drop(c);
    check_now(Some("upstream_unreachable")).await;
    assert_eq!(count("mcp.server_needs_attention").await, 2);
}
