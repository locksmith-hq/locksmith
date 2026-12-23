//! A broken MCP server is told to its owners and admins only when agents keep failing to reach it, never for one
//! error and with no scheduled checks (owner decisions 2026-12-14). The gateway counts the calls of agents with access
//! that could not reach the server (no connection, a timeout, HTTP 499 or above) and the calls that worked. The server
//! is disconnected, and owners and admins told (inbox and email), when at least 3 calls failed over at least a minute,
//! with no gap of 10 minutes, and they were at least half the calls. The first call, tool list or Check now that works
//! ends it and tells them it is back. Check now shows its answer but never disconnects. A server that keeps dropping
//! out is told about at most once every six hours.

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

/// What the gateway sends on `server` for `agent`: `failures` calls that could not reach it (the last for
/// `reason`) and `successes` that worked.
async fn report(
    w: &World,
    org: Uuid,
    server: Uuid,
    agent: Uuid,
    failures: u32,
    successes: u32,
    reason: Option<&str>,
) -> StatusCode {
    let mut body = json!({ "agent_id": agent, "failures": failures, "successes": successes });
    if let Some(reason) = reason {
        body["reason"] = json!(reason);
    }
    gateway(w, org)
        .post(
            &format!("/internal/v1/gateway/mcp-servers/{server}/link-reports"),
            body,
        )
        .await
        .status
}

/// One call by `agent` that could not reach `server`.
async fn cannot_reach(w: &World, org: Uuid, server: Uuid, agent: Uuid) -> StatusCode {
    report(w, org, server, agent, 1, 0, Some("upstream_unreachable")).await
}

/// Moves the server's run of failures back by `secs`, as if that much time had passed.
async fn ago(w: &World, server: Uuid, secs: i32) {
    let mut c = w.pg.admin().await;
    sql::query(
        "UPDATE mcp_servers SET link_failing_since = link_failing_since - make_interval(secs => $2), \
         link_failed_at = link_failed_at - make_interval(secs => $2) WHERE id = $1",
    )
    .bind(server)
    .bind(f64::from(secs))
    .execute(&mut c)
    .await
    .unwrap();
}

/// Agent calls that fail for over a minute: enough to disconnect a server.
async fn keeps_failing(w: &World, org: Uuid, server: Uuid, agent: Uuid) {
    assert_eq!(
        report(w, org, server, agent, 2, 0, Some("upstream_unavailable")).await,
        StatusCode::NO_CONTENT
    );
    ago(w, server, 61).await;
    assert_eq!(
        cannot_reach(w, org, server, agent).await,
        StatusCode::NO_CONTENT
    );
}

/// An agent `ci` the rules let reach the server, and `other`, which they keep away.
async fn agents(w: &World, org: Uuid, server: Uuid) -> (Uuid, Uuid) {
    let ci = agent(w, org, "ci", None).await;
    let other = agent(w, org, "other", None).await;
    rule(
        w,
        org,
        server,
        json!({ "subject_kind": "agent", "subject_id": ci, "tools": "named", "tool_names": ["get_issue"],
                "effect": "allow" }),
    )
    .await;
    (ci, other)
}

#[tokio::test]
async fn a_server_agents_keep_failing_to_reach_is_disconnected_and_owners_and_admins_are_told() {
    let check = Arc::new(FakeCheck::default());
    let w = world_checked(check.clone()).await;
    let x = workspace(&w, "disconnects").await;
    let [s1, _, _] = x.secrets;
    member(&w, x.id, "adam", "admin").await;
    member(&w, x.id, "carol", "member").await;
    check.lists(&["get_issue"]);
    let server = connect(&w, x.id, custom("linear", s1)).await;
    let (ci, other) = agents(&w, x.id, server).await;
    let w = &w;
    let read = || async move {
        as_in(w, "olga", x.id)
            .get(&format!("{SERVERS}/{server}"))
            .await
            .expect(StatusCode::OK)
            .body
    };
    let count = |kind: &'static str| async move { told(w, "olga", x.id, kind).await.len() };

    // What the gateway never sends is refused: a tool's error, a reason with no failure, a failure with no reason,
    // a report of nothing.
    for (failures, successes, reason) in [
        (1, 0, Some("upstream_error")),
        (0, 1, Some("upstream_unreachable")),
        (1, 0, None),
        (0, 0, None),
    ] {
        assert_eq!(
            report(w, x.id, server, ci, failures, successes, reason).await,
            StatusCode::BAD_REQUEST,
            "{failures} {successes} {reason:?}"
        );
    }

    // An agent the rules keep away from the server is not someone it let down: nothing changes.
    keeps_failing(w, x.id, server, other).await;
    assert_eq!(read().await["status"], "active");
    assert_eq!(count("mcp.server_needs_attention").await, 0);

    // One failure, then three within seconds: nobody is told, and the server still shows as working.
    for _ in 0..3 {
        assert_eq!(
            cannot_reach(w, x.id, server, ci).await,
            StatusCode::NO_CONTENT
        );
        let r = read().await;
        assert_eq!(r["status"], "active");
        assert_eq!(r["disconnected_at"], Value::Null);
    }
    assert_eq!(count("mcp.server_needs_attention").await, 0);

    // The calls keep failing a minute later: disconnected, and owners and admins are told once.
    ago(w, server, 61).await;
    assert_eq!(
        report(w, x.id, server, ci, 1, 0, Some("upstream_unavailable")).await,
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

    // More failed calls: no second alert, and the time it went down stays.
    let since = r["disconnected_at"].clone();
    keeps_failing(w, x.id, server, ci).await;
    assert_eq!(read().await["disconnected_at"], since);
    assert_eq!(count("mcp.server_needs_attention").await, 1);

    // The gateway's calls work again: connected, and they hear it is back.
    assert_eq!(
        report(w, x.id, server, ci, 0, 4, None).await,
        StatusCode::NO_CONTENT
    );
    let r = read().await;
    assert_eq!(r["status"], "active");
    assert_eq!(r["disconnected_at"], Value::Null);
    for who in ["olga", "adam"] {
        let n = told(w, who, x.id, "mcp.server_reconnected").await;
        assert_eq!(n.len(), 1, "{who}: {n:?}");
        assert_eq!(n[0]["title"], "linear is connected again");
    }

    // An agent's tool list that works ends a run of failures too.
    cannot_reach(w, x.id, server, ci).await;
    cannot_reach(w, x.id, server, ci).await;
    decisions(w, x.id, server, ci, json!([seen("get_issue", 'a')])).await;
    ago(w, server, 61).await;
    cannot_reach(w, x.id, server, ci).await;
    assert_eq!(read().await["disconnected_at"], Value::Null);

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

/// A server that answers most calls is not disconnected by the few that fail, and failures far apart start a new run.
#[tokio::test]
async fn a_server_that_answers_most_calls_or_fails_rarely_is_not_disconnected() {
    let check = Arc::new(FakeCheck::default());
    let w = world_checked(check.clone()).await;
    let x = workspace(&w, "intermittent").await;
    let [s1, _, _] = x.secrets;
    check.lists(&["get_issue"]);
    let server = connect(&w, x.id, custom("linear", s1)).await;
    let (ci, _) = agents(&w, x.id, server).await;
    let w = &w;
    let disconnected = || async move {
        as_in(w, "olga", x.id)
            .get(&format!("{SERVERS}/{server}"))
            .await
            .expect(StatusCode::OK)
            .body["disconnected_at"]
            != Value::Null
    };

    // Four failures over a minute among 24 calls: under half, so not disconnected.
    report(w, x.id, server, ci, 3, 10, Some("upstream_unavailable")).await;
    ago(w, server, 61).await;
    report(w, x.id, server, ci, 1, 10, Some("upstream_unavailable")).await;
    assert!(!disconnected().await);
    report(w, x.id, server, ci, 0, 1, None).await;

    // One failure every 11 minutes: each starts a new run, so never three in one.
    for _ in 0..4 {
        cannot_reach(w, x.id, server, ci).await;
        ago(w, server, 11 * 60).await;
    }
    assert!(!disconnected().await);

    // Failures 5 minutes apart stay one run: the third disconnects it.
    report(w, x.id, server, ci, 0, 1, None).await;
    cannot_reach(w, x.id, server, ci).await;
    ago(w, server, 5 * 60).await;
    cannot_reach(w, x.id, server, ci).await;
    assert!(!disconnected().await);
    ago(w, server, 5 * 60).await;
    cannot_reach(w, x.id, server, ci).await;
    assert!(disconnected().await);
    assert_eq!(
        told(w, "olga", x.id, "mcp.server_needs_attention")
            .await
            .len(),
        1
    );
}

/// Check now shows its answer but never disconnects a server; one that works ends a disconnect. A server that keeps
/// dropping out is told about at most once every six hours, and a disconnect that was not told has no reconnect note.
#[tokio::test]
async fn check_now_never_disconnects_and_a_flapping_server_is_told_about_once_in_six_hours() {
    let check = Arc::new(FakeCheck::default());
    let w = world_checked(check.clone()).await;
    let x = workspace(&w, "flapping").await;
    let [s1, _, _] = x.secrets;
    check.lists(&["get_issue"]);
    let server = connect(&w, x.id, custom("linear", s1)).await;
    let (ci, _) = agents(&w, x.id, server).await;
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

    // A failed Check now shows why, and tells nobody, however often it is pressed.
    for _ in 0..4 {
        let r = check_now(Some("upstream_unreachable")).await;
        assert_eq!(r["status"], "failing");
        assert_eq!(r["disconnected_at"], Value::Null);
    }
    assert_eq!(count("mcp.server_needs_attention").await, 0);

    // Agents keep failing: disconnected and told. A Check now that works ends it.
    keeps_failing(w, x.id, server, ci).await;
    assert_eq!(count("mcp.server_needs_attention").await, 1);
    let r = check_now(None).await;
    assert_eq!(r["disconnected_at"], Value::Null);
    assert_eq!(count("mcp.server_reconnected").await, 1);

    // It drops out again within six hours, and comes back: no second alert, and no reconnect note for it.
    keeps_failing(w, x.id, server, ci).await;
    assert_eq!(check_now(None).await["disconnected_at"], Value::Null);
    assert_eq!(count("mcp.server_needs_attention").await, 1);
    assert_eq!(count("mcp.server_reconnected").await, 1);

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
    keeps_failing(w, x.id, server, ci).await;
    assert_eq!(count("mcp.server_needs_attention").await, 2);
}

/// A server that keeps refusing the token Locksmith holds for it is reachable: its own sign-in at its vendor ended,
/// which has nothing to do with the agents' sign-in to Smith MCP. Owners and admins are told to renew the token in
/// the server's settings.
#[tokio::test]
async fn a_server_that_keeps_refusing_its_credential_tells_owners_to_renew_it() {
    let check = Arc::new(FakeCheck::default());
    let w = world_checked(check.clone()).await;
    let x = workspace(&w, "refused").await;
    let [s1, _, _] = x.secrets;
    member(&w, x.id, "adam", "admin").await;
    member(&w, x.id, "carol", "member").await;
    check.lists(&["get_issue"]);
    let server = connect(&w, x.id, custom("linear", s1)).await;
    let (ci, _) = agents(&w, x.id, server).await;

    assert_eq!(
        report(&w, x.id, server, ci, 2, 0, Some("upstream_unauthorized")).await,
        StatusCode::NO_CONTENT
    );
    ago(&w, server, 61).await;
    assert_eq!(
        report(&w, x.id, server, ci, 1, 0, Some("upstream_unauthorized")).await,
        StatusCode::NO_CONTENT
    );
    for who in ["olga", "adam"] {
        let n = told(&w, who, x.id, "mcp.server_needs_attention").await;
        assert_eq!(n.len(), 1, "{who}: {n:?}");
        assert_eq!(n[0]["title"], "linear refused its credential");
        assert_eq!(n[0]["level"], "urgent");
        assert_eq!(n[0]["payload"]["reason"], "credential_refused");
        assert_eq!(
            n[0]["payload"]["link"],
            format!("/access/mcp-servers/{server}/settings")
        );
        assert!(
            n[0]["body"]
                .as_str()
                .unwrap()
                .contains("separate from your agents' sign-in"),
            "{n:?}"
        );
    }
    assert!(
        told(&w, "carol", x.id, "mcp.server_needs_attention")
            .await
            .is_empty()
    );
}

/// A skill file that holds the server's own credential is withheld by the gateway; the server's owners and admins are
/// told to take it out and rotate it, at most once a day however often agents read the skill.
#[tokio::test]
async fn a_skill_that_holds_the_servers_credential_tells_owners_and_admins_once_a_day() {
    let w = world_checked(Arc::new(FakeCheck::default())).await;
    let x = workspace(&w, "withheld").await;
    let [s1, _, _] = x.secrets;
    member(&w, x.id, "adam", "admin").await;
    member(&w, x.id, "carol", "member").await;
    let server = connect(&w, x.id, custom("docs", s1)).await;
    let ci = agent(&w, x.id, "ci", None).await;
    for _ in 0..2 {
        let status = gateway(&w, x.id)
            .post(
                "/internal/v1/mcp/upstream-calls",
                json!({
                    "phase": "skill_file_read", "agent_id": ci, "upstream": "docs", "tool": "skill.deploy",
                    "decision": "allow", "outcome": "denied", "reason": "skill_contains_secret",
                }),
            )
            .await
            .status;
        assert_eq!(status, StatusCode::CREATED);
    }
    for who in ["olga", "adam"] {
        let n = told(&w, who, x.id, "mcp.server_needs_attention").await;
        assert_eq!(n.len(), 1, "{who}: {n:?}");
        assert_eq!(n[0]["title"], "A skill on docs holds its credential");
        assert_eq!(n[0]["payload"]["reason"], "skill_withheld");
        assert_eq!(
            n[0]["payload"]["link"],
            format!("/access/mcp-servers/{server}")
        );
    }
    assert!(
        told(&w, "carol", x.id, "mcp.server_needs_attention")
            .await
            .is_empty()
    );
}
