//! Scheduled MCP checks find a broken server before anyone calls it: a failed check is tried again in two minutes,
//! a second failure in a row makes the server disconnected and tells owners and admins (inbox and email), and the
//! first check that works again tells them it is back. A hosted install drives the same pass through a queue, one
//! message per due org (`due_orgs`, `run_org`).

mod common;

use std::sync::Arc;

use axum::http::StatusCode;
use common::mcp::*;
use common::people::World;
use ls_control_plane::db::PoolSettings;
use ls_control_plane::db::sql;
use ls_control_plane::mcp_recheck::Recheck;
use serde_json::Value;
use uuid::Uuid;

/// Moves the server's last check back by `mins` and makes its org due, as if that much time had passed.
async fn later(w: &World, org: Uuid, mins: i32) {
    let mut c = w.pg.admin().await;
    sql::query(
        "UPDATE mcp_servers SET checked_at = checked_at - make_interval(mins => $2) WHERE org_id = $1",
    )
    .bind(org)
    .bind(mins)
    .execute(&mut c)
    .await
    .unwrap();
    sql::query("UPDATE mcp_server_check_jobs SET due_at = now() WHERE org_id = $1")
        .bind(org)
        .execute(&mut c)
        .await
        .unwrap();
}

async fn minutes_to_next(w: &World, org: Uuid) -> f64 {
    let mut c = w.pg.admin().await;
    sql::query_scalar(
        "SELECT (extract(epoch FROM due_at - now()) / 60)::float8 FROM mcp_server_check_jobs WHERE org_id = $1",
    )
    .bind(org)
    .fetch_one(&mut c)
    .await
    .unwrap()
}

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

#[tokio::test]
async fn two_failed_checks_in_a_row_disconnect_a_server_and_tell_owners_and_admins() {
    let check = Arc::new(FakeCheck::default());
    let w = world_checked(check.clone()).await;
    let x = workspace(&w, "disconnects").await;
    let [s1, _, _] = x.secrets;
    member(&w, x.id, "adam", "admin").await;
    member(&w, x.id, "carol", "member").await;
    check.lists(&["get_issue"]);
    let server = connect(&w, x.id, custom("linear", s1)).await;
    let job = Recheck::new(
        w.pg.app_db(PoolSettings::default()),
        check.clone() as Arc<dyn ls_control_plane::mcp_check::McpCheck>,
    );
    let read = || async {
        as_in(&w, "olga", x.id)
            .get(&format!("{SERVERS}/{server}"))
            .await
            .expect(StatusCode::OK)
            .body
    };

    // Connect just checked it: a pass checks nothing and comes back in 15 minutes.
    let pass = job.run_pass().await;
    assert_eq!(pass.checked, 0);
    let next = minutes_to_next(&w, x.id).await;
    assert!((14.0..=15.1).contains(&next), "{next}");
    assert_eq!(read().await["disconnected_at"], Value::Null);

    // 15 minutes on, the server stopped answering: failing, not yet disconnected, tried again in two minutes.
    later(&w, x.id, 15).await;
    check.fails("upstream_unreachable");
    assert_eq!(job.run_pass().await.checked, 1);
    let r = read().await;
    assert_eq!(r["status"], "failing");
    assert_eq!(r["disconnected_at"], Value::Null);
    let next = minutes_to_next(&w, x.id).await;
    assert!((1.5..=2.1).contains(&next), "{next}");
    assert!(
        told(&w, "olga", x.id, "mcp.server_needs_attention")
            .await
            .is_empty()
    );

    // The retry fails too: disconnected, and owners and admins are told once, with a link to its page.
    later(&w, x.id, 2).await;
    assert_eq!(job.run_pass().await.checked, 1);
    let r = read().await;
    assert_ne!(r["disconnected_at"], Value::Null);
    for who in ["olga", "adam"] {
        let n = told(&w, who, x.id, "mcp.server_needs_attention").await;
        assert_eq!(n.len(), 1, "{who}: {n:?}");
        assert_eq!(n[0]["title"], "linear is disconnected");
        assert_eq!(n[0]["level"], "urgent");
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

    // Still down 15 minutes later: no second alert, and the time it went down stays.
    let since = r["disconnected_at"].clone();
    later(&w, x.id, 15).await;
    assert_eq!(job.run_pass().await.checked, 1);
    assert_eq!(read().await["disconnected_at"], since);
    assert_eq!(
        told(&w, "olga", x.id, "mcp.server_needs_attention")
            .await
            .len(),
        1
    );

    // It answers again: connected, and they hear it is back.
    later(&w, x.id, 15).await;
    check.lists(&["get_issue"]);
    assert_eq!(job.run_pass().await.checked, 1);
    let r = read().await;
    assert_eq!(r["status"], "active");
    assert_eq!(r["disconnected_at"], Value::Null);
    for who in ["olga", "adam"] {
        let n = told(&w, who, x.id, "mcp.server_reconnected").await;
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

/// The hosted driver: the schedule lists due orgs, a queue message checks one, and a message for an org that is not
/// due (sent twice, or late) does nothing.
#[tokio::test]
async fn a_queue_message_checks_one_due_org() {
    let check = Arc::new(FakeCheck::default());
    let w = world_checked(check.clone()).await;
    let x = workspace(&w, "queued").await;
    let [s1, s2, _] = x.secrets;
    check.lists(&["get_issue"]);
    connect(&w, x.id, custom("linear", s1)).await;
    connect(&w, x.id, custom("notes", s2)).await;
    let job = Recheck::new(
        w.pg.app_db(PoolSettings::default()),
        check.clone() as Arc<dyn ls_control_plane::mcp_check::McpCheck>,
    );

    later(&w, x.id, 20).await;
    assert!(job.due_orgs(100).await.unwrap().contains(&x.id));
    let pass = job
        .run_org(x.id, std::time::Duration::from_secs(30))
        .await
        .unwrap();
    assert_eq!((pass.orgs, pass.checked, pass.failed), (1, 2, 0));

    // A message whose time is up checks nothing and leaves the org due.
    later(&w, x.id, 20).await;
    let none = job.run_org(x.id, std::time::Duration::ZERO).await.unwrap();
    assert_eq!((none.orgs, none.checked), (0, 0));
    assert!(job.due_orgs(100).await.unwrap().contains(&x.id));
    job.run_org(x.id, std::time::Duration::from_secs(30))
        .await
        .unwrap();

    // Checked: no longer due, and the same message again does nothing.
    assert!(!job.due_orgs(100).await.unwrap().contains(&x.id));
    let again = job
        .run_org(x.id, std::time::Duration::from_secs(30))
        .await
        .unwrap();
    assert_eq!((again.orgs, again.checked), (0, 0));
}

/// An agent's tool list through the gateway also ends a disconnect, and they hear it is back. A server that keeps
/// dropping out is told about at most once every six hours, and a disconnect that was not told has no reconnect note.
#[tokio::test]
async fn a_tool_list_ends_a_disconnect_and_a_flapping_server_is_told_about_once_in_six_hours() {
    let check = Arc::new(FakeCheck::default());
    let w = world_checked(check.clone()).await;
    let x = workspace(&w, "flapping").await;
    let [s1, _, _] = x.secrets;
    check.lists(&["get_issue"]);
    let server = connect(&w, x.id, custom("linear", s1)).await;
    let ci = agent(&w, x.id, "ci", None).await;
    let job = Recheck::new(
        w.pg.app_db(PoolSettings::default()),
        check.clone() as Arc<dyn ls_control_plane::mcp_check::McpCheck>,
    );
    let read = || async {
        as_in(&w, "olga", x.id)
            .get(&format!("{SERVERS}/{server}"))
            .await
            .expect(StatusCode::OK)
            .body
    };
    let drop_out = || async {
        check.fails("upstream_unreachable");
        later(&w, x.id, 15).await;
        assert_eq!(job.run_pass().await.checked, 1);
        later(&w, x.id, 2).await;
        assert_eq!(job.run_pass().await.checked, 1);
        assert_ne!(read().await["disconnected_at"], Value::Null);
    };
    let w = &w;
    let count = |kind: &'static str| async move { told(w, "olga", x.id, kind).await.len() };

    drop_out().await;
    assert_eq!(count("mcp.server_needs_attention").await, 1);

    // An agent lists the server's tools through the gateway: it works, so it is connected and they hear it.
    decisions(
        w,
        x.id,
        server,
        ci,
        serde_json::json!([seen("get_issue", 'a')]),
    )
    .await;
    let r = read().await;
    assert_eq!(r["status"], "active");
    assert_eq!(r["disconnected_at"], Value::Null);
    assert_eq!(count("mcp.server_reconnected").await, 1);

    // It drops out again within six hours, and comes back: no second alert, and no reconnect note for it.
    drop_out().await;
    check.lists(&["get_issue"]);
    later(w, x.id, 15).await;
    assert_eq!(job.run_pass().await.checked, 1);
    assert_eq!(read().await["disconnected_at"], Value::Null);
    assert_eq!(count("mcp.server_needs_attention").await, 1);
    assert_eq!(count("mcp.server_reconnected").await, 1);

    // Six hours after the last alert, a new disconnect is told again.
    let mut c = w.pg.admin().await;
    sql::query("UPDATE mcp_servers SET disconnect_alerted_at = disconnect_alerted_at - interval '7 hours' WHERE id = $1")
        .bind(server)
        .execute(&mut c)
        .await
        .unwrap();
    drop(c);
    drop_out().await;
    assert_eq!(count("mcp.server_needs_attention").await, 2);
}
