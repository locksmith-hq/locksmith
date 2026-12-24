//! Smith MCP status: each server shows whether the gateway can serve it (Active, Paused, Needs sign-in, Failing,
//! Not checked), from its settings and its last check. Owners, admins and stewards check it now; the daily job
//! checks every server that is on; each try is in the audit log.

mod common;

use std::sync::Arc;

use axum::http::StatusCode;
use common::mcp::*;
use ls_control_plane::db::PoolSettings;
use ls_control_plane::db::sql;
use ls_control_plane::mcp_recheck::Recheck;
use serde_json::{Value, json};
use uuid::Uuid;

fn checked_events(ledger: &[(String, String, Option<String>, String)]) -> usize {
    ledger
        .iter()
        .filter(|e| e.0 == "mcp.server_checked")
        .count()
}

#[tokio::test]
async fn a_server_shows_its_status_and_admins_check_it_now() {
    let check = Arc::new(FakeCheck::default());
    let w = world_checked(check.clone()).await;
    let x = workspace(&w, "status").await;
    let [s1, _, _] = x.secrets;
    member(&w, x.id, "carol", "member").await;
    let olga = || as_in(&w, "olga", x.id);

    // Connect checked it: active.
    check.lists(&["get_issue"]);
    let made = olga()
        .post(SERVERS, custom("linear", s1))
        .await
        .expect(StatusCode::CREATED)
        .body;
    assert_eq!(made["status"], "active");
    assert_ne!(made["checked_at"], Value::Null);
    assert_eq!(made["check_problem"], Value::Null);
    let id = w.internal_id(made["id"].as_str().unwrap()).await;
    let now = format!("{SERVERS}/{id}/connection-check");

    // A member reads the status but cannot run a check.
    let seen = as_in(&w, "carol", x.id)
        .get(&format!("{SERVERS}/{id}"))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(seen["status"], "active");
    as_in(&w, "carol", x.id)
        .post(&now, json!({}))
        .await
        .expect(StatusCode::FORBIDDEN);

    // The server stopped answering: Check now says so, in words.
    check.fails("upstream_unreachable");
    let failing = olga()
        .post(&now, json!({}))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(failing["status"], "failing");
    assert!(
        failing["check_problem"]
            .as_str()
            .unwrap()
            .contains("could not reach"),
        "{failing}"
    );
    // The credential's secret cannot be opened: someone has to sign in again.
    check.fails("secret_unusable");
    let r = olga()
        .post(&now, json!({}))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(r["status"], "needs_sign_in");
    check.fails("secret_too_short");
    let r = olga()
        .post(&now, json!({}))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(r["status"], "needs_sign_in");
    assert!(
        r["check_problem"].as_str().unwrap().contains("too short"),
        "{r}"
    );
    // The server refuses the key, or wants an OAuth sign-in: someone has to sign in, and the page says which.
    for (reason, says) in [
        ("upstream_unauthorized", "refused the credential"),
        ("upstream_oauth_required", "OAuth"),
    ] {
        check.fails(reason);
        let r = olga()
            .post(&now, json!({}))
            .await
            .expect(StatusCode::OK)
            .body;
        assert_eq!(r["status"], "needs_sign_in", "{reason}");
        assert!(
            r["check_problem"].as_str().unwrap().contains(says),
            "{reason}: {r}"
        );
    }
    // It answers again: active.
    check.lists(&["get_issue", "create_issue"]);
    let back = olga()
        .post(&now, json!({}))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(back["status"], "active");
    let tools = olga()
        .get(&format!("{SERVERS}/{id}/tools"))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(tools["items"].as_array().unwrap().len(), 2, "{tools}");

    // Paused wins over the last check.
    let paused = olga()
        .patch(&format!("{SERVERS}/{id}"), json!({ "enabled": false }))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(paused["status"], "paused");

    // The secret was deleted: needs sign-in, and Check now does not ask the gateway.
    olga()
        .patch(&format!("{SERVERS}/{id}"), json!({ "enabled": true }))
        .await
        .expect(StatusCode::OK);
    {
        let mut c = w.pg.admin().await;
        sql::query("UPDATE mcp_servers SET secret_id = NULL WHERE id = $1")
            .bind(id)
            .execute(&mut c)
            .await
            .unwrap();
    }
    let ran = check.ran.lock().unwrap().len();
    let r = olga()
        .post(&now, json!({}))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(r["status"], "needs_sign_in");
    assert_eq!(check.ran.lock().unwrap().len(), ran);

    // Connect and the six checks that reached the gateway are each in the audit log.
    assert_eq!(checked_events(&w.ledger(x.id).await), 7);
}

#[tokio::test]
async fn the_daily_job_checks_each_server_that_is_on_and_waits_a_day() {
    let check = Arc::new(FakeCheck::default());
    let w = world_checked(check.clone()).await;
    let x = workspace(&w, "daily").await;
    let [s1, s2, _] = x.secrets;
    let on = connect(&w, x.id, custom("linear", s1)).await;
    let off = connect(&w, x.id, custom("notes", s2)).await;
    as_in(&w, "olga", x.id)
        .patch(&format!("{SERVERS}/{off}"), json!({ "enabled": false }))
        .await
        .expect(StatusCode::OK);
    let job = Recheck::new(
        w.pg.app_db(PoolSettings::default()),
        check.clone() as Arc<dyn ls_control_plane::mcp_check::McpCheck>,
    );

    // Connect put the org on the list a day out: nothing is due yet.
    assert_eq!(job.run_pass().await.orgs, 0);

    // A day later the server that is on is checked; the paused one is not.
    {
        let mut c = w.pg.admin().await;
        sql::query(
            "UPDATE mcp_servers SET checked_at = now() - interval '2 days' WHERE org_id = $1",
        )
        .bind(x.id)
        .execute(&mut c)
        .await
        .unwrap();
        sql::query("UPDATE mcp_server_check_jobs SET due_at = now() WHERE org_id = $1")
            .bind(x.id)
            .execute(&mut c)
            .await
            .unwrap();
    }
    check.fails("upstream_timeout");
    let before = check.ran.lock().unwrap().len();
    let pass = job.run_pass().await;
    assert_eq!((pass.orgs, pass.checked, pass.failed), (1, 1, 0));
    assert_eq!(check.ran.lock().unwrap().len(), before + 1);
    let r = as_in(&w, "olga", x.id)
        .get(&format!("{SERVERS}/{on}"))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(r["status"], "failing");

    // Next due about a day from now, and a second pass does nothing.
    let mut c = w.pg.admin().await;
    let hours: f64 = sql::query_scalar(
        "SELECT (extract(epoch FROM due_at - now()) / 3600)::float8 FROM mcp_server_check_jobs WHERE org_id = $1",
    )
    .bind(x.id)
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert!((23.0..=24.1).contains(&hours), "{hours}");
    assert_eq!(job.run_pass().await.orgs, 0);
    // The job's check is in the audit log as the control plane's.
    let ledger = w.ledger(x.id).await;
    let last = ledger
        .iter()
        .rev()
        .find(|e| e.0 == "mcp.server_checked")
        .unwrap();
    assert!(last.1.contains("control_plane"), "{last:?}");
}

/// Two edges of the daily job: an org whose only server was off leaves the queue, and turning the server back on
/// puts it back; and while a hold stops agents, the job sends no credential and tries the org again later.
#[tokio::test]
async fn the_daily_job_comes_back_for_a_server_turned_on_and_waits_out_a_hold() {
    let check = Arc::new(FakeCheck::default());
    let w = world_checked(check.clone()).await;
    let x = workspace(&w, "daily-edges").await;
    let [s1, _, _] = x.secrets;
    let server = connect(&w, x.id, custom("linear", s1)).await;
    let olga = || as_in(&w, "olga", x.id);
    let job = Recheck::new(
        w.pg.app_db(PoolSettings::default()),
        check.clone() as Arc<dyn ls_control_plane::mcp_check::McpCheck>,
    );
    let due = || async {
        let mut c = w.pg.admin().await;
        sql::query_scalar::<_, Option<f64>>(
            "SELECT (extract(epoch FROM due_at - now()) / 3600)::float8 FROM mcp_server_check_jobs WHERE org_id = $1",
        )
        .bind(x.id)
        .fetch_one(&mut c)
        .await
        .unwrap()
    };
    let make_due = || async {
        let mut c = w.pg.admin().await;
        sql::query("UPDATE mcp_server_check_jobs SET due_at = now() WHERE org_id = $1")
            .bind(x.id)
            .execute(&mut c)
            .await
            .unwrap();
    };

    // Off, a pass finds nothing on and takes the org off the queue.
    olga()
        .patch(&format!("{SERVERS}/{server}"), json!({ "enabled": false }))
        .await
        .expect(StatusCode::OK);
    make_due().await;
    assert_eq!(job.run_pass().await.checked, 0);
    assert_eq!(due().await, None);
    // On again: queued a day out.
    olga()
        .patch(&format!("{SERVERS}/{server}"), json!({ "enabled": true }))
        .await
        .expect(StatusCode::OK);
    let hours = due().await.expect("queued again");
    assert!((23.0..=24.1).contains(&hours), "{hours}");

    // Agents paused: the pass checks nothing and comes back in about an hour.
    olga()
        .put("/v1/orgs/current/agent-pause", json!({ "paused": true }))
        .await
        .expect(StatusCode::OK);
    make_due().await;
    let before = check.ran.lock().unwrap().len();
    let pass = job.run_pass().await;
    assert_eq!((pass.orgs, pass.checked), (1, 0));
    assert_eq!(check.ran.lock().unwrap().len(), before);
    let hours = due().await.expect("tried again later");
    assert!((0.9..=1.1).contains(&hours), "{hours}");
}

/// `last_used_at` is when an agent last used the server through the gateway: a call about to be sent or a skill served,
/// never a refusal, an outcome or another server's call.
#[tokio::test]
async fn a_server_says_when_an_agent_last_used_it() {
    let check = Arc::new(FakeCheck::default());
    let w = world_checked(check.clone()).await;
    let x = workspace(&w, "last-used").await;
    let [s1, s2, _] = x.secrets;
    check.lists(&["get_issue"]);
    let linear = connect(&w, x.id, custom("linear", s1)).await;
    let docs = connect(&w, x.id, custom("docs", s2)).await;
    let bot = agent(&w, x.id, "bot", None).await;
    let w = &w;
    let last_used = |server: Uuid| async move {
        as_in(w, "olga", x.id)
            .get(&format!("{SERVERS}/{server}"))
            .await
            .expect(StatusCode::OK)
            .body["last_used_at"]
            .clone()
    };
    let record = |upstream: &'static str, mut event: Value| async move {
        event["agent_id"] = json!(bot);
        event["upstream"] = json!(upstream);
        gateway(w, x.id)
            .post("/internal/v1/mcp/upstream-calls", event)
            .await
            .expect(StatusCode::CREATED)
            .body["id"]
            .clone()
    };

    // Connecting and checking a server is not a use, and neither is a refused call.
    record(
        "linear",
        json!({ "phase": "call", "tool": "get_issue", "decision": "deny", "outcome": "denied", "reason": "deny" }),
    )
    .await;
    assert_eq!(last_used(linear).await, Value::Null);

    // A call about to be sent is, for its own server only.
    let pending =
        json!({ "phase": "call", "tool": "get_issue", "decision": "allow", "outcome": "pending" });
    let attempt = record("linear", pending.clone()).await;
    let first = last_used(linear).await;
    assert_ne!(first, Value::Null);
    assert_eq!(last_used(docs).await, Value::Null);

    // The outcome and another call within the minute write nothing more.
    record(
        "linear",
        json!({ "phase": "outcome", "tool": "get_issue", "decision": "allow", "outcome": "ok", "attempt_id": attempt }),
    )
    .await;
    record("linear", pending).await;
    assert_eq!(last_used(linear).await, first);

    // Loading a skill is a use too.
    record(
        "docs",
        json!({ "phase": "skill_load", "tool": "skill.review", "decision": "allow", "outcome": "ok" }),
    )
    .await;
    assert_ne!(last_used(docs).await, Value::Null);
}
