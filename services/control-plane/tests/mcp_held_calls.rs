//! Held tool calls and who may skip approval (owner decisions 2026-12-15).
//!
//! A tool whose rule waits for a person is listed to the agent, but each call is refused at once and asked here: the
//! first call opens a request in the agent's person's name and tells who may decide it (owners, admins and the
//! server's stewards, never the person who asked); the same call again joins it. Once a person approves it, the
//! agent's next try passes: once for that exact call, or for a while for the tool. An agent identity has nobody to ask
//! for it. An owner's or admin's own agents need no approval at all.

mod common;

use axum::http::StatusCode;
use common::mcp::*;
use common::people::World;
use serde_json::{Value, json};
use uuid::Uuid;

const HELD: &str = "send_email";

async fn held(w: &World, org: Uuid, server: Uuid, agent: Uuid, args: char) -> Value {
    gateway(w, org)
        .post(
            &format!("/internal/v1/gateway/mcp-servers/{server}/held-calls"),
            json!({ "agent_id": agent, "tool": HELD, "args_sha256": sha(args),
                    "args_preview": { "to": "ana@example.com", "api_key": "••••" } }),
        )
        .await
        .expect(StatusCode::OK)
        .body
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

/// A server everyone may use, whose `send_email` waits for approval for the agents named.
async fn mail(w: &World, org: Uuid, agents: &[Uuid]) -> Uuid {
    let server = connect(w, org, open_server("mail")).await;
    decisions(w, org, server, agents[0], json!([seen(HELD, 'a')])).await;
    review(w, org, server, HELD, "write").await;
    // Everyone may use the server; each named agent's own rule narrows send_email to approval.
    rule(
        w,
        org,
        server,
        json!({ "subject_kind": "everyone", "tools": "all", "effect": "allow" }),
    )
    .await;
    for a in agents {
        rule(
            w,
            org,
            server,
            json!({ "subject_kind": "agent", "subject_id": a, "tools": "named",
                    "tool_names": [HELD], "effect": "approve" }),
        )
        .await;
    }
    server
}

/// What a person decides, as the paid build writes it: approved with a pass for `scope`, or denied.
async fn decide(w: &World, request: &str, state: &str, scope: Option<&str>) {
    let mut c = w.pg.admin().await;
    ls_control_plane::db::sql::query(
        "UPDATE mcp_requests SET state = $2, decided_at = now(), \
           decided_by = (SELECT user_id FROM memberships m WHERE m.org_id = mcp_requests.org_id \
                         AND m.role = 'owner' LIMIT 1), \
           approve_scope = $3, pass_until = CASE WHEN $3 IS NULL THEN NULL ELSE now() + interval '1 hour' END \
         WHERE public_id = $1",
    )
    .bind(request)
    .bind(state)
    .bind(scope)
    .execute(&mut c)
    .await
    .unwrap();
}

#[tokio::test]
async fn a_held_call_asks_the_deciders_once_and_passes_after_approval() {
    let w = world().await;
    let x = workspace(&w, "held").await;
    let adam = member(&w, x.id, "adam", "admin").await;
    let carol = member(&w, x.id, "carol", "member").await;
    let sam = member(&w, x.id, "sam", "member").await;
    let carols = agent(&w, x.id, "carols", Some(carol)).await;
    let server = mail(&w, x.id, &[carols]).await;
    let _ = adam;
    // Sam stewards the server: he may decide its requests.
    let stewards = group_of(&w, x.id, "mail stewards", &[sam]).await;
    w.exec(
        "UPDATE mcp_servers SET steward_group_id = $2 WHERE id = $1",
        &[server, stewards],
    )
    .await;

    // Carol's agent calls the tool: refused for now, a request in Carol's name.
    let first = held(&w, x.id, server, carols, 'b').await;
    assert_eq!(first["outcome"], "waiting", "{first}");
    let request = first["request_id"].as_str().unwrap().to_owned();
    assert!(request.starts_with("mrq_"), "{request}");
    // The same call again joins it.
    let again = held(&w, x.id, server, carols, 'b').await;
    assert_eq!(again["request_id"], request.as_str());

    // Owners, admins and the steward are told, once; Carol, who asked, is not.
    for who in ["olga", "adam", "sam"] {
        let n = told(&w, who, x.id, "mcp.request_opened").await;
        assert_eq!(n.len(), 1, "{who}: {n:?}");
        assert_eq!(n[0]["title"], "carols wants to run a tool on mail");
        assert_eq!(n[0]["payload"]["reason"], "call");
        assert_eq!(n[0]["payload"]["link"], "/access/mcp-requests");
    }
    assert!(
        told(&w, "carol", x.id, "mcp.request_opened")
            .await
            .is_empty()
    );

    // Approved for this one call: the next try passes, once.
    decide(&w, &request, "approved", Some("call")).await;
    assert_eq!(held(&w, x.id, server, carols, 'b').await["outcome"], "pass");
    let after = held(&w, x.id, server, carols, 'b').await;
    assert_eq!(after["outcome"], "waiting");
    assert_ne!(after["request_id"], request.as_str());
    // Other arguments are another call.
    let other = held(&w, x.id, server, carols, 'c').await;
    assert_eq!(other["outcome"], "waiting");

    // Approved for the tool: every call passes while the pass lasts.
    decide(
        &w,
        other["request_id"].as_str().unwrap(),
        "approved",
        Some("tool"),
    )
    .await;
    for args in ['c', 'd', 'e'] {
        assert_eq!(
            held(&w, x.id, server, carols, args).await["outcome"],
            "pass"
        );
    }
}

#[tokio::test]
async fn a_denied_call_is_answered_as_denied_for_a_while() {
    let w = world().await;
    let x = workspace(&w, "denied").await;
    let carol = member(&w, x.id, "carol", "member").await;
    let carols = agent(&w, x.id, "carols", Some(carol)).await;
    let server = mail(&w, x.id, &[carols]).await;
    let first = held(&w, x.id, server, carols, 'b').await;
    let request = first["request_id"].as_str().unwrap();
    decide(&w, request, "denied", None).await;
    let again = held(&w, x.id, server, carols, 'b').await;
    assert_eq!(again["outcome"], "denied");
    assert_eq!(again["request_id"], request);
}

#[tokio::test]
async fn an_ask_nobody_answered_in_time_ends_and_the_next_call_asks_again() {
    let w = world().await;
    let x = workspace(&w, "expired").await;
    let carol = member(&w, x.id, "carol", "member").await;
    let carols = agent(&w, x.id, "carols", Some(carol)).await;
    let server = mail(&w, x.id, &[carols]).await;
    let first = held(&w, x.id, server, carols, 'b').await;
    let first = first["request_id"].as_str().unwrap().to_owned();
    let mut c = w.pg.admin().await;
    ls_control_plane::db::sql::query(
        "UPDATE mcp_requests SET expires_at = now() - interval '1 second' WHERE public_id = $1",
    )
    .bind(&first)
    .execute(&mut c)
    .await
    .unwrap();
    let again = held(&w, x.id, server, carols, 'b').await;
    assert_eq!(again["outcome"], "waiting");
    assert_ne!(again["request_id"], first.as_str());
    let state: String = ls_control_plane::db::sql::query_scalar(
        "SELECT state FROM mcp_requests WHERE public_id = $1",
    )
    .bind(&first)
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert_eq!(state, "expired");
}

#[tokio::test]
async fn an_ask_nobody_answered_ends_on_its_own_and_its_person_hears() {
    let w = world().await;
    let x = workspace(&w, "lapsed").await;
    let carol = member(&w, x.id, "carol", "member").await;
    let carols = agent(&w, x.id, "carols", Some(carol)).await;
    let server = mail(&w, x.id, &[carols]).await;
    let first = held(&w, x.id, server, carols, 'b').await;
    let first = first["request_id"].as_str().unwrap().to_owned();
    let mut c = w.pg.admin().await;
    ls_control_plane::db::sql::query(
        "UPDATE mcp_requests SET expires_at = now() - interval '1 second' WHERE public_id = $1",
    )
    .bind(&first)
    .execute(&mut c)
    .await
    .unwrap();
    // No call comes again: the fan-out pass ends it and tells carol, once.
    let heard = told(&w, "carol", x.id, "mcp.request_decided").await;
    assert_eq!(heard.len(), 1, "{heard:?}");
    assert!(
        heard[0]["title"].as_str().unwrap().ends_with("expired"),
        "{heard:?}"
    );
    assert_eq!(
        told(&w, "carol", x.id, "mcp.request_decided").await.len(),
        1
    );
    let state: String = ls_control_plane::db::sql::query_scalar(
        "SELECT state FROM mcp_requests WHERE public_id = $1",
    )
    .bind(&first)
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert_eq!(state, "expired");
}

#[tokio::test]
async fn a_agent_identity_has_nobody_to_ask_for_it() {
    let w = world().await;
    let x = workspace(&w, "service").await;
    let ci = agent(&w, x.id, "ci", None).await;
    let server = mail(&w, x.id, &[ci]).await;
    let answer = held(&w, x.id, server, ci, 'b').await;
    assert_eq!(answer["outcome"], "no_approver");
    assert_eq!(answer["request_id"], Value::Null);
}

#[tokio::test]
async fn an_owners_or_admins_own_agent_needs_no_approval() {
    let w = world().await;
    let x = workspace(&w, "managers").await;
    let adam = member(&w, x.id, "adam", "admin").await;
    let olga: Uuid = {
        let mut c = w.pg.admin().await;
        ls_control_plane::db::sql::query_scalar(
            "SELECT user_id FROM memberships WHERE org_id = $1 AND role = 'owner'",
        )
        .bind(x.id)
        .fetch_one(&mut c)
        .await
        .unwrap()
    };
    let carol = member(&w, x.id, "carol", "member").await;
    let olgas = agent(&w, x.id, "olgas", Some(olga)).await;
    let adams = agent(&w, x.id, "adams", Some(adam)).await;
    let carols = agent(&w, x.id, "carols", Some(carol)).await;
    let server = mail(&w, x.id, &[olgas, adams, carols]).await;
    for (a, want) in [(olgas, "allow"), (adams, "allow"), (carols, "approve")] {
        let got = by_tool(&decisions(&w, x.id, server, a, json!([seen(HELD, 'a')])).await);
        assert_eq!(got[HELD].0, want, "{got:?}");
    }
    assert_eq!(held(&w, x.id, server, adams, 'b').await["outcome"], "pass");
}

#[tokio::test]
async fn a_held_call_is_checked_before_it_is_stored() {
    let w = world().await;
    let x = workspace(&w, "checks").await;
    let carol = member(&w, x.id, "carol", "member").await;
    let carols = agent(&w, x.id, "carols", Some(carol)).await;
    let server = mail(&w, x.id, &[carols]).await;
    let uri = format!("/internal/v1/gateway/mcp-servers/{server}/held-calls");
    let many: serde_json::Map<String, Value> =
        (0..21).map(|i| (format!("a{i}"), json!(i))).collect();
    for body in [
        json!({ "agent_id": carols, "tool": "bad name", "args_sha256": sha('a'), "args_preview": {} }),
        json!({ "agent_id": carols, "tool": HELD, "args_sha256": "ABC", "args_preview": {} }),
        json!({ "agent_id": carols, "tool": HELD, "args_sha256": sha('a'), "args_preview": many }),
    ] {
        assert_eq!(
            gateway(&w, x.id).post(&uri, body.clone()).await.status,
            StatusCode::BAD_REQUEST,
            "{body}"
        );
    }
    // A person cannot ask the gateway's question.
    assert!(
        !as_in(&w, "carol", x.id)
            .post(
                &uri,
                json!({ "agent_id": carols, "tool": HELD, "args_sha256": sha('a'), "args_preview": {} })
            )
            .await
            .status
            .is_success()
    );
}
