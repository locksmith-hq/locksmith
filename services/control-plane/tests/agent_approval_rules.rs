//! Who lets a held relay call through: whoever may change the limit that held it, so an agent's own user never
//! approves past a limit an owner or admin set (roadmap docs/design/enterprise-custom-roles.md, CR-10).

mod common;

use axum::http::StatusCode;
use common::mcp::*;
use common::people::World;
use ls_control_plane::db::sql;
use serde_json::{Value, json};
use uuid::Uuid;

const APPROVALS: &str = "/v1/agent-approvals";

fn rules(rules: Value) -> Value {
    json!({ "limits": { "v": 1, "rules": rules } })
}

/// A limit that asks first for a refund and lets the rest through.
fn asks() -> Value {
    rules(json!([
        { "effect": "approve", "methods": ["POST"], "paths": ["/v1/refunds"] },
        { "effect": "allow" },
    ]))
}

/// The gateway holds a call; returns `(outcome, approval)`.
async fn hold(w: &World, org: Uuid, agent: Uuid, secret: Uuid, call: char) -> (String, String) {
    let r = gateway(w, org)
        .post(
            "/internal/v1/gateway/relay-approvals",
            json!({
                "agent_id": agent, "secret_id": secret, "rule_sha256": "a".repeat(64),
                "payload_sha256": call.to_string().repeat(64),
                "preview": { "method": "POST", "host": "api.stripe.com", "path": "/v1/refunds" },
            }),
        )
        .await
        .expect(StatusCode::OK);
    let text = |k: &str| r.body[k].as_str().unwrap_or_default().to_owned();
    (text("outcome"), text("approval_id"))
}

/// Carol's agent holds a grant on the workspace's first key. Returns the workspace, agent and the grant's path.
async fn start() -> (World, Org, Uuid, String) {
    let w = world().await;
    let x = workspace(&w, "asks").await;
    let carol = member(&w, x.id, "carol", "member").await;
    member(&w, x.id, "adam", "admin").await;
    let bot = agent(&w, x.id, "bot", Some(carol)).await;
    let grant = as_in(&w, "olga", x.id)
        .post(
            &format!("/v1/agents/{bot}/grants"),
            json!({ "secret_id": x.secrets[0], "mode": "relay" }),
        )
        .await
        .expect(StatusCode::CREATED);
    let grant = format!(
        "/v1/agents/{bot}/grants/{}/limits",
        grant.body["id"].as_str().unwrap()
    );
    (w, x, bot, grant)
}

async fn put(w: &World, who: &str, org: Uuid, path: &str, body: Value) {
    as_in(w, who, org)
        .put(path, body)
        .await
        .expect(StatusCode::OK);
}

/// Whether `who` is told they can approve, and what approving answers.
async fn approves(w: &World, who: &str, org: Uuid, approval: &str, body: Value) -> StatusCode {
    let list = as_in(w, who, org)
        .get(&format!("{APPROVALS}?state=open"))
        .await
        .expect(StatusCode::OK);
    let told = list.body["items"][0]["can_approve"].as_bool().unwrap();
    let r = as_in(w, who, org)
        .post(&format!("{APPROVALS}/{approval}/approve"), body)
        .await;
    assert_eq!(told, r.status == StatusCode::OK, "{}", r.body);
    r.status
}

async fn told(w: &World, who: &str, org: Uuid) -> usize {
    told_of(w, who, org, "agent.approval_requested").await
}

async fn told_of(w: &World, who: &str, org: Uuid, kind: &str) -> usize {
    let page = as_in(w, who, org)
        .get("/v1/notifications")
        .await
        .expect(StatusCode::OK);
    page.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|i| i["kind"] == kind)
        .count()
}

#[tokio::test]
async fn a_user_approves_what_their_own_limit_holds() {
    let (w, x, bot, _) = start().await;
    put(
        &w,
        "carol",
        x.id,
        &format!("/v1/agents/{bot}/limits"),
        asks(),
    )
    .await;
    let (_, held) = hold(&w, x.id, bot, x.secrets[0], '1').await;
    assert_eq!(told(&w, "carol", x.id).await, 1);
    assert_eq!(told(&w, "adam", x.id).await, 0);
    let ok = approves(&w, "carol", x.id, &held, json!({})).await;
    assert_eq!(ok, StatusCode::OK);
    assert_eq!(hold(&w, x.id, bot, x.secrets[0], '1').await.0, "pass");
}

/// The gateway's own record that it refused a call to wait for an approval.
async fn refused(w: &World, org: Uuid, agent: Uuid, secret: Uuid) {
    gateway(w, org)
        .post(
            "/internal/v1/audit/events",
            json!({
                "kind": "relay.denied", "outcome": "denied", "refused_by": "approval_required",
                "agent_id": agent, "secret_id": secret,
            }),
        )
        .await
        .expect(StatusCode::CREATED);
}

#[tokio::test]
async fn a_held_call_is_told_once() {
    let (w, x, bot, grant) = start().await;
    put(&w, "olga", x.id, &grant, asks()).await;
    // Nobody could be asked: the refusal itself is the only word of it.
    refused(&w, x.id, bot, x.secrets[0]).await;
    assert_eq!(told_of(&w, "olga", x.id, "relay.denied").await, 1);
    // An approval was opened: it says so, and the refusal (and the agent's retry) adds nothing.
    hold(&w, x.id, bot, x.secrets[0], '1').await;
    refused(&w, x.id, bot, x.secrets[0]).await;
    refused(&w, x.id, bot, x.secrets[0]).await;
    assert_eq!(told(&w, "olga", x.id).await, 1);
    assert_eq!(told_of(&w, "olga", x.id, "relay.denied").await, 1);
    // Another key's refusal is not that call.
    refused(&w, x.id, bot, x.secrets[1]).await;
    assert_eq!(told_of(&w, "olga", x.id, "relay.denied").await, 2);
}

#[tokio::test]
async fn a_user_only_refuses_what_an_admins_limit_holds() {
    for on_the_grant in [false, true] {
        let (w, x, bot, grant) = start().await;
        let agents = format!("/v1/agents/{bot}/limits");
        let path = if on_the_grant { &grant } else { &agents };
        put(&w, "adam", x.id, path, asks()).await;
        if on_the_grant {
            // A wider limit of carol's own, in front of the admin's, changes nothing.
            let all = rules(json!([{ "effect": "approve" }]));
            put(&w, "carol", x.id, &agents, all).await;
        }
        let (_, held) = hold(&w, x.id, bot, x.secrets[0], '1').await;
        // Both hear about it: carol may refuse, an admin decides.
        for who in ["carol", "adam", "olga"] {
            assert_eq!(told(&w, who, x.id).await, 1, "{who}");
        }
        for body in [json!({}), json!({ "scope": "rule", "hours": 1 })] {
            let r = approves(&w, "carol", x.id, &held, body).await;
            assert_eq!(r, StatusCode::FORBIDDEN);
        }
        as_in(&w, "carol", x.id)
            .post(&format!("{APPROVALS}/{held}/deny"), json!({}))
            .await
            .expect(StatusCode::OK);
        let (_, held) = hold(&w, x.id, bot, x.secrets[0], '2').await;
        let ok = approves(&w, "adam", x.id, &held, json!({})).await;
        assert_eq!(ok, StatusCode::OK);
        assert_eq!(hold(&w, x.id, bot, x.secrets[0], '2').await.0, "pass");
    }
}

#[tokio::test]
async fn an_admins_limit_that_asks_nothing_leaves_the_users_own_to_them() {
    let (w, x, bot, grant) = start().await;
    let reads = rules(json!([{ "effect": "allow", "methods": ["GET", "POST"] }]));
    put(&w, "adam", x.id, &grant, reads).await;
    put(
        &w,
        "carol",
        x.id,
        &format!("/v1/agents/{bot}/limits"),
        asks(),
    )
    .await;
    let (_, held) = hold(&w, x.id, bot, x.secrets[0], '1').await;
    let ok = approves(&w, "carol", x.id, &held, json!({})).await;
    assert_eq!(ok, StatusCode::OK);
}

#[tokio::test]
async fn an_admins_new_limit_ends_what_the_user_let_through() {
    for on_the_grant in [false, true] {
        let (w, x, bot, grant) = start().await;
        let agents = format!("/v1/agents/{bot}/limits");
        put(&w, "carol", x.id, &agents, asks()).await;
        let (_, held) = hold(&w, x.id, bot, x.secrets[0], '1').await;
        let rule = json!({ "scope": "rule", "hours": 24 });
        let ok = approves(&w, "carol", x.id, &held, rule).await;
        assert_eq!(ok, StatusCode::OK);
        assert_eq!(hold(&w, x.id, bot, x.secrets[0], '2').await.0, "pass");
        // Her own change ends nothing; the admin's does.
        put(&w, "carol", x.id, &agents, asks()).await;
        assert_eq!(hold(&w, x.id, bot, x.secrets[0], '2').await.0, "pass");
        let path = if on_the_grant { &grant } else { &agents };
        put(&w, "adam", x.id, path, asks()).await;
        assert_eq!(hold(&w, x.id, bot, x.secrets[0], '2').await.0, "waiting");
    }
}

#[tokio::test]
async fn a_users_own_grant_does_not_hide_an_admins_limit_on_the_project() {
    let w = world().await;
    let x = workspace(&w, "hides").await;
    let carol = member(&w, x.id, "carol", "member").await;
    member(&w, x.id, "adam", "admin").await;
    // An agent identity carol registered, with the whole project from an admin.
    let bot = agent(&w, x.id, "bot", None).await;
    let mut c = w.pg.admin().await;
    sql::query("UPDATE agents SET created_by = $2 WHERE id = $1")
        .bind(bot)
        .bind(carol)
        .execute(&mut c)
        .await
        .unwrap();
    let project: Uuid = sql::query_scalar(
        "INSERT INTO agent_grants (public_id, org_id, agent_id, project_id, mode) \
         SELECT new_public_id('sgr'), org_id, $2, project_id, 'relay' FROM secrets WHERE id = $1 RETURNING id",
    )
    .bind(x.secrets[0])
    .bind(bot)
    .fetch_one(&mut c)
    .await
    .unwrap();
    sql::query(
        "INSERT INTO project_members (org_id, project_id, user_id, role) \
         SELECT org_id, project_id, $2, 'developer' FROM secrets WHERE id = $1",
    )
    .bind(x.secrets[0])
    .bind(carol)
    .execute(&mut c)
    .await
    .unwrap();
    let limits = |grant: &str| format!("/v1/agents/{bot}/grants/{grant}/limits");
    put(&w, "adam", x.id, &limits(&project.to_string()), asks()).await;
    let own = as_in(&w, "carol", x.id)
        .post(
            &format!("/v1/agents/{bot}/grants"),
            json!({ "secret_id": x.secrets[0], "mode": "relay" }),
        )
        .await
        .expect(StatusCode::CREATED);
    let own = own.body["id"].as_str().unwrap();

    // The grants the gateway limits this key by.
    let limited_by = async || {
        let r = gateway(&w, x.id)
            .get(&format!("/internal/v1/agents/{bot}/grants"))
            .await
            .expect(StatusCode::OK);
        let items = r.body["items"].as_array().unwrap().clone();
        let key = items
            .iter()
            .find(|i| i["secret_id"] == json!(x.secrets[0]))
            .unwrap()
            .clone();
        assert_eq!(key["grant_id"], own);
        assert_eq!(
            key["limits"].as_array().unwrap().len(),
            key["limit_grants"].as_array().unwrap().len()
        );
        key["limit_grants"].clone()
    };
    assert_eq!(limited_by().await, json!([project]));
    // Her own limits on her grant come on top, not instead.
    let all = rules(json!([{ "effect": "allow" }]));
    put(&w, "carol", x.id, &limits(own), all.clone()).await;
    assert_eq!(limited_by().await, json!([own, project]));
    let (_, held) = hold(&w, x.id, bot, x.secrets[0], '1').await;
    let r = approves(&w, "carol", x.id, &held, json!({})).await;
    assert_eq!(r, StatusCode::FORBIDDEN);

    // An admin's own limits on that key are the exception: they take the project's place, for the approval too.
    put(&w, "adam", x.id, &limits(own), all).await;
    assert_eq!(limited_by().await, json!([own]));
    let ok = approves(&w, "carol", x.id, &held, json!({})).await;
    assert_eq!(ok, StatusCode::OK);
}
