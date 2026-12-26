//! Who lets a held relay call through: whoever may change the limit that held it, so an agent's own user never
//! approves past a limit an owner or admin set (roadmap docs/design/enterprise-custom-roles.md, CR-10).

mod common;

use std::sync::Arc;

use axum::http::StatusCode;
use common::mcp::*;
use common::people::World;
use ls_control_plane::auth::ServiceToken;
use ls_control_plane::authz::Permission;
use ls_control_plane::db::sql;
use ls_control_plane::notify::mailer::{MailFuture, Mailer, OutboundMail};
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
    hold_to(w, org, agent, secret, call, "POST", Some('b')).await
}

/// [`hold`] for a call of `method` whose method, origin and path have the hash `target`.
async fn hold_to(
    w: &World,
    org: Uuid,
    agent: Uuid,
    secret: Uuid,
    call: char,
    method: &str,
    target: Option<char>,
) -> (String, String) {
    let r = gateway(w, org)
        .post(
            "/internal/v1/gateway/relay-approvals",
            json!({
                "agent_id": agent, "secret_id": secret, "rule_sha256": "a".repeat(64),
                "payload_sha256": call.to_string().repeat(64),
                "target_sha256": target.map(|t| t.to_string().repeat(64)),
                "preview": { "method": method, "host": "api.stripe.com", "path": "/v1/refunds" },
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

#[tokio::test]
async fn an_approval_for_a_while_covers_one_method_host_and_path() {
    let (w, x, bot, _) = start().await;
    let agents = format!("/v1/agents/{bot}/limits");
    put(&w, "carol", x.id, &agents, asks()).await;
    let key = x.secrets[0];
    let (_, held) = hold(&w, x.id, bot, key, '1').await;
    let rule = json!({ "scope": "rule", "hours": 1 });
    let ok = approves(&w, "carol", x.id, &held, rule.clone()).await;
    assert_eq!(ok, StatusCode::OK);
    // Another body goes through; another address asks, though the same rule holds it.
    assert_eq!(hold(&w, x.id, bot, key, '2').await.0, "pass");
    let (outcome, other) = hold_to(&w, x.id, bot, key, '3', "POST", Some('c')).await;
    assert_eq!(outcome, "waiting");
    as_in(&w, "carol", x.id)
        .post(&format!("{APPROVALS}/{other}/deny"), json!({}))
        .await
        .expect(StatusCode::OK);

    // A delete, and a call whose gateway does not say what it acts on, are approved one at a time.
    for (call, method, target) in [('4', "DELETE", Some('e')), ('5', "POST", None)] {
        let (_, held) = hold_to(&w, x.id, bot, key, call, method, target).await;
        let list = as_in(&w, "carol", x.id)
            .get(&format!("{APPROVALS}?state=open"))
            .await
            .expect(StatusCode::OK);
        assert_eq!(list.body["items"][0]["can_approve_for_a_while"], false);
        let approve = format!("{APPROVALS}/{held}/approve");
        as_in(&w, "carol", x.id)
            .post(&approve, rule.clone())
            .await
            .expect(StatusCode::BAD_REQUEST);
        as_in(&w, "carol", x.id)
            .post(&approve, json!({}))
            .await
            .expect(StatusCode::OK);
        let (outcome, _) = hold_to(&w, x.id, bot, key, call, method, target).await;
        assert_eq!(outcome, "pass");
        let (outcome, _) = hold_to(&w, x.id, bot, key, call, method, target).await;
        assert_eq!(outcome, "waiting");
        as_in(&w, "carol", x.id)
            .post(
                &format!("{APPROVALS}/{}/deny", open(&w, x.id).await),
                json!({}),
            )
            .await
            .expect(StatusCode::OK);
    }
}

/// What the gateway is told of an approval when `agent` asks.
async fn status_of(w: &World, org: Uuid, agent: Uuid, approval: &str) -> String {
    let r = gateway(w, org)
        .post(
            "/internal/v1/gateway/relay-approvals/status",
            json!({ "agent_id": agent, "approval_id": approval }),
        )
        .await;
    if r.status == StatusCode::NOT_FOUND {
        return "unknown".into();
    }
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    r.body["state"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn an_agent_reads_how_its_own_approval_stands_and_no_other_agents() {
    let (w, x, bot, _) = start().await;
    put(
        &w,
        "carol",
        x.id,
        &format!("/v1/agents/{bot}/limits"),
        asks(),
    )
    .await;
    let key = x.secrets[0];
    let (_, first) = hold(&w, x.id, bot, key, '1').await;
    assert_eq!(status_of(&w, x.id, bot, &first).await, "waiting");
    // Its notification opens the approval itself.
    let inbox = as_in(&w, "carol", x.id)
        .get("/v1/notifications")
        .await
        .expect(StatusCode::OK);
    assert_eq!(
        inbox.body["items"][0]["payload"]["link"],
        // The test client reads public ids back as uuids.
        format!("/access/approvals/{}", w.pg.internal_id(&first).await)
    );
    let other = agent(&w, x.id, "other", None).await;
    assert_eq!(status_of(&w, x.id, other, &first).await, "unknown");
    assert_eq!(
        status_of(&w, x.id, bot, "apv_00000000000000").await,
        "unknown"
    );
    let ok = approves(&w, "carol", x.id, &first, json!({})).await;
    assert_eq!(ok, StatusCode::OK);
    assert_eq!(status_of(&w, x.id, bot, &first).await, "approved");
    // Used: it lets nothing through any more.
    assert_eq!(hold(&w, x.id, bot, key, '1').await.0, "pass");
    assert_eq!(status_of(&w, x.id, bot, &first).await, "expired");
    let (_, second) = hold(&w, x.id, bot, key, '2').await;
    as_in(&w, "carol", x.id)
        .post(&format!("{APPROVALS}/{second}/deny"), json!({}))
        .await
        .expect(StatusCode::OK);
    assert_eq!(status_of(&w, x.id, bot, &second).await, "denied");
}

#[tokio::test]
async fn an_approval_for_a_while_lasts_from_15_minutes_to_a_day() {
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
    for bad in [
        json!({ "scope": "rule", "minutes": 14 }),
        json!({ "scope": "rule", "minutes": 1441 }),
        json!({ "scope": "rule", "minutes": 15, "hours": 1 }),
        json!({ "scope": "rule", "hours": 0 }),
        json!({ "scope": "call", "minutes": 15 }),
    ] {
        as_in(&w, "carol", x.id)
            .post(&format!("{APPROVALS}/{held}/approve"), bad)
            .await
            .expect(StatusCode::BAD_REQUEST);
    }
    let quarter = json!({ "scope": "rule", "minutes": 15 });
    let r = as_in(&w, "carol", x.id)
        .post(&format!("{APPROVALS}/{held}/approve"), quarter)
        .await
        .expect(StatusCode::OK);
    let at = |k: &str| {
        time::OffsetDateTime::parse(
            r.body[k].as_str().unwrap(),
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap()
    };
    assert_eq!(
        at("pass_until") - at("decided_at"),
        time::Duration::minutes(15)
    );
}

#[tokio::test]
async fn the_ledger_names_the_approval_of_a_call_and_who_gave_it() {
    let (w, x, bot, _) = start().await;
    put(
        &w,
        "carol",
        x.id,
        &format!("/v1/agents/{bot}/limits"),
        asks(),
    )
    .await;
    let key = x.secrets[0];
    let (_, held) = hold(&w, x.id, bot, key, '1').await;
    let append = async |approval: &str| {
        gateway(&w, x.id)
            .post(
                "/internal/v1/audit/events",
                json!({
                    "kind": "relay.attempt", "outcome": "pending", "agent_id": bot, "secret_id": key,
                    "approval_id": approval,
                }),
            )
            .await
            .expect(StatusCode::CREATED);
        let list = as_in(&w, "olga", x.id)
            .get("/v1/audit/events?kind=relay.attempt&limit=1")
            .await
            .expect(StatusCode::OK);
        list.body["items"][0]["attrs"].clone()
    };
    // Nobody gave it yet: the call is recorded, the approval is not.
    assert!(append(&held).await["request_id"].is_null());
    let ok = approves(&w, "carol", x.id, &held, json!({})).await;
    assert_eq!(ok, StatusCode::OK);
    let attrs = append(&held).await;
    let approval = w.pg.internal_id(&held).await.to_string();
    assert_eq!(attrs["request_id"]["id"], approval, "{attrs}");
    let by = attrs["approved_by"]["id"].as_str().unwrap();
    assert!(by.starts_with("usr_"), "{attrs}");
    // A refusal names none.
    gateway(&w, x.id)
        .post(
            "/internal/v1/audit/events",
            json!({
                "kind": "relay.denied", "outcome": "denied", "agent_id": bot, "secret_id": key,
                "approval_id": held,
            }),
        )
        .await
        .expect(StatusCode::BAD_REQUEST);
}

/// The one open approval.
async fn open(w: &World, org: Uuid) -> String {
    let list = as_in(w, "olga", org)
        .get(&format!("{APPROVALS}?state=open"))
        .await
        .expect(StatusCode::OK);
    let items = list.body["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{}", list.body);
    items[0]["id"].as_str().unwrap().to_owned()
}

/// A mailer that keeps the last text it was given.
#[derive(Default)]
struct Mailbox(std::sync::Mutex<String>);

impl Mailer for Mailbox {
    fn kind(&self) -> &'static str {
        "test"
    }

    fn send<'a>(&'a self, mail: &'a OutboundMail) -> MailFuture<'a> {
        Box::pin(async move {
            *self.0.lock().unwrap() = mail.text.clone();
            Ok(())
        })
    }
}

#[tokio::test]
async fn approving_a_production_delete_takes_a_fresh_code_from_a_user_with_two_factor() {
    let mail = std::sync::Arc::new(Mailbox::default());
    let mailer: std::sync::Arc<dyn Mailer> = mail.clone();
    let w = World::start_with(|s| {
        s.with_service_token(ServiceToken::new(TOKEN.into()))
            .with_mailer(mailer)
    })
    .await;
    let x = workspace(&w, "asks").await;
    let carol = member(&w, x.id, "carol", "member").await;
    let bot = agent(&w, x.id, "bot", Some(carol)).await;
    let key = x.secrets[0];
    let production = async |on: bool| {
        sql::query(
            "UPDATE environments e SET production = $2 FROM secrets k \
             WHERE k.id = $1 AND e.id = k.environment_id",
        )
        .bind(key)
        .bind(on)
        .execute(&mut w.pg.admin().await)
        .await
        .unwrap();
    };
    production(true).await;
    let approve = async |call: char, method: &str| {
        let (_, held) = hold_to(&w, x.id, bot, key, call, method, Some('b')).await;
        as_in(&w, "carol", x.id)
            .post(&format!("{APPROVALS}/{held}/approve"), json!({}))
            .await
    };
    // Without two-factor authentication nothing is asked.
    approve('1', "DELETE").await.expect(StatusCode::OK);

    // Carol turns it on and signs in with a code: that code is fresh, so it counts.
    w.exec(
        "UPDATE users SET email_code_on = true WHERE id = $1",
        &[carol],
    )
    .await;
    let me = || w.as_("carol");
    me().post("/v1/me/sign-in-code", json!({}))
        .await
        .expect(StatusCode::OK);
    let text = mail.0.lock().unwrap().clone();
    let at = text.find("Enter ").unwrap() + "Enter ".len();
    me().post(
        "/v1/me/sign-in-code/verify",
        json!({ "code": &text[at..at + 6] }),
    )
    .await
    .expect(StatusCode::OK);
    approve('2', "DELETE").await.expect(StatusCode::OK);

    // An hour later it is asked for again, for a delete in production and nothing else.
    w.exec(
        "UPDATE proven_sign_ins SET proven_at = now() - interval '1 hour' WHERE user_id = $1",
        &[carol],
    )
    .await;
    let r = approve('3', "DELETE").await;
    problem(&r, StatusCode::FORBIDDEN, "step-up-required");
    assert_eq!(
        hold_to(&w, x.id, bot, key, '3', "DELETE", Some('b'))
            .await
            .0,
        "waiting"
    );
    approve('4', "POST").await.expect(StatusCode::OK);
    // The same for a push that may lose commits and for cloud credentials, not for a push that only adds.
    for (call, preview, asked) in [
        ('a', push(&["force"]), true),
        ('b', push(&["update", "delete"]), true),
        ('c', cloud(), true),
        ('d', push(&["update"]), false),
        ('e', push(&["create"]), false),
    ] {
        let r = held(&w, x.id, bot, key, &preview, call).await;
        let id = r.expect(StatusCode::OK).body["approval_id"].clone();
        let r = as_in(&w, "carol", x.id)
            .post(
                &format!("{APPROVALS}/{}/approve", id.as_str().unwrap()),
                json!({}),
            )
            .await;
        if asked {
            problem(&r, StatusCode::FORBIDDEN, "step-up-required");
        } else {
            r.expect(StatusCode::OK);
        }
    }
    production(false).await;
    approve('5', "DELETE").await.expect(StatusCode::OK);

    // The key is now the username of a binding whose password is in production: naming the username does not avoid the
    // code.
    let password = {
        let mut m = w.pg.make(x.id).await;
        let env = m.place("live", "production").await.env;
        m.secret(env, "password").await
    };
    w.exec(
        "UPDATE environments e SET production = true FROM secrets k WHERE k.id = $1 AND e.id = k.environment_id",
        &[password],
    )
    .await;
    as_in(&w, "olga", x.id)
        .post(
            "/v1/gateway-bindings",
            json!({ "kind": "http", "name": "basic", "spec": {
                "secret_id": password, "origin": "https://api.stripe.com", "auth": "basic",
                "username": { "secret_id": key },
            } }),
        )
        .await
        .expect(StatusCode::CREATED);
    let r = approve('6', "DELETE").await;
    problem(&r, StatusCode::FORBIDDEN, "step-up-required");
}

/// The gateway's own record that it refused a call to wait for an approval.
async fn refused(w: &World, org: Uuid, agent: Uuid, secret: Uuid) {
    refused_as(w, org, agent, secret, "relay.denied").await;
}

async fn refused_as(w: &World, org: Uuid, agent: Uuid, secret: Uuid, kind: &str) {
    gateway(w, org)
        .post(
            "/internal/v1/audit/events",
            json!({
                "kind": kind, "outcome": "denied", "refused_by": "approval_required",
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
    // A push is told the same way.
    refused_as(&w, x.id, bot, x.secrets[0], "git.denied").await;
    assert_eq!(told_of(&w, "olga", x.id, "git.denied").await, 0);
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

/// Limits that ask before every kind of access, and let every HTTP call through.
fn asks_kinds() -> Value {
    json!({ "limits": { "v": 2, "rules": [], "git": "approve_push", "databases": "approve", "cloud": "approve",
                        "mcp": "rules" } })
}

fn push(changes: &[&str]) -> Value {
    let updates: Vec<Value> = changes
        .iter()
        .map(|c| json!({ "ref": "refs/heads/main", "old": "a".repeat(40), "new": "b".repeat(40), "change": c }))
        .collect();
    json!({ "method": "PUSH", "host": "github.com", "path": "/acme/widgets",
            "action": { "kind": "git_push", "updates": updates, "options": ["ci.skip"] } })
}

fn database() -> Value {
    json!({ "method": "CONNECT", "host": "db.example.com", "path": "/app",
            "action": { "kind": "database", "database": "app", "role": "app_rw" } })
}

fn ssh() -> Value {
    json!({ "method": "CONNECT", "host": "web-1.example.com", "path": "/",
            "action": { "kind": "ssh", "user": "deploy", "port": 22 } })
}

fn cloud() -> Value {
    json!({ "method": "ASSUME", "host": "sts.amazonaws.com", "path": "/arn:aws:iam::123456789012:role/deploy",
            "action": { "kind": "cloud_credentials", "provider": "aws", "region": "us-east-1", "duration_secs": 900,
                        "role": "arn:aws:iam::123456789012:role/deploy", "allows": ["s3:GetObject"] } })
}

/// The gateway holds something of the agent that `preview` says.
async fn held(
    w: &World,
    org: Uuid,
    agent: Uuid,
    secret: Uuid,
    preview: &Value,
    call: char,
) -> common::people::Reply {
    gateway(w, org)
        .post(
            "/internal/v1/gateway/relay-approvals",
            json!({ "agent_id": agent, "secret_id": secret, "rule_sha256": "a".repeat(64),
                    "payload_sha256": call.to_string().repeat(64), "target_sha256": "b".repeat(64),
                    "preview": preview }),
        )
        .await
}

#[tokio::test]
async fn each_kind_of_access_is_approved_on_its_own_terms() {
    let (w, x, bot, _) = start().await;
    let agents = format!("/v1/agents/{bot}/limits");
    put(&w, "carol", x.id, &agents, asks_kinds()).await;
    let key = x.secrets[0];
    let production = async |on: bool| {
        w.exec(
            if on {
                "UPDATE environments e SET production = true FROM secrets k WHERE k.id = $1 AND e.id = k.environment_id"
            } else {
                "UPDATE environments e SET production = false FROM secrets k WHERE k.id = $1 AND e.id = k.environment_id"
            },
            &[key],
        )
        .await;
    };
    let mut call = '0';
    // What it is, in production or not, and whether it can be approved once and for a while.
    for (preview, kind, in_production, once, a_while) in [
        (push(&["update"]), "git_push", false, true, false),
        (push(&["delete"]), "git_push", true, true, false),
        (database(), "database", false, false, true),
        (database(), "database", true, false, true),
        (ssh(), "ssh", false, false, true),
        (ssh(), "ssh", true, false, true),
        (cloud(), "cloud_credentials", false, true, true),
        (cloud(), "cloud_credentials", true, true, false),
    ] {
        production(in_production).await;
        for (scope, allowed) in [("call", once), ("rule", a_while)] {
            // Every action is another one, so that no earlier answer decides it.
            call = char::from_u32(call as u32 + 1).unwrap();
            // One hash digit is not enough for them all, and the row goes away after each.
            let call = char::from_digit((call as u32 - '0' as u32) % 16, 16).unwrap();
            let r = held(&w, x.id, bot, key, &preview, call).await;
            let id = r.expect(StatusCode::OK).body["approval_id"].clone();
            let Some(id) = id.as_str() else {
                panic!("not held: {kind} {call}")
            };
            let list = as_in(&w, "carol", x.id)
                .get(&format!("{APPROVALS}?state=open"))
                .await
                .expect(StatusCode::OK);
            let shown = &list.body["items"][0];
            assert_eq!(shown["kind"], kind);
            assert_eq!(shown["can_approve_once"], once, "{kind}");
            assert_eq!(shown["can_approve_for_a_while"], a_while, "{kind}");
            assert_eq!(shown["preview"]["action"]["kind"], kind);
            let body = match scope {
                "rule" => json!({ "scope": "rule", "minutes": 15 }),
                _ => json!({ "scope": "call" }),
            };
            let r = as_in(&w, "carol", x.id)
                .post(&format!("{APPROVALS}/{id}/approve"), body)
                .await;
            let want = if allowed {
                StatusCode::OK
            } else {
                StatusCode::BAD_REQUEST
            };
            assert_eq!(r.status, want, "{kind} {scope}: {}", r.body);
            let after = held(&w, x.id, bot, key, &preview, call).await;
            let outcome = if allowed { "pass" } else { "waiting" };
            assert_eq!(after.body["outcome"], outcome, "{kind} {scope}");
            // Take it away for the next one.
            w.exec("DELETE FROM agent_approvals WHERE org_id = $1", &[x.id])
                .await;
        }
    }
}

#[tokio::test]
async fn a_user_is_kept_from_what_an_admins_limit_on_that_kind_holds() {
    let (w, x, bot, grant) = start().await;
    let agents = format!("/v1/agents/{bot}/limits");
    put(&w, "carol", x.id, &agents, asks_kinds()).await;
    let git = json!({ "limits": { "v": 2, "rules": [{ "effect": "allow" }], "git": "approve_push",
                                  "databases": "allow", "cloud": "allow", "mcp": "rules" } });
    put(&w, "adam", x.id, &grant, git).await;
    let key = x.secrets[0];
    let id = |r: common::people::Reply| r.body["approval_id"].as_str().unwrap().to_owned();
    // The admin asks about pushes: carol can't let one through.
    let one = id(held(&w, x.id, bot, key, &push(&["update"]), '1').await);
    let r = approves(&w, "carol", x.id, &one, json!({})).await;
    assert_eq!(r, StatusCode::FORBIDDEN);
    let r = approves(&w, "adam", x.id, &one, json!({})).await;
    assert_eq!(r, StatusCode::OK);
    // Databases are her own limit.
    let two = id(held(&w, x.id, bot, key, &database(), '2').await);
    let while_ = json!({ "scope": "rule", "minutes": 15 });
    let r = approves(&w, "carol", x.id, &two, while_).await;
    assert_eq!(r, StatusCode::OK);
}

#[tokio::test]
async fn an_action_that_says_nothing_clear_is_refused() {
    let (w, x, bot, _) = start().await;
    let key = x.secrets[0];
    let mut long = push(&["update"]);
    long["action"]["updates"][0]["ref"] = "r".repeat(256).into();
    let mut hidden = push(&["update"]);
    hidden["action"]["updates"][0]["ref"] = "refs/heads/a\nb".into();
    let mut commit = push(&["update"]);
    commit["action"]["updates"][0]["new"] = "HEAD".into();
    let mut nameless = database();
    nameless["action"]["database"] = "".into();
    let mut userless = ssh();
    userless["action"]["user"] = "".into();
    let mut role = cloud();
    role["action"]["allows"] = vec!["s3:*"; 21].into();
    let mut unknown = cloud();
    unknown["action"]["kind"] = "shell".into();
    for bad in [
        push(&[]),
        push(&["update"; 21]),
        long,
        hidden,
        commit,
        nameless,
        userless,
        role,
        unknown,
    ] {
        let r = held(&w, x.id, bot, key, &bad, '1').await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}");
    }
}

#[tokio::test]
async fn limits_of_version_2_name_every_kind() {
    let (w, x, bot, grant) = start().await;
    // Her agent reaches what she does.
    let developer = "INSERT INTO project_members (org_id, project_id, user_id, role) \
         SELECT s.org_id, s.project_id, p.connected_by, 'developer' FROM secrets s, agent_profiles p \
         WHERE s.id = $1 AND p.agent_id = $2";
    let mut c = w.pg.admin().await;
    sql::query(developer)
        .bind(x.secrets[0])
        .bind(bot)
        .execute(&mut c)
        .await
        .unwrap();
    let agents = format!("/v1/agents/{bot}/limits");
    for path in [&agents, &grant] {
        put(&w, "olga", x.id, path, asks_kinds()).await;
        for bad in [
            json!({ "limits": { "v": 2, "rules": [], "git": "allow" } }),
            json!({ "limits": { "v": 1, "rules": [], "git": "allow" } }),
            json!({ "limits": { "v": 3, "rules": [] } }),
        ] {
            let r = as_in(&w, "olga", x.id).put(path, bad).await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
        }
    }
    let r = gateway(&w, x.id)
        .get(&format!("/internal/v1/agents/{bot}/grants"))
        .await
        .expect(StatusCode::OK);
    // The agent's own, then those of the grant on this key.
    let mut keys = r.body["items"].as_array().unwrap().iter();
    let key = keys.find(|k| k["secret_id"] == json!(x.secrets[0]));
    let limits = &key.unwrap()["limits"];
    assert_eq!(limits[0]["git"], "approve_push", "{}", r.body);
    assert_eq!(limits[1]["databases"], "approve", "{}", r.body);
}

/// The path of the environment of the workspace's first key.
async fn environment_of(w: &World, secret: Uuid) -> String {
    let mut c = w.pg.admin().await;
    let (project, environment): (Uuid, Uuid) =
        sql::query_as("SELECT project_id, environment_id FROM secrets WHERE id = $1")
            .bind(secret)
            .fetch_one(&mut c)
            .await
            .unwrap();
    format!("/v1/projects/{project}/environments/{environment}")
}

fn environment_limits(rules: Value, agent_identities: bool) -> Value {
    json!({ "agent_limits": {
        "limits": { "v": 2, "rules": rules, "git": "allow", "databases": "allow", "cloud": "allow", "mcp": "rules" },
        "agent_identities": agent_identities,
    } })
}

/// The ids and limits the gateway holds `agent` to for `secret`.
async fn held_to(w: &World, org: Uuid, agent: Uuid, secret: Uuid) -> Vec<Value> {
    let r = gateway(w, org)
        .get(&format!("/internal/v1/agents/{agent}/grants"))
        .await
        .expect(StatusCode::OK);
    let items = r.body["items"].as_array().unwrap();
    let key = items
        .iter()
        .find(|i| i["secret_id"] == json!(secret))
        .unwrap();
    key["limit_grants"].as_array().unwrap().clone()
}

#[tokio::test]
async fn limits_of_an_environment_hold_for_every_agent_in_it() {
    let (w, x, bot, _) = start().await;
    let key = x.secrets[0];
    let path = environment_of(&w, key).await;
    let carol: Uuid = sql::query_scalar("SELECT owner_user_id FROM agents WHERE id = $1")
        .bind(bot)
        .fetch_one(&mut w.pg.admin().await)
        .await
        .unwrap();
    sql::query(
        "INSERT INTO project_members (org_id, project_id, user_id, role) \
         SELECT org_id, project_id, $2, 'developer' FROM secrets WHERE id = $1",
    )
    .bind(key)
    .bind(carol)
    .execute(&mut w.pg.admin().await)
    .await
    .unwrap();
    let environment = json!(path.rsplit('/').next().unwrap());
    let ask = json!([{ "effect": "approve" }]);
    // Before it, carol lets her own agent through for a day.
    let own = format!("/v1/agents/{bot}/limits");
    put(&w, "carol", x.id, &own, asks()).await;
    let (_, held) = hold(&w, x.id, bot, key, '1').await;
    let day = json!({ "scope": "rule", "hours": 24 });
    let ok = approves(&w, "carol", x.id, &held, day.clone()).await;
    assert_eq!(ok, StatusCode::OK);
    assert_eq!(hold(&w, x.id, bot, key, '2').await.0, "pass");
    assert_eq!(held_to(&w, x.id, bot, key).await.len(), 0);

    // Only whoever manages the project sets it.
    as_in(&w, "carol", x.id)
        .patch(&path, environment_limits(ask.clone(), false))
        .await
        .expect(StatusCode::FORBIDDEN);
    let set = as_in(&w, "adam", x.id)
        .patch(&path, environment_limits(ask.clone(), false))
        .await
        .expect(StatusCode::OK);
    assert_eq!(set.body["agent_limits"]["limits"]["rules"], ask);
    assert_eq!(set.body["agent_limits"]["agent_identities"], false);
    let said: Option<String> = sql::query_scalar(
        "SELECT concat_ws(' ', attrs #>> '{change,code}', attrs #>> '{limit_git,code}', attrs #>> '{limit_mcp,code}') \
         FROM audit_events WHERE org_id = $1 AND kind = 'environment.changed' ORDER BY seq DESC LIMIT 1",
    )
    .bind(x.id)
    .fetch_one(&mut w.pg.admin().await)
    .await
    .unwrap();
    assert_eq!(said.as_deref(), Some("agent_limits allow rules"));

    // Her approval is over, her agent is held to it, and she can't approve past it or take it off.
    assert_eq!(
        held_to(&w, x.id, bot, key).await,
        std::slice::from_ref(&environment)
    );
    let (outcome, held) = hold(&w, x.id, bot, key, '2').await;
    assert_eq!(outcome, "waiting");
    let r = approves(&w, "carol", x.id, &held, day).await;
    assert_eq!(r, StatusCode::FORBIDDEN);
    let ok = approves(&w, "adam", x.id, &held, json!({})).await;
    assert_eq!(ok, StatusCode::OK);

    // An agent made later is held to it too; an agent identity only once the setting says so.
    let later = agent(&w, x.id, "later", Some(carol)).await;
    let identity = agent(&w, x.id, "identity", None).await;
    for a in [later, identity] {
        as_in(&w, "olga", x.id)
            .post(
                &format!("/v1/agents/{a}/grants"),
                json!({ "secret_id": key, "mode": "relay" }),
            )
            .await
            .expect(StatusCode::CREATED);
    }
    assert_eq!(
        held_to(&w, x.id, later, key).await,
        std::slice::from_ref(&environment)
    );
    assert_eq!(held_to(&w, x.id, identity, key).await.len(), 0);
    as_in(&w, "adam", x.id)
        .patch(&path, environment_limits(ask, true))
        .await
        .expect(StatusCode::OK);
    assert_eq!(held_to(&w, x.id, identity, key).await, [environment]);

    // Taken off, it holds nobody; a change to something else leaves it as it was.
    as_in(&w, "adam", x.id)
        .patch(&path, json!({ "description": "Payments" }))
        .await
        .expect(StatusCode::OK);
    assert_eq!(held_to(&w, x.id, later, key).await.len(), 1);
    as_in(&w, "adam", x.id)
        .patch(
            &path,
            json!({ "agent_limits": { "limits": null, "agent_identities": true } }),
        )
        .await
        .expect(StatusCode::OK);
    assert_eq!(held_to(&w, x.id, later, key).await.len(), 0);
}

/// The gateway checks the limits of every key a binding combines, and the agent may name any of them.
#[tokio::test]
async fn naming_the_other_key_of_a_binding_does_not_get_past_its_limits() {
    for on_a_grant in [false, true] {
        let (w, x, bot, _) = start().await;
        let username = x.secrets[0];
        let password = {
            let mut m = w.pg.make(x.id).await;
            let env = m.place("live", "production").await.env;
            m.secret(env, "password").await
        };
        as_in(&w, "olga", x.id)
            .post(
                "/v1/gateway-bindings",
                json!({ "kind": "http", "name": "basic", "spec": {
                    "secret_id": password, "origin": "https://api.stripe.com", "auth": "basic",
                    "username": { "secret_id": username },
                } }),
            )
            .await
            .expect(StatusCode::CREATED);
        let grant = as_in(&w, "olga", x.id)
            .post(
                &format!("/v1/agents/{bot}/grants"),
                json!({ "secret_id": password, "mode": "relay" }),
            )
            .await
            .expect(StatusCode::CREATED);
        put(
            &w,
            "carol",
            x.id,
            &format!("/v1/agents/{bot}/limits"),
            asks(),
        )
        .await;
        let (_, held) = hold(&w, x.id, bot, username, '1').await;
        let day = json!({ "scope": "rule", "hours": 24 });
        let ok = approves(&w, "carol", x.id, &held, day.clone()).await;
        assert_eq!(ok, StatusCode::OK);
        assert_eq!(hold(&w, x.id, bot, username, '2').await.0, "pass");

        if on_a_grant {
            let id = grant.body["id"].as_str().unwrap();
            let path = format!("/v1/agents/{bot}/grants/{id}/limits");
            put(&w, "adam", x.id, &path, asks()).await;
        } else {
            as_in(&w, "adam", x.id)
                .patch(
                    &environment_of(&w, password).await,
                    environment_limits(json!([{ "effect": "approve" }]), false),
                )
                .await
                .expect(StatusCode::OK);
        }
        let (outcome, held) = hold(&w, x.id, bot, username, '3').await;
        assert_eq!(outcome, "waiting", "on a grant: {on_a_grant}");
        let r = approves(&w, "carol", x.id, &held, day).await;
        assert_eq!(r, StatusCode::FORBIDDEN, "on a grant: {on_a_grant}");
        let ok = approves(&w, "adam", x.id, &held, json!({})).await;
        assert_eq!(ok, StatusCode::OK);
    }
}

#[tokio::test]
async fn limits_of_an_environment_name_every_kind_of_access() {
    let (w, x, _, _) = start().await;
    let path = environment_of(&w, x.secrets[0]).await;
    for limits in [
        json!({ "v": 1, "rules": [] }),
        json!({ "v": 2, "rules": [] }),
    ] {
        as_in(&w, "adam", x.id)
            .patch(
                &path,
                json!({ "agent_limits": { "limits": limits, "agent_identities": true } }),
            )
            .await
            .expect(StatusCode::BAD_REQUEST);
    }
    // Left out is not taken off.
    let r = as_in(&w, "adam", x.id)
        .patch(
            &path,
            json!({ "agent_limits": { "agent_identities": true } }),
        )
        .await;
    assert!(r.status.is_client_error(), "{}", r.body);
}

#[tokio::test]
async fn a_new_projects_production_asks_before_changes_for_users_agents() {
    let w = world().await;
    let x = workspace(&w, "fresh").await;
    let p = as_in(&w, "olga", x.id)
        .post("/v1/projects", json!({ "name": "shop" }))
        .await
        .expect(StatusCode::CREATED);
    let envs = as_in(&w, "olga", x.id)
        .get(&format!(
            "/v1/projects/{}/environments",
            p.body["id"].as_str().unwrap()
        ))
        .await
        .expect(StatusCode::OK);
    let envs = envs.body["items"].as_array().unwrap();
    assert!(envs.iter().any(|e| e["production"] == true));
    for e in envs {
        let limits = &e["agent_limits"];
        if e["production"] == true {
            assert_eq!(limits["limits"]["git"], "approve_push");
            assert_eq!(limits["agent_identities"], false);
        } else {
            assert_eq!(*limits, json!({ "limits": null, "agent_identities": true }));
        }
    }
}

/// Chooses who approves agents' calls in an environment, as a build with that feature does: it replaces the two functions
/// of migration 0191. `None`: nobody was chosen.
async fn choose(w: &World, environments: &[(Uuid, &[Uuid])]) {
    let quoted = |ids: Vec<String>| {
        if ids.is_empty() {
            "SELECT NULL::uuid, NULL::uuid WHERE false".to_owned()
        } else {
            format!("VALUES {}", ids.join(", "))
        }
    };
    let places = quoted(
        environments
            .iter()
            .map(|(e, _)| format!("('{e}'::uuid, NULL::uuid)"))
            .collect(),
    );
    let users = quoted(
        environments
            .iter()
            .flat_map(|(e, users)| {
                users
                    .iter()
                    .map(move |u| format!("('{e}'::uuid, '{u}'::uuid)"))
            })
            .collect(),
    );
    let mut c = w.pg.admin().await;
    for (name, returns, body) in [
        (
            "agent_calls_routed",
            "boolean",
            format!("SELECT environment IN (SELECT x.e FROM ({places}) x (e, u))"),
        ),
        (
            "agent_call_approvers",
            "SETOF uuid",
            format!("SELECT x.u FROM ({users}) x (e, u) WHERE x.e = environment"),
        ),
    ] {
        let made = format!(
            "CREATE OR REPLACE FUNCTION {name}(environment uuid) RETURNS {returns} LANGUAGE sql STABLE AS $f$ {body} $f$"
        );
        sql::query(sqlx_core::sql_str::AssertSqlSafe(made))
            .execute(&mut c)
            .await
            .unwrap();
    }
}

fn id_of(environment: &str) -> Uuid {
    environment.rsplit('/').next().unwrap().parse().unwrap()
}

async fn approvals_of(w: &World, who: &str, org: Uuid) -> Vec<Value> {
    let r = as_in(w, who, org).get(APPROVALS).await;
    r.expect(StatusCode::OK).body["items"]
        .as_array()
        .unwrap()
        .clone()
}

#[tokio::test]
async fn chosen_approvers_decide_in_place_of_the_agents_own_user() {
    let (w, x, bot, _) = start().await;
    let key = x.secrets[0];
    let dana = member(&w, x.id, "dana", "member").await;
    member(&w, x.id, "mia", "member").await;
    let own = format!("/v1/agents/{bot}/limits");
    put(&w, "carol", x.id, &own, asks()).await;
    let environment = id_of(&environment_of(&w, key).await);

    // Nobody chosen: carol's own limit asks carol, and dana sees nothing.
    let (_, before) = hold(&w, x.id, bot, key, '1').await;
    assert!(approvals_of(&w, "dana", x.id).await.is_empty());
    assert_eq!(
        approvals_of(&w, "carol", x.id).await[0]["chosen_approvers"],
        false
    );
    as_in(&w, "dana", x.id)
        .post(&format!("{APPROVALS}/{before}/approve"), json!({}))
        .await
        .expect(StatusCode::FORBIDDEN);
    as_in(&w, "carol", x.id)
        .post(&format!("{APPROVALS}/{before}/deny"), json!({}))
        .await
        .expect(StatusCode::OK);

    // Who is told is settled when the event is read, so before anybody is chosen.
    assert_eq!(told(&w, "dana", x.id).await, 0);

    choose(&w, &[(environment, &[dana])]).await;
    let (_, held) = hold(&w, x.id, bot, key, '2').await;
    // Dana, the owner and admin who may decide too, and carol, who may refuse, are told; nobody else is.
    for (who, times) in [
        ("dana", 1),
        ("olga", 1),
        ("adam", 1),
        ("carol", 2),
        ("mia", 0),
    ] {
        assert_eq!(told(&w, who, x.id).await, times, "{who}");
    }
    let mine = approvals_of(&w, "carol", x.id).await;
    assert_eq!(
        (&mine[0]["chosen_approvers"], &mine[0]["can_approve"]),
        (&json!(true), &json!(false))
    );
    assert!(approvals_of(&w, "mia", x.id).await.is_empty());
    for answer in ["approve", "deny"] {
        as_in(&w, "mia", x.id)
            .post(&format!("{APPROVALS}/{held}/{answer}"), json!({}))
            .await
            .expect(StatusCode::FORBIDDEN);
    }
    let r = approves(&w, "carol", x.id, &held, json!({})).await;
    assert_eq!(r, StatusCode::FORBIDDEN);
    let ok = approves(&w, "dana", x.id, &held, json!({})).await;
    assert_eq!(ok, StatusCode::OK);
    assert_eq!(hold(&w, x.id, bot, key, '2').await.0, "pass");

    // She may refuse one too, and so may carol.
    for (call, who) in [('3', "dana"), ('4', "carol")] {
        let (_, held) = hold(&w, x.id, bot, key, call).await;
        as_in(&w, who, x.id)
            .post(&format!("{APPROVALS}/{held}/deny"), json!({}))
            .await
            .expect(StatusCode::OK);
        assert_eq!(hold(&w, x.id, bot, key, call).await.0, "denied");
    }

    // Everybody chosen has left: it does not go back to carol.
    choose(&w, &[(environment, &[])]).await;
    let (_, held) = hold(&w, x.id, bot, key, '5').await;
    let r = approves(&w, "carol", x.id, &held, json!({})).await;
    assert_eq!(r, StatusCode::FORBIDDEN);
    assert!(approvals_of(&w, "dana", x.id).await.is_empty());
    let ok = approves(&w, "adam", x.id, &held, json!({})).await;
    assert_eq!(ok, StatusCode::OK);
}

#[tokio::test]
async fn a_chosen_approver_does_not_approve_for_their_own_agent() {
    let (w, x, bot, _) = start().await;
    let key = x.secrets[0];
    let carol: Uuid = sql::query_scalar("SELECT owner_user_id FROM agents WHERE id = $1")
        .bind(bot)
        .fetch_one(&mut w.pg.admin().await)
        .await
        .unwrap();
    let own = format!("/v1/agents/{bot}/limits");
    put(&w, "carol", x.id, &own, asks()).await;
    let environment = id_of(&environment_of(&w, key).await);
    choose(&w, &[(environment, &[carol])]).await;
    let (_, held) = hold(&w, x.id, bot, key, '1').await;
    let r = approves(&w, "carol", x.id, &held, json!({})).await;
    assert_eq!(r, StatusCode::FORBIDDEN);
    let ok = approves(&w, "olga", x.id, &held, json!({})).await;
    assert_eq!(ok, StatusCode::OK);
}

/// A binding can combine keys of two environments: being chosen for one says nothing of the other.
#[tokio::test]
async fn a_chosen_approver_needs_every_environment_the_call_uses() {
    let (w, x, bot, _) = start().await;
    let username = x.secrets[0];
    let dana = member(&w, x.id, "dana", "member").await;
    let password = {
        let mut m = w.pg.make(x.id).await;
        let env = m.place("live", "production").await.env;
        m.secret(env, "password").await
    };
    as_in(&w, "olga", x.id)
        .post(
            "/v1/gateway-bindings",
            json!({ "kind": "http", "name": "basic", "spec": {
                "secret_id": password, "origin": "https://api.stripe.com", "auth": "basic",
                "username": { "secret_id": username },
            } }),
        )
        .await
        .expect(StatusCode::CREATED);
    let own = format!("/v1/agents/{bot}/limits");
    put(&w, "carol", x.id, &own, asks()).await;
    let first = id_of(&environment_of(&w, username).await);
    let second = id_of(&environment_of(&w, password).await);

    choose(&w, &[(first, &[dana])]).await;
    let (_, held) = hold(&w, x.id, bot, username, '1').await;
    assert!(approvals_of(&w, "dana", x.id).await.is_empty());
    assert_eq!(told(&w, "dana", x.id).await, 0);
    for who in ["dana", "carol"] {
        as_in(&w, who, x.id)
            .post(&format!("{APPROVALS}/{held}/approve"), json!({}))
            .await
            .expect(StatusCode::FORBIDDEN);
    }

    choose(&w, &[(first, &[dana]), (second, &[dana])]).await;
    let ok = approves(&w, "dana", x.id, &held, json!({})).await;
    assert_eq!(ok, StatusCode::OK);
}

#[tokio::test]
async fn choosing_approvers_ends_what_others_let_through() {
    let (w, x, bot, _) = start().await;
    let key = x.secrets[0];
    let dana = member(&w, x.id, "dana", "member").await;
    let own = format!("/v1/agents/{bot}/limits");
    put(&w, "carol", x.id, &own, asks()).await;
    let environment = id_of(&environment_of(&w, key).await);
    let day = json!({ "scope": "rule", "hours": 24 });
    let end = async || {
        w.pg.app_db(Default::default())
            .with_org(x.id, move |c| {
                Box::pin(async move {
                    ls_control_plane::api::end_passes_after_choosing(c, environment).await
                })
            })
            .await
            .unwrap();
    };
    // (who approves, chosen before, chosen after, whether the pass still holds)
    for (who, before, after, holds) in [
        ("carol", None, Some(vec![dana]), false),
        ("dana", Some(vec![dana]), Some(vec![dana]), true),
        ("dana", Some(vec![dana]), Some(vec![]), false),
        ("adam", Some(vec![dana]), Some(vec![]), true),
    ] {
        let set = async |chosen: &Option<Vec<Uuid>>| match chosen {
            Some(users) => choose(&w, &[(environment, users)]).await,
            None => choose(&w, &[]).await,
        };
        set(&before).await;
        let (_, held) = hold(&w, x.id, bot, key, '1').await;
        let ok = approves(&w, who, x.id, &held, day.clone()).await;
        assert_eq!(ok, StatusCode::OK, "{who}");
        set(&after).await;
        end().await;
        let now = hold(&w, x.id, bot, key, '1').await.0;
        assert_eq!(now == "pass", holds, "{who}: {now}");
        sql::query("DELETE FROM agent_approvals WHERE org_id = $1")
            .bind(x.id)
            .execute(&mut w.pg.admin().await)
            .await
            .unwrap();
    }
}

/// Every extra role holds `agents.approve`.
struct Approves;

impl ls_control_plane::authz::roles::RoleSource for Approves {
    fn keys<'a>(
        &'a self,
        _: &'a mut sql::PgConnection,
        _: Uuid,
    ) -> ls_control_plane::project_access::AccessFuture<'a, Vec<String>> {
        Box::pin(async { Ok(vec![Permission::AgentsApprove.key().to_owned()]) })
    }
}

#[tokio::test]
async fn a_role_that_approves_agents_calls_only_refuses_where_others_were_chosen() {
    let w = World::start_with(|s| {
        s.with_project_access(Arc::new(RowAccess))
            .with_mcp_check(Arc::new(FakeCheck::default()))
            .with_service_token(ServiceToken::new(secrecy::SecretString::from(TOKEN)))
            .with_role_source(Arc::new(Approves))
    })
    .await;
    let x = workspace(&w, "roles").await;
    let key = x.secrets[0];
    let carol = member(&w, x.id, "carol", "member").await;
    let dana = member(&w, x.id, "dana", "member").await;
    let mia = member(&w, x.id, "mia", "member").await;
    let bot = agent(&w, x.id, "bot", Some(carol)).await;
    w.exec(
        "INSERT INTO member_roles (org_id, user_id, role_id) VALUES ($1, $2, $3)",
        &[x.id, mia, Uuid::from_u128(1)],
    )
    .await;
    let (_, held) = hold(&w, x.id, bot, key, '1').await;
    assert_eq!(
        approves(&w, "mia", x.id, &held, json!({})).await,
        StatusCode::OK
    );

    let environment = id_of(&environment_of(&w, key).await);
    choose(&w, &[(environment, &[dana])]).await;
    let (_, held) = hold(&w, x.id, bot, key, '2').await;
    assert_eq!(approvals_of(&w, "mia", x.id).await[0]["can_approve"], false);
    let r = approves(&w, "mia", x.id, &held, json!({})).await;
    assert_eq!(r, StatusCode::FORBIDDEN);
    as_in(&w, "mia", x.id)
        .post(&format!("{APPROVALS}/{held}/deny"), json!({}))
        .await
        .expect(StatusCode::OK);
}

/// Asks for `needed` approvals of every held call, one from each user, as a build with approval policies does: it replaces
/// the three functions of migration 0192.
async fn need(w: &World, needed: i32) {
    let mut c = w.pg.admin().await;
    for made in [
        "CREATE TABLE test_votes (approval uuid, voter uuid, note text, PRIMARY KEY (approval, voter))".to_owned(),
        "GRANT SELECT, INSERT ON test_votes TO locksmith_app".to_owned(),
        "CREATE OR REPLACE FUNCTION agent_call_may_approve(approval uuid, voter uuid) RETURNS boolean LANGUAGE sql STABLE \
         AS $f$ SELECT NOT EXISTS (SELECT 1 FROM test_votes v WHERE v.approval = $1 AND v.voter = $2) $f$"
            .to_owned(),
        format!(
            "CREATE OR REPLACE FUNCTION agent_call_approve(approval uuid, voter uuid, note text, OUT complete boolean, \
             OUT notes text) LANGUAGE sql VOLATILE AS $f$ INSERT INTO test_votes VALUES ($1, $2, $3); \
             SELECT count(*) >= {needed}, string_agg(v.note, ' ' ORDER BY v.note) FROM test_votes v WHERE v.approval = $1 $f$"
        ),
        format!(
            "CREATE OR REPLACE FUNCTION agent_call_approvals(approval uuid, OUT needed integer, OUT given integer) \
             LANGUAGE sql STABLE AS $f$ SELECT {needed}, count(*)::integer FROM test_votes v WHERE v.approval = $1 $f$"
        ),
    ] {
        sql::query(sqlx_core::sql_str::AssertSqlSafe(made))
            .execute(&mut c)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn a_call_that_needs_two_approvals_waits_for_both() {
    let (w, x, bot, _) = start().await;
    let key = x.secrets[0];
    let limits = format!("/v1/agents/{bot}/limits");
    put(&w, "olga", x.id, &limits, asks()).await;
    need(&w, 2).await;
    let (_, one) = hold(&w, x.id, bot, key, '1').await;
    let mine = &approvals_of(&w, "adam", x.id).await[0];
    assert_eq!(
        (&mine["approvals_needed"], &mine["approvals_given"]),
        (&json!(2), &json!(0))
    );
    // Not for a while: the others would not know for how long.
    let longer = json!({ "scope": "rule", "minutes": 60 });
    let approve = async |approval: &str, body: Value| {
        let uri = format!("{APPROVALS}/{approval}/approve");
        as_in(&w, "adam", x.id).post(&uri, body).await.status
    };
    assert_eq!(approve(&one, longer).await, StatusCode::BAD_REQUEST);

    let first = as_in(&w, "adam", x.id)
        .post(
            &format!("{APPROVALS}/{one}/approve"),
            json!({ "note": "Checked the amount." }),
        )
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(
        (
            &first["state"],
            &first["approvals_given"],
            &first["can_approve"]
        ),
        (&json!("open"), &json!(1), &json!(false))
    );
    assert_ne!(hold(&w, x.id, bot, key, '1').await.0, "pass");
    // One user is one approval.
    let again = approves(&w, "adam", x.id, &one, json!({})).await;
    assert_eq!(again, StatusCode::FORBIDDEN);
    let last = as_in(&w, "olga", x.id)
        .post(
            &format!("{APPROVALS}/{one}/approve"),
            json!({ "note": "Fine." }),
        )
        .await
        .expect(StatusCode::OK)
        .body;
    // What the others wrote is kept with the last note.
    assert_eq!(
        (&last["state"], &last["decision_note"]),
        (&json!("approved"), &json!("Checked the amount. Fine."))
    );
    assert_eq!(hold(&w, x.id, bot, key, '1').await.0, "pass");

    // A connection is approved for an hour at most, and one refusal is enough.
    put(&w, "olga", x.id, &limits, asks_kinds()).await;
    let r = held(&w, x.id, bot, key, &database(), '2').await;
    let login = r.body["approval_id"].as_str().unwrap().to_owned();
    for (minutes, says) in [(240, StatusCode::BAD_REQUEST), (60, StatusCode::OK)] {
        let body = json!({ "scope": "rule", "minutes": minutes });
        assert_eq!(approve(&login, body).await, says);
    }
    let no = as_in(&w, "olga", x.id)
        .post(&format!("{APPROVALS}/{login}/deny"), json!({}))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(no["state"], "denied");
}
