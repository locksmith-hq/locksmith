//! An agent's identity from its user's sign-in (`POST /v1/me/agent-tokens`), as the Locksmith app asks for it.

mod common;

use axum::http::StatusCode;
use common::people::{Reply, World};
use ls_control_plane::agent_token::{AgentTokenSigner, JwkSet, verify};
use ls_control_plane::app::{AgentOAuth, AppState};
use ls_control_plane::db::sql;
use serde_json::{Value, json};
use uuid::Uuid;
use zeroize::Zeroizing;

const PATH: &str = "/v1/me/agent-tokens";
const LAPTOP: &str = "laptop-0123456789abcdef";
const DESKTOP: &str = "desktop-0123456789abcdef";

fn configure(s: AppState) -> AppState {
    let signer = AgentTokenSigner::from_seed(Zeroizing::new([0x5a; 32])).unwrap();
    let mut oauth = AgentOAuth::new("https://console.example.test", None);
    oauth.gateway_url = Some("https://gateway.example.test/".to_owned());
    s.with_agent_signer(signer).with_agent_oauth(oauth)
}

/// A workspace with alice, a member, and bob, its owner.
async fn world() -> (World, Uuid, Uuid) {
    let w = World::start_with(configure).await;
    let r = w
        .anonymous()
        .post("/v1/orgs", json!({ "name": "acme" }))
        .await;
    let id = r.expect(StatusCode::CREATED).body["id"].clone();
    let org = w.internal_id(id.as_str().unwrap()).await;
    let alice = w.person("alice").await.id;
    let bob = w.person("bob").await.id;
    w.plant(org, alice, "member").await;
    w.plant(org, bob, "owner").await;
    (w, org, alice)
}

fn ask(client: &str, device: &str) -> Value {
    json!({ "client": client, "name": "Claude Code", "device": device })
}

async fn call(w: &World, org: Uuid, who: &str, device: &str) -> Reply {
    w.as_(who)
        .org(org)
        .post(PATH, ask("claude-code", device))
        .await
}

async fn agent_of(w: &World, r: &Reply) -> Uuid {
    w.internal_id(r.body["agent_id"].as_str().unwrap()).await
}

#[tokio::test]
async fn the_first_call_makes_the_users_agent_and_the_next_ones_find_it() {
    let (w, org, alice) = world().await;
    let first = call(&w, org, "alice", LAPTOP).await.expect(StatusCode::OK);
    assert_eq!(first.headers["cache-control"], "no-store");
    assert_eq!(first.body["agent_name"], "Claude Code");
    assert_eq!(first.body["expires_in"], 900);
    assert_eq!(first.body["gateway_url"], "https://gateway.example.test");
    // Nothing that outlives the token.
    assert!(!first.body.to_string().contains("lse_"));
    let agent = agent_of(&w, &first).await;

    let keys = w.anonymous().get("/.well-known/jwks.json").await.body;
    let keys: JwkSet = serde_json::from_value(keys).unwrap();
    let claims = verify(
        first.body["access_token"].as_str().unwrap(),
        &keys.keys[0].verifying_key().unwrap(),
    )
    .unwrap();
    assert_eq!((claims.sub, claims.org), (agent, org));

    let again = call(&w, org, "alice", LAPTOP).await.expect(StatusCode::OK);
    assert_eq!(agent_of(&w, &again).await, agent);
    // One agent, following alice's access, in one session that the second token continues.
    let mut c = w.pg.admin().await;
    let row: (String, Option<Uuid>, bool) = sql::query_as(
        "SELECT a.kind, a.owner_user_id, p.follows_person FROM agents a \
         JOIN agent_profiles p ON p.agent_id = a.id WHERE a.org_id = $1",
    )
    .bind(org)
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert_eq!(row, ("user".to_owned(), Some(alice), true));
    assert_eq!(w.count("agents", org, "true").await, 1);
    assert_eq!(w.count("agent_grants", org, "true").await, 0);
    assert_eq!(w.count("agent_sessions", org, "true").await, 1);
    let made = w.ledger(org).await;
    assert_eq!(made.iter().filter(|e| e.0 == "agent.created").count(), 1);
}

#[tokio::test]
async fn calls_at_the_same_time_make_one_agent() {
    let (w, org, _) = world().await;
    let (a, b, c) = tokio::join!(
        call(&w, org, "alice", LAPTOP),
        call(&w, org, "alice", LAPTOP),
        call(&w, org, "alice", LAPTOP),
    );
    for r in [a, b, c] {
        r.expect(StatusCode::OK);
    }
    assert_eq!(w.count("agents", org, "true").await, 1);
}

#[tokio::test]
async fn another_computer_agent_or_user_is_another_agent() {
    let (w, org, _) = world().await;
    let laptop = call(&w, org, "alice", LAPTOP).await.expect(StatusCode::OK);
    let desktop = call(&w, org, "alice", DESKTOP).await.expect(StatusCode::OK);
    assert_eq!(desktop.body["agent_name"], "Claude Code 2");
    let codex = json!({ "client": "codex", "name": "Codex", "device": LAPTOP });
    w.as_("alice")
        .org(org)
        .post(PATH, codex)
        .await
        .expect(StatusCode::OK);
    // Bob naming alice's computer does not get alice's agent.
    let bob = call(&w, org, "bob", LAPTOP).await.expect(StatusCode::OK);
    assert_ne!(bob.body["agent_id"], laptop.body["agent_id"]);
    assert_eq!(w.count("agents", org, "true").await, 4);
}

#[tokio::test]
async fn nobody_but_a_signed_in_member_gets_one() {
    let (w, org, _) = world().await;
    let body = || ask("claude-code", LAPTOP);
    w.anonymous()
        .post(PATH, body())
        .await
        .expect(StatusCode::UNAUTHORIZED);
    // The development caller names no user.
    w.anonymous()
        .dev(org)
        .post(PATH, body())
        .await
        .expect(StatusCode::UNAUTHORIZED);
    w.person("mallory").await;
    call(&w, org, "mallory", LAPTOP)
        .await
        .expect(StatusCode::NOT_FOUND);
    // An agent's own token is not a user's sign-in.
    let r = call(&w, org, "alice", LAPTOP).await.expect(StatusCode::OK);
    let token = format!("Bearer {}", r.body["access_token"].as_str().unwrap());
    w.anonymous()
        .header("authorization", &token)
        .post(PATH, body())
        .await
        .expect(StatusCode::UNAUTHORIZED);
    assert_eq!(w.count("agents", org, "true").await, 1);
}

#[tokio::test]
async fn what_the_app_sends_is_checked() {
    let (w, org, _) = world().await;
    let long = "x".repeat(65);
    for (client, name, device) in [
        ("", "A", LAPTOP),
        ("Claude Code", "A", LAPTOP),
        ("claude@code", "A", LAPTOP),
        (&long[..49], "A", LAPTOP),
        ("claude-code", " \u{200b}", LAPTOP),
        ("claude-code", "A", "short"),
        ("claude-code", "A", "0123456789abcdef 0"),
        ("claude-code", "A", &long),
    ] {
        let body = json!({ "client": client, "name": name, "device": device });
        w.as_("alice")
            .org(org)
            .post(PATH, body)
            .await
            .expect(StatusCode::BAD_REQUEST);
    }
    assert_eq!(w.count("agents", org, "true").await, 0);
}

#[tokio::test]
async fn a_block_cannot_be_walked_around_from_another_computer() {
    let (w, org, alice) = world().await;
    let first = call(&w, org, "alice", LAPTOP).await.expect(StatusCode::OK);
    let agent = agent_of(&w, &first).await;
    w.exec(
        "UPDATE agents SET blocked_until = 'infinity' WHERE id = $1",
        &[agent],
    )
    .await;
    call(&w, org, "alice", DESKTOP)
        .await
        .expect(StatusCode::FORBIDDEN);
    // It is a block of this agent, not of the user: another agent of alice's still gets a token, whatever it says it is.
    let other = w.as_("alice").org(org).post(PATH, ask("codex", LAPTOP));
    other.await.expect(StatusCode::OK);
    // Another user's is not held back by it.
    call(&w, org, "bob", LAPTOP).await.expect(StatusCode::OK);

    // All of alice's agents blocked: not even the one she has.
    w.exec(
        "UPDATE agents SET blocked_until = NULL WHERE id = $1",
        &[agent],
    )
    .await;
    w.exec(
        "UPDATE memberships SET agents_blocked_until = 'infinity' WHERE org_id = $1 AND user_id = $2",
        &[org, alice],
    )
    .await;
    for (client, device) in [
        ("claude-code", LAPTOP),
        ("claude-code", DESKTOP),
        ("codex", LAPTOP),
        ("made-up", LAPTOP),
    ] {
        w.as_("alice")
            .org(org)
            .post(PATH, ask(client, device))
            .await
            .expect(StatusCode::FORBIDDEN);
    }
    assert_eq!(w.count("agents", org, "true").await, 3);
}

#[tokio::test]
async fn limits_an_admin_set_hold_on_another_computer_too() {
    let (w, org, _) = world().await;
    let first = call(&w, org, "alice", LAPTOP).await.expect(StatusCode::OK);
    let id = first.body["agent_id"].as_str().unwrap();
    let limits = json!({ "limits": { "v": 2, "rules": [
        { "effect": "approve", "methods": ["POST"], "paths": ["/v1/refunds"] },
        { "effect": "allow" },
    ], "git": "approve_push", "databases": "approve", "cloud": "approve", "mcp": "rules" } });
    w.as_("bob")
        .org(org)
        .put(&format!("/v1/agents/{id}/limits"), limits)
        .await
        .expect(StatusCode::OK);
    let second = call(&w, org, "alice", DESKTOP).await.expect(StatusCode::OK);
    let mut c = w.pg.admin().await;
    let same: bool = sql::query_scalar(
        "SELECT b.limits_by_admin AND b.limits = a.limits FROM agents a, agents b WHERE a.id = $1 AND b.id = $2",
    )
    .bind(agent_of(&w, &first).await)
    .bind(agent_of(&w, &second).await)
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert!(same);
}

#[tokio::test]
async fn a_client_that_registered_the_same_id_is_not_taken_for_the_agent() {
    let (w, org, _) = world().await;
    let first = call(&w, org, "alice", LAPTOP).await.expect(StatusCode::OK);
    let agent = agent_of(&w, &first).await;
    // As the Connect page stores an MCP client: with its redirect URI.
    w.exec(
        "UPDATE agent_profiles SET oauth_redirect_uri = 'http://localhost/cb' WHERE agent_id = $1",
        &[agent],
    )
    .await;
    let next = call(&w, org, "alice", LAPTOP).await.expect(StatusCode::OK);
    assert_ne!(agent_of(&w, &next).await, agent);
}

#[tokio::test]
async fn an_agent_past_its_end_or_paused_gets_no_token() {
    let (w, org, _) = world().await;
    let first = call(&w, org, "alice", LAPTOP).await.expect(StatusCode::OK);
    let agent = agent_of(&w, &first).await;
    w.as_("bob")
        .org(org)
        .put("/v1/orgs/current/agent-pause", json!({ "paused": true }))
        .await
        .expect(StatusCode::OK);
    call(&w, org, "alice", LAPTOP)
        .await
        .expect(StatusCode::LOCKED);
    w.as_("bob")
        .org(org)
        .put("/v1/orgs/current/agent-pause", json!({ "paused": false }))
        .await
        .expect(StatusCode::OK);
    w.exec(
        "UPDATE agents SET expires_at = now() - interval '1 minute' WHERE id = $1",
        &[agent],
    )
    .await;
    call(&w, org, "alice", LAPTOP)
        .await
        .expect(StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn revoking_the_sign_in_starts_a_new_session() {
    let (w, org, _) = world().await;
    let first = call(&w, org, "alice", LAPTOP).await.expect(StatusCode::OK);
    let agent = agent_of(&w, &first).await;
    w.exec(
        "UPDATE agent_credentials SET revoked_at = now() WHERE agent_id = $1",
        &[agent],
    )
    .await;
    let next = call(&w, org, "alice", LAPTOP).await.expect(StatusCode::OK);
    assert_eq!(agent_of(&w, &next).await, agent);
    assert_eq!(w.count("agent_sessions", org, "true").await, 2);
}

#[tokio::test]
async fn an_install_that_signs_no_tokens_says_so() {
    let w = World::start().await;
    let r = w
        .anonymous()
        .post("/v1/orgs", json!({ "name": "acme" }))
        .await;
    let org = w
        .internal_id(r.expect(StatusCode::CREATED).body["id"].as_str().unwrap())
        .await;
    let alice = w.person("alice").await.id;
    w.plant(org, alice, "member").await;
    call(&w, org, "alice", LAPTOP)
        .await
        .expect(StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(w.count("agents", org, "true").await, 0);
}
