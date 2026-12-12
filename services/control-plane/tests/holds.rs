//! Workspace holds: one hold stops a whole workspace's changes, its agents, or both, until it is
//! lifted, and nothing is lost or hidden while it stands. Needs Docker (a throwaway `postgres:18`).

mod common;

use axum::http::StatusCode;
use common::people::World;
use ls_control_plane::auth::ServiceToken;
use ls_control_plane::db::sql;
use secrecy::SecretString;
use serde_json::{Value, json};
use uuid::Uuid;

// Test-only token value.
const TOKEN: &str = "test-only-holds-service-token-0123456789ab";
const HOLDS: &str = "/v1/orgs/current/holds";
const REASON: &str = "A renewal payment is still unpaid.";

async fn world() -> World {
    World::start_with(|s| s.with_service_token(ServiceToken::new(SecretString::from(TOKEN)))).await
}

async fn org(w: &World, name: &str) -> Uuid {
    let r = w
        .anonymous()
        .post("/v1/orgs", json!({ "name": name }))
        .await;
    w.internal_id(r.expect(StatusCode::CREATED).body["id"].as_str().unwrap())
        .await
}

/// A hold a service owns, placed as billing would.
async fn plant(w: &World, org: Uuid, key: &str, stops: &[&str]) {
    let mut c = w.pg.admin().await;
    sql::query(
        "INSERT INTO workspace_holds (org_id, key, stops, reason, placed_by) \
         VALUES ($1, $2, $3, $4, 'service:control_plane')",
    )
    .bind(org)
    .bind(key)
    .bind(stops.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
    .bind(REASON)
    .execute(&mut c)
    .await
    .unwrap();
}

async fn lift(w: &World, org: Uuid, key: &str) {
    let mut c = w.pg.admin().await;
    sql::query(
        "UPDATE workspace_holds SET lifted_at = now(), lifted_by = 'service:control_plane' \
         WHERE org_id = $1 AND key = $2 AND lifted_at IS NULL",
    )
    .bind(org)
    .bind(key)
    .execute(&mut c)
    .await
    .unwrap();
}

fn internal(w: &World, org: Uuid) -> common::people::Call<'_> {
    w.anonymous()
        .header("authorization", &format!("Bearer {TOKEN}"))
        .header("x-locksmith-org", &org.to_string())
}

/// The hold cache lives for a few seconds; a hold planted behind the API's back is seen once it
/// runs out. Holds placed through the API are seen at once.
async fn after_cache() {
    tokio::time::sleep(std::time::Duration::from_millis(5_200)).await;
}

#[tokio::test]
async fn a_hold_on_changes_stops_every_write_but_keeps_the_workspace_readable() {
    let w = world().await;
    let x = org(&w, "held-x").await;
    let y = org(&w, "held-y").await;
    let created = w
        .anonymous()
        .dev(x)
        .post("/v1/projects", json!({ "name": "before" }))
        .await;
    created.expect(StatusCode::CREATED);

    plant(&w, x, "billing.suspension", &["changes", "agents"]).await;
    after_cache().await;

    // Writes are refused with the hold's reason; reads still answer.
    let r = w
        .anonymous()
        .dev(x)
        .post("/v1/projects", json!({ "name": "after" }))
        .await;
    let body = r.expect(StatusCode::LOCKED).body;
    assert_eq!(body["type"], "urn:locksmith:problem:workspace-held");
    assert_eq!(body["detail"], REASON);
    let listed = w.anonymous().dev(x).get("/v1/projects").await;
    assert_eq!(
        listed.expect(StatusCode::OK).body["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    // Writes that keep the workspace safe stay open.
    w.anonymous()
        .dev(x)
        .post("/v1/agent-sessions/revoke-all", Value::Null)
        .await
        .expect(StatusCode::OK);
    // Another workspace is untouched.
    w.anonymous()
        .dev(y)
        .post("/v1/projects", json!({ "name": "free" }))
        .await
        .expect(StatusCode::CREATED);

    // Every member sees what stopped and why.
    let holds = w
        .anonymous()
        .dev(x)
        .get(HOLDS)
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(holds["items"][0]["key"], "billing.suspension");
    assert_eq!(holds["items"][0]["stops"], json!(["changes", "agents"]));
    assert_eq!(holds["items"][0]["reason"], REASON);
    assert_eq!(holds["items"][0]["placed_by"], "service");
    // The pause reads as on while any hold stops agents.
    let pause = w
        .anonymous()
        .dev(x)
        .get("/v1/orgs/current/agent-pause")
        .await;
    let pause = pause.expect(StatusCode::OK).body;
    assert_eq!(pause["paused"], true);
    // A service's hold: only that service lifts it, so it cannot be resumed from here.
    assert_eq!(pause["can_resume"], false);
    assert_eq!(pause["held_by"][0]["key"], "billing.suspension");

    lift(&w, x, "billing.suspension").await;
    after_cache().await;
    w.anonymous()
        .dev(x)
        .post("/v1/projects", json!({ "name": "after" }))
        .await
        .expect(StatusCode::CREATED);
}

#[tokio::test]
async fn a_hold_on_agents_reaches_the_gateway_and_its_agent_only_reads() {
    let w = world().await;
    let x = org(&w, "agents-x").await;
    let before = internal(&w, x)
        .get("/internal/v1/agent-access")
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(before["agents_paused"], false);
    assert_eq!(before["holds"], json!([]));

    plant(&w, x, "security.quarantine", &["agents"]).await;
    after_cache().await;
    let after = internal(&w, x)
        .get("/internal/v1/agent-access")
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(after["agents_paused"], true);
    assert_eq!(after["holds"][0]["key"], "security.quarantine");
    assert_eq!(after["holds"][0]["reason"], REASON);
    // The gateway gets no agent's grants while agents are stopped.
    let grants = internal(&w, x)
        .get(&format!("/internal/v1/agents/{}/grants", Uuid::new_v4()))
        .await;
    grants.expect(StatusCode::LOCKED);
    // A stop on agents alone leaves people's changes open.
    w.anonymous()
        .dev(x)
        .post("/v1/projects", json!({ "name": "people-still-work" }))
        .await
        .expect(StatusCode::CREATED);
    // Services read the holds too.
    let listed = internal(&w, x).get("/internal/v1/holds").await;
    assert_eq!(
        listed.expect(StatusCode::OK).body["items"][0]["key"],
        "security.quarantine"
    );
}

async fn as_bob(
    w: &World,
    m: axum::http::Method,
    key: &str,
    body: Option<Value>,
) -> common::people::Reply {
    w.as_("bob-holds")
        .send(m, &format!("{HOLDS}/{key}"), body)
        .await
}

#[tokio::test]
async fn owners_place_and_lift_admin_holds_and_only_admin_ones() {
    let w = world().await;
    let x = org(&w, "admin-x").await;
    let hold = json!({ "stops": ["changes"], "reason": "Moving to a new region tonight." });

    // The dev-only header acts as the install's service, which manages any workspace.
    let by_service = w
        .anonymous()
        .dev(x)
        .put(&format!("{HOLDS}/admin.changes"), hold.clone())
        .await;
    assert_eq!(
        by_service.expect(StatusCode::OK).body["items"][0]["placed_by"],
        "service"
    );

    let bob = w.person("bob-holds").await;
    let placed = as_bob(
        &w,
        axum::http::Method::PUT,
        "admin.changes",
        Some(hold.clone()),
    )
    .await;
    assert_eq!(
        placed.expect(StatusCode::OK).body["items"][0]["placed_by"],
        "user"
    );
    // Seen at once: this instance forgot its cached holds.
    w.as_("bob-holds")
        .post("/v1/projects", json!({ "name": "blocked" }))
        .await
        .expect(StatusCode::LOCKED);
    // Placing it again changes nothing and records nothing.
    as_bob(
        &w,
        axum::http::Method::PUT,
        "admin.changes",
        Some(hold.clone()),
    )
    .await
    .expect(StatusCode::OK);
    // Billing's and security's holds are theirs alone.
    as_bob(
        &w,
        axum::http::Method::PUT,
        "billing.suspension",
        Some(hold.clone()),
    )
    .await
    .expect(StatusCode::FORBIDDEN);
    as_bob(
        &w,
        axum::http::Method::PUT,
        "admin.bad",
        Some(json!({ "stops": ["Changes"], "reason": "x" })),
    )
    .await
    .expect(StatusCode::BAD_REQUEST);

    as_bob(&w, axum::http::Method::DELETE, "admin.changes", None)
        .await
        .expect(StatusCode::NO_CONTENT);
    as_bob(&w, axum::http::Method::DELETE, "admin.changes", None)
        .await
        .expect(StatusCode::NOT_FOUND);
    w.as_("bob-holds")
        .post("/v1/projects", json!({ "name": "open-again" }))
        .await
        .expect(StatusCode::CREATED);

    let kinds: Vec<String> = w
        .ledger(bob.org)
        .await
        .into_iter()
        .map(|e| e.0)
        .filter(|k| k.starts_with("workspace."))
        .collect();
    assert_eq!(kinds, ["workspace.held", "workspace.released"]);
}
