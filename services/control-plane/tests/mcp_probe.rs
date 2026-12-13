//! Smith MCP's "paste an address": the gateway tries the URL with no credential and the API says how the server
//! signs in, with its tools when it needs nothing, and what the directory or the MCP Registry knows about the URL.

mod common;

use std::sync::Arc;

use axum::http::StatusCode;
use common::mcp::*;
use ls_control_plane::db::sql;
use serde_json::json;

const PROBE: &str = "/v1/mcp-servers/probe";

#[tokio::test]
async fn an_address_says_how_the_server_signs_in_and_what_it_is() {
    let check = Arc::new(FakeCheck::default());
    let w = world_checked(check.clone()).await;
    let x = workspace(&w, "probe").await;
    let olga = || as_in(&w, "olga", x.id);
    let url = "https://mcp.notes.example.com/mcp";

    // An open server: no sign-in, its tools, a name from the host.
    check.lists(&["list_notes", "add_note"]);
    let r = olga()
        .post(PROBE, json!({ "url": url }))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(r["sign_in"], "none");
    assert_eq!(r["tools"].as_array().unwrap().len(), 2);
    assert_eq!(r["display_name"], "Notes");
    assert_eq!(r["slug"], "notes");
    assert!(r["catalog_key"].is_null() && r["registry"].is_null(), "{r}");
    // The gateway was asked to try a check that holds this URL and no credential.
    let (_, check_id) = *check.ran.lock().unwrap().last().unwrap();
    let mut c = w.pg.admin().await;
    let (at, auth, secret): (String, String, Option<uuid::Uuid>) =
        sql::query_as("SELECT url, auth, secret_id FROM mcp_server_checks WHERE id = $1")
            .bind(check_id)
            .fetch_one(&mut c)
            .await
            .unwrap();
    assert_eq!((at.as_str(), auth.as_str(), secret), (url, "none", None));

    // The MCP Registry knows the URL: its title and header; the slug skips one taken.
    sql::query(
        "INSERT INTO mcp_registry_servers (key, name, title, version, url, header, header_secret, header_hint) \
         VALUES ('a1b2c3d4e5f6a1b2c3d4e5f6', 'com.example/notes', 'Team Notes', '1.0.0', $1, 'X-Api-Key', true, 'Your key')",
    )
    .bind(format!("{url}/"))
    .execute(&mut c)
    .await
    .unwrap();
    connect(&w, x.id, open_server("team-notes")).await;
    check.fails("upstream_unauthorized");
    let r = olga()
        .post(PROBE, json!({ "url": url }))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(r["sign_in"], "key");
    assert_eq!(r["tools"], json!([]));
    assert_eq!(r["display_name"], "Team Notes");
    assert_eq!(r["slug"], "team-notes-2");
    assert_eq!(r["registry"]["header"], "X-Api-Key");

    // OAuth.
    check.fails("upstream_oauth_required");
    let r = olga()
        .post(PROBE, json!({ "url": url }))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(r["sign_in"], "oauth");

    // A curated server: its catalog key and name.
    check.fails("upstream_unauthorized");
    let r = olga()
        .post(PROBE, json!({ "url": "https://api.githubcopilot.com/mcp" }))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(r["catalog_key"], "github");
    assert_eq!(r["display_name"], "GitHub");

    // Anything else is the reason, in words; every try is audited.
    check.fails("upstream_unreachable");
    let r = olga().post(PROBE, json!({ "url": url })).await;
    problem(&r, StatusCode::UNPROCESSABLE_ENTITY, "unprocessable");
    assert!(
        r.body["detail"]
            .as_str()
            .unwrap()
            .contains("could not reach")
    );
    let k = kinds(&w, x.id).await;
    let checked = w
        .ledger(x.id)
        .await
        .iter()
        .filter(|e| e.0 == "mcp.server_checked")
        .count();
    assert_eq!(checked, 6, "{k:?}");
}

#[tokio::test]
async fn only_owners_and_admins_try_an_address_and_only_https() {
    let check = Arc::new(FakeCheck::default());
    let w = world_checked(check.clone()).await;
    let x = workspace(&w, "probe-who").await;
    member(&w, x.id, "mona", "member").await;
    let r = as_in(&w, "mona", x.id)
        .post(PROBE, json!({ "url": "https://mcp.example.com/mcp" }))
        .await;
    problem(&r, StatusCode::FORBIDDEN, "forbidden");
    let r = as_in(&w, "olga", x.id)
        .post(PROBE, json!({ "url": "http://mcp.example.com/mcp" }))
        .await;
    problem(&r, StatusCode::BAD_REQUEST, "validation");
    assert!(check.ran.lock().unwrap().is_empty());
}
