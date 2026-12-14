//! Deleting a secret knowingly: before the delete, admins see what uses it (MCP servers, bindings, integrations,
//! grants, shares); after it, each MCP server that signed in with it needs a new secret, and owners and admins are
//! told.

mod common;

use std::sync::Arc;

use axum::http::StatusCode;
use common::mcp::*;
use common::people::World;
use ls_control_plane::db::sql;
use serde_json::Value;
use uuid::Uuid;

async fn path_of(w: &World, secret: Uuid) -> String {
    let mut c = w.pg.admin().await;
    let (project, env): (Uuid, Uuid) =
        sql::query_as("SELECT project_id, environment_id FROM secrets WHERE id = $1")
            .bind(secret)
            .fetch_one(&mut c)
            .await
            .unwrap();
    format!("/v1/projects/{project}/environments/{env}/secrets/{secret}")
}

#[tokio::test]
async fn deleting_a_secret_lists_its_uses_first_and_tells_owners_and_admins() {
    let check = Arc::new(FakeCheck::default());
    let w = world_checked(check.clone()).await;
    let x = workspace(&w, "usages").await;
    let [s1, s2, _] = x.secrets;
    member(&w, x.id, "adam", "admin").await;
    member(&w, x.id, "carol", "member").await;
    check.lists(&["get_issue"]);
    let linear = connect(&w, x.id, custom("linear", s1)).await;
    let path = path_of(&w, s1).await;

    // Admins see what uses it; to a member who may not delete it, it is not there.
    let seen = as_in(&w, "adam", x.id)
        .get(&format!("{path}/usages"))
        .await
        .expect(StatusCode::OK)
        .body;
    let items = seen["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{seen}");
    assert_eq!(items[0]["kind"], "mcp_server");
    assert_eq!(items[0]["name"], "linear");
    assert_eq!(items[0]["ref_id"], linear.to_string());
    assert_eq!(items[0]["breaks"], true);
    assert_eq!(items[0]["of_kind"], 1);
    as_in(&w, "carol", x.id)
        .get(&format!("{path}/usages"))
        .await
        .expect(StatusCode::NOT_FOUND);
    // A secret nothing uses has nothing to list.
    let other = path_of(&w, s2).await;
    let none = as_in(&w, "olga", x.id)
        .get(&format!("{other}/usages"))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(none["items"], Value::Array(vec![]));

    // Deleted anyway: the server needs a new secret, and the ledger says so.
    as_in(&w, "olga", x.id)
        .delete(&path)
        .await
        .expect(StatusCode::NO_CONTENT);
    let server = as_in(&w, "olga", x.id)
        .get(&format!("{SERVERS}/{linear}"))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(server["status"], "needs_sign_in");
    assert_eq!(server["secret_id"], Value::Null);
    let ledger = w.ledger(x.id).await;
    assert_eq!(
        ledger
            .iter()
            .filter(|e| e.0 == "mcp.server_needs_attention")
            .count(),
        1
    );

    // The owner and the admin are told, with the server's name and a link to its settings; a member is not.
    for who in ["olga", "adam"] {
        let page = as_in(&w, who, x.id)
            .get("/v1/notifications")
            .await
            .expect(StatusCode::OK)
            .body;
        let told: Vec<&Value> = page["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|i| i["kind"] == "mcp.server_needs_attention")
            .collect();
        assert_eq!(told.len(), 1, "{who}: {page}");
        assert_eq!(told[0]["title"], "linear needs a new secret");
        assert_eq!(told[0]["level"], "urgent");
        assert_eq!(
            told[0]["payload"]["link"],
            format!("/access/mcp-servers/{linear}/settings")
        );
    }
    let page = as_in(&w, "carol", x.id)
        .get("/v1/notifications")
        .await
        .expect(StatusCode::OK)
        .body;
    assert!(
        !page["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["kind"] == "mcp.server_needs_attention"),
        "{page}"
    );

    // A new secret makes it active again by itself.
    check.lists(&["get_issue"]);
    let [_, _, s3] = x.secrets;
    let fixed = as_in(&w, "olga", x.id)
        .patch(
            &format!("{SERVERS}/{linear}"),
            serde_json::json!({ "credential": { "auth": "secret_header", "secret_id": s3 } }),
        )
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(fixed["status"], "active", "{fixed}");
}
