//! Agent hooks an owner or admin keeps on for everyone (owner decision 2027-01-01): members cannot change it, and the
//! desktop app reads it for all of the user's workspaces at once.

mod common;

use axum::http::StatusCode;
use common::mcp::*;
use serde_json::{Value, json};

const SETTING: &str = "/v1/orgs/current/agent-hooks";

#[tokio::test]
async fn owners_and_admins_keep_the_hooks_on_for_every_member() {
    let w = world().await;
    let (x, other) = (workspace(&w, "kept").await, workspace(&w, "free").await);
    member(&w, x.id, "adam", "admin").await;
    member(&w, x.id, "carol", "member").await;
    member(&w, other.id, "carol", "member").await;
    let read = async |who: &str| {
        as_in(&w, who, x.id)
            .get(SETTING)
            .await
            .expect(StatusCode::OK)
    };
    assert_eq!(read("carol").await.body, json!({ "required": false }));

    let refused = as_in(&w, "carol", x.id)
        .put(SETTING, json!({ "required": true }))
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{:?}", refused.body);
    let empty = as_in(&w, "adam", x.id).put(SETTING, json!({})).await;
    assert_eq!(empty.status, StatusCode::BAD_REQUEST, "{:?}", empty.body);
    assert_eq!(read("carol").await.body, json!({ "required": false }));

    for (who, on) in [
        ("adam", true),
        ("olga", true),
        ("olga", false),
        ("adam", true),
    ] {
        let r = as_in(&w, who, x.id)
            .put(SETTING, json!({ "required": on }))
            .await
            .expect(StatusCode::OK);
        assert_eq!(r.body, json!({ "required": on }));
        assert_eq!(read("carol").await.body, json!({ "required": on }));
    }
    // The second `true` changed nothing, so it is not in the audit log.
    let ledger = w.ledger(x.id).await;
    let changes = ledger.iter().filter(|e| e.0 == "org.agent_hooks_changed");
    assert_eq!(changes.count(), 3);

    // Seen from her other workspace too, so choosing that one in the app does not end it.
    let mine = as_in(&w, "carol", other.id)
        .get("/v1/orgs")
        .await
        .expect(StatusCode::OK)
        .body;
    let kept: Vec<&Value> = mine["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|o| o["agent_hooks_required"] == true)
        .collect();
    assert_eq!(kept.len(), 1, "{mine}");
    assert_eq!(kept[0]["role"], "member");
}
