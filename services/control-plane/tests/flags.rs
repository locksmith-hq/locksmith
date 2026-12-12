//! `GET /v1/flags`: release toggles, evaluated, against a real Postgres through the whole app.

mod common;

use std::sync::Arc;

use axum::http::StatusCode;
use common::people::World;
use ls_flags::{Flag, FlagSet, FlagState, Flags, StaticSource};
use serde_json::{Value, json};
use uuid::Uuid;

const FLAGS: &str = "/v1/flags";

async fn org(w: &World) -> Uuid {
    let r = w
        .anonymous()
        .post("/v1/orgs", json!({ "name": "Flags" }))
        .await;
    let id = r.expect(StatusCode::CREATED).body["id"].clone();
    w.internal_id(id.as_str().unwrap()).await
}

#[tokio::test]
async fn the_open_build_has_no_flags_and_code_defaults_apply() {
    let w = World::start().await;
    let a = org(&w).await;
    let body = w
        .anonymous()
        .dev(a)
        .get(FLAGS)
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(body, json!({ "flags": {} }));
}

#[tokio::test]
async fn reading_flags_needs_a_signed_in_member() {
    let w = World::start().await;
    w.anonymous()
        .get(FLAGS)
        .await
        .expect(StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn an_injected_store_is_evaluated() {
    let mut off = Flag::release("console.old-page", true);
    off.state = FlagState::Disabled;
    let set = FlagSet::from_flags(
        4,
        [
            Flag::release("console.new-billing", true),
            Flag::release("console.kms-filters", false),
            off,
        ],
    )
    .0;
    let flags = Arc::new(Flags::new(StaticSource(set)));
    let w = World::start_with(|state| state.with_flags(flags)).await;
    let a = org(&w).await;
    let body = w
        .anonymous()
        .dev(a)
        .get(FLAGS)
        .await
        .expect(StatusCode::OK)
        .body;
    let f = &body["flags"];
    assert_eq!(f["console.new-billing"]["result"], true);
    assert_eq!(f["console.new-billing"]["variant"], "on");
    assert_eq!(f["console.new-billing"]["reason"], "STATIC");
    assert_eq!(f["console.kms-filters"]["result"], false);
    assert_eq!(f["console.old-page"]["result"], Value::Null);
    assert_eq!(f["console.old-page"]["reason"], "DISABLED");
    assert!(f["console.old-page"].get("variant").is_none());
    assert!(f["console.new-billing"].get("error_code").is_none());
}
