//! The gateway's agent-side OpenAPI document (`services/gateway/openapi.json`), which the SDKs are
//! generated from, is written by hand. These checks keep it honest: every JSON route the router
//! serves to agents is described and nothing else is, and the bodies the gateway serializes carry
//! exactly the properties the document names.

use std::collections::BTreeSet;

use ls_gateway::grants::{GrantList, GrantView};
use ls_gateway::mcp_upstream::list::UpstreamList;
use ls_gateway::relay::RelayResponse;
use serde_json::Value;
use uuid::Uuid;

fn spec() -> Value {
    serde_json::from_str(include_str!("../openapi.json")).expect("openapi.json parses")
}

/// Route paths in `src/app.rs` and the constants it merges, minus the protocol endpoints for
/// git and MCP clients, which the document says it leaves out.
fn served_paths() -> BTreeSet<String> {
    let app = include_str!("../src/app.rs");
    let mut out = BTreeSet::new();
    for part in app.split(".route(\n").chain(app.split(".route(")).skip(1) {
        let part = part.trim_start();
        if let Some(rest) = part.strip_prefix('"')
            && let Some(end) = rest.find('"')
        {
            out.insert(rest[..end].to_owned());
        }
    }
    out.insert(ls_gateway::mcp_upstream::list::PATH.to_owned());
    out.retain(|p| !p.starts_with("/git/") && !p.starts_with("/mcp"));
    out
}

#[test]
fn document_is_3_1_and_describes_exactly_the_agent_routes() {
    let spec = spec();
    assert_eq!(spec["openapi"], "3.1.0");
    let described: BTreeSet<String> = spec["paths"].as_object().unwrap().keys().cloned().collect();
    assert_eq!(described, served_paths());
}

#[test]
fn agent_routes_need_the_agent_token() {
    let spec = spec();
    for (path, item) in spec["paths"].as_object().unwrap() {
        for (method, op) in item.as_object().unwrap() {
            let id = op["operationId"].as_str().expect("operationId");
            let security = op.get("security").cloned().unwrap_or(Value::Null);
            if path.starts_with("/v1/") {
                assert_eq!(
                    security,
                    serde_json::json!([{"agent_token": []}]),
                    "{method} {path} ({id})"
                );
            } else {
                assert!(security.is_null(), "{method} {path} ({id}) is open");
            }
        }
    }
}

fn keys(v: &Value) -> BTreeSet<String> {
    v.as_object().unwrap().keys().cloned().collect()
}

/// `value` has only properties the schema names, and every required one.
fn matches(schema_name: &str, value: &Value) {
    let spec = spec();
    let schema = &spec["components"]["schemas"][schema_name];
    let props = keys(&schema["properties"]);
    let required: BTreeSet<String> = schema["required"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    let got = keys(value);
    assert!(
        got.is_subset(&props),
        "{schema_name}: {got:?} has properties the document lacks ({props:?})"
    );
    assert!(
        required.is_subset(&got),
        "{schema_name}: {got:?} misses required {required:?}"
    );
}

#[test]
fn serialized_bodies_match_the_document() {
    let full = GrantView {
        database: Some("orders".into()),
        secret_id: Uuid::nil(),
        public_id: Some("sec_x".into()),
        secret_name: "OPENAI".into(),
        project: Some("payments".into()),
        environment: Some("production".into()),
        mode: "relay".into(),
        expires_at: Some(time::OffsetDateTime::UNIX_EPOCH),
        allowed_origin: Some("https://api.example.com".into()),
        current_version: Some(2),
    };
    let bare = GrantView {
        database: None,
        secret_id: Uuid::nil(),
        public_id: None,
        secret_name: "GITHUB".into(),
        project: None,
        environment: None,
        mode: "relay".into(),
        expires_at: None,
        allowed_origin: None,
        current_version: None,
    };
    let list = serde_json::to_value(GrantList {
        agent_id: Uuid::nil(),
        grants: vec![full, bare],
    })
    .unwrap();
    matches("GrantList", &list);
    for g in list["grants"].as_array().unwrap() {
        matches("Grant", g);
    }
    let text = RelayResponse {
        status: 200,
        headers: vec![("a".into(), "b".into())],
        body: Some("ok".into()),
        body_base64: None,
    };
    matches("RelayResponse", &serde_json::to_value(text).unwrap());
    let bytes = RelayResponse {
        status: 200,
        headers: vec![],
        body: None,
        body_base64: Some("AA==".into()),
    };
    matches("RelayResponse", &serde_json::to_value(bytes).unwrap());
    matches(
        "UpstreamList",
        &serde_json::to_value(UpstreamList {
            upstreams: vec!["linear".into()],
        })
        .unwrap(),
    );
}

#[test]
fn every_documented_relay_request_property_is_accepted() {
    // `RelayRequest` refuses unknown fields, so a property the document invents would fail here.
    let spec = spec();
    let props = keys(&spec["components"]["schemas"]["RelayRequest"]["properties"]);
    let sample = serde_json::json!({
        "secret_id": Uuid::nil(),
        "version": 1,
        "method": "POST",
        "url": "https://api.example.com/v1/x",
        "headers": [["content-type", "application/json"]],
        "body": "{}",
        "body_base64": null,
    });
    assert_eq!(keys(&sample), props);
    let _: ls_gateway::relay::RelayRequest = serde_json::from_value(sample).expect("accepted");
    let map_headers = serde_json::json!({
        "secret_id": Uuid::nil(), "version": 1, "method": "GET", "url": "https://a.example",
        "headers": {"accept": "application/json"},
    });
    let _: ls_gateway::relay::RelayRequest =
        serde_json::from_value(map_headers).expect("map headers accepted");
}
