//! Servers of the workspace are reached by their rules alone.

use super::*;

// ---------------------------------------------------------------------------------------------
// An org's MCP server (change mcp-gateway-access-model): no credential, decided by its rules.

pub(super) const SERVER_ID: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000d9);

pub(super) const RULE_ID: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000da);

#[tokio::test]
async fn hop_without_a_credential_sends_no_header_and_decrypts_nothing() {
    let up = upstream().await;
    let kit = Kit::new();
    let mut b = binding(&up.url, "Authorization", "Bearer {secret}", true);
    (b.secret_id, b.header, b.template) = (None, None, None);
    b.server_id = Some(SERVER_ID);

    let tools = list_tools(&kit.deps(), &b, ME, None).await.expect("tools");
    assert_eq!(tools.tools[0].name, "echo");
    let r = call_tool(
        &kit.deps(),
        &b,
        ME,
        CallToolRequestParams::new("echo"),
        super::super::super::elicit::Modes::default(),
    )
    .await
    .map(complete)
    .expect("call");
    assert!(text(&r).contains("echoed"));
    let hits = up.seen.hits();
    assert!(!hits.is_empty());
    for h in &hits {
        assert!(h.headers.get("authorization").is_none(), "{:?}", h.rpc());
    }
    assert_eq!(
        kit.fetches(),
        0,
        "no secret is read for a server without one"
    );
}

/// The gateway router over one org server, `docs`, at `up`, its rules answered by `cp`. The
/// agent holds no grant at all.
fn rules_app(up: &Upstream, cp: &MockServer, audit: Arc<MemoryAudit>) -> Router {
    rules_app_with(up, cp, audit, None)
}

/// As [`rules_app`], with the rules' cache lifetime and timeout when given.
fn rules_app_with(
    up: &Upstream,
    cp: &MockServer,
    audit: Arc<MemoryAudit>,
    timings: Option<(Duration, Duration)>,
) -> Router {
    let (decryptor, _material) = decryptor();
    let auth = Arc::new(AgentAuth::new(
        ORG,
        Arc::new(StubJwks::with(vec![signer().jwk().clone()])),
        JwksSettings::default(),
    ));
    let mut server = binding(&up.url, "Authorization", "Bearer {secret}", true);
    server.name = "docs".to_owned();
    (server.secret_id, server.header, server.template) = (None, None, None);
    server.server_id = Some(SERVER_ID);
    let bindings = Bindings {
        org_id: ORG,
        bindings: Vec::new(),
        aws_bindings: Vec::new(),
        gcp_bindings: Vec::new(),
        ssh_bindings: Vec::new(),
        pg: Vec::new(),
        git_bindings: Vec::new(),
        mcp_upstreams: vec![server],
    };
    let control_plane =
        crate::decrypt::ControlPlane::new(cp.uri().parse().unwrap(), ORG, "s".repeat(32).into())
            .unwrap();
    let mut policy = crate::mcp_upstream::rules::RulesToolPolicy::new(
        Arc::new(control_plane),
        &bindings.mcp_upstreams,
    );
    if let Some((ttl, timeout)) = timings {
        policy = policy.with_timings(ttl, timeout);
    }
    let policy = Arc::new(policy);
    let relay = Relay::new(
        auth.clone(),
        Arc::new(StubGrants::default()),
        bindings,
        decryptor,
        Arc::new(StubResolver::default()),
        audit,
        RelayOptions::default(),
    );
    crate::app::build(
        AppState::new(Arc::new(ReadyFlag::new(true)))
            .with_relay(Arc::new(relay))
            .with_mcp(McpEndpoint::new(auth, &[HOST.to_owned()]))
            .with_tool_policy(policy),
    )
}

pub(super) async fn decisions(cp: &MockServer, reachable: bool, decision: &str) {
    cp.reset().await;
    Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::path(format!(
            "/internal/v1/gateway/mcp-servers/{SERVER_ID}/decisions"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "reachable": reachable,
            "tools": [{"name": "echo", "decision": decision, "rule_id": RULE_ID, "reason": null}],
        })))
        .mount(cp)
        .await;
}

pub(super) async fn open_session(app: &Router, bearer: &str) -> crate::mcp_upstream::tests::Answer {
    crate::mcp_upstream::tests::send(
        app,
        "/mcp/upstream/docs",
        Some(bearer),
        HOST,
        None,
        INITIALIZE,
    )
    .await
}

async fn upstream_list(app: &Router, bearer: &str) -> Value {
    use tower::ServiceExt as _;
    let resp = app
        .clone()
        .oneshot(
            axum::http::Request::get("/v1/mcp/upstreams")
                .header("authorization", bearer)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn an_org_server_is_reached_and_decided_by_its_rules_alone() {
    use crate::mcp_upstream::tests::send;
    let up = upstream().await;
    let cp = MockServer::start().await;
    let audit = Arc::new(MemoryAudit::default());
    let app = rules_app(&up, &cp, audit.clone());
    let bearer = format!("Bearer {}", agent_token(600));
    let path = "/mcp/upstream/docs";

    // Allowed by a rule: no grant needed, listed, called with no credential, the rule recorded.
    decisions(&cp, true, "allow").await;
    assert_eq!(
        upstream_list(&app, &bearer).await,
        serde_json::json!({"upstreams": ["docs"]})
    );
    let init = open_session(&app, &bearer).await;
    assert_eq!(init.status, StatusCode::OK);
    let sid = init.session().expect("session");
    let list = send(
        &app,
        path,
        Some(&bearer),
        HOST,
        Some(&sid),
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
    )
    .await;
    assert_eq!(
        list.message()["result"]["tools"][0]["name"],
        "echo",
        "{}",
        list.text
    );
    let call = send(
        &app,
        path,
        Some(&bearer),
        HOST,
        Some(&sid),
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{}}}"#,
    )
    .await;
    assert!(
        call.message()["result"].to_string().contains("echoed"),
        "{}",
        call.text
    );
    for h in up.seen.hits() {
        assert!(h.headers.get("authorization").is_none());
    }
    let events = audit.mcp_upstream();
    assert_eq!(events.len(), 2, "pending and outcome");
    for (_, ev) in &events {
        assert_eq!(ev.rule_id, Some(RULE_ID));
        assert_eq!(ev.upstream, "docs");
    }
    // The control plane saw the catalogue: name, digest and the description, for an admin's review.
    let sent: Vec<Value> = cp
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|r| serde_json::from_slice(&r.body).unwrap())
        .collect();
    let with_tools = sent
        .iter()
        .find(|b| !b["tools"].as_array().unwrap().is_empty())
        .expect("a catalogue was sent");
    assert_eq!(with_tools["tools"][0]["name"], "echo");
    assert_eq!(
        with_tools["tools"][0]["description_sha256"]
            .as_str()
            .map(str::len),
        Some(64)
    );
    assert_eq!(with_tools["tools"][0]["description"], "echoes");

    // Needs approval (after the 10 s cache, so on a fresh app): listed, the call held.
    let audit = Arc::new(MemoryAudit::default());
    let app = rules_app(&up, &cp, audit.clone());
    decisions(&cp, true, "approve").await;
    let sid = open_session(&app, &bearer)
        .await
        .session()
        .expect("session");
    let call = send(
        &app,
        path,
        Some(&bearer),
        HOST,
        Some(&sid),
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{}}}"#,
    )
    .await;
    assert!(call.text.contains("approval_required"), "{}", call.text);
    let events = audit.mcp_upstream();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].1.decision, ToolDecision::Hold);
    assert_eq!(events[0].1.rule_id, Some(RULE_ID));

    // Hidden: not listed, a call is an unknown tool.
    let app = rules_app(&up, &cp, Arc::new(MemoryAudit::default()));
    decisions(&cp, true, "hide").await;
    let sid = open_session(&app, &bearer)
        .await
        .session()
        .expect("session");
    let list = send(
        &app,
        path,
        Some(&bearer),
        HOST,
        Some(&sid),
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
    )
    .await;
    assert_eq!(
        list.message()["result"]["tools"],
        serde_json::json!([]),
        "{}",
        list.text
    );

    // Not reachable, or rules that cannot be read: answered like an unknown name, never listed.
    for reachable in [false, true] {
        let app = rules_app(&up, &cp, Arc::new(MemoryAudit::default()));
        if reachable {
            cp.reset().await;
            Mock::given(any())
                .respond_with(ResponseTemplate::new(500))
                .mount(&cp)
                .await;
        } else {
            decisions(&cp, false, "allow").await;
        }
        assert_eq!(
            open_session(&app, &bearer).await.status,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            upstream_list(&app, &bearer).await,
            serde_json::json!({"upstreams": []})
        );
    }
}

pub(super) const CALL_ECHO: &str =
    r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{}}}"#;

pub(super) const LIST: &str = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#;

/// The control plane answers `reachable` and `tools` as given.
pub(super) async fn answer_with(cp: &MockServer, reachable: bool, tools: Value) {
    cp.reset().await;
    Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::path(format!(
            "/internal/v1/gateway/mcp-servers/{SERVER_ID}/decisions"
        )))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({"reachable": reachable, "tools": tools})),
        )
        .mount(cp)
        .await;
}

pub(super) fn tools_calls(up: &Upstream) -> usize {
    up.seen.rpcs().iter().filter(|m| *m == "tools/call").count()
}

/// What the rules refuse holds for a direct `tools/call` too, not only in the list: a hidden tool and a tool the
/// control plane's answer leaves out are unknown tools, an approve is listed but held, and none of them reaches the
/// upstream. Each refusal is one `denied` event with the deciding rule, when one decided.
#[tokio::test]
async fn an_org_servers_refusals_hold_for_a_direct_call() {
    use crate::audit::{McpUpstreamOutcome, McpUpstreamPhase, McpUpstreamReason};
    use crate::mcp_upstream::tests::send;
    use serde_json::json;
    let up = upstream().await;
    let cp = MockServer::start().await;
    let bearer = format!("Bearer {}", agent_token(600));
    let path = "/mcp/upstream/docs";
    // (the answer's tools, listed, the call's error, the event's decision and reason, its rule)
    let cases = [
        (
            json!([{"name": "echo", "decision": "hide", "rule_id": RULE_ID, "reason": "denied"}]),
            false,
            "unknown_tool",
            ToolDecision::Hide,
            McpUpstreamReason::Hide,
            Some(RULE_ID),
        ),
        (
            json!([{"name": "echo", "decision": "hide", "rule_id": null, "reason": "no_rule"}]),
            false,
            "unknown_tool",
            ToolDecision::Hide,
            McpUpstreamReason::Hide,
            None,
        ),
        (
            json!([]),
            false,
            "unknown_tool",
            ToolDecision::Hide,
            McpUpstreamReason::Hide,
            None,
        ),
        (
            json!([{"name": "other", "decision": "allow", "rule_id": RULE_ID}]),
            false,
            "unknown_tool",
            ToolDecision::Hide,
            McpUpstreamReason::Hide,
            None,
        ),
        (
            json!([{"name": "echo", "decision": "approve", "rule_id": RULE_ID, "reason": null}]),
            true,
            "approval_required",
            ToolDecision::Hold,
            McpUpstreamReason::Hold,
            Some(RULE_ID),
        ),
    ];
    for (tools, listed, error, decision, reason, rule) in cases {
        let what = tools.to_string();
        let audit = Arc::new(MemoryAudit::default());
        let app = rules_app(&up, &cp, audit.clone());
        answer_with(&cp, true, tools).await;
        let sid = open_session(&app, &bearer)
            .await
            .session()
            .expect("session");
        let list = send(&app, path, Some(&bearer), HOST, Some(&sid), LIST).await;
        let names: Vec<Value> = list.message()["result"]["tools"]
            .as_array()
            .expect("a list")
            .iter()
            .map(|t| t["name"].clone())
            .collect();
        assert_eq!(names.contains(&json!("echo")), listed, "{what}");
        let before = tools_calls(&up);
        let call = send(&app, path, Some(&bearer), HOST, Some(&sid), CALL_ECHO).await;
        let message = call.message();
        let text = message["error"]["message"].as_str().unwrap_or_default();
        assert_eq!(text.split(':').next(), Some(error), "{what}: {text}");
        assert!(call.message().get("result").is_none(), "{what}");
        assert_eq!(tools_calls(&up), before, "{what}: forwarded");
        let events = audit.mcp_upstream();
        assert_eq!(events.len(), 1, "{what}");
        let ev = &events[0].1;
        assert_eq!(ev.phase, McpUpstreamPhase::Call, "{what}");
        assert_eq!(ev.outcome, McpUpstreamOutcome::Denied, "{what}");
        assert_eq!(ev.decision, decision, "{what}");
        assert_eq!(ev.reason, Some(reason), "{what}");
        assert_eq!(ev.rule_id, rule, "{what}");
        assert_eq!(ev.tool, "echo", "{what}");
    }
}

/// An agent the rules do not let reach the server, and any failure to read the rules, get exactly the `404` of a
/// name no server has, for a new session, inside an open one, and on the list of upstreams; the upstream is never
/// reached.
#[tokio::test]
async fn an_unreachable_or_unreadable_org_server_is_indistinguishable_from_an_unknown_name() {
    use crate::mcp_upstream::tests::send;
    use serde_json::json;
    let up = upstream().await;
    let cp = MockServer::start().await;
    let bearer = format!("Bearer {}", agent_token(600));
    let unknown = {
        let app = rules_app(&up, &cp, Arc::new(MemoryAudit::default()));
        answer_with(&cp, true, json!([{"name": "echo", "decision": "allow"}])).await;
        let a = send(
            &app,
            "/mcp/upstream/nope",
            Some(&bearer),
            HOST,
            None,
            INITIALIZE,
        )
        .await;
        assert_eq!(a.status, StatusCode::NOT_FOUND);
        a.error_without_request_id()
    };
    let failures: Vec<(&str, ResponseTemplate)> = vec![
        (
            "not reachable",
            ResponseTemplate::new(200).set_body_json(json!({
                "reachable": false,
                "tools": [{"name": "echo", "decision": "allow", "rule_id": RULE_ID}],
            })),
        ),
        ("401", ResponseTemplate::new(401)),
        ("403", ResponseTemplate::new(403)),
        ("404", ResponseTemplate::new(404)),
        ("500", ResponseTemplate::new(500)),
        ("502", ResponseTemplate::new(502)),
        (
            "garbage",
            ResponseTemplate::new(200).set_body_string("<html>oops</html>"),
        ),
        ("empty", ResponseTemplate::new(200)),
        (
            "missing reachable",
            ResponseTemplate::new(200).set_body_json(json!({"tools": []})),
        ),
        (
            "a decision the gateway does not know",
            ResponseTemplate::new(200).set_body_json(json!({
                "reachable": true,
                "tools": [{"name": "echo", "decision": "maybe"}],
            })),
        ),
        (
            "too slow",
            ResponseTemplate::new(200)
                .set_body_json(json!({"reachable": true, "tools": []}))
                .set_delay(Duration::from_millis(600)),
        ),
    ];
    for (what, failure) in failures {
        // Short cache and timeout: a session opened while allowed, then the rules fail.
        let app = rules_app_with(
            &up,
            &cp,
            Arc::new(MemoryAudit::default()),
            Some((Duration::from_millis(50), Duration::from_millis(200))),
        );
        answer_with(
            &cp,
            true,
            json!([{"name": "echo", "decision": "allow", "rule_id": RULE_ID}]),
        )
        .await;
        let sid = open_session(&app, &bearer)
            .await
            .session()
            .expect("session");
        cp.reset().await;
        Mock::given(any()).respond_with(failure).mount(&cp).await;
        tokio::time::sleep(Duration::from_millis(80)).await;
        let before = up.seen.hits().len();

        let fresh = open_session(&app, &bearer).await;
        assert_eq!(
            fresh.status,
            StatusCode::NOT_FOUND,
            "{what}: {}",
            fresh.text
        );
        assert_eq!(fresh.error_without_request_id(), unknown, "{what}");
        for body in [LIST, CALL_ECHO] {
            let a = send(
                &app,
                "/mcp/upstream/docs",
                Some(&bearer),
                HOST,
                Some(&sid),
                body,
            )
            .await;
            assert_eq!(
                a.status,
                StatusCode::NOT_FOUND,
                "{what}: {body}: {}",
                a.text
            );
            assert_eq!(a.error_without_request_id(), unknown, "{what}: {body}");
        }
        assert_eq!(
            upstream_list(&app, &bearer).await,
            json!({"upstreams": []}),
            "{what}"
        );
        assert_eq!(
            up.seen.hits().len(),
            before,
            "{what}: the upstream was reached"
        );
    }
}
