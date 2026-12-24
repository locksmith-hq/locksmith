//! The access-rule policy against a stand-in control plane (wiremock): the request it sends, the
//! mapping of each answer, fail-closed on every kind of failure, the cache and the fallback to
//! the static table for a config-file upstream.

use std::sync::Arc;
use std::time::Duration;

use ls_mcp_server::upstream::{CatalogueEntry, ToolDecision, ToolPolicy, ToolQuery};
use serde_json::{Value, json};
use uuid::Uuid;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::RulesToolPolicy;
use crate::config::McpUpstream;
use crate::decrypt::{ControlPlane, ORG_HEADER};

const ORG: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000e1);
const AGENT: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000e2);
const SERVER: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000e3);
const RULE: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000e4);
const TOKEN: &str = "service-token-for-tests-0123456789";
const DIGEST: &str = "3b0e6b6a1cd2f3e3c6bc3c2e0b0f6f4f6d4f2b5c1e9a8b7c6d5e4f3a2b1c0d9e";

fn decisions_path() -> String {
    format!("/internal/v1/gateway/mcp-servers/{SERVER}/decisions")
}

fn server(name: &str) -> McpUpstream {
    McpUpstream {
        user_input: Default::default(),
        oauth: false,
        name: name.to_owned(),
        url: "https://mcp.example.com/mcp".to_owned(),
        server_id: Some(SERVER),
        require_secret_grant: false,
        secret_id: None,
        header: None,
        template: None,
        default: ToolDecision::Hide,
        allow_private_hosts: false,
        version: 1,
        tools: Default::default(),
    }
}

fn fixed(name: &str) -> McpUpstream {
    McpUpstream {
        user_input: Default::default(),
        oauth: false,
        server_id: None,
        secret_id: Some(Uuid::from_u128(5)),
        header: Some("Authorization".to_owned()),
        template: Some("Bearer {secret}".to_owned()),
        default: ToolDecision::Deny,
        tools: [("list".to_owned(), ToolDecision::Allow)].into(),
        ..server(name)
    }
}

fn client(uri: &str) -> ControlPlane {
    ControlPlane::new(uri.parse().unwrap(), ORG, TOKEN.to_owned().into()).unwrap()
}

fn policy_for(cp: &MockServer, upstreams: &[McpUpstream]) -> RulesToolPolicy {
    RulesToolPolicy::new(Arc::new(client(&cp.uri())), upstreams)
}

fn entry(name: &str) -> CatalogueEntry {
    CatalogueEntry {
        name: name.to_owned(),
        ..CatalogueEntry::default()
    }
}

fn query(upstream: &str, catalogue: Vec<CatalogueEntry>) -> ToolQuery {
    ToolQuery {
        org: ORG.to_string(),
        agent: AGENT.to_string(),
        upstream: upstream.to_owned(),
        catalogue,
    }
}

fn answer(reachable: bool, tools: Value) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({"reachable": reachable, "tools": tools}))
}

/// The bodies the stand-in control plane received.
async fn bodies(cp: &MockServer) -> Vec<Value> {
    cp.received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .map(|r| serde_json::from_slice(&r.body).unwrap())
        .collect()
}

async fn asked(cp: &MockServer) -> usize {
    cp.received_requests().await.unwrap_or_default().len()
}

#[tokio::test]
async fn sends_the_agent_and_digests_and_maps_each_decision() {
    let cp = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(decisions_path()))
        .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
        .and(header(ORG_HEADER, ORG.to_string().as_str()))
        .respond_with(answer(
            true,
            json!([
                {"name": "read", "decision": "allow", "rule_id": RULE, "reason": null},
                {"name": "write", "decision": "approve", "rule_id": RULE, "reason": null},
                {"name": "drop", "decision": "hide", "rule_id": null, "reason": "denied"},
                {"name": "not_asked", "decision": "allow", "rule_id": null, "reason": null},
            ]),
        ))
        .expect(1)
        .mount(&cp)
        .await;
    let policy = policy_for(&cp, &[server("docs")]);
    let catalogue = vec![
        CatalogueEntry {
            name: "read".to_owned(),
            title: Some("Read".to_owned()),
            description_sha256: Some(DIGEST.to_owned()),
            description: Some("Reads a document.".to_owned()),
            read_only_hint: Some(true),
            destructive_hint: Some(false),
            input_schema: Some(json!({"type": "object"})),
        },
        entry("write"),
        entry("drop"),
        entry("silent"),
    ];
    let d = policy
        .decide_detailed(&query("docs", catalogue))
        .await
        .unwrap();
    assert!(d.reachable);
    assert_eq!(d.tools["read"].decision, ToolDecision::Allow);
    assert_eq!(
        d.tools["read"].rule_id.as_deref(),
        Some(RULE.to_string().as_str())
    );
    assert_eq!(d.tools["write"].decision, ToolDecision::Hold);
    assert_eq!(d.tools["drop"].decision, ToolDecision::Hide);
    // Not in the answer: hidden. Not in the catalogue: never decided.
    assert_eq!(d.tools["silent"].decision, ToolDecision::Hide);
    assert!(!d.tools.contains_key("not_asked"));

    let sent = bodies(&cp).await;
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["agent_id"], AGENT.to_string());
    assert_eq!(
        sent[0]["tools"][0],
        json!({
            "name": "read",
            "title": "Read",
            "description_sha256": DIGEST,
            "description": "Reads a document.",
            "read_only_hint": true,
            "destructive_hint": false,
            "input_schema": {"type": "object"},
        })
    );
    assert_eq!(
        sent[0]["tools"][1],
        json!({"name": "write", "title": null, "description_sha256": null, "read_only_hint": null, "destructive_hint": null})
    );
}

#[tokio::test]
async fn an_unreachable_server_hides_everything() {
    let cp = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(answer(
            false,
            json!([{"name": "read", "decision": "allow", "rule_id": RULE, "reason": null}]),
        ))
        .mount(&cp)
        .await;
    let policy = policy_for(&cp, &[server("docs")]);
    let d = policy
        .decide_detailed(&query("docs", vec![entry("read")]))
        .await
        .unwrap();
    assert!(!d.reachable);
    assert_eq!(d.tools["read"].decision, ToolDecision::Hide);
    let plain = policy
        .decide(&query("docs", vec![entry("read")]))
        .await
        .unwrap();
    assert_eq!(plain["read"], ToolDecision::Hide);
}

#[tokio::test]
async fn every_failure_fails_closed_and_is_not_cached() {
    let failures = [
        ResponseTemplate::new(500),
        ResponseTemplate::new(503),
        ResponseTemplate::new(404),
        ResponseTemplate::new(403),
        ResponseTemplate::new(401),
        ResponseTemplate::new(400),
        ResponseTemplate::new(204),
        ResponseTemplate::new(302).insert_header("location", "https://elsewhere.example.com/"),
        ResponseTemplate::new(200),
        ResponseTemplate::new(200).set_body_json(json!({"reachable": "yes", "tools": []})),
        ResponseTemplate::new(200).set_body_json(json!({"reachable": true})),
        ResponseTemplate::new(200).set_body_json(json!({
            "reachable": true,
            "tools": [{"decision": "allow"}]
        })),
        ResponseTemplate::new(200).set_body_json(json!({
            "reachable": true,
            "tools": [{"name": "read", "decision": "allow", "rule_id": "not-a-uuid"}]
        })),
        // A success that is not the answer.
        ResponseTemplate::new(201).set_body_json(json!({"reachable": true, "tools": []})),
        ResponseTemplate::new(200).set_body_string("not json"),
        ResponseTemplate::new(200).set_body_json(json!({"tools": []})),
        ResponseTemplate::new(200).set_body_json(json!({
            "reachable": true,
            "tools": [{"name": "read", "decision": "deny"}]
        })),
        ResponseTemplate::new(200).set_body_json(json!({
            "reachable": true,
            "tools": [{"name": "read", "decision": "ALLOW"}]
        })),
        // Too slow.
        answer(true, json!([{"name": "read", "decision": "allow"}]))
            .set_delay(Duration::from_millis(500)),
    ];
    for failure in failures {
        let cp = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(failure)
            .mount(&cp)
            .await;
        let policy = policy_for(&cp, &[server("docs")])
            .with_timings(Duration::from_secs(10), Duration::from_millis(200));
        let q = query("docs", vec![entry("read")]);
        assert!(policy.decide_detailed(&q).await.is_err());
        assert!(policy.decide(&q).await.is_err());
        // Never cached: each question asks again.
        assert_eq!(asked(&cp).await, 2);
    }
}

#[tokio::test]
async fn an_unreachable_control_plane_fails_closed() {
    // A port nothing listens on (not a pooled mock server, which another test may get).
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let uri = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let policy = RulesToolPolicy::new(Arc::new(client(&uri)), &[server("docs")]);
    let q = query("docs", vec![entry("read")]);
    assert!(policy.decide_detailed(&q).await.is_err());
}

#[tokio::test]
async fn a_query_for_another_org_or_a_bad_agent_is_refused_without_asking() {
    let cp = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(answer(true, json!([{"name": "read", "decision": "allow"}])))
        .mount(&cp)
        .await;
    let policy = policy_for(&cp, &[server("docs")]);
    let mut q = query("docs", vec![entry("read")]);
    q.org = Uuid::from_u128(99).to_string();
    assert!(policy.decide_detailed(&q).await.is_err());
    let mut q = query("docs", vec![entry("read")]);
    q.agent = "not-a-uuid".to_owned();
    assert!(policy.decide_detailed(&q).await.is_err());
    assert_eq!(asked(&cp).await, 0);
}

#[tokio::test]
async fn answers_are_cached_per_agent_and_catalogue_for_the_ttl() {
    let cp = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(answer(
            true,
            json!([{"name": "read", "decision": "allow", "rule_id": RULE}]),
        ))
        .mount(&cp)
        .await;
    let policy = policy_for(&cp, &[server("docs")])
        .with_timings(Duration::from_millis(300), Duration::from_secs(5));
    let q = query("docs", vec![entry("read")]);
    for _ in 0..3 {
        assert_eq!(
            policy.decide_detailed(&q).await.unwrap().tools["read"].decision,
            ToolDecision::Allow
        );
    }
    assert_eq!(asked(&cp).await, 1);

    // Another agent, and a changed catalogue (a new description digest), ask again.
    let mut other = q.clone();
    other.agent = Uuid::from_u128(77).to_string();
    policy.decide_detailed(&other).await.unwrap();
    let mut changed = q.clone();
    changed.catalogue[0].description_sha256 = Some("ab".repeat(32));
    policy.decide_detailed(&changed).await.unwrap();
    assert_eq!(asked(&cp).await, 3);

    // Past the TTL the first answer is asked again.
    tokio::time::sleep(Duration::from_millis(350)).await;
    policy.decide_detailed(&q).await.unwrap();
    assert_eq!(asked(&cp).await, 4);
}

#[tokio::test]
async fn an_empty_catalogue_asks_only_for_reachability() {
    let cp = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(answer(true, json!([])))
        .mount(&cp)
        .await;
    let policy = policy_for(&cp, &[server("docs")]);
    let d = policy
        .decide_detailed(&query("docs", Vec::new()))
        .await
        .unwrap();
    assert!(d.reachable);
    assert!(d.tools.is_empty());
    assert_eq!(bodies(&cp).await[0]["tools"], json!([]));
}

#[tokio::test]
async fn a_large_catalogue_is_asked_in_parts_of_at_most_500() {
    let cp = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(move |req: &wiremock::Request| {
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            let tools: Vec<Value> = body["tools"]
                .as_array()
                .unwrap()
                .iter()
                .map(|t| json!({"name": t["name"], "decision": "allow"}))
                .collect();
            answer(true, Value::Array(tools))
        })
        .mount(&cp)
        .await;
    let policy = policy_for(&cp, &[server("docs")]);
    let catalogue: Vec<CatalogueEntry> = (0..1001).map(|i| entry(&format!("t{i}"))).collect();
    let d = policy
        .decide_detailed(&query("docs", catalogue))
        .await
        .unwrap();
    assert_eq!(d.tools.len(), 1001);
    assert!(d.tools.values().all(|v| v.decision == ToolDecision::Allow));
    let sizes: Vec<usize> = bodies(&cp)
        .await
        .iter()
        .map(|b| b["tools"].as_array().unwrap().len())
        .collect();
    assert_eq!(sizes, [500, 500, 1]);
}

/// The control plane refuses a body over 100 KB, so tools with long schemas are asked about in more requests.
#[tokio::test]
async fn long_schemas_are_asked_in_parts_the_control_plane_reads() {
    let cp = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(decisions_path()))
        .respond_with(move |req: &wiremock::Request| {
            assert!(req.body.len() < 100 * 1024);
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            let tools = body["tools"].as_array().unwrap().iter();
            let tools: Vec<Value> = tools
                .map(|t| json!({"name": t["name"], "decision": "allow"}))
                .collect();
            answer(true, Value::Array(tools))
        })
        .mount(&cp)
        .await;
    let policy = policy_for(&cp, &[server("docs")]);
    let catalogue: Vec<CatalogueEntry> = (0..20)
        .map(|i| CatalogueEntry {
            input_schema: Some(json!({"enum": ["x".repeat(15_000)]})),
            ..entry(&format!("t{i}"))
        })
        .collect();
    let d = policy
        .decide_detailed(&query("docs", catalogue))
        .await
        .unwrap();
    assert_eq!(d.tools.len(), 20);
    assert!(d.tools.values().all(|v| v.decision == ToolDecision::Allow));
    assert_eq!(asked(&cp).await, 5);
}

#[tokio::test]
async fn a_config_file_upstream_keeps_its_static_table() {
    let cp = MockServer::start().await;
    let policy = policy_for(&cp, &[server("docs"), fixed("github")]);
    let d = policy
        .decide_detailed(&query("github", vec![entry("list"), entry("other")]))
        .await
        .unwrap();
    assert_eq!(d.tools["list"].decision, ToolDecision::Allow);
    assert_eq!(d.tools["other"].decision, ToolDecision::Deny);
    assert!(d.tools["list"].rule_id.is_none());
    // An upstream neither knows: fail closed.
    assert!(
        policy
            .decide_detailed(&query("nope", vec![entry("list")]))
            .await
            .is_err()
    );
    assert_eq!(asked(&cp).await, 0);
}

/// The answer is reused for exactly the policy's lifetime, ten seconds by default and never longer; an answer that
/// is older is asked again (the entry is aged instead of waiting ten seconds).
#[tokio::test]
async fn the_default_cache_lives_ten_seconds_and_no_more() {
    assert_eq!(super::CACHE_TTL, Duration::from_secs(10));
    let cp = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(answer(
            true,
            json!([{"name": "read", "decision": "allow", "rule_id": RULE}]),
        ))
        .mount(&cp)
        .await;
    let policy = policy_for(&cp, &[server("docs")]);
    assert_eq!(policy.ttl, super::CACHE_TTL);
    // A longer lifetime asked for is cut to the default.
    let capped = policy_for(&cp, &[server("docs")])
        .with_timings(Duration::from_secs(3600), Duration::from_secs(5));
    assert_eq!(capped.ttl, super::CACHE_TTL);

    let q = query("docs", vec![entry("read")]);
    policy.decide_detailed(&q).await.unwrap();
    assert_eq!(asked(&cp).await, 1);
    let age = |by: Duration| {
        let mut cache = policy.cache.lock().unwrap();
        for (at, _) in cache.values_mut() {
            *at = at.checked_sub(by).expect("an instant that far back");
        }
    };
    // Nine and a half seconds old: still the cached answer.
    age(Duration::from_millis(9_500));
    policy.decide_detailed(&q).await.unwrap();
    assert_eq!(asked(&cp).await, 1);
    // Past ten seconds: asked again, and the fresh answer is cached anew.
    age(Duration::from_millis(600));
    policy.decide_detailed(&q).await.unwrap();
    assert_eq!(asked(&cp).await, 2);
    policy.decide_detailed(&q).await.unwrap();
    assert_eq!(asked(&cp).await, 2);
}

/// A changed answer shows once the cached one expires: a tool allowed, then hidden by a new deny.
#[tokio::test]
async fn a_changed_answer_replaces_the_cached_one_after_the_ttl() {
    let cp = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(answer(true, json!([{"name": "read", "decision": "allow"}])))
        .up_to_n_times(1)
        .mount(&cp)
        .await;
    Mock::given(method("POST"))
        .respond_with(answer(
            true,
            json!([{"name": "read", "decision": "hide", "rule_id": RULE, "reason": "denied"}]),
        ))
        .mount(&cp)
        .await;
    let policy = policy_for(&cp, &[server("docs")])
        .with_timings(Duration::from_millis(100), Duration::from_secs(5));
    let q = query("docs", vec![entry("read")]);
    assert_eq!(
        policy.decide_detailed(&q).await.unwrap().tools["read"].decision,
        ToolDecision::Allow
    );
    assert_eq!(
        policy.decide_detailed(&q).await.unwrap().tools["read"].decision,
        ToolDecision::Allow,
        "cached"
    );
    tokio::time::sleep(Duration::from_millis(150)).await;
    let d = policy.decide_detailed(&q).await.unwrap();
    assert_eq!(d.tools["read"].decision, ToolDecision::Hide);
    assert_eq!(
        d.tools["read"].rule_id.as_deref(),
        Some(RULE.to_string().as_str())
    );
}

fn sent_reports(requests: &[wiremock::Request], link: &str) -> Vec<Value> {
    requests
        .iter()
        .filter(|r| r.url.path() == link)
        .map(|r| serde_json::from_slice(&r.body).unwrap())
        .collect()
}

#[tokio::test]
async fn a_failing_server_is_reported_at_once_then_by_period_and_a_working_one_costs_nothing() {
    let cp = MockServer::start().await;
    let link = format!("/internal/v1/gateway/mcp-servers/{SERVER}/link-reports");
    Mock::given(method("POST"))
        .and(path(link.clone()))
        .and(header(ORG_HEADER, ORG.to_string().as_str()))
        .respond_with(ResponseTemplate::new(204))
        .mount(&cp)
        .await;
    let policy = policy_for(&cp, &[server("linear"), fixed("files")])
        .with_link_every(Duration::from_millis(300));
    let (org, agent) = (ORG.to_string(), AGENT.to_string());

    // Calls that work on a server with no failure send nothing.
    policy.link_outcome(&org, &agent, "linear", None).await;
    policy.link_outcome(&org, &agent, "linear", None).await;
    // The first failure goes at once; the next calls are counted until the period ends.
    policy
        .link_outcome(&org, &agent, "linear", Some("upstream_unreachable"))
        .await;
    policy
        .link_outcome(&org, &agent, "linear", Some("upstream_unavailable"))
        .await;
    policy.link_outcome(&org, &agent, "linear", None).await;
    tokio::time::sleep(Duration::from_millis(350)).await;
    policy
        .link_outcome(&org, &agent, "linear", Some("upstream_timeout"))
        .await;
    // A period with no failure is the last report: the server works again.
    tokio::time::sleep(Duration::from_millis(350)).await;
    policy.link_outcome(&org, &agent, "linear", None).await;
    policy.link_outcome(&org, &agent, "linear", None).await;
    // A config-file upstream, another org and a bad agent send nothing.
    policy
        .link_outcome(&org, &agent, "files", Some("upstream_unreachable"))
        .await;
    policy
        .link_outcome(
            &Uuid::from_u128(9).to_string(),
            &agent,
            "linear",
            Some("upstream_unreachable"),
        )
        .await;
    policy
        .link_outcome(&org, "not-an-agent", "linear", Some("upstream_unreachable"))
        .await;

    assert_eq!(
        sent_reports(&cp.received_requests().await.unwrap(), &link),
        vec![
            json!({ "agent_id": AGENT, "failures": 1, "successes": 0, "reason": "upstream_unreachable" }),
            json!({ "agent_id": AGENT, "failures": 2, "successes": 1, "reason": "upstream_timeout" }),
            json!({ "agent_id": AGENT, "failures": 0, "successes": 1 }),
        ]
    );
}

#[tokio::test]
async fn a_control_plane_that_does_not_answer_holds_a_report_for_two_seconds_at_most() {
    let cp = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(204).set_delay(Duration::from_secs(30)))
        .mount(&cp)
        .await;
    let policy = policy_for(&cp, &[server("linear")]);
    let started = std::time::Instant::now();
    policy
        .link_outcome(
            &ORG.to_string(),
            &AGENT.to_string(),
            "linear",
            Some("upstream_unreachable"),
        )
        .await;
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[test]
fn only_a_server_that_cannot_be_reached_or_refuses_its_credential_is_a_failed_link() {
    use crate::mcp_upstream::hop::HopError;
    use crate::mcp_upstream::link_failure;
    for e in [
        HopError::Unreachable,
        HopError::Timeout,
        HopError::Unavailable,
        HopError::Unauthorized,
        HopError::OauthRequired,
    ] {
        assert_eq!(link_failure(e), Some(e.slug()));
    }
    for e in [
        HopError::Denied,
        HopError::DeniedAddress,
        HopError::SecretUnavailable,
        HopError::SecretUnusable,
        HopError::SecretTooShort,
        HopError::Upstream,
        HopError::Unsupported,
        HopError::RedactionFailed,
        HopError::Internal,
    ] {
        assert_eq!(link_failure(e), None, "{e:?}");
    }
}
