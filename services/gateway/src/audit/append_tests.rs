use super::*;
use url::Url;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const ORG: Uuid = Uuid::from_u128(1);
const ID: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000aa);

fn sink(base: &str) -> HttpAudit {
    HttpAudit::new(Arc::new(
        ControlPlane::new(Url::parse(base).unwrap(), ORG, "t".to_owned().into()).unwrap(),
    ))
}

fn relay_event() -> RelayEvent {
    RelayEvent {
        kind: EventKind::CredentialIssued,
        agent_id: Uuid::from_u128(2),
        secret_id: Uuid::from_u128(3),
        version: 0,
        method: None,
        host: None,
        port: None,
        status: None,
        attempt_id: None,
        issued: None,
        session: Session {
            jti: Some(Uuid::from_u128(4)),
            said: None,
        },
        internal: false,
        refused_by: None,
        approval_id: None,
    }
}

fn mcp_event() -> McpCallEvent {
    McpCallEvent {
        agent_id: Uuid::from_u128(2),
        tool: "list_projects",
        outcome: McpOutcome::Ok,
        reason: None,
        session: Session {
            jti: Some(Uuid::from_u128(4)),
            said: None,
        },
    }
}

async fn serve(status: u16, body: &str) -> (MockServer, HttpAudit) {
    let server = MockServer::start().await;
    for p in ["/internal/v1/audit/events", "/internal/v1/mcp/agent-calls"] {
        Mock::given(method("POST"))
            .and(path(p))
            .respond_with(ResponseTemplate::new(status).set_body_string(body))
            .mount(&server)
            .await;
    }
    let a = sink(&format!("{}/", server.uri()));
    (server, a)
}

fn appended() -> String {
    format!(r#"{{"id":"{ID}"}}"#)
}

#[tokio::test]
async fn accepted_statuses_differ_per_caller() {
    let (_s, a) = serve(201, &appended()).await;
    assert_eq!(a.post(relay_event()).await, Ok(ID));
    assert_eq!(a.post_mcp_call(mcp_event()).await, Ok(ID));
    // 200 is an already-stored outcome for a relay event, but not an MCP call append.
    let (_s, a) = serve(200, &appended()).await;
    assert_eq!(a.post(relay_event()).await, Ok(ID));
    assert_eq!(
        a.post_mcp_call(mcp_event()).await,
        Err(AuditError::Rejected)
    );
}

/// An API that does not know `refused_by` still records the refusal.
#[tokio::test]
async fn a_refusal_is_recorded_without_its_cause_by_an_older_api() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(wiremock::matchers::body_partial_json(
            serde_json::json!({"outcome": "denied", "refused_by": "rate_limited"}),
        ))
        .respond_with(ResponseTemplate::new(400))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(201).set_body_string(appended()))
        .expect(1)
        .mount(&server)
        .await;
    let ev = RelayEvent {
        kind: EventKind::Denied(Outcome::Denied),
        version: 1,
        refused_by: Some("rate_limited"),
        ..relay_event()
    };
    let a = sink(&format!("{}/", server.uri()));
    assert_eq!(a.post(ev).await, Ok(ID));
}

/// So does the call a person let through.
#[tokio::test]
async fn an_approved_call_is_recorded_without_its_approval_by_an_older_api() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(wiremock::matchers::body_partial_json(
            serde_json::json!({"approval_id": "apv_abcdefghij1234"}),
        ))
        .respond_with(ResponseTemplate::new(400))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(201).set_body_string(appended()))
        .expect(1)
        .mount(&server)
        .await;
    let ev = RelayEvent {
        kind: EventKind::Attempt,
        version: 1,
        approval_id: Some("apv_abcdefghij1234".into()),
        ..relay_event()
    };
    let a = sink(&format!("{}/", server.uri()));
    assert_eq!(a.post(ev).await, Ok(ID));
}

/// `network: internal` goes on the wire only for a marked event that names a host.
#[tokio::test]
async fn an_internal_host_is_sent_as_network_internal() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/internal/v1/audit/events"))
        .and(wiremock::matchers::body_partial_json(
            serde_json::json!({"host": "git.corp", "network": "internal"}),
        ))
        .respond_with(ResponseTemplate::new(201).set_body_string(appended()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(201).set_body_string(appended()))
        .mount(&server)
        .await;
    let a = sink(&format!("{}/", server.uri()));
    let ev = RelayEvent {
        kind: EventKind::Attempt,
        version: 1,
        host: Some("git.corp".to_owned()),
        internal: true,
        ..relay_event()
    };
    assert_eq!(a.post(ev.clone()).await, Ok(ID));
    // Without a host the mark is dropped rather than sent alone.
    let bare = RelayEvent { host: None, ..ev };
    assert_eq!(a.post(bare).await, Ok(ID));
    let sent: Vec<serde_json::Value> = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|r| serde_json::from_slice(&r.body).unwrap())
        .collect();
    assert!(sent[1].get("network").is_none());
}

#[tokio::test]
async fn client_error_is_rejected_for_both() {
    let (_s, a) = serve(409, "{}").await;
    assert_eq!(a.post(relay_event()).await, Err(AuditError::Rejected));
    assert_eq!(
        a.post_mcp_call(mcp_event()).await,
        Err(AuditError::Rejected)
    );
}

#[tokio::test]
async fn server_error_is_unavailable_for_both() {
    let (_s, a) = serve(503, "{}").await;
    assert_eq!(a.post(relay_event()).await, Err(AuditError::Unavailable));
    assert_eq!(
        a.post_mcp_call(mcp_event()).await,
        Err(AuditError::Unavailable)
    );
}

#[tokio::test]
async fn unparsable_body_is_rejected_for_both() {
    let (_s, a) = serve(201, "not json").await;
    assert_eq!(a.post(relay_event()).await, Err(AuditError::Rejected));
    assert_eq!(
        a.post_mcp_call(mcp_event()).await,
        Err(AuditError::Rejected)
    );
}

#[tokio::test]
async fn unreachable_control_plane_is_unavailable_for_both() {
    let a = sink("http://127.0.0.1:1/");
    assert_eq!(a.post(relay_event()).await, Err(AuditError::Unavailable));
    assert_eq!(
        a.post_mcp_call(mcp_event()).await,
        Err(AuditError::Unavailable)
    );
}
