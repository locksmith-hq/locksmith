use super::*;
use crate::app::{self, AppState};
use crate::auth::JwksSettings;
use crate::auth::testkit::StubJwks;
use axum::body::Body;
use axum::http::Request;
use http_body_util::BodyExt as _;
use ls_agent_token::{AUDIENCE, AgentClaims, AgentTokenSigner};
use ls_service::readiness::ReadyFlag;
use time::OffsetDateTime;
use tower::ServiceExt;
use zeroize::Zeroizing;

const ORG: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000b1);
const AGENT: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000b2);
const HOST: &str = "gateway.test";
const INITIALIZE: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}"#;

/// A target that is down keeps its own word, which the alert on a number of failures leaves out.
#[test]
fn a_failed_target_is_told_from_our_own_failure() {
    for own in ["upstream_unreachable", "upstream_timeout", "upstream_error"] {
        assert_eq!(failure_type(Some(own)), own);
    }
    assert_eq!(failure_type(Some("grants_unavailable")), "tool_error");
    assert_eq!(failure_type(None), "tool_error");
}

fn signer() -> AgentTokenSigner {
    AgentTokenSigner::from_seed(Zeroizing::new([5; 32])).unwrap()
}

fn token(aud: &str, exp_in: i64, org: Uuid) -> String {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    signer()
        .sign(&AgentClaims {
            sub: AGENT,
            org,
            aud: aud.to_owned(),
            iat: now,
            exp: now + exp_in,
            jti: None,
            resource: None,
        })
        .unwrap()
}

fn app(configured: bool) -> Router {
    app_with(configured, false)
}

fn app_with(configured: bool, stateless: bool) -> Router {
    let mut state = AppState::new(Arc::new(ReadyFlag::new(true)));
    if configured {
        let auth = Arc::new(AgentAuth::new(
            ORG,
            Arc::new(StubJwks::with(vec![signer().jwk().clone()])),
            JwksSettings::default(),
        ));
        state =
            state.with_mcp(McpEndpoint::new(auth, &[HOST.to_owned()]).with_stateless(stateless));
    }
    app::build(state)
}

async fn post(app: &Router, authorization: Option<&str>, host: &str) -> (Response, String) {
    rpc(app, authorization, host, INITIALIZE).await
}

async fn rpc(
    app: &Router,
    authorization: Option<&str>,
    host: &str,
    message: &'static str,
) -> (Response, String) {
    rpc_on(app, authorization, host, &[], message).await
}

/// [`rpc`] with MCP's own request headers, e.g. `MCP-Protocol-Version` and `Mcp-Method` on 2026-07-28.
async fn rpc_on(
    app: &Router,
    authorization: Option<&str>,
    host: &str,
    mcp_headers: &[(&str, &str)],
    message: &'static str,
) -> (Response, String) {
    let mut b = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::HOST, host)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream");
    if let Some(a) = authorization {
        b = b.header(header::AUTHORIZATION, a);
    }
    for (name, value) in mcp_headers {
        b = b.header(*name, *value);
    }
    let resp = app
        .clone()
        .oneshot(b.body(Body::from(message)).unwrap())
        .await
        .unwrap();
    let (parts, body) = resp.into_parts();
    let bytes = body.collect().await.unwrap().to_bytes();
    let text = String::from_utf8_lossy(&bytes).into_owned();
    (Response::from_parts(parts, Body::empty()), text)
}

fn challenge(resp: &Response) -> &str {
    resp.headers()
        .get(header::WWW_AUTHENTICATE)
        .expect("401 carries WWW-Authenticate")
        .to_str()
        .unwrap()
}

#[tokio::test]
async fn mcp_missing_token_is_401_with_challenge() {
    let (resp, _) = post(&app(true), None, HOST).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(challenge(&resp), "Bearer");
}

#[tokio::test]
async fn mcp_expired_token_is_401() {
    let t = token(AUDIENCE, -600, ORG);
    let (resp, body) = post(&app(true), Some(&format!("Bearer {t}")), HOST).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(challenge(&resp), r#"Bearer error="invalid_token""#);
    assert!(!body.contains(&t), "token echoed back");
}

#[tokio::test]
async fn mcp_wrong_audience_token_is_401() {
    for aud in ["control-plane", "locksmith-api", "https://gateway.test/mcp"] {
        let t = token(aud, 600, ORG);
        let (resp, body) = post(&app(true), Some(&format!("Bearer {t}")), HOST).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "aud {aud}");
        assert!(challenge(&resp).contains("invalid_token"));
        assert!(!body.contains(&t), "token echoed back");
    }
}

#[tokio::test]
async fn mcp_wrong_org_garbage_and_non_bearer_are_401() {
    let other_org = token(AUDIENCE, 600, Uuid::now_v7());
    for auth in [
        format!("Bearer {other_org}"),
        "Bearer not.a.jwt".to_owned(),
        "Basic dXNlcjpwdw==".to_owned(),
    ] {
        let (resp, _) = post(&app(true), Some(&auth), HOST).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{auth}");
    }
}

#[tokio::test]
async fn mcp_valid_agent_token_reaches_the_service() {
    let t = token(AUDIENCE, 600, ORG);
    let (resp, body) = post(&app(true), Some(&format!("Bearer {t}")), HOST).await;
    assert_eq!(resp.status(), StatusCode::OK, "{body}");
    assert!(body.contains("protocolVersion"), "{body}");
    assert!(!body.contains(&t));
}

/// A workspace hold that stops the relay refuses MCP too, with the relay's own `403
/// workspace_held` (no challenge: signing in again does not help). The admin pause keeps its
/// own answer, the `401` with its challenge, so it is not mistaken for a hold.
#[tokio::test]
async fn mcp_held_workspace_is_403_workspace_held() {
    use crate::agent_access::testkit::StubAccess;
    use crate::agent_access::{AccessCheck, AccessState};
    use std::time::Duration;

    let src = Arc::new(StubAccess::default());
    let auth = Arc::new(
        AgentAuth::new(
            ORG,
            Arc::new(StubJwks::with(vec![signer().jwk().clone()])),
            JwksSettings::default(),
        )
        .with_access(AccessCheck::new(src.clone(), Duration::ZERO)),
    );
    let app = app::build(
        AppState::new(Arc::new(ReadyFlag::new(true)))
            .with_mcp(McpEndpoint::new(auth, &[HOST.to_owned()])),
    );
    let bearer = format!("Bearer {}", token(AUDIENCE, 600, ORG));

    let (resp, body) = post(&app, Some(&bearer), HOST).await;
    assert_eq!(resp.status(), StatusCode::OK, "no hold: {body}");

    // A reached quota stops only the relay: MCP itself keeps answering.
    src.set(AccessState {
        relay_held: true,
        ..Default::default()
    });
    let (resp, body) = post(&app, Some(&bearer), HOST).await;
    assert_eq!(resp.status(), StatusCode::OK, "relay-only hold: {body}");

    src.set(AccessState {
        agents_held: true,
        ..Default::default()
    });
    let (resp, body) = post(&app, Some(&bearer), HOST).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("\"workspace_held\""), "{body}");
    assert!(resp.headers().get(header::WWW_AUTHENTICATE).is_none());

    src.set(AccessState::default());
    let (resp, body) = post(&app, Some(&bearer), HOST).await;
    assert_eq!(resp.status(), StatusCode::OK, "hold lifted: {body}");

    src.set(AccessState {
        paused: true,
        ..Default::default()
    });
    let (resp, body) = post(&app, Some(&bearer), HOST).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "paused: {body}");
    assert!(!body.contains("workspace_held"), "{body}");
    assert!(resp.headers().get(header::WWW_AUTHENTICATE).is_some());
}

#[tokio::test]
async fn mcp_host_allowlist_refuses_other_hostnames() {
    let t = token(AUDIENCE, 600, ORG);
    let (resp, _) = post(&app(true), Some(&format!("Bearer {t}")), "evil.test").await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn mcp_session_mode_issues_a_session_id() {
    let t = token(AUDIENCE, 600, ORG);
    let (resp, body) = post(&app(true), Some(&format!("Bearer {t}")), HOST).await;
    assert_eq!(resp.status(), StatusCode::OK, "{body}");
    assert!(resp.headers().contains_key("mcp-session-id"));
}

#[tokio::test]
async fn mcp_stateless_answers_each_request_alone() {
    let auth = format!("Bearer {}", token(AUDIENCE, 600, ORG));
    // Initialize: no session id is issued and the reply is plain JSON.
    let app = app_with(true, true);
    let (resp, body) = post(&app, Some(&auth), HOST).await;
    assert_eq!(resp.status(), StatusCode::OK, "{body}");
    assert!(!resp.headers().contains_key("mcp-session-id"));
    assert!(body.contains("protocolVersion"), "{body}");
    // A later call without any session reaches the tools, even on another instance.
    let other_instance = app_with(true, true);
    let (resp, body) = rpc(
        &other_instance,
        Some(&auth),
        HOST,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK, "{body}");
    assert!(body.contains(r#""tools""#), "{body}");
    assert!(!body.contains(&auth[7..]), "token echoed back");
}

/// Locksmith's own skills are on `/mcp`: listed, loaded and read, with nothing else behind `resources/read`.
#[tokio::test]
async fn mcp_serves_the_built_in_skills() {
    let auth = format!("Bearer {}", token(AUDIENCE, 600, ORG));
    let app = app_with(true, true);
    let (_, body) = post(&app, Some(&auth), HOST).await;
    assert!(body.contains("io.modelcontextprotocol/skills"), "{body}");
    let (resp, body) = rpc(
        &app,
        Some(&auth),
        HOST,
        r#"{"jsonrpc":"2.0","id":2,"method":"skills/list"}"#,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK, "{body}");
    for name in [
        "locksmith-relay",
        "locksmith-access",
        "locksmith-held-calls",
    ] {
        assert!(body.contains(&format!("skill://{name}/SKILL.md")), "{body}");
    }
    let (_, body) = rpc(
            &app,
            Some(&auth),
            HOST,
            r#"{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"skill://locksmith-relay/SKILL.md"}}"#,
        )
        .await;
    assert!(body.contains("relay_http_request"), "{body}");
    let (_, body) = rpc(
            &app,
            Some(&auth),
            HOST,
            r#"{"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"file:///etc/passwd"}}"#,
        )
        .await;
    assert!(body.contains("resource_unknown"), "{body}");
    let (_, body) = rpc_on(
            &app,
            Some(&auth),
            HOST,
            &[
                ("mcp-protocol-version", "2026-07-28"),
                ("mcp-method", "skills/get"),
            ],
            // On 2026-07-28 (stateless, the version in `_meta`) the answer carries its cache hints.
            r#"{"jsonrpc":"2.0","id":6,"method":"skills/get","params":{"uri":"skill://locksmith-access/SKILL.md","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"test","version":"1"}}}}"#,
        )
        .await;
    assert!(body.contains("locksmith-access"), "{body}");
    assert!(body.contains(r#""cacheScope":"public""#), "{body}");
    let (_, body) = rpc(
            &app,
            Some(&auth),
            HOST,
            r#"{"jsonrpc":"2.0","id":7,"method":"skills/get","params":{"uri":"skill://other/SKILL.md"}}"#,
        )
        .await;
    assert!(body.contains("skill_unknown"), "{body}");
    // Without the agent token, nothing.
    let (resp, _) = rpc(
        &app,
        None,
        HOST,
        r#"{"jsonrpc":"2.0","id":5,"method":"skills/list"}"#,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn mcp_stateless_still_requires_the_agent_token() {
    let app = app_with(true, true);
    let (resp, _) = rpc(
        &app,
        None,
        HOST,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let t = token(AUDIENCE, 600, ORG);
    let (resp, _) = post(&app, Some(&format!("Bearer {t}")), "evil.test").await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn mcp_unconfigured_fails_closed() {
    let t = token(AUDIENCE, 600, ORG);
    let (resp, _) = post(&app(false), Some(&format!("Bearer {t}")), HOST).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(challenge(&resp), "Bearer");
}
