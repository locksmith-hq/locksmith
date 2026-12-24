//! The check route against a real MCP server (rmcp, Streamable HTTP, on a loopback port), with the server's spec and
//! the sealed credential served by a stand-in control plane.

use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::{Request, State as AxState};
use axum::http::{Request as HttpRequest, StatusCode};
use axum::middleware::{self, Next};
use rmcp::model::{
    ListToolsResult, PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool,
    ToolAnnotations,
};
use rmcp::service::RequestContext;
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use rmcp::{ErrorData as McpError, RoleServer, ServerHandler};
use secrecy::SecretString;
use tower::ServiceExt;
use url::Url;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::*;
use crate::decrypt::testkit;
use crate::egress::testkit::StubResolver;

const TOKEN: &str = "test-only-gateway-service-token-0123456789";
const ORG: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000000a1);
const SECRET: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000000b2);
const CHECK: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000000c3);
/// The server's credential (a test value, never a real one).
const VALUE: &str = "mcp-check-canary-0123456789";

/// The MCP server: one read-only tool, `get_issue`.
#[derive(Clone)]
struct FakeServer;

impl ServerHandler for FakeServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let schema = serde_json::json!({"type": "object"})
            .as_object()
            .unwrap()
            .clone();
        let tool = Tool::new("get_issue", "Reads an issue.", schema)
            .annotate(ToolAnnotations::new().read_only(true));
        Ok(ListToolsResult::with_all_items(vec![tool]))
    }
}

/// The `Authorization` header of every request the server got.
#[derive(Clone, Default)]
struct Seen(Arc<Mutex<Vec<Option<String>>>>);

async fn record(
    AxState(seen): AxState<Seen>,
    req: Request,
    next: Next,
) -> axum::response::Response {
    let auth = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    seen.0.lock().unwrap().push(auth);
    next.run(req).await
}

/// Serves [`FakeServer`] on a loopback port; returns its URL and what it saw.
async fn server() -> (String, Seen) {
    let seen = Seen::default();
    let service = StreamableHttpService::new(
        || Ok(FakeServer),
        Arc::new(LocalSessionManager::default()),
        StreamableHttpServerConfig::default().with_legacy_session_mode(true),
    );
    let app = Router::new()
        .route_service("/mcp", service)
        .layer(middleware::from_fn_with_state(seen.clone(), record));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{addr}/mcp"), seen)
}

/// The route, its control plane serving `spec` (or nothing, a `404`) and the sealed credential.
async fn app(
    cp: &MockServer,
    spec: Option<serde_json::Value>,
    local: bool,
    fixed_org: Option<Uuid>,
) -> Router {
    app_holding(cp, spec, local, fixed_org, 2, VALUE.as_bytes()).await
}

/// The same, with what `SECRET` holds at `version`.
async fn app_holding(
    cp: &MockServer,
    spec: Option<serde_json::Value>,
    local: bool,
    fixed_org: Option<Uuid>,
    version: u32,
    value: &[u8],
) -> Router {
    let sealed = testkit::seal(ORG, SECRET, version, value);
    let answer = match spec {
        Some(s) => ResponseTemplate::new(200).set_body_json(s),
        None => ResponseTemplate::new(404),
    };
    Mock::given(method("GET"))
        .and(path(format!("/internal/v1/mcp-checks/{CHECK}")))
        .and(header("x-locksmith-org", ORG.to_string().as_str()))
        .respond_with(answer)
        .mount(cp)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/internal/v1/secrets/{SECRET}/versions/{version}/material"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(sealed.json(SECRET, version)))
        .mount(cp)
        .await;
    let control_plane = ControlPlane::new(
        Url::parse(&cp.uri()).unwrap(),
        Uuid::nil(),
        SecretString::from(TOKEN),
    )
    .unwrap();
    router(CheckState {
        control_plane: Arc::new(control_plane),
        unwrapper: Arc::new(testkit::FakeKms {
            dek: Some(sealed.dek),
            calls: Default::default(),
        }),
        resolver: Arc::new(StubResolver::default()),
        internal_hosts: Arc::new(InternalHosts::default()),
        fixed_org,
        oauth_http: crate::http_client::build(CONNECT_TIMEOUT, CHECK_LIMIT, None).unwrap(),
        mcp_apps: Default::default(),
        local_test_upstream: local,
    })
}

fn spec(url: &str) -> serde_json::Value {
    serde_json::json!({
        "check_id": CHECK,
        "url": url,
        "secret_id": SECRET,
        "version": 2,
        "header": "Authorization",
        "template": "Bearer {secret}",
    })
}

async fn call(app: Router, token: &str) -> (StatusCode, Option<Checked>) {
    let req = HttpRequest::post(format!("/internal/v1/mcp-checks/{CHECK}/run"))
        .header("x-locksmith-org", ORG.to_string())
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let text = String::from_utf8(body.to_vec()).unwrap();
    assert!(
        !text.contains("canary"),
        "the answer carries no credential: {text}"
    );
    (status, serde_json::from_str(&text).ok())
}

#[tokio::test]
async fn lists_the_tools_with_the_credential_in_its_header() {
    let (url, seen) = server().await;
    let cp = MockServer::start().await;
    let (status, checked) = call(app(&cp, Some(spec(&url)), true, None).await, TOKEN).await;
    assert_eq!(status, StatusCode::OK);
    let checked = checked.unwrap();
    assert_eq!(checked.error, None);
    let tools = checked.tools.unwrap();
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0].name, "get_issue");
    assert_eq!(tools[0].read_only_hint, Some(true));
    assert_eq!(tools[0].description.as_deref(), Some("Reads an issue."));
    let auths = seen.0.lock().unwrap().clone();
    assert!(!auths.is_empty());
    assert!(
        auths
            .iter()
            .all(|a| a.as_deref() == Some(&*format!("Bearer {VALUE}")))
    );
}

/// A server being added, with the token set the admin's sign-in just stored.
async fn check_signed_in(url: &str, set: serde_json::Value) -> Checked {
    let cp = MockServer::start().await;
    let spec = serde_json::json!({
        "check_id": CHECK,
        "url": url,
        "oauth": {
            "account_id": null, "credential_id": SECRET,
            "client": {
                "issuer": "https://auth.example.com",
                "authorization_endpoint": "https://auth.example.com/authorize",
                "token_endpoint": "https://auth.example.com/token", "client_id": "c-1", "token_auth": "none",
                "secret_credential_id": null, "scope": null, "resource": url, "iss_required": false,
                "redirect_uri": "https://gw.example/oauth/callback", "manual": false,
            },
        },
    });
    let set = serde_json::to_vec(&set).unwrap();
    let app = app_holding(&cp, Some(spec), true, None, 1, &set).await;
    let (status, checked) = call(app, TOKEN).await;
    assert_eq!(status, StatusCode::OK);
    checked.unwrap()
}

#[tokio::test]
async fn an_oauth_server_is_tried_with_the_sign_in_of_who_adds_it() {
    let (url, seen) = server().await;
    let checked = check_signed_in(
        &url,
        serde_json::json!({ "access_token": VALUE, "refresh_token": null, "expires_at": 99_999_999_999_i64 }),
    )
    .await;
    assert_eq!(checked.error, None);
    assert_eq!(checked.tools.unwrap().len(), 1);
    let auths = seen.0.lock().unwrap().clone();
    assert!(!auths.is_empty());
    assert!(
        auths
            .iter()
            .all(|a| a.as_deref() == Some(&*format!("Bearer {VALUE}")))
    );
}

/// With nothing to renew it with, a refused token means signing in again.
#[tokio::test]
async fn an_oauth_server_that_refuses_the_sign_in_asks_for_another() {
    let refusing = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&refusing)
        .await;
    let checked = check_signed_in(
        &format!("{}/mcp", refusing.uri()),
        serde_json::json!({ "access_token": VALUE, "refresh_token": null, "expires_at": 1 }),
    )
    .await;
    assert_eq!(checked.tools, None);
    assert_eq!(
        checked.error.as_deref(),
        Some(HopError::SignInNeeded.slug())
    );
}

/// What a refusing server answers, and the slug the check reports for it.
async fn refused_with(answer: ResponseTemplate) -> Option<String> {
    let refusing = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(answer)
        .mount(&refusing)
        .await;
    let cp = MockServer::start().await;
    let url = format!("{}/mcp", refusing.uri());
    let (status, checked) = call(app(&cp, Some(spec(&url)), true, None).await, TOKEN).await;
    assert_eq!(status, StatusCode::OK);
    let checked = checked.unwrap();
    assert_eq!(checked.tools, None);
    checked.error
}

#[tokio::test]
async fn a_server_that_refuses_the_credential_says_so() {
    for answer in [
        ResponseTemplate::new(401),
        ResponseTemplate::new(403),
        ResponseTemplate::new(401).insert_header("www-authenticate", "Bearer realm=\"api\""),
        ResponseTemplate::new(403)
            .insert_header("www-authenticate", "Bearer error=\"insufficient_scope\""),
    ] {
        assert_eq!(
            refused_with(answer).await.as_deref(),
            Some("upstream_unauthorized")
        );
    }
}

#[tokio::test]
async fn a_server_that_signs_users_in_with_oauth_says_so() {
    let answer = ResponseTemplate::new(401).insert_header(
        "www-authenticate",
        "Bearer resource_metadata=\"https://mcp.example.com/.well-known/oauth-protected-resource\"",
    );
    assert_eq!(
        refused_with(answer).await.as_deref(),
        Some("upstream_oauth_required")
    );
}

#[tokio::test]
async fn a_status_of_499_or_above_is_a_failing_server() {
    for status in [499, 500, 503] {
        assert_eq!(
            refused_with(ResponseTemplate::new(status)).await.as_deref(),
            Some("upstream_unavailable"),
            "HTTP {status}"
        );
    }
}

#[tokio::test]
async fn any_other_failure_is_an_upstream_error() {
    for answer in [ResponseTemplate::new(404), ResponseTemplate::new(429)] {
        assert!(matches!(
            refused_with(answer).await.as_deref(),
            Some("upstream_error" | "upstream_unsupported")
        ));
    }
}

#[tokio::test]
async fn the_shared_gateway_never_reaches_a_loopback_or_plain_http_server() {
    let (url, seen) = server().await;
    let cp = MockServer::start().await;
    let (_, checked) = call(app(&cp, Some(spec(&url)), false, None).await, TOKEN).await;
    // Plain http is refused outright; the server is never called.
    assert_eq!(checked.unwrap().error.as_deref(), Some("spec"));
    assert!(seen.0.lock().unwrap().is_empty());
}

#[tokio::test]
async fn an_unknown_or_expired_check_is_not_found() {
    let cp = MockServer::start().await;
    let (status, checked) = call(app(&cp, None, true, None).await, TOKEN).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(checked.unwrap().error.as_deref(), Some("not_found"));
}

#[tokio::test]
async fn only_the_control_plane_may_ask_and_only_for_the_gateways_own_org() {
    let cp = MockServer::start().await;
    let (status, _) = call(
        app(&cp, Some(spec("https://mcp.example.com/mcp")), false, None).await,
        "wrong",
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let other = Uuid::from_u128(9);
    let (status, _) = call(
        app(
            &cp,
            Some(spec("https://mcp.example.com/mcp")),
            false,
            Some(other),
        )
        .await,
        TOKEN,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}
