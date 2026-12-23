//! One page of the public MCP Registry, read for the control plane.
//!
//! `GET /internal/v1/mcp-registry?search=&cursor=&limit=`, called with the gateway service token and the org header.
//! The hosted API reaches the internet over IPv6 only and the registry has no IPv6 address, so this gateway reads it.
//! The address is fixed here: a caller chooses the words, the cursor and the page size, never where the request goes.
//! It carries nothing about the workspace, and the registry's page is handed back as it came, for the API to parse.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde::Deserialize;
use url::Url;
use uuid::Uuid;

use crate::decrypt::ControlPlane;
use crate::http_client::{self, ClientBuildError};

/// The route, relative to the gateway's root.
pub const PATH: &str = "/internal/v1/mcp-registry";
/// The official registry.
pub const REGISTRY_URL: &str = "https://registry.modelcontextprotocol.io";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// The control plane waits a little longer.
const TIMEOUT: Duration = Duration::from_secs(8);
/// A page is about 100 KB; anything much bigger is not the registry's answer.
const MAX_PAGE: usize = 4 * 1024 * 1024;
const MAX_LIMIT: u32 = 100;
/// Longest search or cursor passed on.
const MAX_TEXT: usize = 512;

/// What the route needs. No `Debug`: the control-plane client holds the token.
#[derive(Clone)]
pub struct RegistryState {
    control_plane: Arc<ControlPlane>,
    fixed_org: Option<Uuid>,
    client: reqwest::Client,
    base: Url,
}

impl RegistryState {
    /// `base` is [`REGISTRY_URL`] outside tests.
    pub fn new(
        control_plane: Arc<ControlPlane>,
        fixed_org: Option<Uuid>,
        base: Url,
    ) -> Result<Self, ClientBuildError> {
        Ok(Self {
            control_plane,
            fixed_org,
            client: http_client::build(CONNECT_TIMEOUT, TIMEOUT, None)?,
            base,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ask {
    search: Option<String>,
    cursor: Option<String>,
    limit: u32,
}

pub fn router(state: RegistryState) -> Router {
    Router::new().route(PATH, get(page)).with_state(state)
}

async fn page(
    State(state): State<RegistryState>,
    headers: HeaderMap,
    Query(ask): Query<Ask>,
) -> Response {
    if let Err(status) = state
        .control_plane
        .admit_internal(state.fixed_org, &headers)
    {
        return status.into_response();
    }
    let too_long = |t: &Option<String>| t.as_ref().is_some_and(|t| t.len() > MAX_TEXT);
    if !(1..=MAX_LIMIT).contains(&ask.limit) || too_long(&ask.search) || too_long(&ask.cursor) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let mut url = state.base.clone();
    url.set_path("/v0.1/servers");
    url.query_pairs_mut()
        .append_pair("version", "latest")
        .append_pair("limit", &ask.limit.to_string());
    for (name, value) in [("search", &ask.search), ("cursor", &ask.cursor)] {
        if let Some(value) = value {
            url.query_pairs_mut().append_pair(name, value);
        }
    }
    let answer = match state.client.get(url).send().await {
        Ok(answer) => answer,
        Err(e) => {
            ls_service::telemetry::call_unanswered(
                "mcp_registry",
                "list_servers",
                ls_http::error_type(&e),
            );
            return StatusCode::BAD_GATEWAY.into_response();
        }
    };
    if answer.status() != StatusCode::OK {
        ls_service::telemetry::call_refused(
            "mcp_registry",
            "list_servers",
            answer.status().as_u16(),
        );
        return StatusCode::BAD_GATEWAY.into_response();
    }
    match ls_http::read_capped(answer, MAX_PAGE).await {
        Ok(body) => ([(header::CONTENT_TYPE, "application/json")], body).into_response(),
        Err(_) => {
            ls_service::telemetry::call_unanswered("mcp_registry", "list_servers", "body");
            StatusCode::BAD_GATEWAY.into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::Request;
    use secrecy::SecretString;
    use tower::ServiceExt;
    use wiremock::matchers::{method, path, query_param, query_param_is_missing};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    const TOKEN: &str = "test-only-gateway-service-token-0123456789";
    const ORG: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000000a1);

    async fn ask(registry: &MockServer, query: &str, token: &str) -> (StatusCode, String) {
        let control_plane = ControlPlane::new(
            Url::parse("http://127.0.0.1:9").unwrap(),
            Uuid::nil(),
            SecretString::from(TOKEN),
        )
        .unwrap();
        let base = Url::parse(&registry.uri()).unwrap();
        let app = router(RegistryState::new(Arc::new(control_plane), None, base).unwrap());
        let req = Request::get(format!("{PATH}?{query}"))
            .header("x-locksmith-org", ORG.to_string())
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        let status = resp.status();
        let body = axum::body::to_bytes(resp.into_body(), MAX_PAGE)
            .await
            .unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    #[tokio::test]
    async fn hands_back_the_registrys_page_and_tells_it_nothing_about_the_workspace() {
        let registry = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v0.1/servers"))
            .and(query_param("version", "latest"))
            .and(query_param("limit", "30"))
            .and(query_param("search", "a&b"))
            .and(query_param_is_missing("cursor"))
            .respond_with(ResponseTemplate::new(200).set_body_string("{\"servers\":[]}"))
            .mount(&registry)
            .await;
        let (status, body) = ask(&registry, "limit=30&search=a%26b", TOKEN).await;
        assert_eq!(
            (status, body.as_str()),
            (StatusCode::OK, "{\"servers\":[]}")
        );
        let seen = registry.received_requests().await.unwrap();
        assert!(!seen[0].headers.contains_key("authorization"));
        assert!(!seen[0].headers.contains_key("x-locksmith-org"));
    }

    #[tokio::test]
    async fn refuses_a_wrong_token_and_a_bad_page_before_it_calls_the_registry() {
        let registry = MockServer::start().await;
        let (status, _) = ask(&registry, "limit=30", "wrong").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let long = format!("limit=30&search={}", "a".repeat(MAX_TEXT + 1));
        for query in ["limit=0", "limit=101", "limit=30&url=https://x", &long] {
            let (status, _) = ask(&registry, query, TOKEN).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{query}");
        }
        assert!(registry.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_registry_that_fails_is_a_bad_gateway() {
        let registry = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&registry)
            .await;
        let (status, _) = ask(&registry, "limit=30", TOKEN).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
    }
}
