//! The gateway router: health probes, `POST /v1/relay` ([`crate::relay`]) and `GET /v1/grants`
//! ([`crate::grants`]), `/git/{host}/...` ([`crate::git`]), `/mcp` ([`crate::mcp_endpoint`]) and
//! `/mcp/upstream/{name}` ([`crate::mcp_upstream`]).

use std::sync::Arc;

use axum::Router;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use ls_service::readiness::Readiness;

use crate::aws;
use crate::git;
use crate::grants;
use crate::mcp_endpoint::{self, McpEndpoint};
use crate::mcp_upstream;
use crate::relay::{self, Relay};
use ls_mcp_server::upstream::ToolPolicy;

/// Shared, cheaply cloneable state.
#[derive(Clone)]
pub struct AppState {
    readiness: Arc<dyn Readiness>,
    relay: Option<Arc<Relay>>,
    mcp: Option<Arc<McpEndpoint>>,
    tool_policy: Option<Arc<dyn ToolPolicy>>,
    /// Smith MCP's elicitation relay: the round state's sealer and the console's address.
    elicitation: Arc<mcp_upstream::elicit::Elicitation>,
}

impl AppState {
    pub fn new(readiness: Arc<dyn Readiness>) -> Self {
        Self {
            readiness,
            relay: None,
            mcp: None,
            tool_policy: None,
            elicitation: Arc::new(mcp_upstream::elicit::Elicitation::ephemeral()),
        }
    }

    /// Serve `/v1/relay` and `/v1/grants` (without it both answer `503`).
    pub fn with_relay(mut self, relay: Arc<Relay>) -> Self {
        self.relay = Some(relay);
        self
    }

    /// Serve `/mcp` (without it the route answers `401`, fail closed).
    pub fn with_mcp(mut self, mcp: McpEndpoint) -> Self {
        self.mcp = Some(Arc::new(mcp));
        self
    }

    /// Decide the tools of the `/mcp/upstream/{name}` servers (without it every tool is hidden
    /// and every call refused, fail closed).
    pub fn with_tool_policy(mut self, policy: Arc<dyn ToolPolicy>) -> Self {
        self.tool_policy = Some(policy);
        self
    }

    /// Seal Smith MCP's round state with this deployment's key and link to its console (without it: a key of this
    /// process only, and no links of the gateway's own).
    pub fn with_elicitation(mut self, elicitation: Arc<mcp_upstream::elicit::Elicitation>) -> Self {
        self.elicitation = elicitation;
        self
    }

    pub fn elicitation(&self) -> Arc<mcp_upstream::elicit::Elicitation> {
        self.elicitation.clone()
    }

    pub fn tool_policy(&self) -> Option<Arc<dyn ToolPolicy>> {
        self.tool_policy.clone()
    }

    pub fn mcp(&self) -> Option<Arc<McpEndpoint>> {
        self.mcp.clone()
    }

    pub fn relay(&self) -> Option<Arc<Relay>> {
        self.relay.clone()
    }
}

pub fn build(state: AppState) -> Router {
    // The JSON envelope carries the upstream body, base64 at worst (4/3) plus headers.
    let body_limit = state
        .relay
        .as_ref()
        .map_or(64 * 1024, |r| r.options().max_request_body * 2 + 64 * 1024);
    let mcp = mcp_endpoint::router(&state);
    let discovery = mcp_endpoint::discovery_router(&state);
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route(
            "/v1/relay",
            post(relay::route).layer(DefaultBodyLimit::max(body_limit)),
        )
        .route("/v1/grants", get(grants::route))
        // How a call the agent sent, and that waits for a person, stands.
        .route("/v1/approvals/{approval_id}", get(crate::approvals::route))
        // AWS credential vending (D2): a small JSON request.
        .route(
            "/v1/aws/credentials",
            post(aws::route).layer(DefaultBodyLimit::max(16 * 1024)),
        )
        // A Google Cloud token for the tools that cannot call through the relay: a small JSON request.
        .route(
            "/v1/gcp/credentials",
            post(crate::gcp_credentials::route).layer(DefaultBodyLimit::max(16 * 1024)),
        )
        // One SSH login, signed; and the servers the agent may log in to.
        .route(
            "/v1/ssh/sign",
            post(crate::ssh_sign::route).layer(DefaultBodyLimit::max(crate::ssh_sign::MAX_BODY)),
        )
        .route("/v1/ssh/servers", get(crate::ssh_sign::servers))
        .route(
            "/v1/kms/keys/{key_id}/{operation}",
            post(crate::kms::route).layer(DefaultBodyLimit::max(crate::kms::MAX_BODY)),
        )
        // Smart-HTTP Git (D1): bodies are streamed, so no whole-body limit applies.
        .route(
            "/git/{host}/{*rest}",
            get(git::route)
                .post(git::route)
                .layer(DefaultBodyLimit::disable()),
        )
        // Upstream MCP servers (m2-mcp-gateway): the same agent token, `Host` allowlist and rmcp
        // log cap as `/mcp`; an unknown name and one without a relay grant are the same `404`.
        .route(mcp_upstream::PATH, mcp_upstream::route(&state))
        // Which upstreams the calling agent may use (task 6.1): names only.
        .route(mcp_upstream::list::PATH, get(mcp_upstream::list::route))
        .merge(mcp)
        // OAuth discovery for MCP clients (c1-connect-agent): `404` unless configured.
        .merge(discovery)
        // The shared gateway calls this router as a fallback: its request span learns the route from here.
        .route_layer(axum::middleware::from_fn(ls_service::telemetry::note_route))
        .with_state(state)
}

/// Liveness: `200` whenever the process serves requests.
async fn healthz() -> StatusCode {
    StatusCode::OK
}

/// Readiness: `200` while the readiness gate is open (the gateway binary opens it at start).
async fn readyz(State(state): State<AppState>) -> StatusCode {
    if state.readiness.is_ready() {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use ls_service::readiness::ReadyFlag;
    use tower::ServiceExt;

    async fn status(app: &Router, path: &str) -> StatusCode {
        app.clone()
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap()
            .status()
    }

    #[tokio::test]
    async fn health_and_readiness() {
        let flag = Arc::new(ReadyFlag::new(false));
        let app = build(AppState::new(flag.clone()));
        assert_eq!(status(&app, "/healthz").await, StatusCode::OK);
        assert_eq!(
            status(&app, "/readyz").await,
            StatusCode::SERVICE_UNAVAILABLE
        );
        flag.set_ready(true);
        assert_eq!(status(&app, "/readyz").await, StatusCode::OK);
        assert_eq!(status(&app, "/nope").await, StatusCode::NOT_FOUND);
    }
}
