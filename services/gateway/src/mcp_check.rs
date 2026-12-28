//! Connect means verified (CV-1, roadmap `verified-connections-and-mcp-directory.md`, slice CV3): before the control
//! plane saves an MCP server, it asks this gateway to reach it as an agent's call would.
//!
//! `POST /internal/v1/mcp-checks/{check_id}/run`, called with the gateway service token and the org header. The
//! request names nothing but the check: the gateway reads the server to try back from the control plane
//! (`GET /internal/v1/mcp-checks/{check_id}`: its URL and, when it has one, the secret version, header and template),
//! a record an owner or admin made a moment ago. So a caller holding the token cannot point a workspace's secret at an
//! address of its choosing.
//!
//! The gateway then runs the same hop an agent's `tools/list` runs ([`hop`]): the egress check (public addresses, plus
//! the install's internal hosts, as for an agent's call; `allow_private_hosts` is always off here), the credential opened and put in its header
//! for this exchange only, `initialize`, then every page of `tools/list`, all answers redacted. The answer is the
//! tools, as the gateway reports them when an agent lists them, or a fixed slug ([`HopError::slug`]): never the
//! upstream's own error text, its URL or the credential.

use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use ls_mcp_server::upstream::CatalogueEntry;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth::AgentIdentity;
use crate::config::McpUpstream;
use crate::decrypt::{CacheSettings, ControlPlane, Decryptor, DekCache, Internal, Unwrapper};
use crate::egress::Resolver;
use crate::internal_hosts::InternalHosts;
use crate::mcp_accounts::{Account, Fault, McpAccounts};
use crate::mcp_upstream::catalogue;
use crate::mcp_upstream::hop::{HopDeps, HopError};

/// The route, relative to the gateway's root.
pub const PATH: &str = "/internal/v1/mcp-checks/{check_id}/run";
/// Largest spec read from the control plane.
const MAX_SPEC: usize = 32 * 1024;
/// The longest a check may take, every page of `tools/list` included. The control plane waits a little longer.
const CHECK_LIMIT: Duration = Duration::from_secs(20);
/// How long the connection to the server may take to open.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// What the route needs. No `Debug`: the control-plane client holds the token.
#[derive(Clone)]
pub struct CheckState {
    pub control_plane: Arc<ControlPlane>,
    pub unwrapper: Arc<dyn Unwrapper>,
    pub resolver: Arc<dyn Resolver>,
    /// The install's internal hosts, reachable as they are for an agent's call to a saved server.
    pub internal_hosts: Arc<InternalHosts>,
    /// A fixed-org gateway serves only its own org; the shared gateway serves every org.
    pub fixed_org: Option<Uuid>,
    /// For refreshing a user's sign-in: public addresses only.
    pub oauth_http: reqwest::Client,
    /// The apps those sign-ins may be made with.
    pub mcp_apps: Arc<crate::mcp_apps::McpApps>,
    /// Tests only: a loopback, plain-`http` server stands in for the upstream.
    pub local_test_upstream: bool,
}

/// The server to try, as the control plane serves it: the same fields as an org document's `mcp_upstreams` entry.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Spec {
    check_id: Uuid,
    url: String,
    #[serde(default)]
    secret_id: Option<Uuid>,
    #[serde(default)]
    version: Option<u32>,
    #[serde(default)]
    header: Option<String>,
    #[serde(default)]
    template: Option<String>,
    /// The sign-in of the user who asked, for a server users sign in to with OAuth.
    #[serde(default)]
    oauth: Option<Account>,
}

/// One tool the server listed, as the gateway reports it when an agent lists them.
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct CheckedTool {
    pub name: String,
    pub title: Option<String>,
    pub description_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub read_only_hint: Option<bool>,
    pub destructive_hint: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_schema: Option<serde_json::Value>,
}

impl From<CatalogueEntry> for CheckedTool {
    fn from(t: CatalogueEntry) -> Self {
        Self {
            name: t.name,
            title: t.title,
            description_sha256: t.description_sha256,
            description: t.description,
            read_only_hint: t.read_only_hint,
            destructive_hint: t.destructive_hint,
            input_schema: t.input_schema,
        }
    }
}

/// The answer: the tools, or why the server could not be reached.
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct Checked {
    pub check_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools: Option<Vec<CheckedTool>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub fn router(state: CheckState) -> Router {
    Router::new().route(PATH, post(run)).with_state(state)
}

async fn run(
    State(state): State<CheckState>,
    Path(check_id): Path<Uuid>,
    headers: HeaderMap,
) -> Response {
    let org = match state
        .control_plane
        .admit_internal(state.fixed_org, &headers)
    {
        Ok(org) => org,
        Err(status) => return status.into_response(),
    };
    let outcome = tokio::time::timeout(CHECK_LIMIT, carry_out(&state, org, check_id))
        .await
        .unwrap_or(Err(HopError::Timeout.slug()));
    let checked = match outcome {
        Ok(tools) => Checked {
            check_id,
            tools: Some(tools),
            error: None,
        },
        Err(code) => Checked {
            check_id,
            tools: None,
            error: Some(code.to_owned()),
        },
    };
    tracing::info!(
        tools = checked.tools.as_ref().map_or(0, Vec::len),
        error = checked.error.as_deref().unwrap_or("none"),
        "mcp server checked"
    );
    Json(checked).into_response()
}

async fn carry_out(
    state: &CheckState,
    org: Uuid,
    check_id: Uuid,
) -> Result<Vec<CheckedTool>, &'static str> {
    let cp = Arc::new(state.control_plane.for_org(org));
    let spec = cp
        .internal_get(&format!("internal/v1/mcp-checks/{check_id}"), MAX_SPEC)
        .await
        .map_err(|e| match e {
            Internal::NotFound => "not_found",
            _ => "spec",
        })?;
    let spec: Spec = serde_json::from_slice(&spec).map_err(|_| "spec")?;
    if spec.check_id != check_id {
        return Err("spec");
    }
    let upstream = McpUpstream {
        user_input: Default::default(),
        // Only the hop's log span names it.
        name: "check".to_owned(),
        url: spec.url,
        // Stands for the server about to be saved: an org's server may have no credential.
        server_id: Some(check_id),
        require_secret_grant: false,
        secret_id: spec.secret_id,
        header: spec.header,
        template: spec.template,
        oauth: spec.oauth.is_some(),
        default: ls_mcp_server::upstream::ToolDecision::Hide,
        allow_private_hosts: state.local_test_upstream,
        version: spec.version.unwrap_or(1),
        tools: Default::default(),
    };
    upstream.validate().map_err(|_| "spec")?;
    let decryptor = Decryptor::new(
        org,
        cp.clone(),
        state.unwrapper.clone(),
        Arc::new(DekCache::new(CacheSettings::default())),
    );
    let accounts = McpAccounts::new(
        org,
        cp.clone(),
        state.unwrapper.clone(),
        decryptor.clone(),
        state.oauth_http.clone(),
        state.mcp_apps.clone(),
    );
    let sign_in = match &spec.oauth {
        Some(account) => Some(accounts.open(account).await.map_err(|f| match f {
            Fault::Ended => HopError::SignInNeeded.slug(),
            Fault::Gone | Fault::Passing => HopError::SignInUnavailable.slug(),
        })?),
        None => None,
    };
    let deps = HopDeps {
        decryptor: &decryptor,
        resolver: state.resolver.as_ref(),
        internal_hosts: state.internal_hosts.as_ref(),
        connect_timeout: CONNECT_TIMEOUT,
        sign_in: sign_in.as_ref(),
    };
    // No agent is calling: the hop's log span names the nil agent.
    let nobody = AgentIdentity {
        agent_id: Uuid::nil(),
        org_id: org,
        session: Default::default(),
    };
    let found = catalogue::fetch(&deps, &upstream, nobody)
        .await
        .map_err(HopError::slug)?;
    Ok(found.entries().into_iter().map(CheckedTool::from).collect())
}

#[cfg(test)]
#[path = "mcp_check_tests.rs"]
mod tests;
