//! The gateway `/mcp` route (change m1-remote-mcp, task 3.1): the agent MCP server.
//!
//! The protocol and the Streamable HTTP transport are `rmcp`, mounted with `nest_service` as on
//! the hub (the control plane's `mcp_endpoint`). What is Locksmith's here is the auth in front of
//! it: the bearer token is an agent token (ML-DSA-44 + Ed25519, audience `gateway`, 15 minutes), verified by
//! the same [`AgentAuth`] that guards `/v1`, so an expired, forged, wrong-audience or
//! wrong-org token gets the one `401` with a `WWW-Authenticate: Bearer` challenge and nothing
//! runs. A missing or unconfigured endpoint also answers `401` (fail closed).
//!
//! The verified agent is passed to handlers as an [`AgentIdentity`] request extension (read from
//! `RequestContext.extensions` as `http::request::Parts`). The default-on tools are in
//! [`crate::mcp_tools`] (task 3.2). The `Host` allowlist is loopback plus the configured public
//! hosts and is never disabled. No token text is logged or echoed.
//!
//! By default `/mcp` keeps a session per client in memory (rmcp's legacy session mode). In
//! stateless mode ([`McpEndpoint::with_stateless`], `LOCKSMITH_GATEWAY_MCP_STATELESS`) every
//! POST is answered on its own, as JSON where possible, and no session or stream outlives the
//! request, so any gateway instance can answer any call (Lambda, or several containers). Auth,
//! the revoke check and the tool switches run on every request in both modes.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::any;
use ls_mcp_server::{Layer, Registry, agent_tools};
use rmcp::model::{
    CacheScope, CallToolRequestParams, CallToolResponse, GetSkillRequestParams, GetSkillResult,
    InitializeRequestParams, InitializeResult, ListResourcesResult, ListSkillsResult,
    ListToolsResult, PaginatedRequestParams, ReadResourceRequestParams, ReadResourceResponse,
    ServerCapabilities, ServerConfig,
};
use rmcp::service::RequestContext;
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use rmcp::{ErrorData as McpError, RoleServer, ServerHandler};
use tracing::Instrument as _;
use uuid::Uuid;

use crate::app::AppState;
use crate::audit::{McpCallEvent, McpOutcome, McpReason};
use crate::auth::{AgentAuth, AgentIdentity, AuthError};
use crate::client_meta::ClientMeta;
use crate::mcp_clients::{AgentClients, McpClientInfo, NoClients, capped};
use crate::mcp_settings::{StaticSettings, ToolSettingsSource};
use crate::mcp_skills;
use crate::mcp_tools;
use crate::relay::{Relay, error};
use crate::session;

/// rmcp targets that log whole JSON-RPC messages (tool results included) at `debug`/`trace`.
const RMCP_MESSAGE_TARGETS: &[&str] = &["rmcp", "rmcp::service", "rmcp::transport"];

/// Cap rmcp's logging at `warn`, whatever else `filter` allows. rmcp logs every response message
/// at `debug` and every notification its client receives (an upstream MCP server's, which can
/// quote the credential it was sent) at `info`; both would put a credential in the logs. The more
/// specific directives also override a `RUST_LOG=rmcp::service=trace`.
pub fn cap_rmcp_logs(mut filter: tracing_subscriber::EnvFilter) -> tracing_subscriber::EnvFilter {
    for target in RMCP_MESSAGE_TARGETS {
        if let Ok(d) = format!("{target}=warn").parse() {
            filter = filter.add_directive(d);
        }
    }
    // rmcp logs an error for each server that does not answer: a mistyped address in someone's workspace is not a
    // failure of this gateway, and the call that needed the server reports it.
    if let Ok(d) = "rmcp::transport::worker=off".parse() {
        filter = filter.add_directive(d);
    }
    filter
}

/// The path the MCP service is mounted at.
pub const MCP_PATH: &str = "/mcp";

/// Verifier and `Host` allowlist for `/mcp`.
pub struct McpEndpoint {
    auth: Arc<AgentAuth>,
    allowed_hosts: Vec<String>,
    settings: Arc<dyn ToolSettingsSource>,
    clients: Arc<dyn AgentClients>,
    /// Agents whose short-lived credentials were already dropped for a revoke (task 4.2).
    swept: Mutex<HashSet<Uuid>>,
    /// Serve every request without a session (see the module docs).
    stateless: bool,
    /// OAuth discovery for MCP clients ([`McpOAuth`]); without it a `401` names no metadata.
    oauth: Option<McpOAuth>,
}

/// Well-known prefix of the protected-resource metadata (RFC 9728 section 3).
pub const METADATA_PREFIX: &str = "/.well-known/oauth-protected-resource";

/// OAuth discovery for `/mcp` (change c1-connect-agent): any MCP client signs its agent in with
/// no setup. A `401` names the protected-resource metadata (RFC 9728), which names the
/// authorization server: the control plane's agent sign-in, whose access token is the agent token
/// this gateway already verifies. Nothing about verification changes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct McpOAuth {
    /// The gateway's public origin and base path, no trailing slash (`https://gw.example`).
    public_url: String,
    /// The authorization server's issuer URL.
    authorization_server: String,
    /// The gateway forwards `/v1/oauth` to the control plane ([`crate::oauth_proxy`]).
    proxy: bool,
}

impl McpOAuth {
    /// `None` unless both are absolute `http(s)` URLs with a host and no query or fragment.
    /// Without an authorization server the gateway fronts the control plane's, at
    /// `<public>/v1/oauth`.
    pub fn new(public_url: &str, authorization_server: Option<&str>) -> Option<Self> {
        let ok = |raw: &str| {
            url::Url::parse(raw).ok().filter(|u| {
                matches!(u.scheme(), "https" | "http")
                    && u.host_str().is_some()
                    && u.query().is_none()
                    && u.fragment().is_none()
            })
        };
        ok(public_url)?;
        let public_url = public_url.trim_end_matches('/').to_owned();
        let (authorization_server, proxy) = match authorization_server {
            Some(a) => {
                ok(a)?;
                (a.trim_end_matches('/').to_owned(), false)
            }
            None => (
                format!("{public_url}{}", crate::oauth_proxy::ISSUER_PATH),
                true,
            ),
        };
        Some(Self {
            public_url,
            authorization_server,
            proxy,
        })
    }

    /// Whether this gateway forwards the authorization server's routes.
    pub fn proxies(&self) -> bool {
        self.proxy
    }

    /// The metadata URL for the resource at `path` (`/mcp`, `/mcp/upstream/x`).
    pub fn metadata_url(&self, path: &str) -> String {
        format!("{}{METADATA_PREFIX}{path}", self.public_url)
    }

    /// The metadata of the resource at `path`, if it is an MCP resource of this gateway.
    pub fn document(&self, path: &str) -> Option<serde_json::Value> {
        let path = path.trim_end_matches('/');
        let mcp = path == MCP_PATH
            || path
                .strip_prefix("/mcp/upstream/")
                .is_some_and(|n| !n.is_empty() && !n.contains('/'));
        mcp.then(|| {
            serde_json::json!({
                "resource": format!("{}{path}", self.public_url),
                "authorization_servers": [self.authorization_server],
                "bearer_methods_supported": ["header"],
                "scopes_supported": ["agent"],
                "resource_name": "Locksmith agent gateway",
            })
        })
    }
}

impl McpEndpoint {
    /// `auth` is the gateway's agent-token verifier (shared with `/v1`); `public_hosts` are the
    /// `Host` values accepted besides loopback.
    pub fn new(auth: Arc<AgentAuth>, public_hosts: &[String]) -> Self {
        let mut allowed_hosts: Vec<String> = ["localhost", "127.0.0.1", "::1"]
            .map(str::to_owned)
            .to_vec();
        allowed_hosts.extend(public_hosts.iter().cloned());
        Self {
            auth,
            allowed_hosts,
            settings: Arc::new(StaticSettings::default()),
            clients: Arc::new(NoClients),
            swept: Mutex::new(HashSet::new()),
            stateless: false,
            oauth: None,
        }
    }

    /// Answer a `401` with OAuth discovery for MCP clients ([`McpOAuth`]).
    pub fn with_oauth(mut self, oauth: Option<McpOAuth>) -> Self {
        self.oauth = oauth;
        self
    }

    /// The `401` for a request to `path`.
    pub(crate) fn refuse(&self, token_presented: bool, path: &str) -> Response {
        let url = self.oauth.as_ref().map(|o| o.metadata_url(path));
        unauthorized_with(token_presented, url.as_deref())
    }

    /// Serve `/mcp` without sessions: no `Mcp-Session-Id`, no held SSE stream, JSON replies for
    /// plain request-response calls. For hosts where consecutive requests of one client can
    /// reach different instances. Off by default.
    pub fn with_stateless(mut self, stateless: bool) -> Self {
        self.stateless = stateless;
        self
    }

    /// Whether `/mcp` and `/mcp/upstream/{name}` serve without sessions ([`Self::with_stateless`]).
    pub fn stateless(&self) -> bool {
        self.stateless
    }

    /// Fixed tool switches over the registry defaults (tool name to on/off), for tests and for a
    /// gateway without a control plane. Without any, every tool is at its default, so
    /// `issue_short_lived_credential` is off.
    pub fn with_tool_settings(mut self, settings: HashMap<String, bool>) -> Self {
        self.settings = Arc::new(StaticSettings(settings));
        self
    }

    /// The org's switches, read on every list and call (task 3.4): in production the control
    /// plane's `mcp_tool_settings` through a short cache ([`crate::mcp_settings::SettingsCache`]).
    pub fn with_settings_source(mut self, source: Arc<dyn ToolSettingsSource>) -> Self {
        self.settings = source;
        self
    }

    /// The agent-layer client registry (task 4.2): agents are recorded on `initialize` and a
    /// revoked agent is refused with `401` on every request. In production the control plane's
    /// `mcp_clients` through a short cache ([`crate::mcp_clients::ClientsCache`]); a registry
    /// that cannot be read refuses every request (fail closed). Without one, nobody is revoked.
    pub fn with_clients(mut self, clients: Arc<dyn AgentClients>) -> Self {
        self.clients = clients;
        self
    }

    /// The `Host` values accepted (loopback plus the public hosts); `/mcp/upstream/{name}` uses
    /// the same list.
    pub(crate) fn allowed_hosts(&self) -> &[String] {
        &self.allowed_hosts
    }
}

/// The gateway MCP server: the registry's agent tools that are on, run as the agent behind the
/// verified token ([`crate::mcp_tools`]). The switches are read from the endpoint's settings
/// source on every list and call; a tool that is off (by default `issue_short_lived_credential`,
/// task 3.3) is neither listed nor callable, and a switch that cannot be read fails closed.
/// Every call appends one `mcp.call` event.
#[derive(Clone)]
struct GatewayMcp {
    relay: Option<Arc<Relay>>,
    registry: Arc<Registry>,
    settings: Arc<dyn ToolSettingsSource>,
    clients: Arc<dyn AgentClients>,
}

impl GatewayMcp {
    fn new(
        relay: Option<Arc<Relay>>,
        settings: Arc<dyn ToolSettingsSource>,
        clients: Arc<dyn AgentClients>,
    ) -> Self {
        // The shipped registry carries no value field (tested in `ls-mcp-server`).
        let registry = Registry::new(Layer::Agent, agent_tools())
            .unwrap_or_else(|e| panic!("agent tool registry invalid: {e}"));
        Self {
            relay,
            registry: Arc::new(registry),
            settings,
            clients,
        }
    }

    fn agent(context: &RequestContext<RoleServer>) -> Result<AgentIdentity, McpError> {
        context
            .extensions
            .get::<axum::http::request::Parts>()
            .and_then(|p| p.extensions.get::<AgentIdentity>())
            .cloned()
            .ok_or_else(|| McpError::invalid_request("unauthenticated", None))
    }

    /// Records `agent` as an MCP client when this request names its client itself: from MCP 2026-07-28 a client
    /// sends no `initialize`, and without its row the console could neither show nor revoke it.
    async fn note(
        agent: &AgentIdentity,
        context: &RequestContext<RoleServer>,
        clients: &dyn AgentClients,
    ) -> Result<(), McpError> {
        if let Some(info) = context.meta.client_info() {
            let client = client_info(
                &info,
                &context.client_capabilities().unwrap_or_default(),
                context.protocol_version().as_ref(),
                context,
            );
            registered(clients.note_client(agent.agent_id, &client).await)?;
        }
        Ok(())
    }
}

/// An agent whose client row is there and not revoked. A revoked agent never gets here (the middleware refused it with
/// `401`); a row that cannot be recorded would make a later revoke impossible, so the agent is not served.
fn registered(recorded: Result<bool, crate::mcp_clients::ClientsError>) -> Result<(), McpError> {
    match recorded {
        Ok(false) => Ok(()),
        Ok(true) | Err(_) => Err(McpError::internal_error(
            "the client could not be registered",
            None,
        )),
    }
}

/// What the client said about itself, on `initialize` or on this request, and who sent it ([`crate::client_meta`]),
/// for the agent's profile. Every text is capped here and cleaned again by the control plane.
fn client_info(
    info: &rmcp::model::Implementation,
    declared: &rmcp::model::ClientCapabilities,
    version: Option<&rmcp::model::ProtocolVersion>,
    context: &RequestContext<RoleServer>,
) -> McpClientInfo {
    let caller = context
        .extensions
        .get::<axum::http::request::Parts>()
        .and_then(|p| p.extensions.get::<ClientMeta>())
        .cloned()
        .unwrap_or_default();
    // Capability names only (never their settings), then the declared extensions' ids.
    let mut capabilities: Vec<String> = match serde_json::to_value(declared) {
        Ok(serde_json::Value::Object(m)) => m
            .keys()
            .filter(|k| k.as_str() != "extensions")
            .cloned()
            .collect(),
        _ => Vec::new(),
    };
    if let Some(ext) = &declared.extensions {
        capabilities.extend(ext.keys().cloned());
    }
    capabilities.truncate(16);
    McpClientInfo {
        name: info.name.chars().take(200).collect(),
        title: info.title.as_deref().and_then(|t| capped(t, 200)),
        version: capped(&info.version, 64),
        website: info.website_url.as_deref().and_then(|w| capped(w, 512)),
        protocol_version: version.and_then(|v| capped(&v.to_string(), 32)),
        capabilities: capabilities.iter().filter_map(|c| capped(c, 64)).collect(),
        user_agent: caller.user_agent,
        ip: caller.ip.map(|ip| ip.to_string()),
    }
}

impl ServerHandler for GatewayMcp {
    fn get_info(&self) -> ServerConfig {
        // Resources only for the built-in skills' files ([`crate::mcp_skills`]): `resources/list` stays empty.
        ServerConfig::new(
            ServerCapabilities::builder()
                .enable_tools()
                .enable_resources()
                .enable_skills()
                .build(),
        )
        .with_server_info(rmcp::model::Implementation::new(
            "locksmith-gateway",
            env!("CARGO_PKG_VERSION"),
        ))
        .with_instructions(
            "Locksmith gateway. Tools return ids, names and relay results, never secret values. Its skills say how \
             to use a secret through the relay, ask for access and handle a held or refused call.",
        )
    }

    async fn list_skills(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListSkillsResult, McpError> {
        Self::agent(&context)?;
        Ok(ListSkillsResult {
            skills: mcp_skills::all().to_vec(),
            ..ListSkillsResult::default()
        })
    }

    async fn get_skill(
        &self,
        request: GetSkillRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<GetSkillResult, McpError> {
        Self::agent(&context)?;
        let skill = mcp_skills::get(&request.uri)
            .ok_or_else(|| McpError::invalid_params("skill_unknown", None))?;
        // The same static files for every agent: a client may keep them for everyone.
        Ok(GetSkillResult::new(skill.clone()).with_cache_scope(CacheScope::Public))
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, McpError> {
        Self::agent(&context)?;
        Ok(ListResourcesResult::default())
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, McpError> {
        Self::agent(&context)?;
        mcp_skills::read(&request.uri)
            .map(Into::into)
            .ok_or_else(|| McpError::resource_not_found("resource_unknown", None))
    }

    async fn initialize(
        &self,
        request: InitializeRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<InitializeResult, McpError> {
        let agent = Self::agent(&context)?;
        // Record the agent as an MCP client so the console can list and revoke it.
        let client = client_info(
            &request.client_info,
            &request.capabilities,
            Some(&request.protocol_version),
            &context,
        );
        registered(self.clients.record_client(agent.agent_id, &client).await)?;
        context.peer.set_peer_info(request.clone());
        self.negotiate_initialize(&request)
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let agent = Self::agent(&context)?;
        Self::note(&agent, &context, &*self.clients).await?;
        // An unreadable switch lists nothing: never fall back to the defaults.
        let settings = self
            .settings
            .settings()
            .await
            .map_err(|_| McpError::internal_error("tool settings unavailable", None))?;
        let tools = self
            .registry
            .list(&settings)
            .into_iter()
            .map(ls_mcp_server::tool_from_def)
            .collect();
        Ok(ListToolsResult {
            tools,
            ..ListToolsResult::default()
        })
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let agent = session::of_call(Self::agent(&context)?, &context.meta);
        if let Some(relay) = &self.relay {
            if request.name == session::HOOK_TOOL {
                return Ok(session::hook_said(relay, &agent, &request).await.into());
            }
            relay.auth().touch(&agent, "mcp", "agent");
        }
        // Only a registry name is ever recorded, never client-supplied text.
        let tool = self.registry.tool_name(&request.name).unwrap_or("unknown");
        if let Err(e) = Self::note(&agent, &context, &*self.clients).await {
            self.record(&agent, tool, McpOutcome::Denied, Some(McpReason::ToolError))
                .await;
            return Err(e);
        }
        if let Some(block) = blocked(&context) {
            self.record(&agent, tool, McpOutcome::Denied, Some(McpReason::ToolError))
                .await;
            return Ok(mcp_tools::blocked_result(block).into());
        }
        let settings = match self.settings.settings().await {
            Ok(s) => s,
            Err(_) => {
                self.record(
                    &agent,
                    tool,
                    McpOutcome::Denied,
                    Some(McpReason::SettingsUnavailable),
                )
                .await;
                return Ok(mcp_tools::unavailable_result("settings_unavailable").into());
            }
        };
        // An off or unknown tool is refused the same way: not callable.
        let def = match self.registry.authorize(&request.name, &settings) {
            Ok(def) => def,
            Err(_) => {
                self.record(&agent, tool, McpOutcome::Denied, Some(McpReason::ToolOff))
                    .await;
                return Err(McpError::invalid_params("unknown tool", None));
            }
        };
        let flow = ls_flows::catalog::MCP_TOOL_CALL.start();
        let result = mcp_tools::call(self.relay.as_ref(), &agent, def.name, request.arguments)
            .instrument(flow.span().clone())
            .await;
        end_flow(flow, &result);
        let (outcome, reason) = call_outcome(&result);
        self.record(&agent, tool, outcome, reason).await;
        Ok(result?.into())
    }
}

/// Ends an `mcp.tool_call` flow run (ls-flows): a tool error with a 5xx status is a failure;
/// bad arguments, an unknown tool and every other tool error (a refusal) are not.
fn end_flow(flow: ls_flows::FlowGuard, result: &Result<rmcp::model::CallToolResult, McpError>) {
    match result {
        Err(_) => flow.refused("invalid_arguments"),
        Ok(r) if r.is_error != Some(true) => flow.ok(),
        Ok(r) => match ls_mcp_server::error_status(r) {
            Some(status) if status >= 500 => {
                flow.fail_with(
                    failure_type(ls_mcp_server::error_code(r).as_deref()),
                    &format_args!("tool answered {status}"),
                );
            }
            _ => flow.refused("tool_error"),
        },
    }
}

/// The `error.type` of a failed tool call: the relay's own word when the target failed, since the fixed number of
/// failures that alerts leaves those out (`ls_flows::Trigger::Ratio`), else `tool_error`.
fn failure_type(code: Option<&str>) -> &'static str {
    match code {
        Some("upstream_unreachable") => "upstream_unreachable",
        Some("upstream_timeout") => "upstream_timeout",
        Some("upstream_error") => "upstream_error",
        _ => "tool_error",
    }
}

/// The audit outcome of a finished call: `ok`; `denied` for a tool error the REST API would give
/// as `401`/`403`; `error` for any other failure.
fn call_outcome(
    result: &Result<rmcp::model::CallToolResult, McpError>,
) -> (McpOutcome, Option<McpReason>) {
    match result {
        Err(_) => (McpOutcome::Error, Some(McpReason::InvalidArguments)),
        Ok(r) if r.is_error != Some(true) => (McpOutcome::Ok, None),
        Ok(r) => {
            if matches!(ls_mcp_server::error_status(r), Some(401 | 403)) {
                (McpOutcome::Denied, Some(McpReason::ToolError))
            } else {
                (McpOutcome::Error, Some(McpReason::ToolError))
            }
        }
    }
}

impl GatewayMcp {
    /// Append the call's `mcp.call` event. A ledger that cannot take it is logged, not fatal:
    /// the relay and credential events behind a tool already fail closed.
    async fn record(
        &self,
        agent: &AgentIdentity,
        tool: &'static str,
        outcome: McpOutcome,
        reason: Option<McpReason>,
    ) {
        let Some(relay) = &self.relay else { return };
        let event = McpCallEvent {
            agent_id: agent.agent_id,
            tool,
            outcome,
            reason,
            session: agent.session,
        };
        if let Err(e) = relay.audit().append_mcp_call(event).await {
            tracing::warn!(error = %e, tool, "mcp.call event not appended");
        }
    }
}

/// Set on a request by an agent blocked from the console: it stays connected and signed in, and
/// every tool call answers that it is blocked ([`mcp_tools::blocked_result`]) until the block ends.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AgentBlocked(pub(crate) crate::auth::Block);

/// Why the request in `context` comes from a blocked agent, if it does.
pub(crate) fn blocked(context: &RequestContext<RoleServer>) -> Option<crate::auth::Block> {
    context
        .extensions
        .get::<axum::http::request::Parts>()
        .and_then(|p| p.extensions.get::<AgentBlocked>())
        .map(|b| b.0)
}

/// `403 workspace_held`: a workspace hold stops agent traffic, MCP tool calls included. It names
/// no hold and no reason: the console shows those to the workspace's people.
pub(crate) fn held() -> Response {
    error(
        StatusCode::FORBIDDEN,
        "workspace_held",
        &Uuid::new_v4().to_string(),
    )
}

/// `503 unavailable`, to be tried again.
fn unreadable() -> Response {
    crate::relay::try_later(&Uuid::new_v4().to_string())
}

pub(crate) fn unauthorized(token_presented: bool) -> Response {
    unauthorized_with(token_presented, None)
}

fn unauthorized_with(token_presented: bool, resource_metadata: Option<&str>) -> Response {
    let mut response = error(
        StatusCode::UNAUTHORIZED,
        "unauthenticated",
        &Uuid::new_v4().to_string(),
    );
    response.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        ls_service::auth::bearer_challenge(token_presented, resource_metadata),
    );
    response
}

/// Whether `agent`'s MCP access is revoked, read on every request (cached for at most the
/// registry's TTL). A registry that cannot be read is an error: the request is refused, to be tried again. The first time
/// an agent is seen revoked its live short-lived credentials are destroyed, and the caller's
/// again every time (a credential issued by a call already in flight at the revoke).
async fn agent_revoked(
    endpoint: &McpEndpoint,
    relay: Option<&Arc<Relay>>,
    agent: &AgentIdentity,
) -> Result<bool, AuthError> {
    let Ok(revoked) = endpoint.clients.revoked().await else {
        tracing::warn!("revoked MCP agents unreadable; request refused");
        return Err(AuthError::AccessUnavailable);
    };
    if let Some(relay) = relay {
        let first_seen: Vec<Uuid> = {
            let mut swept = endpoint.swept.lock().unwrap_or_else(|e| e.into_inner());
            swept.retain(|id| revoked.contains(id));
            revoked
                .iter()
                .filter(|id| swept.insert(**id))
                .copied()
                .collect()
        };
        for id in first_seen {
            match relay.short_lived().drop_agent(id).await {
                Ok(dropped) => {
                    tracing::info!(agent_id = %id, dropped, "revoked MCP agent: short-lived credentials dropped")
                }
                // Still refused: the relay checks the registry before honouring one.
                Err(e) => {
                    tracing::warn!(agent_id = %id, ?e, "revoked MCP agent: short-lived credentials not dropped")
                }
            }
        }
        if revoked.contains(&agent.agent_id) {
            let _ = relay.short_lived().drop_agent(agent.agent_id).await;
        }
    }
    Ok(revoked.contains(&agent.agent_id))
}

/// Verify the agent token on `request` and refuse a revoked agent; on success the verified
/// [`AgentIdentity`] is inserted as a request extension and returned. Every refusal is the `401`
/// with its challenge, except a held workspace, which gets `403 workspace_held` ([`held`]), and access that could not
/// be read, which gets a `503` to retry. Shared by `/mcp` and `/mcp/upstream/{name}` ([`crate::mcp_upstream`]).
pub(crate) async fn admit(
    endpoint: &McpEndpoint,
    relay: Option<&Arc<Relay>>,
    request: &mut Request,
) -> Result<AgentIdentity, Box<Response>> {
    let presented = request.headers().contains_key(header::AUTHORIZATION);
    // `/mcp` is nested: the original path is what the client asked for.
    let path = request
        .extensions()
        .get::<axum::extract::OriginalUri>()
        .map_or_else(|| request.uri().path().to_owned(), |u| u.path().to_owned());
    match endpoint
        .auth
        .authenticate_mcp(request.headers(), &path)
        .await
    {
        Ok((identity, blocked)) => {
            // A revoked agent is refused like a bad token, on calls and on a fresh initialize.
            match agent_revoked(endpoint, relay, &identity).await {
                Ok(false) => {}
                Ok(true) => return Err(Box::new(endpoint.refuse(true, &path))),
                Err(_) => return Err(Box::new(unreadable())),
            }
            request.extensions_mut().insert(identity);
            if let Some(block) = blocked {
                request.extensions_mut().insert(AgentBlocked(block));
            }
            Ok(identity)
        }
        // A held workspace (unpaid bill, quota, quarantine) answers like the relay does, `403
        // workspace_held`, so the agent learns to stop rather than to sign in again. Both `/mcp`
        // and every `/mcp/upstream/{name}` tool call pass here.
        Err(AuthError::Held) => Err(Box::new(held())),
        // Whether the agent may call could not be read. A `401` would make the client drop a good token.
        Err(AuthError::AccessUnavailable) => {
            tracing::warn!("agent access unreadable; mcp request refused");
            Err(Box::new(unreadable()))
        }
        Err(e) => {
            // The reason is a fixed label, never token text.
            tracing::debug!(reason = e.as_str(), "mcp request refused");
            Err(Box::new(endpoint.refuse(presented, &path)))
        }
    }
}

async fn require_agent(
    State((endpoint, relay)): State<(Arc<McpEndpoint>, Option<Arc<Relay>>)>,
    mut request: Request,
    next: Next,
) -> Response {
    match admit(&endpoint, relay.as_ref(), &mut request).await {
        Ok(_) => next.run(request).await,
        Err(refused) => *refused,
    }
}

/// `GET /.well-known/oauth-protected-resource[/<path>]` (RFC 9728): the metadata of `/mcp` (the
/// root form) or of the MCP resource at `<path>`. `404` when OAuth discovery is not configured.
pub fn discovery_router(state: &AppState) -> Router<AppState> {
    let oauth = state.mcp().and_then(|e| e.oauth.clone());
    let root = oauth.clone();
    Router::new()
        .route(
            METADATA_PREFIX,
            axum::routing::get(move || {
                let doc = root.as_ref().and_then(|o| o.document(MCP_PATH));
                async move { metadata_response(doc) }
            }),
        )
        .route(
            &format!("{METADATA_PREFIX}/{{*path}}"),
            axum::routing::get(
                move |axum::extract::Path(path): axum::extract::Path<String>| {
                    let doc = oauth.as_ref().and_then(|o| o.document(&format!("/{path}")));
                    async move { metadata_response(doc) }
                },
            ),
        )
}

fn metadata_response(doc: Option<serde_json::Value>) -> Response {
    use axum::response::IntoResponse as _;
    match doc {
        Some(doc) => (
            [(header::CACHE_CONTROL, "public, max-age=300")],
            axum::Json(doc),
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// The `/mcp` service. Without a configured endpoint `/mcp` answers `401` to everything.
pub fn router(state: &AppState) -> Router<AppState> {
    let Some(endpoint) = state.mcp() else {
        return Router::new()
            .route(MCP_PATH, any(|| async { unauthorized(false) }))
            .route("/mcp/{*rest}", any(|| async { unauthorized(false) }));
    };
    let config = StreamableHttpServerConfig::default()
        .with_allowed_hosts(endpoint.allowed_hosts().to_vec())
        .with_legacy_session_mode(!endpoint.stateless)
        .with_json_response(endpoint.stateless);
    let relay = state.relay();
    let settings = endpoint.settings.clone();
    let clients = endpoint.clients.clone();
    let guard = (endpoint.clone(), state.relay());
    let service = StreamableHttpService::new(
        move || {
            Ok(GatewayMcp::new(
                relay.clone(),
                settings.clone(),
                clients.clone(),
            ))
        },
        Arc::new(LocalSessionManager::default()),
        config,
    );
    Router::new()
        .nest_service(MCP_PATH, service)
        .layer(middleware::from_fn_with_state(guard, require_agent))
}

#[cfg(test)]
mod tests;
