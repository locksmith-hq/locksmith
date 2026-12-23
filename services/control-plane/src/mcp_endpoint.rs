//! The hub `/mcp` route (change m1-remote-mcp, task 2.1).
//!
//! `/mcp` is an OAuth 2.1 resource server per the MCP authorization spec (revision 2025-11-25,
//! `docs/research/remote-mcp-auth.md`). The protocol and the Streamable HTTP transport are
//! `rmcp` (mounted with `nest_service`); this module adds what is Locksmith's:
//!
//! - Token auth in front of the service. The bearer token is verified by the same code as the
//!   console API ([`HumanAuth`]: JWKS signature, `iss`, `exp`), but its `aud` must be the
//!   canonical MCP resource URL, not the console API audience, so a token minted for one is
//!   refused at the other (the spec's "no token passthrough"). Every failure is the same `401`.
//! - A `401` carries `WWW-Authenticate: Bearer resource_metadata="<url>"` (RFC 9728), and the
//!   protected-resource metadata is served at the root and at the path-inserted well-known URL.
//! - The Host allowlist (DNS rebinding protection) is the resource URL's authority plus
//!   loopback; it is never disabled.
//!
//! The verified person is passed to handlers as an [`McpPrincipal`] request extension (read from
//! `RequestContext.extensions` as `http::request::Parts`). Tools live in `mcp_tools` (task 2.2);
//! the per-org switches and the client upsert on `initialize` are task 2.3; audit (2.5) is `mcp.call` per tool call. No token text is logged or echoed.

use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::extract::{Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use ls_audit::{Code, outcome};
use ls_mcp_server::{Layer, Refusal, Registry, ToolDef, hub_tools};
use rmcp::ServerHandler;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, Implementation, InitializeRequestParams,
    InitializeResult, ListToolsResult, PaginatedRequestParams, ServerCapabilities, ServerConfig,
    Tool, ToolAnnotations,
};
use rmcp::service::RequestContext;
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use rmcp::{ErrorData as McpError, RoleServer};
use serde_json::json;

use crate::mcp_tools;

use crate::app::AppState;
use crate::auth::bearer;
use crate::auth::human::{HumanAuth, HumanAuthConfig, HumanIdentity};
use crate::auth::jwks::JwksError;
use crate::hub_connections::{self, HubConnection};
use crate::problem::ApiError;

/// The path the MCP service is mounted at.
pub const MCP_PATH: &str = "/mcp";
/// Well-known prefix of the protected-resource metadata (RFC 9728 section 3).
pub const METADATA_PREFIX: &str = "/.well-known/oauth-protected-resource";

/// Why the MCP endpoint could not be configured. Names the setting, never a value.
#[derive(Debug, PartialEq, Eq)]
pub enum McpConfigError {
    /// The resource URL is not an `http`/`https` URL with a host, or has a query or fragment.
    ResourceUrl,
    Jwks(String),
}

impl std::fmt::Display for McpConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ResourceUrl => f.write_str("the MCP resource URL is invalid"),
            Self::Jwks(e) => write!(f, "MCP token verification setup failed: {e}"),
        }
    }
}

impl std::error::Error for McpConfigError {}

/// Who is behind an MCP request, inserted as a request extension.
#[derive(Debug, Clone)]
pub enum McpPrincipal {
    /// A person's own token from the identity provider: the hub acts as them, with the workspace's tool switches.
    /// Accepted only where Locksmith's own authorization server is not set up.
    Person(HumanIdentity),
    /// An app the person authorized on the Authorize page (change m2-hub-authorize): the hub acts as them, only in
    /// the connection's places and areas.
    Connection(Arc<HubConnection>),
}

impl McpPrincipal {
    /// The authorized connection, when the request carries one.
    pub fn connection(&self) -> Option<&HubConnection> {
        match self {
            Self::Connection(c) => Some(c),
            Self::Person(_) => None,
        }
    }
}

/// Verifier and metadata for the hub `/mcp` route.
pub struct McpEndpoint {
    auth: HumanAuth,
    resource: String,
    issuer: String,
    metadata_url: String,
    metadata_path: String,
    allowed_hosts: Vec<String>,
}

impl McpEndpoint {
    /// `human` names the issuer and JWKS (shared with the console API); `resource_url` is the
    /// canonical public URL of `/mcp` and becomes the required token audience.
    pub fn new(human: &HumanAuthConfig, resource_url: &str) -> Result<Self, McpConfigError> {
        let auth = HumanAuth::new(&HumanAuthConfig {
            audience: resource_url.to_owned(),
            ..human.clone()
        })
        .map_err(|e: JwksError| McpConfigError::Jwks(e.to_string()))?;
        Self::build(auth, human, resource_url)
    }

    /// As [`Self::new`] with a prepared verifier (tests control the JWKS refresh timing).
    pub fn with_auth(
        auth: HumanAuth,
        human: &HumanAuthConfig,
        resource_url: &str,
    ) -> Result<Self, McpConfigError> {
        Self::build(auth, human, resource_url)
    }

    fn build(
        auth: HumanAuth,
        human: &HumanAuthConfig,
        resource_url: &str,
    ) -> Result<Self, McpConfigError> {
        let uri: http::Uri = resource_url
            .parse()
            .map_err(|_| McpConfigError::ResourceUrl)?;
        let scheme = uri.scheme_str().ok_or(McpConfigError::ResourceUrl)?;
        let authority = uri.authority().ok_or(McpConfigError::ResourceUrl)?;
        if !matches!(scheme, "http" | "https")
            || uri.query().is_some()
            || resource_url.contains('#')
        {
            return Err(McpConfigError::ResourceUrl);
        }
        let path = uri.path().trim_end_matches('/');
        let metadata_path = format!("{METADATA_PREFIX}{path}");
        let metadata_url = format!("{scheme}://{authority}{metadata_path}");
        let mut allowed_hosts: Vec<String> = ["localhost", "127.0.0.1", "::1"]
            .map(str::to_owned)
            .to_vec();
        allowed_hosts.push(authority.as_str().to_owned());
        Ok(Self {
            auth,
            resource: resource_url.to_owned(),
            issuer: human.issuer.clone(),
            metadata_url,
            metadata_path,
            allowed_hosts,
        })
    }

    /// The protected-resource metadata URL a challenge names.
    pub(crate) fn metadata_url(&self) -> &str {
        &self.metadata_url
    }

    /// The `WWW-Authenticate` challenge. `invalid_token` is added when a token was presented.
    fn challenge(&self, token_presented: bool) -> HeaderValue {
        // Built from validated URL text; a bad value falls back to the bare scheme.
        crate::auth::bearer_challenge(token_presented, Some(&self.metadata_url))
    }

    /// The canonical URL of `/mcp`: the `resource` an app names when it asks to authorize the hub.
    pub fn resource(&self) -> &str {
        &self.resource
    }

    /// Where an app gets a token: Locksmith's own authorization server when it is set up (the Authorize page), else
    /// the identity provider.
    fn metadata(&self, state: &AppState) -> serde_json::Value {
        let issuer = state
            .agent_oauth()
            .map_or(self.issuer.as_str(), |o| o.issuer.as_str());
        json!({
            "resource": self.resource,
            "authorization_servers": [issuer],
            "bearer_methods_supported": ["header"],
        })
    }
}

/// The hub MCP server: the registry's hub tools (with the org's switches), each run as the person behind the request token ([`crate::mcp_tools`]).
#[derive(Clone)]
struct HubMcp {
    state: AppState,
    registry: Arc<Registry>,
}

impl HubMcp {
    fn new(state: AppState) -> Self {
        // The shipped registry carries no value field (tested in `ls-mcp-server`).
        let registry = Registry::new(Layer::Hub, hub_tools())
            .map_err(|e| format!("hub tool registry invalid: {e}"))
            .map(Arc::new);
        Self {
            state,
            registry: registry.unwrap_or_else(|e| panic!("{e}")),
        }
    }

    fn principal(context: &RequestContext<RoleServer>) -> Result<McpPrincipal, McpError> {
        context
            .extensions
            .get::<http::request::Parts>()
            .and_then(|p| p.extensions.get::<McpPrincipal>())
            .cloned()
            .ok_or_else(|| McpError::invalid_request("unauthenticated", None))
    }
}

/// A failed lookup before a tool runs, without detail.
fn internal(_: ApiError) -> McpError {
    McpError::internal_error("the request could not be completed", None)
}

fn to_tool(def: &ToolDef) -> Tool {
    let mut tool = ls_mcp_server::tool_from_def(def);
    // Clients run a read-only tool without asking, so every tool that changes something says so.
    let changes = ls_mcp_server::access::hub_tool_access(def.name)
        .is_some_and(|(_, need)| need == ls_mcp_server::access::Need::Change);
    tool.annotations = Some(ToolAnnotations::new().read_only(!changes));
    tool
}

impl ServerHandler for HubMcp {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(
                "locksmith-hub",
                env!("CARGO_PKG_VERSION"),
            ))
            .with_instructions(
                "Locksmith hub. Tools return ids, names and metadata, never secret values.",
            )
    }

    async fn initialize(
        &self,
        request: InitializeRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<InitializeResult, McpError> {
        let principal = Self::principal(&context)?;
        mcp_tools::record_client(&self.state, &principal, &request.client_info.name)
            .await
            .map_err(internal)?;
        context.peer.set_peer_info(request.clone());
        self.negotiate_initialize(&request)
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let principal = Self::principal(&context)?;
        let overrides = mcp_tools::tool_overrides(&self.state, &principal)
            .await
            .map_err(internal)?;
        // An app the person authorized sees the tools the person's role could grant it, so it can ask for more
        // (step-up) when it needs a tool it has not been given yet. A tool no role of theirs reaches is not shown.
        let role = match principal.connection() {
            Some(conn) => match mcp_tools::caller(&self.state, &principal).await {
                Ok((_, org)) => {
                    let limits = crate::hub_limits::for_org(&self.state, conn.org_id)
                        .await
                        .map_err(internal)?;
                    Some((org.role.map(crate::hub_step_up::role_of), limits))
                }
                Err(_) => return Err(McpError::invalid_request("not authorized", None)),
            },
            None => None,
        };
        let tools = self
            .registry
            .list(&overrides)
            .into_iter()
            .filter(
                |def| match (&role, ls_mcp_server::access::hub_tool_access(def.name)) {
                    (None, _) => true,
                    (Some((Some(role), limits)), Some((area, need))) => limits
                        .levels_for(area, *role)
                        .iter()
                        .any(|l| l.allows(need)),
                    // No role in the workspace, or a tool outside the areas a person authorizes: not for an app.
                    _ => false,
                },
            )
            .map(to_tool)
            .collect();
        Ok(ListToolsResult {
            tools,
            ..ListToolsResult::default()
        })
    }

    async fn call_tool(
        &self,
        mut request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let principal = Self::principal(&context)?;
        // The same typed refusal the REST API gives (an unverified email, say). Such a person has
        // no user or org, so there is no ledger to record the call in.
        let (user, org) = match mcp_tools::caller(&self.state, &principal).await {
            Ok(u) => u,
            Err(e) => return Ok(mcp_tools::result(Err(e)).into()),
        };
        let org_id = org.org_id;
        let overrides = match mcp_tools::overrides_for(&self.state, org_id).await {
            Ok(o) => o,
            Err(e) => return Ok(mcp_tools::result(Err(e)).into()),
        };
        let layer = self.registry.layer().as_str();
        // An off tool is refused exactly like an unknown one; the ledger keeps the typed reason.
        // Only a registry name is ever recorded, never the requested text.
        let def = match self.registry.authorize(&request.name, &overrides) {
            Ok(def) => def,
            Err(refusal) => {
                let (tool, reason) = match refusal {
                    Refusal::Disabled => (
                        self.registry.tool_name(&request.name).unwrap_or("unknown"),
                        Code::new("tool_off"),
                    ),
                    Refusal::Unknown => ("unknown", Code::new("unknown_tool")),
                };
                mcp_tools::record_call(
                    &self.state,
                    &user,
                    org_id,
                    layer,
                    tool,
                    outcome::DENIED,
                    Some(reason),
                )
                .await
                .map_err(internal)?;
                return Err(McpError::invalid_params("unknown tool", None));
            }
        };
        // Ids arrive as public ids: every check below, and the tool, works with uuids.
        if let Some(args) = request.arguments.as_mut()
            && let Err(e) = crate::public_id_layer::arguments_to_uuids(&self.state, args).await
        {
            let result = Ok(mcp_tools::result(Err(e)));
            let (call_outcome, reason) = mcp_tools::call_outcome(&result);
            mcp_tools::record_call(
                &self.state,
                &user,
                org_id,
                layer,
                def.name,
                call_outcome,
                reason,
            )
            .await
            .map_err(internal)?;
            return Ok(result?.into());
        }
        // An authorized app calls only the tools its levels allow. The step-up check answers before this; this keeps a
        // call it let through from going past the levels the person chose.
        // An approval set aside for this call (its org and id), given back if the call fails.
        let mut spent: Option<(uuid::Uuid, uuid::Uuid)> = None;
        if let Some(conn) = principal.connection() {
            let access = ls_mcp_server::access::hub_tool_access(def.name);
            let allowed = access.is_some_and(|(area, need)| conn.allows(area, need));
            // The workspace's limits hold whatever the person authorized (the production limit when the call
            // names a production environment, or makes one). They are checked first: a call above the limit gets the
            // refusal that names who can change it, not "authorize it again", which the step-up would not offer.
            // A change the workspace wants a person to approve (Enterprise): its area and whether it is in production.
            let mut approval: Option<(ls_mcp_server::access::Area, bool)> = None;
            if let Some((area, need)) = access {
                let production =
                    match production_of(&self.state, conn, def.name, request.arguments.as_ref())
                        .await
                    {
                        Ok(p) => p,
                        Err(e) => return Ok(mcp_tools::result(Err(e)).into()),
                    };
                let limits = match crate::hub_limits::for_org(&self.state, conn.org_id).await {
                    Ok(l) => l,
                    Err(e) => return Ok(mcp_tools::result(Err(e)).into()),
                };
                if !limits.allows(area, need, production) {
                    mcp_tools::record_call(
                        &self.state,
                        &user,
                        org_id,
                        layer,
                        def.name,
                        outcome::DENIED,
                        Some(Code::new("over_limit")),
                    )
                    .await
                    .map_err(internal)?;
                    return Ok(
                        mcp_tools::result(Err(crate::hub_limits::over_limit(production))).into(),
                    );
                }
                if limits.needs_approval(area, need, production) {
                    approval = Some((area, production));
                }
            }
            if !allowed {
                mcp_tools::record_call(
                    &self.state,
                    &user,
                    org_id,
                    layer,
                    def.name,
                    outcome::DENIED,
                    Some(Code::new("not_authorized")),
                )
                .await
                .map_err(internal)?;
                return Ok(mcp_tools::result(Err(ApiError::new(
                    crate::problem::Kind::Forbidden,
                    "this app is not authorized for that; authorize it again to add the access",
                )))
                .into());
            }
            // Held for a person: it runs only on an approval for this exact call (set aside here, used up once the call
            // works), otherwise the app is told it waits (or was denied) and the ledger records why.
            if let Some((area, production)) = approval {
                let conn_for = conn.clone();
                let tool = def.name;
                let args = request.arguments.clone();
                let held = self
                    .state
                    .db()
                    .with_org(conn.org_id, move |c| {
                        Box::pin(async move {
                            crate::hub_approvals::hold(
                                c,
                                &conn_for,
                                tool,
                                area,
                                production,
                                args.as_ref(),
                            )
                            .await
                        })
                    })
                    .await;
                let refusal = match held {
                    Ok(crate::hub_approvals::Held::Pass(id)) => {
                        spent = Some((conn.org_id, id));
                        None
                    }
                    Ok(h) => h.refusal(),
                    Err(e) => return Ok(mcp_tools::result(Err(e)).into()),
                };
                if let Some((error, reason)) = refusal {
                    mcp_tools::record_call(
                        &self.state,
                        &user,
                        org_id,
                        layer,
                        def.name,
                        outcome::DENIED,
                        Some(reason),
                    )
                    .await
                    .map_err(internal)?;
                    return Ok(mcp_tools::result(Err(error)).into());
                }
            }
        }
        let result = mcp_tools::call(&self.state, &principal, def.name, request.arguments).await;
        // Fail closed: a call that cannot be recorded is reported as failed.
        let (call_outcome, reason) = mcp_tools::call_outcome(&result);
        // An approved call that failed gives its approval back, so the person need not approve it again.
        if let Some((org, id)) = spent.filter(|_| call_outcome != outcome::OK) {
            self.state
                .db()
                .with_org(org, move |c| {
                    Box::pin(async move { crate::hub_approvals::refund(c, id).await })
                })
                .await
                .map_err(internal)?;
        }
        mcp_tools::record_call(
            &self.state,
            &user,
            org_id,
            layer,
            def.name,
            call_outcome,
            reason,
        )
        .await
        .map_err(internal)?;
        Ok(result?.into())
    }
}

pub(crate) fn unauthorized(endpoint: Option<&McpEndpoint>, token_presented: bool) -> Response {
    let mut response = ApiError::unauthenticated().into_response();
    let challenge = endpoint.map_or(HeaderValue::from_static("Bearer"), |e| {
        e.challenge(token_presented)
    });
    response
        .headers_mut()
        .insert(header::WWW_AUTHENTICATE, challenge);
    response
}

/// Whether a hub call acts in production (see `hub_limits::production_of`).
async fn production_of(
    state: &AppState,
    conn: &HubConnection,
    tool: &'static str,
    args: Option<&serde_json::Map<String, serde_json::Value>>,
) -> Result<bool, crate::problem::ApiError> {
    let args = args.cloned();
    state
        .db()
        .with_org(conn.org_id, move |c| {
            Box::pin(async move { crate::hub_limits::production_of(c, tool, args.as_ref()).await })
        })
        .await
}

async fn require_token(
    State((endpoint, state)): State<(Arc<McpEndpoint>, AppState)>,
    request: Request,
    next: Next,
) -> Response {
    let Some(value) = request.headers().get(header::AUTHORIZATION) else {
        return unauthorized(Some(&endpoint), false);
    };
    let token = bearer(value.as_bytes())
        .and_then(|t| std::str::from_utf8(t).ok())
        .map(str::to_owned);
    let Some(token) = token else {
        return unauthorized(Some(&endpoint), true);
    };
    let token = token.as_str();
    if token.starts_with(hub_connections::ACCESS_PREFIX) {
        // An app the person authorized. An unknown, expired or revoked token, or one whose connection ended, is the
        // same `401`: the app signs in again.
        return match hub_connections::by_access_token(&state, token).await {
            Ok(Some(conn)) => {
                let ip = crate::caller::address(&state, request.extensions(), request.headers());
                if let Err(e) =
                    crate::auth::network_gate(&state, conn.org_id, conn.user_id, ip).await
                {
                    return e.into_response();
                }
                let conn = Arc::new(conn);
                match crate::hub_step_up::check(&endpoint, &state, conn, request).await {
                    Ok(mut request) => {
                        let conn = request.extensions().get::<Arc<HubConnection>>().cloned();
                        if let Some(conn) = conn {
                            request
                                .extensions_mut()
                                .insert(McpPrincipal::Connection(conn));
                        }
                        next.run(request).await
                    }
                    Err(response) => response,
                }
            }
            _ => unauthorized(Some(&endpoint), true),
        };
    }
    // A person's own token from the identity provider gives an app everything the person can do, so it is refused
    // where apps authorize through Locksmith (the Authorize page).
    if state.agent_oauth().is_some() {
        return unauthorized(Some(&endpoint), true);
    }
    let mut request = request;
    match endpoint.auth.verify(token).await {
        Ok(identity) => {
            let principal = McpPrincipal::Person(identity);
            // A revoked client is refused like a bad token, on every request (task 4.2). If the
            // check cannot run, fail closed.
            match mcp_tools::client_revoked(&state, &principal).await {
                Ok(false) => {}
                Ok(true) | Err(_) => return unauthorized(Some(&endpoint), true),
            }
            // A user refused before a workspace is found is left to the tools, which refuse them with the reason. When
            // the lookup itself fails the address was not checked, so the request stops here.
            match mcp_tools::caller(&state, &principal).await {
                Ok((user, org)) => {
                    let ip =
                        crate::caller::address(&state, request.extensions(), request.headers());
                    if let Err(e) =
                        crate::auth::network_gate(&state, org.org_id, user.user_id, ip).await
                    {
                        return e.into_response();
                    }
                }
                Err(e) if e.kind.status().is_client_error() => {}
                Err(e) => return e.into_response(),
            }
            request.extensions_mut().insert(principal);
            next.run(request).await
        }
        Err(_) => unauthorized(Some(&endpoint), true),
    }
}

/// The `/mcp` service and the protected-resource metadata routes. Without a configured endpoint
/// `/mcp` answers `401` to everything (fail closed) and no metadata is served.
pub fn router(state: &AppState) -> Router<AppState> {
    let Some(endpoint) = state.mcp() else {
        return Router::new()
            .route(MCP_PATH, any(|| async { unauthorized(None, false) }))
            .route("/mcp/{*rest}", any(|| async { unauthorized(None, false) }));
    };
    let config = StreamableHttpServerConfig::default()
        .with_allowed_hosts(endpoint.allowed_hosts.clone())
        .with_legacy_session_mode(true);
    let hub_state = state.clone();
    let service = StreamableHttpService::new(
        move || Ok(HubMcp::new(hub_state.clone())),
        Arc::new(LocalSessionManager::default()),
        config,
    );
    let guarded =
        Router::new()
            .nest_service(MCP_PATH, service)
            .layer(middleware::from_fn_with_state(
                (endpoint.clone(), state.clone()),
                require_token,
            ));
    let meta = endpoint.clone();
    let meta_state = state.clone();
    let meta_handler = move || {
        let meta = meta.clone();
        let state = meta_state.clone();
        async move { (StatusCode::OK, Json(meta.metadata(&state))) }
    };
    let mut router = Router::new()
        .route(METADATA_PREFIX, get(meta_handler.clone()))
        .merge(guarded);
    if endpoint.metadata_path != METADATA_PREFIX {
        router = router.route(&endpoint.metadata_path, get(meta_handler));
    }
    router
}
