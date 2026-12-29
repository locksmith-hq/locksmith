//! M2 MCP gateway: upstream MCP servers served at `/mcp/upstream/{name}` (change m2-mcp-gateway).
//!
//! Task 2.2: the route and its gate. Each `[[mcp_upstream]]` binding gets its own rmcp
//! Streamable HTTP service (its own sessions), built once with the router. In front of it is the
//! same gate as `/mcp`: the agent token verified by the shared [`AgentAuth`](crate::auth::AgentAuth)
//! and the revoked-agent check ([`crate::mcp_endpoint::admit`]), the same `Host` allowlist (the
//! endpoint's list, enforced by rmcp), and rmcp logging capped process-wide by
//! [`crate::mcp_endpoint::cap_rmcp_logs`] (`rmcp=warn` covers the client modules too). Then, on
//! every request, the agent's grants are read (cached at most 10 s, the relay's cache) and an
//! unknown `name` and an upstream whose `secret_id` the agent holds no unexpired `relay` grant
//! for get the same `404`, built by one function, so neither can be told from the other. A grant
//! read that fails is a `502 grants_unavailable` for every name, checked before the name.
//!
//! The server handler advertises only the tools capability, so every other method is
//! method-not-found; `initialize` and `ping` are answered here.
//!
//! Task 2.3: the upstream hop ([`hop`]) is built: per request it checks egress, decrypts,
//! injects the credential and runs one rmcp client exchange (`initialize`, then `ping`,
//! `tools/list` or `tools/call`), refusing upstream sampling, elicitation and roots; task 2.4
//! redacts every upstream message inside it.
//!
//! Group 3 (design decisions 5-7): the handler holds an `Arc<dyn ToolPolicy>` (set in `main.rs`,
//! [`policy::StaticToolPolicy`]; without one every tool is hidden and every call refused) and a
//! per-upstream [`catalogue::Catalogue`] cached in a `TtlCell` (at most `MAX_CACHE_TTL`).
//! `tools/list` shows the catalogue minus `hide`; `tools/call` for a name outside the catalogue
//! or decided `hide` is one `unknown_tool` error, `deny` is `tool_denied`, `hold` is
//! `approval_required` (a final deny: this gateway has no approver, so a held call is refused at
//! once, never left waiting) and only `allow` reaches the upstream. A failed
//! catalogue fetch is a fixed hop error, never a stale list.

//! Group 4 (design decision 8): every `tools/call` is audited ([`audit`]): `mcp.upstream_call`
//! (`pending`) before forwarding an allowed call (refused `audit_unavailable` if it cannot be
//! appended) and `mcp.upstream_outcome` after; one `denied` `mcp.upstream_call` for every refusal.
//! Never arguments or results.
//!
//! Change mcp-gateway-access-model: an org's MCP server (an upstream with a `server_id`, from the
//! org document) is decided by its access rules in the control plane ([`rules::RulesToolPolicy`]):
//! it needs no relay grant unless `require_secret_grant`, an agent its rules do not let reach it
//! gets the unknown-name `404` (as does any failure to read them), `approve` is held, and the
//! deciding rule's id goes on every `mcp.upstream_call` event. A server with no credential is
//! called with no credential header.
//!
//! A server its users sign in to with OAuth ([`McpUpstream::oauth`]) is called with the account of the agent's user
//! ([`crate::mcp_accounts`]), and its catalogue is kept per account. Without a working account the agent sees one tool
//! of the gateway's own, [`CONNECT_TOOL`], which answers with the page where the user connects one.
//!
//! Spike 2.1: the rmcp client transport runs over the gateway's own pinned HTTP client
//! (`http_client.rs`: no redirects, no env proxy, pinned addresses); see the spike test.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{MethodRouter, any};
use ls_mcp_server::upstream::{
    Decisions, HeldAnswer, HeldQuery, ToolDecision, ToolPolicy, ToolQuery, args_preview,
};
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, GetSkillRequestParams,
    GetSkillResult, InitializeRequestParams, InitializeResult, ListResourcesResult,
    ListSkillsResult, ListToolsResult, PaginatedRequestParams, ReadResourceRequestParams,
    ServerCapabilities, ServerConfig, Skill,
};
use rmcp::service::RequestContext;
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use rmcp::{ErrorData as McpError, RoleServer, ServerHandler};
use time::OffsetDateTime;
use uuid::Uuid;

pub mod audit;
pub mod catalogue;
pub mod elicit;
pub mod hop;
pub mod list;
pub mod policy;
pub mod rules;
pub mod skills;

use crate::app::AppState;
use crate::auth::AgentIdentity;
use crate::config::{McpGate, McpUpstream};
use crate::grants::allows_mcp;
use crate::mcp_accounts::{Gap, SignIn};
use crate::mcp_endpoint::{admit, blocked, unauthorized};
use crate::relay::{Relay, error};
use crate::session;
use crate::ttl::{MAX_CACHE_TTL, TtlCell};

use crate::audit::{McpInputDetail, McpUpstreamPhase, McpUpstreamReason};
use audit::{CallAudit, UNKNOWN_TOOL};
use catalogue::Catalogue;
use policy::StaticToolPolicy;

/// The route the upstreams are served at.
pub const PATH: &str = "/mcp/upstream/{name}";

/// The one answer for an unknown upstream and for one the agent holds no grant for.
fn not_found(request_id: &str) -> Response {
    crate::relay::error_slug_only(StatusCode::NOT_FOUND, "not_found", request_id)
}

/// One configured upstream: its gate, whether its server's rules decide, and its MCP service.
struct Upstream {
    gate: McpGate,
    by_rules: bool,
    service: StreamableHttpService<UpstreamMcp, LocalSessionManager>,
}

/// The configured upstreams by name, and the policy that decides their tools.
#[derive(Default)]
struct Upstreams {
    by_name: HashMap<String, Upstream>,
    policy: Option<Arc<dyn ToolPolicy>>,
}

/// The secrets whose grant opens an upstream: what the agent's grants are read for.
fn gate_keys(relay: &Relay) -> Vec<crate::grants::KeyName> {
    crate::grants::key_names(
        relay
            .bindings()
            .mcp_upstreams
            .iter()
            .filter_map(|u| match u.gate() {
                McpGate::Grant(secret) => Some(secret),
                McpGate::Rules | McpGate::Closed => None,
            }),
    )
}

/// Whether the agent may connect to `upstream` at all: its gate (a relay grant, or none for a
/// server its rules decide) and, for an org's server, the rules' `reachable`. An evaluator that
/// cannot answer closes it (fail closed).
pub(crate) async fn admits(
    policy: Option<&dyn ToolPolicy>,
    grants: &[crate::grants::Grant],
    agent: AgentIdentity,
    upstream: &McpUpstream,
    now: OffsetDateTime,
) -> bool {
    let gated = match upstream.gate() {
        McpGate::Grant(secret) => allows_mcp(grants, secret, now),
        McpGate::Rules => true,
        McpGate::Closed => false,
    };
    if !gated || upstream.server_id.is_none() {
        return gated;
    }
    reaches(policy, agent, Some(&upstream.name)).await
}

impl Upstreams {
    fn new(
        relay: &Arc<Relay>,
        allowed_hosts: &[String],
        policy: &Arc<dyn ToolPolicy>,
        catalogue_ttl: Duration,
        stateless: bool,
        elicit: &Arc<elicit::Elicitation>,
    ) -> Self {
        let by_name = relay
            .bindings()
            .mcp_upstreams
            .iter()
            .map(|b| {
                let config = StreamableHttpServerConfig::default()
                    .with_allowed_hosts(allowed_hosts.to_vec())
                    // Stateless like `/mcp` when the host may send one client's requests to
                    // different instances (`LOCKSMITH_GATEWAY_MCP_STATELESS`).
                    .with_legacy_session_mode(!stateless)
                    .with_json_response(stateless);
                let handler = UpstreamMcp {
                    relay: relay.clone(),
                    upstream: Arc::new(b.clone()),
                    policy: policy.clone(),
                    catalogue: Arc::new(TtlCell::new(catalogue_ttl)),
                    by_account: Arc::default(),
                    elicit: elicit.clone(),
                };
                let service = StreamableHttpService::new(
                    move || Ok(handler.clone()),
                    Arc::new(LocalSessionManager::default()),
                    config,
                );
                let upstream = Upstream {
                    gate: b.gate(),
                    by_rules: b.server_id.is_some(),
                    service,
                };
                (b.name.clone(), upstream)
            })
            .collect();
        Self {
            by_name,
            policy: Some(policy.clone()),
        }
    }
}

/// The `/mcp/upstream/{name}` handler for every method. The upstreams come from the relay's
/// bindings and the `Host` allowlist from the `/mcp` endpoint; without an endpoint every request
/// is `401` (fail closed, as `/mcp`), and without a relay (no grants to read) every name is `404`.
pub fn route(state: &AppState) -> MethodRouter<AppState> {
    route_with(state, MAX_CACHE_TTL)
}

/// [`route`] with another catalogue TTL (clamped to `MAX_CACHE_TTL`): tests of the cache.
#[cfg(test)]
pub(crate) fn route_with_ttl_for_tests(state: &AppState, ttl: Duration) -> MethodRouter<AppState> {
    route_with(state, ttl)
}

fn route_with(state: &AppState, catalogue_ttl: Duration) -> MethodRouter<AppState> {
    // No policy configured: an empty static one, which fails closed for every upstream.
    let policy = state
        .tool_policy()
        .unwrap_or_else(|| Arc::new(StaticToolPolicy::default()));
    let upstreams = Arc::new(match (state.mcp(), state.relay()) {
        (Some(endpoint), Some(relay)) => Upstreams::new(
            &relay,
            endpoint.allowed_hosts(),
            &policy,
            catalogue_ttl,
            endpoint.stateless(),
            &state.elicitation(),
        ),
        _ => Upstreams::default(),
    });
    any(
        move |State(state): State<AppState>,
              name: Result<Path<String>, PathRejection>,
              request: Request| {
            let upstreams = upstreams.clone();
            async move {
                // A name that does not decode is unknown, answered after the token check.
                let name = name.ok().map(|Path(n)| n);
                serve(&state, &upstreams, name.as_deref(), request).await
            }
        },
    )
}

async fn serve(
    state: &AppState,
    upstreams: &Upstreams,
    name: Option<&str>,
    mut request: Request,
) -> Response {
    let Some(endpoint) = state.mcp() else {
        return unauthorized(false);
    };
    let relay = state.relay();
    let agent = match admit(&endpoint, relay.as_ref(), &mut request).await {
        Ok(agent) => agent,
        Err(refused) => return *refused,
    };
    let request_id = Uuid::new_v4().to_string();
    let Some(relay) = relay else {
        return not_found(&request_id);
    };
    // Grants first, on every upstream's secret whatever the name, so a failed read cannot tell a configured name apart.
    let grants = match relay
        .grants()
        .grants_on(agent.agent_id, gate_keys(&relay))
        .await
    {
        Ok(g) => g,
        Err(e) => {
            tracing::warn!(reason = e.as_str(), "agent grants could not be read");
            return error(StatusCode::BAD_GATEWAY, "grants_unavailable", &request_id);
        }
    };
    // The expiry is re-checked here because the set may come from the cache.
    let now = OffsetDateTime::now_utc();
    let upstream = name
        .and_then(|n| upstreams.by_name.get(n))
        .filter(|u| match u.gate {
            McpGate::Grant(secret) => allows_mcp(&grants, secret, now),
            McpGate::Rules => true,
            McpGate::Closed => false,
        });
    drop(grants);
    let Some(upstream) = upstream else {
        return not_found(&request_id);
    };
    // An org's server the agent does not reach (or whose rules cannot be read) answers like an
    // unknown name.
    if upstream.by_rules && !reaches(upstreams.policy.as_deref(), agent, name).await {
        return not_found(&request_id);
    }
    upstream.service.handle(request).await.map(Body::new)
}

/// The rules' `reachable` for the agent on `name`; `false` when they cannot answer.
async fn reaches(
    policy: Option<&dyn ToolPolicy>,
    agent: AgentIdentity,
    name: Option<&str>,
) -> bool {
    let (Some(policy), Some(name)) = (policy, name) else {
        return false;
    };
    let query = ToolQuery {
        org: agent.org_id.to_string(),
        agent: agent.agent_id.to_string(),
        upstream: name.to_owned(),
        catalogue: Vec::new(),
    };
    policy
        .decide_detailed(&query)
        .await
        .is_ok_and(|d| d.reachable)
}

/// A refused call. The message is the code and then its `detail`: many clients show the agent the message alone, and
/// a bare code does not say who decides or what to do next.
fn refusal(code: &'static str, data: serde_json::Value) -> McpError {
    let message = match data["detail"].as_str() {
        Some(detail) => format!("{code}: {detail}"),
        None => code.to_owned(),
    };
    McpError::invalid_request(message, Some(data))
}

/// A `hold` (`approve`) call: a final deny. The code stays `approval_required`; `data` says the
/// call was refused, not queued, because no approver is available to this gateway.
fn approval_unavailable() -> McpError {
    refusal(
        "approval_required",
        serde_json::json!({
            "denied": true,
            "reason": "approval_unavailable",
            "detail": "This tool call needs an approval and no approver is available, so it was denied.",
        }),
    )
}

/// A held call that waits for a person: refused now (an MCP client would give up long before a person answers), with
/// what to tell the person and the request to point them to.
fn approval_pending(request: Option<String>) -> McpError {
    refusal(
        "approval_required",
        serde_json::json!({
            "denied": true,
            "reason": "approval_pending",
            "detail": match &request {
                Some(id) => format!(
                    "This tool needs a person's approval, so the call was not run. Locksmith asked the people who can \
                     approve it (request {id}, in Smith MCP > Requests). Call the tool again with the same arguments \
                     once it is approved."
                ),
                None => "This tool needs a person's approval, so the call was not run. Locksmith asked the people \
                         who can approve it. Call the tool again with the same arguments once it is approved."
                    .to_owned(),
            },
            "request_id": request,
        }),
    )
}

/// A held call a person denied a short while ago.
fn approval_denied(request: Option<String>) -> McpError {
    refusal(
        "approval_required",
        serde_json::json!({
            "denied": true,
            "reason": "approval_denied",
            "detail": "A person denied this call, so it was not run. Do not try it again unless they ask you to; \
                       the request says why if they left a note.",
            "request_id": request,
        }),
    )
}

/// A held call nobody can approve for this agent, or one more than it may have waiting.
fn approval_refused(detail: &'static str) -> McpError {
    refusal(
        "approval_required",
        serde_json::json!({
            "denied": true,
            "reason": "approval_unavailable",
            "detail": detail,
        }),
    )
}

/// A `deny` call, with words the agent can pass on.
fn tool_denied() -> McpError {
    refusal(
        "tool_denied",
        serde_json::json!({
            "denied": true,
            "reason": "denied",
            "detail": "A Locksmith access rule denies this tool to this agent, so the call was not run. An owner, \
                       an admin or the server's stewards can change it in Smith MCP > Access rules.",
        }),
    )
}

/// SHA-256 of a call's arguments as JSON text, lowercase hex: how a person's approval of one call is matched to the
/// agent's next try.
fn args_sha256(args: Option<&serde_json::Map<String, serde_json::Value>>) -> String {
    use sha2::{Digest, Sha256};
    let text = match args {
        Some(a) => serde_json::to_vec(a).unwrap_or_default(),
        None => b"{}".to_vec(),
    };
    let digest: [u8; 32] = Sha256::digest(text).into();
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// The one error for a name outside the catalogue and for a `hide` tool.
fn unknown_tool() -> McpError {
    McpError::invalid_params("unknown_tool", None)
}

/// The catalogue each account of a server sees.
type ByAccount = HashMap<Uuid, Arc<TtlCell<Arc<Catalogue>>>>;

/// The MCP server an agent talks to at `/mcp/upstream/{name}`. Only the tools capability is
/// advertised, so prompts, resources, completions, logging and tasks are method-not-found.
#[derive(Clone)]
struct UpstreamMcp {
    relay: Arc<Relay>,
    upstream: Arc<McpUpstream>,
    /// Decides every catalogue tool; the handler never reads the binding's table itself.
    policy: Arc<dyn ToolPolicy>,
    /// The upstream's catalogue, shared by every session and agent of this upstream.
    catalogue: Arc<TtlCell<Arc<Catalogue>>>,
    /// The same for a server users sign in to: one for each account, since a vendor may offer them different tools.
    by_account: Arc<Mutex<ByAccount>>,
    /// Seals the state of a call between rounds and makes the gateway's own links ([`elicit`]).
    elicit: Arc<elicit::Elicitation>,
}

impl UpstreamMcp {
    fn deps<'a>(&'a self, sign_in: Option<&'a SignIn<'a>>) -> hop::HopDeps<'a> {
        hop::HopDeps {
            decryptor: self.relay.decryptor(),
            resolver: self.relay.resolver(),
            internal_hosts: self.relay.internal_hosts(),
            connect_timeout: self.relay.options().connect_timeout,
            sign_in,
        }
    }

    /// The account the agent uses at a server its users sign in to; `None` for every other server.
    async fn sign_in(&self, agent: AgentIdentity) -> Result<Option<SignIn<'_>>, Gap> {
        if !self.upstream.oauth {
            return Ok(None);
        }
        match (self.relay.mcp_accounts(), self.upstream.server_id) {
            (Some(accounts), Some(server)) => {
                accounts.sign_in(server, agent.agent_id).await.map(Some)
            }
            _ => Err(Gap::Unavailable),
        }
    }

    /// Where the agent's user connects an account to this server.
    fn accounts_link(&self) -> Option<String> {
        let server = self.upstream.server_id?;
        self.elicit
            .console_link(&format!("access/mcp-servers/{server}/accounts"))
    }

    /// Why the agent has no account here, in words it can pass on.
    fn gap_detail(&self, gap: Gap) -> String {
        let link = self.accounts_link();
        let at = match &link {
            Some(l) => format!("open {l}"),
            None => "open this server in Locksmith, under Smith MCP".to_owned(),
        };
        match gap {
            Gap::NotConnected => format!(
                "Your user has not connected an account to this MCP server. Ask them to {at} and sign in, then list \
                 the tools again."
            ),
            Gap::NeedsSignIn => format!(
                "Your user's sign-in to this MCP server ended. Ask them to {at} and sign in again, then list the \
                 tools again."
            ),
            Gap::NoUser => "Users sign in to this MCP server with their own accounts, and this agent belongs to no \
                            user, so it cannot use it."
                .to_owned(),
            Gap::Unavailable => {
                "Locksmith could not use your user's sign-in to this MCP server right now. Try again in a minute."
                    .to_owned()
            }
        }
    }

    fn gap_error(&self, gap: Gap) -> McpError {
        let slug = match gap {
            Gap::NotConnected => "account_not_connected",
            Gap::NeedsSignIn => hop::HopError::SignInNeeded.slug(),
            Gap::NoUser => "agent_has_no_user",
            Gap::Unavailable => hop::HopError::SignInUnavailable.slug(),
        };
        McpError::invalid_request(
            slug,
            Some(serde_json::json!({
                "reason": slug,
                "detail": self.gap_detail(gap),
                "link": self.accounts_link(),
            })),
        )
    }

    /// A hop failure as the agent sees it: a fixed slug, nothing from the upstream. A refused credential says whose
    /// sign-in it is, so the agent does not ask its person to sign it in again for nothing.
    fn hop_error(&self, e: hop::HopError) -> McpError {
        match e {
            hop::HopError::SignInNeeded => self.gap_error(Gap::NeedsSignIn),
            hop::HopError::SignInUnavailable => self.gap_error(Gap::Unavailable),
            hop::HopError::Forbidden if self.upstream.oauth => McpError::internal_error(
                e.slug(),
                Some(serde_json::json!({
                    "reason": e.slug(),
                    "detail": "The MCP server does not let your user's account in. Your user may need another \
                               account there, or more access from its administrator.",
                })),
            ),
            hop::HopError::Unauthorized
            | hop::HopError::Forbidden
            | hop::HopError::OauthRequired => McpError::internal_error(
                e.slug(),
                Some(serde_json::json!({
                    "reason": e.slug(),
                    "detail": "The MCP server refused the credential Locksmith holds for it: the server's own \
                               sign-in probably expired or was revoked at its vendor. Your agent's sign-in is fine. \
                               The workspace's owners and admins are told when it keeps \
                               happening, and can renew it in the server's settings.",
                })),
            ),
            e => McpError::internal_error(e.slug(), None),
        }
    }

    /// The agent the gate verified for this request (fail closed if it is missing).
    fn agent(context: &RequestContext<RoleServer>) -> Result<AgentIdentity, McpError> {
        context
            .extensions
            .get::<axum::http::request::Parts>()
            .and_then(|p| p.extensions.get::<AgentIdentity>())
            .copied()
            .ok_or_else(|| McpError::invalid_request("unauthenticated", None))
    }

    /// The current catalogue: cached for at most `MAX_CACHE_TTL`; an error is never cached. A server that cannot be
    /// reached is told to the policy ([`Self::link`]).
    async fn catalogue(
        &self,
        agent: AgentIdentity,
        sign_in: Option<&SignIn<'_>>,
    ) -> Result<Arc<Catalogue>, hop::HopError> {
        let fetched = self
            .catalogue_cell(sign_in.and_then(SignIn::account_id))
            .get_or_fetch(|| async {
                catalogue::fetch(&self.deps(sign_in), &self.upstream, agent)
                    .await
                    .map(Arc::new)
            })
            .await;
        match fetched {
            Ok(c) => Ok(c),
            Err(e) => {
                self.link_failed(agent, e).await;
                Err(e)
            }
        }
    }

    fn catalogue_cell(&self, account: Option<Uuid>) -> Arc<TtlCell<Arc<Catalogue>>> {
        let Some(account) = account else {
            return self.catalogue.clone();
        };
        let mut cells = self.by_account.lock().unwrap_or_else(|e| e.into_inner());
        if cells.len() >= MAX_ACCOUNT_CATALOGUES {
            cells.retain(|_, c| c.get().is_some());
        }
        if cells.len() >= MAX_ACCOUNT_CATALOGUES && !cells.contains_key(&account) {
            return Arc::new(TtlCell::new(Duration::ZERO));
        }
        cells
            .entry(account)
            .or_insert_with(|| Arc::new(TtlCell::new(self.catalogue.ttl())))
            .clone()
    }

    /// [`Self::link`] for a failure that says something about the server. One account the vendor turns down does not:
    /// the others still work.
    async fn link_failed(&self, agent: AgentIdentity, e: hop::HopError) {
        let one_account = self.upstream.oauth
            && matches!(
                e,
                hop::HopError::Unauthorized
                    | hop::HopError::Forbidden
                    | hop::HopError::OauthRequired
            );
        if let Some(reason) = link_failure(e).filter(|_| !one_account) {
            self.link(agent, Some(reason)).await;
        }
    }

    /// Tells the policy how the agent's exchange with this upstream went: `Some(reason)` when the server could not be
    /// reached ([`link_failure`]), `None` when a call worked. The policy counts them: one failure alerts nobody, and
    /// for an org's server the control plane disconnects it and alerts its owners and admins only when calls keep
    /// failing ([`rules`]).
    async fn link(&self, agent: AgentIdentity, failure: Option<&'static str>) {
        self.policy
            .link_outcome(
                &agent.org_id.to_string(),
                &agent.agent_id.to_string(),
                &self.upstream.name,
                failure,
            )
            .await;
    }

    /// The policy's decision for every catalogue tool; a tool it does not name is hidden. An
    /// evaluator error is `None` (the caller hides everything and refuses the call). An
    /// unreachable upstream decides nothing (every tool hidden).
    async fn decisions(&self, agent: AgentIdentity, catalogue: &Catalogue) -> Option<Decisions> {
        let query = ToolQuery {
            org: agent.org_id.to_string(),
            agent: agent.agent_id.to_string(),
            upstream: self.upstream.name.clone(),
            catalogue: catalogue.entries(),
        };
        match self.policy.decide_detailed(&query).await {
            Ok(mut d) => {
                if !d.reachable {
                    d.tools.clear();
                }
                Some(d)
            }
            Err(e) => {
                tracing::warn!(upstream = %self.upstream.name, reason = e.code, "tool policy unavailable");
                None
            }
        }
    }
}

impl UpstreamMcp {
    /// The skills this agent may use: the upstream's list, screened ([`skills::screen`]), each decided by the
    /// server's rules as `skill.<name>`. Only `allow` keeps a skill: a skill is read, never held for approval.
    /// Fetched for each request: skills change rarely and an agent lists them once per session.
    async fn allowed_skills(
        &self,
        agent: AgentIdentity,
        sign_in: Option<&SignIn<'_>>,
    ) -> Result<(Vec<Skill>, Decisions), McpError> {
        let listed = match hop::list_skills(&self.deps(sign_in), &self.upstream, agent).await {
            Ok(l) => l,
            Err(e) => {
                self.link_failed(agent, e).await;
                return Err(self.hop_error(e));
            }
        };
        let screened = skills::screen(listed, self.upstream.user_input.dynamic_skills);
        let empty = Decisions {
            reachable: false,
            tools: Default::default(),
        };
        if screened.is_empty() {
            return Ok((Vec::new(), empty));
        }
        let query = ToolQuery {
            org: agent.org_id.to_string(),
            agent: agent.agent_id.to_string(),
            upstream: self.upstream.name.clone(),
            catalogue: skills::entries(&screened),
        };
        let decisions = match self.policy.decide_detailed(&query).await {
            Ok(d) if d.reachable => d,
            Ok(_) => return Ok((Vec::new(), empty)),
            Err(e) => {
                tracing::warn!(upstream = %self.upstream.name, reason = e.code, "skill policy unavailable");
                return Ok((Vec::new(), empty));
            }
        };
        let allowed = screened
            .into_iter()
            .filter(|s| {
                decisions
                    .tools
                    .get(&skills::entry_name(s))
                    .is_some_and(|v| v.decision == ToolDecision::Allow)
            })
            .collect();
        Ok((allowed, decisions))
    }

    /// The refusal of a skill an agent may not use, as the audit records it: hidden, denied, or not listed at all.
    fn skill_refusal(decisions: &Decisions, name: &str) -> McpUpstreamReason {
        match decisions.tools.get(name).map(|v| v.decision) {
            Some(ToolDecision::Deny) => McpUpstreamReason::Deny,
            Some(_) => McpUpstreamReason::Hide,
            None => McpUpstreamReason::UnknownTool,
        }
    }
}

/// The gateway's own tool at a server the agent's user has no working account at.
pub const CONNECT_TOOL: &str = "connect_account";
/// Most accounts one server's catalogues are remembered for; more are read each time.
const MAX_ACCOUNT_CATALOGUES: usize = 256;

/// What an agent sees at a server its user has to sign in to first.
fn connect_tools() -> ListToolsResult {
    let mut schema = serde_json::Map::new();
    schema.insert("type".to_owned(), "object".into());
    schema.insert("properties".to_owned(), serde_json::json!({}));
    let tool = rmcp::model::Tool::new(
        CONNECT_TOOL,
        "This MCP server's tools need the user's account, and none is connected or its sign-in ended. Call this to \
         get the page where the user signs in, and give them the link. List the tools again once they have.",
        Arc::new(schema),
    );
    ListToolsResult {
        tools: vec![tool],
        ..ListToolsResult::default()
    }
}

/// A skill or file the agent cannot have, as it sees it: the same answer whether it is hidden, denied or missing.
fn unknown_skill() -> McpError {
    McpError::invalid_params("skill_unknown", None)
}

impl ServerHandler for UpstreamMcp {
    fn get_info(&self) -> ServerConfig {
        // Resources only for skills' files: `resources/list` stays empty, so no other upstream resource is exposed.
        ServerConfig::new(
            ServerCapabilities::builder()
                .enable_tools()
                .enable_resources()
                .enable_skills()
                .build(),
        )
        .with_server_info(rmcp::model::Implementation::new(
            "locksmith-smith-mcp",
            env!("CARGO_PKG_VERSION"),
        ))
        .with_instructions(
            "Locksmith gateway proxy for an upstream MCP server. The upstream credential stays in the gateway.",
        )
    }

    async fn initialize(
        &self,
        request: InitializeRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<InitializeResult, McpError> {
        Self::agent(&context)?;
        context.peer.set_peer_info(request.clone());
        self.negotiate_initialize(&request)
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let agent = Self::agent(&context)?;
        // A blocked agent stays connected but reaches nothing upstream, not even the tool list.
        if blocked(&context).is_some() {
            return Ok(ListToolsResult::default());
        }
        let sign_in = match self.sign_in(agent).await {
            Ok(s) => s,
            Err(Gap::NotConnected | Gap::NeedsSignIn) => return Ok(connect_tools()),
            // Nothing its user could do about it.
            Err(Gap::NoUser) => return Ok(ListToolsResult::default()),
            Err(gap) => return Err(self.gap_error(gap)),
        };
        let catalogue = match self.catalogue(agent, sign_in.as_ref()).await {
            Ok(c) => c,
            Err(hop::HopError::SignInNeeded) => return Ok(connect_tools()),
            Err(e) => return Err(self.hop_error(e)),
        };
        // The upstream's own paging is folded into the catalogue; the agent gets one page.
        let Some(decisions) = self.decisions(agent, &catalogue).await else {
            return Ok(ListToolsResult::default());
        };
        let tools = catalogue
            .tools()
            .iter()
            .filter(|t| {
                decisions
                    .tools
                    .get(t.name.as_ref())
                    .is_some_and(|v| v.decision != ToolDecision::Hide)
            })
            .cloned()
            .collect();
        Ok(ListToolsResult {
            tools,
            ..ListToolsResult::default()
        })
    }

    async fn list_skills(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListSkillsResult, McpError> {
        let agent = Self::agent(&context)?;
        if blocked(&context).is_some() {
            return Ok(ListSkillsResult::default());
        }
        let sign_in = match self.sign_in(agent).await {
            Ok(s) => s,
            // The one tool listed says what to do.
            Err(Gap::Unavailable) => return Err(self.gap_error(Gap::Unavailable)),
            Err(_) => return Ok(ListSkillsResult::default()),
        };
        let (skills, _) = self.allowed_skills(agent, sign_in.as_ref()).await?;
        Ok(ListSkillsResult {
            skills,
            ..ListSkillsResult::default()
        })
    }

    async fn get_skill(
        &self,
        request: GetSkillRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<GetSkillResult, McpError> {
        let agent = Self::agent(&context)?;
        if blocked(&context).is_some() {
            return Err(unknown_skill());
        }
        let audit = CallAudit::new(&self.relay, agent, &self.upstream.name);
        let sign_in = self.sign_in(agent).await.map_err(|g| self.gap_error(g))?;
        let (allowed, decisions) = self.allowed_skills(agent, sign_in.as_ref()).await?;
        let name = rmcp::model::skill_name_from_uri(&request.uri)
            .map(|n| format!("{}{n}", skills::PREFIX))
            .unwrap_or_else(|| "unknown".to_owned());
        let Some(skill) = allowed.into_iter().find(|s| s.uri == request.uri) else {
            audit
                .skill(
                    McpUpstreamPhase::SkillLoad,
                    &name,
                    Some(Self::skill_refusal(&decisions, &name)),
                )
                .await;
            return Err(unknown_skill());
        };
        audit.skill(McpUpstreamPhase::SkillLoad, &name, None).await;
        // Each agent's rules decide what it sees, so a client keeps the answer for this user only.
        Ok(GetSkillResult::new(skill).with_cache_scope(rmcp::model::CacheScope::Private))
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
    ) -> Result<rmcp::model::ReadResourceResponse, McpError> {
        let agent = Self::agent(&context)?;
        if blocked(&context).is_some() {
            return Err(unknown_skill());
        }
        let audit = CallAudit::new(&self.relay, agent, &self.upstream.name);
        let sign_in = self.sign_in(agent).await.map_err(|g| self.gap_error(g))?;
        let (allowed, decisions) = self.allowed_skills(agent, sign_in.as_ref()).await?;
        let name = rmcp::model::skill_name_from_uri(&request.uri)
            .map(|n| format!("{}{n}", skills::PREFIX))
            .unwrap_or_else(|| "unknown".to_owned());
        let Some((skill, expected)) = skills::file(&allowed, &request.uri) else {
            let reason = match decisions.tools.get(&name) {
                Some(v) if v.decision == ToolDecision::Allow => {
                    McpUpstreamReason::Skill(skills::SkillError::Unknown)
                }
                _ => Self::skill_refusal(&decisions, &name),
            };
            audit
                .skill(McpUpstreamPhase::SkillFileRead, &name, Some(reason))
                .await;
            return Err(unknown_skill());
        };
        // A file is in its skill's own folder, so the skill that serves it names it in the audit log.
        let name = skills::entry_name(skill);
        let answer = match hop::read_skill_file(
            &self.deps(sign_in.as_ref()),
            &self.upstream,
            agent,
            &request.uri,
        )
        .await
        {
            Ok(a) => a,
            Err(e) => {
                audit
                    .skill(
                        McpUpstreamPhase::SkillFileRead,
                        &name,
                        Some(McpUpstreamReason::Hop(e)),
                    )
                    .await;
                self.link_failed(agent, e).await;
                return Err(self.hop_error(e));
            }
        };
        if let Err(e) = skills::check(&answer, &request.uri, expected) {
            audit
                .skill(
                    McpUpstreamPhase::SkillFileRead,
                    &name,
                    Some(McpUpstreamReason::Skill(e)),
                )
                .await;
            return Err(McpError::invalid_params(e.slug(), None));
        }
        audit
            .skill(McpUpstreamPhase::SkillFileRead, &name, None)
            .await;
        Ok(answer.into())
    }

    async fn call_tool(
        &self,
        mut request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let agent = session::of_call(Self::agent(&context)?, &context.meta);
        if request.name == session::HOOK_TOOL {
            return Ok(session::hook_said(&self.relay, &agent, &request)
                .await
                .into());
        }
        self.relay.auth().touch(&agent, "mcp", "agent");
        if let Some(block) = blocked(&context) {
            return Ok(crate::mcp_tools::blocked_result(block).into());
        }
        let audit = CallAudit::new(&self.relay, agent, &self.upstream.name);
        // What the agent's client can show its user: nothing for a client before 2026-07-28 (an `input_required`
        // cannot reach it), else what it declared on this request.
        let client = client_modes(&context);
        let args = args_sha256(request.arguments.as_ref());
        // A retry with answers: the state must be ours, for this agent, server, tool and arguments.
        let state = match request.request_state.take() {
            None => None,
            Some(text) => {
                let (org, agent_id) = (agent.org_id.to_string(), agent.agent_id.to_string());
                let binding = elicit::Binding {
                    org: &org,
                    agent: &agent_id,
                    upstream: &self.upstream.name,
                    tool: &request.name,
                    args: &args,
                };
                match self
                    .elicit
                    .sealer
                    .open(&text, binding, OffsetDateTime::now_utc())
                {
                    Ok(s) => Some(s),
                    Err(e) => {
                        let tool = if ls_mcp_server::upstream::valid_tool_name(&request.name) {
                            request.name.to_string()
                        } else {
                            UNKNOWN_TOOL.to_owned()
                        };
                        audit
                            .input(
                                McpUpstreamPhase::InputAnswered,
                                &tool,
                                McpInputDetail::default(),
                                Some(e),
                            )
                            .await;
                        return Err(input_error(e));
                    }
                }
            }
        };
        let answers = request.input_responses.take();
        let sign_in = match self.sign_in(agent).await {
            Ok(s) => s,
            Err(gap) => {
                return self
                    .no_account(
                        agent,
                        &audit,
                        &request.name,
                        &args,
                        client,
                        state.as_ref(),
                        gap,
                    )
                    .await;
            }
        };
        let catalogue = match self.catalogue(agent, sign_in.as_ref()).await {
            Ok(c) => c,
            Err(hop::HopError::SignInNeeded) => {
                let gap = Gap::NeedsSignIn;
                return self
                    .no_account(
                        agent,
                        &audit,
                        &request.name,
                        &args,
                        client,
                        state.as_ref(),
                        gap,
                    )
                    .await;
            }
            Err(e) => {
                audit
                    .refused(
                        UNKNOWN_TOOL,
                        ToolDecision::Hide,
                        McpUpstreamReason::CatalogueUnavailable,
                    )
                    .await;
                return Err(self.hop_error(e));
            }
        };
        if !catalogue.contains(&request.name) {
            // The agent's text is never recorded: a name outside the catalogue is `unknown`.
            audit
                .refused(
                    UNKNOWN_TOOL,
                    ToolDecision::Hide,
                    McpUpstreamReason::UnknownTool,
                )
                .await;
            return Err(unknown_tool());
        }
        // In the catalogue, so it passed the tool-name rule.
        let tool = request.name.to_string();
        // The answers are checked against the questions before anything else is decided.
        if let Some(state) = &state {
            let detail = McpInputDetail {
                round: state.round,
                ..McpInputDetail::default()
            };
            let checked = elicit::check_answers(answers.as_ref(), &state.asked, |_| false);
            match checked {
                Ok(summary) => {
                    let detail = McpInputDetail {
                        action: Some(summary.action()),
                        ..detail
                    };
                    audit
                        .input(McpUpstreamPhase::InputAnswered, &tool, detail, None)
                        .await;
                }
                Err(e) => {
                    audit
                        .input(McpUpstreamPhase::InputAnswered, &tool, detail, Some(e))
                        .await;
                    return Err(input_error(e));
                }
            }
        }
        // The rules run again on every round: an admin may have changed them since the last one.
        let Some(decisions) = self.decisions(agent, &catalogue).await else {
            audit
                .refused(
                    &tool,
                    ToolDecision::Hide,
                    McpUpstreamReason::PolicyUnavailable,
                )
                .await;
            return Err(McpError::internal_error("policy_unavailable", None));
        };
        let verdict = decisions.tools.get(request.name.as_ref());
        let rule = verdict.and_then(|v| v.rule_id.clone());
        // The rule that decided the call goes on every event of it (an id, else nothing).
        let audit = audit.with_rule(rule.as_deref().and_then(|id| id.parse::<Uuid>().ok()));
        // Every round asks again: a sealed state is never proof of an approval, since it could be sent back while
        // it lasts. A tool approved for a while passes each round; an approval of one call is spent by the first.
        match verdict.map(|v| v.decision) {
            Some(ToolDecision::Allow) => {}
            Some(ToolDecision::Deny) => {
                audit
                    .refused(&tool, ToolDecision::Deny, McpUpstreamReason::Deny)
                    .await;
                return Err(tool_denied());
            }
            Some(ToolDecision::Hold) => {
                // Refused now unless a person already approved it: the call is never parked waiting.
                let query = HeldQuery {
                    org: agent.org_id.to_string(),
                    agent: agent.agent_id.to_string(),
                    upstream: self.upstream.name.clone(),
                    tool: tool.clone(),
                    args_sha256: args.clone(),
                    args_preview: args_preview(request.arguments.as_ref()),
                };
                let refusal = match self.policy.held_call(&query).await {
                    Ok(HeldAnswer::Pass) => None,
                    Ok(HeldAnswer::Waiting(id)) => {
                        // A client that opens links gets one to the request, once: coming back while it still
                        // waits gets the plain answer, not the same link again.
                        let asked_already = state.as_ref().is_some_and(|s| {
                            matches!(s.own, Some(elicit::OwnAsk::Approval { .. }))
                        });
                        if !asked_already
                            && let Some(link) =
                                self.approval_link(agent, &tool, &args, client, id.as_deref())
                        {
                            audit
                                .refused(&tool, ToolDecision::Hold, McpUpstreamReason::Hold)
                                .await;
                            return Ok(CallToolResponse::InputRequired(link));
                        }
                        Some(approval_pending(id))
                    }
                    Ok(HeldAnswer::Denied(id)) => Some(approval_denied(id)),
                    Ok(HeldAnswer::NoApprover) => Some(approval_refused(
                        "This tool needs a person's approval, and this agent has no person to ask for it (no one \
                         signed it in), so the call was not run. An owner or admin can change the tool's rule.",
                    )),
                    Ok(HeldAnswer::Busy) => Some(approval_refused(
                        "This tool needs a person's approval, and this agent already has too many calls waiting \
                         for one, so the call was not run. Try again once some are decided.",
                    )),
                    Ok(HeldAnswer::Hidden) => {
                        audit
                            .refused(&tool, ToolDecision::Hide, McpUpstreamReason::Hide)
                            .await;
                        return Err(unknown_tool());
                    }
                    // Fail closed: no answer is no approval.
                    Err(_) => Some(approval_unavailable()),
                };
                if let Some(refusal) = refusal {
                    audit
                        .refused(&tool, ToolDecision::Hold, McpUpstreamReason::Hold)
                        .await;
                    return Err(refusal);
                }
            }
            Some(ToolDecision::Hide) | None => {
                audit
                    .refused(&tool, ToolDecision::Hide, McpUpstreamReason::Hide)
                    .await;
                return Err(unknown_tool());
            }
        }
        // A hold that stops the relay (a reached quota) refuses before the key is used, on every round.
        self.relay
            .auth()
            .check_relay()
            .await
            .map_err(|e| McpError::invalid_request(e.as_str(), None))?;
        // The upstream's own round: its state and the user's answers go back unchanged. The gateway's own question
        // (a link) is not the upstream's: the call starts over.
        let (round, asked_total) = match &state {
            Some(s) if s.own.is_none() => {
                request.request_state = s.upstream_state.clone();
                request.input_responses = answers;
                (s.round + 1, s.asked_total)
            }
            _ => (1, 0),
        };
        let modes = if round > elicit::MAX_ROUNDS {
            elicit::Modes::default()
        } else {
            client.narrowed(&self.upstream.user_input)
        };
        // The pending event first: without it nothing is forwarded.
        let attempt = audit.begin(&tool).await?;
        let result = hop::call_tool(
            &self.deps(sign_in.as_ref()),
            &self.upstream,
            agent,
            request,
            modes,
        )
        .await;
        audit
            .finish(&tool, attempt, result.as_ref().map(|_| ()).map_err(|e| *e))
            .await;
        match &result {
            Ok(_) => self.link(agent, None).await,
            Err(e) => self.link_failed(agent, *e).await,
        }
        let outcome = match result {
            Ok(o) => o,
            Err(hop::HopError::SecretUnavailable) => {
                let asked_already = state
                    .as_ref()
                    .is_some_and(|s| matches!(s.own, Some(elicit::OwnAsk::Credential)));
                if !asked_already
                    && let Some(link) = self.credential_link(agent, &tool, &args, client)
                {
                    return Ok(CallToolResponse::InputRequired(link));
                }
                return Err(self.hop_error(hop::HopError::SecretUnavailable));
            }
            Err(e) => return Err(self.hop_error(e)),
        };
        let questions = match outcome {
            hop::CallOutcome::Complete(r) => return Ok(CallToolResponse::Complete(r)),
            hop::CallOutcome::InputRequired(q) => q,
        };
        // Questions for the user: screened, then relayed with the gateway's sealed state.
        let screened = elicit::screen(&questions, modes, &self.upstream.user_input, asked_total);
        let (asked, summary) = match screened {
            Ok(s) => s,
            Err(e) => {
                let detail = McpInputDetail {
                    round,
                    ..McpInputDetail::default()
                };
                audit
                    .input(McpUpstreamPhase::InputRequired, &tool, detail, Some(e))
                    .await;
                return Err(input_error(e));
            }
        };
        let detail = McpInputDetail {
            round,
            forms: summary.forms,
            links: summary.links,
            fields: summary.fields,
            link_host: summary.link_hosts.first().cloned(),
            action: None,
        };
        let next = elicit::State {
            org: agent.org_id.to_string(),
            agent: agent.agent_id.to_string(),
            upstream: self.upstream.name.clone(),
            tool: tool.clone(),
            args,
            rule,
            round,
            asked_total: asked_total + asked.len() as u32,
            asked,
            upstream_state: questions.request_state.clone(),
            own: None,
            expires: elicit::expiry(OffsetDateTime::now_utc()),
        };
        let relayed = self
            .elicit
            .sealer
            .seal(&next)
            .ok_or(elicit::ElicitError::TooLarge)
            .and_then(|sealed| elicit::rewrap(questions, sealed));
        match relayed {
            Ok(r) => {
                audit
                    .input(McpUpstreamPhase::InputRequired, &tool, detail, None)
                    .await;
                Ok(CallToolResponse::InputRequired(r))
            }
            Err(e) => {
                audit
                    .input(McpUpstreamPhase::InputRequired, &tool, detail, Some(e))
                    .await;
                Err(input_error(e))
            }
        }
    }
}

impl UpstreamMcp {
    /// The gateway's own question for a call that waits for an approval: a link to the request, when the client
    /// opens links and the console's address is known.
    fn approval_link(
        &self,
        agent: AgentIdentity,
        tool: &str,
        args: &str,
        client: elicit::Modes,
        request: Option<&str>,
    ) -> Option<rmcp::model::InputRequiredResult> {
        let request = request?;
        if !client.url {
            return None;
        }
        let link = self
            .elicit
            .console_link(&format!("access/mcp-requests/{request}"))?;
        let state = self.own_state(
            agent,
            tool,
            args,
            elicit::OwnAsk::Approval {
                request: request.to_owned(),
            },
        )?;
        elicit::own_link(
            "This tool call needs a person's approval. Open the request to see it, then call the tool again once \
             it is approved.",
            &link,
            state,
        )
    }

    /// The answer to a call of an agent whose user has no working account at the server: [`CONNECT_TOOL`] gives the
    /// page to sign in on; any other tool is refused, with a link the client can open when it opens links.
    #[expect(clippy::too_many_arguments, reason = "one call's own parts")]
    async fn no_account(
        &self,
        agent: AgentIdentity,
        audit: &CallAudit<'_>,
        tool: &str,
        args: &str,
        client: elicit::Modes,
        state: Option<&elicit::State>,
        gap: Gap,
    ) -> Result<CallToolResponse, McpError> {
        let may_connect = matches!(gap, Gap::NotConnected | Gap::NeedsSignIn);
        // A tool of the gateway's own: nothing was asked of the server, so nothing goes in the audit log.
        if tool == CONNECT_TOOL && may_connect {
            return Ok(CallToolResponse::Complete(CallToolResult::success(vec![
                ContentBlock::text(self.gap_detail(gap)),
            ])));
        }
        audit
            .refused(
                UNKNOWN_TOOL,
                ToolDecision::Hide,
                McpUpstreamReason::Hop(match gap {
                    Gap::Unavailable => hop::HopError::SignInUnavailable,
                    _ => hop::HopError::SignInNeeded,
                }),
            )
            .await;
        let asked_already = state.is_some_and(|s| matches!(s.own, Some(elicit::OwnAsk::Account)));
        if may_connect
            && client.url
            && !asked_already
            && ls_mcp_server::upstream::valid_tool_name(tool)
            && let Some(link) = self.accounts_link()
            && let Some(state) = self.own_state(agent, tool, args, elicit::OwnAsk::Account)
            && let Some(ask) = elicit::own_link(
                "This MCP server needs your own account. Sign in on its page in Locksmith, then call the tool again.",
                &link,
                state,
            )
        {
            return Ok(CallToolResponse::InputRequired(ask));
        }
        Err(self.gap_error(gap))
    }

    /// The gateway's own question for a server whose credential is missing: a link to the server's settings, where
    /// an admin adds it. The key goes from the browser to Locksmith, never through the agent.
    fn credential_link(
        &self,
        agent: AgentIdentity,
        tool: &str,
        args: &str,
        client: elicit::Modes,
    ) -> Option<rmcp::model::InputRequiredResult> {
        let server = self.upstream.server_id?;
        if !client.url {
            return None;
        }
        let link = self
            .elicit
            .console_link(&format!("access/mcp-servers/{server}/settings"))?;
        let state = self.own_state(agent, tool, args, elicit::OwnAsk::Credential)?;
        elicit::own_link(
            "Locksmith has no working credential for this MCP server. An admin can add it on the server's \
             settings; then call the tool again.",
            &link,
            state,
        )
    }

    fn own_state(
        &self,
        agent: AgentIdentity,
        tool: &str,
        args: &str,
        own: elicit::OwnAsk,
    ) -> Option<String> {
        self.elicit.sealer.seal(&elicit::State {
            org: agent.org_id.to_string(),
            agent: agent.agent_id.to_string(),
            upstream: self.upstream.name.clone(),
            tool: tool.to_owned(),
            args: args.to_owned(),
            rule: None,
            round: 1,
            asked_total: 1,
            asked: std::collections::BTreeMap::from([(
                "locksmith".to_owned(),
                elicit::Asked::Link,
            )]),
            upstream_state: None,
            own: Some(own),
            expires: elicit::expiry(OffsetDateTime::now_utc()),
        })
    }
}

/// What the agent's client can show its user on this request: only a client on MCP 2026-07-28 or later can take an
/// `input_required` answer.
fn client_modes(context: &RequestContext<RoleServer>) -> elicit::Modes {
    let modern = context
        .protocol_version()
        .is_some_and(|v| v >= rmcp::model::ProtocolVersion::V_2026_07_28);
    if !modern {
        return elicit::Modes::default();
    }
    elicit::Modes::of_client(context.client_capabilities().as_ref())
}

/// An elicitation refusal as the agent sees it: the fixed slug and words it can pass on.
fn input_error(e: elicit::ElicitError) -> McpError {
    McpError::invalid_request(
        e.slug(),
        Some(serde_json::json!({ "reason": e.slug(), "detail": e.detail() })),
    )
}

/// The slug the control plane takes for a hop error that says the server cannot be used, else `None`: the
/// connection failed or timed out, the server answered HTTP 499 or above, or it refused the credential Locksmith holds
/// for it (its own sign-in ended at its vendor). A tool's own error, a blocked address, a missing or unusable secret, a
/// redaction and the gateway's own faults do not count: the server answered, or the fault is not the server's.
pub(crate) fn link_failure(e: hop::HopError) -> Option<&'static str> {
    use hop::HopError;
    match e {
        HopError::Unreachable | HopError::Timeout | HopError::Unavailable => Some(e.slug()),
        // The server refused the credential Locksmith holds for it: its own sign-in ended at its vendor. Counted the
        // same way, so owners and admins are told when it keeps happening.
        HopError::Unauthorized | HopError::Forbidden | HopError::OauthRequired => Some(e.slug()),
        HopError::Denied
        // One user's sign-in: the server works for the others.
        | HopError::SignInNeeded
        | HopError::SignInUnavailable
        | HopError::DeniedAddress
        | HopError::SecretUnavailable
        | HopError::SecretUnusable
        | HopError::SecretTooShort
        | HopError::Upstream
        | HopError::Unsupported
        | HopError::SecretInAnswer
        | HopError::SecretInSkill
        | HopError::RedactionFailed
        | HopError::Internal => None,
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod spike_tests {
    use rmcp::transport::StreamableHttpClientTransport;
    use rmcp::transport::streamable_http_client::{
        StreamableHttpClient, StreamableHttpClientTransportConfig,
    };
    use std::time::Duration;

    fn assert_client<C: StreamableHttpClient>(_: &C) {}

    /// The client `http_client::build` returns is accepted as the rmcp Streamable HTTP client
    /// (no second HTTP stack), and a transport can be built over it with a per-request credential.
    #[tokio::test]
    async fn rmcp_transport_runs_over_the_gateway_client() {
        let client =
            crate::http_client::build(Duration::from_secs(5), Duration::from_secs(60), None)
                .expect("client");
        assert_client(&client);
        let config = StreamableHttpClientTransportConfig::with_uri("https://upstream.example/mcp")
            .auth_header("not-a-real-token");
        let _transport = StreamableHttpClientTransport::with_client(client, config);
    }
}
