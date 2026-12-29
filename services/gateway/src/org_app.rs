//! Everything the gateway builds for one org: its control-plane client, agent auth (with the
//! org's pause and revoked sessions), DEK cache, grants, MCP settings and clients, audit, relay
//! and router.
//!
//! A fixed-org gateway builds this once at start. The shared gateway ([`crate::tenants`]) builds
//! one per org it serves, so no cache, set or session list is ever shared between orgs: an
//! org's state lives in its own instances, isolated by construction.

use std::sync::Arc;

use axum::Router;
use ls_service::readiness::Readiness;
use tokio::task::JoinHandle;

use crate::agent_access::{AccessCheck, HEARTBEAT};
use crate::app::{self, AppState};
use crate::audit::HttpAudit;
use crate::auth::{AgentAuth, JwksSettings, JwksSource};
use crate::aws::AwsOptions;
use crate::config::{Bindings, Upkeep as UpkeepMode};
use crate::decrypt::{CacheSettings, ControlPlane, Decryptor, DekCache, Unwrapper};
use crate::egress::SystemResolver;
use crate::grants::{GrantCache, GrantCacheSettings};
use crate::mcp_clients::ClientsCache;
use crate::mcp_endpoint::McpEndpoint;
use crate::mcp_settings::SettingsCache;
use crate::relay::{Relay, RelayOptions};
use crate::reseal::{self, ResealStore};
use crate::ttl::MAX_CACHE_TTL;
use crate::upkeep::{self, Upkeep};

/// How often expired DEKs are purged on the timer path (the TTL is 60 s).
pub const CACHE_SWEEP: std::time::Duration = std::time::Duration::from_secs(10);

/// What every org's app shares: the process's clients and settings, never per-org state.
#[derive(Clone)]
pub struct Shared {
    /// The control-plane client; [`ControlPlane::for_org`] gives each org its own.
    pub control_plane: Arc<ControlPlane>,
    pub jwks: Arc<dyn JwksSource>,
    pub unwrapper: Arc<dyn Unwrapper>,
    pub readiness: Arc<dyn Readiness>,
    pub mcp_allowed_hosts: Vec<String>,
    pub mcp_stateless: bool,
    /// OAuth discovery for MCP clients (c1-connect-agent).
    pub mcp_oauth: Option<crate::mcp_endpoint::McpOAuth>,
    /// Smith MCP's elicitation relay ([`crate::mcp_upstream::elicit`]), the same for every org.
    pub elicitation: Arc<crate::mcp_upstream::elicit::Elicitation>,
    pub aws: AwsOptions,
    /// Google Cloud access with no stored key ([`crate::gcp_calls`]); `None`: this gateway signs no identity tokens.
    pub gcp: Option<crate::gcp_calls::GcpAccess>,
    pub upkeep: UpkeepMode,
    /// Pin a granted secret with no binding on its first `https` relay (GW-2): the shared
    /// gateway only, where bindings are org data in the control plane.
    pub first_use_pins: bool,
    /// The internal hosts a self-hosted install may reach ([`crate::internal_hosts`]).
    pub internal_hosts: Arc<crate::internal_hosts::InternalHosts>,
    /// The short-lived credential store every instance shares
    /// ([`crate::short_lived_redis`]); `None`: each org's store is this process's memory.
    pub short_lived_backend: Option<Arc<dyn crate::short_lived::TokenBackend>>,
    /// Credentials made when they are used ([`crate::credential`]); `None`: stored secrets only.
    pub credentials: Option<Arc<dyn crate::credential::CredentialSources>>,
    /// For the token endpoints of MCP servers' sign-ins: public addresses only.
    pub oauth_http: reqwest::Client,
    /// The apps those sign-ins may be made with.
    pub mcp_apps: Arc<crate::mcp_apps::McpApps>,
    /// Connects to the databases agents query.
    pub pg_connector: Arc<crate::pg::Connector>,
}

/// One org's router and what it runs in the background.
pub struct OrgApp {
    pub router: Router,
    /// The relay, for the Postgres listener.
    pub relay: Arc<Relay>,
    /// Timers ([`UpkeepMode::Timer`]) and the one-off re-seal sweep; aborted when the app is dropped
    /// from the shared gateway.
    pub timers: Vec<JoinHandle<()>>,
}

impl Drop for OrgApp {
    fn drop(&mut self) {
        for t in &self.timers {
            t.abort();
        }
    }
}

/// Build `bindings.org_id`'s app. Warms the org's JWKS keys (a failure is retried on the first
/// request).
pub async fn build(bindings: Bindings, shared: &Shared) -> OrgApp {
    let org = bindings.org_id;
    let control_plane = Arc::new(shared.control_plane.for_org(org));
    // T8: every verified token is refused while the org's agents are paused or its session is
    // revoked. Every request refused while paused is recorded (`agent.refused`).
    let auth = Arc::new(
        AgentAuth::new(org, shared.jwks.clone(), JwksSettings::default())
            .with_access(
                AccessCheck::new(control_plane.clone(), HEARTBEAT)
                    .with_refusals(control_plane.clone()),
            )
            .with_conversations(control_plane.clone()),
    );
    auth.refresh().await;
    let cache = Arc::new(DekCache::new(CacheSettings::default()));
    // Session heartbeat and DEK purge: on timers, or from the request path on a host that freezes
    // the process between requests.
    let (mut timers, upkeep) = match shared.upkeep {
        UpkeepMode::Timer => (
            vec![
                auth.sessions().spawn(control_plane.clone()),
                cache.spawn_sweeper(CACHE_SWEEP),
            ],
            None,
        ),
        UpkeepMode::Request => (
            Vec::new(),
            Some(Upkeep::new(
                auth.sessions(),
                control_plane.clone(),
                cache.clone(),
            )),
        ),
    };
    let decryptor = Decryptor::new(org, control_plane.clone(), shared.unwrapper.clone(), cache);
    // Data keys the browser sealed with X25519 move to the environment's X-Wing key, once per
    // app build (post-quantum; see `reseal`). In the background: no request waits for it. The shared gateway's
    // closed app (nil org, no bindings) serves no org and has nothing to re-seal.
    if !org.is_nil() {
        timers.push(tokio::spawn({
            let store: Arc<dyn ResealStore> = control_plane.clone();
            let unwrapper = shared.unwrapper.clone();
            async move {
                reseal::sweep(org, store, unwrapper).await;
            }
        }));
    }
    // Grants, MCP tool switches and MCP clients: cached for at most 10 s.
    let grants = Arc::new(GrantCache::new(
        control_plane.clone(),
        GrantCacheSettings::default(),
    ));
    let tool_settings = Arc::new(SettingsCache::new(control_plane.clone(), MAX_CACHE_TTL));
    let clients = Arc::new(ClientsCache::new(control_plane.clone(), MAX_CACHE_TTL));
    let pinner: Arc<dyn crate::pin::BindingPinner> = control_plane.clone();
    let kms: Arc<dyn crate::kms::KmsSource> = control_plane.clone();
    let approvals: Arc<dyn crate::approvals::ApprovalSource> = control_plane.clone();
    // An org's MCP servers (with a `server_id`) are decided by their access rules in the control
    // plane; a config-file upstream by its own table.
    let tool_policy: Arc<dyn ls_mcp_server::upstream::ToolPolicy> =
        Arc::new(crate::mcp_upstream::rules::RulesToolPolicy::new(
            control_plane.clone(),
            &bindings.mcp_upstreams,
        ));
    let mcp_accounts = Arc::new(crate::mcp_accounts::McpAccounts::new(
        org,
        control_plane.clone(),
        shared.unwrapper.clone(),
        decryptor.clone(),
        shared.oauth_http.clone(),
        shared.mcp_apps.clone(),
    ));
    let credentials = shared.credentials.as_ref().map(|s| {
        s.for_org(crate::credential::SourceParts {
            control_plane: control_plane.clone(),
            decryptor: decryptor.clone(),
            internal_hosts: shared.internal_hosts.clone(),
        })
    });
    let audit = Arc::new(HttpAudit::new(control_plane));
    let mcp = McpEndpoint::new(auth.clone(), &shared.mcp_allowed_hosts)
        .with_settings_source(tool_settings)
        .with_clients(clients.clone())
        .with_stateless(shared.mcp_stateless)
        .with_oauth(shared.mcp_oauth.clone());
    let mut relay = Relay::new(
        auth,
        grants,
        bindings,
        decryptor,
        Arc::new(SystemResolver),
        audit,
        RelayOptions::default(),
    )
    // Short-lived credentials of a revoked agent are refused on `/v1` too.
    .with_revoked_agents(clients)
    .with_aws(shared.aws.clone())
    .with_gcp(shared.gcp.clone())
    .with_kms(kms)
    .with_approvals(approvals)
    .with_databases(crate::pg::Databases::new(shared.pg_connector.clone()))
    .with_console_links(shared.elicitation.clone())
    .with_internal_hosts(shared.internal_hosts.clone())
    .with_mcp_accounts(mcp_accounts)
    // Short-lived credentials live in the shared store when one is configured; otherwise in this
    // process's memory, and on AWS Lambda (where another instance would refuse them) minting is
    // refused instead.
    .with_short_lived({
        let store = crate::short_lived::ShortLivedStore::for_deployment(
            crate::short_lived::multi_instance(|k| std::env::var(k).ok()),
        );
        match &shared.short_lived_backend {
            Some(b) => store.with_backend(b.clone()),
            None => store,
        }
    });
    if let Some(source) = credentials {
        relay = relay.with_credentials(source);
    }
    if shared.first_use_pins {
        relay = relay.with_pinner(pinner);
    }
    let relay = Arc::new(relay);
    let mut router = app::build(
        AppState::new(shared.readiness.clone())
            .with_relay(relay.clone())
            .with_mcp(mcp)
            .with_tool_policy(tool_policy)
            .with_elicitation(shared.elicitation.clone()),
    );
    if let Some(upkeep) = upkeep {
        router = router.layer(axum::middleware::from_fn_with_state(upkeep, upkeep::layer));
    }
    // The authorization server's front door for MCP clients (c1-connect-agent).
    if shared.mcp_oauth.as_ref().is_some_and(|o| o.proxies()) {
        router = router.merge(crate::oauth_proxy::router(shared.control_plane.clone()));
    }
    OrgApp {
        router,
        relay,
        timers,
    }
}
