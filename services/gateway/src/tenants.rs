//! The shared gateway: one process for every org (`LOCKSMITH_GATEWAY_ORG_MODE=token`, owner
//! decision GW-1, change g1-multi-tenant-gateway).
//!
//! Each request is routed to the app of the org named by its **verified** agent token, and to
//! nothing else: no header, path or binding can name the org. An org's app ([`org_app`]) is
//! built from that org's bindings, read from the control plane
//! (`GET /internal/v1/gateway/org-bindings`, service token, org header), and holds every per-org
//! cache in its own instances, so one org's keys, grants or sessions can never answer another
//! org's request.
//!
//! - The token is verified here (signature, audience, expiry, any org) only to pick the org;
//!   the org's app verifies it again with the org's pause and revoked sessions.
//! - Bindings are re-read at most every [`TenantSettings::refresh`] (10 s, the grant TTL); the
//!   app is rebuilt only when they changed, so caches stay warm. When the control plane cannot
//!   answer, the last good bindings serve for at most [`TenantSettings::stale_limit`], then the
//!   org's requests get `503`. A control plane that answers `404` says the workspace is deleted: its app is
//!   dropped at once and its agents get `403 workspace_deleted`, which tells them to stop. It is asked again on
//!   the next request, so a workspace that is restored works again.
//! - At most [`TenantSettings::max_orgs`] apps are kept; the least recently used goes first.
//! - A request without a token, or with one that does not verify, goes to a closed app (no
//!   org, no bindings) that refuses it with the same answer a fixed-org gateway gives.
//! - Every binding's `allow_private_hosts` is forced off ([`Bindings::from_control_plane`]).
//! - A short-lived MCP credential (`lsst_...`) is not an agent token and names no org: it is
//!   looked up in the shared credential store, and the request goes to the app of the org it was
//!   issued in, which looks it up again and checks it as a fixed-org gateway does. Unknown or
//!   expired goes to the closed app (`401`); a store that cannot answer is `503`
//!   `short_lived_unavailable`, the relay's own answer. Without a shared store (one process),
//!   every credential is unknown here.
//! - The Postgres listener routes each connection the same way, by the agent token that is its
//!   password ([`Tenants::app_for_agent`]).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::Response;
use base64::Engine as _;
use tower::ServiceExt;
use uuid::Uuid;

use crate::auth::{AgentAuth, AuthError};
use crate::config::Bindings;
use crate::decrypt::{BoxFuture, ControlPlane, Internal};
use crate::org_app::{self, OrgApp, Shared};

const PATH: &str = "internal/v1/gateway/org-bindings";
/// Most bytes of one page of bindings.
const MAX_BINDINGS_RESPONSE: usize = 1024 * 1024;

/// Why an org's bindings could not be read. Carries no body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindingsError {
    /// The workspace is deleted.
    Deleted,
    Unavailable,
    Invalid,
}

/// Where an org's bindings come from.
pub trait BindingsSource: Send + Sync {
    fn bindings(&self, org: Uuid) -> BoxFuture<'_, Result<Bindings, BindingsError>>;
}

impl BindingsSource for ControlPlane {
    fn bindings(&self, org: Uuid) -> BoxFuture<'_, Result<Bindings, BindingsError>> {
        Box::pin(async move {
            let control_plane = self.for_org(org);
            let mut whole: Option<serde_json::Map<String, serde_json::Value>> = None;
            let mut path = format!("{PATH}?paged=true");
            let mut read_to = Uuid::nil();
            loop {
                let body = control_plane
                    .internal_get(&path, MAX_BINDINGS_RESPONSE)
                    .await
                    .map_err(|e| match e {
                        Internal::NotFound => BindingsError::Deleted,
                        Internal::BadResponse => BindingsError::Invalid,
                        _ => BindingsError::Unavailable,
                    })?;
                let mut page: serde_json::Map<String, serde_json::Value> =
                    serde_json::from_slice(&body).map_err(|_| BindingsError::Invalid)?;
                // Absent on the last page, and from a control plane older than pages.
                let next = match page.remove("next") {
                    None | Some(serde_json::Value::Null) => None,
                    Some(v) => Some(
                        v.as_str()
                            .and_then(|s| s.parse::<Uuid>().ok())
                            .ok_or(BindingsError::Invalid)?,
                    ),
                };
                match whole.as_mut() {
                    None => whole = Some(page),
                    Some(whole) => add_page(whole, page)?,
                }
                match next {
                    // Pages go up by id. One that does not would be read for ever.
                    Some(after) if after <= read_to => return Err(BindingsError::Invalid),
                    Some(after) => {
                        read_to = after;
                        path = format!("{PATH}?paged=true&after={after}");
                    }
                    None => return parse(whole.unwrap_or_default(), org),
                }
            }
        })
    }
}

/// Adds a further page's lists to the first page. Every page must name the same org.
fn add_page(
    whole: &mut serde_json::Map<String, serde_json::Value>,
    page: serde_json::Map<String, serde_json::Value>,
) -> Result<(), BindingsError> {
    for (key, value) in page {
        match (whole.get_mut(&key), value) {
            (Some(serde_json::Value::Array(all)), serde_json::Value::Array(more)) => {
                all.extend(more);
            }
            (Some(first), value) if *first == value => {}
            _ => return Err(BindingsError::Invalid),
        }
    }
    Ok(())
}

fn parse(
    document: serde_json::Map<String, serde_json::Value>,
    org: Uuid,
) -> Result<Bindings, BindingsError> {
    let body = serde_json::to_vec(&document).map_err(|_| BindingsError::Invalid)?;
    let bindings = Bindings::from_control_plane(&body).map_err(|_| BindingsError::Invalid)?;
    // The answer must be the org asked for.
    if bindings.org_id != org {
        return Err(BindingsError::Invalid);
    }
    Ok(bindings)
}

/// Why a connection has no org's app.
#[derive(Debug)]
pub enum NoApp {
    /// The agent token did not verify.
    Token(AuthError),
    /// The org's workspace is deleted.
    Deleted,
    /// The org's bindings could not be read.
    Unavailable,
}

#[derive(Debug, Clone, Copy)]
pub struct TenantSettings {
    pub refresh: Duration,
    pub stale_limit: Duration,
    pub max_orgs: usize,
}

impl Default for TenantSettings {
    fn default() -> Self {
        Self {
            refresh: Duration::from_secs(10),
            stale_limit: Duration::from_secs(60),
            max_orgs: 1024,
        }
    }
}

struct Built {
    bindings: Bindings,
    app: Arc<OrgApp>,
    /// When the bindings were last read successfully.
    fetched: Instant,
}

#[derive(Default)]
struct Slot {
    /// Serialises the org's refreshes (single flight); requests wait for it.
    built: tokio::sync::Mutex<Option<Built>>,
}

/// The shared gateway's org registry. Cheap to share behind an `Arc`.
pub struct Tenants {
    shared: Shared,
    verifier: Arc<AgentAuth>,
    source: Arc<dyn BindingsSource>,
    settings: TenantSettings,
    slots: Mutex<HashMap<Uuid, (Arc<Slot>, Instant)>>,
    /// Refuses every request: no org, no bindings.
    closed: Arc<OrgApp>,
}

impl Tenants {
    pub async fn new(
        shared: Shared,
        verifier: Arc<AgentAuth>,
        source: Arc<dyn BindingsSource>,
        settings: TenantSettings,
    ) -> Self {
        let closed = Arc::new(org_app::build(Bindings::none(), &shared).await);
        Self {
            shared,
            verifier,
            source,
            settings,
            slots: Mutex::new(HashMap::new()),
            closed,
        }
    }

    /// How many orgs have an app now.
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Uuid, (Arc<Slot>, Instant)>> {
        self.slots.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The org's slot, marked used now; the least recently used org is dropped past the cap.
    fn slot(&self, org: Uuid) -> Arc<Slot> {
        let mut slots = self.lock();
        let now = Instant::now();
        if !slots.contains_key(&org)
            && slots.len() >= self.settings.max_orgs
            && let Some(oldest) = slots
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(k, _)| *k)
        {
            slots.remove(&oldest);
        }
        let entry = slots.entry(org).or_insert_with(|| (Arc::default(), now));
        entry.1 = now;
        entry.0.clone()
    }

    /// The app of `org`, refreshed when its bindings are older than the refresh interval.
    pub async fn app(&self, org: Uuid) -> Result<Arc<OrgApp>, NoApp> {
        let slot = self.slot(org);
        let mut built = slot.built.lock().await;
        let now = Instant::now();
        if let Some(b) = built.as_ref()
            && now.duration_since(b.fetched) < self.settings.refresh
        {
            return Ok(b.app.clone());
        }
        match self.source.bindings(org).await {
            Ok(bindings) => {
                // Unchanged: keep the app and its warm caches.
                if let Some(b) = built.as_mut()
                    && b.bindings == bindings
                {
                    b.fetched = now;
                    return Ok(b.app.clone());
                }
                let app = Arc::new(org_app::build(bindings.clone(), &self.shared).await);
                *built = Some(Built {
                    bindings,
                    app: app.clone(),
                    fetched: now,
                });
                Ok(app)
            }
            // An answer, not a failure: the last good app must not go on serving.
            Err(BindingsError::Deleted) => {
                *built = None;
                Err(NoApp::Deleted)
            }
            Err(e) => {
                tracing::warn!(error = ?e, "org bindings could not be read");
                built
                    .as_ref()
                    .filter(|b| now.duration_since(b.fetched) < self.settings.stale_limit)
                    .map(|b| b.app.clone())
                    .ok_or(NoApp::Unavailable)
            }
        }
    }

    /// The app of the org an agent token names, for a connection that is not an HTTP request.
    /// The app verifies the token again, with the org's pause and revoked sessions.
    pub async fn app_for_agent(&self, token: &str) -> Result<Arc<OrgApp>, NoApp> {
        let agent = self.verifier.verify(token).await.map_err(NoApp::Token)?;
        self.app(agent.org_id).await
    }

    /// The org a short-lived credential was issued in, from the shared store. `Err`: the store
    /// did not answer.
    async fn short_lived_org(&self, token: &str) -> Result<Option<Uuid>, ()> {
        let Some(backend) = &self.shared.short_lived_backend else {
            return Ok(None);
        };
        crate::short_lived::ShortLivedStore::for_deployment(true)
            .with_backend(backend.clone())
            .resolve(token, time::OffsetDateTime::now_utc())
            .await
            .map(|scope| scope.map(|s| s.org_id))
            .map_err(|_| ())
    }

    /// Route one request.
    pub async fn route(&self, request: Request) -> Response {
        let org = match agent_token(request.headers()) {
            Some(token) if token.starts_with(crate::short_lived::PREFIX) => {
                match self.short_lived_org(&token).await {
                    Ok(org) => org,
                    Err(()) => {
                        tracing::warn!(
                            "short-lived credential not routed: the shared credential store did not answer"
                        );
                        return crate::relay::error(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "short_lived_unavailable",
                            &Uuid::new_v4().to_string(),
                        );
                    }
                }
            }
            Some(token) => match self.verifier.verify(&token).await {
                Ok(id) => Some(id.org_id),
                // Which org it is can't be told yet, so no app may call the token bad.
                Err(AuthError::AccessUnavailable) => {
                    return crate::relay::try_later(&Uuid::new_v4().to_string());
                }
                Err(_) => None,
            },
            None => None,
        };
        let app = match org {
            // No verified org: the closed app answers as a fixed-org gateway would.
            None => self.closed.clone(),
            Some(org) => match self.app(org).await {
                Ok(app) => app,
                // `403`, not `401`: signing in again would not help the agent.
                Err(NoApp::Deleted) => {
                    return crate::relay::error(
                        StatusCode::FORBIDDEN,
                        "workspace_deleted",
                        &Uuid::new_v4().to_string(),
                    );
                }
                Err(_) => return crate::relay::try_later(&Uuid::new_v4().to_string()),
            },
        };
        match app.router.clone().oneshot(request).await {
            Ok(r) => r,
            Err(never) => match never {},
        }
    }
}

/// The agent token of a request: `Authorization: Bearer`, or the Basic password Git sends.
fn agent_token(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, rest) = value.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") {
        return Some(rest.trim().to_owned());
    }
    if scheme.eq_ignore_ascii_case("basic") {
        let raw = base64::engine::general_purpose::STANDARD
            .decode(rest.trim())
            .ok()?;
        let up = String::from_utf8(raw).ok()?;
        return up.split_once(':').map(|(_, pw)| pw.to_owned());
    }
    None
}

/// Axum handler: `Router::new().fallback(route).with_state(tenants)`.
pub async fn route(State(tenants): State<Arc<Tenants>>, request: Request<Body>) -> Response {
    tenants.route(request).await
}

/// The shared gateway's router: liveness and readiness here, everything else per org.
pub fn router(tenants: Arc<Tenants>) -> axum::Router {
    let readiness = tenants.shared.readiness.clone();
    axum::Router::new()
        .route("/healthz", axum::routing::get(|| async { StatusCode::OK }))
        .route(
            "/readyz",
            axum::routing::get(move || {
                let ready = readiness.is_ready();
                async move {
                    if ready {
                        StatusCode::OK
                    } else {
                        StatusCode::SERVICE_UNAVAILABLE
                    }
                }
            }),
        )
        .fallback(route)
        .with_state(tenants)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::auth::testkit::StubJwks;
    use crate::config::Upkeep as UpkeepMode;
    use axum::http::Request as HttpRequest;
    use ls_agent_token::{AUDIENCE, AgentClaims, AgentTokenSigner};
    use ls_envelope::{BaoToken, OpenBaoTransit, WrapKeyId};
    use ls_service::readiness::ReadyFlag;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use time::OffsetDateTime;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    use zeroize::Zeroizing;

    pub(crate) const ORG_A: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000a1);
    pub(crate) const ORG_B: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000b1);
    pub(crate) const AGENT_A: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000a2);
    const AGENT_B: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000b2);

    pub(crate) fn signer() -> AgentTokenSigner {
        AgentTokenSigner::from_seed(Zeroizing::new([7; 32])).unwrap()
    }

    pub(crate) fn token(s: &AgentTokenSigner, org: Uuid, agent: Uuid) -> String {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        s.sign(&AgentClaims {
            sub: agent,
            org,
            aud: AUDIENCE.to_owned(),
            iat: now,
            exp: now + 600,
            jti: None,
            resource: None,
        })
        .unwrap()
    }

    pub(crate) fn shared(cp: &str, jwks: Arc<StubJwks>) -> Shared {
        let control_plane = Arc::new(
            ControlPlane::new(cp.parse().unwrap(), Uuid::nil(), "t".repeat(32).into()).unwrap(),
        );
        let transit = OpenBaoTransit::new(
            "http://127.0.0.1:1",
            WrapKeyId::new("k", 1).unwrap(),
            BaoToken::new("unused".to_owned()),
        )
        .unwrap();
        Shared {
            oauth_http: crate::http_client::build(
                std::time::Duration::from_secs(2),
                std::time::Duration::from_secs(5),
                None,
            )
            .unwrap(),
            mcp_apps: Default::default(),
            pg_connector: Arc::new(
                crate::pg::Connector::new(ls_http::tls_config().unwrap()).unwrap(),
            ),
            control_plane,
            jwks,
            unwrapper: Arc::new(transit),
            readiness: Arc::new(ReadyFlag::new(true)),
            mcp_allowed_hosts: Vec::new(),
            mcp_stateless: true,
            mcp_oauth: crate::mcp_endpoint::McpOAuth::new(
                "https://gw.test",
                Some("https://console.test/v1/oauth"),
            ),
            elicitation: Arc::new(crate::mcp_upstream::elicit::Elicitation::ephemeral()),
            aws: Default::default(),
            gcp: None,
            upkeep: UpkeepMode::Request,
            first_use_pins: true,
            internal_hosts: Default::default(),
            short_lived_backend: None,
            credentials: None,
        }
    }

    pub(crate) fn bindings_json(org: Uuid) -> serde_json::Value {
        serde_json::json!({ "org_id": org })
    }

    /// A control plane that answers each org only under its own org header.
    async fn control_plane() -> MockServer {
        let cp = MockServer::start().await;
        for (org, agent) in [(ORG_A, AGENT_A), (ORG_B, AGENT_B)] {
            let org_h = org.to_string();
            Mock::given(method("GET"))
                .and(path("/internal/v1/gateway/org-bindings"))
                .and(header("x-locksmith-org", org_h.as_str()))
                .respond_with(ResponseTemplate::new(200).set_body_json(bindings_json(org)))
                .mount(&cp)
                .await;
            Mock::given(method("GET"))
                .and(path("/internal/v1/agent-access"))
                .and(header("x-locksmith-org", org_h.as_str()))
                .respond_with(ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({ "agents_paused": false, "revoked_jtis": [] }),
                ))
                .mount(&cp)
                .await;
            Mock::given(method("GET"))
                .and(path(format!("/internal/v1/agents/{agent}/grants")))
                .and(header("x-locksmith-org", org_h.as_str()))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(serde_json::json!({ "agent_id": agent, "items": [] })),
                )
                .expect(1)
                .mount(&cp)
                .await;
        }
        cp
    }

    async fn tenants(cp: &MockServer, s: &AgentTokenSigner) -> Arc<Tenants> {
        let jwks = Arc::new(StubJwks::with(vec![s.jwk().clone()]));
        let shared = shared(&cp.uri(), jwks.clone());
        let verifier = Arc::new(AgentAuth::any_org(jwks, Default::default()));
        let source = shared.control_plane.clone();
        Arc::new(Tenants::new(shared, verifier, source, TenantSettings::default()).await)
    }

    async fn get(t: &Tenants, path: &str, token: Option<&str>) -> StatusCode {
        let mut b = HttpRequest::get(path);
        if let Some(tok) = token {
            b = b.header("authorization", format!("Bearer {tok}"));
        }
        t.route(b.body(Body::empty()).unwrap()).await.status()
    }

    #[tokio::test]
    async fn each_request_runs_in_the_org_of_its_token() {
        let cp = control_plane().await;
        let s = signer();
        let t = tenants(&cp, &s).await;
        // Each grants read reaches the control plane under the token's own org (the mocks
        // answer an org only under its header, and each is expected exactly once).
        assert_eq!(
            get(&t, "/v1/grants", Some(&token(&s, ORG_A, AGENT_A))).await,
            StatusCode::OK
        );
        assert_eq!(
            get(&t, "/v1/grants", Some(&token(&s, ORG_B, AGENT_B))).await,
            StatusCode::OK
        );
        assert_eq!(t.len(), 2);
        let a = t.app(ORG_A).await.unwrap();
        let b = t.app(ORG_B).await.unwrap();
        assert_eq!(a.relay.bindings().org_id, ORG_A);
        assert_eq!(b.relay.bindings().org_id, ORG_B);
        assert!(!Arc::ptr_eq(&a, &b));
    }

    #[tokio::test]
    async fn a_short_lived_credential_runs_in_the_org_it_was_issued_in() {
        use crate::short_lived::{PREFIX, ShortLivedStore, Switchable};
        use secrecy::ExposeSecret as _;
        // A control plane that answers ORG_B only: the credential must name no other org.
        let cp = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/internal/v1/gateway/org-bindings"))
            .and(header("x-locksmith-org", ORG_B.to_string().as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(bindings_json(ORG_B)))
            .mount(&cp)
            .await;
        let s = signer();
        let jwks = Arc::new(StubJwks::with(vec![s.jwk().clone()]));
        let store = Arc::new(Switchable::default());
        let mut shared = shared(&cp.uri(), jwks.clone());
        shared.short_lived_backend = Some(store.clone());
        let source = shared.control_plane.clone();
        let verifier = Arc::new(AgentAuth::any_org(jwks, Default::default()));
        let t = Tenants::new(shared, verifier, source, TenantSettings::default()).await;
        // Issued in ORG_B (as the org's MCP tool does, into the shared store).
        let now = time::OffsetDateTime::now_utc();
        let issuer = ShortLivedStore::for_deployment(false).with_backend(store.clone());
        let minted = issuer
            .mint(
                AGENT_B,
                ORG_B,
                Uuid::now_v7(),
                now + time::Duration::minutes(5),
                now,
            )
            .await
            .unwrap();
        issuer.insert(&minted, now).await.unwrap();
        let credential = minted.token().expose_secret().to_owned();
        // It reaches ORG_B's app (built from ORG_B's bindings), which answers it itself.
        get(&t, "/v1/grants", Some(&credential)).await;
        assert_eq!(t.len(), 1);
        assert!(
            t.lock().contains_key(&ORG_B),
            "routed to the org it was issued in"
        );
        // Unknown or forged: the closed app, no org built.
        let forged = format!("{PREFIX}{}", "A".repeat(43));
        assert_eq!(
            get(&t, "/v1/grants", Some(&forged)).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(t.len(), 1);
        // The store does not answer: 503, as the relay answers it, and no org is guessed.
        store.down.store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            get(&t, "/v1/grants", Some(&credential)).await,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[tokio::test]
    async fn mcp_clients_discover_the_sign_in_without_a_token() {
        // Nothing here reaches the control plane: no token, no org.
        let cp = MockServer::start().await;
        let s = signer();
        let t = tenants(&cp, &s).await;
        // A `401` on `/mcp` names the metadata (RFC 9728), as the MCP authorization spec asks.
        let r = t
            .route(
                HttpRequest::post("/mcp")
                    .header(header::HOST, "localhost")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            r.headers()[header::WWW_AUTHENTICATE],
            r#"Bearer resource_metadata="https://gw.test/.well-known/oauth-protected-resource/mcp""#
        );
        for (path, resource) in [
            (
                "/.well-known/oauth-protected-resource/mcp",
                "https://gw.test/mcp",
            ),
            (
                "/.well-known/oauth-protected-resource",
                "https://gw.test/mcp",
            ),
            (
                "/.well-known/oauth-protected-resource/mcp/upstream/github",
                "https://gw.test/mcp/upstream/github",
            ),
        ] {
            let r = t
                .route(HttpRequest::get(path).body(Body::empty()).unwrap())
                .await;
            assert_eq!(r.status(), StatusCode::OK, "{path}");
            let body = axum::body::to_bytes(r.into_body(), 4096).await.unwrap();
            let doc: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(doc["resource"], resource);
            assert_eq!(
                doc["authorization_servers"],
                serde_json::json!(["https://console.test/v1/oauth"])
            );
        }
        assert_eq!(
            get(&t, "/.well-known/oauth-protected-resource/v1/relay", None).await,
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn no_agent_is_sent_to_sign_in_before_the_keys_were_read() {
        let cp = MockServer::start().await;
        let s = signer();
        let jwks = Arc::new(StubJwks::default());
        let verifier = Arc::new(AgentAuth::any_org(jwks.clone(), Default::default()));
        let shared = shared(&cp.uri(), jwks.clone());
        let t = Tenants::new(
            shared,
            verifier,
            Arc::new(
                ControlPlane::new(
                    cp.uri().parse().unwrap(),
                    Uuid::nil(),
                    "t".repeat(32).into(),
                )
                .unwrap(),
            ),
            TenantSettings::default(),
        )
        .await;
        let a = token(&s, ORG_A, AGENT_A);
        for path in ["/v1/grants", "/mcp", "/git/github.com/acme/app/info/refs"] {
            let r = t
                .route(
                    HttpRequest::get(path)
                        .header(header::AUTHORIZATION, format!("Bearer {a}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await;
            assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE, "{path}");
            assert!(r.headers().contains_key(header::RETRY_AFTER), "{path}");
        }
        assert!(matches!(
            t.app_for_agent(&a).await,
            Err(NoApp::Token(AuthError::AccessUnavailable))
        ));
        assert_eq!(get(&t, "/v1/grants", None).await, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn no_token_or_a_bad_one_is_refused_without_an_org() {
        let cp = control_plane().await;
        let s = signer();
        let t = tenants(&cp, &s).await;
        assert_eq!(get(&t, "/v1/grants", None).await, StatusCode::UNAUTHORIZED);
        let other = AgentTokenSigner::from_seed(Zeroizing::new([9; 32])).unwrap();
        assert_eq!(
            get(&t, "/v1/grants", Some(&token(&other, ORG_A, AGENT_A))).await,
            StatusCode::UNAUTHORIZED
        );
        assert!(
            t.is_empty(),
            "no org app is built for an unverified request"
        );
        assert_eq!(get(&t, "/healthz", None).await, StatusCode::OK);
        // Unconsumed grant mocks are expected once each; satisfy them so the test is about refusal.
        let _ = get(&t, "/v1/grants", Some(&token(&s, ORG_A, AGENT_A))).await;
        let _ = get(&t, "/v1/grants", Some(&token(&s, ORG_B, AGENT_B))).await;
    }

    /// Bindings from a stub: per org, switchable, counting reads.
    #[derive(Default)]
    struct StubSource {
        fail: std::sync::atomic::AtomicBool,
        reads: AtomicUsize,
    }

    impl BindingsSource for StubSource {
        fn bindings(&self, org: Uuid) -> BoxFuture<'_, Result<Bindings, BindingsError>> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            let fail = self.fail.load(Ordering::SeqCst);
            Box::pin(async move {
                if fail {
                    return Err(BindingsError::Unavailable);
                }
                let mut b = Bindings::none();
                b.org_id = org;
                Ok(b)
            })
        }
    }

    async fn stub_tenants(source: Arc<StubSource>, settings: TenantSettings) -> Tenants {
        let s = signer();
        let jwks = Arc::new(StubJwks::with(vec![s.jwk().clone()]));
        let shared = shared("http://127.0.0.1:1", jwks.clone());
        let verifier = Arc::new(AgentAuth::any_org(jwks, Default::default()));
        Tenants::new(shared, verifier, source, settings).await
    }

    #[tokio::test]
    async fn bindings_are_cached_then_stale_then_refused() {
        let source = Arc::new(StubSource::default());
        let settings = TenantSettings {
            refresh: Duration::from_millis(50),
            stale_limit: Duration::from_millis(150),
            max_orgs: 8,
        };
        let t = stub_tenants(source.clone(), settings).await;
        let first = t.app(ORG_A).await.unwrap();
        let again = t.app(ORG_A).await.unwrap();
        assert_eq!(
            source.reads.load(Ordering::SeqCst),
            1,
            "served from the cache"
        );
        assert!(Arc::ptr_eq(&first, &again));
        // Past the refresh, unchanged bindings keep the same app (warm caches).
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(Arc::ptr_eq(&first, &t.app(ORG_A).await.unwrap()));
        assert_eq!(source.reads.load(Ordering::SeqCst), 2);
        // The control plane fails: the last good app serves until the stale limit, then none.
        source.fail.store(true, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(t.app(ORG_A).await.is_ok());
        tokio::time::sleep(Duration::from_millis(120)).await;
        // An org never read successfully has no app at all.
        for org in [ORG_A, ORG_B] {
            assert!(matches!(t.app(org).await, Err(NoApp::Unavailable)));
        }
    }

    #[tokio::test]
    async fn agents_of_a_deleted_workspace_are_told_to_stop_until_it_is_restored() {
        let cp = MockServer::start().await;
        let answer = async |r: ResponseTemplate| {
            cp.reset().await;
            Mock::given(path("/internal/v1/gateway/org-bindings"))
                .respond_with(r)
                .mount(&cp)
                .await;
        };
        let s = signer();
        let jwks = Arc::new(StubJwks::with(vec![s.jwk().clone()]));
        let shared = shared(&cp.uri(), jwks.clone());
        let verifier = Arc::new(AgentAuth::any_org(jwks, Default::default()));
        let source = shared.control_plane.clone();
        let settings = TenantSettings {
            refresh: Duration::ZERO,
            ..TenantSettings::default()
        };
        let t = Tenants::new(shared, verifier, source, settings).await;
        let a = token(&s, ORG_A, AGENT_A);
        let open = || ResponseTemplate::new(200).set_body_json(bindings_json(ORG_A));
        let call = async |path: &str| {
            let request = HttpRequest::get(path)
                .header(header::AUTHORIZATION, format!("Bearer {a}"))
                .body(Body::empty())
                .unwrap();
            let r = t.route(request).await;
            let (status, retry) = (r.status(), r.headers().contains_key(header::RETRY_AFTER));
            let body = axum::body::to_bytes(r.into_body(), 4096).await.unwrap();
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            (status, retry, body["error"].as_str().unwrap().to_owned())
        };

        answer(open()).await;
        assert!(t.app(ORG_A).await.is_ok());
        // At once, though the last good bindings are well within the stale limit.
        answer(ResponseTemplate::new(404)).await;
        for path in ["/v1/grants", "/mcp", "/git/github.com/acme/app/info/refs"] {
            assert_eq!(
                call(path).await,
                (StatusCode::FORBIDDEN, false, "workspace_deleted".to_owned()),
                "{path}"
            );
        }
        assert!(matches!(t.app_for_agent(&a).await, Err(NoApp::Deleted)));
        // A failure after that is still one to retry, and brings the old app back for nobody.
        answer(ResponseTemplate::new(500)).await;
        assert_eq!(
            call("/v1/grants").await,
            (
                StatusCode::SERVICE_UNAVAILABLE,
                true,
                "unavailable".to_owned()
            )
        );
        answer(open()).await;
        assert!(t.app(ORG_A).await.is_ok());
    }

    #[tokio::test]
    async fn the_least_recently_used_org_goes_past_the_cap() {
        let source = Arc::new(StubSource::default());
        let settings = TenantSettings {
            max_orgs: 2,
            ..TenantSettings::default()
        };
        let t = stub_tenants(source, settings).await;
        t.app(ORG_A).await.unwrap();
        t.app(ORG_B).await.unwrap();
        t.app(ORG_A).await.unwrap();
        let c = Uuid::now_v7();
        t.app(c).await.unwrap();
        assert_eq!(t.len(), 2);
        assert!(t.lock().contains_key(&ORG_A));
        assert!(!t.lock().contains_key(&ORG_B));
    }

    #[tokio::test]
    async fn every_page_of_an_orgs_bindings_is_read() {
        use wiremock::matchers::{query_param, query_param_is_missing};
        let relay = |secret: u128| {
            serde_json::json!({
                "secret_id": Uuid::from_u128(secret), "origin": "https://api.example.com",
                "header": "Authorization", "template": "Bearer {secret}",
            })
        };
        let after = Uuid::from_u128(9);
        let cp = MockServer::start().await;
        let first = serde_json::json!({ "org_id": ORG_A, "binding": [relay(1)], "next": after });
        Mock::given(path("/internal/v1/gateway/org-bindings"))
            .and(query_param_is_missing("after"))
            .respond_with(ResponseTemplate::new(200).set_body_json(first))
            .mount(&cp)
            .await;
        let last = serde_json::json!({ "org_id": ORG_A, "binding": [relay(2)] });
        Mock::given(path("/internal/v1/gateway/org-bindings"))
            .and(query_param("after", after.to_string()))
            .respond_with(ResponseTemplate::new(200).set_body_json(last))
            .mount(&cp)
            .await;
        let control_plane = ControlPlane::new(
            cp.uri().parse().unwrap(),
            Uuid::nil(),
            "t".repeat(32).into(),
        )
        .unwrap();
        let read = control_plane.bindings(ORG_A).await.unwrap();
        let secrets: Vec<Uuid> = read.bindings.iter().map(|b| b.secret_id).collect();
        assert_eq!(secrets, [Uuid::from_u128(1), Uuid::from_u128(2)]);
    }

    #[tokio::test]
    async fn a_list_of_pages_that_repeats_is_refused() {
        let cp = MockServer::start().await;
        let page = serde_json::json!({ "org_id": ORG_A, "next": Uuid::from_u128(9) });
        Mock::given(path("/internal/v1/gateway/org-bindings"))
            .respond_with(ResponseTemplate::new(200).set_body_json(page))
            .expect(2)
            .mount(&cp)
            .await;
        let control_plane = ControlPlane::new(
            cp.uri().parse().unwrap(),
            Uuid::nil(),
            "t".repeat(32).into(),
        )
        .unwrap();
        assert_eq!(
            control_plane.bindings(ORG_A).await.err(),
            Some(BindingsError::Invalid)
        );
    }

    #[tokio::test]
    async fn the_control_plane_must_answer_for_the_org_asked() {
        let cp = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/internal/v1/gateway/org-bindings"))
            .respond_with(ResponseTemplate::new(200).set_body_json(bindings_json(ORG_A)))
            .mount(&cp)
            .await;
        let control_plane = ControlPlane::new(
            cp.uri().parse().unwrap(),
            Uuid::nil(),
            "t".repeat(32).into(),
        )
        .unwrap();
        assert!(control_plane.bindings(ORG_A).await.is_ok());
        assert_eq!(
            control_plane.bindings(ORG_B).await.err(),
            Some(BindingsError::Invalid)
        );
    }

    #[test]
    fn agent_tokens_come_from_bearer_or_the_git_basic_password() {
        let mut h = HeaderMap::new();
        h.insert(header::AUTHORIZATION, "Bearer abc".parse().unwrap());
        assert_eq!(agent_token(&h).as_deref(), Some("abc"));
        let basic = base64::engine::general_purpose::STANDARD.encode("x-access-token:def");
        h.insert(
            header::AUTHORIZATION,
            format!("Basic {basic}").parse().unwrap(),
        );
        assert_eq!(agent_token(&h).as_deref(), Some("def"));
        h.insert(header::AUTHORIZATION, "Digest x".parse().unwrap());
        assert_eq!(agent_token(&h), None);
    }
}
