use super::*;
use crate::app::{self, AppState};
use crate::audit::{HttpAudit, MemoryAudit};
use crate::auth::testkit::StubJwks;
use crate::auth::{AgentAuth, JwksSettings};
use crate::decrypt::testkit::{key, seal};
use crate::decrypt::{CacheSettings, ControlPlane, DekCache};
use crate::egress::testkit::StubResolver;
use crate::grants::testkit::StubGrants;
use crate::grants::{Grant, GrantCache, GrantCacheSettings, GrantList, GrantView};
use axum::Router;
use axum::body::Body;
use axum::http::Request;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use http_body_util::BodyExt;
use ls_agent_token::{AUDIENCE, AgentClaims, AgentTokenSigner};
use ls_control_plane::auth::ServiceToken;
use ls_control_plane::db::{Database, PoolSettings, sql};
use ls_envelope::{BaoToken, OpenBaoTransit};
use ls_service::readiness::ReadyFlag;
use secrecy::SecretString;
use std::sync::Mutex;
use tower::ServiceExt;
use wiremock::matchers::{body_string_contains, header as has_header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

mod first_use;
mod grants;
mod ledger;
mod placement;
mod redaction;

use grants::*;
use ledger::*;

const ORG: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_000000000001);
/// Bound to the mock upstream (private address explicitly allowed).
const SECRET: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_000000000002);
/// Bound to a host that resolves to loopback, without allow_private_hosts.
const INTERNAL: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_000000000003);
/// Bound to a port where nothing listens.
const DEAD: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_000000000004);
/// Has material but no binding.
const UNBOUND: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_000000000005);
/// A username saved as its own secret (`JIRA_USER`), combined with [`SECRET`] by a Basic
/// binding in the SB-1 tests.
const USER: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_000000000006);
const USER_VALUE: &[u8] = b"jira-bot@acme.example";
/// A canary with characters that URL-encoding changes.
const VALUE: &[u8] = b"canary-relay-7Hk2/q+Zx9=W";
const AGENT: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000a1);

/// Tasks 5.1 and 5.2 of s6-adversarial-gate-1: the G2 to G4 payloads, judged by the oracle.
mod adversarial;

/// Task 3.2 of m1-remote-mcp: the gateway's default-on MCP tools over the same harness.
mod mcp;

/// Task 4.2 of m1-remote-mcp: a revoked agent is refused on `/mcp`, calls and initialize.
mod mcp_revoke;
/// Task 3.3 of m1-remote-mcp: `issue_short_lived_credential` and its adversarial cases.
mod mcp_short_lived;

/// Task 3.4 of m1-remote-mcp: per-org tool switches and the per-call `mcp.call` event.
mod mcp_settings;

fn grant(secret_id: Uuid, name: &str, expires_at: Option<time::OffsetDateTime>) -> Grant {
    Grant {
        grant_id: Uuid::now_v7(),
        secret_id,
        secret_public_id: None,
        secret_name: name.to_owned(),
        project_name: None,
        environment_name: None,
        mode: "relay".to_owned(),
        scope: None,
        expires_at,
        current_version: Some(1),
        limits: Vec::new(),
        agent_docs: 0,
        limit_grants: Vec::new(),
    }
}

fn signer() -> AgentTokenSigner {
    AgentTokenSigner::from_seed(zeroize::Zeroizing::new([7u8; 32])).unwrap()
}

fn agent_claims(org: Uuid, aud: &str, exp_in: i64) -> AgentClaims {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    AgentClaims {
        sub: AGENT,
        org,
        aud: aud.to_owned(),
        iat: now,
        exp: now + exp_in,
        jti: None,
        resource: None,
    }
}

fn percent(v: &[u8]) -> String {
    percent_case(v, true)
}

fn percent_case(v: &[u8], upper: bool) -> String {
    v.iter()
        .map(|&b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                (b as char).to_string()
            } else if upper {
                format!("%{b:02X}")
            } else {
                format!("%{b:02x}")
            }
        })
        .collect()
}

fn hex(v: &[u8]) -> String {
    v.iter().map(|b| format!("{b:02x}")).collect()
}

/// Every encoding the tests plant: none may reach the caller, the logs or the audit.
fn encodings() -> Vec<String> {
    let mut out = vec![
        String::from_utf8(VALUE.to_vec()).unwrap(),
        B64.encode(VALUE),
        STANDARD_NO_PAD.encode(VALUE),
        URL_SAFE.encode(VALUE),
        URL_SAFE_NO_PAD.encode(VALUE),
        percent(VALUE),
        percent_case(VALUE, false),
        hex(VALUE),
        hex(VALUE).to_uppercase(),
    ];
    out.sort();
    out.dedup();
    out
}

fn assert_clean(what: &str, bytes: &[u8]) {
    let text = String::from_utf8_lossy(bytes);
    for e in encodings() {
        assert!(
            !text.contains(&e),
            "{what} contains an encoding of the canary"
        );
    }
    let oracle = Redactor::new(&[Secret::new("C", VALUE)]);
    assert!(
        oracle.find(bytes).is_empty(),
        "{what}: ls-redact still finds the canary"
    );
}

struct Harness {
    app: Router,
    relay: Arc<Relay>,
    upstream: MockServer,
    cp: MockServer,
    bao: MockServer,
    audit: Arc<MemoryAudit>,
    resolver: Arc<StubResolver>,
    grants: Arc<StubGrants>,
    dead_port: u16,
    signer: AgentTokenSigner,
    /// A valid agent token for [`AGENT`] in [`ORG`].
    token: String,
}

struct Setup {
    bao_ok: bool,
    /// Every append fails.
    audit_fails: bool,
    /// Every `relay.attempt` append fails.
    attempt_fails: bool,
    /// The first this many `relay.outcome` appends fail.
    outcome_fails_first: usize,
    /// Replaces the in-memory sink (the ledger tests use the real control plane).
    audit: Option<Arc<dyn AuditSink>>,
    /// TTL of the gateway's grant cache in front of [`StubGrants`].
    grant_ttl: Duration,
    options: RelayOptions,
    /// The sealed secret value (the adversarial tests use the oracle's canary).
    value: Vec<u8>,
    /// MCP tool switches over the registry defaults (m1-remote-mcp task 3.3).
    mcp_tools: Vec<(&'static str, bool)>,
    /// Replaces the fixed switches with a source read on every call (task 3.4).
    settings_source: Option<Arc<dyn crate::mcp_settings::ToolSettingsSource>>,
    /// The agent-layer client registry (task 4.2); none means nobody is revoked.
    clients: Option<Arc<dyn crate::mcp_clients::AgentClients>>,
    /// First-use pinning (GW-2); none, as in a fixed-org gateway, by default.
    pinner: Option<Arc<dyn crate::pin::BindingPinner>>,
    /// Replaces [`SECRET`]'s header binding: given its origin and the upstream's, the binding
    /// the SB-1 tests need (Basic, query, OAuth client).
    secret_binding: Option<fn(String, String) -> Binding>,
    /// The install's internal hosts (`LOCKSMITH_GATEWAY_INTERNAL_HOSTS`); none by default.
    internal_hosts: &'static str,
    /// A shared short-lived credential store (as on Lambda); none: this process's memory.
    short_lived: Option<Arc<dyn crate::short_lived::TokenBackend>>,
    /// Where held calls are asked; none refuses them as `approval_required`.
    approvals: Option<Arc<dyn crate::approvals::ApprovalSource>>,
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            bao_ok: true,
            audit_fails: false,
            attempt_fails: false,
            outcome_fails_first: 0,
            audit: None,
            grant_ttl: crate::ttl::MAX_CACHE_TTL,
            value: VALUE.to_vec(),
            mcp_tools: Vec::new(),
            settings_source: None,
            clients: None,
            pinner: None,
            secret_binding: None,
            internal_hosts: "",
            short_lived: None,
            approvals: None,
            options: RelayOptions {
                connect_timeout: Duration::from_secs(2),
                timeout: Duration::from_millis(1500),
                max_request_body: 64 * 1024,
                max_response_body: 64 * 1024,
                outcome_retries: 3,
                outcome_retry_backoff: Duration::from_millis(1),
            },
        }
    }
}

fn binding(secret_id: Uuid, origin: String, allow_private: bool) -> Binding {
    Binding {
        secret_id,
        origin,
        header: "Authorization".to_owned(),
        template: "Bearer {secret}".to_owned(),
        allow_private_hosts: allow_private,
        ..Binding::default()
    }
}

async fn harness(setup: Setup) -> Harness {
    let upstream = MockServer::start().await;
    let cp = MockServer::start().await;
    let bao = MockServer::start().await;
    let sealed = seal(ORG, SECRET, 1, &setup.value);
    let unbound = seal(ORG, UNBOUND, 1, &setup.value);
    let dead = seal(ORG, DEAD, 1, &setup.value);
    let user = seal(ORG, USER, 1, USER_VALUE);
    for (id, s) in [
        (SECRET, &sealed),
        (UNBOUND, &unbound),
        (DEAD, &dead),
        (USER, &user),
    ] {
        Mock::given(method("GET"))
            .and(path(format!(
                "/internal/v1/secrets/{id}/versions/1/material"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(s.json(id, 1)))
            .mount(&cp)
            .await;
    }
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&cp)
        .await;
    for s in [&sealed, &unbound, &dead, &user] {
        let bao_resp = if setup.bao_ok {
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": { "plaintext": B64.encode(s.dek) }
            }))
        } else {
            ResponseTemplate::new(500).set_body_string("internal error")
        };
        Mock::given(method("POST"))
            .and(path("/v1/transit/decrypt/gateway"))
            .and(body_string_contains(s.transit_ciphertext()))
            .respond_with(bao_resp)
            .mount(&bao)
            .await;
    }

    let port = upstream.address().port();
    let dead_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let resolver = Arc::new(StubResolver::with(&[
        ("upstream.test", "127.0.0.1".parse().unwrap()),
        ("internal.test", "127.0.0.1".parse().unwrap()),
        ("dead.test", "127.0.0.1".parse().unwrap()),
        // Passes the address guard, never answers: the retired 6to4 relay address (RFC 7526), which
        // nobody can be given. The guard refuses the documentation ranges.
        ("pin.test", "192.88.99.1".parse().unwrap()),
    ]));
    let bindings = Bindings {
        org_id: ORG,
        bindings: vec![
            match setup.secret_binding {
                Some(make) => make(
                    format!("http://upstream.test:{port}"),
                    format!("http://upstream.test:{port}"),
                ),
                None => binding(SECRET, format!("http://upstream.test:{port}"), true),
            },
            binding(INTERNAL, format!("http://internal.test:{port}"), false),
            binding(DEAD, format!("http://dead.test:{dead_port}"), true),
        ],
        aws_bindings: Vec::new(),
        gcp_bindings: Vec::new(),
        ssh_bindings: Vec::new(),
        pg: Vec::new(),
        git_bindings: Vec::new(),
        mcp_upstreams: Vec::new(),
    };
    let control_plane =
        ControlPlane::new(cp.uri().parse().unwrap(), ORG, "s".repeat(32).into()).unwrap();
    let transit = OpenBaoTransit::new(&bao.uri(), key(), BaoToken::new("bao".to_owned())).unwrap();
    let decryptor = Decryptor::new(
        ORG,
        Arc::new(control_plane),
        Arc::new(transit),
        Arc::new(DekCache::new(CacheSettings::default())),
    );
    let audit = Arc::new(MemoryAudit {
        fail: setup.audit_fails,
        fail_attempts: setup.attempt_fails,
        fail_outcomes_first: Mutex::new(setup.outcome_fails_first),
        ..MemoryAudit::default()
    });
    let signer = signer();
    let auth = Arc::new(AgentAuth::new(
        ORG,
        Arc::new(StubJwks::with(vec![signer.jwk().clone()])),
        JwksSettings::default(),
    ));
    let token = signer.sign(&agent_claims(ORG, AUDIENCE, 600)).unwrap();
    // By default the agent may relay every test secret; tests that need fewer replace the set
    // before their first call.
    let grants = Arc::new(StubGrants::default());
    grants.set(
        AGENT,
        [SECRET, INTERNAL, DEAD, UNBOUND]
            .into_iter()
            .map(|id| grant(id, "TEST", None))
            .collect(),
    );
    let cache = GrantCache::new(
        grants.clone(),
        GrantCacheSettings {
            ttl: setup.grant_ttl,
            ..GrantCacheSettings::default()
        },
    );
    let sink: Arc<dyn AuditSink> = match setup.audit {
        Some(a) => a,
        None => audit.clone(),
    };
    let mut mcp = crate::mcp_endpoint::McpEndpoint::new(auth.clone(), &["gateway.test".to_owned()])
        .with_tool_settings(
            setup
                .mcp_tools
                .iter()
                .map(|(n, on)| ((*n).to_owned(), *on))
                .collect(),
        );
    if let Some(source) = setup.settings_source {
        mcp = mcp.with_settings_source(source);
    }
    if let Some(clients) = setup.clients.clone() {
        mcp = mcp.with_clients(clients);
    }
    let mut relay = Relay::new(
        auth,
        Arc::new(cache),
        bindings,
        decryptor,
        resolver.clone(),
        sink,
        setup.options,
    );
    if let Some(clients) = setup.clients {
        relay = relay.with_revoked_agents(clients);
    }
    if let Some(pinner) = setup.pinner {
        relay = relay.with_pinner(pinner);
    }
    if let Some(approvals) = setup.approvals {
        let links = crate::mcp_upstream::elicit::Elicitation::new(
            crate::mcp_upstream::elicit::Sealer::new(b"test"),
            Some("https://console.test/".parse().unwrap()),
        );
        relay = relay
            .with_approvals(approvals)
            .with_console_links(Arc::new(links));
    }
    if let Some(backend) = setup.short_lived {
        relay = relay.with_short_lived(
            crate::short_lived::ShortLivedStore::for_deployment(true).with_backend(backend),
        );
    }
    relay = relay.with_internal_hosts(Arc::new(
        InternalHosts::parse(setup.internal_hosts).unwrap(),
    ));
    let relay = Arc::new(relay);
    let app = app::build(
        AppState::new(Arc::new(ReadyFlag::new(true)))
            .with_relay(relay.clone())
            .with_mcp(mcp),
    );
    Harness {
        app,
        relay,
        upstream,
        cp,
        bao,
        audit,
        resolver,
        grants,
        dead_port,
        signer,
        token,
    }
}

impl Harness {
    fn origin(&self) -> String {
        format!("http://upstream.test:{}", self.upstream.address().port())
    }

    /// The origin bound to [`DEAD`]: a port where nothing listens.
    fn dead_origin(&self) -> String {
        format!("http://dead.test:{}", self.dead_port)
    }

    async fn call(&self, token: Option<&str>, body: serde_json::Value) -> (StatusCode, Vec<u8>) {
        let mut req = Request::post("/v1/relay").header("content-type", "application/json");
        if let Some(t) = token {
            req = req.header("authorization", format!("Bearer {t}"));
        }
        let resp = self
            .app
            .clone()
            .oneshot(req.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let mut raw = Vec::new();
        for (n, v) in resp.headers() {
            raw.extend_from_slice(n.as_str().as_bytes());
            raw.extend_from_slice(b": ");
            raw.extend_from_slice(v.as_bytes());
            raw.push(b'\n');
        }
        raw.extend_from_slice(&resp.into_body().collect().await.unwrap().to_bytes());
        (status, raw)
    }

    async fn relay_get(&self, secret: Uuid, url: &str) -> (StatusCode, Vec<u8>) {
        self.call(
            Some(self.token.as_str()),
            serde_json::json!({ "secret_id": secret, "version": 1, "method": "GET", "url": url }),
        )
        .await
    }

    async fn hits(server: &MockServer) -> usize {
        server.received_requests().await.unwrap_or_default().len()
    }

    async fn kms_calls(&self) -> usize {
        Self::hits(&self.bao).await
    }

    /// The final outcome of each audited call: every `relay.outcome` and `relay.denied`
    /// event, in order (attempts left out).
    fn outcomes(&self) -> Vec<&'static str> {
        self.closing().iter().map(|(o, _)| o.as_str()).collect()
    }

    /// `(outcome, event)` for every `relay.outcome` and `relay.denied` event.
    fn closing(&self) -> Vec<(Outcome, RelayEvent)> {
        self.audit
            .events()
            .into_iter()
            .filter_map(|e| match e.kind {
                EventKind::Attempt => None,
                EventKind::Outcome(o) | EventKind::Denied(o) => Some((o, e)),
                EventKind::GitFetch(_)
                | EventKind::GitPush(_)
                | EventKind::GitDenied(_)
                | EventKind::SshSigned
                | EventKind::SshDenied(_)
                | EventKind::DbDenied(_)
                | EventKind::DbOpened
                | EventKind::DbClosed(_)
                | EventKind::CredentialIssued => None,
            })
            .collect()
    }

    /// Every outcome closes the attempt before it, and every attempt is closed.
    fn assert_attempts_closed(&self) {
        let mut open = None;
        for (id, e) in self.audit.stored() {
            match e.kind {
                EventKind::Attempt => {
                    assert!(open.is_none(), "attempt left open");
                    open = Some(id);
                }
                EventKind::Outcome(_) => {
                    assert_eq!(e.attempt_id, open.take(), "outcome names its attempt");
                }
                EventKind::Denied(o) => {
                    assert!(o.is_denial());
                    assert!(e.attempt_id.is_none());
                }
                EventKind::GitFetch(_)
                | EventKind::GitPush(_)
                | EventKind::GitDenied(_)
                | EventKind::SshSigned
                | EventKind::SshDenied(_)
                | EventKind::DbDenied(_)
                | EventKind::DbOpened
                | EventKind::DbClosed(_)
                | EventKind::CredentialIssued => {}
            }
        }
        assert!(open.is_none(), "attempt left open");
    }

    fn assert_audit_clean(&self) {
        let text = format!("{:?}", self.audit.stored());
        assert_clean("audit events", text.as_bytes());
        self.assert_attempts_closed();
    }
}

/// The JSON body part of a raw response (after the header lines).
fn envelope(raw: &[u8]) -> RelayResponse {
    let start = raw.iter().position(|&b| b == b'{').unwrap();
    serde_json::from_slice(&raw[start..]).unwrap()
}

fn injected() -> String {
    format!("Bearer {}", std::str::from_utf8(VALUE).unwrap())
}
