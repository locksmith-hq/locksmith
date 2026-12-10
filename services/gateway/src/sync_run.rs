//! Syncs to other systems (secrets-provider integrations, slice IN4): the gateway runs them.
//!
//! `POST /internal/v1/syncs/{sync_id}/run`, called by the control plane with the gateway service token and the org
//! header when someone runs a sync. The gateway reads the sync back from the control plane
//! (`GET /internal/v1/syncs/{sync_id}/spec`, served only while that sync is marked running): the provider, the
//! connection's settings, which secrets sign in, where to write, and the environment's secrets by id and version. It
//! opens those values exactly as the decrypt path does, writes them through the provider's adapter (`ls-providers`),
//! and answers with counts and remote names only. No value leaves this process except to the provider.
//!
//! Every call to the provider goes to a host its manifest allows (checked per request by the adapter), over a client
//! that follows no redirects and connects only to public addresses: a name that resolves to a private, loopback,
//! link-local or metadata address is refused at connect time, and so is such an address written as a settings URL.
//! Every failure is a short code.

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use ls_providers::manifest::{Granularity, Manifest};
use ls_providers::runtime::{self, Deletion, Existing, Retry, SyncNames, SyncOptions};
use ls_providers::{AuthContext, HttpProvider, Provider, ProviderError, Scope, SecretBytes};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::decrypt::{
    CacheSettings, ControlPlane, Decryptor, DekCache, Internal, ORG_HEADER, Unwrapper,
};
use crate::egress::address_allowed;

/// The route, relative to the gateway's root.
pub const PATH: &str = "/internal/v1/syncs/{sync_id}/run";

/// Largest spec read from the control plane.
const MAX_SPEC: usize = 1024 * 1024;

/// Finds a provider's manifest by id. The built-in list in production; tests pass their own.
pub type ManifestLookup = Arc<dyn Fn(&str) -> Option<Arc<Manifest>> + Send + Sync>;

/// What the route needs. No `Debug`: the control-plane client holds the token.
#[derive(Clone)]
pub struct SyncState {
    pub control_plane: Arc<ControlPlane>,
    pub unwrapper: Arc<dyn Unwrapper>,
    /// A fixed-org gateway serves only its own org; the shared gateway serves every org.
    pub fixed_org: Option<Uuid>,
    pub manifests: ManifestLookup,
    /// Tests only: plain `http` and loopback addresses for a local fake provider.
    pub local_test_provider: bool,
}

impl SyncState {
    pub fn new(
        control_plane: Arc<ControlPlane>,
        unwrapper: Arc<dyn Unwrapper>,
        fixed_org: Option<Uuid>,
    ) -> Self {
        Self {
            control_plane,
            unwrapper,
            fixed_org,
            manifests: Arc::new(ls_providers::registry::find),
            local_test_provider: false,
        }
    }
}

#[derive(Deserialize)]
struct SpecCredential {
    field: String,
    secret_id: Option<Uuid>,
    version: Option<u32>,
    text: Option<String>,
}

#[derive(Deserialize)]
struct SpecSecret {
    name: String,
    secret_id: Uuid,
    version: u32,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct SpecOptions {
    prefix: String,
    suffix: String,
    granularity: Option<Granularity>,
    blob_name: Option<String>,
    existing: Existing,
    deletion: Deletion,
}

#[derive(Deserialize)]
struct Spec {
    sync_id: Uuid,
    provider: String,
    auth_method: String,
    #[serde(default)]
    config: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    credentials: Vec<SpecCredential>,
    #[serde(default)]
    scope: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    options: SpecOptions,
    environment_name: String,
    project_name: String,
    #[serde(default)]
    entries: Vec<SpecSecret>,
    #[serde(default)]
    managed: Vec<String>,
}

#[derive(Serialize, Default)]
struct FailedKey {
    name: String,
    reason: &'static str,
}

/// The answer: counts and names, never a value.
#[derive(Serialize, Default)]
struct RunReport {
    sync_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<&'static str>,
    created: usize,
    updated: usize,
    deleted: usize,
    unchanged: usize,
    skipped: usize,
    failed: Vec<FailedKey>,
    managed: Vec<String>,
}

pub fn router(state: SyncState) -> Router {
    Router::new().route(PATH, post(run)).with_state(state)
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

async fn run(
    State(state): State<SyncState>,
    Path(sync_id): Path<Uuid>,
    headers: HeaderMap,
) -> Response {
    match bearer(&headers) {
        Some(t) if state.control_plane.is_service_token(t) => {}
        _ => return StatusCode::UNAUTHORIZED.into_response(),
    }
    let Some(org) = headers
        .get(ORG_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| Uuid::try_parse(v).ok())
    else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if state.fixed_org.is_some_and(|fixed| fixed != org) {
        return StatusCode::NOT_FOUND.into_response();
    }
    // The control plane waits `RUN_LIMIT` plus a margin. Writes stop at `WRITE_DEADLINE` and report the keys left, so a
    // run nearly always answers with what it wrote; the outer limit only catches a listing that hangs.
    let outcome = tokio::time::timeout(RUN_LIMIT, carry_out(&state, org, sync_id))
        .await
        .unwrap_or(Err("transient"));
    let report = match outcome {
        Ok(r) => r,
        Err(code) => RunReport {
            sync_id,
            error: Some(code),
            ..RunReport::default()
        },
    };
    tracing::info!(
        org.id = %org,
        sync.id = %sync_id,
        error = report.error.unwrap_or("none"),
        created = report.created,
        updated = report.updated,
        deleted = report.deleted,
        failed = report.failed.len(),
        "sync ran"
    );
    Json(report).into_response()
}

/// A connect-time resolver that refuses any name with a non-public address.
struct PublicOnly {
    allow_private: bool,
}

impl reqwest::dns::Resolve for PublicOnly {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let allow_private = self.allow_private;
        Box::pin(async move {
            let addrs: Vec<SocketAddr> =
                tokio::net::lookup_host((name.as_str(), 0)).await?.collect();
            if addrs.is_empty() || !addrs.iter().all(|a| address_allowed(a.ip(), allow_private)) {
                return Err("address not allowed".into());
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

fn client(allow_private: bool) -> Result<reqwest::Client, &'static str> {
    ls_http::builder()
        .map_err(|_| "setup")?
        .connect_timeout(Duration::from_secs(5))
        .timeout(CALL_LIMIT)
        .dns_resolver(PublicOnly { allow_private })
        .build()
        .map_err(|_| "setup")
}

/// A settings URL whose host is an IP address must be a public one (a name is checked when it connects).
fn config_hosts_allowed(
    config: &std::collections::BTreeMap<String, String>,
    allow_private: bool,
) -> bool {
    config.values().all(|v| match url::Url::parse(v) {
        Ok(u) => match u.host() {
            Some(url::Host::Ipv4(ip)) => address_allowed(IpAddr::V4(ip), allow_private),
            Some(url::Host::Ipv6(ip)) => address_allowed(IpAddr::V6(ip), allow_private),
            _ => true,
        },
        Err(_) => true,
    })
}

fn text(v: SecretBytes) -> Result<Zeroizing<String>, &'static str> {
    std::str::from_utf8(v.expose())
        .map(|s| Zeroizing::new(s.to_owned()))
        .map_err(|_| "invalid")
}

/// One provider call at most.
const CALL_LIMIT: Duration = Duration::from_secs(10);
/// No write starts after this, counted from the start of the run.
const WRITE_DEADLINE: Duration = Duration::from_secs(35);
/// The whole run; the control plane waits longer than this (`ls_control_plane::sync_run`).
const RUN_LIMIT: Duration = Duration::from_secs(50);

async fn carry_out(state: &SyncState, org: Uuid, sync_id: Uuid) -> Result<RunReport, &'static str> {
    let started = tokio::time::Instant::now();
    let cp = Arc::new(state.control_plane.for_org(org));
    let body = cp
        .internal_get(&format!("internal/v1/syncs/{sync_id}/spec"), MAX_SPEC)
        .await
        .map_err(|e| match e {
            Internal::NotFound => "not_found",
            _ => "spec",
        })?;
    let spec: Spec = serde_json::from_slice(&body).map_err(|_| "spec")?;
    if spec.sync_id != sync_id {
        return Err("spec");
    }
    let manifest = (state.manifests)(&spec.provider).ok_or("unsupported")?;
    if !manifest.capabilities.sync_out {
        return Err("unsupported");
    }
    if !config_hosts_allowed(&spec.config, state.local_test_provider) {
        return Err("egress_denied");
    }

    let decryptor = Decryptor::new(
        org,
        cp.clone(),
        state.unwrapper.clone(),
        Arc::new(DekCache::new(CacheSettings::default())),
    );
    let mut auth = AuthContext::new(&spec.auth_method);
    for c in &spec.credentials {
        let value = match (c.secret_id, c.version, &c.text) {
            (Some(id), Some(v), _) => text(decryptor.decrypt(id, v).await.map_err(|_| "decrypt")?)?,
            (None, _, Some(v)) => Zeroizing::new(v.clone()),
            _ => return Err("spec"),
        };
        auth = auth.with(&c.field, value);
    }
    let mut desired: Vec<(String, SecretBytes)> = Vec::with_capacity(spec.entries.len());
    for s in &spec.entries {
        let value = decryptor
            .decrypt(s.secret_id, s.version)
            .await
            .map_err(|_| "decrypt")?;
        desired.push((s.name.clone(), value));
    }

    let mut provider =
        HttpProvider::new(manifest.clone(), client(state.local_test_provider)?, auth)
            .map_err(|e| e.slug())?;
    if state.local_test_provider {
        provider = provider.allow_http_for_tests();
    }
    let mut scope = Scope::new();
    for (k, v) in &spec.scope {
        scope = scope.field(k, v);
    }
    for (k, v) in &spec.config {
        scope = scope.config(k, v);
    }
    let remote = match provider.list(&scope).await {
        Ok(r) => r,
        // A provider with no listing: every key is written, nothing is detected as existing.
        Err(ProviderError::Unsupported) => Vec::new(),
        Err(e) => return Err(e.slug()),
    };
    let opts = SyncOptions {
        prefix: spec.options.prefix,
        suffix: spec.options.suffix,
        granularity: spec.options.granularity.unwrap_or(Granularity::PerKey),
        blob_name: spec.options.blob_name,
        existing: spec.options.existing,
        deletion: spec.options.deletion,
        take_over: BTreeSet::new(),
    };
    let names = SyncNames {
        env: spec.environment_name,
        project: spec.project_name,
    };
    let managed: BTreeSet<String> = spec.managed.into_iter().collect();
    let plan = runtime::plan_sync(&manifest, &opts, &names, &desired, &remote, None, &managed)
        .map_err(|e| e.slug())?;
    let report = runtime::apply_sync(
        &provider,
        &scope,
        &plan,
        &desired,
        &managed,
        Retry {
            max_wait: CALL_LIMIT,
            deadline: Some(started + WRITE_DEADLINE),
            ..Retry::default()
        },
    )
    .await
    .map_err(|e| e.slug())?;
    Ok(RunReport {
        sync_id,
        error: None,
        created: report.created,
        updated: report.updated,
        deleted: report.deleted,
        unchanged: report.unchanged,
        skipped: report.skipped,
        failed: report
            .failed
            .into_iter()
            .map(|(name, e)| FailedKey {
                name,
                reason: e.slug(),
            })
            .collect(),
        managed: report.managed.into_iter().collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decrypt::testkit;
    use axum::body::Body;
    use axum::http::Request;
    use secrecy::SecretString;
    use std::collections::BTreeMap;
    use std::sync::Mutex;
    use tower::ServiceExt;
    use url::Url;
    use wiremock::matchers::{header, method, path, path_regex};
    use wiremock::{Mock, MockServer, Respond, ResponseTemplate};

    const TOKEN: &str = "test-only-gateway-service-token-0123456789";
    const ORG: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000000a1);
    const SECRET: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000000b2);
    const SYNC: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000000d4);

    /// A provider that keeps what it is sent: key -> value.
    #[derive(Clone, Default)]
    struct Store(Arc<Mutex<BTreeMap<String, String>>>);

    impl Respond for Store {
        fn respond(&self, req: &wiremock::Request) -> ResponseTemplate {
            let mut s = self.0.lock().unwrap();
            let key = req
                .url
                .path()
                .rsplit('/')
                .next()
                .unwrap_or_default()
                .to_owned();
            match req.method.as_str() {
                "GET" => ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "items": s.keys().map(|k| serde_json::json!({ "name": k })).collect::<Vec<_>>(),
                })),
                "PUT" => {
                    let b: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                    s.insert(key, b["value"].as_str().unwrap().to_owned());
                    ResponseTemplate::new(200)
                }
                "DELETE" => {
                    s.remove(&key);
                    ResponseTemplate::new(204)
                }
                _ => ResponseTemplate::new(400),
            }
        }
    }

    fn manifest() -> Arc<Manifest> {
        Arc::new(
            Manifest::parse(
                r#"
id = "fake"
name = "Fake"
category = "hosting"
egress = ["config:url"]
base_url = "{{config.url}}"
config = [{ name = "url", label = "URL" }]
scope = { fields = [{ name = "app", label = "App" }] }

[capabilities]
sync_out = true
delete = true
write_only = true

[[auth]]
method = "api-key"
fields = [{ name = "token", label = "Token", secret = true }]
headers = { Authorization = "Bearer {{auth.token}}" }

[ops.list]
request = { path = "/apps/{{scope.app}}/env" }
items = "$.items[*]"
key = "$.name"

[ops.put]
request = { method = "PUT", path = "/apps/{{scope.app}}/env/{{key}}", body = { value = "{{value}}" } }

[ops.delete]
request = { method = "DELETE", path = "/apps/{{scope.app}}/env/{{key}}" }
"#,
            )
            .unwrap(),
        )
    }

    /// The control plane (spec and material) and the provider, on one fake server; the token secret and one value.
    async fn app(server: &MockServer, provider_url: &str, managed: &[&str]) -> (Router, Store) {
        // One sealed value serves as both the sign-in token and the synced secret: the fake KMS has one key.
        let sealed = testkit::seal(ORG, SECRET, 2, b"canary-sync-value");
        Mock::given(method("GET"))
            .and(path(format!("/internal/v1/syncs/{SYNC}/spec")))
            .and(header("x-locksmith-org", ORG.to_string().as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "sync_id": SYNC,
                "provider": "fake",
                "auth_method": "api-key",
                "config": { "url": provider_url },
                "credentials": [{ "field": "token", "secret_id": SECRET, "version": 2 }],
                "scope": { "app": "web" },
                "options": { "prefix": "{env}_" },
                "environment_name": "PROD",
                "project_name": "shop",
                "entries": [{ "name": "API_KEY", "secret_id": SECRET, "version": 2 }],
                "managed": managed,
            })))
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/internal/v1/secrets/{SECRET}/versions/2/material"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(sealed.json(SECRET, 2)))
            .mount(server)
            .await;
        let store = Store::default();
        Mock::given(path_regex("^/apps/web/env.*"))
            .and(header("authorization", "Bearer canary-sync-value"))
            .respond_with(store.clone())
            .mount(server)
            .await;
        let cp = ControlPlane::new(
            Url::parse(&server.uri()).unwrap(),
            Uuid::nil(),
            SecretString::from(TOKEN),
        )
        .unwrap();
        let mut state = SyncState::new(
            Arc::new(cp),
            Arc::new(testkit::FakeKms {
                dek: Some(sealed.dek),
                calls: Default::default(),
            }),
            None,
        );
        state.manifests = Arc::new(|id| (id == "fake").then(manifest));
        state.local_test_provider = true;
        (router(state), store)
    }

    fn request(token: Option<&str>) -> Request<Body> {
        let mut b = Request::post(format!("/internal/v1/syncs/{SYNC}/run"))
            .header("x-locksmith-org", ORG.to_string());
        if let Some(t) = token {
            b = b.header("authorization", format!("Bearer {t}"));
        }
        b.body(Body::empty()).unwrap()
    }

    async fn report(app: Router) -> serde_json::Value {
        let resp = app.oneshot(request(Some(TOKEN))).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let text = String::from_utf8(body.to_vec()).unwrap();
        assert!(
            !text.contains("canary-sync-value"),
            "the answer carries no value"
        );
        serde_json::from_str(&text).unwrap()
    }

    #[tokio::test]
    async fn writes_the_environment_and_deletes_what_it_managed_and_no_longer_has() {
        let server = MockServer::start().await;
        let (app, store) = app(&server, &server.uri(), &["PROD_OLD"]).await;
        store
            .0
            .lock()
            .unwrap()
            .insert("PROD_OLD".into(), "x".into());
        store.0.lock().unwrap().insert("THEIRS".into(), "y".into());
        let r = report(app).await;
        assert_eq!(r["error"], serde_json::Value::Null);
        assert_eq!(
            (r["created"].as_u64(), r["deleted"].as_u64()),
            (Some(1), Some(1))
        );
        assert_eq!(r["managed"], serde_json::json!(["PROD_API_KEY"]));
        let s = store.0.lock().unwrap();
        assert_eq!(
            s.get("PROD_API_KEY").map(String::as_str),
            Some("canary-sync-value")
        );
        assert!(!s.contains_key("PROD_OLD"));
        assert_eq!(
            s.get("THEIRS").map(String::as_str),
            Some("y"),
            "an entry it did not write stays"
        );
    }

    #[tokio::test]
    async fn refuses_without_the_token_and_reports_a_private_settings_address() {
        let server = MockServer::start().await;
        let (first, _) = app(&server, &server.uri(), &[]).await;
        let resp = first.oneshot(request(None)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        let server = MockServer::start().await;
        let (metadata, _) = app(&server, "http://169.254.169.254", &[]).await;
        assert_eq!(report(metadata).await["error"], "egress_denied");
    }

    #[tokio::test]
    async fn the_public_only_client_refuses_loopback_names() {
        let server = MockServer::start().await;
        let url = server.uri().replace("127.0.0.1", "localhost");
        let resp = client(false).unwrap().get(url).send().await;
        assert!(resp.is_err());
    }
}
