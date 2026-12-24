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
//! that follows no redirects and connects only to public addresses and the install's internal hosts
//! (`LOCKSMITH_INTERNAL_HOSTS`, as for a saved relay binding): any other name that resolves to a private, loopback,
//! link-local or metadata address is refused at connect time (`egress_denied`), and so is such an address written as a
//! settings URL. Every failure is a short code.
//!
//! Before it writes, the run reads the values a provider already holds for the keys this sync manages, when the
//! provider can return them, so a key whose value did not change is counted as unchanged and not written again.

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::Json;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use ls_providers::manifest::{Granularity, Manifest};
use ls_providers::runtime::{self, Deletion, Existing, Retry, SyncNames, SyncOptions};
use ls_providers::{AuthContext, Choice, ProviderError, Scope, SecretBytes};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::decrypt::{CacheSettings, ControlPlane, Decryptor, DekCache, Internal, Unwrapper};
use crate::egress::address_allowed;
use crate::internal_hosts::InternalHosts;

/// The route, relative to the gateway's root.
pub const PATH: &str = "/internal/v1/syncs/{sync_id}/run";
/// Connect means verified (CV-1): sign in with a connection the control plane is about to save.
pub const CHECK_PATH: &str = "/internal/v1/integration-checks/{check_id}/run";
/// A whole check: one call of at most [`CALL_LIMIT`], with room for reading the spec and opening secrets.
const CHECK_LIMIT: Duration = Duration::from_secs(20);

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
    /// The install's internal hosts: a self-managed GitLab on a private address is reachable when it is listed.
    pub internal_hosts: Arc<InternalHosts>,
    /// The install's OAuth apps: an OAuth sign-in's expired access token is refreshed with its app.
    pub oauth_apps: Arc<crate::oauth_broker::Apps>,
    /// Where an `aws-role` sign-in's STS calls go.
    pub aws_trust: crate::aws_role::AwsTrust,
    /// The gateway's Google identity, and where Google Cloud sign-ins are traded for a token.
    pub gcp_trust: crate::gcp_trust::GcpTrust,
    /// Google Cloud access with a cloud role; `None`: this gateway signs no identity tokens.
    pub gcp_access: Option<crate::gcp_calls::GcpAccess>,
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
            internal_hosts: Arc::new(InternalHosts::default()),
            oauth_apps: Arc::new(crate::oauth_broker::Apps::default()),
            aws_trust: crate::aws_role::AwsTrust::default(),
            gcp_trust: crate::gcp_trust::GcpTrust::default(),
            gcp_access: None,
        }
    }

    /// Send `aws-role` sign-ins' STS calls here.
    pub fn with_aws_trust(mut self, trust: crate::aws_role::AwsTrust) -> Self {
        self.aws_trust = trust;
        self
    }

    /// Test cloud roles' Google Cloud access with this.
    pub fn with_gcp_access(mut self, access: Option<crate::gcp_calls::GcpAccess>) -> Self {
        self.gcp_access = access;
        self
    }

    /// Refresh OAuth sign-ins with these apps.
    pub fn with_oauth_apps(mut self, apps: Arc<crate::oauth_broker::Apps>) -> Self {
        self.oauth_apps = apps;
        self
    }

    /// Syncs may reach these internal hosts too.
    pub fn with_internal_hosts(mut self, hosts: Arc<InternalHosts>) -> Self {
        self.internal_hosts = hosts;
        self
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
    #[serde(default)]
    connection_id: Option<Uuid>,
    #[serde(default)]
    sync_public_id: String,
    #[serde(default)]
    org_public_id: String,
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
    /// An owner or admin set where the connection points: only then may the sync reach a host on
    /// the internal list, as a relay reaches one only through a binding an owner or admin saved.
    #[serde(default)]
    internal_allowed: bool,
    /// Set while a person imports (`skip` or `overwrite`): read the other system into the environment instead.
    #[serde(default)]
    import: Option<String>,
    #[serde(default)]
    environment_id: Option<Uuid>,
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
    /// Each secret whose value this run wrote, for the control plane's ledger: ids and versions, never a value.
    written: Vec<WrittenSecret>,
}

#[derive(Serialize)]
struct WrittenSecret {
    secret_id: Uuid,
    version: u32,
    /// `created` or `updated` on the provider.
    change: &'static str,
}

/// The secrets behind what an apply wrote: a key's own secret, or every secret for the JSON blob that holds them all.
fn written_secrets(written: &[runtime::Written], entries: &[SpecSecret]) -> Vec<WrittenSecret> {
    let mut out = Vec::new();
    for w in written {
        let change = if w.created { "created" } else { "updated" };
        for e in entries {
            if w.local.as_deref().is_none_or(|l| l == e.name) {
                out.push(WrittenSecret {
                    secret_id: e.secret_id,
                    version: e.version,
                    change,
                });
            }
        }
    }
    out
}

pub fn router(state: SyncState) -> Router {
    Router::new()
        .route(PATH, post(run))
        .route(CHECK_PATH, post(check))
        .with_state(state)
}

/// What the control plane serves for a check: a connection that is not saved yet. Ids, names and settings only.
#[derive(Deserialize)]
struct CheckSpec {
    check_id: Uuid,
    #[serde(default)]
    org_public_id: String,
    provider: String,
    auth_method: String,
    #[serde(default)]
    config: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    credentials: Vec<SpecCredential>,
    #[serde(default)]
    scope: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    internal_allowed: bool,
    /// Set when the console asks for a picker's choices (`ops.options`) rather than a check.
    #[serde(default)]
    options_field: Option<String>,
    /// The saved connection whose own sign-in the check uses.
    #[serde(default)]
    connection_id: Option<Uuid>,
}

/// The answer: the check, and a fixed reason when it did not pass. Never the provider's own text. A picker's run
/// carries its choices: ids and names, never a value.
#[derive(Serialize)]
struct CheckReport {
    check_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    choices: Option<Vec<Choice>>,
}

/// `POST /internal/v1/integration-checks/{check_id}/run`: the provider's one read-only check call, with the
/// connection's settings and sign-in, through the same egress rules as a sync run. Nothing is written anywhere.
async fn check(
    State(state): State<SyncState>,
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
    let org_ref = std::sync::Mutex::new(String::from("-"));
    let (choices, error) = match tokio::time::timeout(
        CHECK_LIMIT,
        carry_out_check(&state, org, check_id, &org_ref),
    )
    .await
    .unwrap_or(Err("transient"))
    {
        Ok(choices) => (choices, None),
        Err(e) => (None, Some(e)),
    };
    let org_ref = org_ref.lock().map(|g| g.clone()).unwrap_or_default();
    tracing::info!(
        org_id = %org_ref,
        outcome = error.unwrap_or("ok"),
        picker = choices.is_some(),
        "integration connection checked"
    );
    Json(CheckReport {
        check_id,
        error,
        choices,
    })
    .into_response()
}

async fn carry_out_check(
    state: &SyncState,
    org: Uuid,
    check_id: Uuid,
    org_ref: &std::sync::Mutex<String>,
) -> Result<Option<Vec<Choice>>, &'static str> {
    let cp = Arc::new(state.control_plane.for_org(org));
    let body = cp
        .internal_get(
            &format!("internal/v1/integration-checks/{check_id}"),
            MAX_SPEC,
        )
        .await
        .map_err(|e| match e {
            // Gone, already read or past its minute: not the provider's answer, so not `not_found`.
            Internal::NotFound => "expired",
            _ => "spec",
        })?;
    let spec: CheckSpec = serde_json::from_slice(&body).map_err(|_| "spec")?;
    if spec.check_id != check_id {
        return Err("spec");
    }
    if let Ok(mut g) = org_ref.lock() {
        *g = spec.org_public_id.clone();
    }
    if spec.provider == ls_providers::AGENT_AWS_ROLE {
        return try_agent_role(state, &spec.config).await.map(|()| None);
    }
    if spec.provider == ls_providers::AGENT_GCP_ACCESS {
        let access = state.gcp_access.as_ref().ok_or("not_configured")?;
        let field = |name: &str| spec.config.get(name).cloned().unwrap_or_default();
        let binding = crate::gcp_calls::GcpBinding {
            secret_id: check_id,
            provider: field("provider"),
            service_account: spec.config.get("service_account").cloned(),
            vend: false,
            workspace: spec.org_public_id.clone(),
            subject: field("subject"),
        };
        binding.validate().map_err(|_| "spec")?;
        return access.check(&binding).await.map(|()| None);
    }
    let manifest = (state.manifests)(&spec.provider).ok_or("unsupported")?;
    let internal = if spec.internal_allowed {
        state.internal_hosts.clone()
    } else {
        Arc::new(InternalHosts::default())
    };
    if !config_hosts_allowed(&spec.config, state.local_test_provider, &internal) {
        return Err("egress_denied");
    }
    let refused = Arc::new(AtomicBool::new(false));
    let decryptor = Decryptor::new(
        org,
        cp.clone(),
        state.unwrapper.clone(),
        Arc::new(DekCache::new(CacheSettings::default())),
    );
    let auth = sign_in(
        state,
        SignIn {
            cp: &cp,
            org,
            decryptor: &decryptor,
            manifest: &manifest,
            auth_method: &spec.auth_method,
            connection_id: spec.connection_id,
            credentials: &spec.credentials,
            org_public_id: &spec.org_public_id,
            config: &spec.config,
        },
    )
    .await?;
    let http = client(state.local_test_provider, internal, refused.clone())?;
    let provider = ls_providers::build(manifest, http, auth, state.local_test_provider)
        .map_err(|e| e.slug())?;
    let mut scope = Scope::new();
    for (k, v) in &spec.scope {
        scope = scope.field(k, v);
    }
    for (k, v) in &spec.config {
        scope = scope.config(k, v);
    }
    let refusal = |e: ProviderError| {
        if refused.load(Ordering::Relaxed) {
            "egress_denied"
        } else {
            e.slug()
        }
    };
    match &spec.options_field {
        Some(field) => provider
            .options(field, &scope)
            .await
            .map(Some)
            .map_err(refusal),
        None => provider.check(&scope).await.map(|()| None).map_err(refusal),
    }
}

/// Assumes the role behind a cloud role once, as an agent's call would, and drops the credentials. They could do
/// nothing anyway: the session's policy denies every action.
async fn try_agent_role(
    state: &SyncState,
    config: &std::collections::BTreeMap<String, String>,
) -> Result<(), &'static str> {
    let field = |name: &str| {
        config
            .get(name)
            .filter(|v| !v.is_empty())
            .cloned()
            .ok_or("spec")
    };
    let role = crate::aws_role::Assume {
        role_arn: field("role_arn")?,
        region: field("region")?,
        external_id: field("external_id")?,
        session_name: crate::aws_role::TEST_SESSION_NAME.to_owned(),
        policy: Some(crate::aws_role::DENY_ALL.to_owned()),
        duration_secs: crate::aws_role::SESSION_SECS,
    };
    let http = client(
        state.local_test_provider,
        Arc::new(InternalHosts::default()),
        Arc::new(AtomicBool::new(false)),
    )?;
    crate::aws_role::assume_role(&state.aws_trust, &http, role)
        .await
        .map(|_| ())
}

async fn run(
    State(state): State<SyncState>,
    Path(sync_id): Path<Uuid>,
    headers: HeaderMap,
) -> Response {
    let org = match state
        .control_plane
        .admit_internal(state.fixed_org, &headers)
    {
        Ok(org) => org,
        Err(status) => return status.into_response(),
    };
    // The control plane waits `RUN_LIMIT` plus a margin. Writes stop at `WRITE_DEADLINE` and report the keys left, so a
    // run nearly always answers with what it wrote; the outer limit only catches a listing that hangs.
    // The log names the sync and workspace by public id once the spec is read; never by uuid.
    let ids = std::sync::Mutex::new((String::from("-"), String::from("-")));
    let outcome = tokio::time::timeout(RUN_LIMIT, carry_out(&state, org, sync_id, &ids))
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
    let (org_ref, sync_ref) = ids.lock().map(|g| g.clone()).unwrap_or_default();
    tracing::info!(
        org_id = %org_ref,
        sync_id = %sync_ref,
        error = report.error.unwrap_or("none"),
        created = report.created,
        updated = report.updated,
        deleted = report.deleted,
        failed = report.failed.len(),
        "sync ran"
    );
    Json(report).into_response()
}

/// Whether a sync may connect to `ip` for a URL whose host is `name` (`None` for an IP literal): a public address,
/// or one of the install's internal hosts.
fn sync_address_allowed(
    ip: IpAddr,
    name: Option<&str>,
    allow_private: bool,
    internal: &InternalHosts,
) -> bool {
    address_allowed(ip, allow_private) || internal.permits(name, ip)
}

/// A connect-time resolver that refuses any name with a non-public address that is not an internal host. A refusal
/// is noted in `refused`, so the run can say why it failed.
struct PublicOnly {
    allow_private: bool,
    internal: Arc<InternalHosts>,
    refused: Arc<AtomicBool>,
}

impl reqwest::dns::Resolve for PublicOnly {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let allow_private = self.allow_private;
        let internal = self.internal.clone();
        let refused = self.refused.clone();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> =
                tokio::net::lookup_host((name.as_str(), 0)).await?.collect();
            let ok = |a: &SocketAddr| {
                sync_address_allowed(a.ip(), Some(name.as_str()), allow_private, &internal)
            };
            if addrs.is_empty() || !addrs.iter().all(ok) {
                if !addrs.is_empty() {
                    refused.store(true, Ordering::Relaxed);
                }
                return Err("address not allowed".into());
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

pub(crate) fn client(
    allow_private: bool,
    internal: Arc<InternalHosts>,
    refused: Arc<AtomicBool>,
) -> Result<reqwest::Client, &'static str> {
    crate::http_client::build_with_resolver(
        Duration::from_secs(5),
        CALL_LIMIT,
        PublicOnly {
            allow_private,
            internal,
            refused,
        },
    )
    .map_err(|_| "setup")
}

/// A settings URL whose host is an IP address must be a public one or an internal host (a name is checked when it
/// connects).
pub(crate) fn config_hosts_allowed(
    config: &std::collections::BTreeMap<String, String>,
    allow_private: bool,
    internal: &InternalHosts,
) -> bool {
    config.values().all(|v| match url::Url::parse(v) {
        Ok(u) => match u.host() {
            Some(url::Host::Ipv4(ip)) => {
                sync_address_allowed(IpAddr::V4(ip), None, allow_private, internal)
            }
            Some(url::Host::Ipv6(ip)) => {
                sync_address_allowed(IpAddr::V6(ip), None, allow_private, internal)
            }
            _ => true,
        },
        Err(_) => true,
    })
}

/// The connection's sign-in fields, opened: an OAuth sign-in's field is its access token, refreshed first when it is
/// about to expire; a GitHub App sign-in's is a token for its installation; a client credentials or service
/// account key sign-in's is a token for the customer's app or service account.
async fn sign_in(state: &SyncState, sign: SignIn<'_>) -> Result<AuthContext, &'static str> {
    let SignIn {
        cp,
        org,
        decryptor,
        manifest,
        auth_method,
        connection_id,
        credentials,
        org_public_id,
        config,
    } = sign;
    // An assumed role: the run's workspace is the external id, the gateway's own AWS identity signs the call.
    if auth_method == ls_providers::manifest::AuthMode::AwsRole.as_str() {
        let field = |name: &str| {
            credentials
                .iter()
                .find(|c| c.field == name)
                .and_then(|c| c.text.as_deref())
        };
        let role_arn = field("role_arn").ok_or("spec")?;
        let region = config.get("region").ok_or("spec")?;
        if org_public_id.is_empty() {
            return Err("spec");
        }
        let http = client(
            state.local_test_provider,
            Arc::new(InternalHosts::default()),
            Arc::new(AtomicBool::new(false)),
        )?;
        return crate::aws_role::sign_in(&state.aws_trust, &http, role_arn, region, org_public_id)
            .await;
    }
    // The customer's service account, whose name carries the run's workspace; the gateway's own Google identity signs.
    if auth_method == crate::gcp_trust::METHOD {
        let email = credentials
            .iter()
            .find(|c| c.field == crate::gcp_trust::FIELD)
            .and_then(|c| c.text.as_deref())
            .ok_or("spec")?;
        let http = client(
            state.local_test_provider,
            Arc::new(InternalHosts::default()),
            Arc::new(AtomicBool::new(false)),
        )?;
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        return crate::gcp_trust::sign_in(&state.gcp_trust, &http, email, org_public_id, now).await;
    }
    let oauth = auth_method == ls_providers::manifest::AuthMode::Oauth2.as_str();
    let github_app = auth_method == ls_providers::manifest::AuthMode::GithubApp.as_str();
    let http = if oauth || github_app {
        Some(client(
            state.local_test_provider,
            Arc::new(InternalHosts::default()),
            Arc::new(AtomicBool::new(false)),
        )?)
    } else {
        None
    };
    let mut auth = AuthContext::new(auth_method);
    for c in credentials {
        let value = match (c.secret_id, c.version, &c.text, &http) {
            // A GitHub App sign-in names the installation; a token for it is minted with the install's app.
            (Some(id), Some(v), _, Some(http)) if github_app => {
                let raw = decryptor.decrypt(id, v).await.map_err(|_| "decrypt")?;
                let installation =
                    crate::github_app::installation_of(raw.expose()).ok_or("invalid")?;
                drop(raw);
                let app = state.oauth_apps.github().ok_or("not_configured")?;
                app.installation_token(http, installation).await?
            }
            (Some(id), Some(v), _, Some(http)) => {
                let raw = decryptor.decrypt(id, v).await.map_err(|_| "decrypt")?;
                let refresher = crate::oauth_broker::Refresher {
                    cp,
                    unwrapper: state.unwrapper.as_ref(),
                    decryptor,
                    vendor: crate::oauth_broker::Vendor::Provider {
                        apps: &state.oauth_apps,
                        manifest,
                    },
                    org,
                    holder: connection_id.map(crate::oauth_broker::Holder::Connection),
                    http,
                };
                crate::oauth_broker::access_token(&refresher, id, raw).await?
            }
            (Some(id), Some(v), _, None) => {
                text(decryptor.decrypt(id, v).await.map_err(|_| "decrypt")?)?
            }
            (None, _, Some(v), _) => Zeroizing::new(v.clone()),
            _ => return Err("spec"),
        };
        auth = auth.with(&c.field, value);
    }
    // The customer's own app or service account: the adapter gets a short-lived token, never the app's secret or key.
    let client_credentials =
        auth_method == ls_providers::manifest::AuthMode::Oauth2ClientCredentials.as_str();
    if client_credentials || auth_method == crate::gcp_key::METHOD {
        let http = client(
            state.local_test_provider,
            Arc::new(InternalHosts::default()),
            Arc::new(AtomicBool::new(false)),
        )?;
        if !client_credentials {
            let now = time::OffsetDateTime::now_utc().unix_timestamp();
            return crate::gcp_key::sign_in(&http, &state.gcp_trust.google, &auth, now).await;
        }
        return crate::client_credentials::sign_in(
            &http,
            manifest,
            &auth,
            state.local_test_provider,
        )
        .await;
    }
    Ok(auth)
}

/// What [`sign_in`] opens.
struct SignIn<'a> {
    cp: &'a ControlPlane,
    org: Uuid,
    decryptor: &'a Decryptor,
    manifest: &'a Manifest,
    auth_method: &'a str,
    connection_id: Option<Uuid>,
    credentials: &'a [SpecCredential],
    /// The run's workspace: an assumed role's external id.
    org_public_id: &'a str,
    config: &'a std::collections::BTreeMap<String, String>,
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
/// Most managed keys whose current value is read to skip unchanged ones.
const MAX_COMPARED: usize = 200;

async fn carry_out(
    state: &SyncState,
    org: Uuid,
    sync_id: Uuid,
    ids: &std::sync::Mutex<(String, String)>,
) -> Result<RunReport, &'static str> {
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
    if let Ok(mut g) = ids.lock() {
        *g = (spec.org_public_id.clone(), spec.sync_public_id.clone());
    }
    let manifest = (state.manifests)(&spec.provider).ok_or("unsupported")?;
    let importing = match spec.import.as_deref() {
        None => None,
        Some("skip") => Some(false),
        Some("overwrite") => Some(true),
        Some(_) => return Err("spec"),
    };
    if importing.is_none() && !manifest.capabilities.sync_out {
        return Err("unsupported");
    }
    // The internal list counts only for a connection an owner or admin pointed somewhere.
    let internal = if spec.internal_allowed {
        state.internal_hosts.clone()
    } else {
        Arc::new(InternalHosts::default())
    };
    if !config_hosts_allowed(&spec.config, state.local_test_provider, &internal) {
        return Err("egress_denied");
    }
    let refused = Arc::new(AtomicBool::new(false));
    // A connection the resolver refused reads as `egress_denied`, not as a provider that did not answer.
    let why = |slug: &'static str| {
        if refused.load(Ordering::Relaxed) {
            "egress_denied"
        } else {
            slug
        }
    };

    let decryptor = Decryptor::new(
        org,
        cp.clone(),
        state.unwrapper.clone(),
        Arc::new(DekCache::new(CacheSettings::default())),
    );
    let auth = sign_in(
        state,
        SignIn {
            cp: &cp,
            org,
            decryptor: &decryptor,
            manifest: &manifest,
            auth_method: &spec.auth_method,
            connection_id: spec.connection_id,
            credentials: &spec.credentials,
            org_public_id: &spec.org_public_id,
            config: &spec.config,
        },
    )
    .await?;
    if let Some(overwrite) = importing {
        let http = client(state.local_test_provider, internal, refused.clone())?;
        let provider = ls_providers::build(manifest, http, auth, state.local_test_provider)
            .map_err(|e| e.slug())?;
        let mut scope = Scope::new();
        for (k, v) in &spec.scope {
            scope = scope.field(k, v);
        }
        for (k, v) in &spec.config {
            scope = scope.config(k, v);
        }
        let job = crate::sync_import::ImportJob {
            org,
            sync_id,
            environment_id: spec.environment_id.ok_or("spec")?,
            overwrite,
            prefix: &spec.options.prefix,
            suffix: &spec.options.suffix,
            env_name: &spec.environment_name,
            project_name: &spec.project_name,
            existing: spec
                .entries
                .iter()
                .map(|e| (e.name.clone(), e.secret_id, e.version))
                .collect(),
        };
        let done = crate::sync_import::import(
            &cp,
            state.unwrapper.as_ref(),
            &decryptor,
            provider.as_ref(),
            &scope,
            job,
            &why,
        )
        .await?;
        return Ok(RunReport {
            sync_id,
            created: done.created,
            updated: done.updated,
            unchanged: done.unchanged,
            skipped: done.skipped,
            ..RunReport::default()
        });
    }
    let mut desired: Vec<(String, SecretBytes)> = Vec::with_capacity(spec.entries.len());
    for s in &spec.entries {
        let value = decryptor
            .decrypt(s.secret_id, s.version)
            .await
            .map_err(|_| "decrypt")?;
        desired.push((s.name.clone(), value));
    }

    let http = client(state.local_test_provider, internal, refused.clone())?;
    let provider = ls_providers::build(manifest.clone(), http, auth, state.local_test_provider)
        .map_err(|e| e.slug())?;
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
        Err(e) => return Err(why(e.slug())),
    };
    let managed: BTreeSet<String> = spec.managed.into_iter().collect();
    // What the provider holds now for the keys this sync manages, when it can say: an unchanged value is not written
    // again. A provider that cannot return values (or fails to) has every managed key written, as before.
    let ours: Vec<_> = remote
        .iter()
        .filter(|k| managed.contains(&k.name))
        .take(MAX_COMPARED)
        .cloned()
        .collect();
    let remote_values: Option<std::collections::BTreeMap<String, SecretBytes>> =
        if ours.is_empty() || !manifest.capabilities.import {
            None
        } else {
            provider
                .get(&scope, &ours)
                .await
                .ok()
                .map(|items| items.into_iter().map(|i| (i.key.name, i.value)).collect())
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
    let plan = runtime::plan_sync(
        &manifest,
        &opts,
        &names,
        &desired,
        &remote,
        remote_values.as_ref(),
        &managed,
    )
    .map_err(|e| e.slug())?;
    let report = runtime::apply_sync(
        provider.as_ref(),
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
    .map_err(|e| why(e.slug()))?;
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
        written: written_secrets(&report.written, &spec.entries),
        managed: report.managed.into_iter().collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decrypt::testkit;
    use axum::body::Body;
    use axum::http::Request;
    use axum::http::StatusCode;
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
                    "items": s.iter().map(|(k, v)| serde_json::json!({ "name": k, "value": v })).collect::<Vec<_>>(),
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

    /// The fake provider; `values` makes it one whose listing returns values (as GitLab's does).
    fn manifest_of(values: bool) -> Arc<Manifest> {
        let text = if values {
            FAKE.replace("write_only = true", "import = true")
                .replace("key = \"$.name\"", "key = \"$.name\"\nvalue = \"$.value\"")
        } else {
            FAKE.to_owned()
        };
        Arc::new(Manifest::parse(&text).unwrap())
    }

    const FAKE: &str = r#"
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

[[auth]]
method = "oauth2"
fields = [{ name = "token", label = "Sign-in", secret = true }]
headers = { Authorization = "Bearer {{auth.token}}" }
authorization_url = "https://fake.test/authorize"
token_url = "https://fake.test/token"

[ops.check]
request = { path = "/apps/{{scope.app}}/env" }

[[ops.options]]
field = "app"
request = { path = "/apps" }
items = "$.apps[*]"
value = "$.id"
label = "$.name"

[ops.list]
request = { path = "/apps/{{scope.app}}/env" }
items = "$.items[*]"
key = "$.name"

[ops.put]
request = { method = "PUT", path = "/apps/{{scope.app}}/env/{{key}}", body = { value = "{{value}}" } }

[ops.delete]
request = { method = "DELETE", path = "/apps/{{scope.app}}/env/{{key}}" }
"#;

    /// The control plane (spec and material) and the provider, on one fake server; the token secret and one value.
    async fn app(server: &MockServer, provider_url: &str, managed: &[&str]) -> (Router, Store) {
        app_with(server, provider_url, managed, false).await
    }

    async fn app_with(
        server: &MockServer,
        provider_url: &str,
        managed: &[&str],
        values: bool,
    ) -> (Router, Store) {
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
        state.manifests = Arc::new(move |id| (id == "fake").then(|| manifest_of(values)));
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

    const CHECK: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000000e5);

    /// Serves check `CHECK` signing in with `credential` (a secret by id, or a plain text field).
    async fn check_answer(
        server: &MockServer,
        credential: serde_json::Value,
        url: &str,
    ) -> serde_json::Value {
        spec_answer(server, credential, url, None).await
    }

    async fn spec_answer(
        server: &MockServer,
        credential: serde_json::Value,
        url: &str,
        options_field: Option<&str>,
    ) -> serde_json::Value {
        Mock::given(method("GET"))
            .and(path(format!("/internal/v1/integration-checks/{CHECK}")))
            .and(header("x-locksmith-org", ORG.to_string().as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "check_id": CHECK,
                "org_public_id": "org_test",
                "provider": "fake",
                "auth_method": "api-key",
                "config": { "url": url },
                "credentials": [credential],
                "scope": { "app": "web" },
                "options_field": options_field,
            })))
            .mount(server)
            .await;
        let (app, store) = app(server, url, &[]).await;
        // Anything the right token does not open is refused, as a provider refuses a wrong token.
        Mock::given(path_regex("^/apps/"))
            .respond_with(ResponseTemplate::new(401))
            .mount(server)
            .await;
        let resp = app
            .oneshot(
                Request::post(format!("/internal/v1/integration-checks/{CHECK}/run"))
                    .header("x-locksmith-org", ORG.to_string())
                    .header("authorization", format!("Bearer {TOKEN}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let text = String::from_utf8(body.to_vec()).unwrap();
        assert!(
            !text.contains("canary-sync-value"),
            "the answer carries no value"
        );
        assert!(store.0.lock().unwrap().is_empty(), "a check writes nothing");
        serde_json::from_str(&text).unwrap()
    }

    #[tokio::test]
    async fn a_picker_lists_choices_with_the_sealed_credential() {
        let server = MockServer::start().await;
        let uri = server.uri();
        Mock::given(method("GET"))
            .and(path("/apps"))
            .and(header("authorization", "Bearer canary-sync-value"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "apps": [{ "id": "a2", "name": "web" }, { "id": "a1", "name": "api" }]
            })))
            .mount(&server)
            .await;
        let r = spec_answer(
            &server,
            serde_json::json!({ "field": "token", "secret_id": SECRET, "version": 2 }),
            &uri,
            Some("app"),
        )
        .await;
        assert_eq!(
            r,
            serde_json::json!({ "check_id": CHECK, "choices": [
                { "value": "a1", "label": "api" }, { "value": "a2", "label": "web" }
            ] })
        );
    }

    #[tokio::test]
    async fn an_oauth_sign_in_signs_in_with_the_access_token_of_its_sealed_token_set() {
        let server = MockServer::start().await;
        let uri = server.uri();
        let set = br#"{"access_token":"canary-oauth-access","refresh_token":"canary-refresh","expires_at":99999999999}"#;
        let sealed = testkit::seal(ORG, SECRET, 1, set);
        Mock::given(method("GET"))
            .and(path(format!("/internal/v1/integration-checks/{CHECK}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "check_id": CHECK,
                "provider": "fake",
                "auth_method": "oauth2",
                "config": { "url": uri },
                "credentials": [{ "field": "token", "secret_id": SECRET, "version": 1 }],
                "scope": { "app": "web" },
                "connection_id": Uuid::from_u128(77),
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/internal/v1/secrets/{SECRET}/versions/1/material"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(sealed.json(SECRET, 1)))
            .mount(&server)
            .await;
        Mock::given(path("/apps/web/env"))
            .and(header("authorization", "Bearer canary-oauth-access"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "items": [] })),
            )
            .expect(1)
            .mount(&server)
            .await;
        let cp = ControlPlane::new(
            Url::parse(&uri).unwrap(),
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
        state.manifests = Arc::new(|_: &str| Some(manifest_of(false)));
        state.local_test_provider = true;
        let resp = router(state)
            .oneshot(
                Request::post(format!("/internal/v1/integration-checks/{CHECK}/run"))
                    .header("x-locksmith-org", ORG.to_string())
                    .header("authorization", format!("Bearer {TOKEN}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({ "check_id": CHECK }),
            "a token that is not about to expire is used as it is, with no refresh"
        );
    }

    /// Azure Key Vault, from the sealed app secret to the written value: the vault sees only the token the app got.
    #[tokio::test]
    async fn an_app_registration_syncs_to_a_key_vault_with_a_short_lived_token() {
        let server = MockServer::start().await;
        let uri = server.uri();
        let sealed = testkit::seal(ORG, SECRET, 2, b"canary-sync-value");
        Mock::given(method("GET"))
            .and(path(format!("/internal/v1/syncs/{SYNC}/spec")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "sync_id": SYNC,
                "provider": "azure-key-vault",
                "auth_method": "oauth2-client-credentials",
                "config": {},
                "credentials": [
                    { "field": "tenant_id", "text": "11111111-2222-3333-4444-555555555555" },
                    { "field": "client_id", "text": "app-1" },
                    { "field": "client_secret", "secret_id": SECRET, "version": 2 },
                ],
                "scope": { "vault": "acme-production" },
                "options": {},
                "environment_name": "PROD",
                "project_name": "shop",
                "entries": [{ "name": "API_KEY", "secret_id": SECRET, "version": 2 }],
                "managed": [],
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/internal/v1/secrets/{SECRET}/versions/2/material"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(sealed.json(SECRET, 2)))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(
                "/11111111-2222-3333-4444-555555555555/oauth2/v2.0/token",
            ))
            .and(wiremock::matchers::body_string_contains(
                "client_secret=canary-sync-value",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "vault-token", "expires_in": 3599
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/secrets"))
            .and(header("authorization", "Bearer vault-token"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "value": [], "nextLink": null })),
            )
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/secrets/API-KEY"))
            .and(header("authorization", "Bearer vault-token"))
            .and(wiremock::matchers::body_json(
                serde_json::json!({ "value": "canary-sync-value" }),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .expect(1)
            .mount(&server)
            .await;
        let source = ls_providers::registry::BUILTIN
            .iter()
            .find(|(id, _)| *id == "azure-key-vault")
            .unwrap()
            .1
            .replace(
                "https://login.microsoftonline.com/{{",
                &format!("{uri}/{{{{"),
            )
            .replace("https://{{scope.vault}}.vault.azure.net", &uri)
            .replace("*.vault.azure.net", "127.0.0.1");
        let manifest = Arc::new(Manifest::parse(&source).unwrap());
        let cp = ControlPlane::new(
            Url::parse(&uri).unwrap(),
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
        state.manifests = Arc::new(move |_: &str| Some(manifest.clone()));
        state.local_test_provider = true;
        let r = report(router(state)).await;
        assert_eq!(r["error"], serde_json::Value::Null, "{r}");
        assert_eq!(r["created"], 1, "{r}");
        assert_eq!(r["managed"], serde_json::json!(["API-KEY"]));
    }

    /// A Google Cloud check, from the sealed key file: Secret Manager sees only the token the key got.
    #[tokio::test]
    async fn a_service_account_key_signs_in_to_google_cloud_with_a_short_lived_token() {
        let server = MockServer::start().await;
        let uri = server.uri();
        let pem = std::process::Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
            ])
            .output()
            .unwrap();
        let file = serde_json::json!({
            "type": "service_account",
            "private_key": String::from_utf8(pem.stdout).unwrap(),
            "client_email": "sync@acme-production.iam.gserviceaccount.com",
        })
        .to_string();
        let sealed = testkit::seal(ORG, SECRET, 1, file.as_bytes());
        Mock::given(method("GET"))
            .and(path(format!("/internal/v1/integration-checks/{CHECK}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "check_id": CHECK,
                "provider": "gcp-secret-manager",
                "auth_method": "gcp-service-account-key",
                "credentials": [{ "field": "service_account_key", "secret_id": SECRET, "version": 1 }],
                "scope": { "project_id": "acme-production" },
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/internal/v1/secrets/{SECRET}/versions/1/material"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(sealed.json(SECRET, 1)))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/google/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "google-token", "expires_in": 3599
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/projects/acme-production/secrets"))
            .and(header("authorization", "Bearer google-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .expect(1)
            .mount(&server)
            .await;
        let source = ls_providers::registry::BUILTIN
            .iter()
            .find(|(id, _)| *id == "gcp-secret-manager")
            .unwrap()
            .1
            .replace("https://secretmanager.googleapis.com", &uri)
            .replace("*.rep.googleapis.com", "127.0.0.1");
        let manifest = Arc::new(Manifest::parse(&source).unwrap());
        let cp = ControlPlane::new(
            Url::parse(&uri).unwrap(),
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
        state.gcp_trust.google.token_url = format!("{uri}/google/token");
        state.manifests = Arc::new(move |_: &str| Some(manifest.clone()));
        state.local_test_provider = true;
        let resp = router(state)
            .oneshot(
                Request::post(format!("/internal/v1/integration-checks/{CHECK}/run"))
                    .header("x-locksmith-org", ORG.to_string())
                    .header("authorization", format!("Bearer {TOKEN}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({ "check_id": CHECK })
        );
    }

    /// The gateway's own AWS keys, for the `aws-role` tests.
    struct GatewayKeys;

    impl crate::aws_role::Env for GatewayKeys {
        fn var(&self, name: &str) -> Option<String> {
            match name {
                "AWS_ACCESS_KEY_ID" => Some("AKIDGATEWAY".into()),
                "AWS_SECRET_ACCESS_KEY" => Some("gateway-secret".into()),
                _ => None,
            }
        }
        fn file(&self, _: &str) -> Option<String> {
            None
        }
    }

    /// Runs a check whose sign-in is an assumed role, with STS answered on `server` at `/sts/`.
    async fn role_check(server: &MockServer, org_public_id: &str) -> serde_json::Value {
        let spec = serde_json::json!({
            "check_id": CHECK,
            "org_public_id": org_public_id,
            "provider": "fake",
            "auth_method": "aws-role",
            "config": { "url": server.uri(), "region": "eu-west-1" },
            "credentials": [{ "field": "role_arn", "text": "arn:aws:iam::123456789012:role/locksmith" }],
            "scope": { "app": "web" },
        });
        sts_check(server, spec).await
    }

    /// The check of the AWS role behind a cloud role.
    async fn agent_role_check(
        server: &MockServer,
        role_arn: &str,
        external_id: &str,
    ) -> serde_json::Value {
        let spec = serde_json::json!({
            "check_id": CHECK,
            "org_public_id": "org_7Hq2Lm",
            "provider": ls_providers::AGENT_AWS_ROLE,
            "auth_method": "role",
            "config": { "role_arn": role_arn, "region": "eu-west-1", "external_id": external_id },
        });
        sts_check(server, spec).await
    }

    async fn sts_check(server: &MockServer, spec: serde_json::Value) -> serde_json::Value {
        let uri = server.uri();
        Mock::given(method("GET"))
            .and(path(format!("/internal/v1/integration-checks/{CHECK}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(spec))
            .mount(server)
            .await;
        Mock::given(method("POST"))
            .and(path("/sts/"))
            .and(wiremock::matchers::body_string_contains("Action=GetCallerIdentity"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<GetCallerIdentityResponse><GetCallerIdentityResult>\
                 <Account>111122223333</Account></GetCallerIdentityResult></GetCallerIdentityResponse>",
            ))
            .mount(server)
            .await;
        Mock::given(method("POST"))
            .and(path("/sts/"))
            .and(wiremock::matchers::body_string_contains("Action=AssumeRole"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<AssumeRoleResponse><AssumeRoleResult><Credentials>\
                 <AccessKeyId>ASIATEMP</AccessKeyId><SecretAccessKey>temp-secret</SecretAccessKey>\
                 <SessionToken>temp-token</SessionToken><Expiration>2030-01-01T00:00:00Z</Expiration>\
                 </Credentials></AssumeRoleResult></AssumeRoleResponse>",
            ))
            .mount(server)
            .await;
        Mock::given(path_regex("^/apps/"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "items": [] })),
            )
            .mount(server)
            .await;
        let cp = ControlPlane::new(
            Url::parse(&uri).unwrap(),
            Uuid::nil(),
            SecretString::from(TOKEN),
        )
        .unwrap();
        let mut state = SyncState::new(
            Arc::new(cp),
            Arc::new(testkit::FakeKms {
                dek: None,
                calls: Default::default(),
            }),
            None,
        )
        .with_aws_trust(crate::aws_role::AwsTrust {
            sts_endpoint: Some(format!("{uri}/sts/")),
            env: Arc::new(GatewayKeys),
            own_account: Default::default(),
        });
        state.manifests = Arc::new(|_: &str| Some(manifest_of(false)));
        state.local_test_provider = true;
        let resp = router(state)
            .oneshot(
                Request::post(format!("/internal/v1/integration-checks/{CHECK}/run"))
                    .header("x-locksmith-org", ORG.to_string())
                    .header("authorization", format!("Bearer {TOKEN}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    fn sts_calls(reqs: &[wiremock::Request]) -> Vec<std::collections::HashMap<String, String>> {
        reqs.iter()
            .filter(|r| {
                r.url.path() == "/sts/"
                    && String::from_utf8_lossy(&r.body).contains("Action=AssumeRole")
            })
            .map(|r| url::form_urlencoded::parse(&r.body).into_owned().collect())
            .collect()
    }

    #[tokio::test]
    async fn an_assumed_role_uses_the_run_s_workspace_as_its_external_id() {
        let server = MockServer::start().await;
        let r = role_check(&server, "org_7Hq2Lm").await;
        let calls = sts_calls(&server.received_requests().await.unwrap());
        assert_eq!(calls.len(), 1, "{r}");
        assert_eq!(
            calls[0]["RoleArn"],
            "arn:aws:iam::123456789012:role/locksmith"
        );
        assert_eq!(calls[0]["ExternalId"], "org_7Hq2Lm");
        assert_eq!(calls[0]["RoleSessionName"], crate::aws_role::SESSION_NAME);
    }

    #[tokio::test]
    async fn a_cloud_role_is_tried_with_its_own_external_id_and_a_session_that_can_do_nothing() {
        let server = MockServer::start().await;
        let r =
            agent_role_check(&server, "arn:aws:iam::123456789012:role/deploy", "sec_9Zk4").await;
        assert_eq!(r, serde_json::json!({ "check_id": CHECK }));
        let calls = sts_calls(&server.received_requests().await.unwrap());
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0]["ExternalId"], "sec_9Zk4");
        assert_eq!(calls[0]["RoleSessionName"], "locksmith-test");
        assert_eq!(calls[0]["Policy"], crate::aws_role::DENY_ALL);
    }

    #[tokio::test]
    async fn a_cloud_role_is_not_tried_in_the_gateway_s_account_or_without_an_external_id() {
        for (arn, external_id, reason) in [
            ("arn:aws:iam::111122223333:role/ours", "sec_9Zk4", "invalid"),
            ("arn:aws:iam::123456789012:role/deploy", "", "spec"),
        ] {
            let server = MockServer::start().await;
            let r = agent_role_check(&server, arn, external_id).await;
            assert_eq!(r["error"], reason);
            assert!(sts_calls(&server.received_requests().await.unwrap()).is_empty());
        }
    }

    #[tokio::test]
    async fn an_assumed_role_with_no_workspace_is_refused_before_sts() {
        let server = MockServer::start().await;
        let r = role_check(&server, "").await;
        assert_eq!(r["error"], "spec");
        assert!(sts_calls(&server.received_requests().await.unwrap()).is_empty());
    }

    #[tokio::test]
    async fn a_cloud_role_signs_in_to_google_once_and_says_what_failed() {
        const PROVIDER: &str =
            "projects/123/locations/global/workloadIdentityPools/agents/providers/locksmith";
        let account = "reports@acme-prod.iam.gserviceaccount.com";
        let refused = || {
            ResponseTemplate::new(403)
                .set_body_json(serde_json::json!({ "error": "unauthorized_client" }))
        };
        let token = |field: &str| {
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                field: "a-google-token-0123", "expires_in": 3600, "expireTime": "2030-01-01T00:00:00Z",
            }))
        };
        for (issuer, provider, sts, as_account, error) in [
            (
                true,
                PROVIDER,
                token("access_token"),
                token("accessToken"),
                None,
            ),
            (
                true,
                PROVIDER,
                refused(),
                token("accessToken"),
                Some("auth"),
            ),
            (
                true,
                PROVIDER,
                token("access_token"),
                refused(),
                Some("account"),
            ),
            (
                true,
                "projects/acme",
                token("access_token"),
                token("accessToken"),
                Some("spec"),
            ),
            (
                false,
                PROVIDER,
                token("access_token"),
                token("accessToken"),
                Some("not_configured"),
            ),
        ] {
            let server = MockServer::start().await;
            let uri = server.uri();
            Mock::given(method("GET"))
                .and(path(format!("/internal/v1/integration-checks/{CHECK}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "check_id": CHECK,
                    "org_public_id": "org_7Hq2Lm",
                    "provider": ls_providers::AGENT_GCP_ACCESS,
                    "auth_method": "role",
                    "config": { "provider": provider, "service_account": account, "subject": "sec_9Zk4" },
                })))
                .mount(&server)
                .await;
            Mock::given(path("/sts"))
                .respond_with(sts)
                .mount(&server)
                .await;
            Mock::given(path_regex("generateAccessToken$"))
                .respond_with(as_account)
                .mount(&server)
                .await;
            let cp = ControlPlane::new(
                Url::parse(&uri).unwrap(),
                Uuid::nil(),
                SecretString::from(TOKEN),
            )
            .unwrap();
            let kms = testkit::FakeKms {
                dek: None,
                calls: Default::default(),
            };
            let access = issuer.then(|| {
                let http = crate::http_client::build(
                    std::time::Duration::from_secs(5),
                    std::time::Duration::from_secs(5),
                    None,
                );
                crate::gcp_calls::GcpAccess::new(
                    Arc::new(crate::workload_issuer::tests::issuer()),
                    http.unwrap(),
                    crate::gcp_key::GoogleEndpoints {
                        sts_url: format!("{uri}/sts"),
                        iam_credentials: uri.clone(),
                        ..Default::default()
                    },
                )
            });
            let state = SyncState::new(Arc::new(cp), Arc::new(kms), None).with_gcp_access(access);
            let resp = router(state)
                .oneshot(
                    Request::post(format!("/internal/v1/integration-checks/{CHECK}/run"))
                        .header("x-locksmith-org", ORG.to_string())
                        .header("authorization", format!("Bearer {TOKEN}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let body = axum::body::to_bytes(resp.into_body(), 1 << 16)
                .await
                .unwrap();
            let r: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(r["error"].as_str(), error, "{r}");
            assert!(!r.to_string().contains("a-google-token"));
        }
    }

    /// Runs a check that signs in as `account` without a key, for the workspace `org_public_id`. Google (the metadata
    /// server, the IAM Credentials API and Secret Manager) is answered on `server`.
    async fn impersonation_check(
        server: &MockServer,
        org_public_id: &str,
        account: &str,
    ) -> serde_json::Value {
        let uri = server.uri();
        Mock::given(method("GET"))
            .and(path(format!("/internal/v1/integration-checks/{CHECK}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "check_id": CHECK,
                "org_public_id": org_public_id,
                "provider": "gcp-secret-manager",
                "auth_method": crate::gcp_trust::METHOD,
                "config": {},
                "credentials": [{ "field": crate::gcp_trust::FIELD, "text": account }],
                "scope": { "project_id": "acme-production" },
            })))
            .mount(server)
            .await;
        Mock::given(path(
            "/computeMetadata/v1/instance/service-accounts/default/token",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "own-token", "expires_in": 3599
        })))
        .mount(server)
        .await;
        Mock::given(method("POST"))
            .and(path(format!(
                "/v1/projects/-/serviceAccounts/{account}:generateAccessToken"
            )))
            .and(header("authorization", "Bearer own-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "accessToken": "customer-token"
            })))
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/projects/acme-production/secrets"))
            .and(header("authorization", "Bearer customer-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .mount(server)
            .await;
        let text = ls_providers::registry::BUILTIN
            .iter()
            .find(|(id, _)| *id == "gcp-secret-manager")
            .unwrap()
            .1
            .replace("https://secretmanager.googleapis.com", &uri)
            .replace("*.rep.googleapis.com", "127.0.0.1");
        let manifest = Arc::new(Manifest::parse(&text).unwrap());
        let cp = ControlPlane::new(
            Url::parse(&uri).unwrap(),
            Uuid::nil(),
            SecretString::from(TOKEN),
        )
        .unwrap();
        let mut state = SyncState::new(
            Arc::new(cp),
            Arc::new(testkit::FakeKms {
                dek: None,
                calls: Default::default(),
            }),
            None,
        );
        // `GatewayKeys` has no Google credentials, so the gateway's identity is the metadata server's.
        state.gcp_trust = crate::gcp_trust::GcpTrust::new(
            Arc::new(GatewayKeys),
            crate::gcp_key::GoogleEndpoints {
                iam_credentials: uri.clone(),
                metadata: uri,
                ..Default::default()
            },
        );
        state.manifests = Arc::new(move |_: &str| Some(manifest.clone()));
        state.local_test_provider = true;
        let resp = router(state)
            .oneshot(
                Request::post(format!("/internal/v1/integration-checks/{CHECK}/run"))
                    .header("x-locksmith-org", ORG.to_string())
                    .header("authorization", format!("Bearer {TOKEN}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    #[tokio::test]
    async fn a_google_account_signs_in_only_for_the_run_s_own_workspace() {
        let account = format!(
            "locksmith-{}@acme-production.iam.gserviceaccount.com",
            ls_providers::gcp::account_suffix("org_7Hq2Lm")
        );
        let server = MockServer::start().await;
        let r = impersonation_check(&server, "org_7Hq2Lm", &account).await;
        assert_eq!(r, serde_json::json!({ "check_id": CHECK }));

        // The same account in another workspace's connection, or in a run that names no workspace.
        for org in ["org_other", ""] {
            let server = MockServer::start().await;
            let r = impersonation_check(&server, org, &account).await;
            assert!(r["error"].is_string(), "{r}");
            let google = server.received_requests().await.unwrap();
            assert!(
                google
                    .iter()
                    .all(|q| q.url.path().starts_with("/internal/")),
                "Google was asked"
            );
        }
    }

    #[tokio::test]
    async fn a_check_signs_in_with_the_sealed_credential_and_writes_nothing() {
        let server = MockServer::start().await;
        let uri = server.uri();
        let r = check_answer(
            &server,
            serde_json::json!({ "field": "token", "secret_id": SECRET, "version": 2 }),
            &uri,
        )
        .await;
        assert_eq!(r, serde_json::json!({ "check_id": CHECK }));
    }

    #[tokio::test]
    async fn a_check_reports_a_refused_credential_and_a_private_address() {
        let server = MockServer::start().await;
        let uri = server.uri();
        let r = check_answer(
            &server,
            serde_json::json!({ "field": "token", "text": "wrong" }),
            &uri,
        )
        .await;
        assert_eq!(r["error"], "auth");

        let server = MockServer::start().await;
        let r = check_answer(
            &server,
            serde_json::json!({ "field": "token", "secret_id": SECRET, "version": 2 }),
            "http://169.254.169.254",
        )
        .await;
        assert_eq!(r["error"], "egress_denied");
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
        let refused = Arc::new(AtomicBool::new(false));
        let resp = client(false, Arc::new(InternalHosts::default()), refused.clone())
            .unwrap()
            .get(url)
            .send()
            .await;
        assert!(resp.is_err());
        assert!(
            refused.load(Ordering::Relaxed),
            "the refusal is noted, so the run says egress_denied"
        );
    }

    #[tokio::test]
    async fn an_internal_host_is_reached_only_for_a_connection_an_owner_or_admin_pointed_there() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/internal/v1/syncs/{SYNC}/spec")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "sync_id": SYNC,
                "provider": "fake",
                "auth_method": "api-key",
                "config": { "url": "https://10.9.0.5" },
                "environment_name": "PROD",
                "project_name": "shop",
                "internal_allowed": false,
            })))
            .mount(&server)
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
                dek: None,
                calls: Default::default(),
            }),
            None,
        )
        .with_internal_hosts(Arc::new(InternalHosts::parse("10.9.0.0/16").unwrap()));
        state.manifests = Arc::new(|id| (id == "fake").then(|| manifest_of(false)));
        // A member saved the connection: the listed host is refused, as for a public-only client.
        assert_eq!(report(router(state)).await["error"], "egress_denied");
    }

    #[test]
    fn internal_hosts_are_reachable_for_syncs_too() {
        let none = InternalHosts::default();
        let listed = InternalHosts::parse("git.corp.example, 10.9.0.0/16").unwrap();
        let private: IpAddr = "10.1.2.3".parse().unwrap();
        assert!(!sync_address_allowed(
            private,
            Some("git.corp.example"),
            false,
            &none
        ));
        assert!(sync_address_allowed(
            private,
            Some("git.corp.example"),
            false,
            &listed
        ));
        assert!(!sync_address_allowed(
            private,
            Some("wiki.corp.example"),
            false,
            &listed
        ));
        assert!(!sync_address_allowed(
            "169.254.169.254".parse().unwrap(),
            Some("git.corp.example"),
            false,
            &listed
        ));
        let config = BTreeMap::from([("instance_url".to_owned(), "https://10.9.0.5".to_owned())]);
        assert!(!config_hosts_allowed(&config, false, &none));
        assert!(config_hosts_allowed(&config, false, &listed));
    }

    #[tokio::test]
    async fn a_value_the_provider_already_holds_is_not_written_again() {
        let server = MockServer::start().await;
        let (app, store) = app_with(&server, &server.uri(), &[], true).await;
        let first = report(app.clone()).await;
        assert_eq!(first["created"].as_u64(), Some(1));
        // The secret written is named by id and version for the ledger.
        assert_eq!(
            first["written"],
            serde_json::json!([{ "secret_id": SECRET, "version": 2, "change": "created" }])
        );
        let puts = |server_reqs: Vec<wiremock::Request>| {
            server_reqs
                .iter()
                .filter(|r| r.method.as_str() == "PUT")
                .count()
        };
        assert_eq!(puts(server.received_requests().await.unwrap()), 1);
        // The second run is told it manages the key now, as the control plane would.
        let server2 = MockServer::start().await;
        let (again, store2) = app_with(&server2, &server2.uri(), &["PROD_API_KEY"], true).await;
        let held = store.0.lock().unwrap().clone();
        *store2.0.lock().unwrap() = held;
        let second = report(again).await;
        assert_eq!(second["error"], serde_json::Value::Null);
        assert_eq!(
            (second["updated"].as_u64(), second["unchanged"].as_u64()),
            (Some(0), Some(1))
        );
        assert_eq!(
            puts(server2.received_requests().await.unwrap()),
            0,
            "nothing rewritten"
        );
        assert_eq!(second["written"], serde_json::json!([]));
    }

    #[test]
    fn a_blob_names_every_secret_it_holds() {
        let entries = vec![
            SpecSecret {
                name: "A".into(),
                secret_id: Uuid::from_u128(1),
                version: 3,
            },
            SpecSecret {
                name: "B".into(),
                secret_id: Uuid::from_u128(2),
                version: 1,
            },
        ];
        let one = runtime::Written {
            remote: "PREFIX_B".into(),
            local: Some("B".into()),
            created: false,
        };
        let blob = runtime::Written {
            remote: "ALL".into(),
            local: None,
            created: true,
        };
        let w = written_secrets(&[one], &entries);
        assert_eq!(
            w.iter()
                .map(|w| (w.secret_id, w.version, w.change))
                .collect::<Vec<_>>(),
            vec![(Uuid::from_u128(2), 1, "updated")]
        );
        let w = written_secrets(&[blob], &entries);
        assert_eq!(
            w.iter()
                .map(|w| (w.secret_id, w.change))
                .collect::<Vec<_>>(),
            vec![
                (Uuid::from_u128(1), "created"),
                (Uuid::from_u128(2), "created")
            ]
        );
    }

    #[tokio::test]
    async fn an_import_seals_the_new_keys_to_the_environment_and_leaves_unchanged_ones() {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD as B64;
        use ls_envelope::{
            Binding, DataKey, Header, Purpose, SealKeyKind, SealPrivateKey, open_dek_hpke,
            open_version,
        };
        const ENV: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000000e1);
        const SEAL_KEY: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000000e2);
        let server = MockServer::start().await;
        let sealed = testkit::seal(ORG, SECRET, 2, b"canary-sync-value");
        Mock::given(method("GET"))
            .and(path(format!("/internal/v1/syncs/{SYNC}/spec")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "sync_id": SYNC,
                "provider": "fake",
                "auth_method": "api-key",
                "config": { "url": server.uri() },
                "credentials": [{ "field": "token", "secret_id": SECRET, "version": 2 }],
                "scope": { "app": "web" },
                "options": { "prefix": "{env}_" },
                "environment_name": "PROD",
                "project_name": "shop",
                "entries": [{ "name": "API_KEY", "secret_id": SECRET, "version": 2 }],
                "managed": [],
                "import": "overwrite",
                "environment_id": ENV,
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/internal/v1/secrets/{SECRET}/versions/2/material"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(sealed.json(SECRET, 2)))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/internal/v1/environments/{ENV}/reseal-key")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "key_id": SEAL_KEY,
                "environment_id": ENV,
                "wrap_key_id": testkit::key().to_string(),
                "wrapped_key": B64.encode(&sealed.wrapped),
            })))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path(format!("/internal/v1/syncs/{SYNC}/imported")))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        let store = Store::default();
        Mock::given(path_regex("^/apps/web/env.*"))
            .and(header("authorization", "Bearer canary-sync-value"))
            .respond_with(store.clone())
            .mount(&server)
            .await;
        {
            let mut s = store.0.lock().unwrap();
            // The same value as ours: unchanged. A new one: imported. One without the prefix: not this sync's.
            s.insert("PROD_API_KEY".into(), "canary-sync-value".into());
            s.insert("PROD_NEW_KEY".into(), "canary-imported-value".into());
            s.insert("DEV_OTHER".into(), "canary-other-value".into());
        }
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
        state.manifests = Arc::new(move |id| (id == "fake").then(|| manifest_of(true)));
        state.local_test_provider = true;
        let r = report(router(state)).await;
        assert_eq!(r["error"], serde_json::Value::Null, "{r}");
        assert_eq!(
            (
                r["created"].as_u64(),
                r["unchanged"].as_u64(),
                r["updated"].as_u64()
            ),
            (Some(1), Some(1), Some(0))
        );
        // Nothing was written to the other system.
        assert_eq!(store.0.lock().unwrap().len(), 3);

        let put = server
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .find(|r| r.method.as_str() == "PUT" && r.url.path().ends_with("/imported"))
            .unwrap();
        let text = String::from_utf8(put.body.clone()).unwrap();
        assert!(!text.contains("canary-"), "only sealed values leave");
        let body: serde_json::Value = serde_json::from_str(&text).unwrap();
        let entries = body["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 1);
        let e = &entries[0];
        assert_eq!(
            (e["name"].as_str(), e["version"].as_u64()),
            (Some("NEW_KEY"), Some(1))
        );
        assert_eq!(e["key_id"], SEAL_KEY.to_string());
        let secret: Uuid = e["secret_id"].as_str().unwrap().parse().unwrap();
        assert_ne!(secret, SECRET);
        // The environment key opens it, bound to the new secret's first version.
        let bound = |purpose| Binding {
            org_id: *ORG.as_bytes(),
            secret_id: *secret.as_bytes(),
            version: 1,
            purpose,
        };
        let private = SealPrivateKey::from_secret(
            SealKeyKind::XWing,
            ls_envelope::SecretKey32::from_bytes(sealed.dek),
        );
        let wrapped = B64.decode(e["wrapped_dek"].as_str().unwrap()).unwrap();
        let ciphertext = B64.decode(e["ciphertext"].as_str().unwrap()).unwrap();
        let dek = open_dek_hpke(&private, &bound(Purpose::DekWrap), &wrapped).unwrap();
        let key = DataKey::from_parts(Header::parse(&ciphertext).unwrap().key_id, dek);
        let value = open_version(&key, &bound(Purpose::SecretPayload), &ciphertext).unwrap();
        assert_eq!(value.expose(), b"canary-imported-value");
    }
}
