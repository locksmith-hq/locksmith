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

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::Json;
use axum::Router;
use axum::extract::{Path, State};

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
use crate::internal_route::{InternalOrg, internal_route};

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
    /// The internal hosts a connection may reach: the install's, only when an owner or admin pointed the connection
    /// somewhere. Refuses settings that name an address outside them.
    fn reachable(
        &self,
        config: &BTreeMap<String, String>,
        internal_allowed: bool,
    ) -> Result<Arc<InternalHosts>, &'static str> {
        let internal = if internal_allowed {
            self.internal_hosts.clone()
        } else {
            Arc::new(InternalHosts::default())
        };
        config_hosts_allowed(config, self.local_test_provider, &internal)
            .then_some(internal)
            .ok_or("egress_denied")
    }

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
    config: BTreeMap<String, String>,
    #[serde(default)]
    credentials: Vec<SpecCredential>,
    #[serde(default)]
    scope: BTreeMap<String, String>,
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

internal_route!(SyncState);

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
    config: BTreeMap<String, String>,
    #[serde(default)]
    credentials: Vec<SpecCredential>,
    #[serde(default)]
    scope: BTreeMap<String, String>,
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
    InternalOrg(org): InternalOrg,
) -> Response {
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
    let internal = state.reachable(&spec.config, spec.internal_allowed)?;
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
    let scope = scope_of(&spec.scope, &spec.config);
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
    config: &BTreeMap<String, String>,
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
    InternalOrg(org): InternalOrg,
) -> Response {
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

/// What a connection's spec says about where to write, as the provider reads it.
fn scope_of(fields: &BTreeMap<String, String>, config: &BTreeMap<String, String>) -> Scope {
    let scope = fields
        .iter()
        .fold(Scope::new(), |scope, (k, v)| scope.field(k, v));
    config
        .iter()
        .fold(scope, |scope, (k, v)| scope.config(k, v))
}

/// A settings URL whose host is an IP address must be a public one or an internal host (a name is checked when it
/// connects).
pub(crate) fn config_hosts_allowed(
    config: &BTreeMap<String, String>,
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
    config: &'a BTreeMap<String, String>,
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
    let internal = state.reachable(&spec.config, spec.internal_allowed)?;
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
        let scope = scope_of(&spec.scope, &spec.config);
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
    let scope = scope_of(&spec.scope, &spec.config);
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
    let remote_values: Option<BTreeMap<String, SecretBytes>> =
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
mod tests;
