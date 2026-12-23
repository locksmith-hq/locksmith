//! Signing in to another system with OAuth, for a connection (plan easier-integrations.md, slice S3; roadmap
//! verified-connections-and-mcp-directory.md section 3, the outbound OAuth broker).
//!
//! The install's OAuth apps are this gateway's settings: `LOCKSMITH_OAUTH_<PROVIDER>_CLIENT_ID` and
//! `..._CLIENT_SECRET` for each provider whose manifest has an `oauth2` sign-in (`LOCKSMITH_OAUTH_GITLAB_CLIENT_ID`).
//! In the cloud the owner registers one Locksmith app per provider; a self-hosted install registers its own. Every app
//! has the redirect URI `<LOCKSMITH_GATEWAY_PUBLIC_URL>/oauth/callback`.
//!
//! 1. Someone who manages a project starts a sign-in at the control plane, which keeps the flow (its PKCE verifier,
//!    the hash of its state) and hands the console `<gateway>/oauth/start?state=...`. The state starts with the org's
//!    16 bytes, so this gateway knows which org to ask; the rest is 32 random bytes.
//! 2. `GET /oauth/start` claims the flow once, within two minutes of its start
//!    (`POST /internal/v1/oauth-flows/start`), and sends the browser to the provider's consent page with the app's
//!    client id, the PKCE `S256` challenge and the state.
//! 3. `GET /oauth/callback` claims the flow again, once (`POST /internal/v1/oauth-flows/exchange`, which gives the
//!    verifier), exchanges the code at the provider's token URL with the app's client secret, and seals the token set
//!    (access token, refresh token, expiry) as version 1 of a fresh id to the environment's X-Wing seal key, which it
//!    unwraps with the KMS as a version restore does: a key not wrapped by the KMS for this environment does not
//!    unwrap, so a control plane cannot slip in its own. It stores the two blobs (`PUT /internal/v1/oauth-flows/{id}`)
//!    and shows a page that tells the console's window the flow ended. No token reaches the browser or the control
//!    plane in the clear.
//!
//! Refresh on use ([`access_token`]): a sync or a check that signs in with an expired (or nearly expired) access token
//! takes the connection's refresh lease from the control plane, refreshes at the token URL, seals the new token set the
//! same way and has it take the old one's place (`PUT /internal/v1/connections/{id}/oauth-credential`). A run that
//! finds the lease held waits for the other run's token set.
//!
//! Every failure is a short code; nothing here logs or returns a token, a code, a state or a verifier.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::Router;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL};
use ls_envelope::{
    Binding, KeyId, Purpose, SealKeyKind, SealPrivateKey, SecretBytes, open_dek_hpke,
    seal_dek_hpke, seal_version,
};
use ls_providers::manifest::{AuthMode, Manifest};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::decrypt::{ControlPlane, Decryptor, Unwrapper};
use crate::github_app::{self, GithubApp};
use crate::reseal::ResealStore;
use crate::sync_run::ManifestLookup;

/// The routes, relative to the gateway's root.
pub const START_PATH: &str = "/oauth/start";
pub const CALLBACK_PATH: &str = "/oauth/callback";
pub const APPS_PATH: &str = "/internal/v1/oauth/apps";

/// Largest answer read from the control plane or a provider's token URL.
const MAX_RESPONSE: usize = 64 * 1024;
/// An access token this close to its expiry is refreshed first.
const REFRESH_MARGIN_SECS: i64 = 120;
/// How long a run waits for another run's refresh.
/// A run waits out another's refresh lease (30 seconds) and a little more.
const LEASE_WAITS: usize = 35;
const LEASE_WAIT: Duration = Duration::from_secs(1);

/// One provider's OAuth app. No `Debug`/`Clone`: it holds the client secret.
pub struct App {
    pub client_id: String,
    pub client_secret: SecretString,
}

/// The install's OAuth apps, by provider id, and its GitHub App. No `Debug`.
#[derive(Default)]
pub struct Apps {
    apps: BTreeMap<String, App>,
    /// Set at start from the environment or the app file, or later by the manifest flow
    /// ([`crate::github_app_setup`]).
    github: std::sync::RwLock<Option<Arc<GithubApp>>>,
}

/// `LOCKSMITH_OAUTH_GITLAB` for `gitlab`.
pub fn env_prefix(provider: &str) -> String {
    format!(
        "LOCKSMITH_OAUTH_{}",
        provider.to_ascii_uppercase().replace('-', "_")
    )
}

impl Apps {
    /// The apps set in the environment, for the built-in providers with an OAuth sign-in. `Err` names a variable set
    /// without its pair.
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let mut apps = BTreeMap::new();
        let providers = ls_providers::registry::builtin().unwrap_or_default();
        for m in providers.iter().filter(|m| offers_oauth(m)) {
            let prefix = env_prefix(&m.id);
            let (id_var, secret_var) = (
                format!("{prefix}_CLIENT_ID"),
                format!("{prefix}_CLIENT_SECRET"),
            );
            let nonempty = |k: &str| {
                get(k)
                    .map(|v| v.trim().to_owned())
                    .filter(|v| !v.is_empty())
            };
            match (nonempty(&id_var), nonempty(&secret_var)) {
                (None, None) => {}
                (Some(client_id), Some(secret)) => {
                    apps.insert(
                        m.id.clone(),
                        App {
                            client_id,
                            client_secret: SecretString::from(secret),
                        },
                    );
                }
                (None, Some(_)) => return Err(id_var),
                (Some(_), None) => return Err(secret_var),
            }
        }
        let github = GithubApp::from_lookup(&get)?.map(Arc::new);
        Ok(Self {
            apps,
            github: std::sync::RwLock::new(github),
        })
    }

    /// The GitHub App given directly (tests).
    pub fn with_github(self, app: GithubApp) -> Self {
        self.set_github(app);
        self
    }

    /// The install's GitHub App, if it has one.
    pub fn github(&self) -> Option<Arc<GithubApp>> {
        self.github.read().ok().and_then(|g| g.clone())
    }

    /// Use `app` from now on (the manifest flow made it, or the app file names it).
    pub fn set_github(&self, app: GithubApp) {
        if let Ok(mut g) = self.github.write() {
            *g = Some(Arc::new(app));
        }
    }

    /// Apps given directly (tests).
    pub fn with(mut self, provider: &str, client_id: &str, client_secret: &str) -> Self {
        self.apps.insert(
            provider.to_owned(),
            App {
                client_id: client_id.to_owned(),
                client_secret: SecretString::from(client_secret.to_owned()),
            },
        );
        self
    }

    /// The providers a connection can sign in to through this gateway: OAuth apps, and `github` with the GitHub App.
    pub fn ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.apps.keys().cloned().collect();
        if self.github().is_some() && !ids.iter().any(|i| i == github_app::PROVIDER) {
            ids.push(github_app::PROVIDER.to_owned());
            ids.sort();
        }
        ids
    }

    pub fn get(&self, provider: &str) -> Option<&App> {
        self.apps.get(provider)
    }

    pub fn is_empty(&self) -> bool {
        self.apps.is_empty() && self.github().is_none()
    }
}

fn offers_oauth(m: &Manifest) -> bool {
    m.auth.iter().any(|a| a.method == AuthMode::Oauth2)
}

/// The manifest's OAuth endpoints and scopes.
struct Endpoints {
    authorization_url: String,
    token_url: String,
    scope: String,
}

fn endpoints(m: &Manifest) -> Option<Endpoints> {
    let a = m.auth.iter().find(|a| a.method == AuthMode::Oauth2)?;
    Some(Endpoints {
        authorization_url: a.authorization_url.clone()?,
        token_url: a.token_url.clone()?,
        scope: a.scopes.join(a.scope_separator.as_deref().unwrap_or(" ")),
    })
}

/// What the routes need. No `Debug`: it holds tokens.
#[derive(Clone)]
pub struct BrokerState {
    pub control_plane: Arc<ControlPlane>,
    pub unwrapper: Arc<dyn Unwrapper>,
    pub apps: Arc<Apps>,
    /// The gateway's public URL: the redirect URI is `<public>/oauth/callback`. Without it no sign-in starts.
    pub public_url: Option<Url>,
    /// The console, as the origin the end page tells; `*` without one (the message names only the flow).
    pub console_url: Option<Url>,
    /// A fixed-org gateway serves only its own org.
    pub fixed_org: Option<Uuid>,
    pub manifests: ManifestLookup,
    /// The client for the providers' token URLs: public addresses only (tests: a local fake provider).
    pub http: reqwest::Client,
}

pub fn router(state: BrokerState) -> Router {
    Router::new()
        .route(APPS_PATH, get(apps))
        .route(START_PATH, get(start_page).post(start))
        .route(CALLBACK_PATH, get(callback))
        .with_state(state)
}

#[derive(Serialize)]
struct AppList {
    providers: Vec<String>,
}

/// `GET /internal/v1/oauth/apps` (gateway service token): which providers have an app. Ids only.
async fn apps(State(state): State<BrokerState>, headers: HeaderMap) -> Response {
    let presented = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    if !presented.is_some_and(|t| state.control_plane.is_service_token(t)) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let providers = if state.public_url.is_some() {
        state.apps.ids()
    } else {
        Vec::new()
    };
    Json(AppList { providers }).into_response()
}

#[derive(Deserialize)]
struct StartQuery {
    #[serde(default)]
    state: String,
}

#[derive(Deserialize)]
struct CallbackQuery {
    #[serde(default)]
    state: String,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    error: Option<String>,
    /// GitHub App installs: the installation GitHub says was made, and `install`, `update` or `request`.
    #[serde(default)]
    installation_id: Option<String>,
    #[serde(default)]
    setup_action: Option<String>,
}

#[derive(Serialize)]
struct StateBody<'a> {
    state: &'a str,
}

#[derive(Deserialize)]
struct FlowStart {
    flow_id: Uuid,
    provider: String,
    code_challenge: String,
}

#[derive(Deserialize)]
struct FlowExchange {
    flow_id: Uuid,
    provider: String,
    environment_id: Uuid,
    code_verifier: String,
}

/// The org a state names (its first 16 bytes), if it reads as a state.
fn org_of(state: &str) -> Option<Uuid> {
    if state.is_empty() || state.len() > 128 {
        return None;
    }
    let bytes = B64URL.decode(state.as_bytes()).ok()?;
    if bytes.len() != 48 {
        return None;
    }
    Uuid::from_slice(&bytes[..16]).ok().filter(|o| !o.is_nil())
}

/// The org to act for: the state's, which a fixed-org gateway must share.
fn admit(state: &BrokerState, flow_state: &str) -> Option<Uuid> {
    let org = org_of(flow_state)?;
    match state.fixed_org {
        Some(fixed) if fixed != org => None,
        _ => Some(org),
    }
}

/// `GET /oauth/start?state=...`: the popup's first page. It goes on only with the binding the console hands it from
/// the console's own origin (`postMessage`), so a start link opened anywhere else (sent to someone, say) does nothing:
/// a sign-in lands only in the workspace of the browser that started it.
async fn start_page(State(state): State<BrokerState>, Query(q): Query<StartQuery>) -> Response {
    let (Some(_), Some(console), Some(_)) = (
        state.public_url.as_ref(),
        state.console_url.as_ref(),
        admit(&state, &q.state),
    ) else {
        return page(&state, Err("expired"));
    };
    // The state is base64url (`admit` read it), so it sits in a JSON string safely.
    let script = format!(
        "(function(){{var s={s},o={o},p=document.getElementById('m');\
         if(!window.opener){{p.textContent='Start the sign-in from Locksmith.';return;}}\
         window.addEventListener('message',function(e){{\
         if(e.origin!==o||e.source!==window.opener||!e.data||e.data.type!=='locksmith-oauth-binding'\
         ||typeof e.data.binding!=='string')return;\
         fetch(location.pathname,{{method:'POST',credentials:'omit',headers:{{'content-type':'application/json'}},\
         body:JSON.stringify({{state:s,binding:e.data.binding}})}})\
         .then(function(r){{return r.ok?r.json():Promise.reject(r.status);}})\
         .then(function(j){{location.replace(j.location);}})\
         .catch(function(){{p.textContent='This sign-in expired or was already used. Start again from Locksmith.';}});\
         }});window.opener.postMessage({{type:'locksmith-oauth-ready'}},o);}})();",
        s = serde_json::Value::String(q.state.clone()),
        o = serde_json::Value::String(console.origin().ascii_serialization()),
    );
    let hash = B64.encode(Sha256::digest(script.as_bytes()));
    let html = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Signing in</title>\
         <meta name=\"viewport\" content=\"width=device-width\"></head>\
         <body style=\"font-family:system-ui,sans-serif;margin:3rem;\"><h1 style=\"font-size:1.25rem\">Signing in</h1>\
         <p id=\"m\">Taking you to the sign-in page.</p><script>{script}</script></body></html>"
    );
    let mut resp = (StatusCode::OK, html).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    if let Ok(v) = HeaderValue::from_str(&format!(
        "default-src 'none'; script-src 'sha256-{hash}'; connect-src 'self'; style-src 'unsafe-inline'; \
         frame-ancestors 'none'"
    )) {
        h.insert(header::CONTENT_SECURITY_POLICY, v);
    }
    no_store(h);
    resp
}

#[derive(Deserialize, Serialize)]
struct OpenBody {
    state: String,
    binding: String,
}

#[derive(Serialize)]
struct Location {
    location: String,
}

/// `POST /oauth/start` `{state, binding}` from the popup's own page: claims the flow with both and answers where to
/// send the browser at the provider (step 2 of the module docs). Only the gateway's own pages may call it.
async fn start(
    State(state): State<BrokerState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let Some(public) = state.public_url.as_ref() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let same_origin = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|o| o == public.origin().ascii_serialization());
    if !same_origin {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(open) = serde_json::from_slice::<OpenBody>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Some(org) = admit(&state, &open.state) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let cp = state.control_plane.for_org(org);
    let flow = match claim::<FlowStart, _>(&cp, "internal/v1/oauth-flows/start", &open).await {
        Ok(f) => f,
        Err("expired") => return StatusCode::NOT_FOUND.into_response(),
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    if let (github_app::PROVIDER, Some(app)) = (flow.provider.as_str(), state.apps.github()) {
        let Ok(location) = app.install_url(&open.state) else {
            return StatusCode::CONFLICT.into_response();
        };
        tracing::info!(org_id = %org, flow_id = %flow.flow_id, provider = %flow.provider, "github app install sent to github");
        let mut resp = Json(Location { location }).into_response();
        no_store(resp.headers_mut());
        return resp;
    }
    let (Some(app), Some(m)) = (
        state.apps.get(&flow.provider),
        (state.manifests)(&flow.provider),
    ) else {
        tracing::warn!(org_id = %org, provider = %flow.provider, "oauth sign-in for a provider with no app");
        return StatusCode::CONFLICT.into_response();
    };
    let Some(ep) = endpoints(&m) else {
        return StatusCode::CONFLICT.into_response();
    };
    let Ok(mut url) = Url::parse(&ep.authorization_url) else {
        return StatusCode::CONFLICT.into_response();
    };
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &app.client_id)
        .append_pair("redirect_uri", &redirect_uri(public))
        .append_pair("scope", &ep.scope)
        .append_pair("state", &open.state)
        .append_pair("code_challenge", &flow.code_challenge)
        .append_pair("code_challenge_method", "S256");
    let location = url.to_string();
    tracing::info!(org_id = %org, flow_id = %flow.flow_id, provider = %flow.provider, "oauth sign-in sent to the provider");
    let mut resp = Json(Location { location }).into_response();
    no_store(resp.headers_mut());
    resp
}

fn redirect_uri(public: &Url) -> String {
    format!("{}{CALLBACK_PATH}", public.as_str().trim_end_matches('/'))
}

/// `GET /oauth/callback?code=...&state=...`: exchange the code and keep the sealed token set (step 3).
async fn callback(State(state): State<BrokerState>, Query(q): Query<CallbackQuery>) -> Response {
    let (Some(public), Some(org)) = (state.public_url.clone(), admit(&state, &q.state)) else {
        return page(&state, Err("expired"));
    };
    let cp = state.control_plane.for_org(org);
    let flow = match claim::<FlowExchange, _>(
        &cp,
        "internal/v1/oauth-flows/exchange",
        &StateBody { state: &q.state },
    )
    .await
    {
        Ok(f) => f,
        Err(code) => return page(&state, Err(code)),
    };
    let outcome = exchange(&state, &cp, org, &public, &flow, &q).await;
    let body = match &outcome {
        Ok(set) => serde_json::to_vec(&FinishWire {
            token_set: Some(set),
            reason: None,
        }),
        Err(reason) => serde_json::to_vec(&FinishWire {
            token_set: None,
            reason: Some(reason),
        }),
    };
    let stored = match body {
        Ok(b) => cp
            .internal_put_json(
                &format!("internal/v1/oauth-flows/{}", flow.flow_id),
                b,
                MAX_RESPONSE,
            )
            .await
            .ok()
            .map(|(s, _)| s),
        Err(_) => None,
    };
    let result = match (outcome, stored) {
        (Ok(_), Some(204)) => Ok(()),
        (Ok(_), _) => Err("store"),
        (Err(r), _) => Err(r),
    };
    tracing::info!(
        org_id = %org,
        flow_id = %flow.flow_id,
        provider = %flow.provider,
        outcome = result.err().unwrap_or("ok"),
        "oauth sign-in finished"
    );
    page(&state, result)
}

#[derive(Serialize)]
struct FinishWire<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    token_set: Option<&'a SealedSet>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'a str>,
}

/// A token set sealed for the control plane to keep (`SealedTokenSet` there).
#[derive(Serialize)]
pub struct SealedSet {
    credential_id: Uuid,
    key_id: Uuid,
    ciphertext: String,
    wrapped_dek: String,
}

async fn exchange(
    state: &BrokerState,
    cp: &ControlPlane,
    org: Uuid,
    public: &Url,
    flow: &FlowExchange,
    q: &CallbackQuery,
) -> Result<SealedSet, &'static str> {
    let code = match (&q.code, &q.error) {
        (_, Some(e)) if e == "access_denied" => return Err("denied"),
        (_, Some(_)) | (None, None) => return Err("provider_error"),
        (Some(c), None) if !c.is_empty() && c.len() <= 2048 => c,
        _ => return Err("provider_error"),
    };
    if flow.provider == github_app::PROVIDER {
        return install(state, cp, org, flow, q, code).await;
    }
    let app = state.apps.get(&flow.provider).ok_or("not_configured")?;
    let m = (state.manifests)(&flow.provider).ok_or("not_configured")?;
    let ep = endpoints(&m).ok_or("not_configured")?;
    let set = token_request(
        &state.http,
        &ep.token_url,
        Some(app),
        &[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", &redirect_uri(public)),
            ("code_verifier", &flow.code_verifier),
            ("client_id", &app.client_id),
        ],
        None,
    )
    .await
    .map_err(|e| if e == "auth" { "exchange" } else { e })?;
    seal_token_set(cp, state.unwrapper.as_ref(), org, flow.environment_id, &set).await
}

/// A GitHub App install coming back: keep the installation the user can reach (see [`crate::github_app`]).
async fn install(
    state: &BrokerState,
    cp: &ControlPlane,
    org: Uuid,
    flow: &FlowExchange,
    q: &CallbackQuery,
    code: &str,
) -> Result<SealedSet, &'static str> {
    let app = state.apps.github().ok_or("not_configured")?;
    // An organization member who may not install asks an owner to; nothing is installed yet.
    if q.setup_action.as_deref() == Some("request") {
        return Err("requested");
    }
    let installation_id = q
        .installation_id
        .as_deref()
        .and_then(|i| i.parse::<u64>().ok())
        .filter(|i| *i > 0)
        .ok_or("provider_error")?;
    let id = app.verify(&state.http, code, installation_id).await?;
    let mut out = Zeroizing::new(Vec::with_capacity(64));
    serde_json::to_writer(
        &mut *out,
        &github_app::Installation {
            github_installation_id: id,
        },
    )
    .map_err(|_| "seal")?;
    let value = SecretBytes::new(std::mem::take(&mut *out));
    seal_value(
        cp,
        state.unwrapper.as_ref(),
        org,
        flow.environment_id,
        value,
    )
    .await
}

/// Claim a flow by its state at `path`: `Err` is the page's reason.
async fn claim<T: serde::de::DeserializeOwned, B: Serialize>(
    cp: &ControlPlane,
    path: &str,
    body: &B,
) -> Result<T, &'static str> {
    let body = serde_json::to_vec(body).map_err(|_| "unavailable")?;
    match cp.internal_post_json(path, body, MAX_RESPONSE).await {
        Ok((200, b)) => serde_json::from_slice(&b).map_err(|_| "unavailable"),
        Ok((404, _)) => Err("expired"),
        _ => Err("unavailable"),
    }
}

/// A token set as stored (sealed). No `Debug`/`Clone`: it holds tokens.
pub struct TokenSet {
    access_token: Zeroizing<String>,
    refresh_token: Option<Zeroizing<String>>,
    /// Unix seconds.
    expires_at: Option<i64>,
}

#[derive(Deserialize)]
struct TokenWire {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    expires_in: Option<i64>,
}

#[derive(Deserialize)]
struct StoredWire {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    expires_at: Option<i64>,
}

#[derive(Serialize)]
struct StoredOut<'a> {
    access_token: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    refresh_token: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at: Option<i64>,
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

impl TokenSet {
    /// A stored token set's JSON.
    pub fn parse(raw: &[u8]) -> Option<Self> {
        let w: StoredWire = serde_json::from_slice(raw).ok()?;
        if w.access_token.is_empty() {
            return None;
        }
        Some(Self {
            access_token: Zeroizing::new(w.access_token),
            refresh_token: w
                .refresh_token
                .filter(|r| !r.is_empty())
                .map(Zeroizing::new),
            expires_at: w.expires_at,
        })
    }

    /// The access token alone.
    pub(crate) fn into_access_token(self) -> Zeroizing<String> {
        self.access_token
    }

    fn to_bytes(&self) -> Result<SecretBytes, &'static str> {
        let mut out = Zeroizing::new(Vec::with_capacity(8192));
        serde_json::to_writer(
            &mut *out,
            &StoredOut {
                access_token: &self.access_token,
                refresh_token: self.refresh_token.as_ref().map(|r| r.as_str()),
                expires_at: self.expires_at,
            },
        )
        .map_err(|_| "seal")?;
        Ok(SecretBytes::new(std::mem::take(&mut *out)))
    }

    fn expiring(&self, now: i64) -> bool {
        self.expires_at
            .is_some_and(|at| at - REFRESH_MARGIN_SECS <= now)
    }
}

/// Ask the provider's token URL, signed in as `app` unless `form` carries the client itself. A refusal (400 or 401: a bad code or a revoked refresh token) is `auth`.
pub(crate) async fn token_request(
    http: &reqwest::Client,
    token_url: &str,
    app: Option<&App>,
    form: &[(&str, &str)],
    keep_refresh: Option<&Zeroizing<String>>,
) -> Result<TokenSet, &'static str> {
    let body = Zeroizing::new(
        url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form)
            .finish(),
    );
    let mut rb = http.post(token_url);
    if let Some(app) = app {
        rb = rb.basic_auth(&app.client_id, Some(app.client_secret.expose_secret()));
    }
    let mut resp = rb
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::ACCEPT, "application/json")
        .body(body.as_bytes().to_vec())
        .send()
        .await
        .map_err(|_| "transient")?;
    let status = resp.status();
    let mut raw = Zeroizing::new(Vec::new());
    while let Some(chunk) = resp.chunk().await.map_err(|_| "transient")? {
        if raw.len() + chunk.len() > MAX_RESPONSE {
            return Err("invalid");
        }
        raw.extend_from_slice(&chunk);
    }
    match status.as_u16() {
        200 => {}
        400 | 401 => return Err("auth"),
        429 => return Err("rate_limited"),
        _ => return Err("transient"),
    }
    let w: TokenWire = serde_json::from_slice(&raw).map_err(|_| "invalid")?;
    if w.access_token.is_empty() {
        return Err("invalid");
    }
    Ok(TokenSet {
        access_token: Zeroizing::new(w.access_token),
        // A provider that does not rotate refresh tokens leaves it out of a refresh's answer: keep the old one.
        refresh_token: w
            .refresh_token
            .filter(|r| !r.is_empty())
            .map(Zeroizing::new)
            .or_else(|| keep_refresh.cloned()),
        expires_at: w
            .expires_in
            .filter(|s| *s > 0)
            .map(|s| now_secs().saturating_add(s)),
    })
}

/// Seal `set` as version 1 of a fresh id to the environment's X-Wing seal key (see the module docs).
async fn seal_token_set(
    cp: &ControlPlane,
    unwrapper: &dyn Unwrapper,
    org: Uuid,
    environment_id: Uuid,
    set: &TokenSet,
) -> Result<SealedSet, &'static str> {
    seal_value(cp, unwrapper, org, environment_id, set.to_bytes()?).await
}

/// Seal `value` as version 1 of a fresh id to the environment's X-Wing seal key.
async fn seal_value(
    cp: &ControlPlane,
    unwrapper: &dyn Unwrapper,
    org: Uuid,
    environment_id: Uuid,
    value: SecretBytes,
) -> Result<SealedSet, &'static str> {
    let credential_id = Uuid::new_v4();
    let binding = |purpose| Binding {
        org_id: *org.as_bytes(),
        secret_id: *credential_id.as_bytes(),
        version: 1,
        purpose,
    };
    let sealed = seal_version(&binding(Purpose::SecretPayload), &value).map_err(|_| "seal")?;
    drop(value);
    let (ciphertext, dek) = sealed.into_parts();
    let target = cp.target(environment_id).await.map_err(|_| "seal")?;
    let env_binding = Binding {
        org_id: *org.as_bytes(),
        secret_id: *environment_id.as_bytes(),
        version: 0,
        purpose: Purpose::DekWrap,
    };
    let private = unwrapper
        .unwrap_dek(&target.wrapped, &env_binding)
        .await
        .map_err(|_| "seal")?;
    let private = SealPrivateKey::from_secret(SealKeyKind::XWing, private);
    let key_id = KeyId(*target.key_id.as_bytes());
    let wrap = binding(Purpose::DekWrap);
    let wrapped = seal_dek_hpke(&dek, &private.public_key(), key_id, &wrap).map_err(|_| "seal")?;
    let check = open_dek_hpke(&private, &wrap, &wrapped).map_err(|_| "seal")?;
    if check.expose() != dek.expose() {
        return Err("seal");
    }
    drop((check, dek, private));
    Ok(SealedSet {
        credential_id,
        key_id: target.key_id,
        ciphertext: B64.encode(ciphertext),
        wrapped_dek: B64.encode(wrapped),
    })
}

/// A credential id as the control plane names it in a connection (`credential_ref`): base64url of its 16 bytes.
pub fn to_ref(id: Uuid) -> String {
    B64URL.encode(id.as_bytes())
}

fn from_ref(r: &str) -> Option<Uuid> {
    let b = B64URL.decode(r.as_bytes()).ok()?;
    Uuid::from_slice(&b).ok().filter(|u| !u.is_nil())
}

/// What a run needs to refresh an OAuth sign-in.
pub struct Refresher<'a> {
    pub cp: &'a ControlPlane,
    pub unwrapper: &'a dyn Unwrapper,
    pub decryptor: &'a Decryptor,
    pub apps: &'a Apps,
    pub manifest: &'a Manifest,
    pub org: Uuid,
    /// The saved connection, when the run signs in as one; without it an expired token is used as it is.
    pub connection_id: Option<Uuid>,
    pub http: &'a reqwest::Client,
}

#[derive(Serialize)]
struct LeaseAsk<'a> {
    credential_ref: &'a str,
}

#[derive(Deserialize)]
struct Lease {
    status: String,
    #[serde(default)]
    credential_ref: Option<String>,
    #[serde(default)]
    environment_id: Option<Uuid>,
}

#[derive(Serialize)]
struct LeaseRelease<'a> {
    credential_ref: &'a str,
    release: bool,
}

/// How often, and after how long, a refreshed token set is offered again when storing it failed: the provider has
/// already turned the old refresh token in, so losing the new one breaks the connection until someone signs in again.
const STORE_TRIES: [Duration; 3] = [
    Duration::from_millis(0),
    Duration::from_millis(500),
    Duration::from_secs(2),
];

#[derive(Serialize)]
struct Refreshed<'a> {
    replaces: &'a str,
    token_set: &'a SealedSet,
}

/// The access token of the token set `raw` (sealed as `credential_id`), refreshed first when it is about to expire
/// (see the module docs).
pub async fn access_token(
    r: &Refresher<'_>,
    credential_id: Uuid,
    raw: SecretBytes,
) -> Result<Zeroizing<String>, &'static str> {
    let mut set = TokenSet::parse(raw.expose()).ok_or("invalid")?;
    drop(raw);
    let mut current = credential_id;
    for _ in 0..LEASE_WAITS {
        if !set.expiring(now_secs()) || set.refresh_token.is_none() {
            return Ok(set.access_token);
        }
        let Some(connection_id) = r.connection_id else {
            return Ok(set.access_token);
        };
        let current_ref = to_ref(current);
        let body = serde_json::to_vec(&LeaseAsk {
            credential_ref: &current_ref,
        })
        .map_err(|_| "spec")?;
        let lease: Lease = match r
            .cp
            .internal_post_json(
                &format!("internal/v1/connections/{connection_id}/oauth-refresh"),
                body,
                MAX_RESPONSE,
            )
            .await
        {
            Ok((200, b)) => serde_json::from_slice(&b).map_err(|_| "spec")?,
            Ok((404, _)) => return Err("not_found"),
            _ => return Err("transient"),
        };
        match (
            lease.status.as_str(),
            lease.credential_ref.as_deref().and_then(from_ref),
            lease.environment_id,
        ) {
            ("granted", _, Some(environment_id)) => {
                return refresh(r, connection_id, &current_ref, environment_id, &set).await;
            }
            ("replaced", Some(next), _) => {
                let raw = r.decryptor.decrypt(next, 1).await.map_err(|_| "decrypt")?;
                set = TokenSet::parse(raw.expose()).ok_or("invalid")?;
                current = next;
            }
            ("busy", _, _) => tokio::time::sleep(LEASE_WAIT).await,
            _ => return Err("spec"),
        }
    }
    Err("transient")
}

async fn refresh(
    r: &Refresher<'_>,
    connection_id: Uuid,
    current_ref: &str,
    environment_id: Uuid,
    set: &TokenSet,
) -> Result<Zeroizing<String>, &'static str> {
    match fetch_fresh(r, environment_id, set).await {
        Ok((fresh, sealed)) => {
            store_fresh(r, connection_id, current_ref, &sealed).await;
            Ok(fresh.access_token)
        }
        Err(e) => {
            // Give the lease up, so the next run tries now (and reads the real reason) instead of waiting it out.
            if let Ok(body) = serde_json::to_vec(&LeaseRelease {
                credential_ref: current_ref,
                release: true,
            }) {
                let _ =
                    r.cp.internal_post_json(
                        &format!("internal/v1/connections/{connection_id}/oauth-refresh"),
                        body,
                        MAX_RESPONSE,
                    )
                    .await;
            }
            Err(e)
        }
    }
}

/// A new token set from the provider's token URL, and it sealed to the environment.
async fn fetch_fresh(
    r: &Refresher<'_>,
    environment_id: Uuid,
    set: &TokenSet,
) -> Result<(TokenSet, SealedSet), &'static str> {
    let app = r.apps.get(&r.manifest.id).ok_or("not_configured")?;
    let ep = endpoints(r.manifest).ok_or("not_configured")?;
    let refresh_token = set.refresh_token.as_ref().ok_or("auth")?;
    let fresh = token_request(
        r.http,
        &ep.token_url,
        Some(app),
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("client_id", &app.client_id),
        ],
        Some(refresh_token),
    )
    .await?;
    let sealed = seal_token_set(r.cp, r.unwrapper, r.org, environment_id, &fresh).await?;
    Ok((fresh, sealed))
}

/// Keeps the refreshed token set in the old one's place, trying again on a failure that may pass. This run signs in
/// with the new token either way.
async fn store_fresh(
    r: &Refresher<'_>,
    connection_id: Uuid,
    current_ref: &str,
    sealed: &SealedSet,
) {
    let Ok(body) = serde_json::to_vec(&Refreshed {
        replaces: current_ref,
        token_set: sealed,
    }) else {
        return;
    };
    for wait in STORE_TRIES {
        tokio::time::sleep(wait).await;
        match r
            .cp
            .internal_put_json(
                &format!("internal/v1/connections/{connection_id}/oauth-credential"),
                body.clone(),
                MAX_RESPONSE,
            )
            .await
        {
            Ok((204, _)) => {
                tracing::info!(connection_id = %connection_id, "oauth access token refreshed");
                return;
            }
            // The connection signs in with another token set now (changed or removed): nothing to keep.
            Ok((404 | 409, _)) => break,
            _ => {}
        }
    }
    tracing::warn!(connection_id = %connection_id, "refreshed oauth token set not stored");
}

fn no_store(h: &mut HeaderMap) {
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
}

/// The page the popup ends on: a short line, and a message to the console's window saying how it went. It names no
/// flow (the console knows its flow by its public id and reads it from the API) and never a token.
fn page(state: &BrokerState, result: Result<(), &'static str>) -> Response {
    let (title, line) = match result {
        Ok(()) => ("Signed in", "You are signed in. You can close this window."),
        Err("denied") => (
            "Not signed in",
            "The sign-in was turned down. You can close this window.",
        ),
        Err("expired") => (
            "Sign-in expired",
            "This sign-in expired or was already used. Start again from Locksmith.",
        ),
        Err("not_configured") => (
            "Sign-in not set up",
            "This install has no OAuth app for this provider. Use a token instead.",
        ),
        Err("requested") => (
            "Install requested",
            "An owner of the organization must approve the install first. Connect again once they have.",
        ),
        Err("not_admin") => (
            "Not connected",
            "Only an owner of that organization, or the account itself, can connect its installation.",
        ),
        Err("not_installed" | "not_this_app") => (
            "Not connected",
            "Your GitHub account cannot reach that installation. Start again from Locksmith.",
        ),
        Err(_) => (
            "Not signed in",
            "The sign-in did not finish. Start again from Locksmith.",
        ),
    };
    let origin = state
        .console_url
        .as_ref()
        .map(|u| u.origin().ascii_serialization())
        .unwrap_or_else(|| "*".to_owned());
    let message = serde_json::json!({
        "type": "locksmith-oauth",
        "ok": result.is_ok(),
        "reason": result.err(),
    });
    let script = format!(
        "if(window.opener){{window.opener.postMessage({message},{origin});}}if(window.opener){{window.close();}}",
        origin = serde_json::Value::String(origin),
    );
    let hash = B64.encode(Sha256::digest(script.as_bytes()));
    let html = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{title}</title>\
         <meta name=\"viewport\" content=\"width=device-width\"></head>\
         <body style=\"font-family:system-ui,sans-serif;margin:3rem;\"><h1 style=\"font-size:1.25rem\">{title}</h1>\
         <p>{line}</p><script>{script}</script></body></html>"
    );
    let status = match result {
        Ok(()) => StatusCode::OK,
        Err("expired") => StatusCode::NOT_FOUND,
        Err(_) => StatusCode::BAD_REQUEST,
    };
    let mut resp = (status, html).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    if let Ok(v) = HeaderValue::from_str(&format!(
        "default-src 'none'; script-src 'sha256-{hash}'; style-src 'unsafe-inline'; frame-ancestors 'none'"
    )) {
        h.insert(header::CONTENT_SECURITY_POLICY, v);
    }
    no_store(h);
    resp
}

#[cfg(test)]
#[path = "oauth_broker_tests.rs"]
mod tests;
