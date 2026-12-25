//! Making a self-hosted install's own GitHub App in one click: GitHub's manifest flow (plan easier-integrations.md,
//! slice S4c).
//!
//! The hosted service sets its app in the environment ([`crate::github_app`]). A self-hosted install has none, and
//! registering one by hand means copying an id, a client secret and a private key into settings. Instead an install
//! admin presses "Create GitHub App" in the console:
//!
//! 1. The API (admins only) asks this gateway for a setup (`POST /internal/v1/github-app/setups`, the service token)
//!    with the SHA-256 of a binding it hands only to that admin's console. The gateway keeps the setup in memory for
//!    an hour (GitHub's limit for the flow) under a random state.
//! 2. The console opens `GET /oauth/github-app/new?state=...` in a popup and passes the binding to it with
//!    `postMessage` from the console's own origin. The page posts both back (`POST /oauth/github-app/new`), which
//!    claims the setup once, sets a cookie bound to it, and answers the manifest and where to post it. The page
//!    submits the manifest to GitHub, where the admin can rename the app and creates it.
//! 3. GitHub sends the browser to `GET /oauth/github-app/created?code=...&state=...`. With the same state and the
//!    cookie (so only the browser that claimed the setup can finish it), the gateway turns the code into the app's
//!    credentials (`POST /app-manifests/{code}/conversions`), writes them to the app file and uses the app at once.
//!
//! The app file is `LOCKSMITH_GITHUB_APP_FILE` (`locksmith serve` sets `$LOCKSMITH_DATA_DIR/github-app.json`), `0600`,
//! read again at every start. Without it, or with the app set in the environment, no setup starts.
//! `GET /internal/v1/github-app` tells the API which app is in use and whether one can be made.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Json;
use axum::Router;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;
use zeroize::{Zeroize, Zeroizing};

use crate::decrypt::ControlPlane;
use crate::github_app::{GithubApp, send};
use crate::oauth_broker::{Apps, CALLBACK_PATH};

/// The app file's setting.
pub const ENV_FILE: &str = "LOCKSMITH_GITHUB_APP_FILE";
pub const STATUS_PATH: &str = "/internal/v1/github-app";
pub const SETUPS_PATH: &str = "/internal/v1/github-app/setups";
pub const NEW_PATH: &str = "/oauth/github-app/new";
pub const CREATED_PATH: &str = "/oauth/github-app/created";

/// GitHub gives an hour for the whole flow.
const SETUP_FOR: Duration = Duration::from_secs(60 * 60);
/// Setups kept at once; more are refused until older ones expire.
const MAX_SETUPS: usize = 16;
/// GitHub App names are at most 34 characters.
const MAX_NAME: usize = 34;

/// Where an app in use came from.
#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// `LOCKSMITH_GITHUB_APP_*`.
    Environment,
    /// The app file, written by the manifest flow.
    Created,
}

/// What the app file and the console show about a made app, besides its credentials.
#[derive(Clone, Serialize, Deserialize)]
pub struct Made {
    pub slug: String,
    pub html_url: String,
    /// The account that owns the app.
    #[serde(default)]
    pub owner: Option<String>,
}

/// A setup waiting for GitHub.
struct Pending {
    binding_hash: [u8; 32],
    organization: Option<String>,
    made: Instant,
    /// Set when the console's popup claims the setup: the SHA-256 of the cookie it got.
    cookie_hash: Option<[u8; 32]>,
}

/// The manifest flow's state. No `Debug`.
pub struct Setup {
    file: Option<PathBuf>,
    source: Mutex<Option<Source>>,
    made: Mutex<Option<Made>>,
    pending: Mutex<HashMap<String, Pending>>,
    /// Held while one setup converts, saves and switches to its app, so two setups that come back together never
    /// both save one.
    finishing: tokio::sync::Mutex<()>,
    /// `https://github.com` and `https://api.github.com` (tests: a local fake GitHub).
    web: Url,
    api: Url,
}

impl Setup {
    /// A setup that writes to `file`; `env_app` when the environment already sets an app.
    pub fn new(file: Option<PathBuf>, env_app: bool) -> Self {
        Self {
            file,
            source: Mutex::new(env_app.then_some(Source::Environment)),
            made: Mutex::new(None),
            pending: Mutex::new(HashMap::new()),
            finishing: tokio::sync::Mutex::new(()),
            web: Url::parse("https://github.com").expect("static URL"),
            api: Url::parse("https://api.github.com").expect("static URL"),
        }
    }

    /// The same at other GitHub addresses (tests).
    pub fn at(mut self, web: Url, api: Url) -> Self {
        self.web = web;
        self.api = api;
        self
    }

    /// At start: with no app from the environment, use the app the file names, if there is one. `Err` names the file
    /// when it is there but unreadable, so the gateway does not start without the app it was given.
    pub fn load(&self, apps: &Apps) -> Result<(), String> {
        if self.source() == Some(Source::Environment) {
            return Ok(());
        }
        let Some(path) = self.file.as_deref() else {
            return Ok(());
        };
        let raw = match std::fs::read(path) {
            Ok(raw) => Zeroizing::new(raw),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(_) => return Err(path.display().to_string()),
        };
        let file: AppFile = serde_json::from_slice(&raw).map_err(|_| path.display().to_string())?;
        let app = file.app(&self.web, &self.api);
        if !app.key_works() {
            return Err(path.display().to_string());
        }
        apps.set_github(app);
        self.set(Source::Created, Some(file.made()));
        Ok(())
    }

    fn source(&self) -> Option<Source> {
        self.source.lock().ok().and_then(|s| *s)
    }

    fn set(&self, source: Source, made: Option<Made>) {
        if let Ok(mut s) = self.source.lock() {
            *s = Some(source);
        }
        if let Ok(mut m) = self.made.lock() {
            *m = made;
        }
    }

    fn take_expired(pending: &mut HashMap<String, Pending>) {
        pending.retain(|_, p| p.made.elapsed() < SETUP_FOR);
    }
}

/// The app file. No `Debug`; its strings are wiped when it is dropped.
#[derive(Serialize, Deserialize)]
struct AppFile {
    app_id: u64,
    slug: String,
    client_id: String,
    client_secret: String,
    private_key: String,
    html_url: String,
    #[serde(default)]
    owner: Option<String>,
}

impl AppFile {
    fn app(&self, web: &Url, api: &Url) -> GithubApp {
        GithubApp::new(
            self.app_id,
            &self.slug,
            &self.client_id,
            &self.client_secret,
            &self.private_key,
        )
        .at(web.clone(), api.clone())
    }

    fn made(&self) -> Made {
        Made {
            slug: self.slug.clone(),
            html_url: self.html_url.clone(),
            owner: self.owner.clone(),
        }
    }
}

impl Drop for AppFile {
    fn drop(&mut self) {
        self.client_secret.zeroize();
        self.private_key.zeroize();
    }
}

/// What the routes need. No `Debug`.
#[derive(Clone)]
pub struct SetupState {
    pub control_plane: Arc<ControlPlane>,
    pub apps: Arc<Apps>,
    pub setup: Arc<Setup>,
    /// The gateway's public URL: GitHub comes back to `<public>/oauth/github-app/created`.
    pub public_url: Option<Url>,
    /// The console: the origin the popup takes the binding from, and the app's homepage.
    pub console_url: Option<Url>,
    pub http: reqwest::Client,
}

pub fn router(state: SetupState) -> Router {
    Router::new()
        .route(STATUS_PATH, get(status))
        .route(SETUPS_PATH, post(start))
        .route(NEW_PATH, get(new_page).post(claim))
        .route(CREATED_PATH, get(created))
        .with_state(state)
}

fn service_token(state: &SetupState, headers: &HeaderMap) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|t| state.control_plane.is_service_token(t))
}

/// Whether this gateway can make an app now: an app file, both URLs, and no app in use.
fn can_create(state: &SetupState) -> bool {
    state.setup.file.is_some()
        && state.public_url.is_some()
        && state.console_url.is_some()
        && state.apps.github().is_none()
}

#[derive(Serialize)]
struct AppView {
    slug: String,
    html_url: String,
    owner: Option<String>,
    source: Source,
}

#[derive(Serialize)]
struct StatusView {
    app: Option<AppView>,
    can_create: bool,
}

/// `GET /internal/v1/github-app` (service token): the app in use, and whether one can be made.
async fn status(State(state): State<SetupState>, headers: HeaderMap) -> Response {
    if !service_token(&state, &headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let app = state.apps.github().map(|app| {
        let made = state.setup.made.lock().ok().and_then(|m| m.clone());
        let source = state.setup.source().unwrap_or(Source::Environment);
        match made {
            Some(m) if source == Source::Created => AppView {
                slug: m.slug,
                html_url: m.html_url,
                owner: m.owner,
                source,
            },
            _ => AppView {
                slug: app.slug().to_owned(),
                html_url: app.html_url(),
                owner: None,
                source,
            },
        }
    });
    Json(StatusView {
        app,
        can_create: can_create(&state),
    })
    .into_response()
}

#[derive(Deserialize)]
struct SetupBody {
    /// Base64url of the SHA-256 of the binding the API handed the admin's console.
    binding_hash: String,
    /// The organization to make the app in; the admin's own account without one.
    #[serde(default)]
    organization: Option<String>,
}

#[derive(Serialize)]
struct SetupMade {
    state: String,
}

/// A GitHub account login: letters, digits and single hyphens, at most 39.
pub fn is_login(s: &str) -> bool {
    (1..=39).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !s.starts_with('-')
        && !s.ends_with('-')
        && !s.contains("--")
}

fn random_b64(n: usize) -> Option<String> {
    let mut raw = Zeroizing::new(vec![0u8; n]);
    getrandom::fill(raw.as_mut()).ok()?;
    Some(B64URL.encode(raw.as_slice()))
}

fn hash(s: &str) -> [u8; 32] {
    Sha256::digest(s.as_bytes()).into()
}

/// `POST /internal/v1/github-app/setups` (service token) `{binding_hash, organization?}`: step 1. `409` when an app
/// is in use or none can be made here, `429` when too many setups wait.
async fn start(
    State(state): State<SetupState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if !service_token(&state, &headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Ok(b) = serde_json::from_slice::<SetupBody>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Some(binding_hash) = B64URL
        .decode(b.binding_hash.as_bytes())
        .ok()
        .and_then(|h| <[u8; 32]>::try_from(h).ok())
    else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let organization = b
        .organization
        .map(|o| o.trim().to_owned())
        .filter(|o| !o.is_empty());
    if organization.as_deref().is_some_and(|o| !is_login(o)) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if !can_create(&state) {
        return StatusCode::CONFLICT.into_response();
    }
    let Some(flow_state) = random_b64(32) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    {
        let Ok(mut pending) = state.setup.pending.lock() else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        Setup::take_expired(&mut pending);
        if pending.len() >= MAX_SETUPS {
            return StatusCode::TOO_MANY_REQUESTS.into_response();
        }
        pending.insert(
            flow_state.clone(),
            Pending {
                binding_hash,
                organization,
                made: Instant::now(),
                cookie_hash: None,
            },
        );
    }
    tracing::info!("github app setup started");
    Json(SetupMade { state: flow_state }).into_response()
}

#[derive(Deserialize)]
struct StateQuery {
    #[serde(default)]
    state: String,
}

/// A state as [`start`] makes them.
fn is_state(s: &str) -> bool {
    s.len() == 43
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// `GET /oauth/github-app/new?state=...`: the popup's page (step 2). It goes on only with the binding the console
/// hands it from the console's own origin.
async fn new_page(State(state): State<SetupState>, Query(q): Query<StateQuery>) -> Response {
    let (Some(_), Some(console)) = (state.public_url.as_ref(), state.console_url.as_ref()) else {
        return end_page(&state, Err("not_available"));
    };
    if !is_state(&q.state) {
        return end_page(&state, Err("expired"));
    }
    let script = format!(
        "(function(){{var s={s},o={o},p=document.getElementById('m');\
         if(!window.opener){{p.textContent='Start from Locksmith: Settings, Integrations.';return;}}\
         window.addEventListener('message',function(e){{\
         if(e.origin!==o||e.source!==window.opener||!e.data||e.data.type!=='locksmith-github-app-binding'\
         ||typeof e.data.binding!=='string')return;\
         fetch(location.pathname,{{method:'POST',credentials:'same-origin',headers:{{'content-type':'application/json'}},\
         body:JSON.stringify({{state:s,binding:e.data.binding}})}})\
         .then(function(r){{return r.ok?r.json():Promise.reject(r.status);}})\
         .then(function(j){{var f=document.createElement('form');f.method='post';f.action=j.action;\
         var i=document.createElement('input');i.type='hidden';i.name='manifest';i.value=j.manifest;\
         f.appendChild(i);document.body.appendChild(f);f.submit();}})\
         .catch(function(){{p.textContent='This setup expired or was already used. Start again from Locksmith.';}});\
         }});window.opener.postMessage({{type:'locksmith-github-app-ready'}},o);}})();",
        s = serde_json::Value::String(q.state.clone()),
        o = serde_json::Value::String(console.origin().ascii_serialization()),
    );
    let digest = B64.encode(Sha256::digest(script.as_bytes()));
    let html = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Create GitHub App</title>\
         <meta name=\"viewport\" content=\"width=device-width\"></head>\
         <body style=\"font-family:system-ui,sans-serif;margin:3rem;\"><h1 style=\"font-size:1.25rem\">Create GitHub App</h1>\
         <p id=\"m\">Taking you to GitHub.</p><script>{script}</script></body></html>"
    );
    let csp = format!(
        "default-src 'none'; script-src 'sha256-{digest}'; connect-src 'self'; style-src 'unsafe-inline'; \
         form-action {}; frame-ancestors 'none'",
        state.setup.web.origin().ascii_serialization()
    );
    html_response(StatusCode::OK, html, &csp)
}

#[derive(Deserialize)]
struct ClaimBody {
    state: String,
    binding: String,
}

#[derive(Serialize)]
struct Claimed {
    action: String,
    manifest: String,
}

/// The cookie that ties GitHub's return to the browser that claimed the setup. `__Host-` on HTTPS.
fn cookie_name(public: &Url) -> &'static str {
    if public.scheme() == "https" {
        "__Host-ls_github_app_setup"
    } else {
        "ls_github_app_setup"
    }
}

/// `POST /oauth/github-app/new` `{state, binding}` from the popup's own page: claims the setup once, sets the cookie,
/// and answers the manifest and where the page posts it.
async fn claim(
    State(state): State<SetupState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let (Some(public), Some(console)) = (state.public_url.as_ref(), state.console_url.as_ref())
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let same_origin = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|o| o == public.origin().ascii_serialization());
    if !same_origin {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(c) = serde_json::from_slice::<ClaimBody>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Some(cookie) = random_b64(32) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let organization = {
        let Ok(mut pending) = state.setup.pending.lock() else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        Setup::take_expired(&mut pending);
        let Some(p) = pending.get_mut(&c.state) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let bound: bool = p
            .binding_hash
            .iter()
            .zip(hash(&c.binding))
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0;
        if p.cookie_hash.is_some() || !bound {
            return StatusCode::NOT_FOUND.into_response();
        }
        p.cookie_hash = Some(hash(&cookie));
        p.organization.clone()
    };
    let path = match organization.as_deref() {
        Some(org) => format!("/organizations/{org}/settings/apps/new"),
        None => "/settings/apps/new".to_owned(),
    };
    let Ok(mut action) = Url::parse(&format!(
        "{}{path}",
        state.setup.web.as_str().trim_end_matches('/')
    )) else {
        return StatusCode::CONFLICT.into_response();
    };
    action.query_pairs_mut().append_pair("state", &c.state);
    let manifest = manifest(public, console).to_string();
    let mut resp = Json(Claimed {
        action: action.into(),
        manifest,
    })
    .into_response();
    let secure = if public.scheme() == "https" {
        "; Secure"
    } else {
        ""
    };
    if let Ok(v) = HeaderValue::from_str(&format!(
        "{}={cookie}; Path=/; Max-Age={}; HttpOnly; SameSite=Lax{secure}",
        cookie_name(public),
        SETUP_FOR.as_secs()
    )) {
        resp.headers_mut().insert(header::SET_COOKIE, v);
    }
    no_store(resp.headers_mut());
    resp
}

fn join(base: &Url, path: &str) -> String {
    format!("{}{path}", base.as_str().trim_end_matches('/'))
}

/// The app GitHub is asked to make: private, user authorization during install (the connect flow checks who
/// installed it), the permissions the GitHub Actions secrets sync needs, and no webhook.
pub fn manifest(public: &Url, console: &Url) -> serde_json::Value {
    let host = public.host_str().unwrap_or("self-hosted");
    let mut name = format!("Locksmith {host}");
    name.truncate(
        name.char_indices()
            .nth(MAX_NAME)
            .map_or(name.len(), |(i, _)| i),
    );
    serde_json::json!({
        "name": name.trim_end(),
        "url": console.as_str(),
        "description": "Syncs secrets from Locksmith to GitHub Actions.",
        "public": false,
        "redirect_url": join(public, CREATED_PATH),
        "callback_urls": [join(public, CALLBACK_PATH)],
        "request_oauth_on_install": true,
        "hook_attributes": { "url": join(public, "/oauth/github-app/hook"), "active": false },
        "default_events": [],
        "default_permissions": {
            "metadata": "read",
            "secrets": "write",
            "environments": "write",
            "organization_secrets": "write",
            "members": "read",
        },
    })
}

#[derive(Deserialize)]
struct CreatedQuery {
    #[serde(default)]
    state: String,
    #[serde(default)]
    code: Option<String>,
}

/// GitHub's answer to the conversion. No `Debug`; its secrets are wiped when it is dropped.
#[derive(Deserialize)]
struct Conversion {
    id: u64,
    slug: String,
    client_id: String,
    client_secret: String,
    pem: String,
    #[serde(default)]
    webhook_secret: Option<String>,
    html_url: String,
    #[serde(default)]
    owner: Option<Owner>,
}

impl Drop for Conversion {
    fn drop(&mut self) {
        self.client_secret.zeroize();
        self.pem.zeroize();
        if let Some(w) = self.webhook_secret.as_mut() {
            w.zeroize();
        }
    }
}

#[derive(Deserialize)]
struct Owner {
    login: String,
}

/// The value of the cookie `name` a request came with.
pub(crate) fn cookie_of<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

/// `GET /oauth/github-app/created?code=...&state=...`: step 3. Ends on a page that tells the console how it went.
async fn created(
    State(state): State<SetupState>,
    headers: HeaderMap,
    Query(q): Query<CreatedQuery>,
) -> Response {
    let result = finish(&state, &headers, &q).await;
    match &result {
        Ok(slug) => tracing::info!(github.app = %slug, "github app created for this install"),
        Err(reason) => tracing::warn!(reason, "github app setup did not finish"),
    }
    let mut resp = end_page(&state, result.map(|_| ()));
    if let Some(public) = state.public_url.as_ref() {
        let secure = if public.scheme() == "https" {
            "; Secure"
        } else {
            ""
        };
        if let Ok(v) = HeaderValue::from_str(&format!(
            "{}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax{secure}",
            cookie_name(public)
        )) {
            resp.headers_mut().insert(header::SET_COOKIE, v);
        }
    }
    resp
}

async fn finish(
    state: &SetupState,
    headers: &HeaderMap,
    q: &CreatedQuery,
) -> Result<String, &'static str> {
    let public = state.public_url.as_ref().ok_or("not_available")?;
    let path = state.setup.file.as_deref().ok_or("not_available")?;
    let cookie = cookie_of(headers, cookie_name(public)).ok_or("expired")?;
    {
        let mut pending = state.setup.pending.lock().map_err(|_| "unavailable")?;
        Setup::take_expired(&mut pending);
        let ok = pending
            .get(&q.state)
            .and_then(|p| p.cookie_hash)
            .is_some_and(|h| h == hash(cookie));
        if !ok {
            return Err("expired");
        }
        // Used once, whatever follows.
        pending.remove(&q.state);
    }
    let code = q
        .code
        .as_deref()
        .filter(|c| (1..=128).contains(&c.len()) && c.bytes().all(|b| b.is_ascii_alphanumeric()))
        .ok_or("denied")?;
    // One setup at a time from here: the check, the conversion, the file and the switch.
    let _finishing = state.setup.finishing.lock().await;
    if state.apps.github().is_some() {
        return Err("exists");
    }
    let url = format!(
        "{}/app-manifests/{code}/conversions",
        state.setup.api.as_str().trim_end_matches('/')
    );
    let (status, body) = send(state.http.post(url))
        .await
        .map_err(|_| "provider_error")?;
    if status != 201 {
        return Err("provider_error");
    }
    let c: Conversion = serde_json::from_slice(&body).map_err(|_| "provider_error")?;
    let slug_ok = !c.slug.is_empty()
        && c.slug
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-');
    if c.id == 0 || !slug_ok || c.client_id.is_empty() || c.client_secret.is_empty() {
        return Err("provider_error");
    }
    let file = AppFile {
        app_id: c.id,
        slug: c.slug.clone(),
        client_id: c.client_id.clone(),
        client_secret: c.client_secret.clone(),
        private_key: c.pem.clone(),
        html_url: c.html_url.clone(),
        owner: c.owner.as_ref().map(|o| o.login.clone()),
    };
    drop(c);
    let app = file.app(&state.setup.web, &state.setup.api);
    if !app.key_works() {
        return Err("provider_error");
    }
    write_file(path, &file).map_err(|_| "not_saved")?;
    state.apps.set_github(app);
    state.setup.set(Source::Created, Some(file.made()));
    Ok(file.slug.clone())
}

/// Writes the app file `0600`, whole or not at all (a temporary file renamed into place).
fn write_file(path: &Path, file: &AppFile) -> std::io::Result<()> {
    use std::io::Write as _;
    let json = Zeroizing::new(serde_json::to_vec(file).map_err(std::io::Error::other)?);
    let dir = path.parent().unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("github-app.json");
    let tmp = dir.join(format!(".{name}.{}", std::process::id()));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let result = (|| {
        let mut f = opts.open(&tmp)?;
        f.write_all(&json)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

fn no_store(h: &mut HeaderMap) {
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
}

fn html_response(status: StatusCode, html: String, csp: &str) -> Response {
    let mut resp = (status, html).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    if let Ok(v) = HeaderValue::from_str(csp) {
        h.insert(header::CONTENT_SECURITY_POLICY, v);
    }
    no_store(h);
    resp
}

/// The last page: tells the console (`postMessage` to its origin) and closes.
fn end_page(state: &SetupState, result: Result<(), &'static str>) -> Response {
    let (title, line) = match result {
        Ok(()) => (
            "GitHub App created",
            "This install now connects to GitHub with its own app. You can close this window.",
        ),
        Err("expired") => (
            "Setup expired",
            "This setup expired or was already used. Start again from Locksmith.",
        ),
        Err("denied") => (
            "Not created",
            "The app was not created. You can close this window.",
        ),
        Err("exists") => (
            "Not created",
            "This install already has a GitHub App. You can close this window.",
        ),
        Err("not_available") => (
            "Not available",
            "This install cannot create a GitHub App. Set one in its settings instead.",
        ),
        Err("not_saved") => (
            "Not saved",
            "GitHub made the app, but this install could not save it. Delete the app on GitHub and try again.",
        ),
        Err(_) => (
            "Not created",
            "The setup did not finish. Start again from Locksmith.",
        ),
    };
    let origin = state
        .console_url
        .as_ref()
        .map(|u| u.origin().ascii_serialization())
        .unwrap_or_else(|| "*".to_owned());
    let message = serde_json::json!({
        "type": "locksmith-github-app",
        "ok": result.is_ok(),
        "reason": result.err(),
    });
    let script = format!(
        "if(window.opener){{window.opener.postMessage({message},{origin});window.close();}}",
        origin = serde_json::Value::String(origin),
    );
    let digest = B64.encode(Sha256::digest(script.as_bytes()));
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
    html_response(
        status,
        html,
        &format!(
            "default-src 'none'; script-src 'sha256-{digest}'; style-src 'unsafe-inline'; frame-ancestors 'none'"
        ),
    )
}

#[cfg(test)]
#[path = "github_app_setup_tests.rs"]
mod tests;
