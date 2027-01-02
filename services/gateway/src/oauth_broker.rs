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
//!    client id, the PKCE `S256` challenge and the state. The browser gets a cookie for this one sign-in.
//! 3. `GET /oauth/callback`, only in a browser that holds that cookie, claims the flow again, once (`POST
//!    /internal/v1/oauth-flows/exchange`, which gives the verifier), exchanges the code at the provider's token URL
//!    with the app's client secret, and seals the token set (access token, refresh token, expiry) as version 1 of a
//!    fresh id to the environment's X-Wing seal key, which it unwraps with the KMS as a version restore does: a key
//!    not wrapped by the KMS for this environment does not unwrap, so a control plane cannot slip in its own. It
//!    stores the two blobs (`PUT /internal/v1/oauth-flows/{id}`) and shows a page that tells the console's window
//!    the flow ended. No token reaches the browser or the control plane in the clear.
//!
//! Refresh on use ([`access_token`]): a sync or a check that signs in with an expired (or nearly expired) access token
//! takes the connection's refresh lease from the control plane, refreshes at the token URL, seals the new token set the
//! same way and has it take the old one's place (`PUT /internal/v1/connections/{id}/oauth-credential`). A run that
//! finds the lease held waits for the other run's token set.
//!
//! Signing in to an MCP server (provider `mcp`) takes the same steps, with two differences: the gateway finds the
//! server's authorization server and registers Locksmith there on the way out ([`crate::mcp_oauth`]), so only a vendor
//! that takes no registration needs an app ([`crate::mcp_apps`]), and the token set belongs to one user's account, sealed to the workspace's key.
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

use crate::decrypt::{CacheSettings, ControlPlane, Decryptor, DekCache, Unwrapper};
use crate::github_app::{self, GithubApp};
use crate::github_app_setup::cookie_of;
use crate::mcp_apps::McpApps;
use crate::mcp_oauth;
use crate::reseal::ResealStore;
use crate::sync_run::ManifestLookup;

mod exchange;
mod pages;
mod refresher;
mod token_set;

pub use exchange::*;
use pages::*;
pub use refresher::*;
pub use token_set::*;

/// The routes, relative to the gateway's root.
pub const START_PATH: &str = "/oauth/start";
pub const CALLBACK_PATH: &str = "/oauth/callback";
/// Where the popup goes when a sign-in ends before the provider's page.
pub const ENDED_PATH: &str = "/oauth/ended";
pub const APPS_PATH: &str = "/internal/v1/oauth/apps";

/// How long the browser keeps a sign-in's cookie: as long as the control plane lets a sign-in take
/// (`FLOW_WINDOW_SECS` there).
const FLOW_COOKIE_SECS: u32 = 600;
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
    /// The apps users sign in to MCP servers with.
    pub mcp: Arc<McpApps>,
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
            mcp: Arc::new(McpApps::from_lookup(&get)?),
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
        self.apps.is_empty() && self.github().is_none() && self.mcp.is_empty()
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
    /// Tests only: an MCP server and its authorization server may be plain `http` on this machine.
    pub local_test_provider: bool,
}

pub fn router(state: BrokerState) -> Router {
    Router::new()
        .route(APPS_PATH, get(apps))
        .route(START_PATH, get(start_page).post(start))
        .route(CALLBACK_PATH, get(callback))
        .route(ENDED_PATH, get(ended))
        .route(mcp_oauth::CLIENT_PATH, get(client_document))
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
    let mut providers = Vec::new();
    if state.public_url.is_some() {
        providers = state.apps.ids();
        // Needs no app: the gateway registers at each server's own authorization server.
        providers.push(mcp_oauth::PROVIDER.to_owned());
        providers.sort();
    }
    Json(AppList { providers }).into_response()
}

/// `GET /oauth/client.json`: who Locksmith is, for the authorization servers that read it instead of registering
/// clients.
async fn client_document(State(state): State<BrokerState>) -> Response {
    let document = state.public_url.as_ref().and_then(|public| {
        mcp_oauth::client_document(&at(public, mcp_oauth::CLIENT_PATH), &redirect_uri(public))
    });
    match document {
        Some(body) => (
            [
                (header::CONTENT_TYPE, "application/json"),
                (header::CACHE_CONTROL, "public, max-age=3600"),
            ],
            body,
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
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
        Err("other_browser") => (
            "Not signed in",
            "This sign-in was not started in this browser, or the browser blocks cookies here. Start again from \
             Locksmith and finish in the same browser.",
        ),
        Err("not_configured") => (
            "Sign-in not set up",
            "This install has no OAuth app for this provider. Use a token instead.",
        ),
        Err("no_oauth" | "no_pkce") => (
            "Sign-in not available",
            "This MCP server does not offer a sign-in Locksmith can use. Use a key instead.",
        ),
        Err("needs_client" | "registration_refused") => (
            "Sign-in needs a client ID",
            "This MCP server does not register new clients by itself. Add a client ID in Locksmith.",
        ),
        Err("unreachable") => (
            "Not signed in",
            "The MCP server did not answer. Try again in a few minutes.",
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
    // The console cannot tell this reason (the sign-in still waits), so the window stays open and does.
    let close = if result == Err("other_browser") {
        ""
    } else {
        "if(window.opener){window.close();}"
    };
    let script = format!(
        "if(window.opener){{window.opener.postMessage({message},{origin});}}{close}",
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
    crate::answer::private_page(h);
    resp
}

#[cfg(test)]
#[path = "oauth_broker_tests.rs"]
mod tests;
