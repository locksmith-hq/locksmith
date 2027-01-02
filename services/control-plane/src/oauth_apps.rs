//! Which providers this install can sign in to with OAuth (plan easier-integrations.md, slice S3).
//!
//! The OAuth apps (client id and secret per provider) are the gateway's settings: the gateway exchanges the code and
//! refreshes tokens, so the client secret never reaches this API. This API asks the gateway which providers have an
//! app (`GET /internal/v1/oauth/apps`, the gateway service token) and builds the popup's address from the gateway's
//! public URL (`<gateway>/oauth/start?state=...`).
//!
//! [`OAuthApps`] is that dependency; [`GatewayOAuthApps`] is the HTTP client, which keeps the answer for a minute.

use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use reqwest::{StatusCode, Url};
use secrecy::SecretString;
use serde::Deserialize;

use crate::peer::{Peer, from_peer, with_path};

/// Largest answer read: a list of provider ids.
const MAX_ANSWER: usize = 16 * 1024;
/// How long one answer is kept.
const CACHE_FOR: Duration = Duration::from_secs(60);

/// Why no list came back. A static label per case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppsError {
    Setup,
    Unavailable,
    Malformed,
}

impl AppsError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::Setup => "oauth_apps_setup",
            Self::Unavailable => "oauth_apps_unavailable",
            Self::Malformed => "oauth_apps_malformed",
        }
    }
}

pub type AppsFuture<'a> = Pin<Box<dyn Future<Output = Result<Vec<String>, AppsError>> + Send + 'a>>;

/// The install's GitHub App as the gateway reports it (`GET /internal/v1/github-app`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, serde::Serialize, utoipa::ToSchema)]
pub struct GithubAppView {
    /// The app's URL name (`github.com/apps/<slug>`).
    pub slug: String,
    /// The app's page on GitHub.
    pub html_url: String,
    /// The account that owns it, for an app made from the console.
    pub owner: Option<String>,
    /// `environment` (set in the gateway's settings) or `created` (made from the console).
    pub source: String,
}

/// Whether the install has a GitHub App, and whether one can be made from the console.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, serde::Serialize, utoipa::ToSchema)]
pub struct GithubAppStatus {
    pub app: Option<GithubAppView>,
    /// A self-hosted install with no app, whose gateway can save one.
    pub can_create: bool,
}

/// Why no GitHub App setup started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupError {
    /// The install has an app already, or this gateway cannot make one.
    NotAvailable,
    /// The organization name is not a GitHub login.
    BadOrganization,
    /// Too many setups are waiting.
    Busy,
    Unavailable,
}

pub type StatusFuture<'a> =
    Pin<Box<dyn Future<Output = Result<GithubAppStatus, AppsError>> + Send + 'a>>;
pub type SetupFuture<'a> = Pin<Box<dyn Future<Output = Result<String, SetupError>> + Send + 'a>>;

/// The providers with an OAuth app, and where a sign-in starts.
pub trait OAuthApps: Send + Sync {
    /// Provider ids (`gitlab`, `bitbucket`...) whose OAuth app the gateway has.
    fn providers(&self) -> AppsFuture<'_>;
    /// The popup's address for a flow's `state`.
    fn start_url(&self, state: &str) -> String;
    /// The install's GitHub App (slice S4c).
    fn github_app(&self) -> StatusFuture<'_> {
        Box::pin(async { Err(AppsError::Unavailable) })
    }
    /// Start making the install's GitHub App: the gateway's state for the popup. `binding_hash` is the base64url
    /// SHA-256 of the binding only the admin's console gets.
    fn github_app_setup<'a>(
        &'a self,
        binding_hash: &'a str,
        organization: Option<&'a str>,
    ) -> SetupFuture<'a> {
        let _ = (binding_hash, organization);
        Box::pin(async { Err(SetupError::NotAvailable) })
    }
    /// The popup's address for a GitHub App setup's `state`.
    fn github_app_setup_url(&self, state: &str) -> String {
        let _ = state;
        String::new()
    }
}

#[derive(Deserialize)]
struct Wire {
    providers: Vec<String>,
}

/// Whether `id` reads as a provider id.
fn is_provider_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Parse the gateway's answer: provider ids only, sorted.
pub fn parse(body: &[u8]) -> Result<Vec<String>, AppsError> {
    let w: Wire = serde_json::from_slice(body).map_err(|_| AppsError::Malformed)?;
    if w.providers.len() > 200 || !w.providers.iter().all(|p| is_provider_id(p)) {
        return Err(AppsError::Malformed);
    }
    let mut out = w.providers;
    out.sort();
    out.dedup();
    Ok(out)
}

from_peer!(AppsError);

/// How this call is named in the logs.
const CALL: &str = "oauth_apps";

/// Asks the gateway over HTTP. No `Debug`/`Clone`: it holds the service token.
pub struct GatewayOAuthApps {
    gateway: Peer,
    /// The gateway's public URL, which the browser opens.
    public: Url,
    cache: Mutex<Option<(Instant, Vec<String>)>>,
}

impl GatewayOAuthApps {
    /// `internal` is where this API reaches the gateway, `public` where a browser does; `token` the gateway service
    /// token.
    pub fn new(internal: &str, public: &str, token: &SecretString) -> Result<Self, AppsError> {
        let public = Url::parse(public).map_err(|_| AppsError::Setup)?;
        if public.cannot_be_a_base() {
            return Err(AppsError::Setup);
        }
        Ok(Self {
            gateway: Peer::gateway(internal, token, Duration::from_secs(5))?,
            public,
            cache: Mutex::new(None),
        })
    }

    /// A page of the gateway for the browser, for the flow `state`.
    fn page(&self, path: &[&str], state: &str) -> String {
        let mut url = with_path(&self.public, path).unwrap_or_else(|| self.public.clone());
        url.query_pairs_mut().append_pair("state", state);
        url.into()
    }

    fn cached(&self) -> Option<Vec<String>> {
        let g = self.cache.lock().ok()?;
        g.as_ref()
            .filter(|(at, _)| at.elapsed() < CACHE_FOR)
            .map(|(_, v)| v.clone())
    }
}

impl OAuthApps for GatewayOAuthApps {
    fn providers(&self) -> AppsFuture<'_> {
        Box::pin(async move {
            if let Some(v) = self.cached() {
                return Ok(v);
            }
            let call = self.gateway.get(CALL, &["oauth", "apps"])?;
            let v = parse(&call.ok(MAX_ANSWER).await?)?;
            if let Ok(mut g) = self.cache.lock() {
                *g = Some((Instant::now(), v.clone()));
            }
            Ok(v)
        })
    }

    fn start_url(&self, state: &str) -> String {
        self.page(&["oauth", "start"], state)
    }

    fn github_app(&self) -> StatusFuture<'_> {
        Box::pin(async move {
            let call = self.gateway.get(CALL, &["github-app"])?;
            let status: GithubAppStatus = serde_json::from_slice(&call.ok(MAX_ANSWER).await?)
                .map_err(|_| AppsError::Malformed)?;
            // An app made since the list was kept: read the list again next time, so the connect dialog offers it at
            // once.
            if status.app.is_some()
                && let Ok(mut g) = self.cache.lock()
                && g.as_ref()
                    .is_some_and(|(_, v)| !v.iter().any(|p| p == "github"))
            {
                *g = None;
            }
            Ok(status)
        })
    }

    fn github_app_setup<'a>(
        &'a self,
        binding_hash: &'a str,
        organization: Option<&'a str>,
    ) -> SetupFuture<'a> {
        Box::pin(async move {
            let unavailable = |_| SetupError::Unavailable;
            let answer = self
                .gateway
                .post(CALL, &["github-app", "setups"])
                .map_err(unavailable)?
                .json(&serde_json::json!({
                    "binding_hash": binding_hash,
                    "organization": organization,
                }))
                .send()
                .await
                .map_err(unavailable)?;
            match answer.status() {
                StatusCode::OK => {}
                StatusCode::CONFLICT => return Err(SetupError::NotAvailable),
                StatusCode::BAD_REQUEST => return Err(SetupError::BadOrganization),
                StatusCode::TOO_MANY_REQUESTS => return Err(SetupError::Busy),
                _ => return Err(unavailable(answer.refused())),
            }
            let body = answer.read(MAX_ANSWER).await.map_err(unavailable)?;
            #[derive(Deserialize)]
            struct Made {
                state: String,
            }
            let made: Made = serde_json::from_slice(&body).map_err(|_| SetupError::Unavailable)?;
            let ok = made.state.len() == 43
                && made
                    .state
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
            if ok {
                Ok(made.state)
            } else {
                Err(SetupError::Unavailable)
            }
        })
    }

    fn github_app_setup_url(&self, state: &str) -> String {
        self.page(&["oauth", "github-app", "new"], state)
    }
}

/// Fixed apps, for tests and installs that set them by hand.
pub struct FixedOAuthApps {
    pub providers: Vec<String>,
    pub public: String,
}

impl OAuthApps for FixedOAuthApps {
    fn providers(&self) -> AppsFuture<'_> {
        let v = self.providers.clone();
        Box::pin(async move { Ok(v) })
    }

    fn start_url(&self, state: &str) -> String {
        format!(
            "{}/oauth/start?state={state}",
            self.public.trim_end_matches('/')
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_provider_ids_only() {
        assert_eq!(
            parse(br#"{"providers":["gitlab","bitbucket","gitlab"]}"#).unwrap(),
            ["bitbucket", "gitlab"]
        );
        for body in [
            &br#"{"providers":["GitLab"]}"#[..],
            br#"{"providers":["a b"]}"#,
            br#"{"providers":[""]}"#,
            b"nope",
        ] {
            assert_eq!(parse(body), Err(AppsError::Malformed));
        }
    }

    #[test]
    fn builds_the_start_url_on_the_public_gateway() {
        let token = SecretString::from("t".repeat(40));
        let apps = GatewayOAuthApps::new("http://gateway:8080", "https://gw.example/base/", &token)
            .unwrap();
        assert_eq!(
            apps.start_url("abc-_09"),
            "https://gw.example/base/oauth/start?state=abc-_09"
        );
    }
}
