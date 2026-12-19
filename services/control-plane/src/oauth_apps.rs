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
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;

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

/// The providers with an OAuth app, and where a sign-in starts.
pub trait OAuthApps: Send + Sync {
    /// Provider ids (`gitlab`, `bitbucket`...) whose OAuth app the gateway has.
    fn providers(&self) -> AppsFuture<'_>;
    /// The popup's address for a flow's `state`.
    fn start_url(&self, state: &str) -> String;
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

/// Asks the gateway over HTTP. No `Debug`/`Clone`: it holds the service token.
pub struct GatewayOAuthApps {
    client: reqwest::Client,
    /// Where this API calls the gateway.
    internal: Url,
    /// The gateway's public URL, which the browser opens.
    public: Url,
    token: SecretString,
    cache: Mutex<Option<(Instant, Vec<String>)>>,
}

impl GatewayOAuthApps {
    /// `internal` is where this API reaches the gateway, `public` where a browser does; `token` the gateway service
    /// token.
    pub fn new(internal: &str, public: &str, token: &SecretString) -> Result<Self, AppsError> {
        let client = ls_http::builder()
            .map_err(|_| AppsError::Setup)?
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|_| AppsError::Setup)?;
        let internal = Url::parse(internal).map_err(|_| AppsError::Setup)?;
        let public = Url::parse(public).map_err(|_| AppsError::Setup)?;
        if public.cannot_be_a_base() {
            return Err(AppsError::Setup);
        }
        Ok(Self {
            client,
            internal,
            public,
            token: SecretString::from(token.expose_secret().to_owned()),
            cache: Mutex::new(None),
        })
    }

    fn url(base: &Url, segments: &[&str]) -> Result<Url, AppsError> {
        let mut url = base.clone();
        url.path_segments_mut()
            .map_err(|_| AppsError::Setup)?
            .pop_if_empty()
            .extend(segments);
        Ok(url)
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
            let resp = self
                .client
                .get(Self::url(
                    &self.internal,
                    &["internal", "v1", "oauth", "apps"],
                )?)
                .bearer_auth(self.token.expose_secret())
                .send()
                .await
                .map_err(|_| AppsError::Unavailable)?;
            if resp.status() != StatusCode::OK {
                return Err(AppsError::Unavailable);
            }
            let bytes = resp.bytes().await.map_err(|_| AppsError::Unavailable)?;
            if bytes.len() > MAX_ANSWER {
                return Err(AppsError::Malformed);
            }
            let v = parse(&bytes)?;
            if let Ok(mut g) = self.cache.lock() {
                *g = Some((Instant::now(), v.clone()));
            }
            Ok(v)
        })
    }

    fn start_url(&self, state: &str) -> String {
        let mut url =
            Self::url(&self.public, &["oauth", "start"]).unwrap_or_else(|_| self.public.clone());
        url.query_pairs_mut().append_pair("state", state);
        url.into()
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
