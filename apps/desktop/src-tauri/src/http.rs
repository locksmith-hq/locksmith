//! The app's HTTPS client: `ls-http`'s policy (post-quantum TLS, OS trust store, no redirects) with a time limit, and
//! the adapter `oauth2` needs. Every answer read is bounded.

use crate::error::{Kind, Result, err};
use sha2::Digest;
use std::io::Read;
use std::time::Duration;

/// Largest settings or discovery document read.
const MAX_SETTINGS: u64 = 64 * 1024;
/// Largest token answer read.
const MAX_TOKENS: u64 = 1 << 20;

pub struct Http(pub reqwest::blocking::Client);

impl Http {
    pub fn new() -> Result<Self> {
        Self::with(|b| b.timeout(Duration::from_secs(20)))
    }

    /// For the Locksmith API, whose first request after a quiet while waits for its database to start (up to 40 s).
    pub fn api() -> Result<Self> {
        Self::with(|b| {
            b.connect_timeout(Duration::from_secs(20))
                .timeout(Duration::from_secs(60))
        })
    }

    /// For the live stream, which stays open: only connecting has a limit.
    pub fn open_ended() -> Result<Self> {
        Self::with(|b| b.connect_timeout(Duration::from_secs(20)).timeout(None))
    }

    fn with(
        limit: impl FnOnce(reqwest::blocking::ClientBuilder) -> reqwest::blocking::ClientBuilder,
    ) -> Result<Self> {
        let failed = || err(Kind::Unavailable, "Could not set up a secure connection.");
        let builder = ls_http::blocking_builder().map_err(|_| failed())?;
        Ok(Self(limit(builder).build().map_err(|_| failed())?))
    }

    /// A public JSON document. `Err`: no answer; `Ok(None)`: an answer that is not one.
    pub fn get_json(&self, url: &str) -> std::result::Result<Option<serde_json::Value>, ()> {
        let resp = self
            .0
            .get(url)
            .header("accept", "application/json")
            .send()
            .map_err(|_| ())?;
        if !resp.status().is_success() {
            return Ok(None);
        }
        let mut body = Vec::new();
        resp.take(MAX_SETTINGS)
            .read_to_end(&mut body)
            .map_err(|_| ())?;
        Ok(serde_json::from_slice(&body).ok())
    }

    /// Posts JSON without a sign-in. The status, and the answer when it is JSON; `Err`: no answer.
    pub fn post_json(
        &self,
        url: &str,
        body: String,
    ) -> std::result::Result<(u16, Option<serde_json::Value>), ()> {
        let resp = self
            .0
            .post(url)
            .header("accept", "application/json")
            .header("content-type", "application/json")
            .header("x-amz-content-sha256", body_hash(&body))
            .body(body)
            .send()
            .map_err(|_| ())?;
        let status = resp.status().as_u16();
        let mut body = Vec::new();
        resp.take(MAX_SETTINGS)
            .read_to_end(&mut body)
            .map_err(|_| ())?;
        Ok((status, serde_json::from_slice(&body).ok()))
    }
}

/// The cloud API's edge signs each request and needs the hash of its body, an empty one too; others ignore it.
pub fn body_hash(body: &str) -> String {
    sha2::Sha256::digest(body)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

/// Hands every status answer to `oauth2` as it is, so a refusal reads as one and not as a broken connection.
impl oauth2::SyncHttpClient for Http {
    type Error = oauth2::HttpClientError<reqwest::Error>;

    fn call(
        &self,
        request: oauth2::HttpRequest,
    ) -> std::result::Result<oauth2::HttpResponse, Self::Error> {
        let mut req = self.0.post(request.uri().to_string());
        for (name, value) in request.headers() {
            req = req.header(name.as_str(), value.as_bytes());
        }
        let response = req.body(request.body().clone()).send().map_err(Box::new)?;
        let mut builder = oauth2::http::Response::builder().status(response.status().as_u16());
        if let Some(ct) = response.headers().get("content-type") {
            builder = builder.header("content-type", ct.as_bytes());
        }
        let mut body = Vec::new();
        response
            .take(MAX_TOKENS)
            .read_to_end(&mut body)
            .map_err(|e| oauth2::HttpClientError::Other(e.to_string()))?;
        builder.body(body).map_err(oauth2::HttpClientError::Http)
    }
}
