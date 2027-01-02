//! What every adapter that makes HTTP calls does the same way: take only a sign-in method of its manifest, leave only
//! for the manifest's hosts, keep writes apart, and read an answer up to a size.

use std::time::{Duration, Instant};

use reqwest::Response;
use reqwest::header::RETRY_AFTER;
use serde_json::Value;
use tokio::sync::Mutex;
use url::Url;
use zeroize::Zeroizing;

use crate::error::ProviderError;
use crate::manifest::{Manifest, host_allowed};
use crate::model::{AuthContext, Scope};

/// When the last paced call left: calls keep the manifest's `rps` apart.
#[derive(Default)]
pub(crate) struct Pacer(Mutex<Option<Instant>>);

impl Pacer {
    /// Waits for this call's turn.
    pub async fn wait(&self, manifest: &Manifest) {
        let Some(rps) = manifest.limits.rps.filter(|r| *r > 0.0) else {
            return;
        };
        let gap = Duration::from_secs_f64(1.0 / rps);
        let mut last = self.0.lock().await;
        if let Some(t) = *last {
            let since = t.elapsed();
            if since < gap {
                tokio::time::sleep(gap - since).await;
            }
        }
        *last = Some(Instant::now());
    }
}

/// Refuses a sign-in method the manifest does not list.
pub(crate) fn check_method(manifest: &Manifest, auth: &AuthContext) -> Result<(), ProviderError> {
    manifest
        .auth
        .iter()
        .any(|a| a.method.as_str() == auth.method)
        .then_some(())
        .ok_or(ProviderError::Auth)
}

/// The hosts of the connection's own settings (a self-hosted server's address), by setting.
pub(crate) fn config_hosts(scope: &Scope) -> Vec<(String, String)> {
    scope
        .config
        .iter()
        .filter_map(|(k, v)| {
            Url::parse(v)
                .ok()
                .and_then(|u| u.host_str().map(|h| (k.clone(), h.to_owned())))
        })
        .collect()
}

/// A call leaves over `https`, without a credential in its address, and only for a host the manifest allows.
/// `allow_http` is for tests against a local server.
pub(crate) fn check_url(
    manifest: &Manifest,
    url: &Url,
    allow_http: bool,
    config_hosts: &[(String, String)],
) -> Result<(), ProviderError> {
    let scheme_ok = url.scheme() == "https" || (allow_http && url.scheme() == "http");
    let host = url.host_str().ok_or(ProviderError::EgressDenied)?;
    if !scheme_ok
        || !url.username().is_empty()
        || url.password().is_some()
        || !host_allowed(&manifest.egress, host, config_hosts)
    {
        return Err(ProviderError::EgressDenied);
    }
    Ok(())
}

/// How long the provider asks to wait (`retry-after`, in seconds).
pub(crate) fn retry_after(resp: &Response) -> Option<Duration> {
    resp.headers()
        .get(RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(Duration::from_secs)
}

/// The answer's bytes, at most `max`. Zeroized when dropped: a read answers values.
pub(crate) async fn read_body(
    resp: &mut Response,
    max: usize,
) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
    let mut buf = Zeroizing::new(Vec::new());
    while let Some(chunk) = resp.chunk().await.map_err(|_| ProviderError::Transient)? {
        if buf.len() + chunk.len() > max {
            return Err(ProviderError::Invalid);
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// The JSON of an answer; `null` for an empty one.
pub(crate) fn parse(body: &[u8]) -> Result<Value, ProviderError> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(Value::Null);
    }
    serde_json::from_slice(body).map_err(|_| ProviderError::Invalid)
}
