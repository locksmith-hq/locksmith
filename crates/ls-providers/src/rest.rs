//! What the native adapters for JSON REST APIs with a bearer token share: one paced, size-limited call that leaves
//! only for the manifest's hosts and answers JSON.

use std::sync::Arc;
use std::time::{Duration, Instant};

use reqwest::Method;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderValue, RETRY_AFTER};
use serde_json::Value;
use tokio::sync::Mutex;
use url::Url;
use zeroize::Zeroizing;

use crate::error::ProviderError;
use crate::manifest::{Manifest, host_allowed};
use crate::model::{AuthContext, Scope};
use crate::template::{Ctx, Encoding, Template};

/// Largest answer read.
const MAX_BODY: usize = 4 * 1024 * 1024;

/// An API reached with one connection's bearer token (its `token` field, whatever its method). No `Debug`: it holds
/// the token.
pub(crate) struct Rest {
    pub manifest: Arc<Manifest>,
    client: reqwest::Client,
    token: Zeroizing<String>,
    pub allow_http: bool,
    /// When the last write left: writes keep the manifest's `rps` apart.
    pace: Mutex<Option<Instant>>,
}

/// A call that failed: the kind the runtime sees, and the error the API answered, for the adapter to read its fixed
/// codes from. Its text is never logged or returned.
pub(crate) struct Refused {
    pub kind: ProviderError,
    pub answer: Value,
}

impl From<ProviderError> for Refused {
    fn from(kind: ProviderError) -> Self {
        Self {
            kind,
            answer: Value::Null,
        }
    }
}

impl From<Refused> for ProviderError {
    fn from(r: Refused) -> Self {
        r.kind
    }
}

/// A scope field, trimmed; `None` when it is missing or empty.
pub(crate) fn field<'a>(scope: &'a Scope, name: &str) -> Option<&'a str> {
    scope
        .fields
        .get(name)
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
}

/// Wipes every string in an answer that held values.
pub(crate) fn wipe(v: &mut Value) {
    match v {
        Value::String(s) => zeroize::Zeroize::zeroize(s),
        Value::Array(a) => a.iter_mut().for_each(wipe),
        Value::Object(o) => o.values_mut().for_each(wipe),
        _ => {}
    }
}

/// A JSON body, wiped (the tree and the bytes) once used.
pub(crate) fn body(mut v: Value) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
    let out = serde_json::to_vec(&v).map_err(|_| ProviderError::Invalid);
    wipe(&mut v);
    out.map(Zeroizing::new)
}

impl Rest {
    pub fn new(
        manifest: Arc<Manifest>,
        client: reqwest::Client,
        auth: AuthContext,
    ) -> Result<Self, ProviderError> {
        if !manifest
            .auth
            .iter()
            .any(|a| a.method.as_str() == auth.method)
        {
            return Err(ProviderError::Auth);
        }
        let token = auth
            .get("token")
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .ok_or(ProviderError::Auth)?;
        Ok(Self {
            token: Zeroizing::new(token.to_owned()),
            manifest,
            client,
            allow_http: false,
            pace: Mutex::new(None),
        })
    }

    /// The manifest's `base_url` for this scope.
    pub fn base(&self, scope: &Scope) -> Result<Url, ProviderError> {
        let base = self
            .manifest
            .base_url
            .as_deref()
            .ok_or(ProviderError::Invalid)?;
        let base = Template::parse(base)
            .map_err(|_| ProviderError::Invalid)?
            .render(&Ctx::new(scope, None), Encoding::Segment)?;
        Url::parse(&base).map_err(|_| ProviderError::Invalid)
    }

    fn check_url(&self, url: &Url) -> Result<(), ProviderError> {
        let scheme_ok = url.scheme() == "https" || (self.allow_http && url.scheme() == "http");
        let host = url.host_str().ok_or(ProviderError::EgressDenied)?;
        if !scheme_ok
            || !url.username().is_empty()
            || url.password().is_some()
            || !host_allowed(&self.manifest.egress, host, &[])
        {
            return Err(ProviderError::EgressDenied);
        }
        Ok(())
    }

    async fn pace(&self) {
        let Some(rps) = self.manifest.limits.rps.filter(|r| *r > 0.0) else {
            return;
        };
        let gap = Duration::from_secs_f64(1.0 / rps);
        let mut last = self.pace.lock().await;
        if let Some(t) = *last {
            let since = t.elapsed();
            if since < gap {
                tokio::time::sleep(gap - since).await;
            }
        }
        *last = Some(Instant::now());
    }

    /// One call; everything but a `GET` is paced. An empty answer is `null`.
    pub async fn call(
        &self,
        method: Method,
        url: Url,
        body: Option<Zeroizing<Vec<u8>>>,
    ) -> Result<Value, Refused> {
        self.check_url(&url)?;
        if method != Method::GET {
            self.pace().await;
        }
        let bearer = Zeroizing::new(format!("Bearer {}", self.token.as_str()));
        let mut auth = HeaderValue::from_str(&bearer).map_err(|_| ProviderError::Auth)?;
        auth.set_sensitive(true);
        let mut rb = self
            .client
            .request(method, url)
            .header(AUTHORIZATION, auth)
            .header(CONTENT_TYPE, "application/json");
        // An empty POST still says its length: some front ends refuse one that does not.
        rb = rb.body(body.map_or_else(Vec::new, |mut b| std::mem::take(&mut *b)));
        let mut resp = rb.send().await.map_err(|_| ProviderError::Transient)?;
        let status = resp.status();
        let retry = resp
            .headers()
            .get(RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map(Duration::from_secs);
        // Zeroized when dropped: a read answers values.
        let mut buf = Zeroizing::new(Vec::new());
        while let Some(chunk) = resp.chunk().await.map_err(|_| ProviderError::Transient)? {
            if buf.len() + chunk.len() > MAX_BODY {
                return Err(ProviderError::Invalid.into());
            }
            buf.extend_from_slice(&chunk);
        }
        if !status.is_success() {
            return Err(Refused {
                kind: ProviderError::from_status(status.as_u16(), retry),
                answer: serde_json::from_slice(&buf).unwrap_or(Value::Null),
            });
        }
        if buf.iter().all(u8::is_ascii_whitespace) {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&buf).map_err(|_| ProviderError::Invalid.into())
    }
}
