//! Running a sync (secrets-provider integrations, slice IN4): the gateway does it.
//!
//! This API cannot open a value, so a sync runs in the gateway: `POST /internal/v1/syncs/{sync_id}/run` with the
//! gateway service token and the org header. The request names only the sync; the gateway reads what to do back from
//! this API (`GET /internal/v1/syncs/{sync_id}/spec`), which serves it only while the sync is marked running, opens the
//! environment's values and the connection's sign-in secrets, writes to the other system, and answers with counts and
//! the remote names it manages. No value comes back.
//!
//! [`SyncRunner`] is that dependency; [`GatewaySyncRunner`] is the HTTP client. A failure is a static label, never
//! response text.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use reqwest::{StatusCode, Url};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::share_rewrap::ORG_HEADER;

/// Largest answer read from the gateway.
const MAX_ANSWER: usize = 256 * 1024;

/// What a run did. Remote names and counts only.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunReport {
    pub sync_id: Uuid,
    /// A short code when the whole run failed (`auth`, `egress_denied`, `unsupported`, ...).
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub created: u32,
    #[serde(default)]
    pub updated: u32,
    #[serde(default)]
    pub deleted: u32,
    #[serde(default)]
    pub unchanged: u32,
    #[serde(default)]
    pub skipped: u32,
    /// Remote names that could not be written, each with a short code.
    #[serde(default)]
    pub failed: Vec<FailedKey>,
    /// The remote names this sync manages after the run.
    #[serde(default)]
    pub managed: Vec<String>,
    /// Each secret whose value the run wrote (an older gateway sends none).
    #[serde(default)]
    pub written: Vec<WrittenSecret>,
}

/// One secret a run wrote to the other system: by id and version, never its name or value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrittenSecret {
    pub secret_id: Uuid,
    pub version: u32,
    /// `created` or `updated` on the other system.
    pub change: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailedKey {
    pub name: String,
    pub reason: String,
}

/// Why no report came back. A static label per case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunError {
    Setup,
    Unavailable,
    Malformed,
}

impl RunError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::Setup => "gateway_setup",
            Self::Unavailable => "gateway_unavailable",
            Self::Malformed => "gateway_malformed",
        }
    }
}

pub type RunFuture<'a> = Pin<Box<dyn Future<Output = Result<RunReport, RunError>> + Send + 'a>>;

/// Runs one sync in the gateway.
pub trait SyncRunner: Send + Sync {
    fn run(&self, org_id: Uuid, sync_id: Uuid) -> RunFuture<'_>;
}

/// A code the ledger and the `last_error` column take: `[a-z_]{1,40}`.
pub fn is_code(s: &str) -> bool {
    (1..=40).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
}

/// Parse a `200` answer for `sync_id`.
pub fn parse(body: &[u8], sync_id: Uuid) -> Result<RunReport, RunError> {
    let r: RunReport = serde_json::from_slice(body).map_err(|_| RunError::Malformed)?;
    if r.sync_id != sync_id || r.error.as_deref().is_some_and(|e| !is_code(e)) {
        return Err(RunError::Malformed);
    }
    if r.failed
        .iter()
        .any(|f| !is_code(&f.reason) || f.name.len() > 512)
        || r.managed.iter().any(|m| m.len() > 512)
    {
        return Err(RunError::Malformed);
    }
    Ok(r)
}

/// Asks the gateway over HTTP. No `Debug`/`Clone`: it holds the service token.
pub struct GatewaySyncRunner {
    client: reqwest::Client,
    base: Url,
    token: SecretString,
}

impl GatewaySyncRunner {
    /// `url` is the gateway's base URL (`LOCKSMITH_GATEWAY_URL`); `token` the gateway service token.
    pub fn new(url: &str, token: &SecretString) -> Result<Self, RunError> {
        let client = ls_http::builder()
            .map_err(|_| RunError::Setup)?
            .connect_timeout(Duration::from_secs(3))
            // The gateway answers within 50 s (its RUN_LIMIT: writes stop at 35 s, each call at most 10 s), so a timeout
            // here means the gateway is gone, not that it is still writing.
            .timeout(Duration::from_secs(60))
            .build()
            .map_err(|_| RunError::Setup)?;
        let base = Url::parse(url).map_err(|_| RunError::Setup)?;
        Ok(Self {
            client,
            base,
            token: SecretString::from(token.expose_secret().to_owned()),
        })
    }

    fn url(&self, sync_id: Uuid) -> Result<Url, RunError> {
        let mut url = self.base.clone();
        url.path_segments_mut()
            .map_err(|_| RunError::Setup)?
            .pop_if_empty()
            .extend(["internal", "v1", "syncs", &sync_id.to_string(), "run"]);
        Ok(url)
    }
}

impl SyncRunner for GatewaySyncRunner {
    fn run(&self, org_id: Uuid, sync_id: Uuid) -> RunFuture<'_> {
        Box::pin(async move {
            let mut resp = self
                .client
                .post(self.url(sync_id)?)
                .bearer_auth(self.token.expose_secret())
                .header(ORG_HEADER, org_id.to_string())
                .send()
                .await
                .map_err(|e| {
                    ls_service::telemetry::call_unanswered(
                        "gateway",
                        "sync_run",
                        ls_http::error_type(&e),
                    );
                    RunError::Unavailable
                })?;
            if resp.status() != StatusCode::OK {
                ls_service::telemetry::call_refused("gateway", "sync_run", resp.status().as_u16());
                return Err(RunError::Unavailable);
            }
            let mut body = Vec::new();
            while let Some(chunk) = resp.chunk().await.map_err(|e| {
                ls_service::telemetry::call_unanswered(
                    "gateway",
                    "sync_run",
                    ls_http::error_type(&e),
                );
                RunError::Unavailable
            })? {
                if body.len() + chunk.len() > MAX_ANSWER {
                    return Err(RunError::Malformed);
                }
                body.extend_from_slice(&chunk);
            }
            parse(&body, sync_id)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SYNC: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_000000000001);

    #[test]
    fn parses_a_report_and_refuses_odd_ones() {
        let ok = serde_json::json!({
            "sync_id": SYNC, "created": 2, "updated": 1, "managed": ["A", "B"],
            "failed": [{ "name": "C", "reason": "invalid" }],
        });
        let r = parse(ok.to_string().as_bytes(), SYNC).unwrap();
        assert_eq!((r.created, r.updated, r.managed.len()), (2, 1, 2));
        for bad in [
            serde_json::json!({ "sync_id": Uuid::nil() }),
            serde_json::json!({ "sync_id": SYNC, "error": "Not A Code" }),
            serde_json::json!({ "sync_id": SYNC, "failed": [{ "name": "C", "reason": "x y" }] }),
        ] {
            assert_eq!(
                parse(bad.to_string().as_bytes(), SYNC),
                Err(RunError::Malformed)
            );
        }
        assert_eq!(parse(b"nope", SYNC), Err(RunError::Malformed));
    }

    #[test]
    fn builds_the_run_url() {
        let g = GatewaySyncRunner::new(
            "http://127.0.0.1:8080/",
            &SecretString::from("t".to_owned()),
        )
        .unwrap();
        assert_eq!(
            g.url(SYNC).unwrap().as_str(),
            format!("http://127.0.0.1:8080/internal/v1/syncs/{SYNC}/run")
        );
    }
}
