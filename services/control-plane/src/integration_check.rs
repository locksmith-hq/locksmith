//! Connect means verified (owner decision CV-1; roadmap `verified-connections-and-mcp-directory.md` slice CV1 and
//! `easier-integrations.md` slice S1).
//!
//! Before it saves a connection to another system, this API writes what it is about to save as a check
//! (`integration_checks`) and asks the gateway to sign in with it (`POST /internal/v1/integration-checks/{id}/run`,
//! the gateway service token, the org header). The request names only the check: the gateway reads the provider,
//! settings and sign-in secrets back from this API (`GET /internal/v1/integration-checks/{id}`), makes the provider's
//! one read-only check call, and answers `ok` or a fixed reason. The connection is saved only on `ok`.
//!
//! [`IntegrationCheck`] is that dependency; [`GatewayIntegrationCheck`] is the HTTP client. Nothing here logs or
//! returns a token or a response body: a failure is a static label.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use reqwest::{StatusCode, Url};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use uuid::Uuid;

use crate::share_rewrap::ORG_HEADER;

/// Largest answer read: a check id and a short reason, or a picker's choices (at most `ls_providers::MAX_CHOICES`).
const MAX_ANSWER: usize = 256 * 1024;

/// What the check found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The gateway signed in with these settings.
    Passed,
    /// A picker's run: the gateway signed in and listed these choices (ids and names, never a value).
    Listed(Vec<ls_providers::Choice>),
    /// The provider refused, or could not be reached: the gateway's fixed reason (`auth`, `not_found`...).
    Failed(String),
}

/// Why no answer came back at all. A static label per case, never response text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckError {
    /// The client could not be built or the URL could not be formed.
    Setup,
    /// The gateway did not answer, or answered with a status other than 200.
    Unavailable,
    /// The gateway answered 200 with something that is not a check's answer.
    Malformed,
}

impl CheckError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::Setup => "integration_check_setup",
            Self::Unavailable => "integration_check_unavailable",
            Self::Malformed => "integration_check_malformed",
        }
    }
}

pub type CheckFuture<'a> = Pin<Box<dyn Future<Output = Result<Outcome, CheckError>> + Send + 'a>>;

/// Signs in to the system a check describes.
pub trait IntegrationCheck: Send + Sync {
    fn run(&self, org_id: Uuid, check_id: Uuid) -> CheckFuture<'_>;
}

#[derive(Deserialize)]
struct Wire {
    check_id: Uuid,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    choices: Option<Vec<ls_providers::Choice>>,
}

/// Whether `s` is one of the gateway's fixed reasons (lowercase letters and `_`, at most 40).
pub fn is_reason(s: &str) -> bool {
    !s.is_empty() && s.len() <= 40 && s.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
}

/// Parse a `200` answer for `check_id`: no `error` means it passed.
pub fn parse(body: &[u8], check_id: Uuid) -> Result<Outcome, CheckError> {
    let w: Wire = serde_json::from_slice(body).map_err(|_| CheckError::Malformed)?;
    if w.check_id != check_id {
        return Err(CheckError::Malformed);
    }
    match w.error {
        None => match w.choices {
            Some(c) if c.len() <= ls_providers::MAX_CHOICES => Ok(Outcome::Listed(c)),
            Some(_) => Err(CheckError::Malformed),
            None => Ok(Outcome::Passed),
        },
        Some(e) if is_reason(&e) => Ok(Outcome::Failed(e)),
        Some(_) => Err(CheckError::Malformed),
    }
}

/// Asks the gateway over HTTP. No `Debug`/`Clone`: it holds the service token.
pub struct GatewayIntegrationCheck {
    client: reqwest::Client,
    base: Url,
    token: SecretString,
}

impl GatewayIntegrationCheck {
    /// `url` is the gateway's base URL; `token` the gateway service token.
    pub fn new(url: &str, token: &SecretString) -> Result<Self, CheckError> {
        let client = ls_http::builder()
            .map_err(|_| CheckError::Setup)?
            .connect_timeout(Duration::from_secs(3))
            // The gateway gives a check 20 seconds.
            .timeout(Duration::from_secs(25))
            .build()
            .map_err(|_| CheckError::Setup)?;
        let base = Url::parse(url).map_err(|_| CheckError::Setup)?;
        Ok(Self {
            client,
            base,
            token: SecretString::from(token.expose_secret().to_owned()),
        })
    }

    fn url(&self, check_id: Uuid) -> Result<Url, CheckError> {
        let mut url = self.base.clone();
        url.path_segments_mut()
            .map_err(|_| CheckError::Setup)?
            .pop_if_empty()
            .extend([
                "internal",
                "v1",
                "integration-checks",
                &check_id.to_string(),
                "run",
            ]);
        Ok(url)
    }
}

impl IntegrationCheck for GatewayIntegrationCheck {
    fn run(&self, org_id: Uuid, check_id: Uuid) -> CheckFuture<'_> {
        Box::pin(async move {
            let resp = self
                .client
                .post(self.url(check_id)?)
                .bearer_auth(self.token.expose_secret())
                .header(ORG_HEADER, org_id.to_string())
                .send()
                .await
                .map_err(|e| {
                    ls_service::telemetry::call_unanswered(
                        "gateway",
                        "integration_check",
                        ls_http::error_type(&e),
                    );
                    CheckError::Unavailable
                })?;
            if resp.status() != StatusCode::OK {
                ls_service::telemetry::call_refused(
                    "gateway",
                    "integration_check",
                    resp.status().as_u16(),
                );
                return Err(CheckError::Unavailable);
            }
            let bytes = resp.bytes().await.map_err(|e| {
                ls_service::telemetry::call_unanswered(
                    "gateway",
                    "integration_check",
                    ls_http::error_type(&e),
                );
                CheckError::Unavailable
            })?;
            if bytes.len() > MAX_ANSWER {
                return Err(CheckError::Malformed);
            }
            parse(&bytes, check_id)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHECK: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_000000000002);

    #[test]
    fn parses_a_pass_and_reasons() {
        let body = serde_json::json!({ "check_id": CHECK }).to_string();
        assert_eq!(parse(body.as_bytes(), CHECK).unwrap(), Outcome::Passed);
        let listed =
            format!(r#"{{"check_id":"{CHECK}","choices":[{{"value":"prj_1","label":"api"}}]}}"#);
        assert_eq!(
            parse(listed.as_bytes(), CHECK).unwrap(),
            Outcome::Listed(vec![ls_providers::Choice {
                value: "prj_1".into(),
                label: "api".into()
            }])
        );
        let body = serde_json::json!({ "check_id": CHECK, "error": "auth" }).to_string();
        assert_eq!(
            parse(body.as_bytes(), CHECK).unwrap(),
            Outcome::Failed("auth".into())
        );
    }

    #[test]
    fn refuses_another_check_and_other_bodies() {
        for body in [
            serde_json::json!({ "check_id": Uuid::from_u128(2) }).to_string(),
            serde_json::json!({ "check_id": CHECK, "error": "Provider said: no" }).to_string(),
            serde_json::json!({ "check_id": CHECK, "error": "" }).to_string(),
            "not json".to_owned(),
        ] {
            assert_eq!(parse(body.as_bytes(), CHECK), Err(CheckError::Malformed));
        }
    }

    #[test]
    fn builds_the_run_url() {
        for base in ["http://127.0.0.1:8080", "http://127.0.0.1:8080/"] {
            let g =
                GatewayIntegrationCheck::new(base, &SecretString::from("t".to_owned())).unwrap();
            assert_eq!(
                g.url(CHECK).unwrap().as_str(),
                format!("http://127.0.0.1:8080/internal/v1/integration-checks/{CHECK}/run")
            );
        }
    }
}
