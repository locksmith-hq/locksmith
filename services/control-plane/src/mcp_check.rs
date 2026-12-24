//! Connect means verified (owner decision CV-1, roadmap `verified-connections-and-mcp-directory.md`, slice CV3).
//!
//! Before it saves an MCP server, this API writes what it is about to save as a check (`mcp_server_checks`) and asks
//! the gateway to reach it (`POST /internal/v1/mcp-checks/{check_id}/run`, the gateway service token, the org
//! header). The request names only the check: the gateway reads the URL and credential back from this API
//! (`GET /internal/v1/mcp-checks/{check_id}`), runs `initialize` and `tools/list` as an agent's call would, and
//! answers with the tools or a fixed reason. The server is saved only when tools came back.
//!
//! [`McpCheck`] is that dependency; [`GatewayMcpCheck`] is the HTTP client. Nothing here logs or returns a token or a
//! response body: a failure is a static label.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use reqwest::{StatusCode, Url};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use uuid::Uuid;

use crate::share_rewrap::ORG_HEADER;

/// Largest answer read: up to 500 tools, each with a description of 2000 characters and an input schema of 16 KB.
const MAX_ANSWER: usize = 16 * 1024 * 1024;

/// One tool the server listed, as the gateway reports it when an agent lists them.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct CheckedTool {
    pub name: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub description_sha256: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub read_only_hint: Option<bool>,
    #[serde(default)]
    pub destructive_hint: Option<bool>,
    #[serde(default)]
    pub input_schema: Option<serde_json::Value>,
}

/// What the check found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The gateway signed in and listed these tools.
    Tools(Vec<CheckedTool>),
    /// The gateway reached nothing usable: its fixed reason (`upstream_unreachable`, `upstream_error`...).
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
            Self::Setup => "mcp_check_setup",
            Self::Unavailable => "mcp_check_unavailable",
            Self::Malformed => "mcp_check_malformed",
        }
    }
}

pub type CheckFuture<'a> = Pin<Box<dyn Future<Output = Result<Outcome, CheckError>> + Send + 'a>>;

/// Reaches the MCP server a check describes and lists its tools.
pub trait McpCheck: Send + Sync {
    fn run(&self, org_id: Uuid, check_id: Uuid) -> CheckFuture<'_>;
}

#[derive(Deserialize)]
struct Wire {
    check_id: Uuid,
    #[serde(default)]
    tools: Option<Vec<CheckedTool>>,
    #[serde(default)]
    error: Option<String>,
}

/// Parse a `200` answer for `check_id`.
pub fn parse(body: &[u8], check_id: Uuid) -> Result<Outcome, CheckError> {
    let w: Wire = serde_json::from_slice(body).map_err(|_| CheckError::Malformed)?;
    if w.check_id != check_id {
        return Err(CheckError::Malformed);
    }
    match (w.tools, w.error) {
        (Some(tools), None) => Ok(Outcome::Tools(tools)),
        (None, Some(e))
            if !e.is_empty()
                && e.len() <= 40
                && e.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') =>
        {
            Ok(Outcome::Failed(e))
        }
        _ => Err(CheckError::Malformed),
    }
}

/// Asks the gateway over HTTP. No `Debug`/`Clone`: it holds the service token.
pub struct GatewayMcpCheck {
    client: reqwest::Client,
    base: Url,
    token: SecretString,
}

impl GatewayMcpCheck {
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
            .extend(["internal", "v1", "mcp-checks", &check_id.to_string(), "run"]);
        Ok(url)
    }
}

impl McpCheck for GatewayMcpCheck {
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
                        "mcp_check",
                        ls_http::error_type(&e),
                    );
                    CheckError::Unavailable
                })?;
            if resp.status() != StatusCode::OK {
                ls_service::telemetry::call_refused("gateway", "mcp_check", resp.status().as_u16());
                return Err(CheckError::Unavailable);
            }
            let bytes = resp.bytes().await.map_err(|e| {
                ls_service::telemetry::call_unanswered(
                    "gateway",
                    "mcp_check",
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

    const CHECK: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_000000000001);

    #[test]
    fn parses_tools_and_reasons() {
        let body = serde_json::json!({
            "check_id": CHECK,
            "tools": [{ "name": "get_issue", "title": null, "description_sha256": null,
                        "read_only_hint": true, "destructive_hint": null }],
        })
        .to_string();
        let Outcome::Tools(tools) = parse(body.as_bytes(), CHECK).unwrap() else {
            panic!("tools expected");
        };
        assert_eq!(tools[0].name, "get_issue");
        assert_eq!(tools[0].read_only_hint, Some(true));
        let body =
            serde_json::json!({ "check_id": CHECK, "error": "upstream_unreachable" }).to_string();
        assert_eq!(
            parse(body.as_bytes(), CHECK).unwrap(),
            Outcome::Failed("upstream_unreachable".into())
        );
    }

    #[test]
    fn the_largest_list_a_gateway_sends_fits() {
        let tool = serde_json::json!({
            "name": "n".repeat(128),
            "title": "\u{1F511}".repeat(200),
            "description_sha256": "a".repeat(64),
            "description": "\u{1F511}".repeat(2000),
            "input_schema": { "enum": ["x".repeat(16 * 1024)] },
        });
        let body = serde_json::json!({
            "check_id": CHECK,
            "tools": vec![tool; crate::api::mcp_servers::MAX_TOOLS],
        })
        .to_string();
        assert!(body.len() < MAX_ANSWER, "{}", body.len());
    }

    #[test]
    fn refuses_another_check_and_other_bodies() {
        for body in [
            serde_json::json!({ "check_id": Uuid::from_u128(2), "tools": [] }).to_string(),
            serde_json::json!({ "check_id": CHECK }).to_string(),
            serde_json::json!({ "check_id": CHECK, "tools": [], "error": "x" }).to_string(),
            serde_json::json!({ "check_id": CHECK, "error": "Upstream said: no" }).to_string(),
            "not json".to_owned(),
        ] {
            assert_eq!(parse(body.as_bytes(), CHECK), Err(CheckError::Malformed));
        }
    }

    #[test]
    fn builds_the_run_url() {
        for base in ["http://127.0.0.1:8080", "http://127.0.0.1:8080/"] {
            let g = GatewayMcpCheck::new(base, &SecretString::from("t".to_owned())).unwrap();
            assert_eq!(
                g.url(CHECK).unwrap().as_str(),
                format!("http://127.0.0.1:8080/internal/v1/mcp-checks/{CHECK}/run")
            );
        }
    }
}
