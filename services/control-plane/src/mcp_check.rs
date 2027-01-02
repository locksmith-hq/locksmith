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

use secrecy::SecretString;
use serde::Deserialize;
use uuid::Uuid;

use crate::peer::{Peer, from_peer};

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

from_peer!(CheckError);

/// Asks the gateway over HTTP. No `Debug`/`Clone`: it holds the service token.
pub struct GatewayMcpCheck(Peer);

impl GatewayMcpCheck {
    /// `url` is the gateway's base URL (`LOCKSMITH_GATEWAY_URL`); `token` the gateway service token.
    pub fn new(url: &str, token: &SecretString) -> Result<Self, CheckError> {
        // The gateway gives a check 20 seconds.
        Ok(Self(Peer::gateway(url, token, Duration::from_secs(25))?))
    }
}

impl McpCheck for GatewayMcpCheck {
    fn run(&self, org_id: Uuid, check_id: Uuid) -> CheckFuture<'_> {
        Box::pin(async move {
            let path = ["mcp-checks", &check_id.to_string(), "run"];
            let answer = self
                .0
                .post("mcp_check", &path)?
                .org(org_id)
                .ok(MAX_ANSWER)
                .await?;
            parse(&answer, check_id)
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

    #[tokio::test]
    async fn asks_for_the_check() {
        let asked = crate::peer::testing::asked(|url, token| async move {
            GatewayMcpCheck::new(&url, &token)?
                .run(Uuid::from_u128(7), CHECK)
                .await
        })
        .await;
        assert_eq!(asked, format!("POST /internal/v1/mcp-checks/{CHECK}/run"));
    }
}
