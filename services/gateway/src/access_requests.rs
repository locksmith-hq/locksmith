//! An agent's ask for access it does not have: the `request_access` tool.
//!
//! The control plane keeps the request and says who hears it first (`POST /internal/v1/gateway/access-requests`, the
//! service token and the org header): the agent's own user, or, for an agent that acts for no user, whoever may give the
//! access. `check_approval` then says how it stands ([`crate::approvals::wait_for`]). Nothing here gives access, names a
//! user, or says whether something the agent's user does not see exists.

use std::future::Future;
use std::pin::Pin;

use rmcp::ErrorData as McpError;
use rmcp::model::{CallToolResult, JsonObject};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::approvals::{TIMEOUT, shown_name};
use crate::auth::AgentIdentity;
use crate::decrypt::ControlPlane;
use crate::mcp_tools::{parse, tool_error, tool_error_message};
use crate::relay::Relay;

const PATH: &str = "internal/v1/gateway/access-requests";
/// Largest answer read.
const MAX_RESPONSE: usize = 4096;
/// How long an agent that names no length asks for.
const DEFAULT_MINUTES: u32 = 60;
/// The most keys one request names (the control plane's limit).
const MAX_KEYS: usize = 10;
/// Longest reason (the control plane's limit).
const MAX_REASON: usize = 500;

/// What is asked for, as the control plane takes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Ask {
    pub agent_id: Uuid,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub secret_ids: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub secret_names: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    /// An MCP server by its name, with the risk its tools may have, in place of keys.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mcp_server: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub risk_max: Option<&'static str>,
    pub minutes: u32,
    pub reason: String,
}

/// What the control plane answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asked {
    /// Kept, and waiting. `by_user`: for the agent's own user, who has not sent it on.
    Waiting {
        request_id: String,
        by_user: bool,
        closes_at: String,
    },
    /// Nothing by that name that the agent's user sees.
    NotFound,
    /// Not taken, with the control plane's own sentence on why: the agent has it already, or was told no.
    Refused { status: u16, why: String },
}

pub type AskedFuture<'a> = Pin<Box<dyn Future<Output = Option<Asked>> + Send + 'a>>;

/// `acr_` and 14 letters and digits.
pub fn is_request_id(id: &str) -> bool {
    id.len() == 18
        && id.starts_with("acr_")
        && id.bytes().skip(4).all(|b| b.is_ascii_alphanumeric())
}

impl ControlPlane {
    /// Asks for access. `None` when nobody could be asked.
    pub(crate) async fn ask_for_access(&self, ask: Ask) -> Option<Asked> {
        #[derive(Deserialize)]
        struct Kept {
            request_id: String,
            state: String,
            closes_at: String,
        }
        #[derive(Deserialize)]
        struct Problem {
            detail: Option<String>,
        }
        let body = serde_json::to_vec(&ask).ok()?;
        let asked = self.internal_post_json(PATH, body, MAX_RESPONSE);
        let (status, resp) = match tokio::time::timeout(TIMEOUT, asked).await {
            Ok(Ok(answer)) => answer,
            Ok(Err(e)) => {
                tracing::warn!(error = ?e, "an access request could not be made");
                return None;
            }
            Err(_) => {
                tracing::warn!("making an access request timed out");
                return None;
            }
        };
        match status {
            200 => {
                let kept: Kept = serde_json::from_slice(&resp).ok()?;
                Some(Asked::Waiting {
                    request_id: Some(kept.request_id).filter(|id| is_request_id(id))?,
                    by_user: kept.state == "draft",
                    closes_at: kept.closes_at,
                })
            }
            // The API says so in words. A bare 404 is an API of an older version, which has no such path.
            404 if serde_json::from_slice::<Problem>(&resp).is_ok_and(|p| p.detail.is_some()) => {
                Some(Asked::NotFound)
            }
            400 | 409 | 422 | 429 => Some(Asked::Refused {
                status,
                why: serde_json::from_slice::<Problem>(&resp)
                    .ok()
                    .and_then(|p| p.detail)
                    .map_or_else(
                        || "The request was not taken.".to_owned(),
                        |d| shown_name(&d),
                    ),
            }),
            _ => {
                tracing::warn!(status, "an access request was refused");
                None
            }
        }
    }
}

/// Which tools of an MCP server, in the words Smith MCP uses.
#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ServerTools {
    #[default]
    Queries,
    QueriesAndMutations,
    Everything,
}

impl ServerTools {
    fn risk(self) -> &'static str {
        match self {
            Self::Queries => "read",
            Self::QueriesAndMutations => "write",
            Self::Everything => "destructive",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Args {
    #[serde(default)]
    key_names: Vec<String>,
    project: Option<String>,
    environment: Option<String>,
    mcp_server: Option<String>,
    tools: Option<ServerTools>,
    minutes: Option<u32>,
    reason: String,
}

/// The arguments as an [`Ask`]; `None` when they are not what the tool's schema says.
fn read(agent_id: Uuid, a: Args) -> Option<Ask> {
    let text = |s: &str, max: usize| !s.trim().is_empty() && s.chars().count() <= max;
    let fits = a.key_names.len() <= MAX_KEYS
        && a.key_names.iter().all(|k| text(k, 255))
        && [&a.project, &a.environment]
            .into_iter()
            .flatten()
            .all(|n| text(n, 255))
        && a.mcp_server.as_ref().is_none_or(|n| text(n, 100))
        && text(&a.reason, MAX_REASON);
    let (secret_ids, secret_names): (Vec<_>, Vec<_>) =
        a.key_names.into_iter().partition(|k| k.starts_with("sec_"));
    fits.then_some(Ask {
        agent_id,
        secret_ids,
        secret_names,
        project: a.project,
        environment: a.environment,
        risk_max: a
            .mcp_server
            .is_some()
            .then(|| a.tools.unwrap_or_default().risk()),
        mcp_server: a.mcp_server,
        minutes: a.minutes.unwrap_or(DEFAULT_MINUTES),
        reason: a.reason,
    })
}

/// The `request_access` tool.
pub(crate) async fn request_access(
    relay: &Relay,
    agent: &AgentIdentity,
    args: Option<JsonObject>,
) -> Result<CallToolResult, McpError> {
    let args: Args = parse(args)?;
    let of_keys =
        !args.key_names.is_empty() || args.project.is_some() || args.environment.is_some();
    if args.mcp_server.is_some() && of_keys || args.mcp_server.is_none() && args.tools.is_some() {
        return Ok(tool_error_message(
            "bad_request",
            400,
            "Ask for keys, or for one mcp_server with its tools, not for both at once.",
        ));
    }
    let ask = read(agent.agent_id, args)
        .ok_or_else(|| McpError::invalid_params("invalid arguments", None))?;
    let by_name =
        ask.mcp_server.is_none() && (!ask.secret_names.is_empty() || ask.secret_ids.is_empty());
    if by_name && (ask.project.is_none() || ask.environment.is_none()) {
        return Ok(tool_error_message(
            "bad_request",
            400,
            "Give the project and the environment too, unless every key is an id (sec_...). If you do not know them, ask \
             your user.",
        ));
    }
    let asked = match relay.approvals() {
        Some(source) => source.ask_for_access(ask).await,
        None => None,
    };
    Ok(match asked {
        None => tool_error("approval_unavailable", 502),
        Some(Asked::NotFound) => tool_error_message(
            "not_found",
            404,
            "Nothing with those names that your user can see. Ask your user what it is called and where it is; do not try \
             other names.",
        ),
        Some(Asked::Refused { status, why }) => tool_error_message(
            if status == 429 {
                "approvals_busy"
            } else {
                "not_asked"
            },
            status,
            &why,
        ),
        Some(Asked::Waiting {
            request_id,
            by_user,
            closes_at,
        }) => {
            tracing::info!(agent_id = %agent.agent_id, "access asked for over mcp");
            let url = relay.approval_link(&request_id);
            CallToolResult::structured(json!({
                "request_id": request_id,
                "status": "waiting",
                "waiting_for": if by_user { "your user" } else { "an approver" },
                "approval_url": url,
                "closes_at": closes_at,
                "next_step": if by_user {
                    "Tell your user that you asked for this access and why, with the approval_url if there is one: they \
                     approve it, or send it to someone who can. Go on with work that does not need it, and call \
                     check_approval with the request_id as approval_id."
                } else {
                    "Someone who can give this access was asked. Go on with work that does not need it, and call \
                     check_approval with the request_id as approval_id."
                },
            }))
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: serde_json::Value) -> Option<Ask> {
        read(Uuid::nil(), serde_json::from_value(v).unwrap())
    }

    #[test]
    fn keys_are_told_apart_and_an_hour_is_the_default() {
        let a = args(
            json!({"key_names": ["sec_abcdefghij1234", "STRIPE_KEY"], "project": "orders",
                            "environment": "live", "reason": "refunds"}),
        )
        .unwrap();
        assert_eq!(a.secret_ids, ["sec_abcdefghij1234"]);
        assert_eq!(a.secret_names, ["STRIPE_KEY"]);
        assert_eq!(a.minutes, 60);
        let eleven = vec!["K"; 11];
        for bad in [
            json!({"reason": " "}),
            json!({"reason": "x".repeat(501)}),
            json!({"key_names": eleven, "reason": "x"}),
            json!({"key_names": [""], "reason": "x"}),
            json!({"project": "", "reason": "x"}),
        ] {
            assert!(args(bad.clone()).is_none(), "{bad}");
        }
        for (tools, risk) in [
            (json!(null), "read"),
            (json!("queries"), "read"),
            (json!("queries_and_mutations"), "write"),
            (json!("everything"), "destructive"),
        ] {
            let a = args(json!({"mcp_server": "linear", "tools": tools, "reason": "x"})).unwrap();
            assert_eq!(
                serde_json::to_value(&a).unwrap(),
                json!({
                    "agent_id": Uuid::nil(), "mcp_server": "linear", "risk_max": risk, "minutes": 60, "reason": "x"
                })
            );
        }
        assert!(args(json!({"mcp_server": " ", "reason": "x"})).is_none());
        assert!(is_request_id("acr_abcdefghij1234"));
        assert!(!is_request_id("apv_abcdefghij1234"));
        assert!(!is_request_id("acr_abcdefghij/234"));
    }

    #[tokio::test]
    async fn the_control_plane_s_answers() {
        use wiremock::matchers::{body_json, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let agent = Uuid::now_v7();
        let ask = Ask {
            agent_id: agent,
            secret_ids: vec![],
            secret_names: vec!["STRIPE_KEY".into()],
            project: Some("orders".into()),
            environment: Some("live".into()),
            mcp_server: None,
            risk_max: None,
            minutes: 60,
            reason: "refunds".into(),
        };
        let kept = |state: &str| json!({"request_id": "acr_abcdefghij1234", "state": state, "closes_at": "2026-12-30T09:00:00Z"});
        let waiting = |by_user| {
            Some(Asked::Waiting {
                request_id: "acr_abcdefghij1234".into(),
                by_user,
                closes_at: "2026-12-30T09:00:00Z".into(),
            })
        };
        let refused = |status, why: &str| {
            Some(Asked::Refused {
                status,
                why: why.into(),
            })
        };
        for (code, body, want) in [
            (200, kept("draft"), waiting(true)),
            (200, kept("open"), waiting(false)),
            (
                200,
                json!({"request_id": "x", "state": "open", "closes_at": ""}),
                None,
            ),
            (404, json!({"detail": "no"}), Some(Asked::NotFound)),
            // An API of an older version, without the path.
            (404, json!({"title": "Not found"}), None),
            (
                409,
                json!({"detail": "This agent has this access already."}),
                refused(409, "This agent has this access already."),
            ),
            (429, json!({}), refused(429, "The request was not taken.")),
            (500, json!({"detail": "internal"}), None),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path(format!("/{PATH}")))
                .and(body_json(
                    json!({"agent_id": agent, "secret_names": ["STRIPE_KEY"], "project": "orders",
                           "environment": "live", "minutes": 60, "reason": "refunds"}),
                ))
                .respond_with(
                    // As the API says it: a bare 429 is the platform's, and is asked again.
                    ResponseTemplate::new(code)
                        .set_body_raw(body.to_string(), "application/problem+json"),
                )
                .expect(1)
                .mount(&server)
                .await;
            let base = format!("{}/", server.uri()).parse().unwrap();
            let cp = ControlPlane::new(base, Uuid::from_u128(1), "t".to_owned().into()).unwrap();
            assert_eq!(cp.ask_for_access(ask.clone()).await, want, "{code} {body}");
        }
    }
}
