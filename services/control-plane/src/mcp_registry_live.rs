//! The MCP Registry read live, a page at a time: how Smith MCP's directory lists and searches all of it.
//!
//! The registry holds far more servers than the daily mirror ([`crate::mcp_registry`]) walks, and an API that sleeps
//! between requests or has no IPv4 way out never fills the mirror. So the directory asks the registry itself, through
//! the gateway when there is one (`GET /internal/v1/mcp-registry`), else directly; the mirror answers when neither
//! can. The registry searches names only. A request to it carries nothing about the workspace.

use std::time::Duration;

use reqwest::{StatusCode, Url};
use secrecy::SecretString;
use uuid::Uuid;

use crate::mcp_registry::{self, Entry};
use crate::peer::{Peer, with_path};

const MAX_PAGE: usize = 4 * 1024 * 1024;
/// Most registry pages read for one answer: a page can hold only servers with nothing to connect to.
const MAX_READS: usize = 5;

/// Longest one answer may take: the API cuts a request off at 10 seconds, and the mirror still has to answer after
/// this.
const DEADLINE: Duration = Duration::from_secs(7);
const CALL: &str = "mcp_registry_page";

/// The client could not be built or a URL could not be formed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Setup;

/// Reads the registry. No `Debug`/`Clone`: it holds the service token.
pub struct Live {
    gateway: Option<Peer>,
    direct: reqwest::Client,
    registry: Url,
    deadline: Duration,
}

/// What one ask looks for.
#[derive(Debug, Clone, Copy)]
pub struct Ask<'a> {
    pub search: Option<&'a str>,
    /// The registry's own cursor.
    pub cursor: Option<&'a str>,
    pub limit: i64,
}

impl Live {
    /// `registry` is [`mcp_registry::REGISTRY_URL`] outside tests; `gateway` the gateway's base URL and service token.
    pub fn new(registry: &str, gateway: Option<(&str, &SecretString)>) -> Result<Self, Setup> {
        let gateway = gateway
            // Leaves time in the deadline to ask the registry directly.
            .map(|(url, token)| Peer::gateway(url, token, Duration::from_secs(5)))
            .transpose()
            .map_err(|_| Setup)?;
        Ok(Self {
            gateway,
            direct: mcp_registry::page_client().ok_or(Setup)?,
            registry: Url::parse(registry).map_err(|_| Setup)?,
            deadline: DEADLINE,
        })
    }

    /// Another deadline, for a test that waits for it.
    #[must_use]
    pub fn with_deadline(mut self, deadline: Duration) -> Self {
        self.deadline = deadline;
        self
    }

    /// The next servers with an endpoint to connect to, and the cursor after them. `None` when the registry cannot be
    /// read in time; pages already passed over are kept in the cursor.
    pub async fn page(&self, org_id: Uuid, ask: Ask<'_>) -> Option<(Vec<Entry>, Option<String>)> {
        let until = tokio::time::Instant::now() + self.deadline;
        let mut cursor = ask.cursor.map(str::to_owned);
        for passed in 0..MAX_READS {
            let read = self.read(
                org_id,
                Ask {
                    cursor: cursor.as_deref(),
                    ..ask
                },
            );
            let body = tokio::time::timeout_at(until, read)
                .await
                .unwrap_or_else(|_| {
                    ls_service::telemetry::call_unanswered("mcp_registry", CALL, "deadline");
                    None
                });
            let page = body.and_then(|body| {
                mcp_registry::parse_page(&body)
                    .inspect_err(|_| {
                        ls_service::telemetry::call_unanswered("mcp_registry", CALL, "format");
                    })
                    .ok()
            });
            let Some((entries, next)) = page else {
                return (passed > 0).then_some((Vec::new(), cursor));
            };
            let stuck = next.is_some() && next == cursor;
            cursor = next.filter(|_| !stuck);
            if !entries.is_empty() || cursor.is_none() {
                return Some((entries, cursor));
            }
        }
        Some((Vec::new(), cursor))
    }

    async fn read(&self, org_id: Uuid, ask: Ask<'_>) -> Option<Vec<u8>> {
        if let Some(gateway) = &self.gateway {
            let call = gateway.get(CALL, &["mcp-registry"]).ok()?.org(org_id);
            let call = call.with(|r| r.query(&query(ask)));
            if let Ok(body) = call.ok(MAX_PAGE).await {
                return Some(body);
            }
        }
        let url = with_path(&self.registry, &["v0.1", "servers"])?;
        let req = self
            .direct
            .get(url)
            .query(&[("version", "latest")])
            .query(&query(ask))
            // Someone is waiting for the page, unlike the mirror.
            .timeout(Duration::from_secs(8));
        send(req).await
    }
}

/// What to look for, as both the gateway and the registry take it.
fn query(ask: Ask<'_>) -> Vec<(&'static str, String)> {
    let mut query = vec![("limit", ask.limit.to_string())];
    query.extend(ask.search.map(|s| ("search", s.to_owned())));
    query.extend(ask.cursor.map(|c| ("cursor", c.to_owned())));
    query
}

/// Asks the registry itself.
async fn send(req: reqwest::RequestBuilder) -> Option<Vec<u8>> {
    let resp = match req.send().await {
        Ok(r) => r,
        Err(e) => {
            ls_service::telemetry::call_unanswered("mcp_registry", CALL, ls_http::error_type(&e));
            return None;
        }
    };
    if resp.status() != StatusCode::OK {
        ls_service::telemetry::call_refused("mcp_registry", CALL, resp.status().as_u16());
        return None;
    }
    ls_http::read_capped(resp, MAX_PAGE)
        .await
        .inspect_err(|_| ls_service::telemetry::call_unanswered("mcp_registry", CALL, "body"))
        .ok()
}
