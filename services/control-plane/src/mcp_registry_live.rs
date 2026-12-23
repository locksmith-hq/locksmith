//! The MCP Registry read live, a page at a time: how Smith MCP's directory lists and searches all of it.
//!
//! The registry holds far more servers than the daily mirror ([`crate::mcp_registry`]) walks, and an API that sleeps
//! between requests or has no IPv4 way out never fills the mirror. So the directory asks the registry itself, through
//! the gateway when there is one (`GET /internal/v1/mcp-registry`), else directly; the mirror answers when neither
//! can. The registry searches names only. A request to it carries nothing about the workspace.

use std::time::Duration;

use reqwest::{StatusCode, Url};
use secrecy::{ExposeSecret, SecretString};
use uuid::Uuid;

use crate::mcp_registry::{self, Entry};
use crate::share_rewrap::ORG_HEADER;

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

struct Gateway {
    client: reqwest::Client,
    base: Url,
    token: SecretString,
}

/// Reads the registry. No `Debug`/`Clone`: it holds the service token.
pub struct Live {
    gateway: Option<Gateway>,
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
            .map(|(url, token)| {
                Ok(Gateway {
                    client: ls_http::builder()
                        .map_err(|_| Setup)?
                        .connect_timeout(Duration::from_secs(3))
                        // Leaves time in the deadline to ask the registry directly.
                        .timeout(Duration::from_secs(5))
                        .build()
                        .map_err(|_| Setup)?,
                    base: Url::parse(url).map_err(|_| Setup)?,
                    token: SecretString::from(token.expose_secret().to_owned()),
                })
            })
            .transpose()?;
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
        if let Some(g) = &self.gateway {
            let mut url = with_path(&g.base, &["internal", "v1", "mcp-registry"])?;
            add(&mut url, ask);
            let req = g
                .client
                .get(url)
                .bearer_auth(g.token.expose_secret())
                .header(ORG_HEADER, org_id.to_string());
            if let Some(body) = send(req, "gateway").await {
                return Some(body);
            }
        }
        let mut url = with_path(&self.registry, &["v0.1", "servers"])?;
        url.query_pairs_mut().append_pair("version", "latest");
        add(&mut url, ask);
        // Someone is waiting for the page, unlike the mirror.
        let req = self.direct.get(url).timeout(Duration::from_secs(8));
        send(req, "mcp_registry").await
    }
}

fn with_path(base: &Url, path: &[&str]) -> Option<Url> {
    let mut url = base.clone();
    url.path_segments_mut().ok()?.pop_if_empty().extend(path);
    Some(url)
}

fn add(url: &mut Url, ask: Ask<'_>) {
    let mut q = url.query_pairs_mut();
    q.append_pair("limit", &ask.limit.to_string());
    if let Some(s) = ask.search {
        q.append_pair("search", s);
    }
    if let Some(c) = ask.cursor {
        q.append_pair("cursor", c);
    }
}

async fn send(req: reqwest::RequestBuilder, peer: &'static str) -> Option<Vec<u8>> {
    let resp = match req.send().await {
        Ok(r) => r,
        Err(e) => {
            ls_service::telemetry::call_unanswered(peer, CALL, ls_http::error_type(&e));
            return None;
        }
    };
    if resp.status() != StatusCode::OK {
        ls_service::telemetry::call_refused(peer, CALL, resp.status().as_u16());
        return None;
    }
    ls_http::read_capped(resp, MAX_PAGE)
        .await
        .inspect_err(|_| ls_service::telemetry::call_unanswered(peer, CALL, "body"))
        .ok()
}
