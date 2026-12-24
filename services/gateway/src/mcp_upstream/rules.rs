//! The org's MCP access rules as a [`ToolPolicy`] (change mcp-gateway-access-model).
//!
//! An upstream the control plane serves in the org document carries its `server_id`. For those,
//! [`RulesToolPolicy`] asks the control plane, once per catalogue, what the agent gets
//! (`POST /internal/v1/gateway/mcp-servers/{server_id}/decisions`, the service token and the org
//! header, the client of the first-use pin): the agent and, for each tool, its name, title, the
//! SHA-256 of its description, the description itself (capped, for an admin's review), the upstream's hints
//! and its input schema without the texts. The answer maps `allow`
//! to [`ToolDecision::Allow`], `approve` to [`ToolDecision::Hold`] and `hide` to
//! [`ToolDecision::Hide`]; an unreachable server hides everything.
//!
//! Fail closed: a transport error, a timeout, any status but `200`, an answer that does not parse
//! or is for another org is a [`PolicyError`], which the proxy turns into "hide every tool and
//! refuse the call". Nothing is ever allowed without an answer.
//!
//! Answers are cached per (org, agent, server, catalogue digest) for at most [`CACHE_TTL`]; an
//! error is never cached. An upstream without a `server_id` (a config-file upstream) is decided
//! by the [`StaticToolPolicy`] of its own table.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ls_mcp_server::upstream::{
    Decisions, DecisionsFuture, HeldAnswer, HeldFuture, HeldQuery, PolicyError, PolicyFuture,
    ToolDecision, ToolPolicy, ToolQuery, Verdict,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::policy::StaticToolPolicy;
use crate::config::McpUpstream;
use crate::decrypt::ControlPlane;

/// How long an answer is reused.
pub const CACHE_TTL: Duration = Duration::from_secs(10);
/// The longest wait for one answer.
pub const TIMEOUT: Duration = Duration::from_secs(5);
/// Most tools in one request (the control plane's limit); a larger catalogue is asked in parts.
pub const MAX_TOOLS_PER_REQUEST: usize = 500;
/// Largest list of tools in one request, in bytes: the control plane reads bodies of up to 100 KB, and one tool is at
/// most about 26 KB (a schema, a description and a title).
const MAX_REQUEST_BYTES: usize = 72 * 1024;
/// Largest answer read.
const MAX_RESPONSE: usize = 512 * 1024;
/// A failing server's calls are reported at most this often: the first failure at once, then what was counted since,
/// so a busy server costs the control plane one write per this period, and a working one none.
pub const LINK_REPORT_EVERY: Duration = Duration::from_secs(30);
/// The longest an agent's call waits for a report.
pub const LINK_REPORT_TIMEOUT: Duration = Duration::from_secs(2);
/// Most answers kept; past it the expired ones are dropped, then all of them.
const MAX_ENTRIES: usize = 4096;

fn path(server_id: Uuid) -> String {
    format!("internal/v1/gateway/mcp-servers/{server_id}/decisions")
}

fn held_path(server_id: Uuid) -> String {
    format!("internal/v1/gateway/mcp-servers/{server_id}/held-calls")
}

/// A held call, as the control plane takes it.
#[derive(Serialize)]
struct HeldRequest<'a> {
    agent_id: Uuid,
    tool: &'a str,
    args_sha256: &'a str,
    args_preview: &'a serde_json::Map<String, serde_json::Value>,
}

/// The control plane's answer to a held call.
#[derive(Deserialize)]
struct HeldReply {
    outcome: String,
    #[serde(default)]
    request_id: Option<String>,
}

/// A request id as the control plane writes it (`mrq_` and 14 letters or digits), else nothing: only that goes back to
/// the agent.
fn request_ref(id: Option<String>) -> Option<String> {
    id.filter(|id| {
        id.len() == 18
            && id.starts_with("mrq_")
            && id[4..].bytes().all(|b| b.is_ascii_alphanumeric())
    })
}

fn link_path(server_id: Uuid) -> String {
    format!("internal/v1/gateway/mcp-servers/{server_id}/link-reports")
}

/// What this gateway saw of a server's calls since its last report. Kept only from the first failure until a period
/// with no failure has been reported, so a server that works costs nothing.
#[derive(Debug, Clone, Copy)]
struct Tally {
    /// When the last report was sent (or a time due at once, for a first failure).
    since: Instant,
    failures: u32,
    successes: u32,
    /// The last failure's reason.
    reason: Option<&'static str>,
    /// The last agent seen, for the control plane's access check.
    agent: Uuid,
}

/// A report to the control plane: the calls that failed and worked since the last one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub(crate) struct LinkReport {
    #[serde(rename = "agent_id")]
    pub agent: Uuid,
    pub failures: u32,
    pub successes: u32,
    /// The last failure's reason; absent when no call failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
}

#[derive(Serialize)]
struct SeenTool<'a> {
    name: &'a str,
    title: Option<&'a str>,
    description_sha256: Option<&'a str>,
    /// Sent only when there is one, so a control plane that predates it still takes the call.
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<&'a str>,
    read_only_hint: Option<bool>,
    destructive_hint: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    input_schema: Option<&'a serde_json::Value>,
}

#[derive(Serialize)]
struct Request<'a> {
    agent_id: Uuid,
    tools: Vec<SeenTool<'a>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Answered {
    Allow,
    Approve,
    Hide,
}

impl Answered {
    fn decision(self) -> ToolDecision {
        match self {
            Self::Allow => ToolDecision::Allow,
            // A call that needs approval is held (refused until an approver exists).
            Self::Approve => ToolDecision::Hold,
            Self::Hide => ToolDecision::Hide,
        }
    }
}

#[derive(Deserialize)]
struct ToolAnswer {
    name: String,
    decision: Answered,
    #[serde(default)]
    rule_id: Option<Uuid>,
}

#[derive(Deserialize)]
struct Answer {
    reachable: bool,
    tools: Vec<ToolAnswer>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Key {
    org: String,
    agent: Uuid,
    server: Uuid,
    catalogue: [u8; 32],
}

fn unavailable() -> PolicyError {
    PolicyError {
        code: "rules_unavailable",
    }
}

/// The access-rule policy of an org's MCP servers, with the static policy for the rest.
pub struct RulesToolPolicy {
    control_plane: Arc<ControlPlane>,
    /// Upstream name to server id, for the upstreams the org's rules decide.
    servers: HashMap<String, Uuid>,
    fallback: StaticToolPolicy,
    ttl: Duration,
    timeout: Duration,
    link_timeout: Duration,
    /// [`LINK_REPORT_EVERY`], shorter in tests.
    link_every: Duration,
    cache: Mutex<HashMap<Key, (Instant, Decisions)>>,
    /// What was counted of each failing server since its last report.
    tallies: Mutex<HashMap<Uuid, Tally>>,
}

impl RulesToolPolicy {
    /// The policy of `upstreams`: those with a `server_id` by the rules behind `control_plane`
    /// (which acts for the org), the others by their own table.
    pub fn new(control_plane: Arc<ControlPlane>, upstreams: &[McpUpstream]) -> Self {
        let servers = upstreams
            .iter()
            .filter_map(|u| u.server_id.map(|id| (u.name.clone(), id)))
            .collect();
        let fixed: Vec<McpUpstream> = upstreams
            .iter()
            .filter(|u| u.server_id.is_none())
            .cloned()
            .collect();
        Self {
            control_plane,
            servers,
            fallback: StaticToolPolicy::new(&fixed),
            ttl: CACHE_TTL,
            timeout: TIMEOUT,
            link_timeout: LINK_REPORT_TIMEOUT,
            link_every: LINK_REPORT_EVERY,
            cache: Mutex::new(HashMap::new()),
            tallies: Mutex::new(HashMap::new()),
        }
    }

    /// Another cache lifetime and timeout (tests).
    #[cfg(test)]
    pub(crate) fn with_timings(mut self, ttl: Duration, timeout: Duration) -> Self {
        self.ttl = ttl.min(CACHE_TTL);
        self.timeout = timeout;
        self
    }

    /// Another report period (tests).
    #[cfg(test)]
    pub(crate) fn with_link_every(mut self, every: Duration) -> Self {
        self.link_every = every;
        self
    }

    fn cached(&self, key: &Key) -> Option<Decisions> {
        let cache = self.cache.lock().ok()?;
        cache
            .get(key)
            .filter(|(at, _)| at.elapsed() < self.ttl)
            .map(|(_, d)| d.clone())
    }

    fn store(&self, key: Key, decisions: &Decisions) {
        let Ok(mut cache) = self.cache.lock() else {
            return;
        };
        if cache.len() >= MAX_ENTRIES {
            let ttl = self.ttl;
            cache.retain(|_, (at, _)| at.elapsed() < ttl);
            if cache.len() >= MAX_ENTRIES {
                cache.clear();
            }
        }
        cache.insert(key, (Instant::now(), decisions.clone()));
    }

    /// One request for `tools`; the answer, or a fixed error.
    async fn ask(
        &self,
        server: Uuid,
        agent: Uuid,
        tools: Vec<SeenTool<'_>>,
    ) -> Result<Answer, PolicyError> {
        let body = serde_json::to_vec(&Request {
            agent_id: agent,
            tools,
        })
        .map_err(|_| unavailable())?;
        let path = path(server);
        let call = self
            .control_plane
            .internal_post_json(&path, body, MAX_RESPONSE);
        let (status, resp) = match tokio::time::timeout(self.timeout, call).await {
            Ok(Ok(answer)) => answer,
            Ok(Err(e)) => {
                tracing::warn!(error = ?e, "mcp access rules could not be read");
                return Err(unavailable());
            }
            Err(_) => {
                tracing::warn!("mcp access rules timed out");
                return Err(unavailable());
            }
        };
        if status != 200 {
            // The status only, never the body.
            tracing::warn!(status, "mcp access rules refused");
            return Err(unavailable());
        }
        serde_json::from_slice(&resp).map_err(|_| {
            tracing::warn!("mcp access rules answer unreadable");
            unavailable()
        })
    }

    /// Counts one exchange of `agent` with `server` (`Some(reason)` failed, `None` worked) and gives the report due
    /// now, if any. A first failure is due at once; after that what was counted goes out once every
    /// [`LINK_REPORT_EVERY`] while calls go on. A report with no failure ends the tally: the server works again. A
    /// working call to a server with no tally counts nothing.
    pub(crate) fn tally(
        &self,
        server: Uuid,
        agent: Uuid,
        failure: Option<&'static str>,
    ) -> Option<LinkReport> {
        let Ok(mut tallies) = self.tallies.lock() else {
            return None;
        };
        let now = Instant::now();
        if failure.is_some() && !tallies.contains_key(&server) {
            if tallies.len() >= MAX_ENTRIES {
                tallies.clear();
            }
            tallies.insert(
                server,
                Tally {
                    since: now.checked_sub(self.link_every).unwrap_or(now),
                    failures: 0,
                    successes: 0,
                    reason: None,
                    agent,
                },
            );
        }
        let tally = tallies.get_mut(&server)?;
        match failure {
            Some(reason) => {
                tally.failures = tally.failures.saturating_add(1);
                tally.reason = Some(reason);
            }
            None => tally.successes = tally.successes.saturating_add(1),
        }
        tally.agent = agent;
        if now.duration_since(tally.since) < self.link_every {
            return None;
        }
        let report = LinkReport {
            agent: tally.agent,
            failures: tally.failures,
            successes: tally.successes,
            reason: tally.reason.filter(|_| tally.failures > 0),
        };
        if report.failures == 0 {
            tallies.remove(&server);
        } else {
            *tally = Tally {
                since: now,
                failures: 0,
                successes: 0,
                reason: None,
                agent,
            };
        }
        Some(report)
    }

    /// Sends `report` on `server` to the control plane, which checks that the agent has access, counts the calls and
    /// alerts owners and admins only when they keep failing. A failed report is logged (the status only) and dropped.
    async fn send_link_report(&self, server: Uuid, report: LinkReport) {
        let Ok(body) = serde_json::to_vec(&report) else {
            return;
        };
        let path = link_path(server);
        let call = self
            .control_plane
            .internal_post_json(&path, body, MAX_RESPONSE);
        match tokio::time::timeout(self.link_timeout, call).await {
            Ok(Ok((status, _))) if (200..300).contains(&status) => {}
            Ok(Ok((status, _))) => tracing::warn!(status, "mcp link report refused"),
            Ok(Err(e)) => tracing::warn!(error = ?e, "mcp link report not sent"),
            Err(_) => tracing::warn!("mcp link report timed out"),
        }
    }

    /// Asks the control plane what to do with a held call (never cached: a pass is used once). Fails closed.
    async fn hold(&self, server: Uuid, query: &HeldQuery) -> Result<HeldAnswer, PolicyError> {
        if query.org != self.control_plane.org_id().to_string() {
            return Err(PolicyError { code: "wrong_org" });
        }
        let agent: Uuid = query.agent.parse().map_err(|_| PolicyError {
            code: "unknown_agent",
        })?;
        let body = serde_json::to_vec(&HeldRequest {
            agent_id: agent,
            tool: &query.tool,
            args_sha256: &query.args_sha256,
            args_preview: &query.args_preview,
        })
        .map_err(|_| unavailable())?;
        let path = held_path(server);
        let call = self
            .control_plane
            .internal_post_json(&path, body, MAX_RESPONSE);
        let (status, resp) = match tokio::time::timeout(self.timeout, call).await {
            Ok(Ok(answer)) => answer,
            Ok(Err(e)) => {
                tracing::warn!(error = ?e, "mcp held call could not be asked");
                return Err(unavailable());
            }
            Err(_) => {
                tracing::warn!("mcp held call timed out");
                return Err(unavailable());
            }
        };
        if status != 200 {
            tracing::warn!(status, "mcp held call refused");
            return Err(unavailable());
        }
        let reply: HeldReply = serde_json::from_slice(&resp).map_err(|_| unavailable())?;
        Ok(match reply.outcome.as_str() {
            "pass" => HeldAnswer::Pass,
            "waiting" => HeldAnswer::Waiting(request_ref(reply.request_id)),
            "denied" => HeldAnswer::Denied(request_ref(reply.request_id)),
            "no_approver" => HeldAnswer::NoApprover,
            "busy" => HeldAnswer::Busy,
            "hidden" => HeldAnswer::Hidden,
            _ => return Err(unavailable()),
        })
    }

    async fn decide_by_rules(
        &self,
        server: Uuid,
        query: &ToolQuery,
    ) -> Result<Decisions, PolicyError> {
        // This client acts for one org: a query for another is refused, never answered.
        if query.org != self.control_plane.org_id().to_string() {
            return Err(PolicyError { code: "wrong_org" });
        }
        let agent: Uuid = query.agent.parse().map_err(|_| PolicyError {
            code: "unknown_agent",
        })?;
        let seen: Vec<SeenTool<'_>> = query
            .catalogue
            .iter()
            .map(|t| SeenTool {
                name: &t.name,
                title: t.title.as_deref(),
                description_sha256: t.description_sha256.as_deref(),
                description: t.description.as_deref(),
                read_only_hint: t.read_only_hint,
                destructive_hint: t.destructive_hint,
                input_schema: t.input_schema.as_ref(),
            })
            .collect();
        let digest: [u8; 32] =
            Sha256::digest(serde_json::to_vec(&seen).map_err(|_| unavailable())?).into();
        let key = Key {
            org: query.org.clone(),
            agent,
            server,
            catalogue: digest,
        };
        if let Some(hit) = self.cached(&key) {
            return Ok(hit);
        }
        let mut reachable = true;
        let mut answered: HashMap<String, Verdict> = HashMap::new();
        let mut parts: Vec<Vec<SeenTool<'_>>> = Vec::new();
        let mut bytes = 0;
        for tool in seen {
            let size = serde_json::to_vec(&tool).map_err(|_| unavailable())?.len() + 1;
            match parts.last_mut() {
                Some(part)
                    if part.len() < MAX_TOOLS_PER_REQUEST && bytes + size <= MAX_REQUEST_BYTES =>
                {
                    bytes += size;
                    part.push(tool);
                }
                _ => {
                    bytes = size;
                    parts.push(vec![tool]);
                }
            }
        }
        if parts.is_empty() {
            // An empty catalogue asks only whether the agent reaches the server.
            parts.push(Vec::new());
        }
        for part in parts {
            let answer = self.ask(server, agent, part).await?;
            reachable &= answer.reachable;
            for t in answer.tools {
                answered.insert(
                    t.name,
                    Verdict {
                        decision: t.decision.decision(),
                        rule_id: t.rule_id.map(|id| id.to_string()),
                    },
                );
            }
        }
        // Only the catalogue's names are decided; anything else in the answer is ignored. An
        // unreachable server hides every tool.
        let tools = query
            .catalogue
            .iter()
            .map(|t| {
                let verdict = answered
                    .remove(&t.name)
                    .filter(|_| reachable)
                    .unwrap_or(Verdict {
                        decision: ToolDecision::Hide,
                        rule_id: None,
                    });
                (t.name.clone(), verdict)
            })
            .collect();
        let decisions = Decisions { reachable, tools };
        self.store(key, &decisions);
        Ok(decisions)
    }
}

impl ToolPolicy for RulesToolPolicy {
    fn decide<'a>(&'a self, query: &'a ToolQuery) -> PolicyFuture<'a> {
        Box::pin(async move {
            let d = self.decide_detailed(query).await?;
            Ok(d.tools
                .into_iter()
                .map(|(name, v)| (name, v.decision))
                .collect())
        })
    }

    fn decide_detailed<'a>(&'a self, query: &'a ToolQuery) -> DecisionsFuture<'a> {
        match self.servers.get(&query.upstream).copied() {
            Some(server) => Box::pin(self.decide_by_rules(server, query)),
            None => self.fallback.decide_detailed(query),
        }
    }

    fn held_call<'a>(&'a self, query: &'a HeldQuery) -> HeldFuture<'a> {
        match self.servers.get(&query.upstream).copied() {
            Some(server) => Box::pin(self.hold(server, query)),
            None => self.fallback.held_call(query),
        }
    }

    fn link_outcome<'a>(
        &'a self,
        org: &'a str,
        agent: &'a str,
        upstream: &'a str,
        failure: Option<&'static str>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            // Only an org server the rules decide, for this client's org, and a known agent.
            let Some(server) = self.servers.get(upstream).copied() else {
                return;
            };
            if org != self.control_plane.org_id().to_string() {
                return;
            }
            let Ok(agent) = agent.parse::<Uuid>() else {
                return;
            };
            if let Some(report) = self.tally(server, agent, failure) {
                self.send_link_report(server, report).await;
            }
        })
    }
}

#[cfg(test)]
#[path = "rules_tests.rs"]
mod tests;
