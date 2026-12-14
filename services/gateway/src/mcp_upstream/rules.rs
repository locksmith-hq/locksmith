//! The org's MCP access rules as a [`ToolPolicy`] (change mcp-gateway-access-model).
//!
//! An upstream the control plane serves in the org document carries its `server_id`. For those,
//! [`RulesToolPolicy`] asks the control plane, once per catalogue, what the agent gets
//! (`POST /internal/v1/gateway/mcp-servers/{server_id}/decisions`, the service token and the org
//! header, the client of the first-use pin): the agent and, for each tool, its name, title, the
//! SHA-256 of its description, the description itself (capped, for an admin's review) and the upstream's hints. The answer maps `allow`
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
    Decisions, DecisionsFuture, PolicyError, PolicyFuture, ToolDecision, ToolPolicy, ToolQuery,
    Verdict,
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
/// Largest answer read.
const MAX_RESPONSE: usize = 512 * 1024;
/// A server's failure is reported at most this often per reason (the control plane keeps one a minute).
pub const LINK_REPORT_EVERY: Duration = Duration::from_secs(30);
/// The longest an agent's failed call waits for its report.
pub const LINK_REPORT_TIMEOUT: Duration = Duration::from_secs(2);
/// Most answers kept; past it the expired ones are dropped, then all of them.
const MAX_ENTRIES: usize = 4096;

fn path(server_id: Uuid) -> String {
    format!("internal/v1/gateway/mcp-servers/{server_id}/decisions")
}

fn link_path(server_id: Uuid) -> String {
    format!("internal/v1/gateway/mcp-servers/{server_id}/link-failures")
}

#[derive(Serialize)]
struct LinkFailure<'a> {
    agent_id: Uuid,
    reason: &'a str,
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
    cache: Mutex<HashMap<Key, (Instant, Decisions)>>,
    /// When each (server, reason) was last reported.
    reported: Mutex<HashMap<(Uuid, &'static str), Instant>>,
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
            cache: Mutex::new(HashMap::new()),
            reported: Mutex::new(HashMap::new()),
        }
    }

    /// Another cache lifetime and timeout (tests).
    #[cfg(test)]
    pub(crate) fn with_timings(mut self, ttl: Duration, timeout: Duration) -> Self {
        self.ttl = ttl.min(CACHE_TTL);
        self.timeout = timeout;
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

    /// Whether `(server, reason)` is due a report now; marks it reported.
    fn due(&self, server: Uuid, reason: &'static str) -> bool {
        let Ok(mut reported) = self.reported.lock() else {
            return false;
        };
        let now = Instant::now();
        if reported
            .get(&(server, reason))
            .is_some_and(|at| now.duration_since(*at) < LINK_REPORT_EVERY)
        {
            return false;
        }
        if reported.len() >= MAX_ENTRIES {
            reported.retain(|_, at| now.duration_since(*at) < LINK_REPORT_EVERY);
            if reported.len() >= MAX_ENTRIES {
                reported.clear();
            }
        }
        reported.insert((server, reason), now);
        true
    }

    /// Tells the control plane that `agent` could not reach `server`. The control plane decides whether the agent
    /// has access and alerts owners and admins; a failed report is logged (the status only) and dropped.
    async fn report_link_failure(&self, server: Uuid, agent: Uuid, reason: &'static str) {
        if !self.due(server, reason) {
            return;
        }
        let Ok(body) = serde_json::to_vec(&LinkFailure {
            agent_id: agent,
            reason,
        }) else {
            return;
        };
        let path = link_path(server);
        let call = self
            .control_plane
            .internal_post_json(&path, body, MAX_RESPONSE);
        match tokio::time::timeout(self.link_timeout, call).await {
            Ok(Ok((status, _))) if (200..300).contains(&status) => {}
            Ok(Ok((status, _))) => tracing::warn!(status, "mcp link failure report refused"),
            Ok(Err(e)) => tracing::warn!(error = ?e, "mcp link failure not reported"),
            Err(_) => tracing::warn!("mcp link failure report timed out"),
        }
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
        let mut rest = seen.into_iter().peekable();
        while rest.peek().is_some() {
            parts.push(rest.by_ref().take(MAX_TOOLS_PER_REQUEST).collect());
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

    fn link_failed<'a>(
        &'a self,
        org: &'a str,
        agent: &'a str,
        upstream: &'a str,
        reason: &'static str,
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
            self.report_link_failure(server, agent, reason).await;
        })
    }
}

#[cfg(test)]
#[path = "rules_tests.rs"]
mod tests;
