//! The agent-layer MCP clients and their revocation (m1-remote-mcp task 4.2).
//!
//! An agent token has no OAuth client id, so on the agent layer a client is the agent itself:
//! the gateway records it in the control plane's `mcp_clients` table on `initialize`, and on the
//! requests of a client that sends none (MCP 2026-07-28 names the client in each request's
//! `_meta` instead), at most once in [`NOTE_EVERY`] unless it says something new
//! (`POST /internal/v1/mcp/agent-clients`, `client_id` = `principal` = the agent id) so the
//! console can list and revoke it. A revoked agent is refused on every `/mcp` request, tool calls
//! and a fresh `initialize` alike, by the check in [`crate::mcp_endpoint`].
//!
//! The revoked set is read from `GET /internal/v1/mcp/revoked-agent-clients` with the service
//! token and reused for at most [`MAX_CACHE_TTL`], the same bound as grants and tool switches,
//! so a revoke takes effect within that time. A read that fails is never served from a stale
//! cache past the TTL and never read as "nobody is revoked": the caller fails closed (`401`).
//! Tests use a zero TTL, which makes "the next call is refused" exact.
//!
//! Nothing here carries a token: ids, what the client said about itself on `initialize`
//! (`clientInfo`, protocol version, capability names) and the caller's address and `User-Agent`.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::decrypt::{BoxFuture, ControlPlane, Internal};
use crate::ttl::TtlCell;

const MAX_RESPONSE: usize = 256 * 1024;
const REVOKED_PATH: &str = "internal/v1/mcp/revoked-agent-clients";
const CLIENTS_PATH: &str = "internal/v1/mcp/agent-clients";
/// How often a client that names itself on every request is recorded again, which keeps its last-seen time.
const NOTE_EVERY: Duration = Duration::from_secs(300);
/// Agents remembered as recorded. Over it, the old ones are forgotten and recorded again when they call.
const MAX_NOTED: usize = 10_000;
/// Clients remembered for one agent. Over it, the one recorded longest ago is forgotten.
const MAX_NOTED_CLIENTS: usize = 8;

/// The control plane could not be read or written, or refused. Carries no response text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientsError;

/// The agent-layer client registry.
pub trait AgentClients: Send + Sync {
    /// The agents whose MCP access is revoked.
    fn revoked(&self) -> BoxFuture<'_, Result<HashSet<Uuid>, ClientsError>>;

    /// Record `agent` as an MCP client on `initialize`. `Ok(true)` when it is revoked (the row
    /// stays revoked; nothing new is created for it).
    fn record(&self, agent: Uuid, client_name: &str) -> BoxFuture<'_, Result<bool, ClientsError>>;

    /// [`Self::record`] with everything the client said on `initialize` and who sent it, for the
    /// agent's profile on the Agents page. By default only the name is recorded.
    fn record_client<'a>(
        &'a self,
        agent: Uuid,
        client: &'a McpClientInfo,
    ) -> BoxFuture<'a, Result<bool, ClientsError>> {
        self.record(agent, &client.name)
    }

    /// [`Self::record_client`] for a client that names itself on every request: a registry may answer from what it
    /// recorded a moment ago.
    fn note_client<'a>(
        &'a self,
        agent: Uuid,
        client: &'a McpClientInfo,
    ) -> BoxFuture<'a, Result<bool, ClientsError>> {
        self.record_client(agent, client)
    }
}

/// What an MCP client said about itself, on `initialize` or in a request's `_meta`, and the request's caller.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct McpClientInfo {
    /// `clientInfo.name`, at most 200 characters.
    #[serde(rename = "client_name")]
    pub name: String,
    #[serde(rename = "client_title", skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(rename = "client_version", skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(rename = "client_website", skip_serializing_if = "Option::is_none")]
    pub website: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<String>,
    /// The names of the declared capabilities (`roots`, `sampling`, `elicitation`...).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
}

/// `s` cut to `max` characters, or `None` when empty.
pub fn capped(s: &str, max: usize) -> Option<String> {
    let s: String = s.chars().take(max).collect();
    (!s.trim().is_empty()).then_some(s)
}

/// No registry: nobody is revoked and nothing is recorded. The default for a gateway built
/// without a control plane, and for tests that do not exercise revoke.
#[derive(Default)]
pub struct NoClients;

impl AgentClients for NoClients {
    fn revoked(&self) -> BoxFuture<'_, Result<HashSet<Uuid>, ClientsError>> {
        Box::pin(async { Ok(HashSet::new()) })
    }

    fn record(&self, _agent: Uuid, _name: &str) -> BoxFuture<'_, Result<bool, ClientsError>> {
        Box::pin(async { Ok(false) })
    }
}

#[derive(Deserialize)]
struct Item {
    agent_id: Uuid,
}

#[derive(Deserialize)]
struct RevokedSet {
    items: Vec<Item>,
}

/// Parse the internal endpoint's answer.
pub fn parse_revoked(body: &[u8]) -> Result<HashSet<Uuid>, ClientsError> {
    let set: RevokedSet = serde_json::from_slice(body).map_err(|_| ClientsError)?;
    Ok(set.items.into_iter().map(|i| i.agent_id).collect())
}

#[derive(Serialize)]
struct NewClient<'a> {
    agent_id: Uuid,
    #[serde(flatten)]
    client: &'a McpClientInfo,
}

#[derive(Deserialize)]
struct Recorded {
    revoked: bool,
}

impl AgentClients for ControlPlane {
    fn revoked(&self) -> BoxFuture<'_, Result<HashSet<Uuid>, ClientsError>> {
        Box::pin(async move {
            match self.internal_get(REVOKED_PATH, MAX_RESPONSE).await {
                Ok(body) => parse_revoked(&body),
                Err(Internal::NotFound | Internal::Denied | Internal::Unavailable)
                | Err(Internal::BadResponse) => Err(ClientsError),
            }
        })
    }

    fn record(&self, agent: Uuid, client_name: &str) -> BoxFuture<'_, Result<bool, ClientsError>> {
        let client = McpClientInfo {
            name: client_name.to_owned(),
            ..McpClientInfo::default()
        };
        Box::pin(async move { self.record_client(agent, &client).await })
    }

    fn record_client<'a>(
        &'a self,
        agent: Uuid,
        client: &'a McpClientInfo,
    ) -> BoxFuture<'a, Result<bool, ClientsError>> {
        let body = serde_json::to_vec(&NewClient {
            agent_id: agent,
            client,
        });
        Box::pin(async move {
            let body = body.map_err(|_| ClientsError)?;
            let (status, resp) = self
                .internal_post_json(CLIENTS_PATH, body, MAX_RESPONSE)
                .await
                .map_err(|_| ClientsError)?;
            if status != 200 {
                return Err(ClientsError);
            }
            serde_json::from_slice::<Recorded>(&resp)
                .map(|r| r.revoked)
                .map_err(|_| ClientsError)
        })
    }
}

/// An [`AgentClients`] that serves one read of the revoked set for at most the TTL. Errors are
/// never cached. `record` always goes to the source; `note_client` when it is due.
pub struct ClientsCache {
    source: std::sync::Arc<dyn AgentClients>,
    cell: TtlCell<HashSet<Uuid>>,
    /// What each agent's clients said (several can share one agent's token), and when that was recorded. An agent in
    /// it has a row in the control plane.
    noted: Mutex<HashMap<Uuid, Vec<(McpClientInfo, Instant)>>>,
}

impl ClientsCache {
    pub fn new(source: std::sync::Arc<dyn AgentClients>, ttl: Duration) -> Self {
        Self {
            source,
            cell: TtlCell::new(ttl),
            noted: Mutex::new(HashMap::new()),
        }
    }

    /// Whether this client of `agent` was recorded as it is now, less than [`NOTE_EVERY`] ago.
    fn is_noted(&self, agent: Uuid, client: &McpClientInfo) -> bool {
        let noted = self.noted.lock().unwrap_or_else(|e| e.into_inner());
        noted.get(&agent).is_some_and(|clients| {
            clients
                .iter()
                .any(|(said, at)| same_client(said, client) && at.elapsed() < NOTE_EVERY)
        })
    }

    /// Whether any client of `agent` was recorded before, however long ago.
    fn has_row(&self, agent: Uuid) -> bool {
        let noted = self.noted.lock().unwrap_or_else(|e| e.into_inner());
        noted.contains_key(&agent)
    }

    fn remember(&self, agent: Uuid, client: &McpClientInfo) {
        let mut noted = self.noted.lock().unwrap_or_else(|e| e.into_inner());
        if noted.len() >= MAX_NOTED && !noted.contains_key(&agent) {
            noted.retain(|_, clients| clients.iter().any(|(_, at)| at.elapsed() < NOTE_EVERY));
            if noted.len() >= MAX_NOTED {
                return;
            }
        }
        let clients = noted.entry(agent).or_default();
        clients.retain(|(said, _)| !same_client(said, client));
        if clients.len() >= MAX_NOTED_CLIENTS {
            // Kept in the order they were recorded.
            clients.remove(0);
        }
        clients.push((client.clone(), Instant::now()));
    }

    async fn read(&self) -> Result<HashSet<Uuid>, ClientsError> {
        self.cell.get_or_fetch(|| self.source.revoked()).await
    }
}

/// Whether both say the same, whatever their address: a client behind several exits would be recorded on every call.
fn same_client(a: &McpClientInfo, b: &McpClientInfo) -> bool {
    let McpClientInfo {
        name,
        title,
        version,
        website,
        protocol_version,
        capabilities,
        user_agent,
        ip: _,
    } = a;
    *name == b.name
        && *title == b.title
        && *version == b.version
        && *website == b.website
        && *protocol_version == b.protocol_version
        && *capabilities == b.capabilities
        && *user_agent == b.user_agent
}

impl AgentClients for ClientsCache {
    fn revoked(&self) -> BoxFuture<'_, Result<HashSet<Uuid>, ClientsError>> {
        Box::pin(self.read())
    }

    fn record(&self, agent: Uuid, client_name: &str) -> BoxFuture<'_, Result<bool, ClientsError>> {
        self.source.record(agent, client_name)
    }

    fn record_client<'a>(
        &'a self,
        agent: Uuid,
        client: &'a McpClientInfo,
    ) -> BoxFuture<'a, Result<bool, ClientsError>> {
        self.source.record_client(agent, client)
    }

    fn note_client<'a>(
        &'a self,
        agent: Uuid,
        client: &'a McpClientInfo,
    ) -> BoxFuture<'a, Result<bool, ClientsError>> {
        Box::pin(async move {
            // A revoke is not missed: every request checks the revoked set first.
            if self.is_noted(agent, client) {
                return Ok(false);
            }
            let revoked = match self.source.record_client(agent, client).await {
                Ok(revoked) => revoked,
                // The agent has its row, so it can be revoked: it is served, and recorded when next due.
                Err(_) if self.has_row(agent) => {
                    tracing::warn!(agent_id = %agent, "MCP client not recorded again; request served");
                    false
                }
                Err(e) => return Err(e),
            };
            if !revoked {
                self.remember(agent, client);
            }
            Ok(revoked)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const A: Uuid = Uuid::from_u128(1);

    struct Counting {
        calls: AtomicUsize,
        fail: bool,
    }

    impl AgentClients for Counting {
        fn revoked(&self) -> BoxFuture<'_, Result<HashSet<Uuid>, ClientsError>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let fail = self.fail;
            Box::pin(async move {
                if fail {
                    Err(ClientsError)
                } else {
                    Ok(HashSet::from([A]))
                }
            })
        }

        fn record(&self, _a: Uuid, _n: &str) -> BoxFuture<'_, Result<bool, ClientsError>> {
            Box::pin(async { Ok(false) })
        }
    }

    #[test]
    fn parse_reads_ids_and_refuses_garbage() {
        let s =
            parse_revoked(br#"{"items":[{"agent_id":"00000000-0000-0000-0000-000000000001"}]}"#)
                .unwrap();
        assert!(s.contains(&A));
        assert!(parse_revoked(b"nope").is_err());
        assert!(parse_revoked(br#"{"items":[{"agent_id":"x"}]}"#).is_err());
    }

    #[tokio::test]
    async fn cache_serves_within_ttl_then_refetches() {
        let src = Arc::new(Counting {
            calls: AtomicUsize::new(0),
            fail: false,
        });
        let cache = ClientsCache::new(src.clone(), Duration::from_millis(60));
        cache.revoked().await.unwrap();
        cache.revoked().await.unwrap();
        assert_eq!(src.calls.load(Ordering::SeqCst), 1);
        tokio::time::sleep(Duration::from_millis(80)).await;
        cache.revoked().await.unwrap();
        assert_eq!(src.calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_client_is_noted_once_until_it_says_something_new_and_a_failure_is_not_remembered() {
        #[derive(Default)]
        struct Flaky(AtomicUsize);
        impl AgentClients for Flaky {
            fn revoked(&self) -> BoxFuture<'_, Result<HashSet<Uuid>, ClientsError>> {
                Box::pin(async { Ok(HashSet::new()) })
            }
            fn record(&self, _a: Uuid, _n: &str) -> BoxFuture<'_, Result<bool, ClientsError>> {
                let first = self.0.fetch_add(1, Ordering::SeqCst) == 0;
                Box::pin(async move { if first { Err(ClientsError) } else { Ok(false) } })
            }
        }
        let src = Arc::new(Flaky::default());
        let cache = ClientsCache::new(src.clone(), Duration::ZERO);
        let says = |version: &str, ip: &str| McpClientInfo {
            name: "mastra".into(),
            version: Some(version.into()),
            ip: Some(ip.into()),
            ..McpClientInfo::default()
        };
        let calls = || src.0.load(Ordering::SeqCst);
        assert!(
            cache
                .note_client(A, &says("1", "203.0.113.1"))
                .await
                .is_err()
        );
        cache
            .note_client(A, &says("1", "203.0.113.1"))
            .await
            .unwrap();
        assert_eq!(calls(), 2);
        cache
            .note_client(A, &says("1", "203.0.113.2"))
            .await
            .unwrap();
        assert_eq!(calls(), 2, "another address is not news");
        cache
            .note_client(A, &says("2", "203.0.113.2"))
            .await
            .unwrap();
        cache
            .note_client(Uuid::from_u128(2), &says("2", "203.0.113.2"))
            .await
            .unwrap();
        assert_eq!(calls(), 4);
    }

    #[tokio::test]
    async fn clients_sharing_an_agent_are_each_noted_once_and_a_failure_does_not_stop_a_recorded_agent()
     {
        #[derive(Default)]
        struct Source {
            calls: AtomicUsize,
            down: std::sync::atomic::AtomicBool,
        }
        impl AgentClients for Source {
            fn revoked(&self) -> BoxFuture<'_, Result<HashSet<Uuid>, ClientsError>> {
                Box::pin(async { Ok(HashSet::new()) })
            }
            fn record(&self, _a: Uuid, _n: &str) -> BoxFuture<'_, Result<bool, ClientsError>> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                let down = self.down.load(Ordering::SeqCst);
                Box::pin(async move { if down { Err(ClientsError) } else { Ok(false) } })
            }
        }
        let src = Arc::new(Source::default());
        let cache = ClientsCache::new(src.clone(), Duration::ZERO);
        let named = |name: &str| McpClientInfo {
            name: name.into(),
            ..McpClientInfo::default()
        };
        let calls = || src.calls.load(Ordering::SeqCst);
        for name in ["a", "b", "a", "b"] {
            cache.note_client(A, &named(name)).await.unwrap();
        }
        assert_eq!(calls(), 2);

        src.down.store(true, Ordering::SeqCst);
        // The agent has its row: served, and not tried again on every call.
        assert_eq!(cache.note_client(A, &named("c")).await, Ok(false));
        assert_eq!(cache.note_client(A, &named("c")).await, Ok(false));
        assert_eq!(calls(), 3);
        // An agent with no row is not.
        let other = Uuid::from_u128(2);
        assert_eq!(
            cache.note_client(other, &named("a")).await,
            Err(ClientsError)
        );

        // One agent cannot fill the memory with made-up names.
        src.down.store(false, Ordering::SeqCst);
        for n in 0..50 {
            cache.note_client(A, &named(&n.to_string())).await.unwrap();
        }
        assert_eq!(cache.noted.lock().unwrap()[&A].len(), MAX_NOTED_CLIENTS);
    }

    #[tokio::test]
    async fn ttl_is_clamped_errors_are_not_cached_and_zero_never_caches() {
        let src = Arc::new(Counting {
            calls: AtomicUsize::new(0),
            fail: true,
        });
        let cache = ClientsCache::new(src.clone(), Duration::from_secs(3600));
        assert_eq!(cache.cell.ttl(), crate::ttl::MAX_CACHE_TTL);
        assert!(cache.revoked().await.is_err());
        assert!(cache.revoked().await.is_err());
        assert_eq!(src.calls.load(Ordering::SeqCst), 2);

        let ok = Arc::new(Counting {
            calls: AtomicUsize::new(0),
            fail: false,
        });
        let zero = ClientsCache::new(ok.clone(), Duration::ZERO);
        zero.revoked().await.unwrap();
        zero.revoked().await.unwrap();
        assert_eq!(ok.calls.load(Ordering::SeqCst), 2);
    }
}
