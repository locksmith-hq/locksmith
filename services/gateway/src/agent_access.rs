//! The org-wide agent pause, revoked sessions and the live-session heartbeat (T8).
//!
//! Right after an agent token verifies, [`crate::auth::AgentAuth`] asks [`AccessCheck`] whether
//! the org's agents are paused or the token's `jti` was revoked, before any grant lookup or
//! decrypt (T8 design decision 2). The state is read from `GET /internal/v1/agent-access` with the
//! service token and reused for at most [`crate::ttl::MAX_CACHE_TTL`], so a pause or revoke takes
//! effect within 10 seconds. A read that fails is never served stale and never read as "nothing
//! is paused": every agent is refused until it succeeds (fail closed, decision 4).
//!
//! Every authorized use is also noted in [`SessionReporter`] by session ([`crate::session`]), kind and slug, and a
//! background task sends what was seen to `POST /internal/v1/agent-sessions` every
//! [`HEARTBEAT`], so the console lists the live sessions. A report that fails is dropped: the
//! next heartbeat sends the sessions again, and a missed one only makes a session look idle.
//!
//! Ids, kinds, slugs, times, call counts and the caller's address and `User-Agent`
//! ([`crate::client_meta`], shown to admins only); never a token, secret or call content.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::auth::AgentIdentity;
use crate::decrypt::{BoxFuture, ControlPlane};
use crate::session::{OwnId, Session};
use crate::ttl::TtlCell;

const ACCESS_PATH: &str = "internal/v1/agent-access";
const REFUSALS_PATH: &str = "internal/v1/audit/agent-refusals";
const SESSIONS_PATH: &str = "internal/v1/agent-sessions";
const CONVERSATIONS_PATH: &str = "internal/v1/agent-conversations";
const MAX_RESPONSE: usize = 256 * 1024;
/// Most bytes of the access state: an answer over it refuses every agent of the org, so it leaves room for about
/// 100,000 revoked tokens and blocked agents (Lambda answers with at most 6 MB).
const MAX_ACCESS_RESPONSE: usize = 4 * 1024 * 1024;
/// How often the seen sessions are reported (T8 design decision 1).
pub const HEARTBEAT: Duration = Duration::from_secs(5);
/// Most sessions in one report: with a 256-character User-Agent each, a report stays well under
/// the control plane's 64 KiB body limit (it accepts up to 200).
const MAX_REPORTED: usize = 100;

/// What the gateway enforces right after token verification.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccessState {
    pub paused: bool,
    pub revoked: HashSet<Uuid>,
    /// "Revoke all" was pressed then: every token made before it is refused, one that no call came with yet too.
    pub revoked_before: Option<OffsetDateTime>,
    /// Agents blocked from the console: every token of theirs is refused.
    pub blocked: HashSet<Uuid>,
    /// The blocked agents that are blocked because the person who connected them is no longer a
    /// member of the workspace (a subset of `blocked`): their refusal says so.
    pub removed: HashSet<Uuid>,
    /// The blocked agents of a person whose account is suspended (a subset of `blocked`).
    pub suspended: HashSet<Uuid>,
    /// A workspace hold other than the admin's agent pause stops every agent (a billing
    /// suspension, a security quarantine): every agent request is refused.
    pub agents_held: bool,
    /// A hold stops relayed requests only (a reached quota): the gateway refuses to use a key
    /// for the agent, and everything else (sign-in, MCP, listing grants) keeps working.
    pub relay_held: bool,
}

/// The access state could not be read. Carries no response text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccessError;

/// Why an agent was refused after its token verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The org's agents are paused.
    Paused,
    /// This token's session was revoked.
    Revoked,
    /// The agent is blocked from the console for now.
    Blocked,
    /// The person who connected the agent is no longer a member of the workspace.
    Removed,
    /// The account of the person who connected the agent is suspended.
    Suspended,
    /// A workspace hold stops the relay or every agent (quota, billing, quarantine).
    Held,
    /// The pause and revoke state could not be read (fail closed).
    Unavailable,
}

/// Reads the org's pause flag and revoked token ids.
pub trait AccessSource: Send + Sync {
    fn access(&self) -> BoxFuture<'_, Result<AccessState, AccessError>>;
}

#[derive(Deserialize)]
struct AccessBody {
    agents_paused: bool,
    revoked_jtis: Vec<Uuid>,
    /// Absent from a control plane that names the tokens of a "Revoke all" one by one.
    #[serde(default, with = "time::serde::rfc3339::option")]
    revoked_before: Option<OffsetDateTime>,
    /// Absent from a control plane older than agent blocks: nobody is blocked.
    #[serde(default)]
    blocked_agents: Vec<Uuid>,
    /// Absent from a control plane that does not tell them apart: every block reads as an admin's.
    #[serde(default)]
    removed_agents: Vec<Uuid>,
    /// Absent from a control plane older than account suspensions: such a block reads as an admin's.
    #[serde(default)]
    suspended_agents: Vec<Uuid>,
    /// Absent from a control plane older than workspace holds: nothing is held.
    #[serde(default)]
    holds: Vec<HoldBody>,
}

#[derive(Deserialize)]
struct HoldBody {
    key: String,
    #[serde(default)]
    stops: Vec<String>,
}

/// The admin's "pause every agent" is a hold too; it keeps its own `agents_paused` refusal.
const ADMIN_AGENTS: &str = "admin.agents";

/// Whether the token with this id was made before `t`. Our ids are of version 7 (`ls_agent_token`), which starts with the
/// millisecond it was made in. One that does not say when counts as made before.
fn made_before(jti: Uuid, t: OffsetDateTime) -> bool {
    jti.get_timestamp().is_none_or(|made| {
        let (secs, nanos) = made.to_unix();
        i128::from(secs) * 1_000_000_000 + i128::from(nanos) < t.unix_timestamp_nanos()
    })
}

/// Parse the internal endpoint's answer.
pub fn parse_access(body: &[u8]) -> Result<AccessState, AccessError> {
    let b: AccessBody = serde_json::from_slice(body).map_err(|_| AccessError)?;
    Ok(AccessState {
        paused: b.agents_paused,
        revoked: b.revoked_jtis.into_iter().collect(),
        revoked_before: b.revoked_before,
        blocked: b.blocked_agents.into_iter().collect(),
        removed: b.removed_agents.into_iter().collect(),
        suspended: b.suspended_agents.into_iter().collect(),
        agents_held: b
            .holds
            .iter()
            .any(|h| h.key != ADMIN_AGENTS && h.stops.iter().any(|s| s == "agents")),
        relay_held: b.holds.iter().any(|h| h.stops.iter().any(|s| s == "relay")),
    })
}

impl AccessSource for ControlPlane {
    fn access(&self) -> BoxFuture<'_, Result<AccessState, AccessError>> {
        Box::pin(async move {
            let body = self
                .internal_get(ACCESS_PATH, MAX_ACCESS_RESPONSE)
                .await
                .map_err(|_| AccessError)?;
            parse_access(&body)
        })
    }
}

/// Records a refused request in the org's audit ledger: `agent.refused`, the agent and the reason.
pub trait RefusalSink: Send + Sync {
    fn record(&self, agent_id: Uuid, refusal: Refusal) -> BoxFuture<'_, Result<(), AccessError>>;
}

#[derive(Serialize)]
struct RefusalBody {
    agent_id: Uuid,
    reason: &'static str,
}

impl RefusalSink for ControlPlane {
    fn record(&self, agent_id: Uuid, refusal: Refusal) -> BoxFuture<'_, Result<(), AccessError>> {
        Box::pin(async move {
            // Only a pause is recorded: the one refusal an admin chose, so the ledger shows what it stopped.
            let reason = match refusal {
                Refusal::Paused => "agents_paused",
                Refusal::Revoked
                | Refusal::Blocked
                | Refusal::Removed
                | Refusal::Suspended
                | Refusal::Held
                | Refusal::Unavailable => {
                    return Err(AccessError);
                }
            };
            let body =
                serde_json::to_vec(&RefusalBody { agent_id, reason }).map_err(|_| AccessError)?;
            match self
                .internal_post_json(REFUSALS_PATH, body, MAX_RESPONSE)
                .await
            {
                Ok((201, _)) => Ok(()),
                _ => Err(AccessError),
            }
        })
    }
}

/// Tells the control plane which conversation an agent's next call is of.
pub trait ConversationSink: Send + Sync {
    fn name_call<'a>(
        &'a self,
        agent: &'a AgentIdentity,
        conversation: OwnId,
        call: OwnId,
    ) -> BoxFuture<'a, Result<(), AccessError>>;
}

#[derive(Serialize)]
struct NamedCall {
    agent_id: Uuid,
    token_jti: Uuid,
    conversation: OwnId,
    call_id: OwnId,
}

impl ConversationSink for ControlPlane {
    fn name_call<'a>(
        &'a self,
        agent: &'a AgentIdentity,
        conversation: OwnId,
        call: OwnId,
    ) -> BoxFuture<'a, Result<(), AccessError>> {
        Box::pin(async move {
            let body = serde_json::to_vec(&NamedCall {
                agent_id: agent.agent_id,
                token_jti: agent.session.jti.ok_or(AccessError)?,
                conversation,
                call_id: call,
            })
            .map_err(|_| AccessError)?;
            match self
                .internal_post_json(CONVERSATIONS_PATH, body, MAX_RESPONSE)
                .await
            {
                Ok((204, _)) => Ok(()),
                _ => Err(AccessError),
            }
        })
    }
}

/// The check [`crate::auth::AgentAuth`] runs after verifying a token: one read of the source
/// for at most the TTL. Errors are never cached.
pub struct AccessCheck {
    source: Arc<dyn AccessSource>,
    cell: TtlCell<AccessState>,
    refusals: Option<Arc<dyn RefusalSink>>,
}

impl AccessCheck {
    /// `ttl` is clamped to [`crate::ttl::MAX_CACHE_TTL`]; zero reads the source every time.
    pub fn new(source: Arc<dyn AccessSource>, ttl: Duration) -> Self {
        Self {
            source,
            cell: TtlCell::new(ttl),
            refusals: None,
        }
    }

    /// Record every request refused because the org's agents are paused (`agent.refused`).
    pub fn with_refusals(mut self, sink: Arc<dyn RefusalSink>) -> Self {
        self.refusals = Some(sink);
        self
    }

    /// [`Self::check`] for a request by `agent_id`: a request refused because the org is paused
    /// is recorded in the ledger. The record is written off the request path and never changes
    /// the answer: the request is refused either way, and a record that fails is logged.
    pub async fn check_agent(&self, agent_id: Uuid, jti: Option<Uuid>) -> Result<(), Refusal> {
        let result = self.check_held(agent_id, jti).await;
        if let (Err(Refusal::Paused), Some(sink)) = (result, &self.refusals) {
            let sink = sink.clone();
            tokio::spawn(async move {
                if sink.record(agent_id, Refusal::Paused).await.is_err() {
                    tracing::warn!(agent_id = %agent_id, "paused refusal could not be recorded");
                }
            });
        }
        result
    }

    /// [`Self::check`], and the agent must not be blocked: the check of a caller that already
    /// holds an identity (a long-lived Postgres session), never recorded. A blocked agent's
    /// revoked token is answered `Blocked`, not `Revoked`, so the client is told why and keeps its
    /// sign-in (a `401` would send it back to sign in). Once the block ends its other tokens work again.
    pub async fn check_held(&self, agent_id: Uuid, jti: Option<Uuid>) -> Result<(), Refusal> {
        let checked = self.check(jti).await;
        match checked {
            Ok(()) | Err(Refusal::Revoked) => match self.blocked(agent_id).await {
                Some(block) => Err(block),
                None => checked,
            },
            other => other,
        }
    }

    /// Why `agent_id` is blocked, if it is ([`Refusal::Blocked`], [`Refusal::Removed`] or
    /// [`Refusal::Suspended`]), from the same cached state as [`Self::check`]. A state that cannot be read is not answered
    /// here: [`Self::check`] has already refused the request.
    async fn blocked(&self, agent_id: Uuid) -> Option<Refusal> {
        let state = self.cell.get_or_fetch(|| self.source.access()).await.ok()?;
        if !state.blocked.contains(&agent_id) {
            return None;
        }
        Some(if state.removed.contains(&agent_id) {
            Refusal::Removed
        } else if state.suspended.contains(&agent_id) {
            Refusal::Suspended
        } else {
            Refusal::Blocked
        })
    }

    /// `Ok` when the gateway may use a key for the org's agents: no hold stops the relay. Run by
    /// every relay path just before it records the attempt, after the agent was checked.
    pub async fn check_relay(&self) -> Result<(), Refusal> {
        let state = self
            .cell
            .get_or_fetch(|| self.source.access())
            .await
            .map_err(|_| Refusal::Unavailable)?;
        if state.relay_held {
            return Err(Refusal::Held);
        }
        Ok(())
    }

    /// `Ok` when an agent holding a token with `jti` may proceed. A token without a `jti`
    /// (signed before T8) cannot be revoked one by one, but is still stopped by a pause.
    pub async fn check(&self, jti: Option<Uuid>) -> Result<(), Refusal> {
        let state = self
            .cell
            .get_or_fetch(|| self.source.access())
            .await
            .map_err(|_| Refusal::Unavailable)?;
        if state.agents_held {
            return Err(Refusal::Held);
        }
        if state.paused {
            return Err(Refusal::Paused);
        }
        if jti.is_some_and(|j| {
            state.revoked.contains(&j) || state.revoked_before.is_some_and(|t| made_before(j, t))
        }) {
            return Err(Refusal::Revoked);
        }
        Ok(())
    }
}

/// One session the gateway saw: a token and what its calls said of their conversation, what it was used for, how often
/// and by whom.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SeenSession {
    pub agent_id: Uuid,
    #[serde(flatten)]
    pub session: Session,
    /// `http`, `git`, `aws`, `pg` or `mcp`.
    pub kind: &'static str,
    /// The secret id the session uses, or `agent` for the agent MCP endpoint: never a host.
    pub slug: String,
    /// Calls counted since the last report.
    pub calls: u32,
    /// The caller's address on the last call ([`crate::client_meta`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    /// The caller's `User-Agent` on the last call, capped.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
}

#[derive(Serialize)]
struct Report<'a> {
    items: &'a [SeenSession],
}

/// Sends a heartbeat to the control plane.
pub trait SessionSink: Send + Sync {
    fn report<'a>(&'a self, items: &'a [SeenSession]) -> BoxFuture<'a, Result<(), AccessError>>;
}

impl SessionSink for ControlPlane {
    fn report<'a>(&'a self, items: &'a [SeenSession]) -> BoxFuture<'a, Result<(), AccessError>> {
        Box::pin(async move {
            let body = serde_json::to_vec(&Report { items }).map_err(|_| AccessError)?;
            match self
                .internal_post_json(SESSIONS_PATH, body, MAX_RESPONSE)
                .await
            {
                Ok((204, _)) => Ok(()),
                _ => Err(AccessError),
            }
        })
    }
}

type SessionKey = (Uuid, Session, &'static str, String);

/// The sessions seen since the last heartbeat. Cheap to note from any request path.
#[derive(Default)]
pub struct SessionReporter {
    seen: Mutex<HashMap<SessionKey, SeenSession>>,
}

impl SessionReporter {
    /// Note one call by `agent` with its token for `kind` on `slug`, by the request's caller
    /// ([`crate::client_meta::current`]). A token without a `jti` is not a session the console
    /// can revoke, so it is not reported.
    pub fn touch(&self, agent: &AgentIdentity, kind: &'static str, slug: impl Into<String>) {
        self.note(agent, kind, slug.into(), 1);
    }

    /// [`Self::touch`] without counting a call: a long-lived session that is still open.
    pub fn keep_alive(&self, agent: &AgentIdentity, kind: &'static str, slug: impl Into<String>) {
        self.note(agent, kind, slug.into(), 0);
    }

    fn note(&self, agent: &AgentIdentity, kind: &'static str, slug: String, calls: u32) {
        if agent.session.jti.is_none() {
            return;
        }
        let caller = crate::client_meta::current().unwrap_or_default();
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        let s = seen
            .entry((agent.agent_id, agent.session, kind, slug.clone()))
            .or_insert_with(|| SeenSession {
                agent_id: agent.agent_id,
                session: agent.session,
                kind,
                slug,
                calls: 0,
                ip: None,
                user_agent: None,
            });
        s.calls = s.calls.saturating_add(calls);
        if let Some(ip) = caller.ip {
            s.ip = Some(ip.to_string());
        }
        if caller.user_agent.is_some() {
            s.user_agent = caller.user_agent;
        }
    }

    /// Everything noted since the last call, at most [`MAX_REPORTED`] per batch.
    pub fn drain(&self) -> Vec<Vec<SeenSession>> {
        let seen = std::mem::take(&mut *self.seen.lock().unwrap_or_else(|e| e.into_inner()));
        let all: Vec<SeenSession> = seen.into_values().collect();
        all.chunks(MAX_REPORTED).map(<[_]>::to_vec).collect()
    }

    /// Send what was seen every [`HEARTBEAT`] until the task is aborted.
    pub fn spawn(self: Arc<Self>, sink: Arc<dyn SessionSink>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(HEARTBEAT);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                self.flush(sink.as_ref()).await;
            }
        })
    }

    /// One heartbeat. Failures are logged by count only and not retried.
    pub async fn flush(&self, sink: &dyn SessionSink) {
        for batch in self.drain() {
            if sink.report(&batch).await.is_err() {
                tracing::warn!(sessions = batch.len(), "agent sessions not reported");
            }
        }
    }
}

/// Counts per kind, for tests and logs.
pub fn by_kind(items: &[SeenSession]) -> HashMap<&'static str, usize> {
    let mut m = HashMap::new();
    for s in items {
        *m.entry(s.kind).or_insert(0) += 1;
    }
    m
}

#[cfg(test)]
pub(crate) mod testkit {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A settable access state, or a failing source.
    #[derive(Default)]
    pub struct StubAccess {
        pub state: Mutex<AccessState>,
        pub fail: std::sync::atomic::AtomicBool,
        pub calls: AtomicUsize,
    }

    impl StubAccess {
        pub fn set(&self, s: AccessState) {
            *self.state.lock().unwrap() = s;
        }
    }

    impl AccessSource for StubAccess {
        fn access(&self) -> BoxFuture<'_, Result<AccessState, AccessError>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let r = if self.fail.load(Ordering::SeqCst) {
                Err(AccessError)
            } else {
                Ok(self.state.lock().unwrap().clone())
            };
            Box::pin(async move { r })
        }
    }

    /// Records every refusal; `fail` fails them.
    #[derive(Default)]
    pub struct StubRefusals {
        pub recorded: Mutex<Vec<(Uuid, Refusal)>>,
        pub fail: std::sync::atomic::AtomicBool,
    }

    impl RefusalSink for StubRefusals {
        fn record(
            &self,
            agent_id: Uuid,
            refusal: Refusal,
        ) -> BoxFuture<'_, Result<(), AccessError>> {
            self.recorded.lock().unwrap().push((agent_id, refusal));
            let r = if self.fail.load(Ordering::SeqCst) {
                Err(AccessError)
            } else {
                Ok(())
            };
            Box::pin(async move { r })
        }
    }

    /// Records every report.
    #[derive(Default)]
    pub struct StubSink {
        pub reports: Mutex<Vec<Vec<SeenSession>>>,
    }

    impl SessionSink for StubSink {
        fn report<'a>(
            &'a self,
            items: &'a [SeenSession],
        ) -> BoxFuture<'a, Result<(), AccessError>> {
            self.reports.lock().unwrap().push(items.to_vec());
            Box::pin(async { Ok(()) })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testkit::{StubAccess, StubRefusals, StubSink};
    use super::*;
    use std::sync::atomic::Ordering;

    const AGENT: Uuid = Uuid::from_u128(1);
    const ORG: Uuid = Uuid::from_u128(2);
    const JTI: Uuid = Uuid::from_u128(3);

    fn me(jti: Option<Uuid>) -> AgentIdentity {
        AgentIdentity {
            agent_id: AGENT,
            org_id: ORG,
            session: Session { jti, said: None },
        }
    }

    #[test]
    fn parse_reads_the_state_and_refuses_garbage() {
        let s = parse_access(
            br#"{"agents_paused":true,"revoked_jtis":["00000000-0000-0000-0000-000000000003"]}"#,
        )
        .unwrap();
        assert!(s.paused);
        assert!(s.revoked.contains(&JTI));
        assert!(parse_access(b"{}").is_err());
        assert!(parse_access(br#"{"agents_paused":"no","revoked_jtis":[]}"#).is_err());
    }

    #[tokio::test]
    async fn pause_refuses_every_token_and_revoke_only_its_own() {
        let src = Arc::new(StubAccess::default());
        let check = AccessCheck::new(src.clone(), Duration::ZERO);
        assert_eq!(check.check(Some(JTI)).await, Ok(()));
        assert_eq!(check.check(None).await, Ok(()));

        src.set(AccessState {
            paused: false,
            revoked: HashSet::from([JTI]),
            revoked_before: None,
            blocked: Default::default(),
            removed: Default::default(),
            suspended: Default::default(),
            agents_held: false,
            relay_held: false,
        });
        assert_eq!(check.check(Some(JTI)).await, Err(Refusal::Revoked));
        assert_eq!(check.check(Some(Uuid::from_u128(9))).await, Ok(()));
        assert_eq!(check.check(None).await, Ok(()));

        src.set(AccessState {
            paused: true,
            revoked: HashSet::new(),
            revoked_before: None,
            blocked: Default::default(),
            removed: Default::default(),
            suspended: Default::default(),
            agents_held: false,
            relay_held: false,
        });
        assert_eq!(check.check(Some(JTI)).await, Err(Refusal::Paused));
        assert_eq!(check.check(None).await, Err(Refusal::Paused));

        src.set(AccessState::default());
        assert_eq!(check.check(None).await, Ok(()), "resume restores access");
    }

    /// A token that no call came with yet is in no session, so "Revoke all" names a time and not only tokens.
    #[tokio::test]
    async fn revoke_all_refuses_every_token_made_before_it() {
        let made = |ms| uuid::Builder::from_unix_timestamp_millis(ms, &[7; 10]).into_uuid();
        let src = Arc::new(StubAccess::default());
        let check = AccessCheck::new(src.clone(), Duration::ZERO);
        src.set(
            parse_access(
                br#"{"agents_paused":false,"revoked_jtis":[],"revoked_before":"2026-01-01T00:00:00.5Z"}"#,
            )
            .unwrap(),
        );
        let at = 1_767_225_600_500;
        assert_eq!(check.check(Some(made(at - 1))).await, Err(Refusal::Revoked));
        assert_eq!(check.check(Some(made(at))).await, Ok(()));
        // An id that does not say when it was made is refused.
        assert_eq!(check.check(Some(JTI)).await, Err(Refusal::Revoked));

        src.set(
            parse_access(br#"{"agents_paused":false,"revoked_jtis":[],"revoked_before":null}"#)
                .unwrap(),
        );
        assert_eq!(check.check(Some(made(at - 1))).await, Ok(()));
    }

    #[tokio::test]
    async fn a_blocked_agent_is_refused_on_every_token_until_unblocked() {
        let src = Arc::new(StubAccess::default());
        let check = AccessCheck::new(src.clone(), Duration::ZERO);
        src.set(AccessState {
            paused: false,
            revoked: HashSet::new(),
            revoked_before: None,
            blocked: HashSet::from([AGENT]),
            removed: Default::default(),
            suspended: Default::default(),
            agents_held: false,
            relay_held: false,
        });
        assert_eq!(
            check.check_agent(AGENT, Some(JTI)).await,
            Err(Refusal::Blocked)
        );
        assert_eq!(check.check_held(AGENT, None).await, Err(Refusal::Blocked));
        let other = Uuid::from_u128(77);
        assert_eq!(check.check_agent(other, Some(JTI)).await, Ok(()));
        // The block ended its sessions: its revoked token still reads as blocked, not revoked.
        src.set(AccessState {
            paused: false,
            revoked: HashSet::from([JTI]),
            revoked_before: None,
            blocked: HashSet::from([AGENT]),
            removed: Default::default(),
            suspended: Default::default(),
            agents_held: false,
            relay_held: false,
        });
        assert_eq!(
            check.check_agent(AGENT, Some(JTI)).await,
            Err(Refusal::Blocked)
        );
        // Unblocked: that token is revoked (the client signs in again with its refresh token).
        src.set(AccessState {
            paused: false,
            revoked: HashSet::from([JTI]),
            revoked_before: None,
            blocked: HashSet::new(),
            removed: Default::default(),
            suspended: Default::default(),
            agents_held: false,
            relay_held: false,
        });
        assert_eq!(
            check.check_agent(AGENT, Some(JTI)).await,
            Err(Refusal::Revoked)
        );
        src.set(AccessState::default());
        assert_eq!(check.check_agent(AGENT, Some(JTI)).await, Ok(()));
    }

    /// An agent whose person left the workspace is refused as removed, not as blocked by an admin,
    /// with its revoked token too.
    #[tokio::test]
    async fn an_agent_of_a_removed_member_is_refused_as_removed() {
        let src = Arc::new(StubAccess::default());
        let check = AccessCheck::new(src.clone(), Duration::ZERO);
        src.set(parse_access(
            br#"{"agents_paused":false,"revoked_jtis":["00000000-0000-0000-0000-000000000003"],
                 "blocked_agents":["00000000-0000-0000-0000-000000000001","00000000-0000-0000-0000-000000000007"],
                 "removed_agents":["00000000-0000-0000-0000-000000000001"]}"#,
        )
        .unwrap());
        assert_eq!(
            check.check_agent(AGENT, Some(JTI)).await,
            Err(Refusal::Removed)
        );
        assert_eq!(check.check_held(AGENT, None).await, Err(Refusal::Removed));
        assert_eq!(
            check.check_agent(Uuid::from_u128(7), None).await,
            Err(Refusal::Blocked)
        );
    }

    #[tokio::test]
    async fn an_agent_of_a_suspended_account_is_refused_as_suspended() {
        let src = Arc::new(StubAccess::default());
        let check = AccessCheck::new(src.clone(), Duration::ZERO);
        src.set(
            parse_access(
                br#"{"agents_paused":false,"revoked_jtis":[],
                 "blocked_agents":["00000000-0000-0000-0000-000000000001"],
                 "suspended_agents":["00000000-0000-0000-0000-000000000001"]}"#,
            )
            .unwrap(),
        );
        assert_eq!(
            check.check_agent(AGENT, Some(JTI)).await,
            Err(Refusal::Suspended)
        );
    }

    #[test]
    fn an_answer_without_blocked_agents_blocks_nobody() {
        let s = parse_access(br#"{"agents_paused":false,"revoked_jtis":[]}"#).unwrap();
        assert!(s.blocked.is_empty());
        let s = parse_access(
            br#"{"agents_paused":false,"revoked_jtis":[],"blocked_agents":["00000000-0000-0000-0000-000000000007"]}"#,
        )
        .unwrap();
        assert!(s.blocked.contains(&Uuid::from_u128(7)));
    }

    #[test]
    fn a_quota_stops_only_the_relay_and_the_admin_pause_keeps_its_own_refusal() {
        let parse = |holds: &str| {
            parse_access(
                format!(r#"{{"agents_paused":false,"revoked_jtis":[],"holds":{holds}}}"#)
                    .as_bytes(),
            )
            .unwrap()
        };
        let none = parse_access(br#"{"agents_paused":false,"revoked_jtis":[]}"#).unwrap();
        assert!(!none.relay_held && !none.agents_held);
        let quota = parse(r#"[{"key":"billing.quota","stops":["relay"],"reason":"r"}]"#);
        assert!(
            quota.relay_held && !quota.agents_held,
            "a quota leaves agents signed in"
        );
        let suspended = parse(r#"[{"key":"billing.suspension","stops":["agents","changes"]}]"#);
        assert!(suspended.agents_held);
        let pause = parse(r#"[{"key":"admin.agents","stops":["agents"]}]"#);
        assert!(!pause.agents_held && !pause.relay_held);
        let other = parse(r#"[{"key":"kms.ops","stops":["kms_ops"]}]"#);
        assert!(!other.agents_held && !other.relay_held);
    }

    #[tokio::test]
    async fn a_relay_only_hold_lets_agents_in_and_refuses_the_relay() {
        let src = Arc::new(StubAccess::default());
        let check = AccessCheck::new(src.clone(), Duration::ZERO);
        assert_eq!(check.check_relay().await, Ok(()));
        src.set(AccessState {
            relay_held: true,
            ..AccessState::default()
        });
        assert_eq!(
            check.check(Some(JTI)).await,
            Ok(()),
            "sign-in and MCP keep working"
        );
        assert_eq!(check.check_relay().await, Err(Refusal::Held));
        src.set(AccessState::default());
        assert_eq!(
            check.check_relay().await,
            Ok(()),
            "lifting the hold restores the relay"
        );
    }

    #[tokio::test]
    async fn a_held_workspace_refuses_every_token_before_the_pause() {
        let src = Arc::new(StubAccess::default());
        let check = AccessCheck::new(src.clone(), Duration::ZERO);
        src.set(AccessState {
            paused: true,
            agents_held: true,
            ..AccessState::default()
        });
        assert_eq!(check.check(Some(JTI)).await, Err(Refusal::Held));
        assert_eq!(check.check(None).await, Err(Refusal::Held));
        src.set(AccessState::default());
        assert_eq!(
            check.check(None).await,
            Ok(()),
            "lifting the hold restores access"
        );
    }

    /// Wait for the spawned records to land.
    async fn settle(sink: &StubRefusals, n: usize) -> Vec<(Uuid, Refusal)> {
        for _ in 0..100 {
            if sink.recorded.lock().unwrap().len() >= n {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        sink.recorded.lock().unwrap().clone()
    }

    #[tokio::test]
    async fn each_request_refused_while_paused_is_recorded_and_nothing_else_is() {
        let src = Arc::new(StubAccess::default());
        let sink = Arc::new(StubRefusals::default());
        let check = AccessCheck::new(src.clone(), Duration::ZERO).with_refusals(sink.clone());
        assert_eq!(check.check_agent(AGENT, Some(JTI)).await, Ok(()));
        src.set(AccessState {
            paused: false,
            revoked: HashSet::from([JTI]),
            revoked_before: None,
            blocked: Default::default(),
            removed: Default::default(),
            suspended: Default::default(),
            agents_held: false,
            relay_held: false,
        });
        assert_eq!(
            check.check_agent(AGENT, Some(JTI)).await,
            Err(Refusal::Revoked)
        );
        src.fail.store(true, Ordering::SeqCst);
        assert_eq!(
            check.check_agent(AGENT, None).await,
            Err(Refusal::Unavailable)
        );
        src.fail.store(false, Ordering::SeqCst);
        // The pause check of a long-lived session is not a request: never recorded.
        src.set(AccessState {
            paused: true,
            revoked: HashSet::new(),
            revoked_before: None,
            blocked: Default::default(),
            removed: Default::default(),
            suspended: Default::default(),
            agents_held: false,
            relay_held: false,
        });
        assert_eq!(check.check(Some(JTI)).await, Err(Refusal::Paused));
        assert_eq!(
            check.check_agent(AGENT, Some(JTI)).await,
            Err(Refusal::Paused)
        );
        assert_eq!(check.check_agent(AGENT, None).await, Err(Refusal::Paused));
        assert_eq!(
            settle(&sink, 2).await,
            vec![(AGENT, Refusal::Paused), (AGENT, Refusal::Paused)]
        );
        // A record that cannot be written leaves the answer as it was.
        sink.fail.store(true, Ordering::SeqCst);
        assert_eq!(check.check_agent(AGENT, None).await, Err(Refusal::Paused));
        assert_eq!(settle(&sink, 3).await.len(), 3);
    }

    #[tokio::test]
    async fn unreadable_state_fails_closed_and_is_never_cached() {
        let src = Arc::new(StubAccess::default());
        src.fail.store(true, Ordering::SeqCst);
        let check = AccessCheck::new(src.clone(), Duration::from_secs(5));
        assert_eq!(check.check(Some(JTI)).await, Err(Refusal::Unavailable));
        assert_eq!(check.check(Some(JTI)).await, Err(Refusal::Unavailable));
        assert_eq!(src.calls.load(Ordering::SeqCst), 2);
        src.fail.store(false, Ordering::SeqCst);
        assert_eq!(check.check(Some(JTI)).await, Ok(()));
        assert_eq!(check.check(Some(JTI)).await, Ok(()));
        assert_eq!(src.calls.load(Ordering::SeqCst), 3, "a success is cached");
    }

    #[tokio::test]
    async fn reporter_sends_each_session_once_per_heartbeat() {
        let r = SessionReporter::default();
        r.touch(&me(Some(JTI)), "http", "s1");
        r.touch(&me(Some(JTI)), "http", "s1");
        r.touch(&me(Some(JTI)), "mcp", "agent");
        r.touch(&me(None), "http", "s1");
        let sink = StubSink::default();
        r.flush(&sink).await;
        r.flush(&sink).await;
        let reports = sink.reports.lock().unwrap();
        assert_eq!(reports.len(), 1, "nothing new, nothing sent");
        assert_eq!(
            by_kind(&reports[0]),
            HashMap::from([("http", 1), ("mcp", 1)])
        );
        let http = reports[0].iter().find(|s| s.kind == "http").unwrap();
        assert_eq!(http.calls, 2, "every call is counted");
        let json = serde_json::to_string(&Report { items: &reports[0] }).unwrap();
        assert!(!json.contains("Bearer"));
        assert!(!json.contains("\"ip\""), "no caller, no address");
    }

    #[tokio::test]
    async fn reporter_keeps_the_last_caller_and_keep_alive_counts_nothing() {
        use crate::client_meta::{ClientMeta, scope};
        let r = SessionReporter::default();
        let a = ClientMeta {
            ip: Some("203.0.113.7".parse().unwrap()),
            user_agent: Some("claude-code/2.1.3".into()),
        };
        let b = ClientMeta {
            ip: Some("198.51.100.9".parse().unwrap()),
            user_agent: None,
        };
        scope(a, async { r.touch(&me(Some(JTI)), "http", "s1") }).await;
        scope(b, async { r.touch(&me(Some(JTI)), "http", "s1") }).await;
        r.keep_alive(&me(Some(JTI)), "pg", "s2");
        let batch = r.drain().remove(0);
        let http = batch.iter().find(|s| s.kind == "http").unwrap();
        assert_eq!(http.calls, 2);
        assert_eq!(http.ip.as_deref(), Some("198.51.100.9"));
        assert_eq!(
            http.user_agent.as_deref(),
            Some("claude-code/2.1.3"),
            "kept when not sent"
        );
        let pg = batch.iter().find(|s| s.kind == "pg").unwrap();
        assert_eq!(pg.calls, 0);
        let json = serde_json::to_string(&Report { items: &batch }).unwrap();
        assert!(json.contains("\"calls\":2"));
    }

    #[test]
    fn large_heartbeats_are_split() {
        let r = SessionReporter::default();
        for i in 0..(MAX_REPORTED + 1) {
            r.touch(&me(Some(Uuid::from_u128(i as u128 + 10))), "http", "s");
        }
        let batches = r.drain();
        assert_eq!(batches.len(), 2);
        assert_eq!(
            batches.iter().map(Vec::len).sum::<usize>(),
            MAX_REPORTED + 1
        );
    }
}
