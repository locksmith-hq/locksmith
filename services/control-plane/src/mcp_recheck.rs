//! The scheduled re-check of every MCP server (Smith MCP status, design CV-6), so a server that went down shows in
//! the console, and reaches owners and admins, before an agent calls it.
//!
//! Every [`Recheck::every`] (`LOCKSMITH_MCP_CHECK_MINUTES`, 15 minutes by default) the gateway checks each server
//! that is on: it reaches the server, signs in and lists its tools, through the same call and the same recording as a
//! person's Check now ([`crate::api::mcp_servers::check_saved`]). The answer becomes the server's status. A failed
//! check is tried again after [`RETRY`]; a second failure in a row makes the server disconnected (migration 0095),
//! and owners and admins are told.
//!
//! The work list lives in the database, like automatic syncs: `mcp_server_check_jobs` (migration 0088) lists each org
//! with servers and when its next pass is due, and a pass claims one org at a time with `FOR UPDATE SKIP LOCKED`, so
//! two processes never check the same org at once. Two drivers run the same claim:
//!
//! - a self-hosted server runs [`Recheck::spawn`], a loop in the API that looks for due orgs every [`TICK`];
//! - a host whose API runs no loop (a function that wakes per request) asks for the due orgs on a schedule
//!   ([`Recheck::due_orgs`]), puts one message per org on a queue, and checks each org as its message comes back
//!   ([`Recheck::run_org`]). The queue spreads a big pass over many invocations and retries what failed.

use std::sync::Arc;
use std::time::{Duration, Instant};

use time::OffsetDateTime;
use uuid::Uuid;

use crate::api::mcp_servers::check_saved;
use crate::db::Database;
use crate::db::sql::{self, PgConnection};
use crate::holds::stop;
use crate::mcp_check::McpCheck;
use crate::problem::ApiError;

/// How often the job looks for due orgs.
pub const TICK: Duration = Duration::from_secs(60);
/// How often a server is checked when `LOCKSMITH_MCP_CHECK_MINUTES` is not set.
pub const DEFAULT_EVERY: Duration = Duration::from_secs(15 * 60);
/// A server whose last check failed once is checked again this soon: a second failure in a row makes it
/// disconnected.
pub const RETRY: Duration = Duration::from_secs(2 * 60);
/// Servers checked per org and claim. Each check takes at most the gateway's 25 s.
const BATCH: i64 = 5;
/// When an org has more servers due than one batch, it is due again after this long, so the next tick picks up
/// where this claim stopped.
const BUSY_SECS: i64 = 30;
/// Orgs claimed per loop pass.
const ORGS_PER_PASS: usize = 20;

/// What a pass did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct Pass {
    pub orgs: u32,
    pub checked: u32,
    pub failed: u32,
}

/// The re-check job: the database, the gateway client and how often each server is checked.
#[derive(Clone)]
pub struct Recheck {
    db: Database,
    checker: Arc<dyn McpCheck>,
    every: Duration,
}

/// Moves `org_id`'s next pass to at most `within` from now. Runs in the caller's transaction, bound to the org.
pub async fn due_within(
    c: &mut PgConnection,
    org_id: Uuid,
    within: Duration,
) -> Result<(), sql::Error> {
    sql::query(
        "INSERT INTO mcp_server_check_jobs AS j (org_id, due_at) \
         VALUES ($1, now() + make_interval(secs => $2)) \
         ON CONFLICT (org_id) DO UPDATE \
         SET due_at = least(coalesce(j.due_at, EXCLUDED.due_at), EXCLUDED.due_at)",
    )
    .bind(org_id)
    .bind(within.as_secs_f64())
    .execute(&mut *c)
    .await?;
    Ok(())
}

impl Recheck {
    pub fn new(db: Database, checker: Arc<dyn McpCheck>) -> Self {
        Self {
            db,
            checker,
            every: DEFAULT_EVERY,
        }
    }

    /// How often each server is checked (`LOCKSMITH_MCP_CHECK_MINUTES`).
    #[must_use]
    pub fn every(mut self, every: Duration) -> Self {
        self.every = every;
        self
    }

    /// Checks every server that is due, org by org. Never fails: a failure is logged without details and the
    /// server is due again on a later pass.
    pub async fn run_pass(&self) -> Pass {
        let mut pass = Pass::default();
        for _ in 0..ORGS_PER_PASS {
            let (org_id, servers) = match self.claim(None).await {
                Ok(Some(c)) => c,
                Ok(None) => break,
                Err(_) => {
                    tracing::warn!(
                        "mcp.recheck: could not claim a due org; trying again next tick"
                    );
                    break;
                }
            };
            pass.orgs += 1;
            self.check(org_id, servers, &mut pass).await;
        }
        if pass != Pass::default() {
            tracing::info!(
                orgs = pass.orgs,
                checked = pass.checked,
                failed = pass.failed,
                "mcp.recheck"
            );
        }
        pass
    }

    /// The orgs whose pass is due, oldest first, at most `limit`. Claims nothing: a scheduled host sends one queue
    /// message per org, and [`Self::run_org`] claims it. An org listed twice (a message still queued from an earlier
    /// schedule) is checked once, since the first claim moves its time on.
    pub async fn due_orgs(&self, limit: i64) -> Result<Vec<Uuid>, ApiError> {
        let limit = limit.clamp(1, 10_000);
        self.db
            .without_org(move |c| {
                Box::pin(async move {
                    let orgs: Vec<Uuid> = sql::query_scalar(
                        "SELECT org_id FROM mcp_server_check_jobs WHERE due_at <= now() \
                         ORDER BY due_at, org_id LIMIT $1",
                    )
                    .bind(limit)
                    .fetch_all(&mut *c)
                    .await?;
                    Ok(orgs)
                })
            })
            .await
    }

    /// Checks one org's due servers (one queue message), batch after batch. It starts no check once `budget` has
    /// passed (a check takes at most the gateway's 25 s, so a caller with a hard time limit passes that limit less
    /// 30 s). An org that is not due, or that another process holds, does nothing. Servers it did not reach keep the
    /// org due, so the next schedule sends it again.
    pub async fn run_org(&self, org_id: Uuid, budget: Duration) -> Result<Pass, ApiError> {
        let started = Instant::now();
        let deadline = started + budget;
        let mut pass = Pass::default();
        let mut first = true;
        while Instant::now() < deadline {
            // The first claim needs the org to be due; later batches of the same message take it whenever it is free.
            let Some((_, servers)) = self.claim(Some((org_id, first))).await? else {
                break;
            };
            if first {
                pass.orgs = 1;
                first = false;
            }
            let full = servers.len() as i64 == BATCH;
            if servers.is_empty() {
                break;
            }
            let left = self
                .check_until(org_id, servers, &mut pass, Some(deadline))
                .await;
            if left > 0 {
                // Claimed but not reached: due again at once, not after the full interval.
                self.db
                    .with_org(org_id, move |c| {
                        Box::pin(async move {
                            due_within(c, org_id, Duration::ZERO).await?;
                            Ok::<_, ApiError>(())
                        })
                    })
                    .await?;
                break;
            }
            if !full {
                break;
            }
        }
        if pass != Pass::default() {
            tracing::info!(
                checked = pass.checked,
                failed = pass.failed,
                "mcp.recheck org"
            );
        }
        Ok(pass)
    }

    async fn check(&self, org_id: Uuid, servers: Vec<Uuid>, pass: &mut Pass) {
        self.check_until(org_id, servers, pass, None).await;
    }

    /// Checks `servers` in turn, starting none after `deadline`; returns how many it did not reach.
    async fn check_until(
        &self,
        org_id: Uuid,
        servers: Vec<Uuid>,
        pass: &mut Pass,
        deadline: Option<Instant>,
    ) -> usize {
        let total = servers.len();
        for (done, server_id) in servers.into_iter().enumerate() {
            if deadline.is_some_and(|d| Instant::now() >= d) {
                return total - done;
            }
            let actor = ls_audit::Actor::Service(ls_audit::service::CONTROL_PLANE);
            match check_saved(
                &self.db,
                self.checker.as_ref(),
                org_id,
                server_id,
                None,
                actor,
            )
            .await
            {
                Ok(_) => pass.checked += 1,
                Err(_) => pass.failed += 1,
            }
        }
        0
    }

    /// Claims a due org, or only `only.0` (and, when `only.1`, only if it is due): picks its servers that are on and
    /// due, and moves its time to the next due server.
    async fn claim(
        &self,
        only: Option<(Uuid, bool)>,
    ) -> Result<Option<(Uuid, Vec<Uuid>)>, ApiError> {
        let every = self.every.as_secs_f64();
        let retry = RETRY.as_secs_f64();
        self.db
            .without_org(move |c| {
                Box::pin(async move {
                    let org: Option<Uuid> = match only {
                        None => {
                            sql::query_scalar(
                                "SELECT org_id FROM mcp_server_check_jobs WHERE due_at <= now() \
                                 ORDER BY due_at, org_id LIMIT 1 FOR UPDATE SKIP LOCKED",
                            )
                            .fetch_optional(&mut *c)
                            .await?
                        }
                        Some((org_id, must_be_due)) => {
                            sql::query_scalar(
                                "SELECT org_id FROM mcp_server_check_jobs WHERE org_id = $1 \
                                   AND due_at IS NOT NULL AND (NOT $2 OR due_at <= now()) \
                                 FOR UPDATE SKIP LOCKED",
                            )
                            .bind(org_id)
                            .bind(must_be_due)
                            .fetch_optional(&mut *c)
                            .await?
                        }
                    };
                    let Some(org_id) = org else {
                        return Ok(None);
                    };
                    // Transaction-local, like Database::with_org: RLS now limits this transaction to org_id.
                    ls_audit::pg::bind_org(c, org_id).await?;
                    // As in Database::with_org, nothing acts in a deleted organization.
                    let deleted: bool = sql::query_scalar(
                        "SELECT EXISTS (SELECT 1 FROM orgs WHERE id = $1 AND deleted_at IS NOT NULL)",
                    )
                    .bind(org_id)
                    .fetch_one(&mut *c)
                    .await?;
                    if deleted {
                        sql::query("UPDATE mcp_server_check_jobs SET due_at = NULL WHERE org_id = $1")
                            .bind(org_id)
                            .execute(&mut *c)
                            .await?;
                        return Ok(Some((org_id, Vec::new())));
                    }
                    // A hold that stops changes, agents or relayed requests stops this too: a check opens the
                    // workspace's credential and sends it to the server, which a person's Check now could not do
                    // under the same hold. The org is tried again in an hour.
                    let holds = crate::holds::active(c, org_id).await?;
                    if [stop::CHANGES, stop::AGENTS, stop::RELAY]
                        .iter()
                        .any(|s| holds.stopping(s).is_some())
                    {
                        sql::query(
                            "UPDATE mcp_server_check_jobs SET due_at = now() + interval '1 hour' \
                             WHERE org_id = $1",
                        )
                        .bind(org_id)
                        .execute(&mut *c)
                        .await?;
                        return Ok(Some((org_id, Vec::new())));
                    }
                    // Due: never checked, last checked `every` ago, or failed once and last checked `retry` ago.
                    let due: Vec<Uuid> = sql::query_scalar(
                        "SELECT id FROM mcp_servers WHERE enabled \
                           AND (checked_at IS NULL OR checked_at <= now() - make_interval(secs => $1) \
                                OR (check_failures = 1 AND checked_at <= now() - make_interval(secs => $2))) \
                         ORDER BY checked_at NULLS FIRST, id LIMIT $3",
                    )
                    .bind(every)
                    .bind(retry)
                    .bind(BATCH + 1)
                    .fetch_all(&mut *c)
                    .await?;
                    let busy = due.len() as i64 > BATCH;
                    let next: Option<OffsetDateTime> = if busy {
                        sql::query_scalar("SELECT now() + make_interval(secs => $1)")
                            .bind(BUSY_SECS as f64)
                            .fetch_one(&mut *c)
                            .await?
                    } else {
                        // When the next of the other servers is due (its last check plus `retry` after one failure,
                        // `every` otherwise), but not sooner than a minute from now; nothing when the org has no
                        // server that is on. A check of a claimed server that fails moves the org sooner itself
                        // (`due_within`).
                        let left: Option<OffsetDateTime> = sql::query_scalar(
                            "SELECT CASE WHEN count(*) = 0 THEN NULL \
                                    ELSE greatest(min(coalesce(checked_at, now()) + CASE WHEN check_failures = 1 \
                                                      THEN make_interval(secs => $2) \
                                                      ELSE make_interval(secs => $1) END), \
                                                  now() + interval '1 minute') END \
                             FROM mcp_servers WHERE enabled AND NOT (id = ANY($3))",
                        )
                        .bind(every)
                        .bind(retry)
                        .bind(&due)
                        .fetch_one(&mut *c)
                        .await?;
                        // The servers just claimed are due `every` from now.
                        let claimed = (!due.is_empty())
                            .then(|| OffsetDateTime::now_utc() + time::Duration::seconds_f64(every));
                        match (left, claimed) {
                            (Some(a), Some(b)) => Some(a.min(b)),
                            (a, b) => a.or(b),
                        }
                    };
                    sql::query("UPDATE mcp_server_check_jobs SET due_at = $2 WHERE org_id = $1")
                        .bind(org_id)
                        .bind(next)
                        .execute(&mut *c)
                        .await?;
                    Ok(Some((org_id, due.into_iter().take(BATCH as usize).collect())))
                })
            })
            .await
    }

    /// Runs a pass every [`TICK`] until the handle is aborted. Passes wait while `ready` says no.
    pub fn spawn(self, ready: impl Fn() -> bool + Send + 'static) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(TICK);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                if ready() {
                    self.run_pass().await;
                }
            }
        })
    }
}
