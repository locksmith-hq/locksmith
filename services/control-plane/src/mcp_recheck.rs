//! The daily re-check of every MCP server (Smith MCP status, design CV-6).
//!
//! Once a day per org, the gateway checks each server that is on: it reaches the server, signs in and lists its
//! tools, through the same call and the same recording as a person's Check now
//! ([`crate::api::mcp_servers::check_saved`]). The answer becomes the server's status.
//!
//! The job lives in the database, like automatic syncs: `mcp_server_check_jobs` (migration 0088) lists each org with
//! servers and when its next pass is due, and the job claims one org at a time with `FOR UPDATE SKIP LOCKED`, so two
//! API processes never check the same org at once.

use std::sync::Arc;
use std::time::Duration;

use time::OffsetDateTime;
use uuid::Uuid;

use crate::api::mcp_servers::check_saved;
use crate::db::Database;
use crate::db::sql;
use crate::holds::stop;
use crate::mcp_check::McpCheck;
use crate::problem::ApiError;

/// How often the job looks for due orgs.
pub const TICK: Duration = Duration::from_secs(60);
/// A server is checked again once its last check is this old.
pub const EVERY_SECS: i64 = 24 * 60 * 60;
/// Servers checked per org and claim. Each check takes at most the gateway's 25 s, so a claim ends well inside
/// [`BUSY_SECS`].
const BATCH: i64 = 5;
/// When an org has more servers due than one batch, it is due again after this long.
const BUSY_SECS: i64 = 5 * 60;
/// Orgs claimed per pass.
const ORGS_PER_PASS: usize = 20;

/// What a pass did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Pass {
    pub orgs: u32,
    pub checked: u32,
    pub failed: u32,
}

/// The re-check job: the database and the gateway client.
#[derive(Clone)]
pub struct Recheck {
    db: Database,
    checker: Arc<dyn McpCheck>,
}

impl Recheck {
    pub fn new(db: Database, checker: Arc<dyn McpCheck>) -> Self {
        Self { db, checker }
    }

    /// Checks every server that is due, org by org. Never fails: a failure is logged without details and the
    /// server is due again on a later pass.
    pub async fn run_pass(&self) -> Pass {
        let mut pass = Pass::default();
        for _ in 0..ORGS_PER_PASS {
            let (org_id, servers) = match self.claim().await {
                Ok(Some(c)) => c,
                Ok(None) => break,
                Err(e) => {
                    tracing::warn!(
                        error.type = e.error_type(),
                        error.source = e.source_line(),
                        "mcp.recheck: could not claim a due org; trying again next tick"
                    );
                    break;
                }
            };
            pass.orgs += 1;
            for server_id in servers {
                let actor = ls_audit::Actor::Service(ls_audit::Code::new("control_plane"));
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
                    Err(e) => {
                        tracing::warn!(
                            org_id = %org_id,
                            server_id = %server_id,
                            error.type = e.error_type(),
                            error.source = e.source_line(),
                            "mcp.recheck: one server could not be checked"
                        );
                        pass.failed += 1;
                    }
                }
            }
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

    /// Claims the next due org: picks its servers that are on and due, and moves its time to the next due server.
    async fn claim(&self) -> Result<Option<(Uuid, Vec<Uuid>)>, ApiError> {
        self.db
            .without_org(move |c| {
                Box::pin(async move {
                    let org: Option<Uuid> = sql::query_scalar(
                        "SELECT org_id FROM mcp_server_check_jobs WHERE due_at <= now() \
                         ORDER BY due_at, org_id LIMIT 1 FOR UPDATE SKIP LOCKED",
                    )
                    .fetch_optional(&mut *c)
                    .await?;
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
                    let due: Vec<Uuid> = sql::query_scalar(
                        "SELECT id FROM mcp_servers WHERE enabled \
                           AND (checked_at IS NULL OR checked_at <= now() - make_interval(secs => $1)) \
                         ORDER BY checked_at NULLS FIRST, id LIMIT $2",
                    )
                    .bind(EVERY_SECS as f64)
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
                        // The oldest check among the other servers, a day on, or a day from now for those just
                        // claimed, whichever comes first; nothing when the org has no server that is on.
                        let left: Option<OffsetDateTime> = sql::query_scalar(
                            "SELECT CASE WHEN count(*) = 0 THEN NULL \
                                    ELSE greatest(min(coalesce(checked_at, now())) + make_interval(secs => $1), \
                                                  now() + interval '1 minute') END \
                             FROM mcp_servers WHERE enabled AND NOT (id = ANY($2))",
                        )
                        .bind(EVERY_SECS as f64)
                        .bind(&due)
                        .fetch_one(&mut *c)
                        .await?;
                        // The servers just claimed are due a day from now.
                        let claimed = (!due.is_empty())
                            .then(|| OffsetDateTime::now_utc() + time::Duration::seconds(EVERY_SECS));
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
