//! The retention purge: removes for good what was deleted, or overwritten, long enough ago.
//!
//! A deleted row is kept in `deleted_rows`, and the old row of an update a restore can undo in `changed_rows`. Both only
//! grow until this runs. It is off until an operator says how many days to keep
//! ([`crate::config::ENV_PURGE_DELETED_AFTER_DAYS`]), because what it removes cannot be brought back.
//!
//! A workspace keeps its history for that many days or, when its plan can restore a project, for as far back as that
//! goes, whichever is longer. The database functions it calls (migration 0151) refuse to remove anything kept in the last 30 days.
//!
//! It removes no live row, no audit event and no organization: a deleted organization's own rows are still in their
//! tables, marked, until [`crate::erasure`] removes them.

use std::time::Duration;

use ls_entitlements::{Feature, Limit};
use uuid::Uuid;

use crate::db::Database;
use crate::db::sql;
use crate::plans;
use crate::problem::{ApiError, db_error_type};

/// The fewest days an operator may set, and the fewest the database accepts.
pub const MIN_DAYS: u32 = 30;
/// The longest any plan can restore back, in days: what a plan that restores with no limit of its own keeps.
const LONGEST_RESTORE_DAYS: i64 = 365;
/// Rows removed in one transaction.
const BATCH: i32 = 5_000;

/// When a server that runs all the time purges.
#[derive(Debug, Clone, Copy)]
pub struct Schedule {
    /// The wait before the first pass: a start is busy enough.
    pub first: Duration,
    /// Time from one pass to the next.
    pub every: Duration,
    /// How often to look whether a pass that is due may run now.
    pub look: Duration,
}

impl Default for Schedule {
    fn default() -> Self {
        Self {
            first: Duration::from_secs(10 * 60),
            every: Duration::from_secs(24 * 60 * 60),
            look: Duration::from_secs(60),
        }
    }
}

/// Purges on `schedule`. A pass that is due waits until `may_run`: an on-demand database is reached only while requests
/// use it, so a daily pass that found it paused would otherwise be lost.
pub fn spawn(
    db: Database,
    keep_days: u32,
    schedule: Schedule,
    may_run: impl Fn() -> bool + Send + 'static,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut due = tokio::time::Instant::now() + schedule.first;
        loop {
            tokio::time::sleep_until(due).await;
            while !may_run() {
                tokio::time::sleep(schedule.look).await;
            }
            run_all(&db, keep_days).await;
            due = tokio::time::Instant::now() + schedule.every;
        }
    })
}

/// What one pass did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Pass {
    /// Rows removed for good.
    pub rows: u64,
    /// Workspaces that could not be purged; the next pass tries again.
    pub failed: usize,
}

/// Purges every workspace, deleted ones included, and the account rows that belong to none. One failure never stops the
/// rest.
pub async fn run_all(db: &Database, keep_days: u32) -> Pass {
    let mut pass = Pass::default();
    // The cursor table has a row per org and is listable with no org bound (migration 0020).
    let orgs: Result<Vec<Uuid>, sql::Error> = db
        .without_org(|c| {
            Box::pin(async move {
                sql::query_scalar("SELECT org_id FROM notification_cursors ORDER BY org_id")
                    .fetch_all(c)
                    .await
            })
        })
        .await;
    let orgs = orgs.unwrap_or_else(|e| {
        tracing::error!(error.type = %db_error_type(&e), "purge: could not list the orgs");
        pass.failed += 1;
        Vec::new()
    });
    for org in orgs.into_iter().map(Some).chain([None]) {
        loop {
            match purge_batch(db, org, keep_days).await {
                Ok(rows) => {
                    pass.rows += u64::from(rows.unsigned_abs());
                    if rows < BATCH {
                        break;
                    }
                }
                Err(e) => {
                    tracing::error!(
                        org_id = org.map(tracing::field::display),
                        error.type = e.error_type(),
                        error.source = e.source_line(),
                        "purge failed for one org"
                    );
                    pass.failed += 1;
                    break;
                }
            }
        }
    }
    tracing::info!(rows = pass.rows, failed = pass.failed, "purge");
    pass
}

/// Removes up to [`BATCH`] rows of `org` (`None`: of no workspace) in one transaction.
async fn purge_batch(db: &Database, org: Option<Uuid>, keep_days: u32) -> Result<i32, ApiError> {
    db.without_org(move |c| {
        Box::pin(async move {
            let mut days = i64::from(keep_days);
            let purge = match org {
                None => "SELECT purge_kept_account_rows($1, $2)",
                Some(org) => {
                    // Not Database::with_org, which refuses a deleted org: its history is purged too.
                    ls_audit::pg::bind_org(c, org).await?;
                    let plan = plans::read(c, org).await?;
                    if plan.has(Feature::PointInTimeRecovery) {
                        let restore = plan.limits.get(Limit::RestoreDays);
                        days = days.max(restore.unwrap_or(LONGEST_RESTORE_DAYS));
                    }
                    "SELECT purge_kept_rows($1, $2)"
                }
            };
            Ok(sql::query_scalar(purge)
                .bind(i32::try_from(days).unwrap_or(i32::MAX / 1000))
                .bind(BATCH)
                .fetch_one(c)
                .await?)
        })
    })
    .await
}
