//! Syncs that run by themselves (secrets-provider integrations).
//!
//! A sync with `auto_sync` runs [AUTO_DELAY_SECS] after it went stale (a value of its environment changed, a secret
//! was renamed or deleted, or the sync or its connection changed), so a burst of edits makes one run. A run that
//! failed for a reason that may pass is tried again later ([`crate::api::integrations::retry_after_secs`]), up to
//! [`crate::api::integrations::MAX_AUTO_ATTEMPTS`] runs in a row; after that the sync waits for a change or a person.
//!
//! The job lives in the database, like email delivery: `integration_sync_jobs` (migration 0070) lists the orgs that
//! may have work and when, and the job claims one org at a time with `FOR UPDATE SKIP LOCKED`, so two API processes
//! never start the same run. Runs go through the same gateway call and the same recording as a person's
//! `POST /v1/syncs/{id}/run`, and each appends one `integration.sync_ran` event by the `control_plane` service.

pub use crate::api::integrations::MAX_AUTO_ATTEMPTS;
use std::sync::Arc;
use std::time::Duration;

use ls_audit::{Actor, Code};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::api::integrations::{RUN_WINDOW_SECS, begin_run, facts_of, finish_run};
use crate::audit::IntegrationFacts;
use crate::db::sql;
use crate::db::{Database, OrgDeleted};
use crate::problem::ApiError;
use crate::sync_run::SyncRunner;

/// Seconds a sync waits after it went stale before it runs by itself. The API's `next_run_at` uses the same number.
pub const AUTO_DELAY_SECS: f64 = 10.0;
/// How often the job looks for due work.
pub const TICK: Duration = Duration::from_secs(5);
/// Syncs started per org and claim, so one busy org does not hold the others back. No more than [`PARALLEL`]:
/// every claimed sync starts its gateway call at once, so each ends (the gateway gives up after 60 s) well inside
/// the run window, and a person's Run now never starts a second run beside it.
const BATCH: i64 = PARALLEL as i64;
/// Orgs claimed per pass.
const ORGS_PER_PASS: usize = 50;
/// Runs in flight at once in this process.
const PARALLEL: usize = 4;

/// Who the ledger says ran an automatic run.
pub(crate) const ACTOR: Actor = Actor::Service(Code::new("control_plane"));

/// What a pass did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Pass {
    pub orgs: u32,
    pub ok: u32,
    pub failed: u32,
}

/// The automatic runner: the database and the gateway client.
#[derive(Clone)]
pub struct AutoSync {
    db: Database,
    runner: Arc<dyn SyncRunner>,
}

impl AutoSync {
    pub fn new(db: Database, runner: Arc<dyn SyncRunner>) -> Self {
        Self { db, runner }
    }

    /// Runs every sync that is due now, org by org. Never fails: a failure is logged by name only and the org is
    /// looked at again on a later pass.
    pub async fn run_pass(&self) -> Pass {
        self.run(ORGS_PER_PASS, None).await
    }

    /// Runs one org's syncs that are due now, no more than one claim's worth. Never fails, as [`Self::run_pass`].
    pub async fn run_org(&self, org_id: Uuid) -> Pass {
        self.run(1, Some(org_id)).await
    }

    async fn run(&self, orgs: usize, only: Option<Uuid>) -> Pass {
        let mut pass = Pass::default();
        for _ in 0..orgs {
            let claimed = match self.claim(only).await {
                Ok(Some(c)) => c,
                Ok(None) => break,
                Err(e) => {
                    tracing::warn!(
                        error.type = e.error_type(),
                        error.source = e.source_line(),
                        "sync.auto: could not claim due syncs; trying again next tick"
                    );
                    break;
                }
            };
            pass.orgs += 1;
            let (org_id, syncs) = claimed;
            let mut runs = tokio::task::JoinSet::new();
            let mut queue = syncs.into_iter();
            loop {
                while runs.len() < PARALLEL {
                    let Some((sync_id, facts)) = queue.next() else {
                        break;
                    };
                    let (db, runner) = (self.db.clone(), self.runner.clone());
                    runs.spawn(async move {
                        let outcome = runner.run(org_id, sync_id).await;
                        finish_run(&db, org_id, sync_id, ACTOR, facts, outcome).await
                    });
                }
                match runs.join_next().await {
                    None => break,
                    Some(Ok(Ok(sync))) if sync.state == "ok" => pass.ok += 1,
                    Some(Ok(Ok(_))) => pass.failed += 1,
                    Some(done) => {
                        // The run stays `running` until its lease (the run window) passes; then the job
                        // starts it again.
                        // A join error is a panic, which the panic hook logged with its source line.
                        let error = done.as_ref().ok().and_then(|r| r.as_ref().err());
                        tracing::warn!(
                            org_id = %org_id,
                            error.type = error.map_or("panic", ApiError::error_type),
                            error.source = error.map(ApiError::source_line),
                            "sync.auto: could not record a run"
                        );
                        pass.failed += 1;
                    }
                }
            }
        }
        if pass != Pass::default() {
            tracing::info!(
                orgs = pass.orgs,
                ok = pass.ok,
                failed = pass.failed,
                "sync.auto"
            );
        }
        pass
    }

    /// Claims the next org with due syncs (`only`: that one, when it has some): marks those syncs running and moves the org's time to its next due sync.
    async fn claim(
        &self,
        only: Option<Uuid>,
    ) -> Result<Option<(Uuid, Vec<(Uuid, IntegrationFacts)>)>, ApiError> {
        self.db
            .without_org(move |c| {
                Box::pin(async move {
                    let org: Option<Uuid> = sql::query_scalar(
                        "SELECT org_id FROM integration_sync_jobs WHERE due_at <= now() \
                           AND ($1::uuid IS NULL OR org_id = $1) \
                         ORDER BY due_at, org_id LIMIT 1 FOR UPDATE SKIP LOCKED",
                    )
                    .bind(only)
                    .fetch_optional(&mut *c)
                    .await?;
                    let Some(org_id) = org else {
                        return Ok(None);
                    };
                    // Transaction-local, like Database::with_org: RLS now limits this transaction to org_id.
                    ls_audit::pg::bind_org(c, org_id).await?;
                    // As in Database::with_org, nothing acts in a deleted organization: no secret leaves it.
                    let deleted: bool = sql::query_scalar(
                        "SELECT EXISTS (SELECT 1 FROM orgs WHERE id = $1 AND deleted_at IS NOT NULL)",
                    )
                    .bind(org_id)
                    .fetch_one(&mut *c)
                    .await?;
                    if deleted {
                        sql::query("UPDATE integration_sync_jobs SET due_at = NULL WHERE org_id = $1")
                            .bind(org_id)
                            .execute(&mut *c)
                            .await?;
                        return Ok(Some((org_id, Vec::new())));
                    }
                    let due: Vec<Uuid> = sql::query_scalar(
                        "SELECT id FROM integration_syncs \
                         WHERE auto_sync \
                           AND ((stale AND stale_since <= now() - make_interval(secs => $1)) \
                                OR (NOT stale AND retry_at <= now())) \
                         ORDER BY coalesce(retry_at, stale_since), id LIMIT $2 FOR UPDATE SKIP LOCKED",
                    )
                    .bind(AUTO_DELAY_SECS)
                    .bind(BATCH)
                    .fetch_all(&mut *c)
                    .await?;
                    let mut started = Vec::with_capacity(due.len());
                    for sync_id in due {
                        // A run still in its window (a person's, or another process's) keeps it.
                        if begin_run(c, sync_id).await? {
                            // A lease: if this run is never recorded (a crash, a deploy, a failed write), the
                            // sync is due again once the run window has passed. finish_run replaces it.
                            sql::query(
                                "UPDATE integration_syncs SET retry_at = now() + make_interval(secs => $2) \
                                 WHERE id = $1",
                            )
                            .bind(sync_id)
                            .bind(RUN_WINDOW_SECS)
                            .execute(&mut *c)
                            .await?;
                            started.push((sync_id, facts_of(c, org_id, sync_id).await?));
                        }
                    }
                    // The org's next due time: the earliest wait among the syncs that still wait, or none.
                    let next: Option<OffsetDateTime> = sql::query_scalar(
                        "SELECT min(CASE WHEN stale THEN greatest(stale_since + make_interval(secs => $1), \
                                                                  now() + make_interval(secs => $2)) \
                                         ELSE retry_at END) \
                         FROM integration_syncs WHERE auto_sync AND (stale OR retry_at IS NOT NULL)",
                    )
                    .bind(AUTO_DELAY_SECS)
                    .bind(TICK.as_secs_f64())
                    .fetch_one(&mut *c)
                    .await?;
                    sql::query("UPDATE integration_sync_jobs SET due_at = $2 WHERE org_id = $1")
                        .bind(org_id)
                        .bind(next)
                        .execute(&mut *c)
                        .await?;
                    Ok(Some((org_id, started)))
                })
            })
            .await
    }

    /// When the org's next sync is due; `None` when none waits or the org is deleted.
    pub async fn next_due(&self, org_id: Uuid) -> Result<Option<OffsetDateTime>, sql::Error> {
        let due = self
            .db
            .with_org(org_id, move |c| {
                Box::pin(async move {
                    sql::query_scalar(
                        "SELECT min(CASE WHEN stale THEN stale_since + make_interval(secs => $1) \
                                         ELSE retry_at END) \
                         FROM integration_syncs WHERE auto_sync AND (stale OR retry_at IS NOT NULL)",
                    )
                    .bind(AUTO_DELAY_SECS)
                    .fetch_one(c)
                    .await
                })
            })
            .await;
        match due {
            Err(sql::Error::Configuration(e)) if e.is::<OrgDeleted>() => Ok(None),
            due => due,
        }
    }

    /// Runs a pass every [`TICK`] until the handle is aborted. Passes wait while migrations are pending.
    pub fn spawn(
        self,
        migrated: impl Fn() -> bool + Send + 'static,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(TICK);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                if migrated() {
                    self.run_pass().await;
                }
            }
        })
    }
}
