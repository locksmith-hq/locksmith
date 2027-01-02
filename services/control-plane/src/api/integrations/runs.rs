//! Runs of a sync: starting one, its outcome, and the next attempt.

use super::*;

/// How long the gateway may take to read a run's spec after the run started.
pub(crate) const RUN_WINDOW_SECS: f64 = 120.0;

/// The report kept on the sync: counts, and at most 200 names that failed with their codes.
fn stored_report(r: &RunReport) -> Value {
    serde_json::json!({
        "created": r.created,
        "updated": r.updated,
        "deleted": r.deleted,
        "unchanged": r.unchanged,
        "skipped": r.skipped,
        "failed": r.failed.iter().take(MAX_REPORT_NAMES).collect::<Vec<_>>(),
        "failed_count": r.failed.len(),
    })
}

#[utoipa::path(
    post,
    path = "/v1/syncs/{sync_id}/run",
    operation_id = "run_sync",
    tag = "integrations",
    summary = "Run a sync now: the gateway writes the environment's values to the other system (those who manage the project)",
    params(("sync_id" = Uuid, Path, description = "Sync id")),
    responses(
        (status = 200, description = "It ran; `state` and `last_report` say how it went", body = Sync),
        (status = 409, description = "It is already running"),
        (status = 503, description = "This server is not connected to a gateway"),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn run_sync(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(sync_id): ApiPath<Uuid>,
) -> Result<Json<Sync>, ApiError> {
    let Some(runner) = state.sync_runner().cloned() else {
        return Err(ApiError::new(
            Kind::Unavailable,
            "Running a sync needs the gateway, and this server is not connected to one.",
        ));
    };
    let org_id = org.org_id;
    let actor = org.actor();
    let access = state.access(org);
    // 1. Mark it running (a run that has not finished in the window may be started again).
    let facts = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let sync = read_sync(c, sync_id).await?;
                require_manager(c, &access, sync.project_id).await?;
                if !begin_run(c, sync_id).await? {
                    return Err(ApiError::conflict("this sync is already running"));
                }
                // The lease `begin_run` took: a build whose process sleeps between requests has to come back for it.
                if sync.auto_sync {
                    live::note_syncs_due(org_id);
                }
                Ok::<_, ApiError>(sync_facts(org_id, &sync))
            })
        })
        .await?;

    // 2. The gateway runs it (it reads the spec back from us), and 3. the result is recorded. Both run in their own
    // task, so a person who closes the page (or a timeout that drops this request) never leaves the sync marked
    // running with no result. The route has its own longer timeout ([`crate::app::SYNC_RUN_TIMEOUT`]).
    let db = state.db().clone();
    let sync = tokio::spawn(async move {
        let outcome = runner.run(org_id, sync_id).await;
        finish_run(&db, org_id, sync_id, actor, facts, outcome).await
    })
    .await
    .map_err(|_| ApiError::bare(Kind::Internal))??;
    Ok(Json(sync))
}

/// Marks a sync running unless a run started within the window still holds it. `false` when it is held.
/// An ordinary run clears `removing`, so only the removal that set it reads an empty spec.
///
/// `retry_at` is a lease: if the run is never recorded (a crash, a deploy, a failed write), a sync that runs by itself is
/// due again once the window has passed. [`finish_run`] replaces it. A removal gets none: a retry would write the keys back.
pub(crate) async fn begin_run(c: &mut PgConnection, sync_id: Uuid) -> Result<bool, sql::Error> {
    begin(c, sync_id, false).await
}

pub(super) async fn begin(
    c: &mut PgConnection,
    sync_id: Uuid,
    removing: bool,
) -> Result<bool, sql::Error> {
    let begun: Option<Uuid> = sql::query_scalar(
        "UPDATE integration_syncs SET state = 'running', stale = false, last_run_at = now(), \
             removing = $3, importing = NULL, import_by = NULL, \
             retry_at = CASE WHEN auto_sync AND NOT $3 THEN now() + make_interval(secs => $2) END \
         WHERE id = $1 AND (state <> 'running' OR last_run_at < now() - make_interval(secs => $2)) \
         RETURNING org_id",
    )
    .bind(sync_id)
    .bind(RUN_WINDOW_SECS)
    .bind(removing)
    .fetch_optional(&mut *c)
    .await?;
    if let Some(org_id) = begun {
        live::note(org_id, Topic::Syncs);
    }
    Ok(begun.is_some())
}

/// Failed runs in a row after which a sync stops trying by itself (it waits for a change or a person).
pub const MAX_AUTO_ATTEMPTS: i32 = 6;

/// Seconds before the next automatic try after `attempts` failed runs in a row: 30 s, then 1, 2, 4 and 8 minutes.
pub fn retry_after_secs(attempts: i32) -> f64 {
    30.0 * f64::from(1u32 << (attempts.clamp(1, 16) - 1))
}

/// Codes of failures that may pass by themselves, so an automatic retry may help.
pub(super) fn passing(code: &str) -> bool {
    matches!(
        code,
        "transient" | "rate_limited" | "gateway_unavailable" | "gateway_malformed"
    )
}

/// Whether a run's outcome is worth trying again by itself.
fn worth_retrying(outcome: &Result<RunReport, RunError>) -> bool {
    match outcome {
        Err(e) => passing(e.reason()),
        Ok(r) => match &r.error {
            Some(code) => passing(code),
            None => r.failed.iter().any(|f| passing(&f.reason)),
        },
    }
}

/// Records how a run went: its state, error code and report on the sync, the next automatic try when the failure may
/// pass, and one ledger event. Used by a person's run and by the automatic one.
pub(crate) async fn finish_run(
    db: &Database,
    org_id: Uuid,
    sync_id: Uuid,
    actor: Actor,
    facts: IntegrationFacts,
    outcome: Result<RunReport, RunError>,
) -> Result<Sync, ApiError> {
    db.with_org(org_id, move |c| {
        Box::pin(async move {
            let (state_code, error, report, managed): (&str, Option<String>, Option<String>, Option<String>) =
                match &outcome {
                    Ok(r) => (
                        if r.error.is_some() || !r.failed.is_empty() {
                            "failed"
                        } else {
                            "ok"
                        },
                        r.error
                            .clone()
                            .or_else(|| (!r.failed.is_empty()).then(|| "some_keys_failed".to_owned())),
                        Some(stored_report(r).to_string()),
                        r.error.is_none().then(|| serde_json::json!(r.managed).to_string()),
                    ),
                    Err(e) => {
                        tracing::warn!(reason = e.reason(), sync_id = %sync_id, "sync run failed");
                        ("failed", Some(e.reason().to_owned()), None, None)
                    }
                };
            let failed = state_code == "failed";
            let retry = failed && worth_retrying(&outcome);
            // `retry_at` is always set here, so the job hears of the sync again (its trigger watches the column).
            sql::query(
                "UPDATE integration_syncs SET state = $2, last_error = $3, \
                     last_report = coalesce($4::jsonb, last_report), managed = coalesce($5::jsonb, managed), \
                     attempts = CASE WHEN $6 THEN attempts + 1 ELSE 0 END, \
                     retry_at = CASE WHEN $7 AND auto_sync AND attempts + 1 < $8 \
                                     THEN now() + make_interval(secs => $9 * power(2, least(attempts, 15))) END \
                 WHERE id = $1",
            )
            .bind(sync_id)
            .bind(state_code)
            .bind(&error)
            .bind(&report)
            .bind(&managed)
            .bind(failed)
            .bind(retry)
            .bind(MAX_AUTO_ATTEMPTS)
            .bind(retry_after_secs(1))
            .execute(&mut *c)
            .await?;
            // A person's run leaves the next try to the automatic runs. After one of those, whoever ran it already knows.
            if retry && actor != crate::sync_auto::ACTOR {
                crate::live::note_syncs_due(org_id);
            }
            // The run signed in with the connection, or found it broken: that is its health too.
            let signed_in = matches!(&outcome, Ok(r) if r.error.is_none());
            let health = if signed_in { Some("ok") } else { error.as_deref() };
            if let Some(h) = health {
                record_health(c, facts.connection_id, h).await?;
            }
            let counts = match &outcome {
                Ok(r) => RunCounts {
                    created: r.created.into(),
                    updated: r.updated.into(),
                    deleted: r.deleted.into(),
                    failed: r.failed.len().try_into().unwrap_or(i64::MAX),
                },
                Err(_) => RunCounts::default(),
            };
            let failure = error.as_deref().map(static_code);
            // Where the run wrote: the connection's provider address, its own instance URL filled in.
            let host = match read_connection(c, facts.connection_id).await {
                Ok(conn) => target_host(&conn.provider, &conn.config),
                Err(_) => None,
            };
            audit::append(
                c,
                org_id,
                &audit::integration_sync_ran(actor, &facts, counts, failure, host.as_ref()),
            )
            .await?;
            alert_on_failure(c, org_id, sync_id, actor, &facts, failure, retry).await?;
            // And each secret whose value left Locksmith, by id and version (security review 2026-12-11, M2). Only
            // secrets of the sync's environment count: the gateway's word is checked, never taken.
            if let (Ok(r), Some((environment_id, _))) = (&outcome, facts.sync) {
                for w in synced_secrets(c, environment_id, &r.written).await? {
                    let change = if w.change == "created" {
                        ls_audit::Code::new("created")
                    } else {
                        ls_audit::Code::new("updated")
                    };
                    let event = audit::secret_synced(actor, &facts, w.secret_id, w.version, change, host.as_ref());
                    audit::append(c, org_id, &event).await?;
                }
            }
            read_sync(c, sync_id).await
        })
    })
    .await
}

/// Tells the workspace's owners and admins when a sync failed for good (the ledger's `integration.sync_failing`): a
/// failure that will not pass by itself, or an automatic sync whose retries ran out. Once until a run works again:
/// retries and later failed runs stay quiet. A failure that may pass on a sync that only runs when a person asks is
/// not told, nor a failed removal: the person who ran it sees it at once. Runs after the run's own update.
/// `may_pass`: whether the failure is one a later try may get past.
async fn alert_on_failure(
    c: &mut PgConnection,
    org_id: Uuid,
    sync_id: Uuid,
    actor: Actor,
    facts: &IntegrationFacts,
    failure: Option<ls_audit::Code>,
    may_pass: bool,
) -> Result<(), ApiError> {
    let (retry_pending, auto_sync, removing, alerted): (bool, bool, bool, bool) = sql::query_as(
        "SELECT retry_at IS NOT NULL, auto_sync, removing, failure_alerted FROM integration_syncs WHERE id = $1",
    )
    .bind(sync_id)
    .fetch_one(&mut *c)
    .await?;
    let for_good = !retry_pending && (!may_pass || auto_sync);
    let tell = match failure {
        Some(reason) if for_good && !removing && !alerted => Some(reason),
        _ => None,
    };
    let now_alerted = match failure {
        None => false,
        Some(_) => alerted || tell.is_some(),
    };
    if now_alerted != alerted {
        sql::query("UPDATE integration_syncs SET failure_alerted = $2 WHERE id = $1")
            .bind(sync_id)
            .bind(now_alerted)
            .execute(&mut *c)
            .await?;
    }
    if let Some(reason) = tell {
        audit::append(
            c,
            org_id,
            &audit::integration_sync_failing(actor, facts, reason),
        )
        .await?;
    }
    Ok(())
}

/// The secrets of `written` that are the environment's own (decoys never), once each, in the gateway's order.
async fn synced_secrets(
    c: &mut PgConnection,
    environment_id: Uuid,
    written: &[crate::sync_run::WrittenSecret],
) -> Result<Vec<crate::sync_run::WrittenSecret>, ApiError> {
    if written.is_empty() {
        return Ok(Vec::new());
    }
    let ids: Vec<Uuid> = written.iter().map(|w| w.secret_id).collect();
    let ours: Vec<Uuid> = sql::query_scalar(
        "SELECT id FROM secrets WHERE environment_id = $1 AND id = ANY($2) AND kind <> 'honey'",
    )
    .bind(environment_id)
    .bind(&ids)
    .fetch_all(&mut *c)
    .await?;
    let mut seen = std::collections::BTreeSet::new();
    Ok(written
        .iter()
        .filter(|w| ours.contains(&w.secret_id) && seen.insert(w.secret_id))
        .cloned()
        .collect())
}
