//! Sync runs: when they start, are retried and end.

use super::*;

/// Moves a sync's waits into the past, as if time had passed.
pub(super) async fn time_passes(s: &Setup, sync: Uuid) {
    let mut c = s.w.pg.admin().await;
    sql::query(
        "UPDATE integration_syncs SET stale_since = stale_since - interval '1 hour', \
         retry_at = retry_at - interval '1 hour', last_run_at = last_run_at - interval '1 hour' WHERE id = $1",
    )
    .bind(sync)
    .execute(&mut c)
    .await
    .unwrap();
    sql::query("UPDATE integration_sync_jobs SET due_at = now() - interval '1 second' WHERE due_at IS NOT NULL")
        .execute(&mut c)
        .await
        .unwrap();
}

pub(super) async fn read(s: &Setup, sync: Uuid) -> Value {
    let list =
        s.w.anonymous()
            .dev(s.org)
            .get(&format!("/v1/projects/{}/syncs", s.project))
            .await
            .expect(StatusCode::OK)
            .body;
    // One sync per test.
    let items = list["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    let _ = sync;
    items[0].clone()
}

impl Setup {
    pub(super) fn auto(&self) -> AutoSync {
        let runner: Arc<dyn SyncRunner> = self.gw.clone();
        AutoSync::new(self.w.pg.app_db(PoolSettings::default()), runner)
    }

    pub(super) fn answer(&self, next: Result<RunReport, RunError>) {
        *self.gw.next.lock().unwrap() = Some(next);
    }

    pub(super) fn runs(&self) -> usize {
        self.gw.asked.lock().unwrap().len()
    }
}

pub(super) fn transient() -> Result<RunReport, RunError> {
    Ok(RunReport {
        error: Some("transient".into()),
        ..RunReport::default()
    })
}

pub(super) fn worked() -> Result<RunReport, RunError> {
    Ok(RunReport {
        created: 1,
        managed: vec!["DATABASE_URL".into()],
        ..RunReport::default()
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn a_change_runs_the_sync_by_itself_and_a_passing_failure_is_retried_with_a_growing_wait() {
    let s = setup("int-auto").await;
    let auto = s.auto();
    let conn = make_connection(&s).await;
    let sync = make_sync(&s, conn).await;

    // A new sync is stale and waits a short while before its first run, so a burst of edits makes one run.
    let fresh = read(&s, sync).await;
    assert_eq!(fresh["auto_sync"], true);
    assert!(fresh["next_run_at"].is_string());
    assert_eq!(auto.run_pass().await.orgs, 1);
    assert_eq!(s.runs(), 0, "nothing runs before the wait is over");

    // Once it is over, the job runs it through the gateway. The other system did not answer: it will try again.
    time_passes(&s, sync).await;
    s.answer(transient());
    let pass = auto.run_pass().await;
    assert_eq!((pass.ok, pass.failed), (0, 1));
    assert_eq!(s.gw.asked.lock().unwrap().as_slice(), [(s.org, sync)]);
    let y = read(&s, sync).await;
    assert_eq!(y["state"], "failed");
    assert_eq!(y["last_error"], "transient");
    assert_eq!(y["stale"], false);
    assert_eq!(y["attempts"], 1);
    let next = time::OffsetDateTime::parse(
        y["next_run_at"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    let wait = next - time::OffsetDateTime::now_utc();
    assert!(
        wait > time::Duration::seconds(20) && wait <= time::Duration::seconds(31),
        "first retry in about 30 s, not {wait}"
    );

    // Not before its time.
    auto.run_pass().await;
    assert_eq!(s.runs(), 1);

    // Then it works, and the count starts over.
    time_passes(&s, sync).await;
    s.answer(worked());
    assert_eq!(auto.run_pass().await.ok, 1);
    let y = read(&s, sync).await;
    assert_eq!(y["state"], "ok");
    assert_eq!(y["attempts"], 0);
    assert!(y["next_run_at"].is_null());
    assert_eq!(y["managed"], 1);

    // Up to date: nothing more runs.
    time_passes(&s, sync).await;
    auto.run_pass().await;
    assert_eq!(s.runs(), 2);

    // A new value of the environment makes it run again by itself.
    let mut c = s.w.pg.admin().await;
    sql::query(
        "INSERT INTO secret_versions (org_id, secret_id, version, ciphertext, wrapped_dek, key_id) \
         VALUES ($1, $2, 2, $3, $4, 'gateway:v1')",
    )
    .bind(s.org)
    .bind(s.value_secret)
    .bind(vec![2u8; 60])
    .bind(vec![9u8; 80])
    .execute(&mut c)
    .await
    .unwrap();
    let y = read(&s, sync).await;
    assert_eq!(y["stale"], true);
    assert!(y["next_run_at"].is_string());

    // A refused sign-in will not pass by itself: no retry, the sync waits for a fix.
    time_passes(&s, sync).await;
    s.answer(Ok(RunReport {
        error: Some("auth".into()),
        ..RunReport::default()
    }));
    auto.run_pass().await;
    assert_eq!(s.runs(), 3);
    let y = read(&s, sync).await;
    assert_eq!(y["last_error"], "auth");
    assert_eq!(y["attempts"], 1);
    assert!(y["next_run_at"].is_null());
    time_passes(&s, sync).await;
    auto.run_pass().await;
    assert_eq!(s.runs(), 3);

    // Retries stop after the last allowed attempt.
    sql::query(
        "UPDATE integration_syncs SET attempts = $2, retry_at = now() - interval '1 second' WHERE id = $1",
    )
    .bind(sync)
    .bind(MAX_AUTO_ATTEMPTS - 1)
    .execute(&mut c)
    .await
    .unwrap();
    time_passes(&s, sync).await;
    s.answer(Err(RunError::Unavailable));
    auto.run_pass().await;
    assert_eq!(s.runs(), 4);
    let y = read(&s, sync).await;
    assert_eq!(y["last_error"], "gateway_unavailable");
    assert_eq!(y["attempts"], MAX_AUTO_ATTEMPTS);
    assert!(y["next_run_at"].is_null(), "it stops retrying");
    time_passes(&s, sync).await;
    auto.run_pass().await;
    assert_eq!(s.runs(), 4);

    // The automatic runs are in the ledger as the control plane's, with no key name.
    let ledger = s.w.ledger(s.org).await;
    let ran: Vec<_> = ledger
        .iter()
        .filter(|e| e.0 == "integration.sync_ran")
        .collect();
    assert_eq!(ran.len(), 4);
    assert!(
        ran.iter().all(|e| e.1 == "service:control_plane"),
        "{ran:?}"
    );
    assert!(ledger.iter().all(|e| !e.3.contains("DATABASE_URL")));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sync_with_auto_sync_off_waits_for_a_person_and_a_running_sync_is_not_started_twice() {
    let s = setup("int-auto-off").await;
    let auto = s.auto();
    let conn = make_connection(&s).await;
    let sync = make_sync(&s, conn).await;
    let off =
        s.w.anonymous()
            .dev(s.org)
            .patch(&format!("/v1/syncs/{sync}"), json!({ "auto_sync": false }))
            .await
            .expect(StatusCode::OK)
            .body;
    assert_eq!(off["stale"], true);
    assert!(off["next_run_at"].is_null());
    time_passes(&s, sync).await;
    auto.run_pass().await;
    assert_eq!(s.runs(), 0);

    // Back on; a run in progress (a person's) keeps it, and the job leaves it alone.
    s.w.anonymous()
        .dev(s.org)
        .patch(&format!("/v1/syncs/{sync}"), json!({ "auto_sync": true }))
        .await
        .expect(StatusCode::OK);
    let mut c = s.w.pg.admin().await;
    sql::query("UPDATE integration_syncs SET state = 'running', last_run_at = now() WHERE id = $1")
        .bind(sync)
        .execute(&mut c)
        .await
        .unwrap();
    sql::query("UPDATE integration_syncs SET stale = true WHERE id = $1")
        .bind(sync)
        .execute(&mut c)
        .await
        .unwrap();
    time_passes(&s, sync).await;
    // The person's run started just now: still in its window.
    sql::query("UPDATE integration_syncs SET last_run_at = now() WHERE id = $1")
        .bind(sync)
        .execute(&mut c)
        .await
        .unwrap();
    auto.run_pass().await;
    assert_eq!(s.runs(), 0);

    // Another org's job never runs this org's syncs, and the job row shows no names or settings.
    let other_ran =
        s.gw.asked
            .lock()
            .unwrap()
            .iter()
            .any(|(o, _)| *o == s.other);
    assert!(!other_ran);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_deleted_organization_sends_nothing_and_a_run_that_never_finished_is_started_again() {
    let s = setup("int-auto-lease").await;
    let auto = s.auto();
    let conn = make_connection(&s).await;
    let sync = make_sync(&s, conn).await;

    // The process stops in the middle of an automatic run: nothing records it.
    s.gw.hang.store(true, std::sync::atomic::Ordering::SeqCst);
    time_passes(&s, sync).await;
    let stopped = tokio::time::timeout(std::time::Duration::from_secs(2), auto.run_pass()).await;
    assert!(stopped.is_err(), "the run hangs");
    s.gw.hang.store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(s.runs(), 1);
    let y = read(&s, sync).await;
    assert_eq!(y["state"], "running");

    // Within its run window, the job leaves it alone.
    auto.run_pass().await;
    assert_eq!(s.runs(), 1);

    // Once the window has passed, the change is sent after all.
    time_passes(&s, sync).await;
    s.answer(worked());
    assert_eq!(auto.run_pass().await.ok, 1);
    assert_eq!(s.runs(), 2);
    assert_eq!(read(&s, sync).await["state"], "ok");

    // A secret changes, then the organization is deleted before the sync is due: nothing is sent.
    let mut c = s.w.pg.admin().await;
    sql::query(
        "INSERT INTO secret_versions (org_id, secret_id, version, ciphertext, wrapped_dek, key_id) \
         VALUES ($1, $2, 2, $3, $4, 'gateway:v1')",
    )
    .bind(s.org)
    .bind(s.value_secret)
    .bind(vec![2u8; 60])
    .bind(vec![9u8; 80])
    .execute(&mut c)
    .await
    .unwrap();
    sql::query("UPDATE orgs SET deleted_at = now() WHERE id = $1")
        .bind(s.org)
        .execute(&mut c)
        .await
        .unwrap();
    time_passes(&s, sync).await;
    auto.run_pass().await;
    assert_eq!(s.runs(), 2, "no run in a deleted organization");
    let due: Option<time::OffsetDateTime> =
        sql::query_scalar("SELECT due_at FROM integration_sync_jobs WHERE org_id = $1")
            .bind(s.org)
            .fetch_one(&mut c)
            .await
            .unwrap();
    assert!(due.is_none(), "its job stops asking");
}

#[tokio::test]
async fn a_sync_that_fails_for_good_is_told_once_until_a_run_works_again() {
    let s = setup("int-sync-failing").await;
    let conn = make_connection(&s).await;
    let sync = make_sync(&s, conn).await;
    let run = async |next: Result<RunReport, RunError>| {
        s.answer(next);
        s.w.anonymous()
            .dev(s.org)
            .post(&format!("/v1/syncs/{sync}/run"), json!({}))
            .await
            .expect(StatusCode::OK)
            .body
    };
    let failing = async || -> Vec<String> {
        s.w.ledger(s.org)
            .await
            .into_iter()
            .filter(|e| e.0 == "integration.sync_failing")
            .map(|e| e.3)
            .collect()
    };
    let refused = || {
        Ok(RunReport {
            error: Some("auth".into()),
            ..RunReport::default()
        })
    };

    // A failure that may pass is retried by itself: nobody is told yet.
    let y = run(transient()).await;
    assert!(y["next_run_at"].is_string());
    assert!(failing().await.is_empty());

    // A refused sign-in will not pass by itself: the ledger says so once, with the sync's ids and why.
    run(refused()).await;
    let told = failing().await;
    assert_eq!(told.len(), 1);
    let attrs: Value = serde_json::from_str(&told[0]).unwrap();
    assert_eq!(attrs["reason"]["code"], "auth");
    assert_eq!(attrs["sync_id"]["id"], sync.to_string());
    assert_eq!(attrs["connection_id"]["id"], conn.to_string());
    assert_eq!(attrs["project_id"]["id"], s.project.to_string());

    // Failing again, the same way or another, tells nobody again.
    run(refused()).await;
    run(Err(RunError::Unavailable)).await;
    assert_eq!(failing().await.len(), 1);

    // Once a run works, the next failure for good is told again.
    run(worked()).await;
    run(refused()).await;
    assert_eq!(failing().await.len(), 2);

    // Retries running out: every try but the last is quiet, the last is told once.
    run(worked()).await;
    for _ in 0..MAX_AUTO_ATTEMPTS - 1 {
        let y = run(transient()).await;
        assert!(y["next_run_at"].is_string(), "{y}");
    }
    assert_eq!(failing().await.len(), 2);
    let y = run(transient()).await;
    assert!(y["next_run_at"].is_null(), "{y}");
    assert_eq!(failing().await.len(), 3);

    // A sync that runs only when a person asks: a failure that may pass is theirs to see, one that will not is told.
    run(worked()).await;
    s.w.anonymous()
        .dev(s.org)
        .patch(&format!("/v1/syncs/{sync}"), json!({ "auto_sync": false }))
        .await
        .expect(StatusCode::OK);
    run(transient()).await;
    run(Err(RunError::Unavailable)).await;
    assert_eq!(failing().await.len(), 3);
    run(refused()).await;
    assert_eq!(failing().await.len(), 4);
}

/// A build whose process sleeps between requests has a queue call this, and again after the wait it answers.
#[tokio::test(flavor = "multi_thread")]
async fn a_queued_job_runs_the_due_sync_and_says_when_to_come_back() {
    use ls_control_plane::work::{Job, run};
    let s = setup("int-job").await;
    let conn = make_connection(&s).await;
    let sync = make_sync(&s, conn).await;

    // Too early: it says how long is left.
    let wait = run(&s.state, s.org, Job::Syncs).await.unwrap().unwrap();
    assert!((5..=10).contains(&wait.as_secs()), "{wait:?}");
    assert_eq!(s.runs(), 0);

    time_passes(&s, sync).await;
    assert_eq!(run(&s.state, s.other, Job::Syncs).await, Ok(None));
    assert_eq!(s.runs(), 0, "each workspace has its own job");
    s.answer(transient());
    let wait = run(&s.state, s.org, Job::Syncs).await.unwrap().unwrap();
    assert!((20..=31).contains(&wait.as_secs()), "{wait:?}");
    assert_eq!(s.runs(), 1);

    time_passes(&s, sync).await;
    s.answer(worked());
    assert_eq!(run(&s.state, s.org, Job::Syncs).await, Ok(None));
    assert_eq!(s.runs(), 2);
}

/// The next try of a person's failed run belongs to the automatic runs, so they must hear of it.
#[tokio::test(flavor = "multi_thread")]
async fn a_persons_failed_run_asks_for_its_next_try() {
    let s = setup("int-retry").await;
    let conn = make_connection(&s).await;
    let sync = make_sync(&s, conn).await;
    let mut changes = s.changes.subscribe();
    // Every run asks once when it starts (its lease, should it never finish); a failed one asks again for its next try.
    for (answer, asks) in [(worked(), 1), (transient(), 2)] {
        s.answer(answer);
        s.w.anonymous()
            .dev(s.org)
            .post(&format!("/v1/syncs/{sync}/run"), json!({}))
            .await
            .expect(StatusCode::OK);
        let mut asked = 0;
        while let Ok(change) = changes.try_recv() {
            asked += i32::from(change.syncs);
        }
        assert_eq!(asked, asks);
    }
}

/// The process stops in the middle of a run a person started: the sync says so, and the change is sent after all.
#[tokio::test(flavor = "multi_thread")]
async fn a_persons_run_that_never_finished_reads_as_failed_and_is_started_again() {
    let s = setup("int-run-lost").await;
    let auto = s.auto();
    let conn = make_connection(&s).await;
    let sync = make_sync(&s, conn).await;
    s.gw.hang.store(true, std::sync::atomic::Ordering::SeqCst);
    let path = format!("/v1/syncs/{sync}/run");
    let run = s.w.anonymous().dev(s.org).post(&path, json!({}));
    let stopped = tokio::time::timeout(std::time::Duration::from_secs(2), run).await;
    assert!(stopped.is_err(), "the run hangs");
    s.gw.hang.store(false, std::sync::atomic::Ordering::SeqCst);
    let y = read(&s, sync).await;
    assert_eq!(
        (&y["state"], &y["stale"]),
        (&json!("running"), &json!(false))
    );
    auto.run_pass().await;
    assert_eq!(s.runs(), 1, "within its window the run is left alone");

    time_passes(&s, sync).await;
    let y = read(&s, sync).await;
    assert_eq!(
        (&y["state"], &y["last_error"]),
        (&json!("failed"), &json!("interrupted"))
    );
    s.answer(worked());
    assert_eq!(auto.run_pass().await.ok, 1);
    let y = read(&s, sync).await;
    assert_eq!(
        (&y["state"], &y["last_error"]),
        (&json!("ok"), &Value::Null)
    );
    assert!(y["next_run_at"].is_null());

    // One that does not run by itself also says it failed, and waits for a person.
    let mut c = s.w.pg.admin().await;
    sql::query(
        "UPDATE integration_syncs SET auto_sync = false, state = 'running', \
             last_run_at = now() - interval '1 hour' WHERE id = $1",
    )
    .bind(sync)
    .execute(&mut c)
    .await
    .unwrap();
    assert_eq!(read(&s, sync).await["state"], "failed");
    auto.run_pass().await;
    assert_eq!(s.runs(), 2);
}

/// A removal that never finished is not tried again by itself: an ordinary run would write the keys back.
#[tokio::test(flavor = "multi_thread")]
async fn a_removal_that_never_finished_waits_for_a_person() {
    let s = setup("int-removal-lost").await;
    let auto = s.auto();
    let conn = make_connection(&s).await;
    let sync = make_sync(&s, conn).await;
    s.gw.hang.store(true, std::sync::atomic::Ordering::SeqCst);
    let path = format!("/v1/syncs/{sync}?remove_keys=true");
    let removal = s.w.anonymous().dev(s.org).delete(&path);
    let stopped = tokio::time::timeout(std::time::Duration::from_secs(2), removal).await;
    assert!(stopped.is_err(), "the removal hangs");
    s.gw.hang.store(false, std::sync::atomic::Ordering::SeqCst);
    time_passes(&s, sync).await;
    auto.run_pass().await;
    assert_eq!(s.runs(), 1);
    let y = read(&s, sync).await;
    assert_eq!(
        (&y["state"], &y["last_error"]),
        (&json!("failed"), &json!("removal_interrupted"))
    );
}
