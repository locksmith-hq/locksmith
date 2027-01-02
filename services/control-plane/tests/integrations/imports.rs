//! Imports, and removing a sync with its keys.

use super::*;

#[tokio::test]
async fn removing_a_sync_with_its_keys_deletes_them_first_and_keeps_the_sync_when_that_fails() {
    let s = setup("int-sync-removal").await;
    let conn = make_connection(&s).await;
    let sync = make_sync(&s, conn).await;
    let mut c = s.w.pg.admin().await;
    sql::query("UPDATE integration_syncs SET managed = '[\"DATABASE_URL\"]' WHERE id = $1")
        .bind(sync)
        .execute(&mut c)
        .await
        .unwrap();
    // While a removal runs, the gateway is given nothing to write and deletes every key the sync wrote, even when the
    // sync itself keeps removed keys.
    let removal = spec_while_running(&s, sync, true).await;
    assert_eq!(removal["entries"], json!([]));
    assert_eq!(removal["options"]["deletion"], "delete-managed");
    assert_eq!(removal["managed"], json!(["DATABASE_URL"]));
    let ordinary = spec_while_running(&s, sync, false).await;
    assert_eq!(ordinary["entries"].as_array().unwrap().len(), 1);
    assert_eq!(ordinary["options"]["deletion"], "keep");

    // An ordinary run clears a removal that never finished, so it cannot empty the other system.
    sql::query(
        "UPDATE integration_syncs SET state = 'ok', removing = true, last_run_at = now() - interval '1 hour' WHERE id = $1",
    )
    .bind(sync)
    .execute(&mut c)
    .await
    .unwrap();
    *s.gw.next.lock().unwrap() = Some(Ok(RunReport::default()));
    s.w.anonymous()
        .dev(s.org)
        .post(&format!("/v1/syncs/{sync}/run"), json!({}))
        .await
        .expect(StatusCode::OK);
    let removing: bool = sql::query_scalar("SELECT removing FROM integration_syncs WHERE id = $1")
        .bind(sync)
        .fetch_one(&mut c)
        .await
        .unwrap();
    assert!(!removing);

    // A key the other system would not delete: the sync stays, with the failure on it.
    *s.gw.next.lock().unwrap() = Some(Ok(RunReport {
        failed: vec![FailedKey {
            name: "DATABASE_URL".into(),
            reason: "auth".into(),
        }],
        ..RunReport::default()
    }));
    let refused =
        s.w.anonymous()
            .dev(s.org)
            .delete(&format!("/v1/syncs/{sync}?remove_keys=true"))
            .await
            .expect(StatusCode::CONFLICT)
            .body;
    assert!(
        refused["detail"]
            .as_str()
            .unwrap()
            .contains("some_keys_failed"),
        "{refused}"
    );
    let (state, removing): (String, bool) =
        sql::query_as("SELECT state, removing FROM integration_syncs WHERE id = $1")
            .bind(sync)
            .fetch_one(&mut c)
            .await
            .unwrap();
    assert_eq!((state.as_str(), removing), ("failed", false));

    // Every key deleted: then the sync goes, and the ledger has the run and the removal.
    *s.gw.next.lock().unwrap() = Some(Ok(RunReport {
        deleted: 1,
        ..RunReport::default()
    }));
    s.w.anonymous()
        .dev(s.org)
        .delete(&format!("/v1/syncs/{sync}?remove_keys=true"))
        .await
        .expect(StatusCode::NO_CONTENT);
    let left: i64 = sql::query_scalar("SELECT count(*) FROM integration_syncs WHERE id = $1")
        .bind(sync)
        .fetch_one(&mut c)
        .await
        .unwrap();
    assert_eq!(left, 0);
    let kinds: Vec<String> = s.w.ledger(s.org).await.into_iter().map(|e| e.0).collect();
    let ran = kinds
        .iter()
        .rposition(|k| k == "integration.sync_ran")
        .unwrap();
    let gone = kinds
        .iter()
        .rposition(|k| k == "integration.sync_deleted")
        .unwrap();
    assert!(ran < gone, "{kinds:?}");
    // A failed removal tells nobody: the person removing the sync saw it.
    assert!(
        !kinds.iter().any(|k| k == "integration.sync_failing"),
        "{kinds:?}"
    );
}

/// The spec the gateway reads while `sync` runs, as an ordinary run or a removal.
async fn spec_while_running(s: &Setup, sync: Uuid, removing: bool) -> Value {
    let mut c = s.w.pg.admin().await;
    sql::query(
        "UPDATE integration_syncs SET state = 'running', last_run_at = now(), removing = $2 WHERE id = $1",
    )
    .bind(sync)
    .bind(removing)
    .execute(&mut c)
    .await
    .unwrap();
    s.w.anonymous()
        .header("authorization", &format!("Bearer {TOKEN}"))
        .header("x-locksmith-org", &s.org.to_string())
        .get(&format!("/internal/v1/syncs/{sync}/spec"))
        .await
        .expect(StatusCode::OK)
        .body
}

#[tokio::test]
async fn an_import_runs_in_the_gateway_and_leaves_the_sync_as_it_was() {
    let s = setup("int-import").await;
    let conn = make_connection(&s).await;
    let sync = make_sync(&s, conn).await;
    *s.gw.next.lock().unwrap() = Some(Ok(RunReport {
        created: 2,
        unchanged: 1,
        skipped: 3,
        ..RunReport::default()
    }));
    let r =
        s.w.anonymous()
            .dev(s.org)
            .post(
                &format!("/v1/syncs/{sync}/import"),
                json!({ "overwrite": true }),
            )
            .await
            .expect(StatusCode::OK)
            .body;
    assert_eq!(
        (&r["created"], &r["unchanged"], &r["skipped"], &r["error"]),
        (&json!(2), &json!(1), &json!(3), &Value::Null)
    );
    assert_eq!(s.gw.asked.lock().unwrap().as_slice(), [(s.org, sync)]);
    // The sync's own state and last run are as before; the import is in the ledger.
    let mut c = s.w.pg.admin().await;
    let (state, ran, importing): (String, Option<time::OffsetDateTime>, Option<String>) =
        sql::query_as("SELECT state, last_run_at, importing FROM integration_syncs WHERE id = $1")
            .bind(sync)
            .fetch_one(&mut c)
            .await
            .unwrap();
    assert_eq!((state.as_str(), ran, importing), ("pending", None, None));
    let ledger = s.w.ledger(s.org).await;
    let imported = ledger
        .iter()
        .rfind(|e| e.0 == "integration.sync_imported")
        .unwrap();
    assert!(imported.3.contains("\"created\""), "{}", imported.3);

    // A member who does not manage the project cannot import.
    let mia = s.w.person("mia").await;
    s.w.plant(s.org, mia.id, "member").await;
    s.w.as_("mia")
        .org(s.org)
        .post(&format!("/v1/syncs/{sync}/import"), json!({}))
        .await
        .expect(StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn the_gateway_stores_imported_values_only_while_an_import_runs_and_all_or_nothing() {
    let s = setup("int-import-store").await;
    let conn = make_connection(&s).await;
    let sync = make_sync(&s, conn).await;
    let mut c = s.w.pg.admin().await;
    let key = environment_seal_key(&s, &mut c).await;
    let uri = format!("/internal/v1/syncs/{sync}/imported");
    let value = |name: &str, secret: Uuid, version: u32, key: Uuid| {
        json!({
            "name": name,
            "secret_id": secret,
            "version": version,
            "key_id": key,
            "ciphertext": blob(1, Uuid::from_u128(0xd0d0), 72),
            "wrapped_dek": blob(4, key, 1188),
        })
    };
    let put = |org: Uuid, entries: Vec<Value>| {
        s.w.anonymous()
            .header("authorization", &format!("Bearer {TOKEN}"))
            .header("x-locksmith-org", &org.to_string())
            .put(&uri, json!({ "entries": entries }))
    };
    let fresh = Uuid::now_v7();
    // Not importing: nothing to store into.
    put(s.org, vec![value("NEW_KEY", fresh, 1, key)])
        .await
        .expect(StatusCode::NOT_FOUND);

    let importing = async |mode: &str| {
        let mut c = s.w.pg.admin().await;
        sql::query(
            "UPDATE integration_syncs SET state = 'running', last_run_at = now(), importing = $2 WHERE id = $1",
        )
        .bind(sync)
        .bind(mode)
        .execute(&mut c)
        .await
        .unwrap();
    };
    let versions = async |secret: Uuid| -> i64 {
        let mut c = s.w.pg.admin().await;
        sql::query_scalar("SELECT count(*) FROM secret_versions WHERE secret_id = $1")
            .bind(secret)
            .fetch_one(&mut c)
            .await
            .unwrap()
    };
    importing("skip").await;
    // Keeping ours: a key the environment has refuses the whole set, the new one included.
    put(
        s.org,
        vec![
            value("NEW_KEY", fresh, 1, key),
            value("DATABASE_URL", s.value_secret, 2, key),
        ],
    )
    .await
    .expect(StatusCode::CONFLICT);
    assert_eq!(versions(fresh).await, 0);
    // A key that is not the environment's, the connection's own sign-in secret, another org: refused.
    put(s.org, vec![value("NEW_KEY", fresh, 1, Uuid::now_v7())])
        .await
        .expect(StatusCode::CONFLICT);
    importing("overwrite").await;
    put(s.org, vec![value("RENDER_API_KEY", s.token_secret, 2, key)])
        .await
        .expect(StatusCode::CONFLICT);
    put(s.other, vec![value("NEW_KEY", fresh, 1, key)])
        .await
        .expect(StatusCode::NOT_FOUND);
    // A version that is not the next one.
    put(s.org, vec![value("DATABASE_URL", s.value_secret, 5, key)])
        .await
        .expect(StatusCode::CONFLICT);

    // A dynamic secret has no stored value to replace.
    let dynamic: Uuid = sql::query_scalar(
        "INSERT INTO secrets (org_id, project_id, environment_id, name, kind) \
         VALUES ($1, $2, $3, 'DYNAMIC_DB', 'dynamic') RETURNING id",
    )
    .bind(s.org)
    .bind(s.project)
    .bind(s.env)
    .fetch_one(&mut c)
    .await
    .unwrap();
    put(s.org, vec![value("DYNAMIC_DB", dynamic, 1, key)])
        .await
        .expect(StatusCode::CONFLICT);

    // Replacing ours and adding a new key, at once.
    put(
        s.org,
        vec![
            value("NEW_KEY", fresh, 1, key),
            value("DATABASE_URL", s.value_secret, 2, key),
            // The provider's name, odd as it is: it must not stop the others.
            value("ODD_KEY\u{200b}", Uuid::now_v7(), 1, key),
        ],
    )
    .await
    .expect(StatusCode::NO_CONTENT);
    assert_eq!(
        (versions(fresh).await, versions(s.value_secret).await),
        (1, 2)
    );
    let (name, env, key_id): (String, Uuid, String) = sql::query_as(
        "SELECT s.name, s.environment_id, v.key_id FROM secrets s \
         JOIN secret_versions v ON v.secret_id = s.id WHERE s.id = $1",
    )
    .bind(fresh)
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert_eq!(
        (name.as_str(), env, key_id),
        ("NEW_KEY", s.env, format!("seal:{key}"))
    );
    let kinds: Vec<String> = s.w.ledger(s.org).await.into_iter().map(|e| e.0).collect();
    assert!(kinds.contains(&"secret.created".to_owned()), "{kinds:?}");
    assert_eq!(
        kinds
            .iter()
            .filter(|k| *k == "secret.version_created")
            .count(),
        3,
        "{kinds:?}"
    );
}

#[tokio::test]
async fn nothing_is_imported_into_an_environment_whose_changes_need_approval() {
    let s = setup("int-import-held").await;
    let conn = make_connection(&s).await;
    let sync = make_sync(&s, conn).await;
    s.w.exec(
        "UPDATE environments SET require_approval = true \
         WHERE id = (SELECT environment_id FROM integration_syncs WHERE id = $1)",
        &[sync],
    )
    .await;
    s.w.anonymous()
        .dev(s.org)
        .post(
            &format!("/v1/syncs/{sync}/import"),
            json!({ "overwrite": true }),
        )
        .await
        .expect(StatusCode::CONFLICT);
    assert!(
        s.gw.asked.lock().unwrap().is_empty(),
        "the gateway is not asked"
    );
}

/// An import puts the sync back as it was, but never back to a run that had stopped. One that stops itself is not followed
/// by a run, which would write over the values the person wanted.
#[tokio::test(flavor = "multi_thread")]
async fn an_import_never_leaves_a_sync_running() {
    let s = setup("int-import-lost").await;
    let auto = s.auto();
    let conn = make_connection(&s).await;
    let sync = make_sync(&s, conn).await;
    let mut c = s.w.pg.admin().await;
    sql::query(
        "UPDATE integration_syncs SET state = 'running', stale = false, \
             last_run_at = now() - interval '1 hour' WHERE id = $1",
    )
    .bind(sync)
    .execute(&mut c)
    .await
    .unwrap();
    let path = format!("/v1/syncs/{sync}/import");
    s.answer(worked());
    s.w.anonymous()
        .dev(s.org)
        .post(&path, json!({}))
        .await
        .expect(StatusCode::OK);
    let kept: (String, bool) = sql::query_as(
        "SELECT state, retry_at IS NULL AND importing IS NULL FROM integration_syncs WHERE id = $1",
    )
    .bind(sync)
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert_eq!(kept, ("failed".to_owned(), true));
    assert_eq!(read(&s, sync).await["last_error"], "interrupted");

    s.gw.hang.store(true, std::sync::atomic::Ordering::SeqCst);
    let import = s.w.anonymous().dev(s.org).post(&path, json!({}));
    let stopped = tokio::time::timeout(std::time::Duration::from_secs(2), import).await;
    assert!(stopped.is_err(), "the import hangs");
    s.gw.hang.store(false, std::sync::atomic::Ordering::SeqCst);
    time_passes(&s, sync).await;
    let before = s.runs();
    auto.run_pass().await;
    assert_eq!(s.runs(), before);
    let y = read(&s, sync).await;
    assert_eq!(
        (&y["state"], &y["last_error"]),
        (&json!("failed"), &json!("import_interrupted"))
    );
}
