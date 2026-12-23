//! The retention purge: old kept rows go for good, everything else stays.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use axum::http::StatusCode;
use common::people::World;
use ls_control_plane::db::{PoolSettings, sql};
use ls_control_plane::purge::{Pass, Schedule, run_all, spawn};
use serde_json::json;
use uuid::Uuid;

/// `(id, table, age in days)` of kept rows, planted as the triggers would have left them.
async fn kept(pg: &common::Pg, org: Option<Uuid>, user: Option<Uuid>, ages: &[i32]) {
    let mut c = pg.admin().await;
    sql::query(
        "INSERT INTO deleted_rows (org_id, user_id, table_name, row, deleted_at) \
         SELECT $1, $2, 'secrets', '{}', now() - make_interval(days => d) FROM unnest($3) d",
    )
    .bind(org)
    .bind(user)
    .bind(ages)
    .execute(&mut c)
    .await
    .unwrap();
    if let Some(org) = org {
        sql::query(
            "INSERT INTO changed_rows (org_id, table_name, row, changed_at) \
             SELECT $1, 'secrets', '{}', now() - make_interval(days => d) FROM unnest($2) d",
        )
        .bind(org)
        .bind(ages)
        .execute(&mut c)
        .await
        .unwrap();
    }
}

/// The ages in days of what is still kept: deleted rows, then replaced rows.
async fn ages(pg: &common::Pg, org: Option<Uuid>) -> (Vec<i32>, Vec<i32>) {
    let mut c = pg.admin().await;
    let mut both = Vec::new();
    for q in [
        "SELECT extract(day FROM now() - deleted_at)::int4 AS d FROM deleted_rows \
         WHERE org_id IS NOT DISTINCT FROM $1 ORDER BY d",
        "SELECT extract(day FROM now() - changed_at)::int4 AS d FROM changed_rows \
         WHERE org_id IS NOT DISTINCT FROM $1 ORDER BY d",
    ] {
        both.push(
            sql::query_scalar(q)
                .bind(org)
                .fetch_all(&mut c)
                .await
                .unwrap(),
        );
    }
    let changed = both.pop().unwrap();
    (both.pop().unwrap(), changed)
}

/// `restore_days`: an Enterprise plan that restores that far back (`Some(None)`: with no limit). `None`: no plan.
async fn org(pg: &common::Pg, name: &str, restore_days: Option<Option<i32>>) -> Uuid {
    let mut c = pg.admin().await;
    let id: Uuid = sql::query_scalar("INSERT INTO orgs (name) VALUES ($1) RETURNING id")
        .bind(name)
        .fetch_one(&mut c)
        .await
        .unwrap();
    if let Some(days) = restore_days {
        sql::query(
            "INSERT INTO org_plans (org_id, plan_id, limits) \
             VALUES ($1, 'enterprise', jsonb_strip_nulls(jsonb_build_object('restore_days', $2::int4)))",
        )
        .bind(id)
        .bind(days)
        .execute(&mut c)
        .await
        .unwrap();
    }
    id
}

#[tokio::test]
async fn a_workspace_keeps_its_history_for_the_set_days_or_its_restore_window() {
    let pg = common::Pg::migrated().await;
    let db = pg.app_db(PoolSettings::default());
    let short = org(&pg, "short", Some(Some(0))).await;
    let long = org(&pg, "long", Some(Some(90))).await;
    let open = org(&pg, "no limit", Some(None)).await;
    let free = org(&pg, "free", None).await;
    let gone = org(&pg, "gone", Some(Some(0))).await;
    let mut c = pg.admin().await;
    sql::query("UPDATE orgs SET deleted_at = now() WHERE id = $1")
        .bind(gone)
        .execute(&mut c)
        .await
        .unwrap();
    let user: Uuid = sql::query_scalar(
        "INSERT INTO users (issuer, subject, email) VALUES ('https://issuer.test', 'purge|u', 'purge@example.test') RETURNING id",
    )
    .fetch_one(&mut c)
    .await
    .unwrap();
    let all = [1, 29, 45, 70, 100, 400];
    for o in [short, long, open, free, gone] {
        kept(&pg, Some(o), None, &all).await;
    }
    kept(&pg, None, Some(user), &all).await;
    let live = "SELECT (SELECT count(*) FROM orgs) + (SELECT count(*) FROM users)";
    let before: i64 = sql::query_scalar(live).fetch_one(&mut c).await.unwrap();

    let pass = run_all(&db, 60).await;
    // short, free and gone: 3 of each kind; long: 2; open: 1; the account: 3 deleted rows.
    let rows = (3 + 3 + 3 + 2 + 1) * 2 + 3;
    assert_eq!(pass, Pass { rows, failed: 0 });
    let same = |v: &[i32]| (v.to_vec(), v.to_vec());
    assert_eq!(ages(&pg, Some(short)).await, same(&[1, 29, 45]));
    assert_eq!(ages(&pg, Some(gone)).await, same(&[1, 29, 45]));
    // A plan that cannot restore keeps what the operator set, and no longer.
    assert_eq!(ages(&pg, Some(free)).await, same(&[1, 29, 45]));
    assert_eq!(ages(&pg, Some(long)).await, same(&[1, 29, 45, 70]));
    assert_eq!(ages(&pg, Some(open)).await, same(&[1, 29, 45, 70, 100]));
    assert_eq!(ages(&pg, None).await.0, [1, 29, 45]);
    let after: i64 = sql::query_scalar(live).fetch_one(&mut c).await.unwrap();
    assert_eq!(before, after);
    assert_eq!(run_all(&db, 60).await, Pass::default());

    // The database keeps the last 30 days, whatever the caller asks.
    run_all(&db, 0).await;
    assert_eq!(ages(&pg, Some(short)).await, same(&[1, 29]));
    assert_eq!(ages(&pg, None).await.0, [1, 29]);
}

/// More rows than one transaction removes, and the app role can still not touch the tables themselves.
#[tokio::test]
async fn a_large_history_goes_in_batches_and_only_through_the_purge() {
    let pg = common::Pg::migrated().await;
    let db = pg.app_db(PoolSettings::default());
    let big = org(&pg, "big", Some(Some(0))).await;
    kept(&pg, Some(big), None, &vec![31; 5_200]).await;
    assert_eq!(run_all(&db, 30).await.rows, 10_400);
    for q in ["DELETE FROM deleted_rows", "DELETE FROM changed_rows"] {
        let refused = db
            .with_org(big, move |c| {
                Box::pin(async move { sql::query(q).execute(c).await })
            })
            .await;
        assert!(refused.is_err(), "{q}");
    }
    let unbound = db
        .without_org(|c| {
            Box::pin(async move {
                sql::query("SELECT purge_kept_rows(30, 10)")
                    .execute(c)
                    .await
            })
        })
        .await;
    assert!(unbound.is_err());
}

/// A purged row leaves its public id behind, so the audit log still says which item an old event is about.
#[tokio::test]
async fn an_audit_event_still_names_a_purged_item() {
    let w = World::start().await;
    let alice = w.person("alice").await;
    let call = || w.as_("alice").org(alice.org);
    let made = call()
        .post("/v1/projects", json!({ "name": "old" }))
        .await
        .expect(StatusCode::CREATED);
    let id = made.body["id"].as_str().unwrap().to_owned();
    call()
        .delete(&format!("/v1/projects/{id}"))
        .await
        .expect(StatusCode::NO_CONTENT);
    let mut c = w.pg.admin().await;
    sql::query("UPDATE deleted_rows SET deleted_at = now() - interval '400 days'")
        .execute(&mut c)
        .await
        .unwrap();
    let pass = run_all(&w.pg.app_db(PoolSettings::default()), 30).await;
    assert!(pass.rows > 0 && pass.failed == 0);
    let left: i64 = sql::query_scalar("SELECT count(*) FROM deleted_rows WHERE org_id = $1")
        .bind(alice.org)
        .fetch_one(&mut c)
        .await
        .unwrap();
    assert_eq!(left, 0);
    let events = call()
        .get("/v1/audit/events?kind=project.deleted")
        .await
        .expect(StatusCode::OK);
    assert_eq!(events.body["items"][0]["attrs"]["project_id"]["id"], id);
}

/// An on-demand database is not woken: a pass that is due waits for a moment it may run.
#[tokio::test]
async fn a_due_pass_waits_until_the_database_is_in_use() {
    let pg = common::Pg::migrated().await;
    let org = org(&pg, "asleep", None).await;
    kept(&pg, Some(org), None, &[40]).await;
    let (in_use, asked) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicUsize::new(0)),
    );
    let (may, count) = (in_use.clone(), asked.clone());
    let ms = Duration::from_millis;
    let schedule = Schedule {
        first: ms(1),
        every: Duration::from_secs(3600),
        look: ms(10),
    };
    let job = spawn(
        pg.app_db(PoolSettings::default()),
        30,
        schedule,
        move || {
            count.fetch_add(1, Ordering::SeqCst);
            may.load(Ordering::SeqCst)
        },
    );
    while asked.load(Ordering::SeqCst) < 5 {
        tokio::time::sleep(ms(20)).await;
    }
    assert_eq!(ages(&pg, Some(org)).await.0, [40]);
    in_use.store(true, Ordering::SeqCst);
    tokio::time::timeout(Duration::from_secs(10), async {
        while !ages(&pg, Some(org)).await.0.is_empty() {
            tokio::time::sleep(ms(20)).await;
        }
    })
    .await
    .expect("the due pass ran");
    job.abort();
}
