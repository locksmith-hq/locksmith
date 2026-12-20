//! T1 tasks 3.1 to 3.3: the users table and its RLS, the first-login transaction (user plus
//! first workspace, idempotent and race-free), the email-verified gate and verified-email-only
//! identity linking. Needs a Docker daemon (throwaway `postgres:18`).

mod common;

use common::Pg;
use ls_control_plane::auth::human::{HumanIdentity, LoginProvider};
use ls_control_plane::db::{Database, sql};
use ls_control_plane::problem::Kind;
use ls_control_plane::users;
use uuid::Uuid;

const ISSUER: &str = "https://idp.test/realms/locksmith";

fn identity(subject: &str, email: Option<&str>, verified: bool) -> HumanIdentity {
    HumanIdentity {
        issuer: ISSUER.to_owned(),
        subject: subject.to_owned(),
        email: email.map(str::to_owned),
        email_verified: verified,
        client_id: None,
        auth_time: None,
        login_provider: LoginProvider::Password,
        session: None,
    }
}

async fn count(pg: &Pg, table: &str) -> i64 {
    // The bootstrap superuser bypasses RLS: this sees every row.
    let mut c = pg.admin().await;
    let q = match table {
        "users" => "SELECT count(*) FROM users",
        "orgs" => "SELECT count(*) FROM orgs",
        "user_identities" => "SELECT count(*) FROM user_identities",
        other => panic!("unknown table {other}"),
    };
    sql::query_scalar::<_, i64>(q)
        .fetch_one(&mut c)
        .await
        .unwrap()
}

fn db(pg: &Pg) -> Database {
    pg.app_db(Default::default())
}

#[tokio::test]
async fn users_first_login_creates_the_user_and_a_first_workspace_once() {
    let pg = Pg::migrated().await;
    let db = db(&pg);
    let id = identity("sub-1", Some("ada@example.com"), true);

    let first = users::resolve(&db, &id).await.unwrap();
    assert!(first.created && first.org_created);
    let again = users::resolve(&db, &id).await.unwrap();
    assert!(!again.created && !again.org_created);
    assert_eq!((again.user_id, again.org_id), (first.user_id, first.org_id));
    assert_eq!(count(&pg, "users").await, 1);
    assert_eq!(count(&pg, "orgs").await, 1);

    // The org exists under that id, is reachable through RLS with it bound, and is named.
    let name: String = db
        .with_org(first.org_id.unwrap(), |c| {
            Box::pin(async move {
                sql::query_scalar("SELECT name FROM orgs")
                    .fetch_one(c)
                    .await
            })
        })
        .await
        .map_err(|e: sql::Error| e)
        .unwrap();
    assert_eq!(name, "Ada's workspace");
    // The first workspace is where the user lands, and it counts as one they created.
    let mut c = pg.admin().await;
    let (last, created_by): (Option<Uuid>, Option<Uuid>) = sql::query_as(
        "SELECT u.last_org_id, o.created_by FROM users u JOIN orgs o ON o.id = u.last_org_id",
    )
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert_eq!((last, created_by), (first.org_id, Some(first.user_id)));

    // A different person gets a different org.
    let other = users::resolve(&db, &identity("sub-2", Some("bob@example.com"), true))
        .await
        .unwrap();
    assert_ne!(other.org_id, first.org_id);
    assert_eq!(
        (count(&pg, "users").await, count(&pg, "orgs").await),
        (2, 2)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn users_concurrent_first_logins_create_exactly_one_user_and_org() {
    let pg = Pg::migrated().await;
    let db = db(&pg);
    let id = identity("racer", Some("racer@example.com"), true);

    let tasks: Vec<_> = (0..16)
        .map(|_| {
            let (db, id) = (db.clone(), id.clone());
            tokio::spawn(async move { users::resolve(&db, &id).await })
        })
        .collect();
    let mut results = Vec::new();
    for t in tasks {
        results.push(t.await.unwrap().expect("every concurrent request succeeds"));
    }

    let org = results[0].org_id;
    assert!(results.iter().all(|r| r.org_id == org), "one org for all");
    assert!(results.iter().all(|r| r.user_id == results[0].user_id));
    assert_eq!(
        results.iter().filter(|r| r.created).count(),
        1,
        "one creator"
    );
    assert_eq!(count(&pg, "users").await, 1);
    assert_eq!(count(&pg, "orgs").await, 1);
}

#[tokio::test]
async fn users_unverified_email_gets_403_and_leaves_no_rows() {
    let pg = Pg::migrated().await;
    let db = db(&pg);
    for id in [
        identity("u1", Some("mallory@example.com"), false),
        identity("u2", None, false),
    ] {
        let err = users::resolve(&db, &id).await.unwrap_err();
        assert_eq!(err.kind, Kind::EmailVerificationRequired);
        assert_eq!(err.kind.status(), 403);
        assert_eq!(
            err.kind.type_uri(),
            "urn:locksmith:problem:email-verification-required"
        );
    }
    assert_eq!(
        (count(&pg, "users").await, count(&pg, "orgs").await),
        (0, 0)
    );
}

#[tokio::test]
async fn users_identities_link_by_verified_email_only() {
    let pg = Pg::migrated().await;
    let db = db(&pg);

    let google = users::resolve(&db, &identity("google-1", Some("Ada@Example.com"), true))
        .await
        .unwrap();
    // Same address (case-insensitive), verified, different subject: another identity of the same user.
    let github = users::resolve(&db, &identity("github-1", Some("ada@example.com"), true))
        .await
        .unwrap();
    assert!(github.created && github.linked && !github.org_created);
    assert_eq!(
        (github.user_id, github.org_id),
        (google.user_id, google.org_id)
    );
    assert_eq!(
        (count(&pg, "users").await, count(&pg, "orgs").await),
        (1, 1)
    );
    assert_eq!(count(&pg, "user_identities").await, 2);
    // Signing in again with it finds the same user, and links nothing more.
    let again = users::resolve(&db, &identity("github-1", Some("ada@example.com"), true))
        .await
        .unwrap();
    assert!(!again.created && !again.linked);
    assert_eq!(again.user_id, google.user_id);

    // An unverified claim to that address is refused and links nothing.
    let attacker = identity("evil-1", Some("ada@example.com"), false);
    assert_eq!(
        users::resolve(&db, &attacker).await.unwrap_err().kind,
        Kind::EmailVerificationRequired
    );
    assert_eq!(
        (count(&pg, "users").await, count(&pg, "orgs").await),
        (1, 1)
    );

    // A verified, different address is a separate user and org.
    let bob = users::resolve(&db, &identity("google-2", Some("bob@example.com"), true))
        .await
        .unwrap();
    assert_ne!(bob.org_id, google.org_id);
    assert_eq!(
        (count(&pg, "users").await, count(&pg, "orgs").await),
        (2, 2)
    );

    // A verified identity with no email claim cannot link: it gets its own org.
    let none = users::resolve(&db, &identity("noemail", None, true))
        .await
        .unwrap();
    assert!(none.org_created);
    assert_ne!(none.org_id, google.org_id);
}

#[tokio::test]
async fn users_email_claim_is_refreshed_on_sign_in() {
    let pg = Pg::migrated().await;
    let db = db(&pg);
    let first = users::resolve(&db, &identity("s", Some("old@example.com"), true))
        .await
        .unwrap();
    let again = users::resolve(&db, &identity("s", Some("new@example.com"), true))
        .await
        .unwrap();
    assert_eq!(again.user_id, first.user_id);
    let mut c = pg.admin().await;
    let email: Option<String> = sql::query_scalar("SELECT email FROM users")
        .fetch_one(&mut c)
        .await
        .unwrap();
    assert_eq!(email.as_deref(), Some("new@example.com"));

    // A token without an email claim keeps the address on record.
    users::resolve(&db, &identity("s", None, true))
        .await
        .unwrap();
    let kept: Option<String> = sql::query_scalar("SELECT email FROM users")
        .fetch_one(&mut c)
        .await
        .unwrap();
    assert_eq!(kept.as_deref(), Some("new@example.com"));
}

fn sqlstate(e: &sql::Error) -> Option<String> {
    e.as_database_error()
        .and_then(|d| d.code())
        .map(|c| c.into_owned())
}

#[tokio::test]
async fn users_rls_isolates_users_between_orgs() {
    let pg = Pg::migrated().await;
    let db = db(&pg);
    let a = users::resolve(&db, &identity("a", Some("a@example.com"), true))
        .await
        .unwrap();
    let b = users::resolve(&db, &identity("b", Some("b@example.com"), true))
        .await
        .unwrap();

    // Users sit outside every workspace (decision WA-2): bound to one user's account, the app reads that user
    // alone; bound to a workspace, it reads the workspace's members and no one else.
    async fn visible(db: &Database, bind: Bind) -> Vec<String> {
        macro_rules! read {
            () => {
                |c| {
                    Box::pin(async move {
                        sql::query_scalar("SELECT subject FROM users ORDER BY subject")
                            .fetch_all(c)
                            .await
                    })
                }
            };
        }
        let rows: Result<Vec<String>, sql::Error> = match bind {
            Bind::Org(o) => db.with_org(o, read!()).await,
            Bind::Account(u) => db.with_account(u, read!()).await,
            Bind::Nothing => db.without_org(read!()).await,
        };
        rows.unwrap()
    }
    enum Bind {
        Org(Uuid),
        Account(Uuid),
        Nothing,
    }
    let (a_org, b_org) = (a.org_id.unwrap(), b.org_id.unwrap());
    assert_eq!(visible(&db, Bind::Account(a.user_id)).await, vec!["a"]);
    assert_eq!(visible(&db, Bind::Account(b.user_id)).await, vec!["b"]);
    assert_eq!(visible(&db, Bind::Org(a_org)).await, vec!["a"]);
    assert_eq!(visible(&db, Bind::Org(b_org)).await, vec!["b"]);
    assert!(
        visible(&db, Bind::Nothing).await.is_empty(),
        "nothing bound reads nothing"
    );

    // A request bound to org A cannot create a user (the identity is not bound), nor edit B's row.
    let err = db
        .with_org(a_org, move |c| {
            Box::pin(async move {
                sql::query(
                    "INSERT INTO users (issuer, subject, email_verified) VALUES ('i', 'forged', true)",
                )
                .execute(c)
                .await
                .map(|_| ())
            })
        })
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");
    let hit = db
        .with_account(a.user_id, move |c| {
            Box::pin(async move {
                sql::query("UPDATE users SET last_org_id = $2 WHERE id = $1")
                    .bind(b.user_id)
                    .bind(a_org)
                    .execute(c)
                    .await
                    .map(|r| r.rows_affected())
            })
        })
        .await
        .map_err(|e: sql::Error| e)
        .unwrap();
    assert_eq!(hit, 0);
    // The app role cannot delete users.
    let err = db
        .with_account(a.user_id, move |c| {
            Box::pin(async move { sql::query("DELETE FROM users").execute(c).await.map(|_| ()) })
        })
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");
}

#[tokio::test]
async fn users_identity_is_unique_per_issuer_and_subject() {
    let pg = Pg::migrated().await;
    let db = db(&pg);
    users::resolve(&db, &identity("same", Some("a@example.com"), true))
        .await
        .unwrap();
    // The owner role (no RLS in the way for a superuser) cannot add a second row either.
    let mut c = pg.admin().await;
    let err =
        sql::query("INSERT INTO users (issuer, subject, email_verified) VALUES ($1, 'same', true)")
            .bind(ISSUER)
            .execute(&mut c)
            .await
            .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23505"), "{err}");
}

/// Migrations 0124 and 0125 on data written before them: a user whose own workspace was named by the old column, with
/// no last-opened one, lands there; a self-hosted install still finds its own workspace, not that older one; the setup
/// walkthrough's old per-user track becomes `workspace`; and neither old column is left.
#[tokio::test]
async fn migrations_0124_and_0125_keep_where_people_land_and_the_install_workspace() {
    use sqlx_core::executor::Executor as _;
    use sqlx_core::sql_str::AssertSqlSafe;
    let pg = Pg::migrated().await;
    let mut c = pg.admin().await;
    let run = async |c: &mut sql::PgConnection, text: String| {
        c.execute(sqlx_core::raw_sql::raw_sql(AssertSqlSafe(text)))
            .await
            .unwrap();
    };
    // The shape before 0124 (the old column and track back, no marks), as the bootstrap superuser.
    run(
        &mut c,
        "ALTER TABLE users ADD COLUMN personal_org_id uuid REFERENCES orgs (id); \
         DROP INDEX orgs_one_install_workspace; \
         ALTER TABLE orgs DROP COLUMN is_install_workspace; \
         ALTER TABLE setup_progress DROP CONSTRAINT setup_progress_track_check; \
         ALTER TABLE setup_progress ADD CONSTRAINT setup_progress_track_check \
             CHECK (track IN ('workspace', 'member', 'viewer', 'personal'));"
            .to_owned(),
    )
    .await;
    let own: Uuid = sql::query_scalar(
        "INSERT INTO orgs (name, created_at) VALUES ('Ada', now() - interval '2 days') RETURNING id",
    )
    .fetch_one(&mut c)
    .await
    .unwrap();
    let team: Uuid = sql::query_scalar(
        "INSERT INTO orgs (name, created_at) VALUES ('Acme', now() - interval '1 day') RETURNING id",
    )
    .fetch_one(&mut c)
    .await
    .unwrap();
    let ada: Uuid = sql::query_scalar(
        "INSERT INTO users (issuer, subject, email, email_verified, personal_org_id) \
         VALUES ('https://idp.test', 'ada', 'ada@acme.test', true, $1) RETURNING id",
    )
    .bind(own)
    .fetch_one(&mut c)
    .await
    .unwrap();
    sql::query("INSERT INTO setup_progress (org_id, user_id, track) VALUES ($1, $2, 'personal')")
        .bind(own)
        .bind(ada)
        .execute(&mut c)
        .await
        .unwrap();
    // In the team workspace Ada has both the old track and `workspace`: the old row goes, kept in `deleted_rows`.
    sql::query(
        "INSERT INTO setup_progress (org_id, user_id, track, chapter) \
         VALUES ($1, $2, 'personal', 1), ($1, $2, 'workspace', 3)",
    )
    .bind(team)
    .bind(ada)
    .execute(&mut c)
    .await
    .unwrap();

    // The upgrade, as the migration runner applies it: each file in one transaction.
    for file in [
        include_str!("../migrations/0124_drop_personal_org_id.sql"),
        include_str!("../migrations/0125_install_workspace_mark.sql"),
    ] {
        run(&mut c, format!("BEGIN; {file} COMMIT;")).await;
    }

    let last: Option<Uuid> = sql::query_scalar("SELECT last_org_id FROM users WHERE id = $1")
        .bind(ada)
        .fetch_one(&mut c)
        .await
        .unwrap();
    assert_eq!(last, Some(own), "Ada still lands in her own workspace");
    let install: Option<Uuid> = sql::query_scalar("SELECT install_workspace()")
        .fetch_one(&mut c)
        .await
        .unwrap();
    assert_eq!(
        install,
        Some(team),
        "the install's workspace is not Ada's own"
    );
    let track: String =
        sql::query_scalar("SELECT track FROM setup_progress WHERE org_id = $1 AND user_id = $2")
            .bind(own)
            .bind(ada)
            .fetch_one(&mut c)
            .await
            .unwrap();
    assert_eq!(track, "workspace");
    let team_rows: Vec<(String, i16)> = sql::query_as(
        "SELECT track, chapter FROM setup_progress WHERE org_id = $1 AND user_id = $2",
    )
    .bind(team)
    .bind(ada)
    .fetch_all(&mut c)
    .await
    .unwrap();
    assert_eq!(
        team_rows,
        vec![("workspace".to_owned(), 3)],
        "the existing workspace row stays"
    );
    let kept: i64 = sql::query_scalar(
        "SELECT count(*) FROM deleted_rows WHERE table_name = 'setup_progress' AND org_id = $1",
    )
    .bind(team)
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert_eq!(kept, 1, "the removed row is kept");
    let left: i64 = sql::query_scalar(
        "SELECT count(*) FROM information_schema.columns \
         WHERE (table_name, column_name) IN (('users', 'personal_org_id'), ('orgs', 'legacy_personal'))",
    )
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert_eq!(left, 0);
}
