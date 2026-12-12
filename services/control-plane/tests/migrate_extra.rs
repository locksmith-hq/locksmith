//! A paid build's own migrations (locksmith-roadmap `sso-scim-audit-streaming.md`, decision EE-1): registered once,
//! applied after the public ones by every path that migrates, and tracked in their own table.

mod common;

use common::Pg;
use ls_control_plane::db::sql;
use ls_control_plane::migrate::{self, ExtraMigrations};
use ls_pg_test::OWNER_PASSWORD;

const EXTRA_SQL: &str = "SET LOCAL ROLE locksmith_owner;
CREATE TABLE extra_things (
    id     uuid PRIMARY KEY DEFAULT uuidv7(),
    org_id uuid NOT NULL REFERENCES orgs (id)
);
ALTER TABLE extra_things ENABLE ROW LEVEL SECURITY;
ALTER TABLE extra_things FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON extra_things
    USING (org_id = current_org_id()) WITH CHECK (org_id = current_org_id());
GRANT SELECT, INSERT ON extra_things TO locksmith_app;
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON extra_things
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();
RESET ROLE;";

static EXTRA: &[(i64, &str, &str)] = &[(1, "extra things", EXTRA_SQL)];

#[tokio::test]
async fn extra_migrations_apply_after_the_public_ones_in_their_own_table() {
    // The public table name is refused; the first real registration wins and a second is refused.
    assert!(!migrate::register_extra(ExtraMigrations {
        table: "_sqlx_migrations",
        migrations: EXTRA,
    }));
    assert!(migrate::register_extra(ExtraMigrations {
        table: "_test_extra_migrations",
        migrations: EXTRA,
    }));
    assert!(!migrate::register_extra(ExtraMigrations {
        table: "_other_migrations",
        migrations: EXTRA,
    }));

    let pg = Pg::start().await;
    migrate::run(pg.bootstrap())
        .await
        .expect("migrations apply");
    let mut admin = pg.admin().await;
    // The newest version, not a count: numbers are handed out per pull request, so the list may skip some.
    let public: i64 = sql::query_scalar("SELECT max(version) FROM _sqlx_migrations WHERE success")
        .fetch_one(&mut admin)
        .await
        .unwrap();
    assert_eq!(
        public,
        migrate::latest_version(),
        "only public migrations there"
    );
    let extra: Vec<i64> =
        sql::query_scalar("SELECT version FROM _test_extra_migrations WHERE success")
            .fetch_all(&mut admin)
            .await
            .unwrap();
    assert_eq!(extra, vec![1]);
    let owner: String = sql::query_scalar(
        "SELECT tableowner::text FROM pg_tables WHERE tablename = 'extra_things'",
    )
    .fetch_one(&mut admin)
    .await
    .unwrap();
    assert_eq!(owner, "locksmith_owner");

    // A restart as the owner role applies nothing more.
    migrate::run(pg.options("locksmith_owner", OWNER_PASSWORD))
        .await
        .expect("restart applies nothing");
    let extra: i64 = sql::query_scalar("SELECT count(*) FROM _test_extra_migrations")
        .fetch_one(&mut admin)
        .await
        .unwrap();
    assert_eq!(extra, 1);
}
