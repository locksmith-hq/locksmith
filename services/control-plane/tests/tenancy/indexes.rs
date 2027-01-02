//! Every index is one the app role can search.

use super::*;

/// Indexes of row-secured tables that a query of the app role can never search, because row-level security lets
/// Postgres evaluate only leakproof functions and operators before the tenant policy has passed. Each entry says why
/// the index is still right. To look rows up by a computed value, store it in a (generated) column and index that.
const NOT_SEARCHED_BY_THE_APP: &[(&str, &str)] = &[
    (
        "deleted_rows_xact_idx",
        "searched by its leading columns; the row's id only filters within one transaction",
    ),
    (
        "gateway_binding_defs_secret",
        "keeps one binding of a kind per secret; a lookup by secret reads the workspace's bindings",
    ),
    (
        "mcp_registry_servers_live_idx",
        "the public catalog's policy is `true`, which holds nothing back",
    ),
];

/// Under row-level security an index on `lower(email)` or `attrs ->> 'x'` looks right, works as a superuser and is
/// ignored for the app role: the query then reads every row of the workspace, and slows down as the table grows. The
/// catalog says which indexes are like that, so no data or query plan is needed.
#[tokio::test]
async fn every_index_of_a_row_secured_table_can_be_searched_by_the_app() {
    let pg = Pg::migrated().await;
    let mut admin = pg.admin().await;
    let found = not_searchable_by_the_app(&mut admin).await;
    let unexpected: Vec<_> = found
        .iter()
        .filter(|(_, index, _)| !NOT_SEARCHED_BY_THE_APP.iter().any(|(i, _)| i == index))
        .collect();
    assert!(
        unexpected.is_empty(),
        "row-level security keeps the app from searching these indexes (table, index, functions): {unexpected:#?}"
    );
    for (index, _) in NOT_SEARCHED_BY_THE_APP {
        assert!(
            found.iter().any(|(_, i, _)| i == index),
            "{index} is listed but can be searched, or is gone: take it off the list"
        );
    }
}

/// The indexes of row-secured tables the app role cannot search: table, index and the functions that are not leakproof.
async fn not_searchable_by_the_app(admin: &mut PgConnection) -> Vec<(String, String, String)> {
    sql::query_as(
        "WITH ix AS (
             SELECT i.indexrelid, i.indrelid, i.indclass, i.indnkeyatts, i.indexprs::text AS exprs
             FROM pg_index i
             JOIN pg_class t ON t.oid = i.indrelid
             JOIN pg_namespace n ON n.oid = t.relnamespace
             WHERE n.nspname = 'public' AND t.relrowsecurity
         ), used (indexrelid, fn) AS (
             -- The functions and operators an indexed expression computes.
             SELECT indexrelid, (regexp_matches(exprs, ':funcid (\\d+)', 'g'))[1]::oid FROM ix
             UNION
             SELECT x.indexrelid, o.oprcode::oid
             FROM (SELECT indexrelid, (regexp_matches(exprs, ':opno (\\d+)', 'g'))[1]::oid AS op FROM ix) x
             JOIN pg_operator o ON o.oid = x.op
             UNION
             -- A cast through text and a subscript name no function, and neither is leakproof.
             SELECT indexrelid, 'textin(cstring)'::regprocedure::oid FROM ix
             WHERE exprs LIKE '%{COERCEVIAIO %' OR exprs LIKE '%{SUBSCRIPTINGREF %'
             UNION
             -- The operators a search of the index uses. A btree or hash index is searched with its own type; the
             -- others also with a different one, as `tsvector @@ tsquery` is.
             SELECT ix.indexrelid, o.oprcode::oid
             FROM ix, unnest(ix.indclass::oid[]) AS c (opclass)
             JOIN pg_opclass oc ON oc.oid = c.opclass
             JOIN pg_am a ON a.oid = oc.opcmethod
             JOIN pg_amop am ON am.amopfamily = oc.opcfamily AND am.amoplefttype = oc.opcintype
                            AND am.amoppurpose = 's'
                            AND (am.amoprighttype = oc.opcintype OR a.amname NOT IN ('btree', 'hash'))
             JOIN pg_operator o ON o.oid = am.amopopr
         )
         SELECT ix.indrelid::regclass::text, ix.indexrelid::regclass::text,
                string_agg(DISTINCT p.proname, ', ' ORDER BY p.proname)
         FROM ix JOIN used USING (indexrelid) JOIN pg_proc p ON p.oid = used.fn
         WHERE NOT p.proleakproof
         GROUP BY 1, 2 ORDER BY 1, 2",
    )
    .fetch_all(admin)
    .await
    .unwrap()
}

/// The check above sees every way to write such an index, not only the ones a migration has used so far.
#[tokio::test]
async fn the_index_check_finds_each_kind_the_app_cannot_search() {
    let pg = Pg::migrated().await;
    let mut admin = pg.admin().await;
    sqlx_core::raw_sql::raw_sql(
        "CREATE TABLE probe (id uuid, name text, attrs jsonb, words tsvector);
         ALTER TABLE probe ENABLE ROW LEVEL SECURITY;
         CREATE INDEX probe_ok ON probe (id);
         CREATE INDEX probe_ok_hash ON probe USING hash (name);
         CREATE INDEX probe_function ON probe (lower(name));
         CREATE INDEX probe_operator ON probe ((attrs ->> 'x'));
         CREATE INDEX probe_subscript ON probe ((attrs['x']));
         CREATE INDEX probe_cast ON probe ((id::text));
         CREATE INDEX probe_words ON probe USING gin (words)",
    )
    .execute(&mut admin)
    .await
    .unwrap();
    let found: Vec<String> = not_searchable_by_the_app(&mut admin)
        .await
        .into_iter()
        .filter(|(table, ..)| table == "probe")
        .map(|(_, index, _)| index)
        .collect();
    assert_eq!(
        found,
        [
            "probe_cast",
            "probe_function",
            "probe_operator",
            "probe_subscript",
            "probe_words"
        ]
    );
}

/// A first sign-in looks for a user with its verified address across the whole install. It must search an index as the
/// app role, or signing up slows down with every user there is.
#[tokio::test]
async fn a_first_sign_in_searches_users_by_an_index() {
    let pg = Pg::migrated().await;
    let mut c = pg.admin().await;
    let mut tx = c.begin().await.unwrap();
    sql::query(
        "SELECT set_config('role', 'locksmith_app', true), set_config('enable_seqscan', 'off', true), \
                set_config('app.login_email', 'ada@acme.test', true)",
    )
    .execute(&mut *tx)
    .await
    .unwrap();
    let plan: Vec<String> = sql::query_scalar(
        "EXPLAIN SELECT id FROM users \
         WHERE email_verified AND links_by_email AND email_key = lower('Ada@Acme.test') \
         ORDER BY created_at, id LIMIT 1",
    )
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    let plan = plan.join("\n");
    assert!(
        plan.contains("users_verified_email_idx")
            && plan.contains("Index Cond: (email_key = 'ada@acme.test'::text)"),
        "{plan}"
    );
}
