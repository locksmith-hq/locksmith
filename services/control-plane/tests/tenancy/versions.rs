//! Secret versions, kept updates and the gateway's audit.

use super::*;

/// Task 3.1 (design decision 6): `secret_versions` is tenant-isolated, can only name a secret
/// of its own org, and is append-only for the app role. Deleting the secret cascades.
#[tokio::test]
async fn secret_versions_are_isolated_append_only_and_cascade() {
    let pg = Pg::migrated().await;
    let db = pg.app_db(PoolSettings {
        max_connections: 2,
        ..PoolSettings::default()
    });
    let a = create_org(&db, "org-a").await;
    let b = create_org(&db, "org-b").await;
    let pa = create_project(&db, a, "p").await;
    let pb = create_project(&db, b, "p").await;
    let ea = create_env(&db, a, pa, "dev").await.unwrap();
    let eb = create_env(&db, b, pb, "dev").await.unwrap();
    let secret = |org: Uuid, project: Uuid, env: Uuid| {
        let db = db.clone();
        async move {
            db.with_org(org, move |c| {
                Box::pin(async move {
                    sql::query_scalar::<_, Uuid>(
                        "INSERT INTO secrets (org_id, project_id, environment_id, name)
                         VALUES ($1, $2, $3, 'K') RETURNING id",
                    )
                    .bind(org)
                    .bind(project)
                    .bind(env)
                    .fetch_one(c)
                    .await
                })
            })
            .await
            .unwrap()
        }
    };
    let sa = secret(a, pa, ea).await;
    let sb = secret(b, pb, eb).await;

    // Shaped like real blobs; contents are irrelevant to the schema.
    let insert = |org: Uuid, secret_id: Uuid, version: i32| {
        let db = db.clone();
        async move {
            db.with_org(org, move |c| {
                Box::pin(async move {
                    sql::query(
                        "INSERT INTO secret_versions
                         (org_id, secret_id, version, ciphertext, wrapped_dek, key_id)
                         VALUES ($1, $2, $3, $4, $5, 'gateway:v1')",
                    )
                    .bind(org)
                    .bind(secret_id)
                    .bind(version)
                    .bind(vec![0u8; 50])
                    .bind(vec![0u8; 80])
                    .execute(c)
                    .await
                    .map(|_| ())
                })
            })
            .await
        }
    };
    insert(a, sa, 1).await.unwrap();
    insert(a, sa, 2).await.unwrap();
    // Version unique per secret.
    let err = insert(a, sa, 2).await.expect_err("duplicate version");
    assert_eq!(sqlstate(&err).as_deref(), Some("23505"));
    // A version in org A naming org B's secret: composite FK fails.
    let err = insert(a, sb, 1)
        .await
        .expect_err("version under a foreign secret");
    assert_eq!(sqlstate(&err).as_deref(), Some("23503"), "{err}");
    // A row claiming org B while bound to org A: RLS WITH CHECK refuses.
    let err = db
        .with_org(a, move |c| {
            Box::pin(async move {
                sql::query(
                    "INSERT INTO secret_versions
                     (org_id, secret_id, version, ciphertext, wrapped_dek, key_id)
                     VALUES ($1, $2, 1, $3, $4, 'gateway:v1')",
                )
                .bind(b)
                .bind(sb)
                .bind(vec![0u8; 50])
                .bind(vec![0u8; 80])
                .execute(c)
                .await
            })
        })
        .await
        .expect_err("cross-org insert");
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");

    // Org B sees none of org A's versions.
    let seen_by_b: i64 = db
        .with_org(b, |c| {
            Box::pin(async move {
                sql::query_scalar("SELECT count(*) FROM secret_versions")
                    .fetch_one(c)
                    .await
            })
        })
        .await
        .unwrap();
    assert_eq!(seen_by_b, 0);

    // Append-only: the app role may not UPDATE or DELETE versions.
    for stmt in [
        "UPDATE secret_versions SET key_id = 'x' WHERE secret_id = $1",
        "DELETE FROM secret_versions WHERE secret_id = $1",
    ] {
        let err = db
            .with_org(a, move |c| {
                Box::pin(async move { sql::query(stmt).bind(sa).execute(c).await })
            })
            .await
            .expect_err(stmt);
        assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{stmt}: {err}");
    }

    // Deleting the secret removes its versions (referential action, not an app-role DELETE).
    let left: i64 = db
        .with_org(a, move |c| {
            Box::pin(async move {
                sql::query("DELETE FROM secrets WHERE id = $1")
                    .bind(sa)
                    .execute(&mut *c)
                    .await?;
                sql::query_scalar("SELECT count(*) FROM secret_versions")
                    .fetch_one(&mut *c)
                    .await
            })
        })
        .await
        .unwrap();
    assert_eq!(left, 0);

    // Data rule: the secret and its version are kept in `deleted_rows`, sealed as stored, under
    // their own org. The cascade is covered, not only the statement.
    let mut admin = pg.admin().await;
    let kept: Vec<(String, Uuid, bool)> = sql::query_as(
        "SELECT table_name, org_id, row ? 'ciphertext' FROM deleted_rows ORDER BY table_name COLLATE \"C\"",
    )
    .fetch_all(&mut admin)
    .await
    .unwrap();
    assert_eq!(
        kept,
        [
            ("secret_versions".to_owned(), a, true),
            ("secret_versions".to_owned(), a, true),
            ("secrets".to_owned(), a, false)
        ]
    );
    // Every product table keeps its deleted rows; a table added later must join this list.
    let covered: Vec<String> = sql::query_scalar(
        "SELECT event_object_table::text FROM information_schema.triggers
         WHERE trigger_name = 'keep_deleted_row' ORDER BY event_object_table::text COLLATE \"C\"",
    )
    .fetch_all(&mut admin)
    .await
    .unwrap();
    assert_eq!(
        covered,
        [
            "access_grants",
            "access_request_items",
            "access_requests",
            "agent_approvals",
            "agent_budget_usage",
            "agent_credentials",
            "agent_grants",
            "agent_oauth_codes",
            "agent_profiles",
            "agent_sessions",
            "agents",
            "api_key_projects",
            "api_keys",
            "audit_stream_destinations",
            "authenticators",
            "certificate_authorities",
            "certificate_issuances",
            "certificates",
            "default_environments",
            "email_codes",
            "environment_seal_keys",
            "environments",
            "gateway_audit",
            "gateway_binding_defs",
            "group_members",
            "groups",
            "hub_access_limits",
            "hub_call_approvals",
            "hub_connection_codes",
            "hub_connection_places",
            "hub_connection_tokens",
            "hub_connections",
            "integration_checks",
            "integration_connection_projects",
            "integration_connections",
            "integration_credentials",
            "integration_oauth_flows",
            "integration_syncs",
            "kms_key_grants",
            "kms_key_versions",
            "kms_keys",
            "kms_usage",
            "kubernetes_cluster_keys",
            "kubernetes_clusters",
            "mcp_access_rules",
            "mcp_account_agents",
            "mcp_change_exceptions",
            "mcp_oauth_clients",
            "mcp_request_askers",
            "mcp_requests",
            "mcp_server_accounts",
            "mcp_server_checks",
            "mcp_server_tools",
            "mcp_servers",
            "member_roles",
            "memberships",
            "notification_rules",
            "oauth_connection_grants",
            "oauth_connections",
            "oauth_token_material",
            "org_plans",
            "password_resets",
            "platform_access",
            "platform_agents",
            "policy_settings",
            "production_access",
            "project_members",
            "projects",
            "proven_sign_ins",
            "scan_findings",
            "scan_settings",
            "scan_sources",
            "secret_changes",
            "secret_marks",
            "secret_shares",
            "secret_versions",
            "secrets",
            "service_account_grants",
            "service_account_projects",
            "service_account_trusts",
            "service_accounts",
            "setup_progress",
            "sign_in_passes",
            "user_devices",
            "user_identities",
            "user_sign_ins",
            "version_restores",
            "workload_identities",
            "workspace_exports",
            "workspace_holds"
        ]
    );
    admin.close().await.unwrap();

    // The app role can neither read the kept rows nor remove or forge one.
    for stmt in [
        "SELECT count(*) FROM deleted_rows",
        "DELETE FROM deleted_rows",
        "INSERT INTO deleted_rows (org_id, table_name, row) SELECT current_org_id(), 'secrets', '{}'",
    ] {
        let err = db
            .with_org(a, move |c| {
                Box::pin(async move { sql::query(stmt).execute(c).await })
            })
            .await
            .expect_err(stmt);
        assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{stmt}: {err}");
    }
    db.close().await;
}

/// Point-in-time recovery P0 (migration 0105): an update of a restorable table keeps the old row in
/// `changed_rows`, and every kept row (changed or deleted, cascades included) names its project and the
/// transaction that made the change. Bookkeeping-only updates are not kept.
#[tokio::test]
async fn updates_are_kept_with_project_and_transaction() {
    let pg = Pg::migrated().await;
    let db = pg.app_db(PoolSettings {
        max_connections: 2,
        ..PoolSettings::default()
    });
    let a = create_org(&db, "org-a").await;
    let pa = create_project(&db, a, "p").await;
    let ea = create_env(&db, a, pa, "dev").await.unwrap();
    let sa: Uuid = db
        .with_org(a, move |c| {
            Box::pin(async move {
                let id: Uuid = sql::query_scalar(
                    "INSERT INTO secrets (org_id, project_id, environment_id, name)
                     VALUES ($1, $2, $3, 'K') RETURNING id",
                )
                .bind(a)
                .bind(pa)
                .bind(ea)
                .fetch_one(&mut *c)
                .await?;
                sql::query(
                    "INSERT INTO secret_versions (org_id, secret_id, version, ciphertext, wrapped_dek, key_id)
                     VALUES ($1, $2, 1, $3, $4, 'gateway:v1')",
                )
                .bind(a)
                .bind(id)
                .bind(vec![0u8; 50])
                .bind(vec![0u8; 80])
                .execute(&mut *c)
                .await?;
                Ok::<Uuid, sql::Error>(id)
            })
        })
        .await
        .unwrap();

    // One transaction renames the environment and describes the secret; it also stamps a use, and
    // re-saves the environment's name unchanged. Only the two real changes are kept.
    let rename_xact: String = db
        .with_org(a, move |c| {
            Box::pin(async move {
                sql::query("UPDATE environments SET name = 'qa' WHERE id = $1")
                    .bind(ea)
                    .execute(&mut *c)
                    .await?;
                sql::query("UPDATE environments SET name = 'qa' WHERE id = $1")
                    .bind(ea)
                    .execute(&mut *c)
                    .await?;
                sql::query("UPDATE secrets SET description = 'payments' WHERE id = $1")
                    .bind(sa)
                    .execute(&mut *c)
                    .await?;
                sql::query_scalar("SELECT pg_current_xact_id()::text")
                    .fetch_one(&mut *c)
                    .await
            })
        })
        .await
        .unwrap();
    // A use of the secret, in its own transaction: bookkeeping only.
    db.with_org(a, move |c| {
        Box::pin(async move {
            sql::query("UPDATE secrets SET last_used_at = now(), updated_at = now() WHERE id = $1")
                .bind(sa)
                .execute(c)
                .await
                .map(|_| ())
        })
    })
    .await
    .unwrap();

    let mut admin = pg.admin().await;
    let changed: Vec<(String, Option<Uuid>, Option<String>, String)> = sql::query_as(
        "SELECT table_name, project_id, row->>'name', xact_id::text FROM changed_rows ORDER BY id",
    )
    .fetch_all(&mut admin)
    .await
    .unwrap();
    assert_eq!(
        changed,
        [
            (
                "environments".to_owned(),
                Some(pa),
                Some("dev".to_owned()),
                rename_xact.clone()
            ),
            (
                "secrets".to_owned(),
                Some(pa),
                Some("K".to_owned()),
                rename_xact.clone()
            ),
        ],
        "the old rows, under their project and transaction"
    );

    // A sync's runs write only bookkeeping columns, which are not kept; a change to its settings is.
    db.with_org(a, move |c| {
            Box::pin(async move {
                let conn: Uuid = sql::query_scalar(
                    "INSERT INTO integration_connections (org_id, project_id, name, provider, auth_method)
                     VALUES ($1, $2, 'gh', 'github', 'token') RETURNING id",
                )
                .bind(a)
                .bind(pa)
                .fetch_one(&mut *c)
                .await?;
                let sync: Uuid = sql::query_scalar(
                    "INSERT INTO integration_syncs (org_id, project_id, environment_id, connection_id, name)
                     VALUES ($1, $2, $3, $4, 'to gh') RETURNING id",
                )
                .bind(a)
                .bind(pa)
                .bind(ea)
                .bind(conn)
                .fetch_one(&mut *c)
                .await?;
                sql::query(
                    "UPDATE integration_syncs SET state = 'ok', stale = false, stale_since = NULL,
                            last_run_at = now(), last_error = NULL, last_report = '{\"created\": 1}',
                            attempts = attempts + 1, retry_at = NULL, managed = '[\"A\"]', updated_at = now()
                      WHERE id = $1",
                )
                .bind(sync)
                .execute(&mut *c)
                .await?;
                sql::query("UPDATE integration_syncs SET options = '{\"prefix\": \"APP_\"}' WHERE id = $1")
                    .bind(sync)
                    .execute(&mut *c)
                    .await?;
                Ok::<(), sql::Error>(())
            })
        })
        .await
        .unwrap();
    let syncs: Vec<(String, String)> = sql::query_as(
        "SELECT row->>'options', row->>'state' FROM changed_rows WHERE table_name = 'integration_syncs'",
    )
    .fetch_all(&mut admin)
    .await
    .unwrap();
    assert_eq!(
        syncs,
        [("{}".to_owned(), "ok".to_owned())],
        "a run keeps nothing; a settings change keeps the row before it"
    );

    // Deleting the project keeps the project, its environment, secret and version, each under the
    // project and the one transaction, though the cascade removed the secret before its version.
    let delete_xact: String = db
        .with_org(a, move |c| {
            Box::pin(async move {
                // Its secrets (the cascade takes their versions), its environments, then the project.
                sql::query("DELETE FROM secrets WHERE project_id = $1")
                    .bind(pa)
                    .execute(&mut *c)
                    .await?;
                sql::query("DELETE FROM environments WHERE project_id = $1")
                    .bind(pa)
                    .execute(&mut *c)
                    .await?;
                sql::query("DELETE FROM projects WHERE id = $1")
                    .bind(pa)
                    .execute(&mut *c)
                    .await?;
                sql::query_scalar("SELECT pg_current_xact_id()::text")
                    .fetch_one(&mut *c)
                    .await
            })
        })
        .await
        .unwrap();
    let deleted: Vec<(String, Option<Uuid>, Option<String>)> = sql::query_as(
        "SELECT table_name, project_id, xact_id::text FROM deleted_rows
         WHERE table_name IN ('projects', 'environments', 'secrets', 'secret_versions')
         ORDER BY table_name COLLATE \"C\"",
    )
    .fetch_all(&mut admin)
    .await
    .unwrap();
    let x = Some(delete_xact);
    assert_eq!(
        deleted,
        [
            ("environments".to_owned(), Some(pa), x.clone()),
            ("projects".to_owned(), Some(pa), x.clone()),
            ("secret_versions".to_owned(), Some(pa), x.clone()),
            ("secrets".to_owned(), Some(pa), x.clone()),
        ]
    );

    // Every restorable table keeps its updates; a table added later that a restore brings back joins this list.
    let covered: Vec<String> = sql::query_scalar(
        "SELECT event_object_table::text FROM information_schema.triggers
         WHERE trigger_name = 'keep_changed_row' ORDER BY event_object_table::text COLLATE \"C\"",
    )
    .fetch_all(&mut admin)
    .await
    .unwrap();
    assert_eq!(
        covered,
        [
            "access_grants",
            "agent_grants",
            "default_environments",
            "environment_seal_keys",
            "environments",
            "gateway_binding_defs",
            "gateway_bindings",
            "integration_connections",
            "integration_syncs",
            "policy_settings",
            "production_access",
            "project_members",
            "projects",
            "secrets"
        ]
    );
    admin.close().await.unwrap();

    // The app role can neither read the kept rows nor remove or forge one.
    for stmt in [
        "SELECT count(*) FROM changed_rows",
        "DELETE FROM changed_rows",
        "INSERT INTO changed_rows (org_id, table_name, row) SELECT current_org_id(), 'secrets', '{}'",
    ] {
        let err = db
            .with_org(a, move |c| {
                Box::pin(async move { sql::query(stmt).execute(c).await })
            })
            .await
            .expect_err(stmt);
        assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{stmt}: {err}");
    }
    db.close().await;
}

/// S3 task 2.1 (design decision 8), S5 task 3.1 (design decision 6): `gateway_audit` is
/// read-only legacy. Rows written before S5 stay tenant-isolated for the app role, which may no
/// longer INSERT (migration 0009), UPDATE or DELETE.
#[tokio::test]
async fn gateway_audit_is_isolated_and_read_only() {
    let pg = Pg::migrated().await;
    let db = pg.app_db(PoolSettings {
        max_connections: 2,
        ..PoolSettings::default()
    });
    let a = create_org(&db, "org-a").await;
    let b = create_org(&db, "org-b").await;
    let secret = Uuid::now_v7();
    // A legacy row, written as the bootstrap superuser (as the pre-S5 gateway would have).
    let mut admin = pg.admin().await;
    sql::query(
        "INSERT INTO gateway_audit (org_id, secret_id, method, scheme, host, path, outcome, status)
         VALUES ($1, $2, 'GET', 'https', 'api.example.com', '/v1/x', 'ok', 200)",
    )
    .bind(a)
    .bind(secret)
    .execute(&mut admin)
    .await
    .unwrap();

    let count = |org: Uuid| {
        let db = db.clone();
        async move {
            db.with_org(org, |c| {
                Box::pin(async move {
                    sql::query_scalar::<_, i64>("SELECT count(*) FROM gateway_audit")
                        .fetch_one(c)
                        .await
                })
            })
            .await
            .unwrap()
        }
    };
    assert_eq!(count(a).await, 1, "legacy rows stay readable");
    assert_eq!(count(b).await, 0, "and tenant-isolated");

    for stmt in [
        "INSERT INTO gateway_audit (org_id, secret_id, method, scheme, host, path, outcome, status)
         VALUES (current_org_id(), gen_random_uuid(), 'GET', 'https', 'h', '/', 'ok', 200)",
        "UPDATE gateway_audit SET outcome = 'x'",
        "DELETE FROM gateway_audit",
    ] {
        let err = db
            .with_org(a, move |c| {
                Box::pin(async move { sql::query(stmt).execute(c).await })
            })
            .await
            .expect_err(stmt);
        assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{stmt}: {err}");
    }
    assert_eq!(count(a).await, 1);
    db.close().await;
}
