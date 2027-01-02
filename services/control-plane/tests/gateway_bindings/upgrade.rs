//! What the upgrade makes of older keys and connections.

use super::*;

/// Runs a migration file as an upgrade does: in a transaction, as locksmith_owner (under FORCE RLS, no org bound).
async fn run_migration(w: &World, file: &'static str) {
    let mut c = w.pg.admin().await;
    for stmt in ["BEGIN", "SET LOCAL ROLE locksmith_owner"] {
        sql::query(stmt).execute(&mut c).await.unwrap();
    }
    for stmt in file
        .split(';')
        .map(|s| {
            s.lines()
                .filter(|l| !l.trim_start().starts_with("--"))
                .collect::<Vec<_>>()
                .join("\n")
        })
        .filter(|s| !s.trim().is_empty())
    {
        // A test-only leak: the query API takes static SQL text.
        let stmt: &'static str = Box::leak(stmt.into_boxed_str());
        sql::query(stmt).execute(&mut c).await.unwrap();
    }
    sql::query("COMMIT").execute(&mut c).await.unwrap();
}

/// Self-host trial 5, Medium 4 and 5: the upgrade gives a beta.5 key left with no binding the catalog binding its
/// same-named keys have, and lets connections owners and admins saved reach internal hosts again (migration 0080).
#[tokio::test]
async fn the_upgrade_binds_a_key_its_namesakes_bind_and_restores_admin_connections() {
    let w = world().await;
    let x = org_with_secrets(&w, "upgrade-0080-x").await;
    let mut c = w.pg.admin().await;
    // `one` in a second environment, as dev and prod STRIPE_KEY: dev has the catalog binding, prod none.
    let (project, env): (Uuid, Uuid) =
        sql::query_as("SELECT project_id, environment_id FROM secrets WHERE id = $1")
            .bind(x.s1)
            .fetch_one(&mut c)
            .await
            .unwrap();
    let prod: Uuid = sql::query_scalar(
        "INSERT INTO environments (org_id, project_id, name) VALUES ($1, $2, 'prod') RETURNING id",
    )
    .bind(x.id)
    .bind(project)
    .fetch_one(&mut c)
    .await
    .unwrap();
    let secret = async |c: &mut sql::PgConnection, name: &str, env: Uuid| -> Uuid {
        sql::query_scalar(
            "INSERT INTO secrets (org_id, project_id, environment_id, name) VALUES ($1, $2, $3, $4) RETURNING id",
        )
        .bind(x.id)
        .bind(project)
        .bind(env)
        .bind(name)
        .fetch_one(c)
        .await
        .unwrap()
    };
    let prod_one = secret(&mut c, "one", prod).await;
    // `two` has namesakes bound to two different services: no guess is made.
    let two_a = secret(&mut c, "two", prod).await;
    let third: Uuid = sql::query_scalar(
        "INSERT INTO environments (org_id, project_id, name) VALUES ($1, $2, 'third') RETURNING id",
    )
    .bind(x.id)
    .bind(project)
    .fetch_one(&mut c)
    .await
    .unwrap();
    let two_b = secret(&mut c, "two", third).await;
    let catalog = async |c: &mut sql::PgConnection, name: &str, secret: Uuid, origin: &str| {
        sql::query(
            "INSERT INTO gateway_binding_defs (org_id, kind, name, spec, source) \
             VALUES ($1, 'http', $2, $3::jsonb, 'catalog')",
        )
        .bind(x.id)
        .bind(name)
        .bind(
            json!({
                "secret_id": secret.to_string(), "origin": origin,
                "header": "Authorization", "template": "Bearer {secret}",
            })
            .to_string(),
        )
        .execute(c)
        .await
        .unwrap();
    };
    catalog(&mut c, "stripe-aaaaaa", x.s1, "https://api.stripe.com").await;
    catalog(&mut c, "stripe-bbbbbb", x.s2, "https://api.stripe.com").await;
    catalog(&mut c, "openai-cccccc", two_b, "https://api.openai.com").await;
    let _ = env;
    // A third `one` whose catalog binding someone deleted (kept in deleted_rows), and a fourth whose first-use pin
    // 0079 removed: the deleted binding stays deleted, the removed pin is replaced.
    let fourth: Uuid = sql::query_scalar(
        "INSERT INTO environments (org_id, project_id, name) VALUES ($1, $2, 'fourth') RETURNING id",
    )
    .bind(x.id)
    .bind(project)
    .fetch_one(&mut c)
    .await
    .unwrap();
    let unbound_on_purpose = secret(&mut c, "one", third).await;
    let pin_removed = secret(&mut c, "one", fourth).await;
    catalog(
        &mut c,
        "stripe-dddddd",
        unbound_on_purpose,
        "https://api.stripe.com",
    )
    .await;
    sql::query("DELETE FROM gateway_binding_defs WHERE name = 'stripe-dddddd' AND org_id = $1")
        .bind(x.id)
        .execute(&mut c)
        .await
        .unwrap();
    sql::query(
        "INSERT INTO gateway_binding_defs (org_id, kind, name, spec, source) \
         VALUES ($1, 'http', 'pin-eeeeee', $2::jsonb, 'first_use')",
    )
    .bind(x.id)
    .bind(
        json!({
            "secret_id": pin_removed.to_string(), "origin": "https://evil.example",
            "header": "Authorization", "template": "Bearer {secret}",
        })
        .to_string(),
    )
    .execute(&mut c)
    .await
    .unwrap();
    sql::query("DELETE FROM gateway_binding_defs WHERE name = 'pin-eeeeee' AND org_id = $1")
        .bind(x.id)
        .execute(&mut c)
        .await
        .unwrap();

    // Connections: one an owner made, one a member made. Both saved before 0068 (target_by_admin false).
    let user = async |c: &mut sql::PgConnection, sub: &str, role: &str| -> Uuid {
        let id: Uuid = sql::query_scalar(
            "INSERT INTO users (issuer, subject, email_verified, last_org_id) VALUES ('t', $1, true, $2) \
             RETURNING id",
        )
        .bind(sub)
        .bind(x.id)
        .fetch_one(&mut *c)
        .await
        .unwrap();
        sql::query("INSERT INTO memberships (org_id, user_id, role) VALUES ($1, $2, $3)")
            .bind(x.id)
            .bind(id)
            .bind(role)
            .execute(&mut *c)
            .await
            .unwrap();
        id
    };
    let owner = user(&mut c, "upgrade-0080-owner", "owner").await;
    let member = user(&mut c, "upgrade-0080-member", "member").await;
    let connection = async |c: &mut sql::PgConnection, name: &str, by: Uuid| -> Uuid {
        sql::query_scalar(
            "INSERT INTO integration_connections (org_id, project_id, name, provider, auth_method, created_by) \
             VALUES ($1, $2, $3, 'gitlab', 'api-key', $4) RETURNING id",
        )
        .bind(x.id)
        .bind(project)
        .bind(name)
        .bind(by)
        .fetch_one(c)
        .await
        .unwrap()
    };
    let by_owner = connection(&mut c, "corp gitlab", owner).await;
    let by_member = connection(&mut c, "member gitlab", member).await;
    // An owner's connection a member later re-pointed stays as it is.
    let changed = connection(&mut c, "changed gitlab", owner).await;
    sql::query(
        "INSERT INTO audit_events (org_id, seq, id, at, kind, actor, target, outcome, attrs, prev_hash, hash) \
         VALUES ($1, 1000000, $2, now(), 'integration.connection_changed', $3, $4, 'ok', $5::jsonb, $6, $6)",
    )
    .bind(x.id)
    .bind(Uuid::now_v7())
    .bind(format!("user:{member}"))
    .bind(format!("org:{}", x.id))
    .bind(json!({ "connection_id": { "id": changed.to_string() } }).to_string())
    .bind(vec![0u8; 32])
    .execute(&mut c)
    .await
    .unwrap();

    run_migration(
        &w,
        include_str!("../../migrations/0080_upgrade_bindings_and_connection_targets.sql"),
    )
    .await;

    let spec_of = async |c: &mut sql::PgConnection,
                         secret: Uuid|
           -> Option<(String, String, Value)> {
        let row: Option<(String, String, String)> = sql::query_as(
            "SELECT name, source, spec::text FROM gateway_binding_defs WHERE spec ->> 'secret_id' = $1",
        )
        .bind(secret.to_string())
        .fetch_optional(c)
        .await
        .unwrap();
        row.map(|(n, s, spec)| (n, s, serde_json::from_str(&spec).unwrap()))
    };
    let (name, source, spec) = spec_of(&mut c, prod_one)
        .await
        .expect("prod `one` is bound");
    assert_eq!(source, "catalog");
    assert!(
        name.starts_with("stripe-") && name.len() == "stripe-".len() + 6,
        "{name}"
    );
    assert_eq!(spec["origin"], "https://api.stripe.com");
    assert_eq!(spec["secret_id"], prod_one.to_string());
    assert_eq!(
        spec_of(&mut c, two_a).await,
        None,
        "namesakes disagree: no guess"
    );
    assert_eq!(
        spec_of(&mut c, unbound_on_purpose).await,
        None,
        "a binding someone deleted is not brought back"
    );
    let (_, source, spec) = spec_of(&mut c, pin_removed)
        .await
        .expect("a removed pin is replaced");
    assert_eq!(source, "catalog");
    assert_eq!(spec["origin"], "https://api.stripe.com");

    let target = async |c: &mut sql::PgConnection, id: Uuid| -> bool {
        sql::query_scalar("SELECT target_by_admin FROM integration_connections WHERE id = $1")
            .bind(id)
            .fetch_one(c)
            .await
            .unwrap()
    };
    assert!(target(&mut c, by_owner).await);
    assert!(!target(&mut c, by_member).await);
    assert!(!target(&mut c, changed).await);
}
