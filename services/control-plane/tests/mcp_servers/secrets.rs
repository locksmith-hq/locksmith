//! A server's secret, and servers from before they had rules.

use super::*;

// ---------------------------------------------------------------------------------------------------------------
// One purpose per secret

#[tokio::test]
async fn a_servers_secret_gets_no_binding_no_pin_and_no_relay_grant() {
    let w = world().await;
    let x = workspace(&w, "purpose").await;
    let [s1, s2, _] = x.secrets;
    let service = agent(&w, x.id, "ci", None).await;
    connect(&w, x.id, custom("linear", s1)).await;
    let olga = || as_in(&w, "olga", x.id);

    let spec = json!({
        "secret_id": s1, "origin": "https://api.example.com",
        "header": "Authorization", "template": "Bearer {secret}",
    });
    let r = olga()
        .post(
            "/v1/gateway-bindings",
            json!({ "kind": "http", "name": "relay", "spec": spec }),
        )
        .await;
    problem(&r, StatusCode::CONFLICT, "conflict");
    let mut pin = spec.clone();
    pin["agent_id"] = json!(service);
    let r = gateway(&w, x.id)
        .post("/internal/v1/gateway/org-bindings/pin", pin)
        .await;
    problem(&r, StatusCode::CONFLICT, "conflict");
    let grants = format!("/v1/agents/{service}/grants");
    let r = olga().post(&grants, json!({ "secret_id": s1 })).await;
    problem(&r, StatusCode::CONFLICT, "conflict");
    assert_eq!(w.count("gateway_binding_defs", x.id, "true").await, 0);
    assert_eq!(w.count("agent_grants", x.id, "true").await, 0);

    // A server moved from an old binding still asks for a relay grant on its secret.
    let moved = connect(&w, x.id, custom("moved", s2)).await;
    w.exec(
        "UPDATE mcp_servers SET require_secret_grant = true WHERE id = $1",
        &[moved],
    )
    .await;
    olga()
        .post(&grants, json!({ "secret_id": s2 }))
        .await
        .expect(StatusCode::CREATED);
    // It still gets no binding.
    let mut spec2 = spec.clone();
    spec2["secret_id"] = json!(s2);
    let r = olga()
        .post(
            "/v1/gateway-bindings",
            json!({ "kind": "http", "name": "relay", "spec": spec2 }),
        )
        .await;
    problem(&r, StatusCode::CONFLICT, "conflict");
}

/// A secret a binding combines with its main one (a username or client id kept as a secret) is that binding's too:
/// no server takes it, on connecting or with a new credential.
#[tokio::test]
async fn a_secret_a_binding_uses_as_its_username_or_client_id_is_no_servers_credential() {
    let w = world().await;
    let x = workspace(&w, "second-secret").await;
    let [token, user, free] = x.secrets;
    let olga = || as_in(&w, "olga", x.id);
    let basic = json!({ "kind": "http", "name": "jira", "spec": {
        "secret_id": token, "origin": "https://jira.example.com", "auth": "basic",
        "username": { "secret_id": user },
    }});
    olga()
        .post("/v1/gateway-bindings", basic)
        .await
        .expect(StatusCode::CREATED);
    for secret in [token, user] {
        let r = olga().post(SERVERS, custom("jira", secret)).await;
        problem(&r, StatusCode::CONFLICT, "conflict");
    }
    let server = connect(&w, x.id, custom("jira", free)).await;
    let r = olga()
        .patch(
            &format!("{SERVERS}/{server}"),
            json!({ "credential": { "auth": "secret_header", "secret_id": user } }),
        )
        .await;
    problem(&r, StatusCode::CONFLICT, "conflict");
    // An OAuth client id kept as a secret, typed in upper case: the same.
    let y = workspace(&w, "second-secret-oauth").await;
    let [main, client, _] = y.secrets;
    let oauth = json!({ "kind": "http", "name": "crm", "spec": {
        "secret_id": main, "origin": "https://crm.example.com", "auth": "oauth_client",
        "client_id": { "secret_id": client.to_string().to_uppercase() },
        "token_url": "https://auth.example.com/oauth/token",
    }});
    as_in(&w, "olga", y.id)
        .post("/v1/gateway-bindings", oauth)
        .await
        .expect(StatusCode::CREATED);
    let r = as_in(&w, "olga", y.id)
        .post(SERVERS, custom("crm", client))
        .await;
    problem(&r, StatusCode::CONFLICT, "conflict");
}

// ---------------------------------------------------------------------------------------------------------------
// Migration 0074

#[tokio::test]
async fn migration_0074_moves_an_mcp_binding_to_a_server_with_rules() {
    use ls_control_plane::migrate;
    use sqlx_core::migrate::Migrator;
    use sqlx_postgres::PgPoolOptions;

    let pg = common::Pg::start().await;
    let all = migrate::migrator();
    let before =
        Migrator::with_migrations(all.iter().filter(|m| m.version < 67).cloned().collect());
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(pg.bootstrap())
        .await
        .unwrap();
    before.run(&pool).await.unwrap();
    pool.close().await;

    let mut c = pg.admin().await;
    let org: Uuid = sql::query_scalar("INSERT INTO orgs (name) VALUES ('moved') RETURNING id")
        .fetch_one(&mut c)
        .await
        .unwrap();
    let project: Uuid =
        sql::query_scalar("INSERT INTO projects (org_id, name) VALUES ($1, 'p') RETURNING id")
            .bind(org)
            .fetch_one(&mut c)
            .await
            .unwrap();
    let env: Uuid = sql::query_scalar(
        "INSERT INTO environments (org_id, project_id, name) VALUES ($1, $2, 'e') RETURNING id",
    )
    .bind(org)
    .bind(project)
    .fetch_one(&mut c)
    .await
    .unwrap();
    let secret: Uuid = sql::query_scalar(
        "INSERT INTO secrets (org_id, project_id, environment_id, name) \
         VALUES ($1, $2, $3, 'TOKEN') RETURNING id",
    )
    .bind(org)
    .bind(project)
    .bind(env)
    .fetch_one(&mut c)
    .await
    .unwrap();
    let spec = json!({
        "url": "https://mcp.example.com/mcp", "secret_id": secret, "header": "Authorization",
        "template": "Bearer {secret}", "default": "hold", "tools": { "a": "allow", "b": "deny" },
    });
    sql::query(
        "INSERT INTO gateway_binding_defs (org_id, kind, name, spec) VALUES ($1, 'mcp', 'linear', $2::jsonb)",
    )
    .bind(org)
    .bind(spec.to_string())
    .execute(&mut c)
    .await
    .unwrap();

    migrate::run(pg.bootstrap()).await.unwrap();

    let count: i64 = sql::query_scalar("SELECT count(*) FROM mcp_servers WHERE org_id = $1")
        .bind(org)
        .fetch_one(&mut c)
        .await
        .unwrap();
    assert_eq!(count, 1);
    // Migration 0155: the number it was moved with is cleared, so it follows the secret.
    let kept: Option<i32> =
        sql::query_scalar("SELECT secret_version FROM mcp_servers WHERE org_id = $1")
            .bind(org)
            .fetch_one(&mut c)
            .await
            .unwrap();
    assert_eq!(kept, None);
    let row = sql::query(
        "SELECT id, slug, source, auth, secret_id, header, template, require_secret_grant \
         FROM mcp_servers WHERE org_id = $1",
    )
    .bind(org)
    .fetch_one(&mut c)
    .await
    .unwrap();
    let text = |column: &str| row.get::<String, _>(column);
    assert_eq!(
        [
            text("slug"),
            text("source"),
            text("auth"),
            text("header"),
            text("template")
        ],
        [
            "linear",
            "custom",
            "secret_header",
            "Authorization",
            "Bearer {secret}"
        ]
    );
    assert_eq!(row.get::<Option<Uuid>, _>("secret_id"), Some(secret));
    assert!(row.get::<bool, _>("require_secret_grant"));
    let server: Uuid = row.get("id");
    let mut rules: Vec<(String, String, Vec<String>, String)> = sql::query_as(
        "SELECT subject_kind, tools, tool_names, effect FROM mcp_access_rules WHERE server_id = $1",
    )
    .bind(server)
    .fetch_all(&mut c)
    .await
    .unwrap();
    rules.sort();
    let row = |tools: &str, names: &[&str], effect: &str| {
        (
            "everyone".to_owned(),
            tools.to_owned(),
            names.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
            effect.to_owned(),
        )
    };
    assert_eq!(
        rules,
        [
            row("all", &[], "approve"),
            row("named", &["a"], "allow"),
            row("named", &["b"], "deny"),
        ]
    );
    let left: i64 =
        sql::query_scalar("SELECT count(*) FROM gateway_binding_defs WHERE kind = 'mcp'")
            .fetch_one(&mut c)
            .await
            .unwrap();
    assert_eq!(left, 0);
}
