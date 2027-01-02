//! Grants and the gateway's look-up of them.

use super::*;

/// A `delegate` grant carries an allow-list; `relay` refuses one, `delegate` requires one, and
/// the internal lookup returns it to the gateway.
#[tokio::test]
async fn delegate_grants_carry_a_scope() {
    let f = Fixture::start().await;
    let (agent, _) = f.agent(f.a.org, "ci").await;
    let scope = json!({
        "actions": ["s3:GetObject"],
        "resources": ["arn:aws:s3:::bucket/*"],
        "max_duration_secs": 900
    });
    for body in [
        json!({ "secret_id": f.a.secret, "mode": "delegate" }),
        json!({ "secret_id": f.a.secret, "mode": "relay", "scope": scope }),
        json!({ "secret_id": f.a.secret, "mode": "delegate",
                "scope": { "actions": [], "resources": ["*"] } }),
        json!({ "secret_id": f.a.secret, "mode": "delegate",
                "scope": { "actions": ["s3:GetObject"], "resources": ["x"], "extra": 1 } }),
    ] {
        let r = f.grant(f.a.org, agent, body).await;
        assert_problem(&r, StatusCode::BAD_REQUEST, "validation");
    }
    let r = f
        .grant(
            f.a.org,
            agent,
            json!({ "secret_id": f.a.secret, "mode": "delegate", "scope": scope }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.raw);
    assert_eq!(r.body["mode"], "delegate");
    assert_eq!(r.body["scope"], scope);

    let lookup_uri = format!("/internal/v1/agents/{agent}/grants");
    let got = internal(&f.app, &lookup_uri, f.a.org, Some(SERVICE_TOKEN)).await;
    assert_eq!(got.body["items"][0]["mode"], "delegate");
    assert_eq!(got.body["items"][0]["scope"], scope);
}

/// Grants: create, list (with the secret name), validation, duplicates, revocation and
/// cascades; the internal lookup returns unexpired grants only and needs the service token.
#[tokio::test]
async fn grants_lifecycle_and_internal_lookup() {
    let f = Fixture::start().await;
    let (agent, _) = f.agent(f.a.org, "ci").await;
    let grants_uri = format!("/v1/agents/{agent}/grants");
    let lookup_uri = format!("/internal/v1/agents/{agent}/grants");

    // Validation.
    let past = (OffsetDateTime::now_utc() - time::Duration::minutes(1))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    for body in [
        json!({ "secret_id": f.a.secret, "expires_at": past }),
        json!({ "secret_id": f.a.secret, "mode": "inject" }),
        json!({ "secret_id": f.a.secret, "value": "x" }),
        json!({}),
    ] {
        let r = f.grant(f.a.org, agent, body).await;
        assert_problem(&r, StatusCode::BAD_REQUEST, "validation");
    }

    let future = (OffsetDateTime::now_utc() + time::Duration::hours(1))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let r = f
        .grant(
            f.a.org,
            agent,
            json!({ "secret_id": f.a.secret, "expires_at": future }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.raw);
    assert_eq!(
        keys(&r.body),
        [
            "agent_id",
            "created_at",
            "expires_at",
            "id",
            "limits",
            "mode",
            "scope",
            "secret_id",
            "secret_name"
        ]
    );
    assert_eq!(r.body["mode"], "relay");
    assert!(r.body["scope"].is_null());
    assert_eq!(r.body["secret_name"], "UPSTREAM_KEY");
    let grant: Uuid = r.body["id"].as_str().unwrap().parse().unwrap();
    assert_eq!(grant.get_version_num(), 7);

    // One grant per agent, secret and mode.
    let dup = f
        .grant(f.a.org, agent, json!({ "secret_id": f.a.secret }))
        .await;
    assert_problem(&dup, StatusCode::CONFLICT, "conflict");

    let listed = call(&f.app, "GET", &grants_uri, Some(f.a.org), None).await;
    assert_eq!(listed.status, StatusCode::OK);
    assert_eq!(listed.body["items"][0]["id"], grant.to_string());

    // An expired grant (written directly: the API refuses a past expiry).
    let mut c = f.pg.admin().await;
    let second: Uuid = {
        let r = call(
            &f.app,
            "POST",
            f.a.secret_uri.rsplit_once('/').unwrap().0,
            Some(f.a.org),
            Some(json!({ "name": "OLD_KEY" })),
        )
        .await;
        r.body["id"].as_str().unwrap().parse().unwrap()
    };
    sql::query(
        "INSERT INTO agent_grants (org_id, agent_id, secret_id, expires_at)
         VALUES ($1, $2, $3, now() - interval '1 second')",
    )
    .bind(f.a.org)
    .bind(agent)
    .bind(second)
    .execute(&mut c)
    .await
    .unwrap();
    c.close().await.unwrap();

    // The internal lookup needs the service token.
    for token in [None, Some("test-only-gateway-service-token-0123456780")] {
        let r = internal(&f.app, &lookup_uri, f.a.org, token).await;
        assert_problem(&r, StatusCode::UNAUTHORIZED, "unauthenticated");
    }
    let r = internal(&f.app, &lookup_uri, f.a.org, Some(SERVICE_TOKEN)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
    assert_eq!(keys(&r.body), ["agent_id", "items"]);
    let items = r.body["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "expired grants are not served: {}", r.raw);
    assert_eq!(
        keys(&items[0]),
        [
            "agent_docs",
            "current_version",
            "environment_name",
            "expires_at",
            "grant_id",
            "limit_grants",
            "limits",
            "mode",
            "project_name",
            "scope",
            "secret_id",
            "secret_name",
            "secret_public_id"
        ]
    );
    // The key's project and environment, for `smith grants` (self-host trial 9).
    for name in ["project_name", "environment_name"] {
        assert!(
            items[0][name].as_str().is_some_and(|n| !n.is_empty()),
            "{name}: {}",
            r.raw
        );
    }
    assert!(
        items[0]["secret_public_id"]
            .as_str()
            .is_some_and(|p| p.starts_with("sec_")),
        "{}",
        r.raw
    );
    assert_eq!(items[0]["grant_id"], grant.to_string());
    assert_eq!(items[0]["secret_id"], f.a.secret.to_string());
    assert_eq!(items[0]["mode"], "relay");
    // No version saved yet: the gateway is told so, and an agent must save one first.
    assert!(items[0]["current_version"].is_null(), "{}", r.raw);
    // The console list still shows the expired grant.
    let listed = call(&f.app, "GET", &grants_uri, Some(f.a.org), None).await;
    assert_eq!(listed.body["items"].as_array().unwrap().len(), 2);

    // Revocation removes it from the lookup.
    let d = call(
        &f.app,
        "DELETE",
        &format!("{grants_uri}/{grant}"),
        Some(f.a.org),
        None,
    )
    .await;
    assert_eq!(d.status, StatusCode::NO_CONTENT);
    let r = internal(&f.app, &lookup_uri, f.a.org, Some(SERVICE_TOKEN)).await;
    assert_eq!(r.body["items"], json!([]));
    let d = call(
        &f.app,
        "DELETE",
        &format!("{grants_uri}/{grant}"),
        Some(f.a.org),
        None,
    )
    .await;
    assert_problem(&d, StatusCode::NOT_FOUND, "not-found");

    // Deleting the secret removes its grants; deleting the agent makes the lookup 404.
    assert_eq!(
        f.grant(f.a.org, agent, json!({ "secret_id": f.a.secret }))
            .await
            .status,
        StatusCode::CREATED
    );
    let d = call(&f.app, "DELETE", &f.a.secret_uri, Some(f.a.org), None).await;
    assert_eq!(d.status, StatusCode::NO_CONTENT, "{}", d.raw);
    let r = internal(&f.app, &lookup_uri, f.a.org, Some(SERVICE_TOKEN)).await;
    assert_eq!(r.body["items"], json!([]));
    let d = call(
        &f.app,
        "DELETE",
        &format!("/v1/agents/{agent}"),
        Some(f.a.org),
        None,
    )
    .await;
    assert_eq!(d.status, StatusCode::NO_CONTENT);
    let r = internal(&f.app, &lookup_uri, f.a.org, Some(SERVICE_TOKEN)).await;
    assert_problem(&r, StatusCode::NOT_FOUND, "not-found");
}

/// Scenario "cross-org isolation": org B sees none of org A's agents or grants through the API,
/// the internal lookup or the database, and cannot attach a grant across orgs.
#[tokio::test]
async fn cross_org_isolation() {
    let f = Fixture::start().await;
    let (agent_a, secret_a) = f.agent(f.a.org, "a-agent").await;
    let (agent_b, _) = f.agent(f.b.org, "b-agent").await;
    // Same agent name in another org is fine (names are unique per org).
    f.agent(f.b.org, "a-agent").await;
    let r = f
        .grant(f.a.org, agent_a, json!({ "secret_id": f.a.secret }))
        .await;
    assert_eq!(r.status, StatusCode::CREATED);
    let grant_a: Uuid = r.body["id"].as_str().unwrap().parse().unwrap();

    // Lists.
    let listed = call(&f.app, "GET", "/v1/agents", Some(f.b.org), None).await;
    let ids: Vec<&str> = listed.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids.len(), 2);
    assert!(!ids.contains(&agent_a.to_string().as_str()));

    // Reads and writes on A's agent from B are 404, the same as a missing agent.
    let missing = Uuid::now_v7();
    for id in [agent_a, missing] {
        for (method, uri, body) in [
            ("GET", format!("/v1/agents/{id}"), None),
            ("GET", format!("/v1/agents/{id}/grants"), None),
            (
                "POST",
                format!("/v1/agents/{id}/grants"),
                Some(json!({ "secret_id": f.b.secret })),
            ),
            ("POST", format!("/v1/agents/{id}/enrollment-secret"), None),
            ("DELETE", format!("/v1/agents/{id}/grants/{grant_a}"), None),
            ("DELETE", format!("/v1/agents/{id}"), None),
        ] {
            let r = call(&f.app, method, &uri, Some(f.b.org), body).await;
            assert_problem(&r, StatusCode::NOT_FOUND, "not-found");
        }
    }
    // B's agent cannot be granted A's secret.
    let r = f
        .grant(f.b.org, agent_b, json!({ "secret_id": f.a.secret }))
        .await;
    assert_problem(&r, StatusCode::NOT_FOUND, "not-found");
    // The gateway acting for B cannot read A's agent's grants.
    let r = internal(
        &f.app,
        &format!("/internal/v1/agents/{agent_a}/grants"),
        f.b.org,
        Some(SERVICE_TOKEN),
    )
    .await;
    assert_problem(&r, StatusCode::NOT_FOUND, "not-found");
    // A's enrollment secret with B's org swapped in is refused (covered in detail above), and
    // A's still works: nothing B did touched it.
    assert_eq!(mint(&f.app, &secret_a).await.status, StatusCode::OK);
    let r = call(
        &f.app,
        "GET",
        &format!("/v1/agents/{agent_a}/grants"),
        Some(f.a.org),
        None,
    )
    .await;
    assert_eq!(r.body["items"].as_array().unwrap().len(), 1);

    // Database level, as the app role bound to B: no rows of A's, and the composite foreign keys
    // refuse a grant that names A's agent or secret even with B's org id.
    let db = f.pg.app_db(PoolSettings::default());
    let (agents, grants) = db
        .with_org(f.b.org, move |c| {
            Box::pin(async move {
                let agents: Vec<Uuid> = sql::query_scalar("SELECT id FROM agents")
                    .fetch_all(&mut *c)
                    .await?;
                let grants: i64 = sql::query_scalar("SELECT count(*) FROM agent_grants")
                    .fetch_one(&mut *c)
                    .await?;
                Ok::<_, sql::Error>((agents, grants))
            })
        })
        .await
        .unwrap();
    assert_eq!(agents.len(), 2);
    assert!(!agents.contains(&agent_a));
    assert_eq!(grants, 0);
    let (org_b, secret_a_id) = (f.b.org, f.a.secret);
    for (agent, secret) in [(agent_a, f.b.secret), (agent_b, secret_a_id)] {
        let err = db
            .with_org(org_b, move |c| {
                Box::pin(async move {
                    sql::query(
                        "INSERT INTO agent_grants (org_id, agent_id, secret_id) VALUES ($1, $2, $3)",
                    )
                    .bind(org_b)
                    .bind(agent)
                    .bind(secret)
                    .execute(c)
                    .await
                })
            })
            .await
            .unwrap_err();
        let code = err.as_database_error().and_then(|d| d.code()).unwrap();
        assert_eq!(code, "23503", "foreign_key_violation");
    }
    // Writing a row for A while bound to B is refused by the policy.
    let org_a = f.a.org;
    let err = db
        .with_org(org_b, move |c| {
            Box::pin(async move {
                sql::query("INSERT INTO agents (org_id, name) VALUES ($1, 'x')")
                    .bind(org_a)
                    .execute(c)
                    .await
            })
        })
        .await
        .unwrap_err();
    let code = err.as_database_error().and_then(|d| d.code()).unwrap();
    assert_eq!(code, "42501", "row-level security violation");
    db.close().await;
}
