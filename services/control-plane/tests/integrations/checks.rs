//! Checking a connection, and what its target offers.

use super::*;

#[tokio::test]
async fn a_connection_is_saved_only_after_the_gateway_signed_in_with_it() {
    let s = setup("int-verify").await;
    // The provider refuses the token: nothing is saved, and the person reads what to fix.
    *s.checks.next.lock().unwrap() = Some(Ok(Outcome::Failed("auth".into())));
    let r =
        s.w.anonymous()
            .dev(s.org)
            .post("/v1/connections", connection(&s))
            .await
            .expect(StatusCode::UNPROCESSABLE_ENTITY);
    let detail = r.body["detail"].as_str().unwrap_or_default().to_owned();
    assert!(detail.contains("Render refused the sign-in"), "{detail}");
    // The gateway does not answer: nothing is saved either.
    *s.checks.next.lock().unwrap() = Some(Err(CheckError::Unavailable));
    s.w.anonymous()
        .dev(s.org)
        .post("/v1/connections", connection(&s))
        .await
        .expect(StatusCode::SERVICE_UNAVAILABLE);
    let mut c = s.w.pg.admin().await;
    let saved: i64 =
        sql::query_scalar("SELECT count(*) FROM integration_connections WHERE org_id = $1")
            .bind(s.org)
            .fetch_one(&mut c)
            .await
            .unwrap();
    assert_eq!(saved, 0);

    // It signs in: saved, with when it was checked. Each try is kept with what the gateway answered.
    let conn = make_connection(&s).await;
    let got =
        s.w.anonymous()
            .dev(s.org)
            .get(&format!("/v1/projects/{}/connections", s.project))
            .await
            .expect(StatusCode::OK)
            .body;
    assert_eq!(got["items"].as_array().unwrap().len(), 1);
    assert!(got["items"][0]["checked_at"].is_string());
    let tries: Vec<(String, Option<String>, String)> = sql::query_as(
        "SELECT provider, outcome, credentials::text FROM integration_checks WHERE org_id = $1 ORDER BY created_at",
    )
    .bind(s.org)
    .fetch_all(&mut c)
    .await
    .unwrap();
    let outcomes: Vec<Option<&str>> = tries.iter().map(|t| t.1.as_deref()).collect();
    assert_eq!(
        outcomes,
        [Some("auth"), Some("gateway_unavailable"), Some("ok")]
    );
    assert!(tries.iter().all(|t| t.0 == "render"));
    assert!(
        tries[2].2.contains(&s.token_secret.to_string()),
        "the try names the secret, never a value"
    );
    assert_eq!(s.checks.asked.lock().unwrap().len(), 3);
    assert!(
        s.checks
            .asked
            .lock()
            .unwrap()
            .iter()
            .all(|(org, _)| *org == s.org)
    );

    // A rename needs no check; new settings or sign-in are checked, and a refused change leaves the old ones.
    let uri = format!("/v1/connections/{conn}");
    s.w.anonymous()
        .dev(s.org)
        .patch(&uri, json!({ "name": "Render live" }))
        .await
        .expect(StatusCode::OK);
    assert_eq!(s.checks.asked.lock().unwrap().len(), 3);
    *s.checks.next.lock().unwrap() = Some(Ok(Outcome::Failed("decrypt".into())));
    s.w.anonymous()
        .dev(s.org)
        .patch(
            &uri,
            json!({ "credentials": { "api_key": { "secret_id": s.value_secret } } }),
        )
        .await
        .expect(StatusCode::UNPROCESSABLE_ENTITY);
    let still: String =
        sql::query_scalar("SELECT credentials::text FROM integration_connections WHERE id = $1")
            .bind(conn)
            .fetch_one(&mut c)
            .await
            .unwrap();
    assert!(still.contains(&s.token_secret.to_string()));
    assert_eq!(s.checks.asked.lock().unwrap().len(), 4);
}

#[tokio::test]
async fn a_check_reaches_only_as_far_as_the_saved_connection_will() {
    let s = setup("int-verify-reach").await;
    let conn = make_connection(&s).await;
    let mut c = s.w.pg.admin().await;
    // A manager pointed this connection, so its syncs never reach internal hosts.
    sql::query("UPDATE integration_connections SET target_by_admin = false WHERE id = $1")
        .bind(conn)
        .execute(&mut c)
        .await
        .unwrap();
    let uri = format!("/v1/connections/{conn}");
    let last_reach = async |c: &mut sql::PgConnection| -> bool {
        sql::query_scalar(
            "SELECT target_by_admin FROM integration_checks WHERE org_id = $1 ORDER BY created_at DESC LIMIT 1",
        )
        .bind(s.org)
        .fetch_one(c)
        .await
        .unwrap()
    };
    // An admin rotates the token alone: the check keeps the connection's reach, not the admin's.
    s.w.anonymous()
        .dev(s.org)
        .patch(
            &uri,
            json!({ "credentials": { "api_key": { "secret_id": s.value_secret } } }),
        )
        .await
        .expect(StatusCode::OK);
    assert!(!last_reach(&mut c).await);
    // New settings from an admin set the reach anew, for the check and the saved connection alike.
    s.w.anonymous()
        .dev(s.org)
        .patch(&uri, json!({ "config": {} }))
        .await
        .expect(StatusCode::OK);
    assert!(last_reach(&mut c).await);
    let saved: bool =
        sql::query_scalar("SELECT target_by_admin FROM integration_connections WHERE id = $1")
            .bind(conn)
            .fetch_one(&mut c)
            .await
            .unwrap();
    assert!(saved);
}

#[tokio::test]
async fn a_picker_lists_a_targets_choices_through_the_saved_connection() {
    let s = setup("int-options").await;
    let conn = make_connection(&s).await;
    let providers =
        s.w.anonymous()
            .dev(s.org)
            .get("/v1/integrations/providers")
            .await
            .expect(StatusCode::OK)
            .body;
    let render = providers["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == "render")
        .unwrap();
    assert_eq!(render["options"], json!(["service_id"]));
    *s.checks.next.lock().unwrap() = Some(Ok(Outcome::Listed(vec![ls_providers::Choice {
        value: "srv-a".into(),
        label: "api".into(),
    }])));
    let got =
        s.w.anonymous()
            .dev(s.org)
            .get(&format!("/v1/connections/{conn}/options/service_id"))
            .await
            .expect(StatusCode::OK)
            .body;
    assert_eq!(got, json!({ "items": [{ "id": "srv-a", "name": "api" }] }));
    // The run is a check row naming the field, with the connection's own sign-in and reach.
    let mut c = s.w.pg.admin().await;
    let (field, creds, outcome): (Option<String>, String, Option<String>) = sql::query_as(
        "SELECT options_field, credentials::text, outcome FROM integration_checks \
         WHERE org_id = $1 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(s.org)
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert_eq!(field.as_deref(), Some("service_id"));
    assert!(creds.contains(&s.token_secret.to_string()));
    assert_eq!(outcome.as_deref(), Some("ok"));
    // A gateway that only checks (older than pickers) listed nothing: that is an error, not an empty list.
    *s.checks.next.lock().unwrap() = Some(Ok(Outcome::Passed));
    s.w.anonymous()
        .dev(s.org)
        .get(&format!("/v1/connections/{conn}/options/service_id"))
        .await
        .expect(StatusCode::SERVICE_UNAVAILABLE);
    // A field with no picker, and a refusal, answer plainly.
    s.w.anonymous()
        .dev(s.org)
        .get(&format!("/v1/connections/{conn}/options/nope"))
        .await
        .expect(StatusCode::NOT_FOUND);
    *s.checks.next.lock().unwrap() = Some(Ok(Outcome::Failed("auth".into())));
    s.w.anonymous()
        .dev(s.org)
        .get(&format!("/v1/connections/{conn}/options/service_id"))
        .await
        .expect(StatusCode::UNPROCESSABLE_ENTITY);
    // Another workspace cannot list through it.
    s.w.anonymous()
        .dev(s.other)
        .get(&format!("/v1/connections/{conn}/options/service_id"))
        .await
        .expect(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_github_connection_lists_repository_numbers_and_one_repositorys_environments() {
    let s = setup("int-trust-lists").await;
    let made =
        s.w.anonymous()
            .dev(s.org)
            .post(
                "/v1/connections",
                json!({
                    "project_id": s.project,
                    "name": "GitHub",
                    "provider": "github",
                    "auth_method": "api-key",
                    "credentials": { "token": { "secret_id": s.token_secret } },
                }),
            )
            .await
            .expect(StatusCode::CREATED);
    let conn = made.body["id"].as_str().unwrap().to_owned();
    let get = async |path: &str| {
        s.w.anonymous()
            .dev(s.org)
            .get(&format!("/v1/connections/{conn}/options/{path}"))
            .await
    };
    // Refused before anything is asked of GitHub: no repository, one that is a path, or one where it means nothing.
    for path in [
        "environment",
        "environment?repository=shop",
        "environment?repository=acme/..",
        "environment?repository=acme/shop/../x",
        "repository_id?repository=acme/shop",
    ] {
        get(path).await.expect(StatusCode::BAD_REQUEST);
    }
    let answer = |value: &str, label: &str| {
        *s.checks.next.lock().unwrap() = Some(Ok(Outcome::Listed(vec![ls_providers::Choice {
            value: value.into(),
            label: label.into(),
        }])));
    };
    answer("712345678", "acme/shop");
    assert_eq!(
        get("repository_id").await.expect(StatusCode::OK).body,
        json!({ "items": [{ "id": "712345678", "name": "acme/shop" }] })
    );
    answer("production", "production");
    get("environment?repository=acme/shop")
        .await
        .expect(StatusCode::OK);
    let mut c = s.w.pg.admin().await;
    let (field, scope): (Option<String>, String) = sql::query_as(
        "SELECT options_field, scope::text FROM integration_checks \
         WHERE org_id = $1 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(s.org)
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert_eq!(field.as_deref(), Some("environment"));
    let scope: serde_json::Value = serde_json::from_str(&scope).unwrap();
    assert_eq!(scope, json!({ "owner": "acme", "repository": "shop" }));
}

#[tokio::test]
async fn a_sign_in_made_for_one_target_is_checked_from_its_first_sync_on() {
    let s = setup("int-verify-target").await;
    let bb = json!({
        "project_id": s.project,
        "name": "Web repository",
        "provider": "bitbucket",
        "auth_method": "api-key",
        "credentials": { "token": { "secret_id": s.token_secret } },
    });
    // A repository's token cannot be tried before a sync names the repository: it connects, and says so.
    let made =
        s.w.anonymous()
            .dev(s.org)
            .post("/v1/connections", bb.clone())
            .await
            .expect(StatusCode::CREATED)
            .body;
    assert_eq!(made["status"], "unchecked");
    assert!(made["checked_at"].is_null() && made["status_at"].is_null());
    let one = format!("/v1/connections/{}", made["id"].as_str().unwrap());
    s.w.anonymous()
        .dev(s.org)
        .post(&format!("{one}/check"), json!({}))
        .await
        .expect(StatusCode::UNPROCESSABLE_ENTITY);
    let changed =
        s.w.anonymous()
            .dev(s.org)
            .patch(&one, json!({ "credentials": bb["credentials"] }))
            .await
            .expect(StatusCode::OK)
            .body;
    assert_eq!(changed["status"], "unchecked");
    assert!(
        s.checks.asked.lock().unwrap().is_empty(),
        "no check without its target"
    );
    // Connecting names no target at all.
    let mut named = bb.clone();
    named["check_scope"] = json!({ "workspace": "acme", "repo_slug": "web" });
    s.w.anonymous()
        .dev(s.org)
        .post("/v1/connections", named)
        .await
        .expect(StatusCode::BAD_REQUEST);
    // Its first sync does, and from then on the sign-in is checked there.
    s.w.anonymous()
        .dev(s.org)
        .post(
            "/v1/syncs",
            json!({
                "project_id": s.project,
                "environment_id": s.env,
                "connection_id": made["id"],
                "name": "Web repository",
                "scope": { "workspace": "acme", "repo_slug": "web" },
                "options": { "prefix": "", "deletion": "keep" },
            }),
        )
        .await
        .expect(StatusCode::CREATED);
    s.w.anonymous()
        .dev(s.org)
        .post(&format!("{one}/check"), json!({}))
        .await
        .expect(StatusCode::OK);
    let mut c = s.w.pg.admin().await;
    let scope: String =
        sql::query_scalar("SELECT scope::text FROM integration_checks WHERE org_id = $1")
            .bind(s.org)
            .fetch_one(&mut c)
            .await
            .unwrap();
    let scope: Value = serde_json::from_str(&scope).unwrap();
    assert_eq!(scope, json!({ "workspace": "acme", "repo_slug": "web" }));
}

/// A connection is a sign-in: GitHub, which writes to a repository, is connected and checked again without naming one.
#[tokio::test]
async fn a_connection_needs_no_repository_and_is_checked_without_one() {
    let s = setup("int-no-target").await;
    let made =
        s.w.anonymous()
            .dev(s.org)
            .post(
                "/v1/connections",
                json!({
                    "project_id": s.project,
                    "name": "GitHub",
                    "provider": "github",
                    "auth_method": "api-key",
                    "credentials": { "token": { "secret_id": s.token_secret } },
                }),
            )
            .await
            .expect(StatusCode::CREATED)
            .body;
    assert_eq!(made["status"], "ok");
    let checked =
        s.w.anonymous()
            .dev(s.org)
            .post(
                &format!("/v1/connections/{}/check", made["id"].as_str().unwrap()),
                json!({}),
            )
            .await
            .expect(StatusCode::OK)
            .body;
    assert_eq!(checked["status"], "ok");
    let mut c = s.w.pg.admin().await;
    let scopes: Vec<String> =
        sql::query_scalar("SELECT scope::text FROM integration_checks WHERE org_id = $1")
            .bind(s.org)
            .fetch_all(&mut c)
            .await
            .unwrap();
    assert_eq!(scopes, ["{}", "{}"]);
}

#[tokio::test]
async fn the_gateway_reads_a_check_once_within_the_minute_and_never_a_value() {
    let s = setup("int-check-spec").await;
    let mut c = s.w.pg.admin().await;
    let plant = async |c: &mut sql::PgConnection, age_secs: i64, outcome: Option<&str>| -> Uuid {
        sql::query_scalar(
            "INSERT INTO integration_checks (org_id, project_id, provider, auth_method, config, credentials, \
                 outcome, created_at) \
             VALUES ($1, $2, 'render', 'api-key', '{}'::jsonb, $3::jsonb, $4, now() - make_interval(secs => $5)) \
             RETURNING id",
        )
        .bind(s.org)
        .bind(s.project)
        .bind(json!({ "api_key": { "secret_id": s.token_secret } }).to_string())
        .bind(outcome)
        .bind(age_secs as f64)
        .fetch_one(c)
        .await
        .unwrap()
    };
    let waiting = plant(&mut c, 0, None).await;
    let answered = plant(&mut c, 0, Some("ok")).await;
    let old = plant(&mut c, 120, None).await;
    let as_gateway = |org: Uuid| {
        s.w.anonymous()
            .header("authorization", &format!("Bearer {TOKEN}"))
            .header("x-locksmith-org", &org.to_string())
    };
    // Another org's header finds nothing; no token, no answer.
    as_gateway(s.other)
        .get(&format!("/internal/v1/integration-checks/{waiting}"))
        .await
        .expect(StatusCode::NOT_FOUND);
    s.w.anonymous()
        .header("x-locksmith-org", &s.org.to_string())
        .get(&format!("/internal/v1/integration-checks/{waiting}"))
        .await
        .expect(StatusCode::UNAUTHORIZED);
    let spec = as_gateway(s.org)
        .get(&format!("/internal/v1/integration-checks/{waiting}"))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(spec["provider"], "render");
    assert_eq!(spec["credentials"][0]["field"], "api_key");
    assert_eq!(
        spec["credentials"][0]["secret_id"],
        s.token_secret.to_string()
    );
    assert_eq!(spec["credentials"][0]["version"], 1);
    for id in [answered, old] {
        as_gateway(s.org)
            .get(&format!("/internal/v1/integration-checks/{id}"))
            .await
            .expect(StatusCode::NOT_FOUND);
    }
    // A second read finds nothing: the first one claimed it.
    as_gateway(s.org)
        .get(&format!("/internal/v1/integration-checks/{waiting}"))
        .await
        .expect(StatusCode::NOT_FOUND);
}
