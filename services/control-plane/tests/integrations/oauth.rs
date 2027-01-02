//! Signing in to a provider with OAuth, and GitHub App installs.

use super::*;

/// A sign-in's id, from the API's answer.
async fn flow_id(s: &Setup, v: &Value) -> Uuid {
    let mut c = s.w.pg.admin().await;
    sql::query_scalar(
        "SELECT id FROM integration_oauth_flows WHERE public_id = $1 OR id::text = $1",
    )
    .bind(v["id"].as_str().unwrap())
    .fetch_one(&mut c)
    .await
    .unwrap()
}

/// A token set the gateway sealed to `key`, as `credential_id`.
fn token_set(credential_id: Uuid, key: Uuid) -> Value {
    json!({
        "credential_id": credential_id,
        "key_id": key,
        "ciphertext": blob(1, Uuid::from_u128(0xd0d1), 96),
        "wrapped_dek": blob(4, key, 1188),
    })
}

#[tokio::test]
async fn an_oauth_sign_in_keeps_a_sealed_token_set_that_only_an_oauth_connection_to_its_provider_uses()
 {
    use base64::Engine as _;
    use sha2::Digest as _;
    let s = setup("int-oauth").await;
    let mut c = s.w.pg.admin().await;
    let key = seal_key(&s, &mut c).await;
    let me = || s.w.anonymous().dev(s.org);
    let as_gateway = |org: Uuid| {
        s.w.anonymous()
            .header("authorization", &format!("Bearer {TOKEN}"))
            .header("x-locksmith-org", &org.to_string())
    };

    // Only providers with an OAuth sign-in and an app at the gateway (render has an app but signs in by key only).
    let apps = me()
        .get("/v1/integrations/oauth-apps")
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(apps, json!({ "providers": ["github", "gitlab"] }));
    let flows = format!("/v1/projects/{}/oauth-flows", s.project);
    let start = |provider: &str| me().post(&flows, json!({ "provider": provider }));
    start("render").await.expect(StatusCode::BAD_REQUEST);
    start("bitbucket").await.expect(StatusCode::CONFLICT);
    let started = start("gitlab").await.expect(StatusCode::CREATED).body;
    let flow = flow_id(&s, &started).await;
    let url = url::Url::parse(started["start_url"].as_str().unwrap()).unwrap();
    assert_eq!(url.host_str(), Some("gw.example"));
    assert_eq!(url.path(), "/oauth/start");
    let state = url
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();
    // The state names the org for the gateway, and only its hash is kept.
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(&state)
        .unwrap();
    assert_eq!(&raw[..16], s.org.as_bytes());
    let kept: bool = sql::query_scalar(
        "SELECT state_hash = sha256(convert_to($2, 'UTF8')) FROM integration_oauth_flows WHERE id = $1",
    )
    .bind(flow)
    .bind(&state)
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert!(kept);
    let status = |flow: Uuid| async move {
        me().get(&format!("/v1/integrations/oauth-flows/{flow}"))
            .await
            .expect(StatusCode::OK)
            .body
    };
    assert_eq!(status(flow).await["status"], "pending");

    // The popup opens once, in the org the state names and with the binding only the console that started it holds;
    // then the provider sends it back once.
    let binding = started["binding"].as_str().unwrap();
    assert!(binding.len() >= 32 && binding != state);
    let body = json!({ "state": state });
    let open = json!({ "state": state, "binding": binding });
    as_gateway(s.org)
        .post(
            "/internal/v1/oauth-flows/start",
            json!({ "state": state, "binding": "not-the-binding" }),
        )
        .await
        .expect(StatusCode::NOT_FOUND);
    as_gateway(s.other)
        .post("/internal/v1/oauth-flows/start", open.clone())
        .await
        .expect(StatusCode::NOT_FOUND);
    as_gateway(s.org)
        .post("/internal/v1/oauth-flows/exchange", body.clone())
        .await
        .expect(StatusCode::NOT_FOUND);
    let st = as_gateway(s.org)
        .post("/internal/v1/oauth-flows/start", open.clone())
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(
        (st["flow_id"].as_str(), st["provider"].as_str()),
        (Some(flow.to_string().as_str()), Some("gitlab"))
    );
    as_gateway(s.org)
        .post("/internal/v1/oauth-flows/start", open)
        .await
        .expect(StatusCode::NOT_FOUND);
    let ex = as_gateway(s.org)
        .post("/internal/v1/oauth-flows/exchange", body.clone())
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(ex["environment_id"], s.org.to_string());
    let verifier = ex["code_verifier"].as_str().unwrap();
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(sha2::Sha256::digest(verifier.as_bytes()));
    assert_eq!(st["code_challenge"], challenge, "PKCE S256");
    as_gateway(s.org)
        .post("/internal/v1/oauth-flows/exchange", body)
        .await
        .expect(StatusCode::NOT_FOUND);

    // The token set must be sealed to the environment's active key.
    let credential = Uuid::from_u128(0x0198_c0de_8888_7000_8000_0000_0000_0001);
    let finish_path = format!("/internal/v1/oauth-flows/{flow}");
    let finish = |v: Value| as_gateway(s.org).put(&finish_path, v);
    finish(json!({ "token_set": token_set(credential, Uuid::from_u128(5)) }))
        .await
        .expect(StatusCode::CONFLICT);
    finish(json!({ "reason": "Provider said no" }))
        .await
        .expect(StatusCode::BAD_REQUEST);
    finish(json!({ "token_set": token_set(credential, key) }))
        .await
        .expect(StatusCode::NO_CONTENT);
    finish(json!({ "token_set": token_set(credential, key) }))
        .await
        .expect(StatusCode::NOT_FOUND);
    let done = status(flow).await;
    let credential_ref = ls_control_plane::public_id::to_ref(credential);
    assert_eq!(done["status"], "done");
    assert_eq!(done["credential_ref"], credential_ref);
    let (provider, verifier_left): (Option<String>, String) = sql::query_as(
        "SELECT t.provider, f.code_verifier FROM integration_credentials t \
         JOIN integration_oauth_flows f ON f.credential_id = t.id WHERE t.id = $1",
    )
    .bind(credential)
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert_eq!(
        (provider.as_deref(), verifier_left.as_str()),
        (Some("gitlab"), "")
    );

    // Only an OAuth sign-in to GitLab uses it, never as a plain token, and only on GitLab's own service.
    let conn = |method: &str, cred: Value, config: Value| {
        json!({
            "project_id": s.project,
            "name": "GitLab",
            "provider": "gitlab",
            "auth_method": method,
            "config": config,
            "credentials": { "token": cred },
        })
    };
    let by_ref = json!({ "credential_ref": credential_ref });
    for bad in [
        conn("api-key", by_ref.clone(), json!({})),
        conn("oauth2", json!({ "secret_id": s.token_secret }), json!({})),
        conn(
            "oauth2",
            by_ref.clone(),
            json!({ "instance_url": "https://git.attacker.example" }),
        ),
    ] {
        me().post("/v1/connections", bad)
            .await
            .expect(StatusCode::BAD_REQUEST);
    }
    let made = me()
        .post(
            "/v1/connections",
            conn(
                "oauth2",
                by_ref.clone(),
                json!({ "instance_url": "https://gitlab.com" }),
            ),
        )
        .await
        .expect(StatusCode::CREATED)
        .body;
    let connection = s.w.internal_id(made["id"].as_str().unwrap()).await;

    // Another manager of the project (a workspace admin) cannot name someone else's sign-in, on a new connection or by repointing
    // one they can edit.
    let pia = s.w.person("pia").await;
    s.w.plant(s.org, pia.id, "admin").await;
    let as_pia = || s.w.as_("pia").org(s.org);
    as_pia()
        .post(
            "/v1/connections",
            conn(
                "oauth2",
                by_ref.clone(),
                json!({ "instance_url": "https://gitlab.com" }),
            ),
        )
        .await
        .expect(StatusCode::BAD_REQUEST);
    // The signer's connection keeps naming the sign-in it already holds, so she may still edit it.
    as_pia()
        .patch(
            &format!("/v1/connections/{connection}"),
            json!({ "name": "GitLab (team)" }),
        )
        .await
        .expect(StatusCode::OK);

    me().patch(
        &format!("/v1/connections/{connection}"),
        json!({ "config": { "instance_url": "https://git.attacker.example" } }),
    )
    .await
    .expect(StatusCode::BAD_REQUEST);

    // Refresh on use: one run holds the lease; a run with a token set since replaced is told the current one.
    let lease_path = format!("/internal/v1/connections/{connection}/oauth-refresh");
    let lease = |r: &str| as_gateway(s.org).post(&lease_path, json!({ "credential_ref": r }));
    let granted = lease(&credential_ref).await.expect(StatusCode::OK).body;
    assert_eq!(
        granted,
        json!({ "status": "granted", "environment_id": s.org })
    );
    assert_eq!(
        lease(&credential_ref).await.expect(StatusCode::OK).body,
        json!({ "status": "busy" })
    );
    let next = Uuid::from_u128(0x0198_c0de_8888_7000_8000_0000_0000_0002);
    let next_ref = ls_control_plane::public_id::to_ref(next);
    let store_path = format!("/internal/v1/connections/{connection}/oauth-credential");
    let store = |replaces: &str| {
        as_gateway(s.org).put(
            &store_path,
            json!({ "replaces": replaces, "token_set": token_set(next, key) }),
        )
    };
    store(&credential_ref).await.expect(StatusCode::NO_CONTENT);
    store(&credential_ref).await.expect(StatusCode::CONFLICT);
    let now = me()
        .get(&format!("/v1/projects/{}/connections", s.project))
        .await
        .expect(StatusCode::OK)
        .body;
    let row = now["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == made["id"])
        .unwrap();
    assert_eq!(row["credentials"]["token"]["credential_ref"], next_ref);
    assert_eq!(
        lease(&credential_ref).await.expect(StatusCode::OK).body,
        json!({ "status": "replaced", "credential_ref": next_ref })
    );
    assert_eq!(
        lease(&next_ref).await.expect(StatusCode::OK).body["status"],
        "granted",
        "the lease ended with the store"
    );
    // The new token set opens as version 1 of its id, as the connection names it.
    let m = as_gateway(s.org)
        .get(&format!("/internal/v1/secrets/{next}/versions/1/material"))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(m["key_id"], format!("seal:{key}"));
    // Another org's gateway call finds nothing.
    as_gateway(s.other)
        .post(
            &format!("/internal/v1/connections/{connection}/oauth-refresh"),
            json!({ "credential_ref": next_ref }),
        )
        .await
        .expect(StatusCode::NOT_FOUND);

    // A sign-in turned down at the provider reads as failed with its reason.
    let second = start("gitlab").await.expect(StatusCode::CREATED).body;
    let flow2 = flow_id(&s, &second).await;
    let url2 = url::Url::parse(second["start_url"].as_str().unwrap()).unwrap();
    let state2 = url2
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();
    for body in [
        json!({ "state": state2, "binding": second["binding"] }),
        json!({ "state": state2 }),
    ] {
        let route = if body.get("binding").is_some() {
            "start"
        } else {
            "exchange"
        };
        as_gateway(s.org)
            .post(&format!("/internal/v1/oauth-flows/{route}"), body)
            .await
            .expect(StatusCode::OK);
    }
    as_gateway(s.org)
        .put(
            &format!("/internal/v1/oauth-flows/{flow2}"),
            json!({ "reason": "denied" }),
        )
        .await
        .expect(StatusCode::NO_CONTENT);
    let failed = status(flow2).await;
    assert_eq!(
        (failed["status"].as_str(), failed["reason"].as_str()),
        (Some("failed"), Some("denied"))
    );
    assert!(failed.get("credential_ref").is_none());
}

#[tokio::test]
async fn a_github_app_install_is_used_only_by_a_github_app_connection_to_github_com() {
    let s = setup("int-github-app").await;
    let mut c = s.w.pg.admin().await;
    let key = seal_key(&s, &mut c).await;
    let me = || s.w.anonymous().dev(s.org);
    let as_gateway = || {
        s.w.anonymous()
            .header("authorization", &format!("Bearer {TOKEN}"))
            .header("x-locksmith-org", &s.org.to_string())
    };
    let started = me()
        .post(
            &format!("/v1/projects/{}/oauth-flows", s.project),
            json!({ "provider": "github" }),
        )
        .await
        .expect(StatusCode::CREATED)
        .body;
    let flow = flow_id(&s, &started).await;
    let url = url::Url::parse(started["start_url"].as_str().unwrap()).unwrap();
    let state = url
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();
    as_gateway()
        .post(
            "/internal/v1/oauth-flows/start",
            json!({ "state": state, "binding": started["binding"] }),
        )
        .await
        .expect(StatusCode::OK);
    as_gateway()
        .post(
            "/internal/v1/oauth-flows/exchange",
            json!({ "state": state }),
        )
        .await
        .expect(StatusCode::OK);
    let credential = Uuid::from_u128(0x0198_c0de_9999_7000_8000_0000_0000_0001);
    as_gateway()
        .put(
            &format!("/internal/v1/oauth-flows/{flow}"),
            json!({ "token_set": token_set(credential, key) }),
        )
        .await
        .expect(StatusCode::NO_CONTENT);
    let by_ref = json!({ "credential_ref": ls_control_plane::public_id::to_ref(credential) });
    let conn = |method: &str, cred: Value, config: Value| {
        json!({
            "project_id": s.project,
            "name": "GitHub",
            "provider": "github",
            "auth_method": method,
            "config": config,
            "credentials": { "token": cred },
        })
    };
    // Never as a typed token, never from a project secret, never toward another host than GitHub's own API.
    for bad in [
        conn("api-key", by_ref.clone(), json!({})),
        conn(
            "github-app",
            json!({ "secret_id": s.token_secret }),
            json!({}),
        ),
        conn(
            "github-app",
            by_ref.clone(),
            json!({ "api_url": "https://github.attacker.example/api/v3" }),
        ),
    ] {
        me().post("/v1/connections", bad)
            .await
            .expect(StatusCode::BAD_REQUEST);
    }
    me().post("/v1/connections", conn("github-app", by_ref, json!({})))
        .await
        .expect(StatusCode::CREATED);
}

#[tokio::test]
async fn an_oauth_sign_in_for_the_workspace_is_sealed_to_its_own_key() {
    let s = setup("int-oauth-workspace").await;
    let mut c = s.w.pg.admin().await;
    let of_env = environment_seal_key(&s, &mut c).await;
    let key = seal_key(&s, &mut c).await;
    let me = || s.w.anonymous().dev(s.org);
    let gateway = || {
        s.w.anonymous()
            .header("authorization", &format!("Bearer {TOKEN}"))
            .header("x-locksmith-org", &s.org.to_string())
    };
    let started = me()
        .post(
            "/v1/integrations/oauth-flows",
            json!({ "provider": "gitlab" }),
        )
        .await
        .expect(StatusCode::CREATED)
        .body;
    let flow = flow_id(&s, &started).await;
    let url = url::Url::parse(started["start_url"].as_str().unwrap()).unwrap();
    let state = url
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();
    gateway()
        .post(
            "/internal/v1/oauth-flows/start",
            json!({ "state": state, "binding": started["binding"] }),
        )
        .await
        .expect(StatusCode::OK);
    let ex = gateway()
        .post(
            "/internal/v1/oauth-flows/exchange",
            json!({ "state": state }),
        )
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(ex["environment_id"], s.org.to_string());
    let credential = Uuid::from_u128(0x0198_c0de_aaaa_7000_8000_0000_0000_0001);
    let finish = async |key: Uuid| {
        gateway()
            .put(
                &format!("/internal/v1/oauth-flows/{flow}"),
                json!({ "token_set": token_set(credential, key) }),
            )
            .await
    };
    // An environment's key is not the workspace's.
    finish(of_env).await.expect(StatusCode::CONFLICT);
    finish(key).await.expect(StatusCode::NO_CONTENT);
    let done = me()
        .get(&format!("/v1/integrations/oauth-flows/{flow}"))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(done["status"], "done");
    let conn = |project: Option<Uuid>| {
        json!({
            "project_id": project,
            "name": "GitLab",
            "provider": "gitlab",
            "auth_method": "oauth2",
            "credentials": { "token": { "credential_ref": done["credential_ref"] } },
        })
    };
    me().post("/v1/connections", conn(Some(s.project)))
        .await
        .expect(StatusCode::BAD_REQUEST);
    let made = me()
        .post("/v1/connections", conn(None))
        .await
        .expect(StatusCode::CREATED)
        .body;
    let id = s.w.internal_id(made["id"].as_str().unwrap()).await;
    // Its token set is refreshed under the same key.
    let lease = gateway()
        .post(
            &format!("/internal/v1/connections/{id}/oauth-refresh"),
            json!({ "credential_ref": done["credential_ref"] }),
        )
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(lease["status"], "granted");
    assert_eq!(lease["environment_id"], s.org.to_string());
    gateway()
        .put(
            &format!("/internal/v1/connections/{id}/oauth-credential"),
            json!({
                "replaces": done["credential_ref"],
                "token_set": token_set(Uuid::from_u128(0x0198_c0de_aaaa_7000_8000_0000_0000_0002), key),
            }),
        )
        .await
        .expect(StatusCode::NO_CONTENT);
}

/// A sign-in nobody finished ends, and its code verifier goes with it.
#[tokio::test]
async fn a_provider_sign_in_nobody_finished_ends_without_its_verifier() {
    let s = setup("int-oauth-left").await;
    let mut c = s.w.pg.admin().await;
    seal_key(&s, &mut c).await;
    let path = format!("/v1/projects/{}/oauth-flows", s.project);
    let start = async || {
        let r =
            s.w.anonymous()
                .dev(s.org)
                .post(&path, json!({ "provider": "gitlab" }));
        flow_id(&s, &r.await.expect(StatusCode::CREATED).body).await
    };
    let (left, fresh) = (start().await, start().await);
    s.w.exec(
        "UPDATE integration_oauth_flows SET created_at = now() - interval '11 minutes' WHERE id = $1",
        &[left],
    )
    .await;
    let db = s.w.pg.app_db(Default::default());
    ls_control_plane::notify::fanout::run_org(&db, s.org, false).await;
    let rows: Vec<(Uuid, String, Option<String>, bool)> = sql::query_as(
        "SELECT id, status, reason, code_verifier = '' FROM integration_oauth_flows ORDER BY created_at",
    )
    .fetch_all(&mut c)
    .await
    .unwrap();
    assert_eq!(
        rows,
        [
            (left, "failed".to_owned(), Some("expired".to_owned()), true),
            (fresh, "created".to_owned(), None, false),
        ]
    );
}
