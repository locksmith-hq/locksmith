//! Sign-ins typed in and sealed.

use super::*;

#[tokio::test]
async fn a_token_typed_in_is_sealed_for_the_project_and_only_the_gateway_opens_it() {
    let s = setup("int-typed-token").await;
    let mut c = s.w.pg.admin().await;
    let key = seal_key(&s, &mut c).await;
    let token = Uuid::from_u128(0x0198_c0de_7777_7000_8000_0000_0000_0001);
    let token_ref = ls_control_plane::public_id::to_ref(token);
    let sealed = |credential_ref: &str, key: Uuid| {
        json!({
            "credential_ref": credential_ref,
            "key_ref": ls_control_plane::public_id::to_ref(key),
            "ciphertext": blob(1, Uuid::from_u128(0xd0d0), 72),
            "wrapped_dek": blob(4, key, 1188),
        })
    };
    let path = format!("/v1/projects/{}/integration-credentials", s.project);
    let me = || s.w.anonymous().dev(s.org);
    // Sealed to another key, not sealed at all, or under a secret's id: refused, and nothing is kept.
    me().post(&path, sealed(&token_ref, Uuid::from_u128(5)))
        .await
        .expect(StatusCode::CONFLICT);
    me().post(
        &path,
        json!({ "credential_ref": token_ref, "key_ref": ls_control_plane::public_id::to_ref(key),
                "ciphertext": "cGxhaW4gdG9rZW4=", "wrapped_dek": blob(4, key, 1188) }),
    )
    .await
    .expect(StatusCode::BAD_REQUEST);
    me().post(
        &path,
        sealed(&ls_control_plane::public_id::to_ref(s.token_secret), key),
    )
    .await
    .expect(StatusCode::CONFLICT);
    assert_eq!(s.w.count("integration_credentials", s.org, "true").await, 0);
    // Stored: the answer is the ref, never a value.
    let body = me()
        .post(&path, sealed(&token_ref, key))
        .await
        .expect(StatusCode::CREATED)
        .body;
    assert_eq!(body, json!({ "credential_ref": token_ref }));
    // Once only.
    me().post(&path, sealed(&token_ref, key))
        .await
        .expect(StatusCode::CONFLICT);

    // A connection signs in with it; another project's connection cannot name it.
    let conn = json!({
        "project_id": s.project,
        "name": "Render production",
        "provider": "render",
        "auth_method": "api-key",
        "credentials": { "api_key": { "credential_ref": token_ref } },
    });
    let other_project: Uuid =
        sql::query_scalar("INSERT INTO projects (org_id, name) VALUES ($1, 'blog') RETURNING id")
            .bind(s.org)
            .fetch_one(&mut c)
            .await
            .unwrap();
    let mut elsewhere = conn.clone();
    elsewhere["project_id"] = json!(other_project);
    me().post("/v1/connections", elsewhere)
        .await
        .expect(StatusCode::BAD_REQUEST);
    let made = me()
        .post("/v1/connections", conn)
        .await
        .expect(StatusCode::CREATED)
        .body;
    assert_eq!(made["credentials"]["api_key"]["credential_ref"], token_ref);

    // The check the gateway ran read it as version 1 of the token's id.
    let check: Uuid = sql::query_scalar(
        "SELECT id FROM integration_checks WHERE org_id = $1 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(s.org)
    .fetch_one(&mut c)
    .await
    .unwrap();
    let as_gateway = |org: Uuid| {
        s.w.anonymous()
            .header("authorization", &format!("Bearer {TOKEN}"))
            .header("x-locksmith-org", &org.to_string())
    };
    sql::query("UPDATE integration_checks SET served_at = NULL, outcome = NULL WHERE id = $1")
        .bind(check)
        .execute(&mut c)
        .await
        .unwrap();
    let spec = as_gateway(s.org)
        .get(&format!("/internal/v1/integration-checks/{check}"))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(spec["credentials"][0]["secret_id"], token.to_string());
    assert_eq!(spec["credentials"][0]["version"], 1);
    // And opens it as it opens a secret's version: the sealed blobs and the workspace's wrapped seal key.
    let m = as_gateway(s.org)
        .get(&format!("/internal/v1/secrets/{token}/versions/1/material"))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(m["key_id"], format!("seal:{key}"));
    assert_eq!(m["wrapped_dek"], blob(4, key, 1188));
    assert_eq!(m["seal_key"]["environment_id"], s.org.to_string());
    for (org, version) in [(s.org, 2), (s.other, 1)] {
        as_gateway(org)
            .get(&format!(
                "/internal/v1/secrets/{token}/versions/{version}/material"
            ))
            .await
            .expect(StatusCode::NOT_FOUND);
    }

    // A token no connection or recent check names (a connect that failed) is never opened.
    let unused = Uuid::from_u128(0x0198_c0de_7777_7000_8000_0000_0000_0002);
    me().post(
        &path,
        sealed(&ls_control_plane::public_id::to_ref(unused), key),
    )
    .await
    .expect(StatusCode::CREATED);
    as_gateway(s.org)
        .get(&format!(
            "/internal/v1/secrets/{unused}/versions/1/material"
        ))
        .await
        .expect(StatusCode::NOT_FOUND);

    // No environment holds on to it: the one there was goes, and the connection still signs in.
    sql::query("DELETE FROM secrets WHERE environment_id = $1")
        .bind(s.env)
        .execute(&mut c)
        .await
        .unwrap();
    me().delete(&format!(
        "/v1/projects/{}/environments/{}",
        s.project, s.env
    ))
    .await
    .expect(StatusCode::NO_CONTENT);
    as_gateway(s.org)
        .get(&format!("/internal/v1/secrets/{token}/versions/1/material"))
        .await
        .expect(StatusCode::OK);
}

/// A project's manager, who is no workspace admin, connects a system for that project: they read the key its sign-in
/// is sealed to and store it, and nobody else of the workspace does.
#[tokio::test]
async fn a_project_manager_seals_a_sign_in_for_their_project_only() {
    let s = setup_with("int-project-seal", true).await;
    let mut c = s.w.pg.admin().await;
    let key = seal_key(&s, &mut c).await;
    for (who, role) in [
        ("hana", Some("admin")),
        ("dan", Some("developer")),
        ("mia", None),
    ] {
        let person = s.w.person(who).await;
        s.w.plant(s.org, person.id, "member").await;
        if let Some(role) = role {
            sql::query("INSERT INTO project_members (org_id, project_id, user_id, role) VALUES ($1, $2, $3, $4)")
                .bind(s.org)
                .bind(s.project)
                .bind(person.id)
                .bind(role)
                .execute(&mut c)
                .await
                .unwrap();
        }
    }
    let path = format!("/v1/projects/{}/integration-seal-key", s.project);
    let as_ = |who: &'static str| s.w.as_(who).org(s.org);
    let got = as_("hana").get(&path).await.expect(StatusCode::OK).body;
    assert_eq!(got["key_ref"], ls_control_plane::public_id::to_ref(key));
    assert_eq!(got["environment_ref"], got["org_ref"]);
    as_("dan").get(&path).await.expect(StatusCode::FORBIDDEN);
    as_("mia").get(&path).await.expect(StatusCode::NOT_FOUND);
    // The workspace's own page stays with owners and admins.
    as_("hana")
        .get("/v1/integrations/seal-key")
        .await
        .expect(StatusCode::FORBIDDEN);
    let flows = format!("/v1/projects/{}/oauth-flows", s.project);
    let flow = json!({ "provider": "gitlab" });
    as_("dan")
        .post(&flows, flow.clone())
        .await
        .expect(StatusCode::FORBIDDEN);
    as_("hana")
        .post(&flows, flow)
        .await
        .expect(StatusCode::CREATED);
}

/// A sign-in saved before migration 0168 is sealed to an environment's key. It works until it is replaced, and the
/// environment is not deleted from under it.
#[tokio::test]
async fn a_sign_in_sealed_to_an_environments_key_before_still_opens_until_it_is_replaced() {
    let s = setup("int-old-seal").await;
    let mut c = s.w.pg.admin().await;
    let old_key = environment_seal_key(&s, &mut c).await;
    let key = seal_key(&s, &mut c).await;
    let me = || s.w.anonymous().dev(s.org);
    let old = Uuid::from_u128(0x0198_c0de_7777_7000_8000_0000_0000_0011);
    let new = Uuid::from_u128(0x0198_c0de_7777_7000_8000_0000_0000_0012);
    sql::query(
        "INSERT INTO integration_credentials (id, org_id, project_id, ciphertext, wrapped_dek, key_id) \
         VALUES ($1, $2, $3, decode(repeat('0a', 72), 'hex'), decode(repeat('0b', 1188), 'hex'), $4)",
    )
    .bind(old)
    .bind(s.org)
    .bind(s.project)
    .bind(format!("seal:{old_key}"))
    .execute(&mut c)
    .await
    .unwrap();
    let with = |id: Uuid| json!({ "api_key": { "credential_ref": ls_control_plane::public_id::to_ref(id) } });
    let made = me()
        .post(
            "/v1/connections",
            json!({ "project_id": s.project, "name": "Render", "provider": "render",
                    "auth_method": "api-key", "credentials": with(old) }),
        )
        .await
        .expect(StatusCode::CREATED)
        .body;
    let m =
        s.w.anonymous()
            .header("authorization", &format!("Bearer {TOKEN}"))
            .header("x-locksmith-org", &s.org.to_string())
            .get(&format!("/internal/v1/secrets/{old}/versions/1/material"))
            .await
            .expect(StatusCode::OK)
            .body;
    assert_eq!(m["seal_key"]["environment_id"], s.env.to_string());

    sql::query("DELETE FROM secrets WHERE environment_id = $1")
        .bind(s.env)
        .execute(&mut c)
        .await
        .unwrap();
    let env_path = format!("/v1/projects/{}/environments/{}", s.project, s.env);
    let refused = me()
        .delete(&env_path)
        .await
        .expect(StatusCode::CONFLICT)
        .body;
    assert!(
        refused["detail"]
            .as_str()
            .unwrap()
            .contains("sign in to it again"),
        "{refused}"
    );
    me().post(
        &format!("/v1/projects/{}/integration-credentials", s.project),
        json!({
            "credential_ref": ls_control_plane::public_id::to_ref(new),
            "key_ref": ls_control_plane::public_id::to_ref(key),
            "ciphertext": blob(1, Uuid::from_u128(0xd0d0), 72),
            "wrapped_dek": blob(4, key, 1188),
        }),
    )
    .await
    .expect(StatusCode::CREATED);
    me().patch(
        &format!("/v1/connections/{}", made["id"].as_str().unwrap()),
        json!({ "credentials": with(new) }),
    )
    .await
    .expect(StatusCode::OK);
    me().delete(&env_path).await.expect(StatusCode::NO_CONTENT);
}
