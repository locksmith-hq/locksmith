//! Connections that several projects or the workspace use.

use super::*;

#[tokio::test]
async fn a_connection_shared_with_another_project_serves_its_syncs_and_stays_its_homes() {
    let s = setup("int-share").await;
    let conn = make_project_connection(&s).await;
    let public = s.w.public_id("integration_connections", conn).await;
    let mut c = s.w.pg.admin().await;
    let mut project = async |name: &str| -> (Uuid, Uuid) {
        let p: Uuid =
            sql::query_scalar("INSERT INTO projects (org_id, name) VALUES ($1, $2) RETURNING id")
                .bind(s.org)
                .bind(name)
                .fetch_one(&mut c)
                .await
                .unwrap();
        let e: Uuid = sql::query_scalar(
            "INSERT INTO environments (org_id, project_id, name) VALUES ($1, $2, 'prod') RETURNING id",
        )
        .bind(s.org)
        .bind(p)
        .fetch_one(&mut c)
        .await
        .unwrap();
        (p, e)
    };
    let (web, web_env) = project("web").await;
    let (ops, ops_env) = project("ops").await;
    let foreign: Uuid =
        sql::query_scalar("INSERT INTO projects (org_id, name) VALUES ($1, 'theirs') RETURNING id")
            .bind(s.other)
            .fetch_one(&mut c)
            .await
            .unwrap();
    let uri = format!("/v1/connections/{public}/projects");
    let share = async |ids: Value| {
        s.w.anonymous()
            .dev(s.org)
            .put(&uri, json!({ "project_ids": ids }))
            .await
    };
    let sync_in = async |p: Uuid, e: Uuid| {
        s.w.anonymous()
            .dev(s.org)
            .post(
                "/v1/syncs",
                json!({
                    "project_id": p,
                    "environment_id": e,
                    "connection_id": conn,
                    "name": "Web service",
                    "scope": { "service_id": "srv-abc123" },
                    "options": { "prefix": "", "deletion": "keep" },
                }),
            )
            .await
    };
    let listed = async |p: Uuid| -> Vec<Value> {
        s.w.anonymous()
            .dev(s.org)
            .get(&format!("/v1/projects/{p}/connections"))
            .await
            .expect(StatusCode::OK)
            .body["items"]
            .as_array()
            .unwrap()
            .clone()
    };

    // Not shared yet: another project neither lists it nor syncs with it.
    assert!(listed(web).await.is_empty());
    sync_in(web, web_env).await.expect(StatusCode::BAD_REQUEST);

    // Shared with web: listed there, still home in its own project, and web's syncs use it.
    let got = share(json!([web])).await.expect(StatusCode::OK).body;
    assert_eq!(got["shared_with"], json!([web]));
    assert_eq!(got["project_id"], json!(s.project));
    let there = listed(web).await;
    assert_eq!(there.len(), 1);
    assert_eq!(there[0]["id"], json!(conn));
    sync_in(web, web_env).await.expect(StatusCode::CREATED);
    // ops is not on the list.
    sync_in(ops, ops_env).await.expect(StatusCode::BAD_REQUEST);

    // Its own project, a project of another workspace, or a member who manages nothing: refused.
    share(json!([s.project]))
        .await
        .expect(StatusCode::BAD_REQUEST);
    share(json!([web, foreign]))
        .await
        .expect(StatusCode::BAD_REQUEST);
    let mia = s.w.person("mia").await;
    s.w.plant(s.org, mia.id, "member").await;
    s.w.as_("mia")
        .org(s.org)
        .put(&uri, json!({ "project_ids": [web, ops] }))
        .await
        .expect(StatusCode::FORBIDDEN);

    // Only the home project changes it: web cannot be taken off while its sync runs on it.
    share(json!([ops])).await.expect(StatusCode::CONFLICT);
    assert_eq!(listed(web).await.len(), 1);
    sql::query("DELETE FROM integration_syncs WHERE project_id = $1")
        .bind(web)
        .execute(&mut c)
        .await
        .unwrap();
    let got = share(json!([ops])).await.expect(StatusCode::OK).body;
    assert_eq!(got["shared_with"], json!([ops]));
    assert!(listed(web).await.is_empty());

    // Each change is in the audit log, naming the project it was shared with or taken from.
    let ledger = s.w.ledger(s.org).await;
    let kinds: Vec<&str> = ledger
        .iter()
        .map(|e| e.0.as_str())
        .filter(|k| k.starts_with("integration.connection_") && k.contains("shared"))
        .collect();
    assert_eq!(
        kinds,
        [
            "integration.connection_shared",
            "integration.connection_shared",
            "integration.connection_unshared"
        ]
    );

    // A project deleted drops its share; `deleted_rows` keeps it.
    s.w.anonymous()
        .dev(s.org)
        .delete(&format!("/v1/projects/{ops}"))
        .await
        .expect(StatusCode::NO_CONTENT);
    let kept: i64 = sql::query_scalar(
        "SELECT count(*) FROM deleted_rows WHERE table_name = 'integration_connection_projects'",
    )
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert!(kept >= 2);
    let got =
        s.w.anonymous()
            .dev(s.org)
            .get(&format!("/v1/projects/{}/connections", s.project))
            .await;
    assert_eq!(
        got.expect(StatusCode::OK).body["items"][0]["shared_with"],
        json!([])
    );

    // A sync left on a connection that is no longer shared with its project (a race the lock prevents) is never
    // served to the gateway.
    let stray: Uuid = sql::query_scalar(
        "INSERT INTO integration_syncs (org_id, project_id, environment_id, connection_id, name, scope, options, \
             state, last_run_at) \
         VALUES ($1, $2, $3, $4, 'stray', '{\"service_id\":\"srv-abc123\"}', '{}', 'running', now()) RETURNING id",
    )
    .bind(s.org)
    .bind(web)
    .bind(web_env)
    .bind(conn)
    .fetch_one(&mut c)
    .await
    .unwrap();
    s.w.anonymous()
        .header("authorization", &format!("Bearer {TOKEN}"))
        .header("x-locksmith-org", &s.org.to_string())
        .get(&format!("/internal/v1/syncs/{stray}/spec"))
        .await
        .expect(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn only_managers_of_a_project_that_uses_a_shared_connection_check_it_and_only_its_homes_change_it()
 {
    let s = setup_with("int-share-roles", true).await;
    let conn = make_project_connection(&s).await;
    let public = s.w.public_id("integration_connections", conn).await;
    let mut c = s.w.pg.admin().await;
    let mut project = async |name: &str| -> (Uuid, Uuid) {
        let p: Uuid =
            sql::query_scalar("INSERT INTO projects (org_id, name) VALUES ($1, $2) RETURNING id")
                .bind(s.org)
                .bind(name)
                .fetch_one(&mut c)
                .await
                .unwrap();
        let e: Uuid = sql::query_scalar(
            "INSERT INTO environments (org_id, project_id, name) VALUES ($1, $2, 'prod') RETURNING id",
        )
        .bind(s.org)
        .bind(p)
        .fetch_one(&mut c)
        .await
        .unwrap();
        (p, e)
    };
    let (web, web_env) = project("web").await;
    let (ops, _) = project("ops").await;
    // pia manages web, oscar manages ops, hana manages the connection's home project only.
    let admin_of = async |who: &str, p: Uuid| {
        let person = s.w.person(who).await;
        s.w.plant(s.org, person.id, "member").await;
        sql::query("INSERT INTO project_members (org_id, project_id, user_id, role) VALUES ($1, $2, $3, 'admin')")
            .bind(s.org)
            .bind(p)
            .bind(person.id)
            .execute(&mut s.w.pg.admin().await)
            .await
            .unwrap();
    };
    admin_of("pia", web).await;
    admin_of("oscar", ops).await;
    admin_of("hana", s.project).await;
    let check = format!("/v1/connections/{public}/check");
    let as_ = |who: &'static str| s.w.as_(who).org(s.org);

    // Shared with web, with a sync there.
    s.w.anonymous()
        .dev(s.org)
        .put(
            &format!("/v1/connections/{public}/projects"),
            json!({ "project_ids": [web] }),
        )
        .await
        .expect(StatusCode::OK);
    s.w.anonymous()
        .dev(s.org)
        .post(
            "/v1/syncs",
            json!({
                "project_id": web,
                "environment_id": web_env,
                "connection_id": conn,
                "name": "Web service",
                "scope": { "service_id": "srv-abc123" },
                "options": { "prefix": "", "deletion": "keep" },
            }),
        )
        .await
        .expect(StatusCode::CREATED);

    // web's manager checks it; ops's manager, whose project it is not shared with, cannot (a project one cannot open
    // reads as not found).
    as_("pia")
        .post(&check, json!({}))
        .await
        .expect(StatusCode::OK);
    as_("oscar")
        .post(&check, json!({}))
        .await
        .expect(StatusCode::NOT_FOUND);
    // web's manager neither changes, shares nor removes it: that is its home project's.
    as_("pia")
        .patch(
            &format!("/v1/connections/{public}"),
            json!({ "name": "Mine now" }),
        )
        .await
        .expect(StatusCode::NOT_FOUND);
    as_("pia")
        .delete(&format!("/v1/connections/{public}"))
        .await
        .expect(StatusCode::NOT_FOUND);
    // The home project's manager, who does not manage web, can neither take web off nor remove the connection with
    // web's sync on it.
    as_("hana")
        .put(
            &format!("/v1/connections/{public}/projects"),
            json!({ "project_ids": [] }),
        )
        .await
        .expect(StatusCode::NOT_FOUND);
    as_("hana")
        .delete(&format!("/v1/connections/{public}"))
        .await
        .expect(StatusCode::NOT_FOUND);
    as_("hana")
        .post(&check, json!({}))
        .await
        .expect(StatusCode::OK);

    // Taken off web's list: web's manager can no longer check it.
    sql::query("DELETE FROM integration_syncs WHERE project_id = $1")
        .bind(web)
        .execute(&mut c)
        .await
        .unwrap();
    s.w.anonymous()
        .dev(s.org)
        .put(
            &format!("/v1/connections/{public}/projects"),
            json!({ "project_ids": [] }),
        )
        .await
        .expect(StatusCode::OK);
    as_("pia")
        .post(&check, json!({}))
        .await
        .expect(StatusCode::NOT_FOUND);
    // With no sync left elsewhere, the home project's manager removes it.
    as_("hana")
        .delete(&format!("/v1/connections/{public}"))
        .await
        .expect(StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn a_connection_for_the_whole_workspace_serves_every_project_and_only_admins_widen_it() {
    let s = setup_with("int-workspace", true).await;
    let mut c = s.w.pg.admin().await;
    let mut project = async |name: &str| -> (Uuid, Uuid) {
        let p: Uuid =
            sql::query_scalar("INSERT INTO projects (org_id, name) VALUES ($1, $2) RETURNING id")
                .bind(s.org)
                .bind(name)
                .fetch_one(&mut c)
                .await
                .unwrap();
        let e: Uuid = sql::query_scalar(
            "INSERT INTO environments (org_id, project_id, name) VALUES ($1, $2, 'prod') RETURNING id",
        )
        .bind(s.org)
        .bind(p)
        .fetch_one(&mut c)
        .await
        .unwrap();
        (p, e)
    };
    let (web, web_env) = project("web").await;
    // hana manages the home project and oscar manages ops; both are members, not workspace admins.
    let admin_of = async |who: &str, p: Uuid| {
        let person = s.w.person(who).await;
        s.w.plant(s.org, person.id, "member").await;
        sql::query("INSERT INTO project_members (org_id, project_id, user_id, role) VALUES ($1, $2, $3, 'admin')")
            .bind(s.org)
            .bind(p)
            .bind(person.id)
            .execute(&mut s.w.pg.admin().await)
            .await
            .unwrap();
    };
    admin_of("hana", s.project).await;
    let as_ = |who: &'static str| s.w.as_(who).org(s.org);

    // One added for a project is that project's only, an admin's too, unless they ask for every project.
    let mut wide = connection(&s);
    let own =
        s.w.anonymous()
            .dev(s.org)
            .post("/v1/connections", wide.clone())
            .await
            .expect(StatusCode::CREATED)
            .body;
    assert_eq!(own["all_projects"], json!(false));
    s.w.anonymous()
        .dev(s.org)
        .delete(&format!("/v1/connections/{}", own["id"].as_str().unwrap()))
        .await
        .expect(StatusCode::NO_CONTENT);
    wide["all_projects"] = json!(true);
    let body =
        s.w.anonymous()
            .dev(s.org)
            .post("/v1/connections", wide)
            .await
            .expect(StatusCode::CREATED)
            .body;
    assert_eq!(body["all_projects"], json!(true));
    assert_eq!(body["shared_with"], json!([]));
    let public = body["id"].as_str().unwrap().to_owned();
    let conn = s.w.internal_id(&public).await;
    let listed = async |p: Uuid| -> Vec<Value> {
        s.w.anonymous()
            .dev(s.org)
            .get(&format!("/v1/projects/{p}/connections"))
            .await
            .expect(StatusCode::OK)
            .body["items"]
            .as_array()
            .unwrap()
            .clone()
    };
    let sync_in = async |p: Uuid, e: Uuid| {
        s.w.anonymous()
            .dev(s.org)
            .post(
                "/v1/syncs",
                json!({
                    "project_id": p,
                    "environment_id": e,
                    "connection_id": conn,
                    "name": "Web service",
                    "scope": { "service_id": "srv-abc123" },
                    "options": { "prefix": "", "deletion": "keep" },
                }),
            )
            .await
    };
    assert_eq!(listed(web).await.len(), 1);
    sync_in(web, web_env).await.expect(StatusCode::CREATED);
    // A project made later has it too, and its manager may check it.
    let (ops, ops_env) = project("ops").await;
    admin_of("oscar", ops).await;
    assert_eq!(listed(ops).await[0]["id"], json!(public));
    sync_in(ops, ops_env).await.expect(StatusCode::CREATED);
    let check = format!("/v1/connections/{public}/check");
    as_("oscar")
        .post(&check, json!({}))
        .await
        .expect(StatusCode::OK);
    // A project of another workspace never sees it.
    let theirs: Uuid =
        sql::query_scalar("INSERT INTO projects (org_id, name) VALUES ($1, 'theirs') RETURNING id")
            .bind(s.other)
            .fetch_one(&mut c)
            .await
            .unwrap();
    assert!(
        s.w.anonymous()
            .dev(s.other)
            .get(&format!("/v1/projects/{theirs}/connections"))
            .await
            .expect(StatusCode::OK)
            .body["items"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // Only admins widen or narrow it, even the home project's manager.
    let projects = format!("/v1/connections/{public}/projects");
    let mut mine = connection(&s);
    mine["name"] = json!("Hana's");
    mine["all_projects"] = json!(true);
    as_("hana")
        .post("/v1/connections", mine.clone())
        .await
        .expect(StatusCode::FORBIDDEN);
    mine.as_object_mut().unwrap().remove("all_projects");
    let hers = as_("hana")
        .post("/v1/connections", mine)
        .await
        .expect(StatusCode::CREATED)
        .body;
    assert_eq!(hers["all_projects"], json!(false));
    as_("hana")
        .put(
            &format!("/v1/connections/{}/projects", hers["id"].as_str().unwrap()),
            json!({ "project_ids": [], "all_projects": true }),
        )
        .await
        .expect(StatusCode::FORBIDDEN);
    as_("hana")
        .put(
            &projects,
            json!({ "project_ids": [], "all_projects": false }),
        )
        .await
        .expect(StatusCode::FORBIDDEN);

    // Narrowed while web and ops have syncs on it: refused until each keeps it or its syncs go.
    s.w.anonymous()
        .dev(s.org)
        .put(
            &projects,
            json!({ "project_ids": [web], "all_projects": false }),
        )
        .await
        .expect(StatusCode::CONFLICT);
    sql::query("DELETE FROM integration_syncs WHERE project_id = $1")
        .bind(ops)
        .execute(&mut c)
        .await
        .unwrap();
    let got =
        s.w.anonymous()
            .dev(s.org)
            .put(
                &projects,
                json!({ "project_ids": [web], "all_projects": false }),
            )
            .await
            .expect(StatusCode::OK)
            .body;
    assert_eq!(got["all_projects"], json!(false));
    assert_eq!(got["shared_with"], json!([web]));
    assert!(listed(ops).await.is_empty());
    sync_in(ops, ops_env).await.expect(StatusCode::BAD_REQUEST);
    as_("oscar")
        .post(&check, json!({}))
        .await
        .expect(StatusCode::NOT_FOUND);
    let ledger = s.w.ledger(s.org).await;
    let changed = ledger
        .iter()
        .filter(|e| e.0 == "integration.connection_changed")
        .count();
    assert_eq!(changed, 1);
}

#[tokio::test]
async fn a_connection_needs_no_project_and_only_owners_and_admins_manage_it() {
    let s = setup_with("int-no-project", true).await;
    let mut c = s.w.pg.admin().await;
    // Another workspace, with no project at all.
    let org = s.other;
    let me = || s.w.anonymous().dev(org);
    let as_gateway = |org: Uuid| {
        s.w.anonymous()
            .header("authorization", &format!("Bearer {TOKEN}"))
            .header("x-locksmith-org", &org.to_string())
    };
    let key: Uuid = sql::query_scalar(
        "INSERT INTO environment_seal_keys (org_id, public_key, wrapped_private_key, wrap_key_id, signature, \
             signing_key_id) \
         VALUES ($1, decode(repeat('01', 1216), 'hex'), decode(repeat('02', 120), 'hex'), 'gateway:v1', \
             decode(repeat('03', 3373), 'hex'), 'core:v1') RETURNING id",
    )
    .bind(org)
    .fetch_one(&mut c)
    .await
    .unwrap();
    let token = Uuid::from_u128(0x0198_c0de_9999_7000_8000_0000_0000_0001);
    let token_ref = ls_control_plane::public_id::to_ref(token);
    let sealed = |key: Uuid| {
        json!({
            "credential_ref": token_ref,
            "key_ref": ls_control_plane::public_id::to_ref(key),
            "ciphertext": blob(1, Uuid::from_u128(0xd0d2), 72),
            "wrapped_dek": blob(4, key, 1188),
        })
    };
    me().post("/v1/integrations/credentials", sealed(Uuid::from_u128(5)))
        .await
        .expect(StatusCode::CONFLICT);
    me().post("/v1/integrations/credentials", sealed(key))
        .await
        .expect(StatusCode::CREATED);

    let conn = |name: &str, credential: Value| {
        json!({
            "name": name,
            "provider": "render",
            "auth_method": "api-key",
            "credentials": { "api_key": credential },
        })
    };
    let typed = || json!({ "credential_ref": token_ref });
    let made = me()
        .post("/v1/connections", conn("Render", typed()))
        .await
        .expect(StatusCode::CREATED)
        .body;
    assert_eq!(made["project_id"], Value::Null);
    assert_eq!(made["all_projects"], json!(true));
    let public = made["id"].as_str().unwrap().to_owned();
    let id = s.w.internal_id(&public).await;
    // One name, one connection: the workspace's have no project to tell them apart.
    me().post("/v1/connections", conn("Render", typed()))
        .await
        .expect(StatusCode::CONFLICT);
    let list = me()
        .get("/v1/connections")
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    // The gateway opens the token with the workspace's key, bound to the org's id.
    let m = as_gateway(org)
        .get(&format!("/internal/v1/secrets/{token}/versions/1/material"))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(m["key_id"], format!("seal:{key}"));
    assert_eq!(m["seal_key"]["environment_id"], org.to_string());
    as_gateway(s.org)
        .get(&format!("/internal/v1/secrets/{token}/versions/1/material"))
        .await
        .expect(StatusCode::NOT_FOUND);

    // A project made later uses it, and its manager can neither change nor remove it.
    let (project, env): (Uuid, Uuid) = sql::query_as(
        "WITH p AS (INSERT INTO projects (org_id, name) VALUES ($1, 'later') RETURNING id) \
         SELECT id, uuidv7() FROM p",
    )
    .bind(org)
    .fetch_one(&mut c)
    .await
    .unwrap();
    sql::query(
        "INSERT INTO environments (id, org_id, project_id, name) VALUES ($1, $2, $3, 'prod')",
    )
    .bind(env)
    .bind(org)
    .bind(project)
    .execute(&mut c)
    .await
    .unwrap();
    let secret: Uuid = sql::query_scalar(
        "INSERT INTO secrets (org_id, project_id, environment_id, name) VALUES ($1, $2, $3, 'K') RETURNING id",
    )
    .bind(org)
    .bind(project)
    .bind(env)
    .fetch_one(&mut c)
    .await
    .unwrap();
    let hana = s.w.person("hana").await;
    s.w.plant(org, hana.id, "member").await;
    sql::query("INSERT INTO project_members (org_id, project_id, user_id, role) VALUES ($1, $2, $3, 'admin')")
        .bind(org)
        .bind(project)
        .bind(hana.id)
        .execute(&mut c)
        .await
        .unwrap();
    let as_hana = || s.w.as_("hana").org(org);
    let seen = as_hana()
        .get(&format!("/v1/projects/{project}/connections"))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(seen["items"][0]["id"], public);
    let path = format!("/v1/connections/{id}");
    as_hana()
        .post(&format!("{path}/check"), json!({}))
        .await
        .expect(StatusCode::OK);
    as_hana()
        .patch(&path, json!({ "name": "Mine" }))
        .await
        .expect(StatusCode::FORBIDDEN);
    as_hana().delete(&path).await.expect(StatusCode::FORBIDDEN);
    as_hana()
        .put(
            &format!("{path}/projects"),
            json!({ "project_ids": [project] }),
        )
        .await
        .expect(StatusCode::FORBIDDEN);
    as_hana()
        .get("/v1/connections")
        .await
        .expect(StatusCode::FORBIDDEN);
    as_hana()
        .post("/v1/integrations/credentials", sealed(key))
        .await
        .expect(StatusCode::FORBIDDEN);
    as_hana()
        .post(
            "/v1/integrations/oauth-flows",
            json!({ "provider": "gitlab" }),
        )
        .await
        .expect(StatusCode::FORBIDDEN);
    as_hana()
        .post("/v1/connections", conn("Hers", typed()))
        .await
        .expect(StatusCode::FORBIDDEN);
    // Nor may a project's connection borrow the workspace's token, or the workspace's a project's secret.
    let mut hers = conn("Hers", typed());
    hers["project_id"] = json!(project);
    as_hana()
        .post("/v1/connections", hers)
        .await
        .expect(StatusCode::BAD_REQUEST);
    me().post(
        "/v1/connections",
        conn("By secret", json!({ "secret_id": secret })),
    )
    .await
    .expect(StatusCode::BAD_REQUEST);

    // Narrowed to a list, it is out of reach of a project off the list, whose sync stops it from being narrowed.
    let sync = as_hana()
        .post(
            "/v1/syncs",
            json!({ "project_id": project, "environment_id": env, "connection_id": id, "name": "s",
                    "scope": { "service_id": "srv-abc123" } }),
        )
        .await
        .expect(StatusCode::CREATED)
        .body;
    let narrow = async |ids: Value| {
        me().put(
            &format!("{path}/projects"),
            json!({ "project_ids": ids, "all_projects": false }),
        )
        .await
    };
    narrow(json!([])).await.expect(StatusCode::CONFLICT);
    let body = narrow(json!([project])).await.expect(StatusCode::OK).body;
    assert_eq!(body["all_projects"], json!(false));
    as_hana()
        .delete(&format!("/v1/syncs/{}", sync["id"].as_str().unwrap()))
        .await
        .expect(StatusCode::NO_CONTENT);

    // It outlives the project, and goes with its token once the grace is over.
    sql::query("DELETE FROM secrets WHERE project_id = $1")
        .bind(project)
        .execute(&mut c)
        .await
        .unwrap();
    me().delete(&format!("/v1/projects/{project}"))
        .await
        .expect(StatusCode::NO_CONTENT);
    let list = me()
        .get("/v1/connections")
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(list["items"][0]["id"], public);
    sql::query(
        "UPDATE integration_credentials SET created_at = now() - interval '1 hour' WHERE id = $1",
    )
    .bind(token)
    .execute(&mut c)
    .await
    .unwrap();
    me().delete(&path).await.expect(StatusCode::NO_CONTENT);
    assert_eq!(s.w.count("integration_credentials", org, "true").await, 0);
    let ledger = s.w.ledger(org).await;
    assert!(
        ledger
            .iter()
            .any(|e| e.0 == "integration.connection_created")
    );
}
