//! Secrets-provider integrations (slices IN3 and IN4): providers, connections whose sign-in names a secret of the
//! project, syncs, running a sync through the gateway, and the spec the gateway reads while a sync runs.

mod common;

use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use common::people::World;
use ls_control_plane::auth::ServiceToken;
use ls_control_plane::db::sql;
use ls_control_plane::sync_run::{FailedKey, RunError, RunFuture, RunReport, SyncRunner};
use secrecy::SecretString;
use serde_json::{Value, json};
use uuid::Uuid;

// Test-only token value.
const TOKEN: &str = "test-only-gateway-service-token-0123456789";

/// Stands in for the gateway: records the runs it was asked for and answers with `next`.
#[derive(Default)]
struct FakeGateway {
    asked: Mutex<Vec<(Uuid, Uuid)>>,
    next: Mutex<Option<Result<RunReport, RunError>>>,
}

impl SyncRunner for FakeGateway {
    fn run(&self, org_id: Uuid, sync_id: Uuid) -> RunFuture<'_> {
        Box::pin(async move {
            self.asked.lock().unwrap().push((org_id, sync_id));
            match self.next.lock().unwrap().take() {
                Some(Ok(mut r)) => {
                    r.sync_id = sync_id;
                    Ok(r)
                }
                Some(Err(e)) => Err(e),
                None => Err(RunError::Unavailable),
            }
        })
    }
}

struct Setup {
    w: World,
    gw: Arc<FakeGateway>,
    org: Uuid,
    other: Uuid,
    project: Uuid,
    env: Uuid,
    token_secret: Uuid,
    value_secret: Uuid,
}

async fn new_org(w: &World, name: &str) -> Uuid {
    let r = w
        .anonymous()
        .post("/v1/orgs", json!({ "name": name }))
        .await;
    w.internal_id(r.expect(StatusCode::CREATED).body["id"].as_str().unwrap())
        .await
}

async fn setup(name: &str) -> Setup {
    let gw = Arc::new(FakeGateway::default());
    let runner: Arc<dyn SyncRunner> = gw.clone();
    let w = World::start_with(|s| {
        s.with_sync_runner(runner)
            .with_service_token(ServiceToken::new(SecretString::from(TOKEN)))
    })
    .await;
    let org = new_org(&w, name).await;
    let other = new_org(&w, &format!("{name}-other")).await;
    let mut c = w.pg.admin().await;
    let project: Uuid =
        sql::query_scalar("INSERT INTO projects (org_id, name) VALUES ($1, 'shop') RETURNING id")
            .bind(org)
            .fetch_one(&mut c)
            .await
            .unwrap();
    let env: Uuid = sql::query_scalar(
        "INSERT INTO environments (org_id, project_id, name) VALUES ($1, $2, 'prod') RETURNING id",
    )
    .bind(org)
    .bind(project)
    .fetch_one(&mut c)
    .await
    .unwrap();
    let mut secret = async |name: &str| -> Uuid {
        let id: Uuid = sql::query_scalar(
            "INSERT INTO secrets (org_id, project_id, environment_id, name) VALUES ($1, $2, $3, $4) RETURNING id",
        )
        .bind(org)
        .bind(project)
        .bind(env)
        .bind(name)
        .fetch_one(&mut c)
        .await
        .unwrap();
        sql::query(
            "INSERT INTO secret_versions (org_id, secret_id, version, ciphertext, wrapped_dek, key_id) \
             VALUES ($1, $2, 1, $3, $4, 'gateway:v1')",
        )
        .bind(org)
        .bind(id)
        .bind(vec![1u8; 60])
        .bind(vec![9u8; 80])
        .execute(&mut c)
        .await
        .unwrap();
        id
    };
    let token_secret = secret("RENDER_API_KEY").await;
    let value_secret = secret("DATABASE_URL").await;
    Setup {
        w,
        gw,
        org,
        other,
        project,
        env,
        token_secret,
        value_secret,
    }
}

fn connection(s: &Setup) -> Value {
    json!({
        "project_id": s.project,
        "name": "Render production",
        "provider": "render",
        "auth_method": "api-key",
        "credentials": { "api_key": { "secret_id": s.token_secret } },
    })
}

async fn make_connection(s: &Setup) -> Uuid {
    let r =
        s.w.anonymous()
            .dev(s.org)
            .post("/v1/connections", connection(s))
            .await;
    s.w.internal_id(r.expect(StatusCode::CREATED).body["id"].as_str().unwrap())
        .await
}

async fn make_sync(s: &Setup, conn: Uuid) -> Uuid {
    let r =
        s.w.anonymous()
            .dev(s.org)
            .post(
                "/v1/syncs",
                json!({
                    "project_id": s.project,
                    "environment_id": s.env,
                    "connection_id": conn,
                    "name": "Web service",
                    "scope": { "service_id": "srv-abc123" },
                    "options": { "prefix": "", "deletion": "keep" },
                }),
            )
            .await;
    let body = r.expect(StatusCode::CREATED).body;
    assert_eq!(body["state"], "pending");
    assert_eq!(body["provider"], "render");
    s.w.internal_id(body["id"].as_str().unwrap()).await
}

#[tokio::test]
async fn the_provider_list_has_the_built_in_providers() {
    let s = setup("int-providers").await;
    let r =
        s.w.anonymous()
            .dev(s.org)
            .get("/v1/integrations/providers")
            .await;
    let items = r.expect(StatusCode::OK).body["items"].clone();
    let render = items
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == "render")
        .expect("render is listed");
    assert_eq!(render["available"], true);
    assert_eq!(render["auth"][0]["method"], "api-key");
    assert_eq!(render["auth"][0]["fields"][0]["sealed"], true);
    assert_eq!(render["scope"][0]["name"], "service_id");
}

#[tokio::test]
async fn a_connection_names_a_secret_of_the_project_and_never_takes_a_pasted_value() {
    let s = setup("int-connections").await;
    let conn = make_connection(&s).await;
    let list =
        s.w.anonymous()
            .dev(s.org)
            .get(&format!("/v1/projects/{}/connections", s.project))
            .await
            .expect(StatusCode::OK)
            .body;
    assert_eq!(list["items"][0]["name"], "Render production");
    // The sign-in field names the secret, and nothing else.
    assert_eq!(
        list["items"][0]["credentials"]["api_key"],
        json!({ "secret_id": s.token_secret })
    );

    let mut pasted = connection(&s);
    pasted["name"] = json!("Pasted");
    pasted["credentials"] = json!({ "api_key": { "text": "rnd_not_allowed" } });
    s.w.anonymous()
        .dev(s.org)
        .post("/v1/connections", pasted)
        .await
        .expect(StatusCode::BAD_REQUEST);
    let mut unknown = connection(&s);
    unknown["provider"] = json!("nope");
    s.w.anonymous()
        .dev(s.org)
        .post("/v1/connections", unknown)
        .await
        .expect(StatusCode::BAD_REQUEST);
    // A secret of another project (here: of nothing) is refused.
    let mut stranger = connection(&s);
    stranger["name"] = json!("Stranger");
    stranger["credentials"] = json!({ "api_key": { "secret_id": Uuid::now_v7() } });
    s.w.anonymous()
        .dev(s.org)
        .post("/v1/connections", stranger)
        .await
        .expect(StatusCode::BAD_REQUEST);

    // Another org sees nothing of it.
    let theirs =
        s.w.anonymous()
            .dev(s.other)
            .get(&format!("/v1/projects/{}/connections", s.project))
            .await;
    assert_eq!(theirs.expect(StatusCode::OK).body["items"], json!([]));
    s.w.anonymous()
        .dev(s.other)
        .delete(&format!("/v1/connections/{conn}"))
        .await
        .expect(StatusCode::NOT_FOUND);

    let renamed =
        s.w.anonymous()
            .dev(s.org)
            .patch(
                &format!("/v1/connections/{conn}"),
                json!({ "name": "Render" }),
            )
            .await
            .expect(StatusCode::OK)
            .body;
    assert_eq!(renamed["name"], "Render");

    s.w.anonymous()
        .dev(s.org)
        .delete(&format!("/v1/connections/{conn}"))
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(
        s.w.count(
            "deleted_rows",
            s.org,
            "table_name = 'integration_connections'"
        )
        .await,
        1
    );
    let kinds: Vec<String> = s.w.ledger(s.org).await.into_iter().map(|e| e.0).collect();
    assert!(kinds.ends_with(&[
        "integration.connection_created".to_owned(),
        "integration.connection_changed".to_owned(),
        "integration.connection_deleted".to_owned(),
    ]));
}

#[tokio::test]
async fn a_sync_runs_in_the_gateway_and_keeps_its_result() {
    let s = setup("int-syncs").await;
    let conn = make_connection(&s).await;
    let sync = make_sync(&s, conn).await;

    *s.gw.next.lock().unwrap() = Some(Ok(RunReport {
        created: 1,
        managed: vec!["DATABASE_URL".into()],
        ..RunReport::default()
    }));
    let ran =
        s.w.anonymous()
            .dev(s.org)
            .post(&format!("/v1/syncs/{sync}/run"), json!({}))
            .await
            .expect(StatusCode::OK)
            .body;
    assert_eq!(ran["state"], "ok");
    assert_eq!(ran["stale"], false);
    assert_eq!(ran["managed"], 1);
    assert_eq!(ran["last_report"]["created"], 1);
    assert_eq!(s.gw.asked.lock().unwrap().as_slice(), [(s.org, sync)]);

    // A new value makes it stale.
    let mut c = s.w.pg.admin().await;
    sql::query(
        "INSERT INTO secret_versions (org_id, secret_id, version, ciphertext, wrapped_dek, key_id) \
         VALUES ($1, $2, 2, $3, $4, 'gateway:v1')",
    )
    .bind(s.org)
    .bind(s.value_secret)
    .bind(vec![2u8; 60])
    .bind(vec![9u8; 80])
    .execute(&mut c)
    .await
    .unwrap();
    let list =
        s.w.anonymous()
            .dev(s.org)
            .get(&format!("/v1/projects/{}/syncs", s.project))
            .await
            .expect(StatusCode::OK)
            .body;
    assert_eq!(list["items"][0]["stale"], true);

    // So does a rename, once a run has cleared it.
    sql::query("UPDATE integration_syncs SET stale = false WHERE id = $1")
        .bind(sync)
        .execute(&mut c)
        .await
        .unwrap();
    sql::query("UPDATE secrets SET name = 'RENAMED_KEY' WHERE id = $1")
        .bind(s.value_secret)
        .execute(&mut c)
        .await
        .unwrap();
    let list =
        s.w.anonymous()
            .dev(s.org)
            .get(&format!("/v1/projects/{}/syncs", s.project))
            .await
            .expect(StatusCode::OK)
            .body;
    assert_eq!(list["items"][0]["stale"], true);

    // A failed run keeps what it managed and records a short code.
    *s.gw.next.lock().unwrap() = Some(Ok(RunReport {
        error: Some("auth".into()),
        ..RunReport::default()
    }));
    let failed =
        s.w.anonymous()
            .dev(s.org)
            .post(&format!("/v1/syncs/{sync}/run"), json!({}))
            .await
            .expect(StatusCode::OK)
            .body;
    assert_eq!(failed["state"], "failed");
    assert_eq!(failed["last_error"], "auth");
    assert_eq!(failed["managed"], 1);

    // Some keys failing is a failed run that still records them by name.
    *s.gw.next.lock().unwrap() = Some(Ok(RunReport {
        updated: 1,
        failed: vec![FailedKey {
            name: "BAD KEY".into(),
            reason: "invalid".into(),
        }],
        managed: vec!["DATABASE_URL".into()],
        ..RunReport::default()
    }));
    let partly =
        s.w.anonymous()
            .dev(s.org)
            .post(&format!("/v1/syncs/{sync}/run"), json!({}))
            .await
            .expect(StatusCode::OK)
            .body;
    assert_eq!(partly["last_error"], "some_keys_failed");
    assert_eq!(partly["last_report"]["failed"][0]["name"], "BAD KEY");

    // The gateway being away is a failed run too.
    let away =
        s.w.anonymous()
            .dev(s.org)
            .post(&format!("/v1/syncs/{sync}/run"), json!({}))
            .await
            .expect(StatusCode::OK)
            .body;
    assert_eq!(away["last_error"], "gateway_unavailable");

    let ledger = s.w.ledger(s.org).await;
    let ran: Vec<_> = ledger
        .iter()
        .filter(|e| e.0 == "integration.sync_ran")
        .collect();
    assert_eq!(ran.len(), 4);
    assert!(ran[1].3.contains("\"reason\""));
    // No key name reaches the ledger.
    assert!(ledger.iter().all(|e| !e.3.contains("DATABASE_URL")));

    s.w.anonymous()
        .dev(s.org)
        .delete(&format!("/v1/syncs/{sync}"))
        .await
        .expect(StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn the_gateway_reads_a_sync_only_while_it_runs_and_never_its_sign_in_secret() {
    let s = setup("int-spec").await;
    let conn = make_connection(&s).await;
    let sync = make_sync(&s, conn).await;
    let uri = format!("/internal/v1/syncs/{sync}/spec");
    let as_gateway = |org: Uuid| {
        s.w.anonymous()
            .header("authorization", &format!("Bearer {TOKEN}"))
            .header("x-locksmith-org", &org.to_string())
    };
    // Not running: nothing to read.
    as_gateway(s.org)
        .get(&uri)
        .await
        .expect(StatusCode::NOT_FOUND);

    let mut c = s.w.pg.admin().await;
    sql::query("UPDATE integration_syncs SET state = 'running', last_run_at = now() WHERE id = $1")
        .bind(sync)
        .execute(&mut c)
        .await
        .unwrap();
    // A decoy in the environment is never pushed to a provider (the gateway's fetch would trip it).
    let decoy: Uuid = sql::query_scalar(
        "INSERT INTO secrets (org_id, project_id, environment_id, name, kind) \
         VALUES ($1, $2, $3, 'AWS_ACCESS_KEY_ID', 'honey') RETURNING id",
    )
    .bind(s.org)
    .bind(s.project)
    .bind(s.env)
    .fetch_one(&mut c)
    .await
    .unwrap();
    sql::query(
        "INSERT INTO secret_versions (org_id, secret_id, version, ciphertext, wrapped_dek, key_id) \
         VALUES ($1, $2, 1, $3, $4, 'gateway:v1')",
    )
    .bind(s.org)
    .bind(decoy)
    .bind(vec![1u8; 60])
    .bind(vec![9u8; 80])
    .execute(&mut c)
    .await
    .unwrap();
    let spec = as_gateway(s.org)
        .get(&uri)
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(spec["provider"], "render");
    assert_eq!(spec["scope"]["service_id"], "srv-abc123");
    assert_eq!(spec["options"]["deletion"], "keep");
    assert_eq!(spec["environment_name"], "prod");
    assert_eq!(spec["credentials"][0]["field"], "api_key");
    assert_eq!(
        spec["credentials"][0]["secret_id"],
        s.token_secret.to_string()
    );
    assert_eq!(spec["credentials"][0]["version"], 1);
    // The environment's secrets, without the connection's own sign-in secret.
    let names: Vec<&str> = spec["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["DATABASE_URL"]);
    // An owner or admin (here the dev header) pointed the connection: internal hosts may be reached.
    assert_eq!(spec["internal_allowed"], true);

    // A member cannot change where it points at all (open build); a project admin of a paid build who
    // is not a workspace owner or admin can, and that clears the mark, as here.
    let mia = s.w.person("mia").await;
    s.w.plant(s.org, mia.id, "member").await;
    let public = s.w.public_id("integration_connections", conn).await;
    s.w.as_("mia")
        .org(s.org)
        .patch(
            &format!("/v1/connections/{public}"),
            json!({ "config": {} }),
        )
        .await
        .expect(StatusCode::FORBIDDEN);
    sql::query("UPDATE integration_connections SET target_by_admin = false WHERE id = $1")
        .bind(conn)
        .execute(&mut c)
        .await
        .unwrap();
    sql::query("UPDATE integration_syncs SET state = 'running', last_run_at = now() WHERE id = $1")
        .bind(sync)
        .execute(&mut c)
        .await
        .unwrap();
    let spec = as_gateway(s.org)
        .get(&uri)
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(spec["internal_allowed"], false);

    // Another org, or no token: nothing.
    as_gateway(s.other)
        .get(&uri)
        .await
        .expect(StatusCode::NOT_FOUND);
    s.w.anonymous()
        .header("x-locksmith-org", &s.org.to_string())
        .get(&uri)
        .await
        .expect(StatusCode::UNAUTHORIZED);
}

/// Self-host trial 4, finding 13: a GitLab connection to the company's own instance moves its sign-in secret's catalog
/// binding (gitlab.com) to that instance, so an agent granted the token reaches the company's GitLab. gitlab.com itself
/// changes nothing, and a binding a person set is left alone.
#[tokio::test]
async fn a_self_managed_connection_moves_its_sign_in_secrets_catalog_binding() {
    let s = setup("int-follow").await;
    let mut c = s.w.pg.admin().await;
    let spec = json!({
        "secret_id": s.token_secret.to_string(), "origin": "https://gitlab.com",
        "header": "PRIVATE-TOKEN", "template": "{secret}",
    });
    sql::query(
        "INSERT INTO gateway_binding_defs (org_id, kind, name, spec, source) \
         VALUES ($1, 'http', 'gitlab-abc123', $2::jsonb, 'catalog')",
    )
    .bind(s.org)
    .bind(spec.to_string())
    .execute(&mut c)
    .await
    .unwrap();
    let binding = async || {
        let r = s.w.anonymous().dev(s.org).get("/v1/gateway-bindings").await;
        r.expect(StatusCode::OK).body["items"][0].clone()
    };
    let gitlab = |url: &str| {
        json!({
            "project_id": s.project,
            "name": format!("GitLab {url}"),
            "provider": "gitlab",
            "auth_method": "api-key",
            "config": { "instance_url": url },
            "credentials": { "token": { "secret_id": s.token_secret } },
        })
    };
    let r =
        s.w.anonymous()
            .dev(s.org)
            .post("/v1/connections", gitlab("https://gitlab.com"))
            .await;
    r.expect(StatusCode::CREATED);
    assert_eq!(binding().await["spec"]["origin"], "https://gitlab.com");
    assert_eq!(binding().await["source"], "catalog");

    let r =
        s.w.anonymous()
            .dev(s.org)
            .post("/v1/connections", gitlab("https://git.corp.example"))
            .await;
    r.expect(StatusCode::CREATED);
    let moved = binding().await;
    assert_eq!(moved["spec"]["origin"], "https://git.corp.example");
    assert_eq!(moved["spec"]["header"], "PRIVATE-TOKEN");
    assert_eq!(moved["source"], "manual");
    let kinds: Vec<_> = s.w.ledger(s.org).await.into_iter().map(|e| e.0).collect();
    assert!(kinds.iter().any(|k| k == "binding.updated"), "{kinds:?}");

    // Now the person's: another instance does not move it again.
    let r =
        s.w.anonymous()
            .dev(s.org)
            .post("/v1/connections", gitlab("https://git2.corp.example"))
            .await;
    r.expect(StatusCode::CREATED);
    assert_eq!(
        binding().await["spec"]["origin"],
        "https://git.corp.example"
    );
}
