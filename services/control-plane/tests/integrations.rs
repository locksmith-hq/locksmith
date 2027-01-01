//! Secrets-provider integrations (slices IN3 and IN4): providers, connections whose sign-in names a secret of the
//! project, syncs, running a sync through the gateway, and the spec the gateway reads while a sync runs.

mod common;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use common::people::World;
use ls_control_plane::auth::{OrgRole, ServiceToken};
use ls_control_plane::db::PoolSettings;
use ls_control_plane::db::sql;
use ls_control_plane::integration_check::{CheckError, CheckFuture, IntegrationCheck, Outcome};
use ls_control_plane::live::LiveBus;
use ls_control_plane::oauth_apps::FixedOAuthApps;
use ls_control_plane::project_access::{
    AccessFuture, Caller, ProjectAccessSource, ProjectRole, ProjectScope,
};
use ls_control_plane::sync_auto::{AutoSync, MAX_AUTO_ATTEMPTS};
use ls_control_plane::sync_run::{
    FailedKey, RunError, RunFuture, RunReport, SyncRunner, WrittenSecret,
};
use secrecy::SecretString;
use serde_json::{Value, json};
use sqlx_postgres::PgConnection;
use uuid::Uuid;

// Test-only token value.
const TOKEN: &str = "test-only-gateway-service-token-0123456789";

/// Stands in for the gateway: records the runs it was asked for and answers with `next`.
#[derive(Default)]
struct FakeGateway {
    asked: Mutex<Vec<(Uuid, Uuid)>>,
    next: Mutex<Option<Result<RunReport, RunError>>>,
    /// When set, a run never answers, as if the process stopped mid-run.
    hang: std::sync::atomic::AtomicBool,
}

impl SyncRunner for FakeGateway {
    fn run(&self, org_id: Uuid, sync_id: Uuid) -> RunFuture<'_> {
        Box::pin(async move {
            self.asked.lock().unwrap().push((org_id, sync_id));
            if self.hang.load(std::sync::atomic::Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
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

/// Stands in for the gateway's connection check: records the checks it was asked for and answers with `next`, or
/// passes when nothing is set.
#[derive(Default)]
struct FakeCheck {
    asked: Mutex<Vec<(Uuid, Uuid)>>,
    next: Mutex<Option<Result<Outcome, CheckError>>>,
}

impl IntegrationCheck for FakeCheck {
    fn run(&self, org_id: Uuid, check_id: Uuid) -> CheckFuture<'_> {
        Box::pin(async move {
            self.asked.lock().unwrap().push((org_id, check_id));
            self.next
                .lock()
                .unwrap()
                .take()
                .unwrap_or(Ok(Outcome::Passed))
        })
    }
}

struct Setup {
    w: World,
    state: ls_control_plane::app::AppState,
    gw: Arc<FakeGateway>,
    checks: Arc<FakeCheck>,
    changes: LiveBus,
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
    setup_with(name, false).await
}

/// Project roles from `project_members` rows, as a paid build reads them; workspace owners and admins (and the dev
/// header) are admins of every project.
struct RowAccess;

impl ProjectAccessSource for RowAccess {
    fn scope<'a>(
        &'a self,
        c: &'a mut PgConnection,
        caller: Caller,
    ) -> AccessFuture<'a, ProjectScope> {
        Box::pin(async move {
            if caller.user.is_none()
                || matches!(
                    caller.org_role,
                    None | Some(OrgRole::Owner | OrgRole::Admin)
                )
            {
                return Ok(ProjectScope {
                    everywhere: Some(ProjectRole::Admin),
                    projects: BTreeMap::new(),
                    only: None,
                });
            }
            let rows: Vec<(Uuid, String)> =
                sql::query_as("SELECT project_id, role FROM project_members WHERE user_id = $1")
                    .bind(caller.user)
                    .fetch_all(c)
                    .await?;
            let role = |r: &str| match r {
                "admin" => ProjectRole::Admin,
                _ => ProjectRole::Developer,
            };
            Ok(ProjectScope {
                everywhere: None,
                projects: rows.into_iter().map(|(p, r)| (p, role(&r))).collect(),
                only: None,
            })
        })
    }
}

async fn setup_with(name: &str, paid: bool) -> Setup {
    let gw = Arc::new(FakeGateway::default());
    let runner: Arc<dyn SyncRunner> = gw.clone();
    let checks = Arc::new(FakeCheck::default());
    let checker: Arc<dyn IntegrationCheck> = checks.clone();
    let mut state = None;
    let changes = LiveBus::default();
    let bus = changes.clone();
    let configure = |s: ls_control_plane::app::AppState| {
        let s = s
            .with_sync_runner(runner)
            .with_integration_check(checker)
            .with_oauth_apps(Arc::new(FixedOAuthApps {
                providers: vec!["github".into(), "gitlab".into(), "render".into()],
                public: "https://gw.example".into(),
            }))
            .with_service_token(ServiceToken::new(SecretString::from(TOKEN)));
        let s = if paid {
            s.with_project_access(Arc::new(RowAccess))
        } else {
            s
        };
        state = Some(s.clone());
        s
    };
    let w = World::start_on(configure, |pg| {
        pg.app_db(PoolSettings::default()).with_live(bus)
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
        state: state.unwrap(),
        gw,
        checks,
        changes,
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

/// The account's name says which workspace it was made for: a wrong one is refused with the name to use, before the
/// gateway is asked.
#[tokio::test]
async fn a_google_account_without_the_workspace_s_suffix_is_refused_by_name() {
    let s = setup("int-gcp-name").await;
    let as_org = || s.w.anonymous().dev(s.org);
    let named = as_org()
        .get("/v1/integrations/gcp-service-account")
        .await
        .expect(StatusCode::OK)
        .body["account_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let body = |account: &str| {
        json!({
            "project_id": s.project,
            "name": "Google Cloud",
            "provider": "gcp-secret-manager",
            "auth_method": "gcp-impersonation",
            "credentials": { "service_account_email": {
                "text": format!("{account}@acme-production.iam.gserviceaccount.com")
            } },
        })
    };
    let refused = as_org()
        .post("/v1/connections", body("deploy-bot"))
        .await
        .expect(StatusCode::BAD_REQUEST);
    let detail = refused.body["detail"].as_str().unwrap();
    assert!(detail.contains(&named), "{detail}");
    assert!(s.checks.asked.lock().unwrap().is_empty());

    as_org()
        .post("/v1/connections", body(&named))
        .await
        .expect(StatusCode::CREATED);
    assert_eq!(s.checks.asked.lock().unwrap().len(), 1);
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

/// A connection of `s.project` alone, not of the whole workspace.
async fn make_project_connection(s: &Setup) -> Uuid {
    let mut body = connection(s);
    body["all_projects"] = json!(false);
    let r =
        s.w.anonymous()
            .dev(s.org)
            .post("/v1/connections", body)
            .await;
    let body = r.expect(StatusCode::CREATED).body;
    assert_eq!(body["all_projects"], json!(false));
    s.w.internal_id(body["id"].as_str().unwrap()).await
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
    // GitHub runs on a native adapter: available, checked on its sign-in alone, with a repository picker.
    let github = items
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == "github")
        .expect("github is listed");
    assert_eq!(github["available"], true);
    assert_eq!(github["options"], json!(["repository"]));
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

    // Another org sees neither it nor the project.
    let theirs =
        s.w.anonymous()
            .dev(s.other)
            .get(&format!("/v1/projects/{}/connections", s.project))
            .await;
    theirs.expect(StatusCode::NOT_FOUND);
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
    let rename = async |name: &str| {
        let path = format!("/v1/connections/{conn}");
        let call = s.w.anonymous().dev(s.org);
        call.patch(&path, json!({ "name": name })).await
    };
    rename("Ren\u{200b}der")
        .await
        .expect(StatusCode::BAD_REQUEST);
    // One saved before that rule is sent back as it is.
    let mut c = s.w.pg.admin().await;
    sql::query("UPDATE integration_connections SET name = $2 WHERE id = $1")
        .bind(conn)
        .bind("Ren\u{200b}der")
        .execute(&mut c)
        .await
        .unwrap();
    rename("Ren\u{200b}der").await.expect(StatusCode::OK);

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
        "integration.connection_changed".to_owned(),
        "integration.connection_deleted".to_owned(),
    ]));
}

#[tokio::test]
async fn a_sync_runs_in_the_gateway_and_keeps_its_result() {
    let s = setup("int-syncs").await;
    let conn = make_connection(&s).await;
    let sync = make_sync(&s, conn).await;

    // The gateway names the secret it wrote, and one that is not this environment's (never recorded).
    let elsewhere = Uuid::now_v7();
    *s.gw.next.lock().unwrap() = Some(Ok(RunReport {
        created: 1,
        managed: vec!["DATABASE_URL".into()],
        written: vec![
            WrittenSecret {
                secret_id: s.value_secret,
                version: 1,
                change: "created".into(),
            },
            WrittenSecret {
                secret_id: elsewhere,
                version: 1,
                change: "created".into(),
            },
        ],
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
    // Security review 2026-12-11, M2: the run names where it wrote, and each secret it sent, by id and version.
    let ledger = s.w.ledger(s.org).await;
    let synced: Vec<_> = ledger.iter().filter(|e| e.0 == "secret.synced").collect();
    assert_eq!(synced.len(), 1, "{synced:?}");
    assert_eq!(
        synced[0].2.as_deref(),
        Some(format!("secret:{}", s.value_secret).as_str())
    );
    let attrs: Value = serde_json::from_str(&synced[0].3).unwrap();
    assert_eq!(attrs["version"], json!({ "int": 1 }));
    assert_eq!(attrs["change"], json!({ "code": "created" }));
    assert_eq!(attrs["host"], json!({ "host": "api.render.com" }));
    assert_eq!(attrs["sync_id"], json!({ "id": sync.to_string() }));
    let run_event = ledger
        .iter()
        .rfind(|e| e.0 == "integration.sync_ran")
        .unwrap();
    assert!(run_event.3.contains("api.render.com"), "{}", run_event.3);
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

/// Moves a sync's waits into the past, as if time had passed.
async fn time_passes(s: &Setup, sync: Uuid) {
    let mut c = s.w.pg.admin().await;
    sql::query(
        "UPDATE integration_syncs SET stale_since = stale_since - interval '1 hour', \
         retry_at = retry_at - interval '1 hour', last_run_at = last_run_at - interval '1 hour' WHERE id = $1",
    )
    .bind(sync)
    .execute(&mut c)
    .await
    .unwrap();
    sql::query("UPDATE integration_sync_jobs SET due_at = now() - interval '1 second' WHERE due_at IS NOT NULL")
        .execute(&mut c)
        .await
        .unwrap();
}

async fn read(s: &Setup, sync: Uuid) -> Value {
    let list =
        s.w.anonymous()
            .dev(s.org)
            .get(&format!("/v1/projects/{}/syncs", s.project))
            .await
            .expect(StatusCode::OK)
            .body;
    // One sync per test.
    let items = list["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    let _ = sync;
    items[0].clone()
}

impl Setup {
    fn auto(&self) -> AutoSync {
        let runner: Arc<dyn SyncRunner> = self.gw.clone();
        AutoSync::new(self.w.pg.app_db(PoolSettings::default()), runner)
    }

    fn answer(&self, next: Result<RunReport, RunError>) {
        *self.gw.next.lock().unwrap() = Some(next);
    }

    fn runs(&self) -> usize {
        self.gw.asked.lock().unwrap().len()
    }
}

fn transient() -> Result<RunReport, RunError> {
    Ok(RunReport {
        error: Some("transient".into()),
        ..RunReport::default()
    })
}

fn worked() -> Result<RunReport, RunError> {
    Ok(RunReport {
        created: 1,
        managed: vec!["DATABASE_URL".into()],
        ..RunReport::default()
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn a_change_runs_the_sync_by_itself_and_a_passing_failure_is_retried_with_a_growing_wait() {
    let s = setup("int-auto").await;
    let auto = s.auto();
    let conn = make_connection(&s).await;
    let sync = make_sync(&s, conn).await;

    // A new sync is stale and waits a short while before its first run, so a burst of edits makes one run.
    let fresh = read(&s, sync).await;
    assert_eq!(fresh["auto_sync"], true);
    assert!(fresh["next_run_at"].is_string());
    assert_eq!(auto.run_pass().await.orgs, 1);
    assert_eq!(s.runs(), 0, "nothing runs before the wait is over");

    // Once it is over, the job runs it through the gateway. The other system did not answer: it will try again.
    time_passes(&s, sync).await;
    s.answer(transient());
    let pass = auto.run_pass().await;
    assert_eq!((pass.ok, pass.failed), (0, 1));
    assert_eq!(s.gw.asked.lock().unwrap().as_slice(), [(s.org, sync)]);
    let y = read(&s, sync).await;
    assert_eq!(y["state"], "failed");
    assert_eq!(y["last_error"], "transient");
    assert_eq!(y["stale"], false);
    assert_eq!(y["attempts"], 1);
    let next = time::OffsetDateTime::parse(
        y["next_run_at"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    let wait = next - time::OffsetDateTime::now_utc();
    assert!(
        wait > time::Duration::seconds(20) && wait <= time::Duration::seconds(31),
        "first retry in about 30 s, not {wait}"
    );

    // Not before its time.
    auto.run_pass().await;
    assert_eq!(s.runs(), 1);

    // Then it works, and the count starts over.
    time_passes(&s, sync).await;
    s.answer(worked());
    assert_eq!(auto.run_pass().await.ok, 1);
    let y = read(&s, sync).await;
    assert_eq!(y["state"], "ok");
    assert_eq!(y["attempts"], 0);
    assert!(y["next_run_at"].is_null());
    assert_eq!(y["managed"], 1);

    // Up to date: nothing more runs.
    time_passes(&s, sync).await;
    auto.run_pass().await;
    assert_eq!(s.runs(), 2);

    // A new value of the environment makes it run again by itself.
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
    let y = read(&s, sync).await;
    assert_eq!(y["stale"], true);
    assert!(y["next_run_at"].is_string());

    // A refused sign-in will not pass by itself: no retry, the sync waits for a fix.
    time_passes(&s, sync).await;
    s.answer(Ok(RunReport {
        error: Some("auth".into()),
        ..RunReport::default()
    }));
    auto.run_pass().await;
    assert_eq!(s.runs(), 3);
    let y = read(&s, sync).await;
    assert_eq!(y["last_error"], "auth");
    assert_eq!(y["attempts"], 1);
    assert!(y["next_run_at"].is_null());
    time_passes(&s, sync).await;
    auto.run_pass().await;
    assert_eq!(s.runs(), 3);

    // Retries stop after the last allowed attempt.
    sql::query(
        "UPDATE integration_syncs SET attempts = $2, retry_at = now() - interval '1 second' WHERE id = $1",
    )
    .bind(sync)
    .bind(MAX_AUTO_ATTEMPTS - 1)
    .execute(&mut c)
    .await
    .unwrap();
    time_passes(&s, sync).await;
    s.answer(Err(RunError::Unavailable));
    auto.run_pass().await;
    assert_eq!(s.runs(), 4);
    let y = read(&s, sync).await;
    assert_eq!(y["last_error"], "gateway_unavailable");
    assert_eq!(y["attempts"], MAX_AUTO_ATTEMPTS);
    assert!(y["next_run_at"].is_null(), "it stops retrying");
    time_passes(&s, sync).await;
    auto.run_pass().await;
    assert_eq!(s.runs(), 4);

    // The automatic runs are in the ledger as the control plane's, with no key name.
    let ledger = s.w.ledger(s.org).await;
    let ran: Vec<_> = ledger
        .iter()
        .filter(|e| e.0 == "integration.sync_ran")
        .collect();
    assert_eq!(ran.len(), 4);
    assert!(
        ran.iter().all(|e| e.1 == "service:control_plane"),
        "{ran:?}"
    );
    assert!(ledger.iter().all(|e| !e.3.contains("DATABASE_URL")));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sync_with_auto_sync_off_waits_for_a_person_and_a_running_sync_is_not_started_twice() {
    let s = setup("int-auto-off").await;
    let auto = s.auto();
    let conn = make_connection(&s).await;
    let sync = make_sync(&s, conn).await;
    let off =
        s.w.anonymous()
            .dev(s.org)
            .patch(&format!("/v1/syncs/{sync}"), json!({ "auto_sync": false }))
            .await
            .expect(StatusCode::OK)
            .body;
    assert_eq!(off["stale"], true);
    assert!(off["next_run_at"].is_null());
    time_passes(&s, sync).await;
    auto.run_pass().await;
    assert_eq!(s.runs(), 0);

    // Back on; a run in progress (a person's) keeps it, and the job leaves it alone.
    s.w.anonymous()
        .dev(s.org)
        .patch(&format!("/v1/syncs/{sync}"), json!({ "auto_sync": true }))
        .await
        .expect(StatusCode::OK);
    let mut c = s.w.pg.admin().await;
    sql::query("UPDATE integration_syncs SET state = 'running', last_run_at = now() WHERE id = $1")
        .bind(sync)
        .execute(&mut c)
        .await
        .unwrap();
    sql::query("UPDATE integration_syncs SET stale = true WHERE id = $1")
        .bind(sync)
        .execute(&mut c)
        .await
        .unwrap();
    time_passes(&s, sync).await;
    // The person's run started just now: still in its window.
    sql::query("UPDATE integration_syncs SET last_run_at = now() WHERE id = $1")
        .bind(sync)
        .execute(&mut c)
        .await
        .unwrap();
    auto.run_pass().await;
    assert_eq!(s.runs(), 0);

    // Another org's job never runs this org's syncs, and the job row shows no names or settings.
    let other_ran =
        s.gw.asked
            .lock()
            .unwrap()
            .iter()
            .any(|(o, _)| *o == s.other);
    assert!(!other_ran);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_deleted_organization_sends_nothing_and_a_run_that_never_finished_is_started_again() {
    let s = setup("int-auto-lease").await;
    let auto = s.auto();
    let conn = make_connection(&s).await;
    let sync = make_sync(&s, conn).await;

    // The process stops in the middle of an automatic run: nothing records it.
    s.gw.hang.store(true, std::sync::atomic::Ordering::SeqCst);
    time_passes(&s, sync).await;
    let stopped = tokio::time::timeout(std::time::Duration::from_secs(2), auto.run_pass()).await;
    assert!(stopped.is_err(), "the run hangs");
    s.gw.hang.store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(s.runs(), 1);
    let y = read(&s, sync).await;
    assert_eq!(y["state"], "running");

    // Within its run window, the job leaves it alone.
    auto.run_pass().await;
    assert_eq!(s.runs(), 1);

    // Once the window has passed, the change is sent after all.
    time_passes(&s, sync).await;
    s.answer(worked());
    assert_eq!(auto.run_pass().await.ok, 1);
    assert_eq!(s.runs(), 2);
    assert_eq!(read(&s, sync).await["state"], "ok");

    // A secret changes, then the organization is deleted before the sync is due: nothing is sent.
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
    sql::query("UPDATE orgs SET deleted_at = now() WHERE id = $1")
        .bind(s.org)
        .execute(&mut c)
        .await
        .unwrap();
    time_passes(&s, sync).await;
    auto.run_pass().await;
    assert_eq!(s.runs(), 2, "no run in a deleted organization");
    let due: Option<time::OffsetDateTime> =
        sql::query_scalar("SELECT due_at FROM integration_sync_jobs WHERE org_id = $1")
            .bind(s.org)
            .fetch_one(&mut c)
            .await
            .unwrap();
    assert!(due.is_none(), "its job stops asking");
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

/// An A0-7 blob of algorithm `alg` naming `key`, `len` bytes long, base64.
fn blob(alg: u8, key: Uuid, len: usize) -> String {
    use base64::Engine as _;
    let mut b = vec![0x4c, 0x53, 1, alg];
    b.extend_from_slice(key.as_bytes());
    b.resize(len, 0xab);
    base64::engine::general_purpose::STANDARD.encode(b)
}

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

#[tokio::test]
async fn a_connection_keeps_its_health_from_checks_and_sync_runs() {
    let s = setup("int-health").await;
    let conn = make_connection(&s).await;
    let list = async || -> Value {
        s.w.anonymous()
            .dev(s.org)
            .get(&format!("/v1/projects/{}/connections", s.project))
            .await
            .expect(StatusCode::OK)
            .body["items"][0]
            .clone()
    };
    let public = list().await["id"].as_str().unwrap().to_owned();
    // A connection is saved only once it signed in, so it starts healthy.
    let fresh = list().await;
    assert_eq!(fresh["status"], "ok");
    assert!(fresh["status_at"].is_string());
    assert!(fresh["status_reason"].is_null());

    // Check now: a refused sign-in is the answer, not an error, and the person reads what to fix.
    let uri = format!("/v1/connections/{public}/check");
    *s.checks.next.lock().unwrap() = Some(Ok(Outcome::Failed("auth".into())));
    let got =
        s.w.anonymous()
            .dev(s.org)
            .post(&uri, json!({}))
            .await
            .expect(StatusCode::OK)
            .body;
    assert_eq!(got["status"], "failing");
    assert_eq!(got["status_reason"], "auth");
    let message = got["status_message"].as_str().unwrap_or_default();
    assert!(message.contains("Render refused the sign-in"), "{message}");
    assert_eq!(list().await["status"], "failing");

    // No gateway answered: an error, and the status stays as it was.
    *s.checks.next.lock().unwrap() = Some(Err(CheckError::Unavailable));
    s.w.anonymous()
        .dev(s.org)
        .post(&uri, json!({}))
        .await
        .expect(StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(list().await["status"], "failing");

    // It signs in again: healthy.
    let got =
        s.w.anonymous()
            .dev(s.org)
            .post(&uri, json!({}))
            .await
            .expect(StatusCode::OK)
            .body;
    assert_eq!(got["status"], "ok");
    assert!(got["status_reason"].is_null());

    // A sync run that the provider refused marks the connection failing; one that worked marks it healthy.
    let sync = make_sync(&s, conn).await;
    *s.gw.next.lock().unwrap() = Some(Ok(RunReport {
        error: Some("auth".into()),
        ..RunReport::default()
    }));
    s.w.anonymous()
        .dev(s.org)
        .post(&format!("/v1/syncs/{sync}/run"), json!({}))
        .await;
    let after = list().await;
    assert_eq!(after["status"], "failing");
    assert_eq!(after["status_reason"], "auth");
    // A failure that says nothing about the sign-in leaves the status alone.
    *s.gw.next.lock().unwrap() = Some(transient());
    s.w.anonymous()
        .dev(s.org)
        .post(&format!("/v1/syncs/{sync}/run"), json!({}))
        .await;
    assert_eq!(list().await["status"], "failing");
    *s.gw.next.lock().unwrap() = Some(worked());
    s.w.anonymous()
        .dev(s.org)
        .post(&format!("/v1/syncs/{sync}/run"), json!({}))
        .await
        .expect(StatusCode::OK);
    assert_eq!(list().await["status"], "ok");

    // Another workspace cannot check it.
    s.w.anonymous()
        .dev(s.other)
        .post(&uri, json!({}))
        .await
        .expect(StatusCode::NOT_FOUND);
}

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

/// The workspace's own X-Wing seal key, as the core would have made it.
async fn seal_key(s: &Setup, c: &mut PgConnection) -> Uuid {
    sql::query_scalar(
        "INSERT INTO environment_seal_keys (org_id, public_key, wrapped_private_key, wrap_key_id, signature, \
             signing_key_id) \
         VALUES ($1, decode(repeat('01', 1216), 'hex'), decode(repeat('02', 120), 'hex'), 'gateway:v1', \
             decode(repeat('03', 3373), 'hex'), 'core:v1') RETURNING id",
    )
    .bind(s.org)
    .fetch_one(c)
    .await
    .unwrap()
}

/// The X-Wing seal key of the setup's environment.
async fn environment_seal_key(s: &Setup, c: &mut PgConnection) -> Uuid {
    sql::query_scalar(
        "INSERT INTO environment_seal_keys (org_id, project_id, environment_id, public_key, \
             wrapped_private_key, wrap_key_id, signature, signing_key_id) \
         VALUES ($1, $2, $3, decode(repeat('01', 1216), 'hex'), decode(repeat('02', 120), 'hex'), \
             'gateway:v1', decode(repeat('03', 3373), 'hex'), 'core:v1') RETURNING id",
    )
    .bind(s.org)
    .bind(s.project)
    .bind(s.env)
    .fetch_one(c)
    .await
    .unwrap()
}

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
async fn removing_a_sync_with_its_keys_deletes_them_first_and_keeps_the_sync_when_that_fails() {
    let s = setup("int-sync-removal").await;
    let conn = make_connection(&s).await;
    let sync = make_sync(&s, conn).await;
    let mut c = s.w.pg.admin().await;
    sql::query("UPDATE integration_syncs SET managed = '[\"DATABASE_URL\"]' WHERE id = $1")
        .bind(sync)
        .execute(&mut c)
        .await
        .unwrap();
    // While a removal runs, the gateway is given nothing to write and deletes every key the sync wrote, even when the
    // sync itself keeps removed keys.
    let removal = spec_while_running(&s, sync, true).await;
    assert_eq!(removal["entries"], json!([]));
    assert_eq!(removal["options"]["deletion"], "delete-managed");
    assert_eq!(removal["managed"], json!(["DATABASE_URL"]));
    let ordinary = spec_while_running(&s, sync, false).await;
    assert_eq!(ordinary["entries"].as_array().unwrap().len(), 1);
    assert_eq!(ordinary["options"]["deletion"], "keep");

    // An ordinary run clears a removal that never finished, so it cannot empty the other system.
    sql::query(
        "UPDATE integration_syncs SET state = 'ok', removing = true, last_run_at = now() - interval '1 hour' WHERE id = $1",
    )
    .bind(sync)
    .execute(&mut c)
    .await
    .unwrap();
    *s.gw.next.lock().unwrap() = Some(Ok(RunReport::default()));
    s.w.anonymous()
        .dev(s.org)
        .post(&format!("/v1/syncs/{sync}/run"), json!({}))
        .await
        .expect(StatusCode::OK);
    let removing: bool = sql::query_scalar("SELECT removing FROM integration_syncs WHERE id = $1")
        .bind(sync)
        .fetch_one(&mut c)
        .await
        .unwrap();
    assert!(!removing);

    // A key the other system would not delete: the sync stays, with the failure on it.
    *s.gw.next.lock().unwrap() = Some(Ok(RunReport {
        failed: vec![FailedKey {
            name: "DATABASE_URL".into(),
            reason: "auth".into(),
        }],
        ..RunReport::default()
    }));
    let refused =
        s.w.anonymous()
            .dev(s.org)
            .delete(&format!("/v1/syncs/{sync}?remove_keys=true"))
            .await
            .expect(StatusCode::CONFLICT)
            .body;
    assert!(
        refused["detail"]
            .as_str()
            .unwrap()
            .contains("some_keys_failed"),
        "{refused}"
    );
    let (state, removing): (String, bool) =
        sql::query_as("SELECT state, removing FROM integration_syncs WHERE id = $1")
            .bind(sync)
            .fetch_one(&mut c)
            .await
            .unwrap();
    assert_eq!((state.as_str(), removing), ("failed", false));

    // Every key deleted: then the sync goes, and the ledger has the run and the removal.
    *s.gw.next.lock().unwrap() = Some(Ok(RunReport {
        deleted: 1,
        ..RunReport::default()
    }));
    s.w.anonymous()
        .dev(s.org)
        .delete(&format!("/v1/syncs/{sync}?remove_keys=true"))
        .await
        .expect(StatusCode::NO_CONTENT);
    let left: i64 = sql::query_scalar("SELECT count(*) FROM integration_syncs WHERE id = $1")
        .bind(sync)
        .fetch_one(&mut c)
        .await
        .unwrap();
    assert_eq!(left, 0);
    let kinds: Vec<String> = s.w.ledger(s.org).await.into_iter().map(|e| e.0).collect();
    let ran = kinds
        .iter()
        .rposition(|k| k == "integration.sync_ran")
        .unwrap();
    let gone = kinds
        .iter()
        .rposition(|k| k == "integration.sync_deleted")
        .unwrap();
    assert!(ran < gone, "{kinds:?}");
    // A failed removal tells nobody: the person removing the sync saw it.
    assert!(
        !kinds.iter().any(|k| k == "integration.sync_failing"),
        "{kinds:?}"
    );
}

/// The spec the gateway reads while `sync` runs, as an ordinary run or a removal.
async fn spec_while_running(s: &Setup, sync: Uuid, removing: bool) -> Value {
    let mut c = s.w.pg.admin().await;
    sql::query(
        "UPDATE integration_syncs SET state = 'running', last_run_at = now(), removing = $2 WHERE id = $1",
    )
    .bind(sync)
    .bind(removing)
    .execute(&mut c)
    .await
    .unwrap();
    s.w.anonymous()
        .header("authorization", &format!("Bearer {TOKEN}"))
        .header("x-locksmith-org", &s.org.to_string())
        .get(&format!("/internal/v1/syncs/{sync}/spec"))
        .await
        .expect(StatusCode::OK)
        .body
}

#[tokio::test]
async fn an_import_runs_in_the_gateway_and_leaves_the_sync_as_it_was() {
    let s = setup("int-import").await;
    let conn = make_connection(&s).await;
    let sync = make_sync(&s, conn).await;
    *s.gw.next.lock().unwrap() = Some(Ok(RunReport {
        created: 2,
        unchanged: 1,
        skipped: 3,
        ..RunReport::default()
    }));
    let r =
        s.w.anonymous()
            .dev(s.org)
            .post(
                &format!("/v1/syncs/{sync}/import"),
                json!({ "overwrite": true }),
            )
            .await
            .expect(StatusCode::OK)
            .body;
    assert_eq!(
        (&r["created"], &r["unchanged"], &r["skipped"], &r["error"]),
        (&json!(2), &json!(1), &json!(3), &Value::Null)
    );
    assert_eq!(s.gw.asked.lock().unwrap().as_slice(), [(s.org, sync)]);
    // The sync's own state and last run are as before; the import is in the ledger.
    let mut c = s.w.pg.admin().await;
    let (state, ran, importing): (String, Option<time::OffsetDateTime>, Option<String>) =
        sql::query_as("SELECT state, last_run_at, importing FROM integration_syncs WHERE id = $1")
            .bind(sync)
            .fetch_one(&mut c)
            .await
            .unwrap();
    assert_eq!((state.as_str(), ran, importing), ("pending", None, None));
    let ledger = s.w.ledger(s.org).await;
    let imported = ledger
        .iter()
        .rfind(|e| e.0 == "integration.sync_imported")
        .unwrap();
    assert!(imported.3.contains("\"created\""), "{}", imported.3);

    // A member who does not manage the project cannot import.
    let mia = s.w.person("mia").await;
    s.w.plant(s.org, mia.id, "member").await;
    s.w.as_("mia")
        .org(s.org)
        .post(&format!("/v1/syncs/{sync}/import"), json!({}))
        .await
        .expect(StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn the_gateway_stores_imported_values_only_while_an_import_runs_and_all_or_nothing() {
    let s = setup("int-import-store").await;
    let conn = make_connection(&s).await;
    let sync = make_sync(&s, conn).await;
    let mut c = s.w.pg.admin().await;
    let key = environment_seal_key(&s, &mut c).await;
    let uri = format!("/internal/v1/syncs/{sync}/imported");
    let value = |name: &str, secret: Uuid, version: u32, key: Uuid| {
        json!({
            "name": name,
            "secret_id": secret,
            "version": version,
            "key_id": key,
            "ciphertext": blob(1, Uuid::from_u128(0xd0d0), 72),
            "wrapped_dek": blob(4, key, 1188),
        })
    };
    let put = |org: Uuid, entries: Vec<Value>| {
        s.w.anonymous()
            .header("authorization", &format!("Bearer {TOKEN}"))
            .header("x-locksmith-org", &org.to_string())
            .put(&uri, json!({ "entries": entries }))
    };
    let fresh = Uuid::now_v7();
    // Not importing: nothing to store into.
    put(s.org, vec![value("NEW_KEY", fresh, 1, key)])
        .await
        .expect(StatusCode::NOT_FOUND);

    let importing = async |mode: &str| {
        let mut c = s.w.pg.admin().await;
        sql::query(
            "UPDATE integration_syncs SET state = 'running', last_run_at = now(), importing = $2 WHERE id = $1",
        )
        .bind(sync)
        .bind(mode)
        .execute(&mut c)
        .await
        .unwrap();
    };
    let versions = async |secret: Uuid| -> i64 {
        let mut c = s.w.pg.admin().await;
        sql::query_scalar("SELECT count(*) FROM secret_versions WHERE secret_id = $1")
            .bind(secret)
            .fetch_one(&mut c)
            .await
            .unwrap()
    };
    importing("skip").await;
    // Keeping ours: a key the environment has refuses the whole set, the new one included.
    put(
        s.org,
        vec![
            value("NEW_KEY", fresh, 1, key),
            value("DATABASE_URL", s.value_secret, 2, key),
        ],
    )
    .await
    .expect(StatusCode::CONFLICT);
    assert_eq!(versions(fresh).await, 0);
    // A key that is not the environment's, the connection's own sign-in secret, another org: refused.
    put(s.org, vec![value("NEW_KEY", fresh, 1, Uuid::now_v7())])
        .await
        .expect(StatusCode::CONFLICT);
    importing("overwrite").await;
    put(s.org, vec![value("RENDER_API_KEY", s.token_secret, 2, key)])
        .await
        .expect(StatusCode::CONFLICT);
    put(s.other, vec![value("NEW_KEY", fresh, 1, key)])
        .await
        .expect(StatusCode::NOT_FOUND);
    // A version that is not the next one.
    put(s.org, vec![value("DATABASE_URL", s.value_secret, 5, key)])
        .await
        .expect(StatusCode::CONFLICT);

    // A dynamic secret has no stored value to replace.
    let dynamic: Uuid = sql::query_scalar(
        "INSERT INTO secrets (org_id, project_id, environment_id, name, kind) \
         VALUES ($1, $2, $3, 'DYNAMIC_DB', 'dynamic') RETURNING id",
    )
    .bind(s.org)
    .bind(s.project)
    .bind(s.env)
    .fetch_one(&mut c)
    .await
    .unwrap();
    put(s.org, vec![value("DYNAMIC_DB", dynamic, 1, key)])
        .await
        .expect(StatusCode::CONFLICT);

    // Replacing ours and adding a new key, at once.
    put(
        s.org,
        vec![
            value("NEW_KEY", fresh, 1, key),
            value("DATABASE_URL", s.value_secret, 2, key),
            // The provider's name, odd as it is: it must not stop the others.
            value("ODD_KEY\u{200b}", Uuid::now_v7(), 1, key),
        ],
    )
    .await
    .expect(StatusCode::NO_CONTENT);
    assert_eq!(
        (versions(fresh).await, versions(s.value_secret).await),
        (1, 2)
    );
    let (name, env, key_id): (String, Uuid, String) = sql::query_as(
        "SELECT s.name, s.environment_id, v.key_id FROM secrets s \
         JOIN secret_versions v ON v.secret_id = s.id WHERE s.id = $1",
    )
    .bind(fresh)
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert_eq!(
        (name.as_str(), env, key_id),
        ("NEW_KEY", s.env, format!("seal:{key}"))
    );
    let kinds: Vec<String> = s.w.ledger(s.org).await.into_iter().map(|e| e.0).collect();
    assert!(kinds.contains(&"secret.created".to_owned()), "{kinds:?}");
    assert_eq!(
        kinds
            .iter()
            .filter(|k| *k == "secret.version_created")
            .count(),
        3,
        "{kinds:?}"
    );
}

#[tokio::test]
async fn a_sync_that_fails_for_good_is_told_once_until_a_run_works_again() {
    let s = setup("int-sync-failing").await;
    let conn = make_connection(&s).await;
    let sync = make_sync(&s, conn).await;
    let run = async |next: Result<RunReport, RunError>| {
        s.answer(next);
        s.w.anonymous()
            .dev(s.org)
            .post(&format!("/v1/syncs/{sync}/run"), json!({}))
            .await
            .expect(StatusCode::OK)
            .body
    };
    let failing = async || -> Vec<String> {
        s.w.ledger(s.org)
            .await
            .into_iter()
            .filter(|e| e.0 == "integration.sync_failing")
            .map(|e| e.3)
            .collect()
    };
    let refused = || {
        Ok(RunReport {
            error: Some("auth".into()),
            ..RunReport::default()
        })
    };

    // A failure that may pass is retried by itself: nobody is told yet.
    let y = run(transient()).await;
    assert!(y["next_run_at"].is_string());
    assert!(failing().await.is_empty());

    // A refused sign-in will not pass by itself: the ledger says so once, with the sync's ids and why.
    run(refused()).await;
    let told = failing().await;
    assert_eq!(told.len(), 1);
    let attrs: Value = serde_json::from_str(&told[0]).unwrap();
    assert_eq!(attrs["reason"]["code"], "auth");
    assert_eq!(attrs["sync_id"]["id"], sync.to_string());
    assert_eq!(attrs["connection_id"]["id"], conn.to_string());
    assert_eq!(attrs["project_id"]["id"], s.project.to_string());

    // Failing again, the same way or another, tells nobody again.
    run(refused()).await;
    run(Err(RunError::Unavailable)).await;
    assert_eq!(failing().await.len(), 1);

    // Once a run works, the next failure for good is told again.
    run(worked()).await;
    run(refused()).await;
    assert_eq!(failing().await.len(), 2);

    // Retries running out: every try but the last is quiet, the last is told once.
    run(worked()).await;
    for _ in 0..MAX_AUTO_ATTEMPTS - 1 {
        let y = run(transient()).await;
        assert!(y["next_run_at"].is_string(), "{y}");
    }
    assert_eq!(failing().await.len(), 2);
    let y = run(transient()).await;
    assert!(y["next_run_at"].is_null(), "{y}");
    assert_eq!(failing().await.len(), 3);

    // A sync that runs only when a person asks: a failure that may pass is theirs to see, one that will not is told.
    run(worked()).await;
    s.w.anonymous()
        .dev(s.org)
        .patch(&format!("/v1/syncs/{sync}"), json!({ "auto_sync": false }))
        .await
        .expect(StatusCode::OK);
    run(transient()).await;
    run(Err(RunError::Unavailable)).await;
    assert_eq!(failing().await.len(), 3);
    run(refused()).await;
    assert_eq!(failing().await.len(), 4);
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

#[tokio::test]
async fn nothing_is_imported_into_an_environment_whose_changes_need_approval() {
    let s = setup("int-import-held").await;
    let conn = make_connection(&s).await;
    let sync = make_sync(&s, conn).await;
    s.w.exec(
        "UPDATE environments SET require_approval = true \
         WHERE id = (SELECT environment_id FROM integration_syncs WHERE id = $1)",
        &[sync],
    )
    .await;
    s.w.anonymous()
        .dev(s.org)
        .post(
            &format!("/v1/syncs/{sync}/import"),
            json!({ "overwrite": true }),
        )
        .await
        .expect(StatusCode::CONFLICT);
    assert!(
        s.gw.asked.lock().unwrap().is_empty(),
        "the gateway is not asked"
    );
}

/// A build whose process sleeps between requests has a queue call this, and again after the wait it answers.
#[tokio::test(flavor = "multi_thread")]
async fn a_queued_job_runs_the_due_sync_and_says_when_to_come_back() {
    use ls_control_plane::work::{Job, run};
    let s = setup("int-job").await;
    let conn = make_connection(&s).await;
    let sync = make_sync(&s, conn).await;

    // Too early: it says how long is left.
    let wait = run(&s.state, s.org, Job::Syncs).await.unwrap().unwrap();
    assert!((5..=10).contains(&wait.as_secs()), "{wait:?}");
    assert_eq!(s.runs(), 0);

    time_passes(&s, sync).await;
    assert_eq!(run(&s.state, s.other, Job::Syncs).await, Ok(None));
    assert_eq!(s.runs(), 0, "each workspace has its own job");
    s.answer(transient());
    let wait = run(&s.state, s.org, Job::Syncs).await.unwrap().unwrap();
    assert!((20..=31).contains(&wait.as_secs()), "{wait:?}");
    assert_eq!(s.runs(), 1);

    time_passes(&s, sync).await;
    s.answer(worked());
    assert_eq!(run(&s.state, s.org, Job::Syncs).await, Ok(None));
    assert_eq!(s.runs(), 2);
}

/// The next try of a person's failed run belongs to the automatic runs, so they must hear of it.
#[tokio::test(flavor = "multi_thread")]
async fn a_persons_failed_run_asks_for_its_next_try() {
    let s = setup("int-retry").await;
    let conn = make_connection(&s).await;
    let sync = make_sync(&s, conn).await;
    let mut changes = s.changes.subscribe();
    // Every run asks once when it starts (its lease, should it never finish); a failed one asks again for its next try.
    for (answer, asks) in [(worked(), 1), (transient(), 2)] {
        s.answer(answer);
        s.w.anonymous()
            .dev(s.org)
            .post(&format!("/v1/syncs/{sync}/run"), json!({}))
            .await
            .expect(StatusCode::OK);
        let mut asked = 0;
        while let Ok(change) = changes.try_recv() {
            asked += i32::from(change.syncs);
        }
        assert_eq!(asked, asks);
    }
}

/// The process stops in the middle of a run a person started: the sync says so, and the change is sent after all.
#[tokio::test(flavor = "multi_thread")]
async fn a_persons_run_that_never_finished_reads_as_failed_and_is_started_again() {
    let s = setup("int-run-lost").await;
    let auto = s.auto();
    let conn = make_connection(&s).await;
    let sync = make_sync(&s, conn).await;
    s.gw.hang.store(true, std::sync::atomic::Ordering::SeqCst);
    let path = format!("/v1/syncs/{sync}/run");
    let run = s.w.anonymous().dev(s.org).post(&path, json!({}));
    let stopped = tokio::time::timeout(std::time::Duration::from_secs(2), run).await;
    assert!(stopped.is_err(), "the run hangs");
    s.gw.hang.store(false, std::sync::atomic::Ordering::SeqCst);
    let y = read(&s, sync).await;
    assert_eq!(
        (&y["state"], &y["stale"]),
        (&json!("running"), &json!(false))
    );
    auto.run_pass().await;
    assert_eq!(s.runs(), 1, "within its window the run is left alone");

    time_passes(&s, sync).await;
    let y = read(&s, sync).await;
    assert_eq!(
        (&y["state"], &y["last_error"]),
        (&json!("failed"), &json!("interrupted"))
    );
    s.answer(worked());
    assert_eq!(auto.run_pass().await.ok, 1);
    let y = read(&s, sync).await;
    assert_eq!(
        (&y["state"], &y["last_error"]),
        (&json!("ok"), &Value::Null)
    );
    assert!(y["next_run_at"].is_null());

    // One that does not run by itself also says it failed, and waits for a person.
    let mut c = s.w.pg.admin().await;
    sql::query(
        "UPDATE integration_syncs SET auto_sync = false, state = 'running', \
             last_run_at = now() - interval '1 hour' WHERE id = $1",
    )
    .bind(sync)
    .execute(&mut c)
    .await
    .unwrap();
    assert_eq!(read(&s, sync).await["state"], "failed");
    auto.run_pass().await;
    assert_eq!(s.runs(), 2);
}

/// A removal that never finished is not tried again by itself: an ordinary run would write the keys back.
#[tokio::test(flavor = "multi_thread")]
async fn a_removal_that_never_finished_waits_for_a_person() {
    let s = setup("int-removal-lost").await;
    let auto = s.auto();
    let conn = make_connection(&s).await;
    let sync = make_sync(&s, conn).await;
    s.gw.hang.store(true, std::sync::atomic::Ordering::SeqCst);
    let path = format!("/v1/syncs/{sync}?remove_keys=true");
    let removal = s.w.anonymous().dev(s.org).delete(&path);
    let stopped = tokio::time::timeout(std::time::Duration::from_secs(2), removal).await;
    assert!(stopped.is_err(), "the removal hangs");
    s.gw.hang.store(false, std::sync::atomic::Ordering::SeqCst);
    time_passes(&s, sync).await;
    auto.run_pass().await;
    assert_eq!(s.runs(), 1);
    let y = read(&s, sync).await;
    assert_eq!(
        (&y["state"], &y["last_error"]),
        (&json!("failed"), &json!("removal_interrupted"))
    );
}

/// An import puts the sync back as it was, but never back to a run that had stopped. One that stops itself is not followed
/// by a run, which would write over the values the person wanted.
#[tokio::test(flavor = "multi_thread")]
async fn an_import_never_leaves_a_sync_running() {
    let s = setup("int-import-lost").await;
    let auto = s.auto();
    let conn = make_connection(&s).await;
    let sync = make_sync(&s, conn).await;
    let mut c = s.w.pg.admin().await;
    sql::query(
        "UPDATE integration_syncs SET state = 'running', stale = false, \
             last_run_at = now() - interval '1 hour' WHERE id = $1",
    )
    .bind(sync)
    .execute(&mut c)
    .await
    .unwrap();
    let path = format!("/v1/syncs/{sync}/import");
    s.answer(worked());
    s.w.anonymous()
        .dev(s.org)
        .post(&path, json!({}))
        .await
        .expect(StatusCode::OK);
    let kept: (String, bool) = sql::query_as(
        "SELECT state, retry_at IS NULL AND importing IS NULL FROM integration_syncs WHERE id = $1",
    )
    .bind(sync)
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert_eq!(kept, ("failed".to_owned(), true));
    assert_eq!(read(&s, sync).await["last_error"], "interrupted");

    s.gw.hang.store(true, std::sync::atomic::Ordering::SeqCst);
    let import = s.w.anonymous().dev(s.org).post(&path, json!({}));
    let stopped = tokio::time::timeout(std::time::Duration::from_secs(2), import).await;
    assert!(stopped.is_err(), "the import hangs");
    s.gw.hang.store(false, std::sync::atomic::Ordering::SeqCst);
    time_passes(&s, sync).await;
    let before = s.runs();
    auto.run_pass().await;
    assert_eq!(s.runs(), before);
    let y = read(&s, sync).await;
    assert_eq!(
        (&y["state"], &y["last_error"]),
        (&json!("failed"), &json!("import_interrupted"))
    );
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

#[tokio::test]
async fn a_plan_can_limit_syncs_and_the_ones_there_keep_running() {
    let s = setup("int-sync-limit").await;
    let conn = make_connection(&s).await;
    make_sync(&s, conn).await;
    s.w.exec("UPDATE integration_syncs SET name = 'The first'", &[])
        .await;
    make_sync(&s, conn).await;
    s.w.exec(
        r#"UPDATE plans SET limits = '{"syncs": 1}' WHERE id = 'free'"#,
        &[],
    )
    .await;
    let as_org = || s.w.anonymous().dev(s.org);
    let refused = as_org()
        .post(
            "/v1/syncs",
            json!({
                "project_id": s.project, "environment_id": s.env, "connection_id": conn, "name": "One more",
                "scope": { "service_id": "srv-abc123" }, "options": { "prefix": "", "deletion": "keep" },
            }),
        )
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(refused.body["type"], "urn:locksmith:problem:plan-limit");
    assert_eq!(refused.body["detail"], "The Free plan includes 1 sync");
    assert_eq!(s.w.count("integration_syncs", s.org, "true").await, 2);
}
