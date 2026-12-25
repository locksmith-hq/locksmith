//! Restore an older secret version as the newest one: the API records the request, the gateway reads it back,
//! re-seals the old value for the new version and stores it.

mod common;

use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::entities;
use common::people::World;
use http_body_util::BodyExt as _;
use ls_control_plane::app::AppState;
use ls_control_plane::auth::{OrgBinding, OrgRole, ServiceToken};
use ls_control_plane::authz::roles::Held;
use ls_control_plane::db::sql;
use ls_control_plane::seal_keys::{ProvisionedSealKey, SealKeyFuture, SealKeySource};
use ls_control_plane::secret_changes;
use ls_control_plane::version_restore::{ResealError, ResealFuture, VersionReseal};
use secrecy::SecretString;
use serde_json::{Value, json};
use tower::ServiceExt as _;
use uuid::Uuid;

// Test-only token value.
const TOKEN: &str = "test-only-gateway-service-token-0123456789";

struct FakeCore;

impl SealKeySource for FakeCore {
    fn provision(&self, _org_id: Uuid, _environment_id: Uuid) -> SealKeyFuture<'_> {
        Box::pin(async move {
            Ok(ProvisionedSealKey {
                key_id: Uuid::now_v7(),
                public_key: vec![7; 1216],
                wrapped_private_key: vec![8; 80],
                wrap_key_id: "gateway:v1".to_owned(),
                signature: vec![9; 64 + 3309],
                signing_key_id: "seal-sign:0102030405060708".to_owned(),
            })
        })
    }
}

const WORKS: u8 = 0;
const DOWN: u8 = 1;
/// Stores with a key that is not the environment's: the API answers 409.
const WRONG_KEY: u8 = 2;
/// A gateway from before copies: it names no secret it opened.
const OLD: u8 = 3;

/// Does what the gateway does, through the API's own internal routes.
#[derive(Default)]
struct FakeGateway {
    app: OnceLock<Router>,
    key: Mutex<Option<Uuid>>,
    mode: AtomicU8,
    asked: Mutex<Vec<(Uuid, Uuid)>>,
    targets: Mutex<Vec<Value>>,
}

impl FakeGateway {
    async fn call(
        &self,
        org: Uuid,
        verb: Method,
        uri: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut b = Request::builder()
            .method(verb)
            .uri(uri)
            .header("authorization", format!("Bearer {TOKEN}"))
            .header("x-locksmith-org", org.to_string());
        let body = match body {
            Some(v) => {
                b = b.header("content-type", "application/json");
                Body::from(serde_json::to_vec(&v).unwrap())
            }
            None => Body::empty(),
        };
        let resp = self
            .app
            .get()
            .unwrap()
            .clone()
            .oneshot(b.body(body).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }
}

impl VersionReseal for FakeGateway {
    fn reseal(&self, org_id: Uuid, restore_id: Uuid) -> ResealFuture<'_> {
        Box::pin(async move {
            self.asked.lock().unwrap().push((org_id, restore_id));
            if self.mode.load(Ordering::SeqCst) == DOWN {
                return Err(ResealError::Unavailable);
            }
            let uri = format!("/internal/v1/version-restores/{restore_id}");
            let (status, target) = self.call(org_id, Method::GET, &uri, None).await;
            assert_eq!(status, StatusCode::OK, "{target}");
            self.targets.lock().unwrap().push(target.clone());
            // The environment's active X-Wing key, as the gateway reads it.
            let env = target["environment_id"].as_str().unwrap();
            let (status, k) = self
                .call(
                    org_id,
                    Method::GET,
                    &format!("/internal/v1/environments/{env}/reseal-key"),
                    None,
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{k}");
            let key = if self.mode.load(Ordering::SeqCst) == WRONG_KEY {
                Uuid::now_v7()
            } else {
                k["key_id"].as_str().unwrap().parse().unwrap()
            };
            let mut body = json!({
                "key_id": key,
                "ciphertext": blob(1, "0198c0de-0000-7000-8000-00000000d0d0", 72),
                "wrapped_dek": blob(4, &key.to_string(), 1188),
            });
            if self.mode.load(Ordering::SeqCst) != OLD {
                body["opened_secret_id"] = target["from_secret_id"].clone();
            }
            match self.call(org_id, Method::PUT, &uri, Some(body)).await.0 {
                StatusCode::NO_CONTENT => Ok(()),
                StatusCode::CONFLICT => Err(ResealError::Conflict),
                _ => Err(ResealError::Unavailable),
            }
        })
    }
}

/// An A0-7 blob of `len` bytes: magic, format 1, the algorithm and a key id.
fn blob(alg: u8, key: &str, len: usize) -> String {
    let mut b = vec![0x4c, 0x53, 1, alg];
    b.extend_from_slice(key.parse::<Uuid>().unwrap().as_bytes());
    b.resize(len, 0xab);
    B64.encode(b)
}

struct Setup {
    w: World,
    gw: Arc<FakeGateway>,
    org: Uuid,
    other: Uuid,
    secret: Uuid,
    /// `/v1/projects/{project}/environments/{environment}/secrets/{secret}`.
    path: String,
}

impl Setup {
    async fn restore(&self, org: Uuid, version: i32) -> common::people::Reply {
        let uri = format!("{}/versions/{version}/restore", self.path);
        self.w.anonymous().dev(org).post(&uri, json!({})).await
    }

    async fn versions(&self) -> Vec<(i32, String)> {
        let mut c = self.w.pg.admin().await;
        sql::query_as(
            "SELECT version, key_id FROM secret_versions WHERE secret_id = $1 ORDER BY version",
        )
        .bind(self.secret)
        .fetch_all(&mut c)
        .await
        .unwrap()
    }
}

async fn new_org(w: &World, name: &str) -> Uuid {
    let r = w
        .anonymous()
        .post("/v1/orgs", json!({ "name": name }))
        .await;
    w.internal_id(r.expect(StatusCode::CREATED).body["id"].as_str().unwrap())
        .await
}

/// A secret with three sealed versions.
async fn setup(name: &str) -> Setup {
    setup_with(name, |_| {}).await
}

/// As [`setup`], showing `seen` the app's state.
async fn setup_with(name: &str, seen: impl FnOnce(&AppState)) -> Setup {
    let gw = Arc::new(FakeGateway::default());
    let reseal: Arc<dyn VersionReseal> = gw.clone();
    let w = World::start_with(|s| {
        let s = s
            .with_seal_keys(Arc::new(FakeCore))
            .with_version_reseal(reseal)
            .with_service_token(ServiceToken::new(SecretString::from(TOKEN)));
        seen(&s);
        s
    })
    .await;
    gw.app.set(w.app.clone()).ok().unwrap();
    let org = new_org(&w, name).await;
    let other = new_org(&w, &format!("{name}-other")).await;
    let mut m = w.pg.make(org).await;
    let entities::Place { project, env } = m.place("p", "e").await;
    let secret = m.secret(env, "API_KEY").await;
    let env_path = format!("/v1/projects/{project}/environments/{env}");
    let k = w
        .anonymous()
        .dev(org)
        .get(&format!("{env_path}/seal-key"))
        .await
        .expect(StatusCode::OK)
        .body;
    let key = ls_control_plane::public_id::from_ref(k["key_ref"].as_str().unwrap()).unwrap();
    *gw.key.lock().unwrap() = Some(key);
    let path = format!("{env_path}/secrets/{secret}");
    for version in 1..=3 {
        let body = json!({
            "version": version,
            "key_ref": k["key_ref"],
            "ciphertext": blob(1, "0198c0de-0000-7000-8000-00000000d0d0", 72),
            "wrapped_dek": blob(4, &key.to_string(), 1188),
        });
        w.anonymous()
            .dev(org)
            .post(&format!("{path}/sealed-versions"), body)
            .await
            .expect(StatusCode::CREATED);
    }
    Setup {
        w,
        gw,
        org,
        other,
        secret,
        path,
    }
}

#[tokio::test]
async fn an_old_version_comes_back_as_the_next_one_and_is_recorded() {
    let s = setup("restore-ok").await;
    let r = s.restore(s.org, 1).await.expect(StatusCode::CREATED);
    assert_eq!(r.body["version"], 4);
    let text = r.text.clone();
    assert!(
        !text.contains("ciphertext") && !text.contains("wrapped_dek"),
        "{text}"
    );

    let key = s.gw.key.lock().unwrap().unwrap();
    let versions = s.versions().await;
    assert_eq!(versions.len(), 4, "every older version stays");
    assert_eq!(versions[3], (4, format!("seal:{key}")));

    let target = s.gw.targets.lock().unwrap()[0].clone();
    assert_eq!(target["secret_id"], s.secret.to_string());
    assert_eq!(
        (target["from_version"].clone(), target["to_version"].clone()),
        (json!(1), json!(4))
    );

    let restored: Vec<_> =
        s.w.ledger(s.org)
            .await
            .into_iter()
            .filter(|e| e.0 == "secret.version_created")
            .collect();
    let (_, _, target, attrs) = restored.last().unwrap();
    assert_eq!(
        target.as_deref(),
        Some(format!("secret:{}", s.secret).as_str())
    );
    let attrs: Value = serde_json::from_str(attrs).unwrap();
    assert_eq!(
        attrs,
        json!({ "version": { "int": 4 }, "restored_from": { "int": 1 } })
    );

    // Read back once only: the restore no longer waits.
    let restore_id = s.gw.asked.lock().unwrap()[0].1;
    let uri = format!("/internal/v1/version-restores/{restore_id}");
    assert_eq!(
        s.gw.call(s.org, Method::GET, &uri, None).await.0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn the_current_version_a_missing_one_and_another_org_are_refused_without_the_gateway() {
    let s = setup("restore-refused").await;
    s.restore(s.org, 3).await.expect(StatusCode::CONFLICT);
    s.restore(s.org, 0).await.expect(StatusCode::NOT_FOUND);
    s.restore(s.org, 9).await.expect(StatusCode::NOT_FOUND);
    s.restore(s.other, 1).await.expect(StatusCode::NOT_FOUND);
    assert!(s.gw.asked.lock().unwrap().is_empty());
    assert_eq!(s.versions().await.len(), 3);
}

#[tokio::test]
async fn a_failed_gateway_or_a_wrong_key_stores_nothing() {
    let s = setup("restore-failed").await;
    s.gw.mode.store(DOWN, Ordering::SeqCst);
    s.restore(s.org, 1)
        .await
        .expect(StatusCode::SERVICE_UNAVAILABLE);
    s.gw.mode.store(WRONG_KEY, Ordering::SeqCst);
    s.restore(s.org, 1).await.expect(StatusCode::CONFLICT);
    assert_eq!(s.versions().await.len(), 3);
    let restored =
        s.w.ledger(s.org)
            .await
            .into_iter()
            .filter(|e| e.3.contains("restored_from"))
            .count();
    assert_eq!(restored, 0);

    // Works again once the gateway does.
    s.gw.mode.store(WORKS, Ordering::SeqCst);
    let r = s.restore(s.org, 2).await.expect(StatusCode::CREATED);
    assert_eq!(r.body["version"], 4);
}

#[tokio::test]
async fn the_gateway_reads_a_waiting_restore_only_in_its_own_org() {
    let s = setup("restore-org").await;
    // The gateway is down, so the request stays waiting.
    s.gw.mode.store(DOWN, Ordering::SeqCst);
    s.restore(s.org, 1)
        .await
        .expect(StatusCode::SERVICE_UNAVAILABLE);
    let restore_id = s.gw.asked.lock().unwrap()[0].1;
    let uri = format!("/internal/v1/version-restores/{restore_id}");
    assert_eq!(
        s.gw.call(s.other, Method::GET, &uri, None).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        s.gw.call(s.org, Method::GET, &uri, None).await.0,
        StatusCode::OK
    );
    // And without the service token, not at all.
    let r = s.w.anonymous().dev(s.org).get(&uri).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text);
}

#[tokio::test]
async fn an_environment_without_a_seal_key_gets_one_and_the_restore_works() {
    let s = setup("restore-no-key").await;
    // A second environment whose versions were written on the server: it never had a seal key.
    let mut c = s.w.pg.admin().await;
    let (project, env, secret): (Uuid, Uuid, Uuid) = sql::query_as(
        "WITH e AS (INSERT INTO environments (org_id, project_id, name) \
                    SELECT org_id, project_id, 'server' FROM secrets WHERE id = $1 RETURNING org_id, project_id, id), \
              s AS (INSERT INTO secrets (org_id, project_id, environment_id, name) \
                    SELECT org_id, project_id, id, 'SERVER_KEY' FROM e RETURNING project_id, environment_id, id) \
         SELECT project_id, environment_id, id FROM s",
    )
    .bind(s.secret)
    .fetch_one(&mut c)
    .await
    .unwrap();
    for version in 1..=2 {
        sql::query(
            "INSERT INTO secret_versions (org_id, secret_id, version, ciphertext, wrapped_dek, key_id) \
             VALUES ($1, $2, $3, $4, $5, 'gateway:v1')",
        )
        .bind(s.org)
        .bind(secret)
        .bind(version)
        .bind(vec![0u8; 50])
        .bind(vec![0u8; 80])
        .execute(&mut c)
        .await
        .unwrap();
    }
    assert_eq!(
        s.w.count(
            "environment_seal_keys",
            s.org,
            &format!("environment_id = '{env}'")
        )
        .await,
        0
    );

    let uri =
        format!("/v1/projects/{project}/environments/{env}/secrets/{secret}/versions/1/restore");
    let r =
        s.w.anonymous()
            .dev(s.org)
            .post(&uri, json!({}))
            .await
            .expect(StatusCode::CREATED);
    assert_eq!(r.body["version"], 3);
    assert_eq!(
        s.w.count(
            "environment_seal_keys",
            s.org,
            &format!("environment_id = '{env}' AND status = 'active'")
        )
        .await,
        1
    );
}

#[tokio::test]
async fn a_copy_into_another_secret_is_served_with_its_source_and_stored_as_its_first_version() {
    let s = setup("copy-ok").await;
    // A new secret in a new environment (restore into a new project makes both), and a copy of version 2 into it.
    let mut c = s.w.pg.admin().await;
    let (env, copy): (Uuid, Uuid) = sql::query_as(
        "WITH p AS (INSERT INTO projects (org_id, name) VALUES ($1, 'p (restored)') RETURNING org_id, id), \
              e AS (INSERT INTO environments (org_id, project_id, name) SELECT org_id, id, 'e' FROM p \
                    RETURNING org_id, project_id, id), \
              s AS (INSERT INTO secrets (org_id, project_id, environment_id, name) \
                    SELECT org_id, project_id, id, 'API_KEY' FROM e RETURNING environment_id, id) \
         SELECT environment_id, id FROM s",
    )
    .bind(s.org)
    .fetch_one(&mut c)
    .await
    .unwrap();
    let restore: Uuid = sql::query_scalar(
        "INSERT INTO version_restores (org_id, project_id, environment_id, secret_id, from_secret_id, \
             from_version, to_version) \
         SELECT org_id, project_id, id, $2, $3, 2, 1 FROM environments WHERE id = $1 RETURNING id",
    )
    .bind(env)
    .bind(copy)
    .bind(s.secret)
    .fetch_one(&mut c)
    .await
    .unwrap();
    // A copy into the same secret must still move forward.
    let same = sql::query(
        "INSERT INTO version_restores (org_id, project_id, environment_id, secret_id, from_secret_id, \
             from_version, to_version) \
         SELECT org_id, project_id, environment_id, id, id, 2, 1 FROM secrets WHERE id = $1",
    )
    .bind(s.secret)
    .execute(&mut c)
    .await;
    assert!(same.is_err());

    // A gateway that does not say it opened the source cannot copy: its value is refused, not stored.
    s.gw.mode.store(OLD, Ordering::SeqCst);
    assert!(matches!(
        s.gw.reseal(s.org, restore).await,
        Err(ResealError::Conflict)
    ));
    s.gw.mode.store(WORKS, Ordering::SeqCst);
    s.gw.reseal(s.org, restore).await.unwrap();
    let target = s.gw.targets.lock().unwrap()[0].clone();
    assert_eq!(target["secret_id"], copy.to_string());
    assert_eq!(target["from_secret_id"], s.secret.to_string());
    assert_eq!(target["to_version"], 1);
    let versions: Vec<i32> =
        sql::query_scalar("SELECT version FROM secret_versions WHERE secret_id = $1")
            .bind(copy)
            .fetch_all(&mut c)
            .await
            .unwrap();
    assert_eq!(versions, [1]);
    assert_eq!(s.versions().await.len(), 3, "the source is untouched");
    let ledger = s.w.ledger(s.org).await;
    let event = ledger
        .iter()
        .rev()
        .find(|e| e.0 == "secret.version_created")
        .unwrap();
    assert!(format!("{event:?}").contains("copied_from"), "{event:?}");
}

#[tokio::test]
async fn a_restore_of_one_secret_names_itself_as_the_source() {
    let s = setup("restore-source").await;
    s.restore(s.org, 1).await.expect(StatusCode::CREATED);
    let target = s.gw.targets.lock().unwrap()[0].clone();
    assert_eq!(target["from_secret_id"], target["secret_id"]);
}

#[tokio::test]
async fn a_restore_in_a_protected_environment_is_stored_with_its_approval() {
    let mut state = None;
    let s = setup_with("restore-held", |st| state = Some(st.clone())).await;
    let state: AppState = state.unwrap();
    let w = &s.w;
    // Ann asks, Ben decides; both are admins.
    let (ann, ben) = (w.person("ann").await, w.person("ben").await);
    for p in [ann, ben] {
        w.plant(s.org, p.id, "admin").await;
    }
    w.exec(
        "UPDATE environments SET require_approval = true WHERE id = (SELECT environment_id FROM secrets WHERE id = $1)",
        &[s.secret],
    )
    .await;
    let uri = format!("{}/versions/1/restore", s.path);
    let r = w
        .as_("ann")
        .org(s.org)
        .post(&uri, json!({}))
        .await
        .expect(StatusCode::FORBIDDEN);
    let change = w.internal_id(r.body["change_id"].as_str().unwrap()).await;
    assert_eq!(s.versions().await.len(), 3);
    assert!(
        s.gw.targets.lock().unwrap().is_empty(),
        "the gateway is not asked yet"
    );

    let ben = OrgBinding {
        org_id: s.org,
        role: Some(OrgRole::Admin),
        member: Some(ben.id),
        user: Some(ben.id),
        dev: false,
        held: Held::NONE,
    };
    // The gateway fails: nothing is stored, and the change still waits.
    s.gw.mode.store(WRONG_KEY, Ordering::SeqCst);
    assert!(
        secret_changes::approve(&state, ben, change, "")
            .await
            .is_err()
    );
    assert_eq!(s.versions().await.len(), 3);
    s.gw.mode.store(WORKS, Ordering::SeqCst);
    secret_changes::approve(&state, ben, change, "ok")
        .await
        .unwrap();
    let mut c = w.pg.admin().await;
    let done: (String, Option<Uuid>, String) =
        sql::query_as("SELECT state, decided_by, decision_note FROM secret_changes WHERE id = $1")
            .bind(change)
            .fetch_one(&mut c)
            .await
            .unwrap();
    assert_eq!(done, ("approved".to_owned(), ben.user, "ok".to_owned()));
    assert_eq!(s.versions().await.len(), 4);
}

#[tokio::test]
async fn versions_sealed_by_the_gateway_are_stored_for_all_the_secrets_or_for_none() {
    use ls_control_plane::api::sealed_versions::{SealedVersion, store};
    use ls_control_plane::problem::{ApiError, Kind};

    let s = setup("sealed-versions").await;
    let mut m = s.w.pg.make(s.org).await;
    let mut c = s.w.pg.admin().await;
    let env: Uuid = sql::query_scalar("SELECT environment_id FROM secrets WHERE id = $1")
        .bind(s.secret)
        .fetch_one(&mut c)
        .await
        .unwrap();
    // The second half of a pair, with no value yet.
    let pair = m.secret(env, "API_KEY_ID").await;
    let elsewhere = m.place("q", "e").await.env;
    let foreign = m.secret(elsewhere, "OTHER").await;
    let key = s.gw.key.lock().unwrap().unwrap();
    let sealed = |secret_id: Uuid, version: u32, key: Uuid| SealedVersion {
        secret_id,
        version,
        key_id: key,
        ciphertext: blob(1, "0198c0de-0000-7000-8000-00000000d0d0", 72),
        wrapped_dek: blob(4, &key.to_string(), 1188),
    };
    let db = s.w.pg.app_db(Default::default());
    let save = async |versions: Vec<SealedVersion>| {
        let org = s.org;
        db.with_org(org, move |c| {
            Box::pin(async move {
                let gateway = ls_audit::Actor::Service(ls_audit::service::GATEWAY);
                store(c, org, gateway, env, versions).await
            })
        })
        .await
        .map_err(|e: ApiError| e.kind)
    };

    let other_key = Uuid::now_v7();
    for refused in [
        // Someone saved version 3 meanwhile.
        vec![sealed(pair, 1, key), sealed(s.secret, 3, key)],
        vec![sealed(pair, 1, key), sealed(s.secret, 4, other_key)],
        vec![sealed(pair, 1, key), sealed(foreign, 1, key)],
        vec![sealed(pair, 1, key), sealed(Uuid::now_v7(), 1, key)],
    ] {
        assert!(matches!(save(refused).await, Err(Kind::Conflict)));
    }
    let count: i64 = sql::query_scalar("SELECT count(*) FROM secret_versions WHERE secret_id = $1")
        .bind(pair)
        .fetch_one(&mut c)
        .await
        .unwrap();
    assert_eq!((count, s.versions().await.len()), (0, 3), "all or none");

    save(vec![sealed(s.secret, 4, key), sealed(pair, 1, key)])
        .await
        .unwrap();
    assert_eq!(
        s.versions().await.last().unwrap(),
        &(4, format!("seal:{key}"))
    );
    let ledger = s.w.ledger(s.org).await;
    let saved = ledger
        .iter()
        .filter(|(kind, actor, ..)| kind == "secret.version_created" && actor.contains("gateway"))
        .count();
    assert_eq!(saved, 2, "{ledger:?}");
}

#[tokio::test]
async fn a_value_a_private_build_keeps_itself_is_checked_and_opened_with_the_workspaces_key() {
    use ls_control_plane::api::sealed_versions::{Checked, SealedVersion, check, material};
    use ls_control_plane::problem::{ApiError, Kind};

    let s = setup("sealed-elsewhere").await;
    let (org, id) = (s.org, Uuid::new_v4());
    let (status, key) =
        s.gw.call(
            org,
            Method::GET,
            &format!("/internal/v1/environments/{org}/reseal-key"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{key}");
    let key: Uuid = key["key_id"].as_str().unwrap().parse().unwrap();
    let sealed = |key: Uuid, alg: u8| SealedVersion {
        secret_id: id,
        version: 1,
        key_id: key,
        ciphertext: blob(1, "0198c0de-0000-7000-8000-00000000d0d0", 72),
        wrapped_dek: blob(alg, &key.to_string(), 1188),
    };
    let db = s.w.pg.app_db(Default::default());
    let checked = async |v: SealedVersion| {
        db.with_org(org, move |c| {
            Box::pin(async move { check(c, org, v).await })
        })
        .await
        .map_err(|e: ApiError| e.kind)
    };
    let refused = checked(sealed(Uuid::now_v7(), 4)).await.err();
    assert!(matches!(refused, Some(Kind::Conflict)));
    let refused = checked(sealed(key, 3)).await.err();
    assert!(matches!(refused, Some(Kind::Validation)));

    let kept = checked(sealed(key, 4)).await.unwrap();
    assert_eq!(kept.key_id, format!("seal:{key}"));
    let opened = async |org: Uuid, kept: Checked| {
        db.with_org(org, move |c| {
            Box::pin(async move { material(c, id, 1, &kept).await })
        })
        .await
        .map(|m| serde_json::to_value(m).unwrap())
        .map_err(|e: ApiError| e.kind)
    };
    let answer = opened(org, checked(sealed(key, 4)).await.unwrap())
        .await
        .unwrap();
    assert_eq!(answer["secret_id"], id.to_string());
    assert_eq!(answer["key_id"], format!("seal:{key}"));
    assert_eq!(answer["seal_key"]["environment_id"], org.to_string());
    assert_eq!(answer["seal_key"]["wrap_key_id"], "gateway:v1");
    assert!(
        matches!(opened(Uuid::now_v7(), kept).await, Err(Kind::NotFound)),
        "another workspace has no such key"
    );
}
