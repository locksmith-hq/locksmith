//! The API on Postgres with the core in the same process: the first read of an environment's
//! seal key makes it in the core (no HTTP), the API stores it, and what a client receives
//! verifies under the core's published key. Needs Docker (`ls-pg-test`).

mod common;

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::{FakeKms, core_state};
use http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use ls_control_plane::app::{self, AppState};
use ls_control_plane::db::{Database, PoolSettings, sql};
use ls_control_plane::readiness::ReadyFlag;
use ls_envelope::{
    Binding, KeyId, KeyWrapper, Purpose, SealKeyKind, SealPrivateKey, SealPublicKey, WrappedDek,
    verify_seal_key,
};
use ls_server::seal_keys::InProcessSealKeys;
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;

const DEV_ORG: &str = "x-locksmith-dev-org";

async fn call(api: &Router, req: Request<Body>) -> (StatusCode, Value) {
    let res = api.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let body = res.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

fn bytes(v: &Value) -> Vec<u8> {
    B64.decode(v.as_str().unwrap()).unwrap()
}

#[tokio::test]
async fn an_environment_seal_key_is_made_by_the_core_in_process_and_stored() {
    let pg = ls_pg_test::Pg::start().await;
    ls_control_plane::migrate::run(pg.bootstrap())
        .await
        .expect("migrations apply");
    let kms = Arc::new(FakeKms::default());
    let core = core_state(kms.clone());
    let verifying_key = core.seal_keys().unwrap().verifying_keys().remove(0);
    let state = AppState::new(
        true,
        Arc::new(ReadyFlag::new(true)),
        Database::connect_lazy(pg.app(), PoolSettings::default()),
    )
    .with_seal_keys(Arc::new(InProcessSealKeys::new(core.seal_keys().unwrap())));
    let api = app::build(state);

    let (status, org) = call(
        &api,
        Request::post("/v1/orgs")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({ "name": "one-process" }).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{org}");
    let mut c = pg.admin().await;
    let org: Uuid = sql::query_scalar("SELECT id FROM orgs WHERE public_id = $1")
        .bind(org["id"].as_str().unwrap())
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

    let read = || {
        Request::get(format!(
            "/v1/projects/{project}/environments/{env}/seal-key"
        ))
        .header(DEV_ORG, org.to_string())
        .body(Body::empty())
        .unwrap()
    };
    let (status, key) = call(&api, read()).await;
    assert_eq!(status, StatusCode::OK, "{key}");

    // What the client checks before it seals: the core's signature over this environment's key.
    // The key's internal id comes only as an opaque ref (the console never sees a uuid).
    let key_id = ls_control_plane::public_id::from_ref(key["key_ref"].as_str().unwrap()).unwrap();
    assert_eq!(
        ls_control_plane::public_id::from_ref(key["org_ref"].as_str().unwrap()),
        Some(org)
    );
    let public = SealPublicKey::from_bytes(&bytes(&key["public_key"])).unwrap();
    verify_seal_key(
        &verifying_key,
        org.as_bytes(),
        env.as_bytes(),
        &KeyId(*key_id.as_bytes()),
        &public,
        &bytes(&key["signature"]),
    )
    .expect("the stored key verifies under the core's published key");
    assert_eq!(
        key["signing_key_id"],
        core.seal_keys().unwrap().signing_key_id()
    );
    // The answer has no private half, wrapped or not.
    assert!(key.get("wrapped_private_key").is_none());

    // Made once: the second read is the stored key, and the core was not asked again.
    let (_, again) = call(&api, read()).await;
    assert_eq!(again, key);
    assert_eq!(kms.held.lock().unwrap().len(), 1);

    // The row holds the private half only as the KMS wrapped it, for this environment.
    let stored: Vec<u8> = sql::query_scalar(
        "SELECT wrapped_private_key FROM environment_seal_keys WHERE id = $1 AND status = 'active'",
    )
    .bind(key_id)
    .fetch_one(&mut c)
    .await
    .unwrap();
    let binding = Binding {
        org_id: *org.as_bytes(),
        secret_id: *env.as_bytes(),
        version: 0,
        purpose: Purpose::DekWrap,
    };
    let wrapped = WrappedDek::from_bytes(stored).unwrap();
    let private = SealPrivateKey::from_secret(
        SealKeyKind::XWing,
        kms.unwrap(&wrapped, &binding).await.unwrap(),
    );
    assert_eq!(private.public_key().to_bytes(), public.to_bytes());
}
