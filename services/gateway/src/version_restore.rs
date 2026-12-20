//! "Restore this version" on one secret (point-in-time recovery P1, RC-2): the gateway re-seals an older value as
//! the secret's next version.
//!
//! `POST /internal/v1/version-restores/{restore_id}/reseal`, called by the control plane with the gateway service
//! token and the org header after a person asks for an older version back. The request names only the restore:
//!
//! 1. read it back from the control plane (`GET /internal/v1/version-restores/{restore_id}`: the secret, its
//!    environment, the version to bring back and the version it becomes), which serves only a restore a person asked
//!    for, still waiting, at most a minute old;
//! 2. open the old version's data key and its value, exactly as a read does;
//! 3. seal the value under a fresh data key, bound to the new version number;
//! 4. get the environment's X-Wing seal key, private half KMS-wrapped, and unwrap it. The public key is derived from
//!    that private key, so a control plane cannot slip in a key of its own: a key not wrapped by the KMS for this
//!    environment does not unwrap. Seal the new data key to it, and check the blob opens to the same key;
//! 5. store both blobs (`PUT /internal/v1/version-restores/{restore_id}`).
//!
//! A copy (restore into a new project, migration 0120) is the same request naming another secret to open
//! (`from_secret_id`): the old value is opened bound to that secret and sealed bound to the new one.
//!
//! It answers `204` once stored and `409` when the secret got a newer version or a new seal key meanwhile. The value
//! lives in a zeroizing type for the length of one request and never leaves this process; keys are dropped
//! (zeroized) before the answer. Every failure is a bare status with no body detail.

use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ls_envelope::{
    Binding, DataKey, Header, KeyId, Purpose, SealKeyKind, SealPrivateKey, open_dek_hpke,
    open_version, seal_dek_hpke, seal_version,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::decrypt::{ControlPlane, Internal, MaterialSource, Unwrapper, open_data_key};
use crate::reseal::ResealStore;

/// The route, relative to the gateway's root.
pub const PATH: &str = "/internal/v1/version-restores/{restore_id}/reseal";

/// Largest answer read for a restore or a store.
const MAX_RESPONSE: usize = 4 * 1024;

/// What the route needs. No `Debug`: the control-plane client holds the token.
#[derive(Clone)]
pub struct RestoreState {
    pub control_plane: Arc<ControlPlane>,
    pub unwrapper: Arc<dyn Unwrapper>,
    /// A fixed-org gateway serves only its own org; the shared gateway serves every org.
    pub fixed_org: Option<Uuid>,
}

#[derive(Deserialize)]
pub struct Target {
    restore_id: Uuid,
    secret_id: Uuid,
    /// The secret opened: `secret_id` for a restore (or when an older control plane leaves it out), another one for
    /// a copy.
    #[serde(default)]
    from_secret_id: Option<Uuid>,
    environment_id: Uuid,
    from_version: u32,
    to_version: u32,
}

#[derive(Serialize)]
struct Restored {
    /// The secret whose version was opened: the control plane refuses a copy that names no source or another one, so
    /// a gateway that cannot copy fails instead of storing the target's own value.
    opened_secret_id: Uuid,
    key_id: Uuid,
    ciphertext: String,
    wrapped_dek: String,
}

pub fn router(state: RestoreState) -> Router {
    Router::new().route(PATH, post(reseal)).with_state(state)
}

async fn reseal(
    State(state): State<RestoreState>,
    Path(restore_id): Path<Uuid>,
    headers: HeaderMap,
) -> Response {
    let org = match state
        .control_plane
        .admit_internal(state.fixed_org, &headers)
    {
        Ok(org) => org,
        Err(status) => return status.into_response(),
    };
    let cp = state.control_plane.for_org(org);
    match restore(&cp, state.unwrapper.as_ref(), org, restore_id).await {
        Ok(()) => {
            tracing::info!(org.id = %org, restore.id = %restore_id, "older secret version re-sealed as the newest");
            StatusCode::NO_CONTENT.into_response()
        }
        Err(status) => {
            tracing::warn!(org.id = %org, restore.id = %restore_id, status = status.as_u16(), "version restore refused");
            status.into_response()
        }
    }
}

/// Steps 1 to 5 of the module docs, for `org` through `cp`.
async fn restore<C: MaterialSource + ResealStore + Restores>(
    cp: &C,
    unwrapper: &dyn Unwrapper,
    org: Uuid,
    restore_id: Uuid,
) -> Result<(), StatusCode> {
    let target = cp.restore_target(restore_id).await.map_err(|e| match e {
        Internal::NotFound => StatusCode::NOT_FOUND,
        _ => StatusCode::BAD_GATEWAY,
    })?;
    let source = target.from_secret_id.unwrap_or(target.secret_id);
    let copy = source != target.secret_id;
    if target.restore_id != restore_id
        || target.from_version == 0
        || target.to_version == 0
        || (!copy && target.to_version <= target.from_version)
    {
        return Err(StatusCode::BAD_GATEWAY);
    }
    let bad = |_| StatusCode::UNPROCESSABLE_ENTITY;

    // 2. The old value.
    let material = cp
        .fetch(source, target.from_version)
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    let key = open_data_key(unwrapper, org, &material, source, target.from_version)
        .await
        .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;
    let header = Header::parse(&material.ciphertext).map_err(bad)?;
    let bound = |secret: Uuid, version: u32, purpose: Purpose| Binding {
        org_id: *org.as_bytes(),
        secret_id: *secret.as_bytes(),
        version,
        purpose,
    };
    let binding = |version: u32, purpose: Purpose| bound(target.secret_id, version, purpose);
    let old = DataKey::from_parts(header.key_id, key);
    let value = open_version(
        &old,
        &bound(source, target.from_version, Purpose::SecretPayload),
        &material.ciphertext,
    )
    .map_err(bad)?;
    drop(old);

    // 3. Sealed again for the new version.
    let sealed =
        seal_version(&binding(target.to_version, Purpose::SecretPayload), &value).map_err(bad)?;
    drop(value);
    let (ciphertext, dek) = sealed.into_parts();

    // 4. Its data key, sealed to the environment's X-Wing key.
    let seal_key = cp
        .target(target.environment_id)
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    let env_binding = Binding {
        org_id: *org.as_bytes(),
        secret_id: *target.environment_id.as_bytes(),
        version: 0,
        purpose: Purpose::DekWrap,
    };
    let private = unwrapper
        .unwrap_dek(&seal_key.wrapped, &env_binding)
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    let private = SealPrivateKey::from_secret(SealKeyKind::XWing, private);
    let wrap_binding = binding(target.to_version, Purpose::DekWrap);
    let key_id = KeyId(*seal_key.key_id.as_bytes());
    let wrapped = seal_dek_hpke(&dek, &private.public_key(), key_id, &wrap_binding).map_err(bad)?;
    let check = open_dek_hpke(&private, &wrap_binding, &wrapped).map_err(bad)?;
    if check.expose() != dek.expose() {
        return Err(StatusCode::UNPROCESSABLE_ENTITY);
    }
    drop((check, dek, private));

    // 5. Stored as the new version.
    match cp
        .store_restored(restore_id, source, seal_key.key_id, ciphertext, wrapped)
        .await
    {
        Ok(204) => Ok(()),
        Ok(409) => Err(StatusCode::CONFLICT),
        Ok(404) => Err(StatusCode::NOT_FOUND),
        _ => Err(StatusCode::BAD_GATEWAY),
    }
}

/// The control plane's version-restore routes, as this module uses them.
pub trait Restores {
    fn restore_target(
        &self,
        restore_id: Uuid,
    ) -> crate::decrypt::BoxFuture<'_, Result<Target, Internal>>;
    fn store_restored(
        &self,
        restore_id: Uuid,
        opened_secret_id: Uuid,
        key_id: Uuid,
        ciphertext: Vec<u8>,
        wrapped_dek: Vec<u8>,
    ) -> crate::decrypt::BoxFuture<'_, Result<u16, Internal>>;
}

impl Restores for ControlPlane {
    fn restore_target(
        &self,
        restore_id: Uuid,
    ) -> crate::decrypt::BoxFuture<'_, Result<Target, Internal>> {
        Box::pin(async move {
            let body = self
                .internal_get(
                    &format!("internal/v1/version-restores/{restore_id}"),
                    MAX_RESPONSE,
                )
                .await?;
            serde_json::from_slice(&body).map_err(|_| Internal::BadResponse)
        })
    }

    fn store_restored(
        &self,
        restore_id: Uuid,
        opened_secret_id: Uuid,
        key_id: Uuid,
        ciphertext: Vec<u8>,
        wrapped_dek: Vec<u8>,
    ) -> crate::decrypt::BoxFuture<'_, Result<u16, Internal>> {
        Box::pin(async move {
            let body = serde_json::to_vec(&Restored {
                opened_secret_id,
                key_id,
                ciphertext: B64.encode(ciphertext),
                wrapped_dek: B64.encode(wrapped_dek),
            })
            .map_err(|_| Internal::BadResponse)?;
            let (status, _) = self
                .internal_put_json(
                    &format!("internal/v1/version-restores/{restore_id}"),
                    body,
                    MAX_RESPONSE,
                )
                .await?;
            Ok(status)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decrypt::testkit;
    use axum::body::Body;
    use axum::http::Request;
    use secrecy::SecretString;
    use tower::ServiceExt;
    use url::Url;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const TOKEN: &str = "test-only-gateway-service-token-0123456789";
    const ORG: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000001a1);
    const SECRET: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000001b2);
    /// The new secret a copy writes to (restore into a new project).
    const COPY: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000001b3);
    const ENV: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000001e1);
    const RESTORE: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000001c3);
    const SEAL_KEY: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000001d4);
    const VALUE: &[u8] = b"canary-restored-value";

    /// A control plane with version 2 of SECRET, a restore of it as version 5, and the environment's seal key.
    /// The fake KMS hands back one key for everything: the old data key and the seal key's private half.
    async fn app(server: &MockServer, store_status: u16) -> (Router, testkit::Sealed) {
        app_for(
            server,
            store_status,
            serde_json::json!({
                "restore_id": RESTORE,
                "secret_id": SECRET,
                "environment_id": ENV,
                "from_version": 2,
                "to_version": 5,
            }),
        )
        .await
    }

    /// As [`app`], with the restore the control plane serves.
    async fn app_for(
        server: &MockServer,
        store_status: u16,
        target: serde_json::Value,
    ) -> (Router, testkit::Sealed) {
        let sealed = testkit::seal(ORG, SECRET, 2, VALUE);
        let base = format!("/internal/v1/version-restores/{RESTORE}");
        Mock::given(method("GET"))
            .and(path(base.clone()))
            .and(header("x-locksmith-org", ORG.to_string().as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(target))
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/internal/v1/secrets/{SECRET}/versions/2/material"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(sealed.json(SECRET, 2)))
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/internal/v1/environments/{ENV}/reseal-key")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "key_id": SEAL_KEY,
                "environment_id": ENV,
                "wrap_key_id": testkit::key().to_string(),
                "wrapped_key": B64.encode(&sealed.wrapped),
            })))
            .mount(server)
            .await;
        Mock::given(method("PUT"))
            .and(path(base))
            .respond_with(ResponseTemplate::new(store_status))
            .mount(server)
            .await;
        let cp = ControlPlane::new(
            Url::parse(&server.uri()).unwrap(),
            Uuid::nil(),
            SecretString::from(TOKEN),
        )
        .unwrap();
        let router = router(RestoreState {
            control_plane: Arc::new(cp),
            unwrapper: Arc::new(testkit::FakeKms {
                dek: Some(sealed.dek),
                calls: Default::default(),
            }),
            fixed_org: None,
        });
        (router, sealed)
    }

    fn request(token: Option<&str>, org: Option<Uuid>) -> Request<Body> {
        let mut b = Request::post(format!("/internal/v1/version-restores/{RESTORE}/reseal"));
        if let Some(t) = token {
            b = b.header("authorization", format!("Bearer {t}"));
        }
        if let Some(o) = org {
            b = b.header("x-locksmith-org", o.to_string());
        }
        b.body(Body::empty()).unwrap()
    }

    fn binding(version: u32, purpose: Purpose) -> Binding {
        Binding {
            org_id: *ORG.as_bytes(),
            secret_id: *SECRET.as_bytes(),
            version,
            purpose,
        }
    }

    #[tokio::test]
    async fn the_old_value_is_stored_as_the_new_version_sealed_to_the_environment_key() {
        let server = MockServer::start().await;
        let (app, sealed) = app(&server, 204).await;
        let resp = app.oneshot(request(Some(TOKEN), Some(ORG))).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);

        let put = server
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .find(|r| r.method.as_str() == "PUT")
            .unwrap();
        let text = String::from_utf8(put.body.clone()).unwrap();
        assert!(!text.contains("canary-restored-value"));
        let body: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(body["key_id"], SEAL_KEY.to_string());
        assert_eq!(body["opened_secret_id"], SECRET.to_string());
        let wrapped = B64.decode(body["wrapped_dek"].as_str().unwrap()).unwrap();
        let ciphertext = B64.decode(body["ciphertext"].as_str().unwrap()).unwrap();
        assert_eq!((wrapped.len(), wrapped[3]), (1188, 4));
        assert_ne!(ciphertext, sealed.ciphertext, "a fresh data key");

        // The environment key opens it, and only bound to the new version.
        let private = SealPrivateKey::from_secret(
            SealKeyKind::XWing,
            ls_envelope::SecretKey32::from_bytes(sealed.dek),
        );
        let dek = open_dek_hpke(&private, &binding(5, Purpose::DekWrap), &wrapped).unwrap();
        assert!(open_dek_hpke(&private, &binding(2, Purpose::DekWrap), &wrapped).is_err());
        let key = DataKey::from_parts(Header::parse(&ciphertext).unwrap().key_id, dek);
        let value = open_version(&key, &binding(5, Purpose::SecretPayload), &ciphertext).unwrap();
        assert_eq!(value.expose(), VALUE);
        assert!(open_version(&key, &binding(2, Purpose::SecretPayload), &ciphertext).is_err());
    }

    #[tokio::test]
    async fn a_copy_opens_the_source_secret_and_seals_the_value_to_the_new_one() {
        let server = MockServer::start().await;
        let (app, sealed) = app_for(
            &server,
            204,
            serde_json::json!({
                "restore_id": RESTORE,
                "secret_id": COPY,
                "from_secret_id": SECRET,
                "environment_id": ENV,
                "from_version": 2,
                "to_version": 1,
            }),
        )
        .await;
        let resp = app.oneshot(request(Some(TOKEN), Some(ORG))).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        let put = server
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .find(|r| r.method.as_str() == "PUT")
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&put.body).unwrap();
        assert_eq!(body["opened_secret_id"], SECRET.to_string());
        let wrapped = B64.decode(body["wrapped_dek"].as_str().unwrap()).unwrap();
        let ciphertext = B64.decode(body["ciphertext"].as_str().unwrap()).unwrap();
        let private = SealPrivateKey::from_secret(
            SealKeyKind::XWing,
            ls_envelope::SecretKey32::from_bytes(sealed.dek),
        );
        let to = |secret: Uuid, version: u32, purpose: Purpose| Binding {
            org_id: *ORG.as_bytes(),
            secret_id: *secret.as_bytes(),
            version,
            purpose,
        };
        // Bound to the new secret's first version, never to the source.
        let dek = open_dek_hpke(&private, &to(COPY, 1, Purpose::DekWrap), &wrapped).unwrap();
        assert!(open_dek_hpke(&private, &to(SECRET, 1, Purpose::DekWrap), &wrapped).is_err());
        let key = DataKey::from_parts(Header::parse(&ciphertext).unwrap().key_id, dek);
        let value = open_version(&key, &to(COPY, 1, Purpose::SecretPayload), &ciphertext).unwrap();
        assert_eq!(value.expose(), VALUE);
        assert!(open_version(&key, &to(SECRET, 2, Purpose::SecretPayload), &ciphertext).is_err());
    }

    #[tokio::test]
    async fn a_restore_that_does_not_move_forward_is_refused() {
        let server = MockServer::start().await;
        let (app, _) = app_for(
            &server,
            204,
            serde_json::json!({
                "restore_id": RESTORE,
                "secret_id": SECRET,
                "from_secret_id": SECRET,
                "environment_id": ENV,
                "from_version": 2,
                "to_version": 1,
            }),
        )
        .await;
        let resp = app.oneshot(request(Some(TOKEN), Some(ORG))).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    }

    #[tokio::test]
    async fn a_conflict_from_the_control_plane_is_a_409() {
        let server = MockServer::start().await;
        let (app, _) = app(&server, 409).await;
        let resp = app.oneshot(request(Some(TOKEN), Some(ORG))).await.unwrap();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn refuses_without_the_token_and_a_restore_of_another_org_is_a_404() {
        let server = MockServer::start().await;
        let (app, _) = app(&server, 204).await;
        for (token, org, want) in [
            (None, Some(ORG), StatusCode::UNAUTHORIZED),
            (Some("wrong"), Some(ORG), StatusCode::UNAUTHORIZED),
            (Some(TOKEN), None, StatusCode::BAD_REQUEST),
            (Some(TOKEN), Some(Uuid::from_u128(7)), StatusCode::NOT_FOUND),
        ] {
            let resp = app.clone().oneshot(request(token, org)).await.unwrap();
            assert_eq!(resp.status(), want);
        }
        let puts = server
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .filter(|r| r.method.as_str() == "PUT")
            .count();
        assert_eq!(puts, 0);
    }
}
