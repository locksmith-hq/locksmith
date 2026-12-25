//! Kubernetes clusters that pull an environment's secrets (plan easier-integrations.md, slice S8).
//!
//! `POST /internal/v1/kubernetes-clusters/{cluster_id}/rewrap`, called by the control plane with the gateway service
//! token and the org header when a cluster asks for its secrets. The gateway reads the cluster back from the control
//! plane (`GET /internal/v1/kubernetes-clusters/{cluster_id}`: its X-Wing public key and the versions it has no data
//! key for), unwraps each version's data key as the decrypt path does and seals it to that public key, as for a share
//! link ([`crate::share_rewrap`]). It never opens a value, and each data key is zeroized once sealed.
//!
//! The request names nothing but the cluster, so a caller holding the token cannot choose the key a data key is
//! sealed to. A version that cannot be sealed fails the whole call: a cluster gets every secret or no change.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ls_envelope::{SealKeyKind, SealPublicKey, ShareBinding, rewrap_for_link};
use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;
use uuid::Uuid;

use crate::decrypt::{ControlPlane, Internal, MaterialSource, Unwrapper, open_data_key};

/// The route, relative to the gateway's root.
pub const PATH: &str = "/internal/v1/kubernetes-clusters/{cluster_id}/rewrap";
/// Largest answer read for a cluster: a public key and at most 50 ids.
const MAX_TARGET_RESPONSE: usize = 16 * 1024;
const MAX_KEYS: usize = 50;
/// Data keys opened at once.
const AT_ONCE: usize = 8;

/// What the route needs. No `Debug`: the control-plane client holds the token.
#[derive(Clone)]
pub struct ClusterRewrapState {
    pub control_plane: Arc<ControlPlane>,
    pub unwrapper: Arc<dyn Unwrapper>,
    /// A fixed-org gateway serves only its own org; the shared gateway serves every org.
    pub fixed_org: Option<Uuid>,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
pub(crate) struct Version {
    pub secret_id: Uuid,
    pub version: u32,
}

#[derive(Deserialize)]
struct Target {
    cluster_id: Uuid,
    public_key: String,
    items: Vec<Version>,
}

#[derive(Serialize)]
pub(crate) struct Key {
    secret_id: Uuid,
    version: u32,
    wrapped_dek: String,
}

#[derive(Serialize)]
struct Rewrapped {
    cluster_id: Uuid,
    keys: Vec<Key>,
}

pub fn router(state: ClusterRewrapState) -> Router {
    Router::new().route(PATH, post(rewrap)).with_state(state)
}

async fn rewrap(
    State(state): State<ClusterRewrapState>,
    Path(cluster_id): Path<Uuid>,
    headers: HeaderMap,
) -> Response {
    let org = match state
        .control_plane
        .admit_internal(state.fixed_org, &headers)
    {
        Ok(org) => org,
        Err(status) => return status.into_response(),
    };
    match seal_all(&state, org, cluster_id).await {
        Ok(keys) => {
            tracing::info!(org_id = %org, cluster_id = %cluster_id, count = keys.len(), "data keys sealed to a cluster");
            Json(Rewrapped { cluster_id, keys }).into_response()
        }
        Err(status) => {
            tracing::warn!(org_id = %org, cluster_id = %cluster_id, status = status.as_u16(), "cluster rewrap refused");
            status.into_response()
        }
    }
}

async fn seal_all(
    state: &ClusterRewrapState,
    org: Uuid,
    cluster_id: Uuid,
) -> Result<Vec<Key>, StatusCode> {
    let cp = state.control_plane.for_org(org);
    let body = cp
        .internal_get(
            &format!("internal/v1/kubernetes-clusters/{cluster_id}"),
            MAX_TARGET_RESPONSE,
        )
        .await
        .map_err(|e| match e {
            Internal::NotFound => StatusCode::NOT_FOUND,
            _ => StatusCode::BAD_GATEWAY,
        })?;
    let target: Target = serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_GATEWAY)?;
    let public = B64
        .decode(target.public_key.as_bytes())
        .ok()
        .and_then(|b| SealPublicKey::from_bytes(&b).ok())
        .filter(|k| k.kind() == SealKeyKind::XWing)
        .ok_or(StatusCode::BAD_GATEWAY)?;
    if target.cluster_id != cluster_id || target.items.len() > MAX_KEYS {
        return Err(StatusCode::BAD_GATEWAY);
    }
    seal_versions(&state.unwrapper, cp, org, public, target.items).await
}

/// Opens each version's data key and seals it to `public`. All of them, or none.
pub(crate) async fn seal_versions(
    unwrapper: &Arc<dyn Unwrapper>,
    cp: ControlPlane,
    org: Uuid,
    public: SealPublicKey,
    versions: Vec<Version>,
) -> Result<Vec<Key>, StatusCode> {
    let (cp, public) = (Arc::new(cp), Arc::new(public));
    let mut keys = Vec::with_capacity(versions.len());
    let mut waiting = versions.into_iter();
    let mut running = JoinSet::new();
    loop {
        while running.len() < AT_ONCE
            && let Some(v) = waiting.next()
        {
            let (unwrapper, cp, public) = (unwrapper.clone(), cp.clone(), public.clone());
            running.spawn(async move { seal_one(unwrapper.as_ref(), &cp, org, &public, v).await });
        }
        match running.join_next().await {
            None => return Ok(keys),
            Some(done) => keys.push(done.map_err(|_| StatusCode::BAD_GATEWAY)??),
        }
    }
}

async fn seal_one(
    unwrapper: &dyn Unwrapper,
    cp: &ControlPlane,
    org: Uuid,
    public: &SealPublicKey,
    v: Version,
) -> Result<Key, StatusCode> {
    let material = cp
        .fetch(v.secret_id, v.version)
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    let dek = open_data_key(unwrapper, org, &material, v.secret_id, v.version)
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    let binding = ShareBinding {
        org_id: *org.as_bytes(),
        bind_id: *v.secret_id.as_bytes(),
        version: v.version,
    };
    let wrapped = rewrap_for_link(&binding, &material.ciphertext, dek, public)
        .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;
    Ok(Key {
        secret_id: v.secret_id,
        version: v.version,
        wrapped_dek: B64.encode(wrapped),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decrypt::testkit;
    use axum::body::Body;
    use axum::http::Request;
    use ls_envelope::{SecretKey32, link_public_key, open_share};
    use secrecy::SecretString;
    use tower::ServiceExt;
    use url::Url;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const TOKEN: &str = "test-only-gateway-service-token-0123456789";
    const ORG: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000000a1);
    const SECRET: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000000b2);
    const CLUSTER: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000000c4);
    const KEY: [u8; 32] = [43; 32];

    /// A cluster that still needs `asked`; only `(SECRET, 3)` has material.
    async fn app(
        server: &MockServer,
        fixed_org: Option<Uuid>,
        asked: &[(Uuid, u32)],
    ) -> (Router, testkit::Sealed) {
        let sealed = testkit::seal(ORG, SECRET, 3, b"canary-cluster-value");
        let secrets: Vec<_> = asked
            .iter()
            .map(|(s, v)| serde_json::json!({ "secret_id": s, "version": v }))
            .collect();
        Mock::given(method("GET"))
            .and(path(format!("/internal/v1/kubernetes-clusters/{CLUSTER}")))
            .and(header("x-locksmith-org", ORG.to_string().as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "cluster_id": CLUSTER,
                "public_key": B64.encode(link_public_key(SecretKey32::from_bytes(KEY)).to_bytes()),
                "items": secrets,
            })))
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/internal/v1/secrets/{SECRET}/versions/3/material"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(sealed.json(SECRET, 3)))
            .mount(server)
            .await;
        let cp = ControlPlane::new(
            Url::parse(&server.uri()).unwrap(),
            Uuid::nil(),
            SecretString::from(TOKEN),
        )
        .unwrap();
        let router = router(ClusterRewrapState {
            control_plane: Arc::new(cp),
            unwrapper: Arc::new(testkit::FakeKms {
                dek: Some(sealed.dek),
                calls: Default::default(),
            }),
            fixed_org,
        });
        (router, sealed)
    }

    async fn call(app: Router, token: Option<&str>, org: Uuid) -> (StatusCode, String) {
        let mut b = Request::post(format!("/internal/v1/kubernetes-clusters/{CLUSTER}/rewrap"))
            .header("x-locksmith-org", org.to_string());
        if let Some(t) = token {
            b = b.header("authorization", format!("Bearer {t}"));
        }
        let resp = app.oneshot(b.body(Body::empty()).unwrap()).await.unwrap();
        let status = resp.status();
        let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    #[tokio::test]
    async fn seals_each_data_key_to_the_cluster_and_only_its_key_opens_it() {
        let server = MockServer::start().await;
        // More than run at once.
        let (app, sealed) = app(&server, None, &[(SECRET, 3); 12]).await;
        let (status, text) = call(app, Some(TOKEN), ORG).await;
        assert_eq!(status, StatusCode::OK);
        assert!(!text.contains("canary-cluster-value"));
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["cluster_id"], CLUSTER.to_string());
        assert_eq!(v["keys"].as_array().unwrap().len(), 12);
        let wrapped = B64
            .decode(v["keys"][11]["wrapped_dek"].as_str().unwrap())
            .unwrap();
        let binding = ShareBinding {
            org_id: *ORG.as_bytes(),
            bind_id: *SECRET.as_bytes(),
            version: 3,
        };
        let open = |key: [u8; 32]| {
            open_share(
                SecretKey32::from_bytes(key),
                &binding,
                &sealed.ciphertext,
                &wrapped,
            )
        };
        assert_eq!(open(KEY).unwrap().expose(), b"canary-cluster-value");
        assert!(open([44; 32]).is_err());
    }

    #[tokio::test]
    async fn one_version_that_cannot_be_read_fails_the_call() {
        let server = MockServer::start().await;
        let (app, _) = app(&server, None, &[(SECRET, 3), (SECRET, 4)]).await;
        let (status, body) = call(app, Some(TOKEN), ORG).await;
        assert_eq!((status, body.as_str()), (StatusCode::BAD_GATEWAY, ""));
    }

    #[tokio::test]
    async fn refuses_without_the_token_outside_a_fixed_org_and_for_an_unknown_cluster() {
        let server = MockServer::start().await;
        let (any, _) = app(&server, None, &[]).await;
        let (fixed, _) = app(&server, Some(Uuid::from_u128(9)), &[]).await;
        for (app, token, org, want) in [
            (any.clone(), None, ORG, StatusCode::UNAUTHORIZED),
            (any.clone(), Some("wrong"), ORG, StatusCode::UNAUTHORIZED),
            (any, Some(TOKEN), Uuid::from_u128(7), StatusCode::NOT_FOUND),
            (fixed, Some(TOKEN), ORG, StatusCode::NOT_FOUND),
        ] {
            assert_eq!(call(app, token, org).await.0, want);
        }
    }
}
