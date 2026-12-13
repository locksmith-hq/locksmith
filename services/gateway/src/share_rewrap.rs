//! Share links for saved secrets (owner decision 2026-12-06: the gateway re-wraps).
//!
//! `POST /internal/v1/shares/{share_id}/rewrap`, called by the control plane with the gateway service token and the
//! org header when someone shares a saved secret by link. The gateway reads the share back from the control plane
//! (`GET /internal/v1/shares/{share_id}`: the secret, its version and the link's X-Wing public key), unwraps the
//! version's data key exactly as the decrypt path does, and seals that key with HPKE to the link's public key.
//! It answers with that sealed key only; it never opens the value, and the data key is zeroized when this returns.
//!
//! The request names nothing but the share, so a caller holding the token cannot choose the key a data key is
//! sealed to: the public key comes from the control plane's record of a share that a project manager made, which
//! is still waiting for its key and at most a minute old. Every failure is a bare status with no body detail.

use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ls_envelope::{SealKeyKind, SealPublicKey, ShareBinding, rewrap_for_link};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::decrypt::{
    ControlPlane, DecryptError, Internal, MaterialError, MaterialSource, Unwrapper, open_data_key,
};

/// The route, relative to the gateway's root.
pub const PATH: &str = "/internal/v1/shares/{share_id}/rewrap";

/// Largest answer read for a share.
const MAX_TARGET_RESPONSE: usize = 4 * 1024;

/// What the route needs. No `Debug`: the control-plane client holds the token.
#[derive(Clone)]
pub struct RewrapState {
    pub control_plane: Arc<ControlPlane>,
    pub unwrapper: Arc<dyn Unwrapper>,
    /// A fixed-org gateway serves only its own org; the shared gateway serves every org.
    pub fixed_org: Option<Uuid>,
}

#[derive(Deserialize)]
struct Target {
    share_id: Uuid,
    secret_id: Uuid,
    version: u32,
    link_public_key: String,
}

#[derive(Serialize)]
struct Rewrapped {
    share_id: Uuid,
    wrapped_dek: String,
}

pub fn router(state: RewrapState) -> Router {
    Router::new().route(PATH, post(rewrap)).with_state(state)
}

async fn rewrap(
    State(state): State<RewrapState>,
    Path(share_id): Path<Uuid>,
    headers: HeaderMap,
) -> Response {
    let org = match state
        .control_plane
        .admit_internal(state.fixed_org, &headers)
    {
        Ok(org) => org,
        Err(status) => return status.into_response(),
    };
    match seal_for_link(&state, org, share_id).await {
        Ok(wrapped) => {
            tracing::info!(org.id = %org, share.id = %share_id, "share data key sealed to its link");
            Json(Rewrapped {
                share_id,
                wrapped_dek: B64.encode(wrapped),
            })
            .into_response()
        }
        Err(status) => {
            tracing::warn!(org.id = %org, share.id = %share_id, status = status.as_u16(), "share rewrap refused");
            status.into_response()
        }
    }
}

async fn seal_for_link(
    state: &RewrapState,
    org: Uuid,
    share_id: Uuid,
) -> Result<Vec<u8>, StatusCode> {
    let cp = state.control_plane.for_org(org);
    let body = cp
        .internal_get(
            &format!("internal/v1/shares/{share_id}"),
            MAX_TARGET_RESPONSE,
        )
        .await
        .map_err(|e| match e {
            Internal::NotFound => StatusCode::NOT_FOUND,
            _ => StatusCode::BAD_GATEWAY,
        })?;
    let target: Target = serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_GATEWAY)?;
    // Only an X-Wing key: a link made now is post-quantum like every new seal key.
    let public = B64
        .decode(target.link_public_key.as_bytes())
        .ok()
        .and_then(|b| SealPublicKey::from_bytes(&b).ok())
        .filter(|k| k.kind() == SealKeyKind::XWing)
        .ok_or(StatusCode::BAD_GATEWAY)?;
    if target.share_id != share_id || target.version == 0 {
        return Err(StatusCode::BAD_GATEWAY);
    }
    let material = cp
        .fetch(target.secret_id, target.version)
        .await
        .map_err(|e| match e {
            MaterialError::NotFound => StatusCode::NOT_FOUND,
            _ => StatusCode::BAD_GATEWAY,
        })?;
    let dek = open_data_key(
        state.unwrapper.as_ref(),
        org,
        &material,
        target.secret_id,
        target.version,
    )
    .await
    .map_err(|e| match e {
        DecryptError::Material(_) | DecryptError::Unwrap(_) => StatusCode::BAD_GATEWAY,
        DecryptError::Open => StatusCode::UNPROCESSABLE_ENTITY,
    })?;
    let binding = ShareBinding {
        org_id: *org.as_bytes(),
        bind_id: *target.secret_id.as_bytes(),
        version: target.version,
    };
    rewrap_for_link(&binding, &material.ciphertext, dek, &public)
        .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decrypt::testkit;
    use axum::body::Body;
    use axum::http::Request;
    use ls_envelope::{SecretKey32, open_share};
    use secrecy::SecretString;
    use tower::ServiceExt;
    use url::Url;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const TOKEN: &str = "test-only-gateway-service-token-0123456789";
    const ORG: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000000a1);
    const SECRET: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000000b2);
    const SHARE: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000000c3);
    const LINK: [u8; 32] = [42; 32];

    async fn app(server: &MockServer, fixed_org: Option<Uuid>) -> (Router, testkit::Sealed) {
        let sealed = testkit::seal(ORG, SECRET, 3, b"canary-shared-value");
        let public = ls_envelope::link_public_key(SecretKey32::from_bytes(LINK));
        Mock::given(method("GET"))
            .and(path(format!("/internal/v1/shares/{SHARE}")))
            .and(header("x-locksmith-org", ORG.to_string().as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "share_id": SHARE,
                "secret_id": SECRET,
                "version": 3,
                "link_public_key": B64.encode(public.to_bytes()),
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
        let router = router(RewrapState {
            control_plane: Arc::new(cp),
            unwrapper: Arc::new(testkit::FakeKms {
                dek: Some(sealed.dek),
                calls: Default::default(),
            }),
            fixed_org,
        });
        (router, sealed)
    }

    fn request(token: Option<&str>, org: Option<Uuid>) -> Request<Body> {
        let mut b = Request::post(format!("/internal/v1/shares/{SHARE}/rewrap"));
        if let Some(t) = token {
            b = b.header("authorization", format!("Bearer {t}"));
        }
        if let Some(o) = org {
            b = b.header("x-locksmith-org", o.to_string());
        }
        b.body(Body::empty()).unwrap()
    }

    #[tokio::test]
    async fn seals_the_versions_data_key_to_the_link_and_only_the_link_key_opens_it() {
        let server = MockServer::start().await;
        let (app, sealed) = app(&server, None).await;
        let resp = app.oneshot(request(Some(TOKEN), Some(ORG))).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        let text = String::from_utf8(body.to_vec()).unwrap();
        assert!(!text.contains("canary-shared-value"));
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["share_id"], SHARE.to_string());
        let wrapped = B64.decode(v["wrapped_dek"].as_str().unwrap()).unwrap();
        assert_eq!(wrapped.len(), 1188);
        let binding = ShareBinding {
            org_id: *ORG.as_bytes(),
            bind_id: *SECRET.as_bytes(),
            version: 3,
        };
        let value = open_share(
            SecretKey32::from_bytes(LINK),
            &binding,
            &sealed.ciphertext,
            &wrapped,
        )
        .unwrap();
        assert_eq!(value.expose(), b"canary-shared-value");
    }

    #[tokio::test]
    async fn refuses_without_the_token_and_outside_a_fixed_org() {
        let server = MockServer::start().await;
        let (app, _) = app(&server, Some(Uuid::from_u128(9))).await;
        for (token, org, want) in [
            (None, Some(ORG), StatusCode::UNAUTHORIZED),
            (Some("wrong"), Some(ORG), StatusCode::UNAUTHORIZED),
            (Some(TOKEN), None, StatusCode::BAD_REQUEST),
            (Some(TOKEN), Some(ORG), StatusCode::NOT_FOUND),
        ] {
            let resp = app.clone().oneshot(request(token, org)).await.unwrap();
            assert_eq!(resp.status(), want);
        }
    }

    #[tokio::test]
    async fn a_share_the_control_plane_does_not_know_is_a_404() {
        let server = MockServer::start().await;
        let (app, _) = app(&server, None).await;
        let other = Uuid::from_u128(7);
        let resp = app
            .oneshot(request(Some(TOKEN), Some(other)))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }
}
