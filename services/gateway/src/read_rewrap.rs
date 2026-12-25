//! The secrets a service account reads (ci-and-terminal-secrets.md, "How a value is read").
//!
//! `POST /internal/v1/service-account-reads/rewrap`, called by the control plane with the gateway service token and the
//! org header when a CI job or a server asks for its secrets. The gateway unwraps each version's data key as the decrypt
//! path does and seals it to the job's public key, as for a share link ([`crate::share_rewrap`]). It never opens a value.
//!
//! The service token alone gets nothing here. The request carries the job's own token, which the gateway verifies: it
//! must be for this org, for the first use of an identity token, and made for the very public key in the request. Then
//! the control plane has to confirm that this account may read every one of the versions
//! (`POST /internal/v1/service-account-reads/confirm`). One version that cannot be sealed fails the whole call.
//!
//! `POST /internal/v1/workspace-exports/{export_id}/rewrap` does the same for a user's export of their workspace. The
//! request names no key: the gateway asks the control plane for it
//! (`POST /internal/v1/workspace-exports/{export_id}/confirm`), which answers only for an export its user approved in the
//! console, so a caller that holds the service token cannot have anything sealed to a key of its own.

use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ls_agent_token::key_fingerprint;
use ls_envelope::{SealKeyKind, SealPublicKey};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth::{AgentAuth, AuthError};
use crate::cluster_rewrap::{Key, Version, seal_versions};
use crate::decrypt::{ControlPlane, Unwrapper};

/// The route, relative to the gateway's root.
pub const PATH: &str = "/internal/v1/service-account-reads/rewrap";
const CONFIRM: &str = "internal/v1/service-account-reads/confirm";
/// The same for a user's export of their workspace.
pub const EXPORT_PATH: &str = "/internal/v1/workspace-exports/{export_id}/rewrap";
const MAX_ITEMS: usize = 100;
/// A token, a public key and 100 ids.
const MAX_BODY: usize = 32 * 1024;
/// A confirmation is empty or one public key, and a refusal's body is not read.
const MAX_CONFIRMATION: usize = 4 * 1024;

/// What the route needs. No `Debug`: the control-plane client holds the token.
#[derive(Clone)]
pub struct ReadRewrapState {
    pub control_plane: Arc<ControlPlane>,
    pub unwrapper: Arc<dyn Unwrapper>,
    /// Verifies the job's token with the control plane's published keys.
    pub tokens: Arc<AgentAuth>,
    /// A fixed-org gateway serves only its own org; the shared gateway serves every org.
    pub fixed_org: Option<Uuid>,
}

/// No `Debug`: it holds the job's token.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ask {
    token: String,
    public_key: String,
    items: Vec<Version>,
}

#[derive(Serialize)]
struct Confirm<'a> {
    service_account_id: Uuid,
    trust_id: Uuid,
    items: &'a [Version],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportAsk {
    items: Vec<Version>,
}

#[derive(Serialize)]
struct ConfirmExport<'a> {
    items: &'a [Version],
}

#[derive(Deserialize)]
struct ExportKey {
    public_key: String,
}

#[derive(Serialize)]
struct Rewrapped {
    keys: Vec<Key>,
}

pub fn router(state: ReadRewrapState) -> Router {
    Router::new()
        .route(PATH, post(rewrap))
        .route(EXPORT_PATH, post(rewrap_export))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(state)
}

async fn rewrap(
    State(state): State<ReadRewrapState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    // The service token first: nothing of the request is read for anyone else.
    let org = match state
        .control_plane
        .admit_internal(state.fixed_org, &headers)
    {
        Ok(org) => org,
        Err(status) => return status.into_response(),
    };
    let Ok(ask) = serde_json::from_slice::<Ask>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    match seal(&state, org, ask).await {
        Ok(keys) => {
            tracing::info!(org_id = %org, count = keys.len(), "data keys sealed to a service account's job");
            Json(Rewrapped { keys }).into_response()
        }
        Err(status) => {
            tracing::warn!(org_id = %org, status = status.as_u16(), "service account rewrap refused");
            status.into_response()
        }
    }
}

async fn rewrap_export(
    State(state): State<ReadRewrapState>,
    Path(export_id): Path<Uuid>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let org = match state
        .control_plane
        .admit_internal(state.fixed_org, &headers)
    {
        Ok(org) => org,
        Err(status) => return status.into_response(),
    };
    let Ok(ask) = serde_json::from_slice::<ExportAsk>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    match seal_export(&state, org, export_id, ask.items).await {
        Ok(keys) => {
            tracing::info!(org_id = %org, export_id = %export_id, count = keys.len(), "data keys sealed to a workspace export");
            Json(Rewrapped { keys }).into_response()
        }
        Err(status) => {
            tracing::warn!(org_id = %org, export_id = %export_id, status = status.as_u16(), "export rewrap refused");
            status.into_response()
        }
    }
}

async fn seal_export(
    state: &ReadRewrapState,
    org: Uuid,
    export_id: Uuid,
    items: Vec<Version>,
) -> Result<Vec<Key>, StatusCode> {
    if items.is_empty() || items.len() > MAX_ITEMS {
        return Err(StatusCode::BAD_REQUEST);
    }
    let cp = state.control_plane.for_org(org);
    let ask = serde_json::to_vec(&ConfirmExport { items: &items })
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let path = format!("internal/v1/workspace-exports/{export_id}/confirm");
    let answer = match cp.internal_post_json(&path, ask, MAX_CONFIRMATION).await {
        Ok((200, body)) => body,
        Ok((404, _)) => return Err(StatusCode::FORBIDDEN),
        _ => return Err(StatusCode::BAD_GATEWAY),
    };
    let public = serde_json::from_slice::<ExportKey>(&answer)
        .ok()
        .and_then(|k| B64.decode(k.public_key.as_bytes()).ok())
        .and_then(|k| x_wing(&k))
        .ok_or(StatusCode::BAD_GATEWAY)?;
    seal_versions(&state.unwrapper, cp, org, public, items).await
}

/// Only an X-Wing key, which is post-quantum like every new seal key.
fn x_wing(key: &[u8]) -> Option<SealPublicKey> {
    SealPublicKey::from_bytes(key)
        .ok()
        .filter(|k| k.kind() == SealKeyKind::XWing)
}

async fn seal(state: &ReadRewrapState, org: Uuid, ask: Ask) -> Result<Vec<Key>, StatusCode> {
    let claims = state
        .tokens
        .verify_service(&ask.token)
        .await
        .map_err(|e| match e {
            AuthError::AccessUnavailable => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::FORBIDDEN,
        })?;
    let public = B64
        .decode(ask.public_key.as_bytes())
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    if claims.org != org || !claims.first || claims.key != Some(key_fingerprint(&public)) {
        return Err(StatusCode::FORBIDDEN);
    }
    let public = x_wing(&public).ok_or(StatusCode::BAD_REQUEST)?;
    if ask.items.is_empty() || ask.items.len() > MAX_ITEMS {
        return Err(StatusCode::BAD_REQUEST);
    }
    let cp = state.control_plane.for_org(org);
    let confirm = serde_json::to_vec(&Confirm {
        service_account_id: claims.sub,
        trust_id: claims.trust,
        items: &ask.items,
    })
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    match cp
        .internal_post_json(CONFIRM, confirm, MAX_CONFIRMATION)
        .await
    {
        Ok((204, _)) => {}
        Ok((404, _)) => return Err(StatusCode::FORBIDDEN),
        _ => return Err(StatusCode::BAD_GATEWAY),
    }
    seal_versions(&state.unwrapper, cp, org, public, ask.items).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::JwksSettings;
    use crate::auth::testkit::StubJwks;
    use crate::decrypt::testkit;
    use axum::body::Body;
    use axum::http::Request;
    use ls_agent_token::{AgentTokenSigner, ServiceGrant};
    use ls_envelope::{SecretKey32, ShareBinding, link_public_key, open_share};
    use secrecy::SecretString;
    use serde_json::{Value, json};
    use tower::ServiceExt;
    use url::Url;
    use wiremock::matchers::{body_json, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    use zeroize::Zeroizing;

    const TOKEN: &str = "test-only-gateway-service-token-0123456789";
    const ORG: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000000a1);
    const SECRET: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000000b2);
    const ACCOUNT: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000000c3);
    const TRUST: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000000d4);
    const KEY: [u8; 32] = [43; 32];

    fn signer() -> AgentTokenSigner {
        AgentTokenSigner::from_seed(Zeroizing::new([0x5a; 32])).unwrap()
    }

    fn public(key: [u8; 32]) -> Vec<u8> {
        link_public_key(SecretKey32::from_bytes(key)).to_bytes()
    }

    fn token(change: impl FnOnce(&mut ServiceGrant)) -> String {
        let mut grant = ServiceGrant {
            service_account: ACCOUNT,
            org: ORG,
            trust: TRUST,
            first: true,
            key: Some(key_fingerprint(&public(KEY))),
            run: None,
        };
        change(&mut grant);
        let now = time::OffsetDateTime::now_utc();
        signer().mint_service(grant, now).unwrap().token
    }

    /// A gateway whose control plane lets the account read `(SECRET, 3)` and nothing else.
    async fn app(server: &MockServer, fixed_org: Option<Uuid>) -> (Router, testkit::Sealed) {
        let sealed = testkit::seal(ORG, SECRET, 3, b"canary-read-value");
        Mock::given(method("POST"))
            .and(path(format!("/{CONFIRM}")))
            .and(header("x-locksmith-org", ORG.to_string().as_str()))
            .and(body_json(json!({
                "service_account_id": ACCOUNT, "trust_id": TRUST,
                "items": [{ "secret_id": SECRET, "version": 3 }],
            })))
            .respond_with(ResponseTemplate::new(204))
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
        let jwks = Arc::new(StubJwks::with(signer().jwks()));
        let router = router(ReadRewrapState {
            control_plane: Arc::new(cp),
            unwrapper: Arc::new(testkit::FakeKms {
                dek: Some(sealed.dek),
                calls: Default::default(),
            }),
            tokens: Arc::new(AgentAuth::any_org(jwks, JwksSettings::default())),
            fixed_org,
        });
        (router, sealed)
    }

    fn ask(token: &str, key: [u8; 32], versions: &[u32]) -> Value {
        let items: Vec<_> = versions
            .iter()
            .map(|v| json!({ "secret_id": SECRET, "version": v }))
            .collect();
        json!({ "token": token, "public_key": B64.encode(public(key)), "items": items })
    }

    async fn call(app: &Router, bearer: &str, org: Uuid, body: Value) -> (StatusCode, String) {
        let req = Request::post(PATH)
            .header("x-locksmith-org", org.to_string())
            .header("authorization", format!("Bearer {bearer}"))
            .body(Body::from(body.to_string()))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    #[tokio::test]
    async fn seals_what_the_account_may_read_and_only_the_job_opens_it() {
        let server = MockServer::start().await;
        let (app, sealed) = app(&server, None).await;
        let (status, text) = call(&app, TOKEN, ORG, ask(&token(|_| ()), KEY, &[3])).await;
        assert_eq!(status, StatusCode::OK, "{text}");
        assert!(!text.contains("canary-read-value"));
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["keys"][0]["secret_id"], SECRET.to_string());
        let wrapped = B64
            .decode(v["keys"][0]["wrapped_dek"].as_str().unwrap())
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
        assert_eq!(open(KEY).unwrap().expose(), b"canary-read-value");
        assert!(open([44; 32]).is_err());
    }

    #[tokio::test]
    async fn the_service_token_alone_or_a_token_that_may_not_read_gets_nothing() {
        let server = MockServer::start().await;
        let (app, _) = app(&server, None).await;
        let good = token(|_| ());
        let agent = signer()
            .mint(ACCOUNT, ORG, time::OffsetDateTime::now_utc())
            .unwrap()
            .token;
        let stranger = AgentTokenSigner::from_seed(Zeroizing::new([8; 32])).unwrap();
        let forged = stranger
            .mint_service(
                ServiceGrant {
                    service_account: ACCOUNT,
                    org: ORG,
                    trust: TRUST,
                    first: true,
                    key: Some(key_fingerprint(&public(KEY))),
                    run: None,
                },
                time::OffsetDateTime::now_utc(),
            )
            .unwrap()
            .token;
        for (what, body) in [
            ("an agent's token", ask(&agent, KEY, &[3])),
            ("a forged token", ask(&forged, KEY, &[3])),
            ("no token", ask("", KEY, &[3])),
            ("another key", ask(&good, [44; 32], &[3])),
            ("a repeat", ask(&token(|g| g.first = false), KEY, &[3])),
            ("no key", ask(&token(|g| g.key = None), KEY, &[3])),
            (
                "another workspace",
                ask(&token(|g| g.org = Uuid::from_u128(9)), KEY, &[3]),
            ),
        ] {
            let got = call(&app, TOKEN, ORG, body).await;
            assert_eq!(got, (StatusCode::FORBIDDEN, String::new()), "{what}");
        }
        // None of them reached the control plane.
        assert!(server.received_requests().await.unwrap().is_empty());
        for body in [
            ask(&good, KEY, &[]),
            ask(&good, KEY, &[3; 101]),
            json!({ "token": good }),
        ] {
            assert_eq!(
                call(&app, TOKEN, ORG, body).await.0,
                StatusCode::BAD_REQUEST
            );
        }
        assert_eq!(
            call(&app, "wrong", ORG, ask(&good, KEY, &[3])).await.0,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn nothing_is_sealed_unless_the_control_plane_confirms_all_of_it() {
        let server = MockServer::start().await;
        let (app, _) = app(&server, None).await;
        // The stand-in answers 404 to any other confirmation.
        let (status, _) = call(&app, TOKEN, ORG, ask(&token(|_| ()), KEY, &[3, 4])).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let asked = server.received_requests().await.unwrap();
        assert!(asked.iter().all(|r| r.url.path().ends_with("/confirm")));
        // The account was paused, or its grant taken away.
        server.reset().await;
        let (status, _) = call(&app, TOKEN, ORG, ask(&token(|_| ()), KEY, &[3])).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn a_gateway_of_one_workspace_serves_no_other() {
        let server = MockServer::start().await;
        let (app, _) = app(&server, Some(Uuid::from_u128(9))).await;
        let (status, _) = call(&app, TOKEN, ORG, ask(&token(|_| ()), KEY, &[3])).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    const EXPORT: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000000e5);

    async fn export(app: &Router, bearer: &str, id: Uuid, body: Value) -> (StatusCode, String) {
        let req = Request::post(EXPORT_PATH.replace("{export_id}", &id.to_string()))
            .header("x-locksmith-org", ORG.to_string())
            .header("authorization", format!("Bearer {bearer}"))
            .body(Body::from(body.to_string()))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    #[tokio::test]
    async fn an_export_is_sealed_only_to_the_key_its_user_approved() {
        let server = MockServer::start().await;
        let (app, sealed) = app(&server, None).await;
        let items = json!([{ "secret_id": SECRET, "version": 3 }]);
        Mock::given(method("POST"))
            .and(path(format!(
                "/internal/v1/workspace-exports/{EXPORT}/confirm"
            )))
            .and(header("x-locksmith-org", ORG.to_string().as_str()))
            .and(body_json(json!({ "items": items })))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({ "public_key": B64.encode(public(KEY)) })),
            )
            .mount(&server)
            .await;
        let (status, text) = export(&app, TOKEN, EXPORT, json!({ "items": items })).await;
        assert_eq!(status, StatusCode::OK, "{text}");
        let v: Value = serde_json::from_str(&text).unwrap();
        let wrapped = B64
            .decode(v["keys"][0]["wrapped_dek"].as_str().unwrap())
            .unwrap();
        let binding = ShareBinding {
            org_id: *ORG.as_bytes(),
            bind_id: *SECRET.as_bytes(),
            version: 3,
        };
        let opened = open_share(
            SecretKey32::from_bytes(KEY),
            &binding,
            &sealed.ciphertext,
            &wrapped,
        );
        assert_eq!(opened.unwrap().expose(), b"canary-read-value");

        // Not approved: the control plane does not know it.
        let other = export(&app, TOKEN, ORG, json!({ "items": items })).await;
        assert_eq!(other, (StatusCode::FORBIDDEN, String::new()));
        // A caller cannot name a key, or ask for nothing or too much.
        let many: Vec<_> = (0..101).map(|_| items[0].clone()).collect();
        for body in [
            json!({ "items": items, "public_key": B64.encode(public([44; 32])) }),
            json!({ "items": [] }),
            json!({ "items": many }),
        ] {
            let got = export(&app, TOKEN, EXPORT, body).await.0;
            assert_eq!(got, StatusCode::BAD_REQUEST);
        }
        let wrong = export(&app, "wrong", EXPORT, json!({ "items": items })).await;
        assert_eq!(wrong.0, StatusCode::UNAUTHORIZED);
    }
}
