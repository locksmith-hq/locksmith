//! Which stored secret a key found in a repository is (secret scanning, SN-4).
//!
//! The API stores only sealed values and cannot compare them with a key a scan found, so this gateway makes a
//! **mark** of both: HMAC-SHA-256 under a key that comes from the private half of the workspace's X-Wing key, which
//! only the KMS credential of this gateway unwraps. Equal marks are equal values. Whoever holds the marks can test no
//! guess against them, and they tell nothing about a value but that another one is the same.
//!
//! - `POST /internal/v1/scan-found/marks`: the keys one scan report found, sealed in the CI job to the workspace's
//!   key ([`ls_envelope::seal_found`]). Answers the mark of each, by the fingerprint the report names it with. The
//!   keys are wiped when it returns, and nothing is stored here.
//! - `POST /internal/v1/scan-secrets/marks`: marks stored versions that have none yet. It reads up to [`BATCH`] of them
//!   (`GET /internal/v1/scan-marks/pending?key_id=…`), opens each as a read does and stores the marks
//!   (`PUT /internal/v1/scan-marks`). A version that could not be opened is stored too, to be tried again later: it
//!   must not stand in the way of the others. `left` in the answer says that there may be more: the API calls again.
//!
//! Both are called with the gateway service token and the org header. A mark carries the id of the workspace's key: a
//! new key makes new marks. Every failure is a bare status with no body detail; logs carry counts and ids only.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use futures_util::StreamExt as _;
use hmac::{Hmac, KeyInit as _, Mac as _};
use ls_envelope::{
    Binding, DataKey, Header, MAX_FOUND, MAX_FOUND_TOTAL, Purpose, SealKeyKind, SealPrivateKey,
    SealedShare, SecretKey32, WrapError, WrappedDek, canonical, comparable, open_found,
    open_version,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use tokio::time::Instant;
use uuid::Uuid;

use crate::decrypt::{
    BoxFuture, ControlPlane, DecryptError, MaterialSource, Unwrapper, open_data_key,
};
use crate::reseal::ResealStore;

/// The routes, relative to the gateway's root.
pub const FOUND_PATH: &str = "/internal/v1/scan-found/marks";
pub const SECRETS_PATH: &str = "/internal/v1/scan-secrets/marks";

/// The most versions marked by one call.
pub const BATCH: usize = 100;
/// How many versions are opened at once.
const AT_ONCE: usize = 8;
/// A version not done after this long is left for the next call, so that this one stores the marks it made and answers
/// while its caller still waits. The control plane gives a call 3.5 s (`BATCH_TIME` in its `scan_marks.rs`).
const TIME: Duration = Duration::from_secs(3);
/// Largest answer read from the control plane.
const MAX_RESPONSE: usize = 64 * 1024;
/// Largest report of found keys: the most that is sealed in one, with the fingerprints, as base64, and room for the rest.
const MAX_BODY: usize = (MAX_FOUND_TOTAL + MAX_FOUND * 36) / 3 * 4 + 8 * 1024;

/// What the routes need. No `Debug`: the control-plane client holds the token.
#[derive(Clone)]
pub struct MatchState {
    pub control_plane: Arc<ControlPlane>,
    pub unwrapper: Arc<dyn Unwrapper>,
    /// A fixed-org gateway serves only its own org; the shared gateway serves every org.
    pub fixed_org: Option<Uuid>,
}

/// Makes marks. No `Debug`: it holds the key.
struct Marker(SecretKey32);

impl Marker {
    fn new(private: &SecretKey32) -> Self {
        Self(ls_crypto::kdf::hkdf(
            private.expose(),
            "locksmith.scan-mark.v1",
        ))
    }

    /// `None` for a value too short or too long to compare.
    fn mark(&self, value: &[u8]) -> Option<String> {
        let value = canonical(value);
        let value = value.expose();
        if !comparable(value.len()) {
            return None;
        }
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(self.0.expose()).ok()?;
        mac.update(value);
        Some(B64.encode(mac.finalize().into_bytes()))
    }
}

/// The workspace's key, unwrapped.
struct WorkspaceKey {
    id: Uuid,
    marker: Marker,
    private: SealPrivateKey,
}

async fn workspace_key(
    cp: &ControlPlane,
    unwrapper: &dyn Unwrapper,
    org: Uuid,
) -> Result<WorkspaceKey, StatusCode> {
    // The org's id names the workspace's own key.
    let target = cp.target(org).await.map_err(|_| StatusCode::BAD_GATEWAY)?;
    let private = unwrapper
        .unwrap_dek(
            &target.wrapped,
            &Binding {
                org_id: *org.as_bytes(),
                secret_id: *org.as_bytes(),
                version: 0,
                purpose: Purpose::DekWrap,
            },
        )
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    Ok(WorkspaceKey {
        id: target.key_id,
        marker: Marker::new(&private),
        private: SealPrivateKey::from_secret(SealKeyKind::XWing, private),
    })
}

#[derive(Deserialize)]
struct FoundAsk {
    /// The scan source's handle: what the job bound the blobs to.
    source: String,
    ciphertext: String,
    wrapped_dek: String,
}

#[derive(Serialize)]
struct FoundMark {
    /// The finding's fingerprint, as the report has it (hex).
    fingerprint: String,
    /// Null when the key is not compared.
    mark: Option<String>,
}

#[derive(Serialize)]
struct FoundMarks {
    key_id: Uuid,
    items: Vec<FoundMark>,
}

#[derive(Serialize)]
struct SecretsMarked {
    key_id: Uuid,
    marked: usize,
    /// Versions that could not be opened now.
    failed: usize,
    /// There may be more to mark.
    left: bool,
}

#[derive(Deserialize)]
struct Pending {
    items: Vec<VersionRef>,
}

#[derive(Deserialize, Clone, Copy)]
struct VersionRef {
    secret_id: Uuid,
    version: u32,
}

#[derive(Serialize)]
struct VersionMark {
    secret_id: Uuid,
    version: u32,
    /// Null when the value is not compared, so that it is not asked about again.
    mark: Option<String>,
    /// It could not be opened now: ask about it again, but not at once.
    retry: bool,
}

#[derive(Serialize)]
struct Marks<'a> {
    key_id: Uuid,
    items: &'a [VersionMark],
}

pub fn router(state: MatchState) -> Router {
    Router::new()
        .route(
            FOUND_PATH,
            post(found).layer(DefaultBodyLimit::max(MAX_BODY)),
        )
        .route(SECRETS_PATH, post(secrets))
        .with_state(state)
}

async fn found(
    State(state): State<MatchState>,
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
    match mark_found(&state, org, &body).await {
        Ok(marks) => {
            tracing::info!(org_id = %org, count = marks.items.len(), "scan findings marked");
            Json(marks).into_response()
        }
        Err(status) => {
            tracing::warn!(org_id = %org, status = status.as_u16(), "scan findings not marked");
            status.into_response()
        }
    }
}

async fn mark_found(state: &MatchState, org: Uuid, body: &[u8]) -> Result<FoundMarks, StatusCode> {
    let ask: FoundAsk = serde_json::from_slice(body).map_err(|_| StatusCode::BAD_REQUEST)?;
    let blob = |s: &str| B64.decode(s).map_err(|_| StatusCode::BAD_REQUEST);
    let sealed = SealedShare {
        ciphertext: blob(&ask.ciphertext)?,
        wrapped_dek: blob(&ask.wrapped_dek)?,
    };
    let cp = state.control_plane.for_org(org);
    let key = workspace_key(&cp, state.unwrapper.as_ref(), org).await?;
    let items = open_found(&ask.source, &key.private, &sealed)
        .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?
        .iter()
        .map(|f| FoundMark {
            fingerprint: f.fingerprint.iter().map(|b| format!("{b:02x}")).collect(),
            mark: key.marker.mark(f.value.expose()),
        })
        .collect();
    Ok(FoundMarks {
        key_id: key.id,
        items,
    })
}

async fn secrets(State(state): State<MatchState>, headers: HeaderMap) -> Response {
    let org = match state
        .control_plane
        .admit_internal(state.fixed_org, &headers)
    {
        Ok(org) => org,
        Err(status) => return status.into_response(),
    };
    match mark_secrets(&state, org).await {
        Ok(done) => {
            tracing::info!(
                org_id = %org, count = done.marked, failed = done.failed, left = done.left,
                "stored secrets marked for scanning"
            );
            Json(done).into_response()
        }
        Err(status) => {
            tracing::warn!(org_id = %org, status = status.as_u16(), "stored secrets not marked for scanning");
            status.into_response()
        }
    }
}

async fn mark_secrets(state: &MatchState, org: Uuid) -> Result<SecretsMarked, StatusCode> {
    let until = Instant::now() + TIME;
    let cp = state.control_plane.for_org(org);
    let key = workspace_key(&cp, state.unwrapper.as_ref(), org).await?;
    let body = cp
        .internal_get(
            &format!("internal/v1/scan-marks/pending?key_id={}", key.id),
            MAX_RESPONSE,
        )
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    let mut pending: Pending =
        serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_GATEWAY)?;
    let full = pending.items.len() >= BATCH;
    pending.items.truncate(BATCH);

    let unwrapper = Remember {
        inner: state.unwrapper.as_ref(),
        keys: Mutex::default(),
    };
    let asked = pending.items.len();
    let results: Vec<_> = futures_util::stream::iter(pending.items)
        .map(|v| {
            let (cp, unwrapper, marker) = (&cp, &unwrapper, &key.marker);
            async move {
                let mark = mark_version(cp, unwrapper, marker, org, v);
                tokio::time::timeout_at(until, mark).await.ok()
            }
        })
        .buffer_unordered(AT_ONCE)
        .collect()
        .await;
    let marks: Vec<VersionMark> = results.into_iter().flatten().collect();
    let late = asked - marks.len();
    let failed = marks.iter().filter(|m| m.retry).count();
    if !marks.is_empty() {
        let body = serde_json::to_vec(&Marks {
            key_id: key.id,
            items: &marks,
        })
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        match cp
            .internal_put_json("internal/v1/scan-marks", body, MAX_RESPONSE)
            .await
        {
            Ok((204, _)) => {}
            // The workspace has another key by now.
            Ok((409, _)) => return Err(StatusCode::CONFLICT),
            _ => return Err(StatusCode::BAD_GATEWAY),
        }
    }
    Ok(SecretsMarked {
        key_id: key.id,
        marked: marks.len() - failed,
        failed,
        // Not when nothing was done in time: the next call would fare the same.
        left: !marks.is_empty() && (full || late > 0),
    })
}

/// The mark of one stored version.
async fn mark_version(
    cp: &ControlPlane,
    unwrapper: &dyn Unwrapper,
    marker: &Marker,
    org: Uuid,
    v: VersionRef,
) -> VersionMark {
    let value = async {
        let material = cp
            .fetch(v.secret_id, v.version)
            .await
            .map_err(|_| "material")?;
        let dek = open_data_key(unwrapper, org, &material, v.secret_id, v.version)
            .await
            .map_err(|e| match e {
                DecryptError::Open => "open",
                _ => "unwrap",
            })?;
        let binding = Binding {
            org_id: *org.as_bytes(),
            secret_id: *v.secret_id.as_bytes(),
            version: v.version,
            purpose: Purpose::SecretPayload,
        };
        Header::parse(&material.ciphertext)
            .and_then(|h| {
                open_version(
                    &DataKey::from_parts(h.key_id, dek),
                    &binding,
                    &material.ciphertext,
                )
            })
            .map_err(|_| "open")
    }
    .await;
    if let Err(reason) = value {
        tracing::warn!(org_id = %org, secret_id = %v.secret_id, version = v.version, reason, "stored secret not marked");
    }
    VersionMark {
        secret_id: v.secret_id,
        version: v.version,
        retry: value.is_err(),
        mark: value.ok().and_then(|value| marker.mark(value.expose())),
    }
}

/// Unwraps each key once: the versions of an environment share its seal key, and every unwrap is a call to the KMS.
/// It lives as long as one call.
struct Remember<'a> {
    inner: &'a dyn Unwrapper,
    keys: Mutex<HashMap<Ask, Slot>>,
}

/// What the KMS is asked: a blob and what it is bound to (the org is the same for one call).
type Ask = (Vec<u8>, [u8; 16], u32);
/// The answer, held by whoever asks first.
type Slot = Arc<Mutex<Option<SecretKey32>>>;

impl Unwrapper for Remember<'_> {
    fn unwrap_dek<'a>(
        &'a self,
        wrapped: &'a WrappedDek,
        binding: &'a Binding,
    ) -> BoxFuture<'a, Result<SecretKey32, WrapError>> {
        Box::pin(async move {
            let ask = (
                wrapped.as_bytes().to_vec(),
                binding.secret_id,
                binding.version,
            );
            let slot = self.keys.lock().await.entry(ask).or_default().clone();
            let mut slot = slot.lock().await;
            if slot.is_none() {
                *slot = Some(self.inner.unwrap_dek(wrapped, binding).await?);
            }
            let key = slot.as_ref().ok_or(WrapError::Purpose)?;
            Ok(SecretKey32::from_bytes(*key.expose()))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decrypt::testkit;
    use axum::body::Body;
    use axum::http::Request;
    use ls_envelope::{Found, SecretBytes, seal_found};
    use secrecy::SecretString;
    use std::sync::atomic::Ordering;
    use tower::ServiceExt;
    use url::Url;
    use wiremock::matchers::{header, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const TOKEN: &str = "test-only-gateway-service-token-0123456789";
    const ORG: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000002a1);
    const SECRET: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000002b2);
    const KEY: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000002d4);
    const VALUE: &[u8] = b"canary-stored-value-1";
    const SOURCE: &str = "lscan_a";

    /// A workspace with `value` as version 1 of SECRET. The fake KMS hands back one key for everything: the version's
    /// data key and the private half of the workspace's key.
    async fn workspace(
        server: &MockServer,
        value: &[u8],
        pending: serde_json::Value,
        stored: u16,
    ) -> (Router, testkit::Sealed) {
        let sealed = testkit::seal(ORG, SECRET, 1, value);
        let get = |p: String, body: serde_json::Value| {
            Mock::given(method("GET"))
                .and(path(p))
                .and(header("x-locksmith-org", ORG.to_string().as_str()))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
        };
        get(
            format!("/internal/v1/environments/{ORG}/reseal-key"),
            serde_json::json!({
                "key_id": KEY,
                "environment_id": ORG,
                "wrap_key_id": testkit::key().to_string(),
                "wrapped_key": B64.encode(&sealed.wrapped),
            }),
        )
        .mount(server)
        .await;
        get(
            format!("/internal/v1/secrets/{SECRET}/versions/1/material"),
            sealed.json(SECRET, 1),
        )
        .mount(server)
        .await;
        // Version 2 has a data key that is not the one the KMS gives back.
        get(
            format!("/internal/v1/secrets/{SECRET}/versions/2/material"),
            testkit::seal(ORG, SECRET, 2, VALUE).json(SECRET, 2),
        )
        .mount(server)
        .await;
        Mock::given(method("GET"))
            .and(path("/internal/v1/scan-marks/pending"))
            .and(query_param("key_id", KEY.to_string()))
            .respond_with(ResponseTemplate::new(200).set_body_json(pending))
            .mount(server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/internal/v1/scan-marks"))
            .respond_with(ResponseTemplate::new(stored))
            .mount(server)
            .await;
        let cp = ControlPlane::new(
            Url::parse(&server.uri()).unwrap(),
            Uuid::nil(),
            SecretString::from(TOKEN),
        )
        .unwrap();
        let router = router(MatchState {
            control_plane: Arc::new(cp),
            unwrapper: Arc::new(testkit::FakeKms {
                dek: Some(sealed.dek),
                calls: Default::default(),
            }),
            fixed_org: None,
        });
        (router, sealed)
    }

    fn versions(numbers: &[u32]) -> serde_json::Value {
        let items: Vec<_> = numbers
            .iter()
            .map(|v| serde_json::json!({ "secret_id": SECRET, "version": v }))
            .collect();
        serde_json::json!({ "items": items })
    }

    async fn call(
        app: &Router,
        path: &str,
        token: &str,
        body: String,
    ) -> (StatusCode, serde_json::Value) {
        let req = Request::post(path)
            .header("authorization", format!("Bearer {token}"))
            .header("x-locksmith-org", ORG.to_string())
            .body(Body::from(body))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        assert!(!body.windows(6).any(|w| w == b"canary"));
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }

    /// What a job sends of `values`, sealed to the workspace's key.
    fn report(sealed: &testkit::Sealed, source: &str, values: &[&[u8]]) -> String {
        let public =
            SealPrivateKey::from_secret(SealKeyKind::XWing, SecretKey32::from_bytes(sealed.dek))
                .public_key();
        let found: Vec<_> = values
            .iter()
            .enumerate()
            .map(|(i, v)| Found {
                fingerprint: [i as u8 + 1; 32],
                value: SecretBytes::new(v.to_vec()),
            })
            .collect();
        let blobs = seal_found(source, &public, &found).unwrap();
        serde_json::json!({
            "source": SOURCE,
            "ciphertext": B64.encode(blobs.ciphertext),
            "wrapped_dek": B64.encode(blobs.wrapped_dek),
        })
        .to_string()
    }

    async fn stored_marks(server: &MockServer) -> Vec<serde_json::Value> {
        let requests = server.received_requests().await.unwrap();
        requests
            .iter()
            .filter(|r| r.method.as_str() == "PUT")
            .map(|r| serde_json::from_slice(&r.body).unwrap())
            .collect()
    }

    #[tokio::test]
    async fn a_found_key_gets_the_mark_of_the_stored_secret_it_is() {
        let server = MockServer::start().await;
        // Saved with a line end, found without.
        let (app, sealed) =
            workspace(&server, b"canary-stored-value-1\n", versions(&[1]), 204).await;
        let (status, done) = call(&app, SECRETS_PATH, TOKEN, String::new()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            done,
            serde_json::json!({ "key_id": KEY, "marked": 1, "failed": 0, "left": false })
        );
        let put = stored_marks(&server).await.remove(0);
        assert_eq!(put["key_id"], KEY.to_string());
        let mark = put["items"][0]["mark"].as_str().unwrap();
        assert_eq!(B64.decode(mark).unwrap().len(), 32);

        let body = report(&sealed, SOURCE, &[VALUE, b"canary-another-value"]);
        let (status, found) = call(&app, FOUND_PATH, TOKEN, body).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(found["key_id"], KEY.to_string());
        assert_eq!(found["items"][0]["fingerprint"], "01".repeat(32));
        assert_eq!(found["items"][0]["mark"], mark);
        assert_ne!(found["items"][1]["mark"], mark);
    }

    #[tokio::test]
    async fn a_version_that_does_not_open_is_put_off_and_the_others_are_marked() {
        let server = MockServer::start().await;
        // Version 2 does not open with its key, and version 3 is not served.
        let (app, _) = workspace(&server, VALUE, versions(&[3, 2, 1]), 204).await;
        let (status, done) = call(&app, SECRETS_PATH, TOKEN, String::new()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!((&done["marked"], &done["failed"]), (&1.into(), &2.into()));
        let put = stored_marks(&server).await.remove(0);
        assert_eq!(put["items"].as_array().unwrap().len(), 3);
        for item in put["items"].as_array().unwrap() {
            assert_eq!(item["mark"].is_string(), item["version"] == 1, "{item}");
            assert_eq!(item["retry"], item["version"] != 1, "{item}");
        }
    }

    #[tokio::test]
    async fn a_version_that_stalls_costs_the_others_nothing() {
        let server = MockServer::start().await;
        let (app, _) = workspace(&server, VALUE, versions(&[4, 1]), 204).await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/internal/v1/secrets/{SECRET}/versions/4/material"
            )))
            .respond_with(ResponseTemplate::new(200).set_delay(TIME * 10))
            .mount(&server)
            .await;
        let started = Instant::now();
        let (status, done) = call(&app, SECRETS_PATH, TOKEN, String::new()).await;
        assert!(started.elapsed() < TIME * 2);
        assert_eq!(status, StatusCode::OK);
        assert_eq!((&done["marked"], &done["left"]), (&1.into(), &true.into()));
        let put = stored_marks(&server).await.remove(0);
        assert_eq!(put["items"].as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn the_largest_report_a_job_can_seal_is_taken() {
        let server = MockServer::start().await;
        let (app, sealed) = workspace(&server, VALUE, versions(&[]), 204).await;
        let value = [b'a'; MAX_FOUND_TOTAL / MAX_FOUND];
        let body = report(&sealed, SOURCE, &vec![&value[..]; MAX_FOUND]);
        assert!(body.len() > MAX_BODY - 8 * 1024, "{}", body.len());
        let (status, found) = call(&app, FOUND_PATH, TOKEN, body).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(found["items"].as_array().unwrap().len(), MAX_FOUND);
    }

    #[tokio::test]
    async fn a_short_value_is_never_marked() {
        let server = MockServer::start().await;
        let (app, _) = workspace(&server, b"canary-short", versions(&[1]), 204).await;
        call(&app, SECRETS_PATH, TOKEN, String::new()).await;
        let put = stored_marks(&server).await.remove(0);
        assert!(put["items"][0]["mark"].is_null());
        assert_eq!(put["items"][0]["retry"], false);
    }

    #[tokio::test]
    async fn nothing_to_mark_stores_nothing_and_a_replaced_key_is_a_conflict() {
        let server = MockServer::start().await;
        let (app, _) = workspace(&server, VALUE, versions(&[]), 204).await;
        let (status, done) = call(&app, SECRETS_PATH, TOKEN, String::new()).await;
        assert_eq!((status, &done["left"]), (StatusCode::OK, &false.into()));
        assert!(stored_marks(&server).await.is_empty());

        for (stored, answered) in [(409, StatusCode::CONFLICT), (500, StatusCode::BAD_GATEWAY)] {
            let server = MockServer::start().await;
            let (app, _) = workspace(&server, VALUE, versions(&[1]), stored).await;
            let (status, _) = call(&app, SECRETS_PATH, TOKEN, String::new()).await;
            assert_eq!(status, answered);
        }
    }

    #[tokio::test]
    async fn a_full_batch_says_that_more_may_be_left() {
        let server = MockServer::start().await;
        let (app, _) = workspace(&server, VALUE, versions(&[1; BATCH + 5]), 204).await;
        let (_, done) = call(&app, SECRETS_PATH, TOKEN, String::new()).await;
        assert_eq!(
            (&done["marked"], &done["left"]),
            (&BATCH.into(), &true.into())
        );
    }

    #[tokio::test]
    async fn only_the_control_plane_is_answered_and_only_for_the_source_it_names() {
        let server = MockServer::start().await;
        let (app, sealed) = workspace(&server, VALUE, versions(&[1]), 204).await;
        for path in [FOUND_PATH, SECRETS_PATH] {
            let (status, _) = call(&app, path, "another-token", String::new()).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }
        assert!(server.received_requests().await.unwrap().is_empty());
        let other = report(&sealed, "lscan_b", &[VALUE]);
        let (status, _) = call(&app, FOUND_PATH, TOKEN, other).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        for bad in ["{}", r#"{"source":"s","ciphertext":"?","wrapped_dek":""}"#] {
            let (status, _) = call(&app, FOUND_PATH, TOKEN, bad.to_owned()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }
        let elsewhere = MockServer::start().await;
        let (app, _) = workspace(&elsewhere, VALUE, versions(&[]), 204).await;
        let good = report(&sealed, SOURCE, &[VALUE]);
        // Sealed to another workspace's key.
        let (status, _) = call(&app, FOUND_PATH, TOKEN, good).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[tokio::test]
    async fn the_kms_is_asked_once_for_each_key_and_binding() {
        let kms = testkit::FakeKms {
            dek: Some([5; 32]),
            calls: Default::default(),
        };
        let remember = Remember {
            inner: &kms,
            keys: Mutex::default(),
        };
        let wrapped = testkit::seal(ORG, SECRET, 1, VALUE).material().wrapped_dek;
        let bound = |version| Binding {
            org_id: *ORG.as_bytes(),
            secret_id: *SECRET.as_bytes(),
            version,
            purpose: Purpose::DekWrap,
        };
        let (one, two) = (bound(1), bound(2));
        let (a, b) = tokio::join!(
            remember.unwrap_dek(&wrapped, &one),
            remember.unwrap_dek(&wrapped, &one)
        );
        assert!(a.unwrap().expose() == b.unwrap().expose());
        assert_eq!(kms.calls.load(Ordering::SeqCst), 1);
        assert!(remember.unwrap_dek(&wrapped, &two).await.is_ok());
        assert_eq!(kms.calls.load(Ordering::SeqCst), 2);
    }
}
