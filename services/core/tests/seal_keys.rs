//! Environment seal keys (t7): the core signs what it provisions, the private key only ever leaves wrapped, and
//! the unwrapped private key matches the public key it published.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use ls_core_service::app::{AppState, router};
use ls_core_service::auth::ServiceToken;
use ls_core_service::seal_key_api::SealSigner;
use ls_crypto::SecretKey32;
use ls_envelope::{
    Binding, DataKey, Header, KeyId, KeyWrapper, Purpose, SealKeyKind, SealPrivateKey,
    SealPublicKey, WrapError, WrapKeyId, WrappedDek, verify_seal_key,
};
use secrecy::SecretString;
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;

const ORG: &str = "11111111-1111-4111-8111-111111111111";
const ENV: &str = "22222222-2222-4222-8222-222222222222";

/// Wrapped blob -> (key, binding it was wrapped for).
type Held = HashMap<Vec<u8>, ([u8; 32], Binding)>;
/// Records the binding of every wrap, and opens what it wrapped.
#[derive(Default)]
struct FakeKms(Mutex<Held>);
impl KeyWrapper for FakeKms {
    async fn wrap(&self, dek: &DataKey, binding: &Binding) -> Result<WrappedDek, WrapError> {
        let mut blob = Header::v1(WrapKeyId::new("gateway", 1)?.to_key_id())
            .encode()
            .to_vec();
        let mut rest = vec![0u8; 60];
        getrandom::fill(&mut rest).unwrap();
        blob.extend_from_slice(&rest);
        self.0
            .lock()
            .unwrap()
            .insert(blob.clone(), (*dek.expose(), *binding));
        WrappedDek::from_bytes(blob)
    }
    async fn unwrap(&self, w: &WrappedDek, binding: &Binding) -> Result<SecretKey32, WrapError> {
        match self.0.lock().unwrap().get(w.as_bytes()) {
            Some((k, b)) if b == binding => Ok(SecretKey32::from_bytes(*k)),
            _ => Err(WrapError::Rejected { status: 400 }),
        }
    }
}

fn seed() -> String {
    B64.encode([5u8; 32])
}

fn state(kms: Arc<FakeKms>, sign: bool) -> AppState {
    let s = AppState::new(ServiceToken::new(SecretString::from("t".to_owned()))).with_dek_kms(kms);
    if sign {
        s.with_seal_signer(Arc::new(SealSigner::from_base64_seed(&seed()).unwrap()))
    } else {
        s
    }
}

async fn call(s: AppState, method: &str, path: &str, body: Value) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, "Bearer t")
        .body(Body::from(body.to_string()))
        .unwrap();
    let res = router(s).oneshot(req).await.unwrap();
    let st = res.status();
    let b = res.into_body().collect().await.unwrap().to_bytes();
    (st, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

fn bytes(v: &Value) -> Vec<u8> {
    B64.decode(v.as_str().unwrap()).unwrap()
}

#[tokio::test]
async fn provision_signs_the_key_and_only_returns_the_private_half_wrapped() {
    let kms = Arc::new(FakeKms::default());
    let (st, v) = call(
        state(kms.clone(), true),
        "POST",
        "/v1/seal-keys/provision",
        json!({"org_id": ORG, "environment_id": ENV}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let (_, vk) = call(
        state(kms.clone(), true),
        "GET",
        "/v1/seal-keys/verifying-key",
        json!(null),
    )
    .await;
    assert_eq!(vk["signing_key_id"], v["signing_key_id"]);

    let org = *Uuid::parse_str(ORG).unwrap().as_bytes();
    let env = *Uuid::parse_str(ENV).unwrap().as_bytes();
    let key_id = KeyId(
        *Uuid::parse_str(v["key_id"].as_str().unwrap())
            .unwrap()
            .as_bytes(),
    );
    let public = SealPublicKey::from_bytes(&bytes(&v["public_key"])).unwrap();
    verify_seal_key(
        &bytes(&vk["verifying_key"]),
        &org,
        &env,
        &key_id,
        &public,
        &bytes(&v["signature"]),
    )
    .expect("the core's signature verifies under its published key");
    // Signed for this environment only.
    assert!(
        verify_seal_key(
            &bytes(&vk["verifying_key"]),
            &org,
            &[0; 16],
            &key_id,
            &public,
            &bytes(&v["signature"])
        )
        .is_err()
    );

    // The private key comes back only through the KMS, under (org, environment, version 0, dek-wrap), and it is
    // the private half of the published public key.
    let wrapped = WrappedDek::from_bytes(
        B64.decode(v["wrapped_private_key"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    let binding = Binding {
        org_id: org,
        secret_id: env,
        version: 0,
        purpose: Purpose::DekWrap,
    };
    let sk = SealPrivateKey::from_secret(
        SealKeyKind::XWing,
        kms.unwrap(&wrapped, &binding).await.unwrap(),
    );
    assert_eq!(sk.public_key().to_bytes(), public.to_bytes());
    // No field of the answer is the private key.
    let raw = kms.0.lock().unwrap().values().next().unwrap().0;
    assert!(!v.to_string().contains(&B64.encode(raw)));
}

#[tokio::test]
async fn without_a_signing_key_nothing_is_provisioned() {
    let kms = Arc::new(FakeKms::default());
    let (st, _) = call(
        state(kms.clone(), false),
        "POST",
        "/v1/seal-keys/provision",
        json!({"org_id": ORG, "environment_id": ENV}),
    )
    .await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    assert!(kms.0.lock().unwrap().is_empty());
    let (st, _) = call(
        state(kms, false),
        "GET",
        "/v1/seal-keys/verifying-key",
        json!(null),
    )
    .await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
}

/// While the key is being replaced the first seed signs and both verifying keys and ids are given out.
#[test]
fn a_seal_signer_being_replaced_is_trusted_and_only_the_first_signs() {
    let b64 = |b: u8| B64.encode([b; 32]);
    let one = |b: u8| SealSigner::from_base64_seed(&b64(b)).unwrap();
    let both = SealSigner::from_base64_seed(&format!("{},{}", b64(2), b64(1))).unwrap();
    assert_eq!(both.id(), one(2).id());
    assert_eq!(both.verifying_key(), one(2).verifying_key());
    assert_eq!(both.trusted_ids(), [one(2).id(), one(1).id()]);
    assert_eq!(
        both.verifying_keys(),
        [one(2).verifying_key(), one(1).verifying_key()]
    );
    assert!(SealSigner::from_base64_seed(&format!("{},", b64(1))).is_err());
}

/// The console's end-to-end tests pin this file as the dev verifying key (Node has no ML-DSA to derive it): it must be
/// the hybrid public half of the compose core's dev-only seed (bytes 0x20..0x3f).
#[test]
fn dev_seal_verifying_key_matches_the_compose_seed() {
    let seed: Vec<u8> = (0x20..0x40).collect();
    let signer = SealSigner::from_base64_seed(&B64.encode(seed)).unwrap();
    let pinned = include_str!("../../../tests/playwright/stacks/dev-seal-verifying-key.b64");
    assert_eq!(pinned.trim(), B64.encode(signer.verifying_key()));
}
