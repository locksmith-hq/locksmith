//! Certificate authority keys: the core makes the key, signs only a root's own certificate, and
//! hands the key out only wrapped, under the CA's own binding. Unwrapping the seed gives back the
//! very key that signed the root.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use ls_core_service::app::{AppState, router};
use ls_core_service::auth::ServiceToken;
use ls_crypto::SecretKey32;
use ls_envelope::{
    Binding, DataKey, Header, KeyWrapper, Purpose, WrapError, WrapKeyId, WrappedDek,
};
use ls_pki::cert::{Certificate, verify_chain};
use ls_pki::{Algorithm, CA_KEY_BINDING_VERSION, KeySeed, SigningKey};
use secrecy::SecretString;
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;

const ORG: &str = "11111111-1111-4111-8111-111111111111";
const CA: &str = "44444444-4444-4444-8444-444444444444";

type Held = HashMap<Vec<u8>, ([u8; 32], Binding)>;
#[derive(Default)]
struct FakeKms(Mutex<Held>);
impl KeyWrapper for FakeKms {
    async fn wrap(&self, dek: &DataKey, binding: &Binding) -> Result<WrappedDek, WrapError> {
        let mut blob = Header::v1(WrapKeyId::new("gateway", 1)?.to_key_id())
            .encode()
            .to_vec();
        let mut rest = vec![0u8; 60];
        getrandom::getrandom(&mut rest).unwrap();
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

struct Refusing;
impl KeyWrapper for Refusing {
    async fn wrap(&self, _: &DataKey, _: &Binding) -> Result<WrappedDek, WrapError> {
        Err(WrapError::Rejected { status: 503 })
    }
    async fn unwrap(&self, _: &WrappedDek, _: &Binding) -> Result<SecretKey32, WrapError> {
        Err(WrapError::Rejected { status: 503 })
    }
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

async fn call(s: AppState, body: Value) -> (StatusCode, Value) {
    let req = Request::post("/v1/pki/ca-keys/provision")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, "Bearer t")
        .body(Body::from(body.to_string()))
        .unwrap();
    let res = router(s).oneshot(req).await.unwrap();
    let st = res.status();
    let b = res.into_body().collect().await.unwrap().to_bytes();
    (st, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

fn state(kms: Arc<dyn ls_core_service::kms::DekKeyWrapper>) -> AppState {
    AppState::new(ServiceToken::new(SecretString::from("t".to_owned()))).with_dek_kms(kms)
}

fn root_body(alg: &str) -> Value {
    json!({
        "org_id": ORG,
        "ca_id": CA,
        "algorithm": alg,
        "self_sign": {
            "subject": {"common_name": "Acme Root", "organization": "Acme"},
            "not_before": now() - 60,
            "not_after": now() + 86_400 * 3650,
            "path_len": 1,
        },
    })
}

#[tokio::test]
async fn every_algorithm_makes_a_root_signed_by_the_key_it_wraps() {
    for alg in Algorithm::ALL {
        let kms = Arc::new(FakeKms::default());
        let (st, v) = call(state(kms.clone()), root_body(alg.key())).await;
        assert_eq!(st, StatusCode::OK, "{alg:?}: {v}");
        assert_eq!(v["algorithm"], alg.key());
        assert!(v["wrap_key_id"].as_str().unwrap().starts_with("gateway"));

        let root = Certificate::from_der(&B64.decode(v["certificate"].as_str().unwrap()).unwrap())
            .unwrap();
        assert!(root.is_ca());
        verify_chain(std::slice::from_ref(&root), std::time::SystemTime::now()).unwrap();
        assert_eq!(
            der::Encode::to_der(root.subject_public_key_info()).unwrap(),
            B64.decode(v["public_key"].as_str().unwrap()).unwrap()
        );

        // Only the KMS holds the seed, under the CA's own binding.
        let wrapped =
            WrappedDek::from_bytes(B64.decode(v["wrapped_key"].as_str().unwrap()).unwrap())
                .unwrap();
        let binding = Binding {
            org_id: *Uuid::parse_str(ORG).unwrap().as_bytes(),
            secret_id: *Uuid::parse_str(CA).unwrap().as_bytes(),
            version: CA_KEY_BINDING_VERSION,
            purpose: Purpose::DekWrap,
        };
        let master = kms.unwrap(&wrapped, &binding).await.unwrap();
        let key =
            SigningKey::from_seed(&KeySeed::from_master(alg, master.expose()).unwrap()).unwrap();
        assert_eq!(key.public_key(), root.public_key());

        // A secret's data-key binding does not open it.
        let other = Binding {
            version: 1,
            ..binding
        };
        assert!(kms.unwrap(&wrapped, &other).await.is_err());

        let text = v.to_string();
        assert!(
            !text.contains(&B64.encode(master.expose())),
            "the seed leaked"
        );
    }
}

#[tokio::test]
async fn an_intermediate_key_comes_without_a_certificate() {
    let kms = Arc::new(FakeKms::default());
    let (st, v) = call(
        state(kms),
        json!({"org_id": ORG, "ca_id": CA, "algorithm": "ml-dsa-87"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert!(v["certificate"].is_null());
    assert!(B64.decode(v["public_key"].as_str().unwrap()).unwrap().len() > 2592);
}

#[tokio::test]
async fn bad_requests_are_refused_before_any_key_is_wrapped() {
    let kms = Arc::new(FakeKms::default());
    let mut backwards = root_body("ml-dsa-65");
    backwards["self_sign"]["not_after"] = json!(now() - 3600);
    let mut too_long = root_body("ml-dsa-65");
    too_long["self_sign"]["not_after"] = json!(now() + 86_400 * 365 * 40);
    let mut nil = root_body("ml-dsa-65");
    nil["ca_id"] = json!(Uuid::nil());
    for body in [
        json!({"org_id": ORG, "ca_id": CA, "algorithm": "rsa-2048"}),
        json!({"org_id": ORG, "ca_id": CA, "algorithm": "ml-dsa-65", "extra": 1}),
        backwards,
        too_long,
        nil,
    ] {
        let (st, v) = call(state(kms.clone()), body.clone()).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{body}: {v}");
    }
    assert!(kms.0.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_kms_that_will_not_wrap_means_no_key() {
    let (st, v) = call(state(Arc::new(Refusing)), root_body("ml-dsa-65")).await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    assert!(v.get("wrapped_key").is_none());
    let (st, _) = call(
        AppState::new(ServiceToken::new(SecretString::from("t".to_owned()))),
        root_body("ml-dsa-65"),
    )
    .await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn an_authority_for_an_outside_root_comes_with_a_request_its_key_signed() {
    let kms = Arc::new(FakeKms::default());
    let (st, v) = call(
        state(kms),
        json!({"org_id": ORG, "ca_id": CA, "algorithm": "ml-dsa-65",
               "request": {"subject": {"common_name": "Acme Issuing CA"}}}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert!(v["certificate"].is_null());
    let csr =
        ls_pki::csr::Csr::parse(&B64.decode(v["request"].as_str().unwrap()).unwrap()).unwrap();
    assert_eq!(
        der::Encode::to_der(&csr.public_key).unwrap(),
        B64.decode(v["public_key"].as_str().unwrap()).unwrap()
    );
}
