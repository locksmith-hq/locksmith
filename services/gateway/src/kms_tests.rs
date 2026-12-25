//! `POST /v1/kms/keys/{key_id}/{operation}` against a stub control plane: the versions are
//! wrapped with a local key-encryption key exactly as the control plane wraps them, and the
//! gateway unwraps them with the same wrapper. All keys here are test values; none is printed.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::Request;
use ls_agent_token::{AUDIENCE, AgentClaims, AgentTokenSigner};
use ls_envelope::{DataKey, KeyId, KeyWrapper, LocalKeyWrapper, SecretKey32, WrapKeyId};
use ls_service::readiness::ReadyFlag;
use time::OffsetDateTime;
use tower::ServiceExt;
use zeroize::Zeroizing;

use super::*;
use crate::app::{self, AppState};
use crate::audit::MemoryAudit;
use crate::auth::testkit::StubJwks;
use crate::auth::{AgentAuth, JwksSettings};
use crate::config::Bindings;
use crate::decrypt::testkit::{FakeMaterial, seal};
use crate::decrypt::{CacheSettings, Decryptor, DekCache};
use crate::egress::testkit::StubResolver;
use crate::grants::testkit::StubGrants;
use crate::relay::RelayOptions;

const ORG: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_000000000001);
const AGENT: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000a1);
const KEY: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000e1);
const KEK: [u8; 32] = [0x42; 32];
/// The key's public id, the id agents are given.
const PUBLIC: &str = "kms_AbCdEfGhIjKlMn";

/// The gateway's key service, counting every unwrap.
struct Counting {
    inner: LocalKeyWrapper,
    unwraps: Arc<AtomicUsize>,
}

impl crate::decrypt::Unwrapper for Counting {
    fn unwrap_dek<'a>(
        &'a self,
        wrapped: &'a ls_envelope::WrappedDek,
        binding: &'a ls_envelope::Binding,
    ) -> BoxFuture<'a, Result<SecretKey32, ls_envelope::WrapError>> {
        self.unwraps.fetch_add(1, Ordering::SeqCst);
        crate::decrypt::Unwrapper::unwrap_dek(&self.inner, wrapped, binding)
    }
}

fn wrapper(kek: [u8; 32]) -> LocalKeyWrapper {
    LocalKeyWrapper::new(
        SecretKey32::from_bytes(kek),
        WrapKeyId::new("gateway", 1).unwrap(),
    )
}

/// Seeds for versions 1..=n, fixed so a test can rebuild the same ring.
fn seed(version: u32) -> [u8; 32] {
    [version as u8; 32]
}

async fn wrapped(version: u32) -> KmsVersion {
    wrapped_seed(version, SecretKey32::from_bytes(seed(version))).await
}

async fn wrapped_seed(version: u32, seed: SecretKey32) -> KmsVersion {
    let dek = DataKey::from_parts(KeyId(*KEY.as_bytes()), seed);
    let binding = Binding {
        org_id: *ORG.as_bytes(),
        secret_id: *KEY.as_bytes(),
        version,
        purpose: Purpose::DekWrap,
    };
    let w = wrapper(KEK).wrap(&dek, &binding).await.unwrap();
    KmsVersion {
        version,
        wrap_key_id: w.key_id().to_string(),
        wrapped_key: B64.encode(w.as_bytes()),
        sealed_private_key: None,
    }
}

async fn material(spec: KeySpec, primary: u32, min: u32, ops: &[Operation]) -> KmsMaterial {
    let mut versions = Vec::new();
    for v in min..=primary {
        versions.push(wrapped(v).await);
    }
    KmsMaterial {
        key_id: KEY,
        public_id: Some(PUBLIC.to_owned()),
        spec: spec.as_str().to_owned(),
        state: "enabled".to_owned(),
        primary_version: primary,
        min_version: min,
        operations: ops.iter().map(|o| o.as_str().to_owned()).collect(),
        operations_limit_reached: false,
        versions,
    }
}

/// A ring built outside the gateway from the same seeds.
fn local_ring(spec: KeySpec, primary: u32, min: u32) -> KeyRing {
    let mut ring = KeyRing::new(ls_kms::token_key_id(PUBLIC), spec, primary, min);
    for v in min..=primary {
        ring.insert(
            v,
            KeyMaterial::from_seed(spec, SecretKey32::from_bytes(seed(v))).unwrap(),
        )
        .unwrap();
    }
    ring
}

#[derive(Default)]
struct StubKms {
    material: Mutex<Option<KmsMaterial>>,
    uses: Mutex<Vec<KmsUse>>,
    /// The `version` the gateway asked for on each material read.
    asked: Mutex<Vec<Option<u32>>>,
    record_fails: AtomicBool,
    record_calls: AtomicUsize,
}

impl KmsSource for StubKms {
    fn material(
        &self,
        key: KeyRef,
        agent_id: Uuid,
        version: Option<u32>,
    ) -> BoxFuture<'_, Result<KmsMaterial, Internal>> {
        self.asked.lock().unwrap().push(version);
        let m = self.material.lock().unwrap().clone();
        Box::pin(async move {
            assert_eq!(agent_id, AGENT);
            match m {
                Some(m) if key.names(&m) => Ok(m),
                _ => Err(Internal::NotFound),
            }
        })
    }

    fn record(&self, use_: KmsUse) -> BoxFuture<'_, Result<(), RecordError>> {
        self.record_calls.fetch_add(1, Ordering::SeqCst);
        let fail = self.record_fails.load(Ordering::SeqCst);
        if !fail {
            self.uses.lock().unwrap().push(use_);
        }
        Box::pin(async move {
            if fail {
                Err(RecordError::Unavailable)
            } else {
                Ok(())
            }
        })
    }
}

struct Harness {
    app: Router,
    token: String,
    kms: Arc<StubKms>,
    unwraps: Arc<AtomicUsize>,
}

impl Harness {
    fn with_kek(m: Option<KmsMaterial>, kek: [u8; 32]) -> Self {
        let unwraps = Arc::new(AtomicUsize::new(0));
        let secret = Uuid::now_v7();
        let sealed = seal(ORG, secret, 1, b"unused");
        let decryptor = Decryptor::new(
            ORG,
            Arc::new(FakeMaterial {
                sealed,
                secret,
                version: 1,
                fetches: AtomicUsize::new(0),
            }),
            Arc::new(Counting {
                inner: wrapper(kek),
                unwraps: unwraps.clone(),
            }),
            Arc::new(DekCache::new(CacheSettings::default())),
        );
        let signer = AgentTokenSigner::from_seed(Zeroizing::new([9u8; 32])).unwrap();
        let auth = Arc::new(AgentAuth::new(
            ORG,
            Arc::new(StubJwks::with(vec![signer.jwk().clone()])),
            JwksSettings::default(),
        ));
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let token = signer
            .sign(&AgentClaims {
                sub: AGENT,
                org: ORG,
                aud: AUDIENCE.to_owned(),
                iat: now,
                exp: now + 600,
                jti: None,
                resource: None,
            })
            .unwrap();
        let kms = Arc::new(StubKms::default());
        *kms.material.lock().unwrap() = m;
        let relay = Relay::new(
            auth,
            Arc::new(StubGrants::default()),
            Bindings {
                org_id: ORG,
                bindings: Vec::new(),
                aws_bindings: Vec::new(),
                gcp_bindings: Vec::new(),
                ssh_bindings: Vec::new(),
                pg: Vec::new(),
                git_bindings: Vec::new(),
                mcp_upstreams: Vec::new(),
            },
            decryptor,
            Arc::new(StubResolver::default()),
            Arc::new(MemoryAudit::default()),
            RelayOptions {
                outcome_retry_backoff: Duration::from_millis(1),
                ..RelayOptions::default()
            },
        )
        .with_kms(kms.clone());
        let app =
            app::build(AppState::new(Arc::new(ReadyFlag::new(true))).with_relay(Arc::new(relay)));
        Self {
            app,
            token,
            kms,
            unwraps,
        }
    }

    fn start(m: Option<KmsMaterial>) -> Self {
        Self::with_kek(m, KEK)
    }

    async fn call(&self, op: &str, body: Value) -> (StatusCode, Value, HeaderMap) {
        self.call_as(Some(&self.token), PUBLIC, op, body).await
    }

    async fn call_as(
        &self,
        token: Option<&str>,
        key: &str,
        op: &str,
        body: Value,
    ) -> (StatusCode, Value, HeaderMap) {
        let mut req = Request::post(format!("/v1/kms/keys/{key}/{op}"))
            .header("content-type", "application/json");
        if let Some(t) = token {
            req = req.header("authorization", format!("Bearer {t}"));
        }
        let resp = self
            .app
            .clone()
            .oneshot(req.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let v = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, v, headers)
    }

    fn uses(&self) -> Vec<KmsUse> {
        self.kms.uses.lock().unwrap().clone()
    }

    fn set_state(&self, state: &str) {
        if let Some(m) = self.kms.material.lock().unwrap().as_mut() {
            m.state = state.to_owned();
            if state != "enabled" {
                m.versions.clear();
            }
        }
    }
}

fn b64(s: &[u8]) -> String {
    B64.encode(s)
}

fn unb64(v: &Value) -> Vec<u8> {
    B64.decode(v.as_str().unwrap()).unwrap()
}

#[tokio::test]
async fn encrypt_and_decrypt_round_trip_with_context() {
    let h = Harness::start(Some(
        material(KeySpec::Aes256Gcm, 1, 1, KeySpec::Aes256Gcm.operations()).await,
    ));
    let (status, enc, headers) = h
        .call(
            "encrypt",
            json!({"plaintext": b64(b"card 4242"), "context": b64(b"tenant=acme")}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{enc}");
    assert_eq!(headers.get("cache-control").unwrap(), "no-store");
    assert_eq!(enc["key_version"], 1);
    let ct = enc["ciphertext"].as_str().unwrap().to_owned();

    // The same seeds outside the gateway open it: the gateway runs the real engine.
    let local = local_ring(KeySpec::Aes256Gcm, 1, 1);
    let opened = local
        .decrypt(&unb64(&enc["ciphertext"]), b"tenant=acme")
        .unwrap();
    assert_eq!(opened.plaintext.expose(), b"card 4242");

    let (status, dec, _) = h
        .call(
            "decrypt",
            json!({"ciphertext": ct, "context": b64(b"tenant=acme")}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(unb64(&dec["plaintext"]), b"card 4242");

    // Another context: refused as an integrity failure, and recorded as an error.
    let (status, bad, _) = h
        .call(
            "decrypt",
            json!({"ciphertext": ct, "context": b64(b"tenant=evil")}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(bad["error"], "integrity_check_failed");

    let uses = h.uses();
    assert_eq!(uses.len(), 3);
    assert_eq!(
        (uses[0].operation, uses[0].outcome, uses[0].key_version),
        ("encrypt", "ok", Some(1))
    );
    assert_eq!((uses[1].operation, uses[1].outcome), ("decrypt", "ok"));
    assert_eq!(
        (uses[2].outcome, uses[2].reason, uses[2].key_version),
        ("error", Some("integrity"), Some(1))
    );
    assert!(uses.iter().all(|u| u.agent_id == AGENT && u.key_id == KEY));
}

#[tokio::test]
async fn rotation_re_encrypt_and_retired_versions() {
    let local_v1 = local_ring(KeySpec::Aes256Gcm, 1, 1);
    let old = local_v1.encrypt(b"rotate me", b"").unwrap();
    let h = Harness::start(Some(
        material(KeySpec::Aes256Gcm, 2, 1, KeySpec::Aes256Gcm.operations()).await,
    ));
    // A version-1 ciphertext still opens after rotation to version 2.
    let (status, dec, _) = h.call("decrypt", json!({"ciphertext": b64(&old)})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(dec["key_version"], 1);
    // re_encrypt moves it to the primary version without the plaintext leaving.
    let (status, re, _) = h.call("re_encrypt", json!({"ciphertext": b64(&old)})).await;
    assert_eq!(status, StatusCode::OK, "{re}");
    assert_eq!(
        (re["key_version"].clone(), re["source_key_version"].clone()),
        (json!(2), json!(1))
    );
    assert!(re.get("plaintext").is_none());
    // Retire version 1: its ciphertexts are refused, the new one opens.
    *h.kms.material.lock().unwrap() =
        Some(material(KeySpec::Aes256Gcm, 2, 2, KeySpec::Aes256Gcm.operations()).await);
    let (status, refused, _) = h.call("decrypt", json!({"ciphertext": b64(&old)})).await;
    assert_eq!(
        (status, refused["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("version_retired"))
    );
    let (status, _, _) = h
        .call("decrypt", json!({"ciphertext": re["ciphertext"]}))
        .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn data_keys_open_with_decrypt() {
    let h = Harness::start(Some(
        material(KeySpec::Aes256Gcm, 1, 1, KeySpec::Aes256Gcm.operations()).await,
    ));
    let (status, dk, _) = h
        .call("generate_data_key", json!({"context": b64(b"file=a")}))
        .await;
    assert_eq!(status, StatusCode::OK);
    let key = unb64(&dk["plaintext"]);
    assert_eq!(key.len(), 32);
    let (status, dec, _) = h
        .call(
            "decrypt",
            json!({"ciphertext": dk["ciphertext"], "context": b64(b"file=a")}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(unb64(&dec["plaintext"]), key);
}

#[tokio::test]
async fn post_quantum_signatures_verify_everywhere() {
    for spec in [
        KeySpec::MlDsa65,
        KeySpec::MlDsa87,
        KeySpec::Ed25519MlDsa65,
        KeySpec::Ed25519,
        KeySpec::EcdsaP256,
    ] {
        let h = Harness::start(Some(material(spec, 1, 1, spec.operations()).await));
        let (status, sig, _) = h
            .call("sign", json!({"message": b64(b"release v1.2.3")}))
            .await;
        assert_eq!(status, StatusCode::OK, "{spec:?}: {sig}");
        let token = unb64(&sig["signature"]);
        // Anyone with the public key verifies it, no KMS call needed.
        let pk = local_ring(spec, 1, 1).public_key(1).unwrap();
        assert!(
            ls_kms::verify_token(
                &[ls_kms::token_key_id(PUBLIC)],
                spec,
                |_| Some(pk.clone()),
                b"release v1.2.3",
                &token
            )
            .unwrap(),
            "{spec:?}"
        );
        let (_, ok, _) = h
            .call(
                "verify",
                json!({"message": b64(b"release v1.2.3"), "signature": sig["signature"]}),
            )
            .await;
        assert_eq!(ok["valid"], true, "{spec:?}");
        let (_, tampered, _) = h
            .call(
                "verify",
                json!({"message": b64(b"release v6.6.6"), "signature": sig["signature"]}),
            )
            .await;
        assert_eq!(tampered["valid"], false, "{spec:?}");
        // A signing key cannot encrypt.
        let (status, e, _) = h.call("encrypt", json!({"plaintext": b64(b"x")})).await;
        assert_eq!(
            (status, e["error"].as_str()),
            (StatusCode::FORBIDDEN, Some("operation_not_allowed"))
        );
    }
}

/// An RSA version has a private key of its own, sealed under the seed: the one kind the gateway opens in two steps.
async fn rsa_material() -> (KmsMaterial, KeyMaterial) {
    let spec = KeySpec::Rsa3072;
    let key = KeyMaterial::generate(spec).unwrap();
    let mut m = material(spec, 1, 1, spec.operations()).await;
    m.versions[0] = wrapped_seed(1, SecretKey32::from_bytes(*key.seed().expose())).await;
    m.versions[0].sealed_private_key = key.sealed_private_key().map(|k| B64.encode(k));
    (m, key)
}

#[tokio::test]
async fn rsa_signs_with_the_sealed_private_key() {
    let (m, key) = rsa_material().await;
    let h = Harness::start(Some(m));
    let (status, sig, _) = h
        .call("sign", json!({"message": b64(b"release v1.2.3")}))
        .await;
    assert_eq!(status, StatusCode::OK, "{sig}");
    let pk = key.public_key().unwrap();
    assert!(
        ls_kms::verify_token(
            &[ls_kms::token_key_id(PUBLIC)],
            KeySpec::Rsa3072,
            |_| Some(pk.clone()),
            b"release v1.2.3",
            &unb64(&sig["signature"])
        )
        .unwrap()
    );
    for (message, valid) in [(&b"release v1.2.3"[..], true), (b"release v6.6.6", false)] {
        let (_, v, _) = h
            .call(
                "verify",
                json!({"message": b64(message), "signature": sig["signature"]}),
            )
            .await;
        assert_eq!(v["valid"], valid);
    }
}

#[tokio::test]
async fn an_rsa_key_without_its_own_sealed_private_key_is_a_key_service_error() {
    let (good, _) = rsa_material().await;
    let sealed = B64
        .decode(good.versions[0].sealed_private_key.as_ref().unwrap())
        .unwrap();
    let mut altered = sealed.clone();
    *altered.last_mut().unwrap() ^= 1;
    for bad in [None, Some(B64.encode(altered)), Some("%".to_owned())] {
        let mut m = good.clone();
        m.versions[0].sealed_private_key = bad;
        let h = Harness::start(Some(m));
        let (status, e, _) = h.call("sign", json!({"message": b64(b"m")})).await;
        assert_eq!(
            (status, e["error"].as_str()),
            (StatusCode::BAD_GATEWAY, Some("key_service_error"))
        );
    }
}

#[tokio::test]
async fn x_wing_decrypts_what_anyone_encrypted_to_its_public_key() {
    let spec = KeySpec::XWing;
    let h = Harness::start(Some(material(spec, 1, 1, spec.operations()).await));
    let pk = local_ring(spec, 1, 1).public_key(1).unwrap();
    let ct =
        ls_kms::encrypt_with_public_key(*KEY.as_bytes(), 1, &pk, b"quantum safe", b"ctx").unwrap();
    let (status, dec, _) = h
        .call(
            "decrypt",
            json!({"ciphertext": b64(&ct), "context": b64(b"ctx")}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{dec}");
    assert_eq!(unb64(&dec["plaintext"]), b"quantum safe");
    let (status, enc, _) = h
        .call("encrypt", json!({"plaintext": b64(b"to self")}))
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, back, _) = h
        .call("decrypt", json!({"ciphertext": enc["ciphertext"]}))
        .await;
    assert_eq!(unb64(&back["plaintext"]), b"to self");
}

#[tokio::test]
async fn macs_verify() {
    let spec = KeySpec::HmacSha256;
    let h = Harness::start(Some(material(spec, 1, 1, spec.operations()).await));
    let (status, mac, _) = h
        .call("generate_mac", json!({"message": b64(b"webhook body")}))
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, ok, _) = h
        .call(
            "verify_mac",
            json!({"message": b64(b"webhook body"), "mac": mac["mac"]}),
        )
        .await;
    assert_eq!(ok["valid"], true);
    let (_, bad, _) = h
        .call(
            "verify_mac",
            json!({"message": b64(b"webhook b0dy"), "mac": mac["mac"]}),
        )
        .await;
    assert_eq!(bad["valid"], false);
}

#[tokio::test]
async fn grants_and_key_state_are_enforced_and_recorded() {
    // The grant allows encrypt only.
    let h = Harness::start(Some(
        material(KeySpec::Aes256Gcm, 1, 1, &[Operation::Encrypt]).await,
    ));
    let (status, ok, _) = h.call("encrypt", json!({"plaintext": b64(b"x")})).await;
    assert_eq!(status, StatusCode::OK);
    let (status, refused, _) = h
        .call("decrypt", json!({"ciphertext": ok["ciphertext"]}))
        .await;
    assert_eq!(
        (status, refused["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("operation_not_allowed"))
    );

    // No live grant: the control plane sends no operations and no versions.
    if let Some(m) = h.kms.material.lock().unwrap().as_mut() {
        m.operations.clear();
        m.versions.clear();
    }
    let (status, refused, _) = h.call("encrypt", json!({"plaintext": b64(b"x")})).await;
    assert_eq!(
        (status, refused["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("no_grant"))
    );

    let h2 = Harness::start(Some(
        material(KeySpec::Aes256Gcm, 1, 1, KeySpec::Aes256Gcm.operations()).await,
    ));
    h2.set_state("disabled");
    let (status, refused, _) = h2.call("encrypt", json!({"plaintext": b64(b"x")})).await;
    assert_eq!(
        (status, refused["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("key_disabled"))
    );
    h2.set_state("pending_deletion");
    let (status, refused, _) = h2.call("encrypt", json!({"plaintext": b64(b"x")})).await;
    assert_eq!(
        (status, refused["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("key_pending_deletion"))
    );

    let reasons: Vec<_> = h
        .uses()
        .iter()
        .chain(h2.uses().iter())
        .map(|u| (u.outcome, u.reason))
        .collect();
    assert_eq!(
        reasons,
        vec![
            ("ok", None),
            ("denied", Some("operation_not_allowed")),
            ("denied", Some("no_grant")),
            ("denied", Some("key_disabled")),
            ("denied", Some("key_pending_deletion")),
        ]
    );
}

#[tokio::test]
async fn requests_are_checked_before_any_key_is_fetched() {
    let h = Harness::start(Some(
        material(KeySpec::Aes256Gcm, 1, 1, KeySpec::Aes256Gcm.operations()).await,
    ));
    let (status, _, _) = h
        .call_as(None, PUBLIC, "encrypt", json!({"plaintext": b64(b"x")}))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, body, _) = h.call("export", json!({})).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::NOT_FOUND, Some("unknown_operation"))
    );
    for (req, reason) in [
        (json!({}), "plaintext"),
        (json!({"plaintext": "not base64!"}), "plaintext"),
        (json!({"plaintext": b64(b"x"), "key": "mine"}), "body"),
        (
            json!({"plaintext": b64(&vec![0u8; ls_kms::MAX_PLAINTEXT + 1])}),
            "input_too_large",
        ),
        (
            json!({"plaintext": b64(b"x"), "context": b64(&vec![0u8; ls_kms::MAX_CONTEXT + 1])}),
            "context_too_large",
        ),
    ] {
        let (status, body, _) = h.call("encrypt", req).await;
        assert_eq!(
            (status, body["reason"].as_str()),
            (StatusCode::BAD_REQUEST, Some(reason))
        );
    }
    // A key of another org (or none): 404, nothing recorded.
    let (status, body, _) = h
        .call_as(
            Some(&h.token),
            &Uuid::now_v7().to_string(),
            "encrypt",
            json!({"plaintext": b64(b"x")}),
        )
        .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::NOT_FOUND, Some("key_not_found"))
    );
    assert!(h.uses().is_empty());
}

#[tokio::test]
async fn results_are_withheld_when_the_use_is_not_recorded() {
    let h = Harness::start(Some(
        material(KeySpec::Aes256Gcm, 1, 1, KeySpec::Aes256Gcm.operations()).await,
    ));
    h.kms.record_fails.store(true, Ordering::SeqCst);
    let (status, body, headers) = h.call("generate_data_key", json!({})).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::INTERNAL_SERVER_ERROR, Some("audit_failed"))
    );
    assert!(body.get("plaintext").is_none() && body.get("ciphertext").is_none());
    assert_eq!(headers.get("cache-control").unwrap(), "no-store");
    // Retried before giving up.
    assert_eq!(h.kms.record_calls.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn a_version_that_does_not_unwrap_is_a_key_service_error() {
    // The gateway holds another key-encryption key than the one that wrapped the versions.
    let h = Harness::with_kek(
        Some(material(KeySpec::Aes256Gcm, 1, 1, KeySpec::Aes256Gcm.operations()).await),
        [0x24; 32],
    );
    let (status, body, _) = h.call("encrypt", json!({"plaintext": b64(b"x")})).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::BAD_GATEWAY, Some("key_service_error"))
    );
    assert_eq!(h.uses()[0].reason, Some("key_service"));
}

#[tokio::test]
async fn without_a_relay_the_routes_are_unavailable() {
    let relay_less = app::build(AppState::new(Arc::new(ReadyFlag::new(true))));
    let resp = relay_less
        .oneshot(
            Request::post(format!("/v1/kms/keys/{KEY}/encrypt"))
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[test]
fn uses_serialize_like_the_control_plane_expects() {
    let u = KmsUse {
        agent_id: AGENT,
        key_id: KEY,
        operation: "sign",
        outcome: "denied",
        key_version: None,
        reason: Some("no_grant"),
    };
    let v = serde_json::to_value(&u).unwrap();
    assert_eq!(v["operation"], "sign");
    assert_eq!(v["reason"], "no_grant");
    assert!(v.get("key_version").is_none());
}

#[tokio::test]
async fn only_the_versions_an_operation_needs_are_unwrapped() {
    // A key rotated 40 times with no version retired: the history must not cost 40 unwraps.
    let local_v3 = local_ring(KeySpec::Aes256Gcm, 3, 3);
    let old = local_v3.encrypt(b"old data", b"").unwrap();
    let h = Harness::start(Some(
        material(KeySpec::Aes256Gcm, 40, 1, KeySpec::Aes256Gcm.operations()).await,
    ));
    let unwraps = |h: &Harness| h.unwraps.swap(0, Ordering::SeqCst);

    let (status, enc, _) = h.call("encrypt", json!({"plaintext": b64(b"new")})).await;
    assert_eq!(
        (status, enc["key_version"].clone()),
        (StatusCode::OK, json!(40))
    );
    assert_eq!(unwraps(&h), 1, "encrypt unwraps only the primary");

    let (status, dec, _) = h.call("decrypt", json!({"ciphertext": b64(&old)})).await;
    assert_eq!(
        (status, dec["key_version"].clone()),
        (StatusCode::OK, json!(3))
    );
    assert_eq!(unwraps(&h), 1, "decrypt unwraps only the token's version");

    let (status, re, _) = h.call("re_encrypt", json!({"ciphertext": b64(&old)})).await;
    assert_eq!(status, StatusCode::OK, "{re}");
    assert_eq!(
        unwraps(&h),
        2,
        "re_encrypt unwraps the token's version and the primary"
    );

    // The control plane is asked for the token's version only when the operation reads a token.
    assert_eq!(*h.kms.asked.lock().unwrap(), vec![None, Some(3), Some(3)]);
}

#[test]
fn needed_versions_per_operation() {
    assert_eq!(needed_versions(Operation::Sign, 9, None), vec![9]);
    assert_eq!(needed_versions(Operation::GenerateMac, 9, Some(2)), vec![9]);
    assert_eq!(needed_versions(Operation::Verify, 9, Some(2)), vec![2]);
    assert_eq!(
        needed_versions(Operation::Decrypt, 9, None),
        Vec::<u32>::new()
    );
    assert_eq!(
        needed_versions(Operation::ReEncrypt, 9, Some(2)),
        vec![2, 9]
    );
    assert_eq!(needed_versions(Operation::ReEncrypt, 9, Some(9)), vec![9]);
}

#[tokio::test]
async fn the_plan_operations_limit_refuses_and_is_recorded() {
    let mut m = material(KeySpec::Aes256Gcm, 1, 1, KeySpec::Aes256Gcm.operations()).await;
    m.operations_limit_reached = true;
    m.versions.clear();
    let h = Harness::start(Some(m));
    let (status, refused, _) = h.call("encrypt", json!({"plaintext": b64(b"x")})).await;
    assert_eq!(
        (status, refused["error"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("operations_limit"))
    );
    assert_eq!(h.unwraps.load(Ordering::SeqCst), 0, "nothing is unwrapped");
    let uses = h.uses();
    assert_eq!(
        (uses[0].outcome, uses[0].reason),
        ("denied", Some("operations_limit"))
    );

    // A missing grant is still named as such, not hidden behind the limit.
    let mut m = material(KeySpec::Aes256Gcm, 1, 1, &[]).await;
    m.operations_limit_reached = true;
    let h = Harness::start(Some(m));
    let (status, refused, _) = h.call("encrypt", json!({"plaintext": b64(b"x")})).await;
    assert_eq!(
        (status, refused["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("no_grant"))
    );
}

#[tokio::test]
async fn the_public_id_names_the_key_and_tokens_never_carry_the_uuid() {
    let h = Harness::start(Some(
        material(KeySpec::Aes256Gcm, 1, 1, KeySpec::Aes256Gcm.operations()).await,
    ));
    let (status, enc, _) = h
        .call("encrypt", json!({"plaintext": b64(b"by public id")}))
        .await;
    assert_eq!(status, StatusCode::OK, "{enc}");
    let ct = unb64(&enc["ciphertext"]);
    assert!(
        !ct.windows(16).any(|w| w == KEY.as_bytes()),
        "the ciphertext carries the internal id"
    );
    assert_eq!(
        ls_kms::TokenHeader::parse(&ct).unwrap().key_id,
        ls_kms::token_key_id(PUBLIC)
    );
    // The uuid still names the key, for older callers.
    let (status, dec, _) = h
        .call_as(
            Some(&h.token),
            &KEY.to_string(),
            "decrypt",
            json!({"ciphertext": enc["ciphertext"]}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{dec}");
    assert_eq!(unb64(&dec["plaintext"]), b"by public id");
    // The ledger names the key by its uuid, as the control plane expects.
    assert!(h.uses().iter().all(|u| u.key_id == KEY));
}

#[tokio::test]
async fn ciphertexts_made_under_the_uuid_still_open() {
    let mut before = KeyRing::new(*KEY.as_bytes(), KeySpec::Aes256Gcm, 1, 1);
    before
        .insert(
            1,
            KeyMaterial::from_seed(KeySpec::Aes256Gcm, SecretKey32::from_bytes(seed(1))).unwrap(),
        )
        .unwrap();
    let old = before.encrypt(b"made before", b"ctx").unwrap();
    let h = Harness::start(Some(
        material(KeySpec::Aes256Gcm, 1, 1, KeySpec::Aes256Gcm.operations()).await,
    ));
    let (status, dec, _) = h
        .call(
            "decrypt",
            json!({"ciphertext": b64(&old), "context": b64(b"ctx")}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{dec}");
    assert_eq!(unb64(&dec["plaintext"]), b"made before");
    // re_encrypt moves it to the public-id header.
    let (status, re, _) = h
        .call(
            "re_encrypt",
            json!({"ciphertext": b64(&old), "context": b64(b"ctx")}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{re}");
    assert!(
        !unb64(&re["ciphertext"])
            .windows(16)
            .any(|w| w == KEY.as_bytes())
    );
}

#[tokio::test]
async fn ids_that_are_neither_shape_are_refused_before_the_control_plane() {
    let h = Harness::start(Some(
        material(KeySpec::Aes256Gcm, 1, 1, KeySpec::Aes256Gcm.operations()).await,
    ));
    for bad in [
        "kms_short",
        "sec_AbCdEfGhIjKlMn",
        "kms_AbCdEfGhIjKl%2Fx",
        "kms_AbCdEfGhIjKlMn..",
        "not-a-key",
    ] {
        let (status, body, _) = h
            .call_as(
                Some(&h.token),
                bad,
                "encrypt",
                json!({"plaintext": b64(b"x")}),
            )
            .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::NOT_FOUND, Some("key_not_found")),
            "{bad}"
        );
    }
    assert!(h.kms.asked.lock().unwrap().is_empty());
    // Another key's public id: the control plane answers for nothing the agent named.
    let (status, _, _) = h
        .call_as(
            Some(&h.token),
            "kms_ZzZzZzZzZzZzZz",
            "encrypt",
            json!({"plaintext": b64(b"x")}),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(h.uses().is_empty());
}

#[tokio::test]
async fn an_older_control_plane_without_public_ids_keeps_the_uuid_header() {
    let mut m = material(KeySpec::Aes256Gcm, 1, 1, KeySpec::Aes256Gcm.operations()).await;
    m.public_id = None;
    let h = Harness::start(Some(m));
    let (status, enc, _) = h
        .call_as(
            Some(&h.token),
            &KEY.to_string(),
            "encrypt",
            json!({"plaintext": b64(b"x")}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{enc}");
    assert_eq!(
        ls_kms::TokenHeader::parse(&unb64(&enc["ciphertext"]))
            .unwrap()
            .key_id,
        *KEY.as_bytes()
    );
}
