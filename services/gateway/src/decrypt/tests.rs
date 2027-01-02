use super::testkit::*;
use super::*;
use ls_envelope::{BaoToken, OpenBaoTransit};
use std::sync::atomic::{AtomicUsize, Ordering};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const ORG: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_000000000001);
const SECRET: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_000000000002);
const VALUE: &[u8] = b"canary-decrypt-3f9a1c";

fn decryptor(sealed: Sealed, kms: Arc<dyn Unwrapper>) -> (Decryptor, Arc<FakeMaterial>) {
    let material = Arc::new(FakeMaterial {
        sealed,
        secret: SECRET,
        version: 1,
        fetches: AtomicUsize::new(0),
    });
    let d = Decryptor::new(
        ORG,
        material.clone(),
        kms,
        Arc::new(DekCache::new(CacheSettings::default())),
    );
    (d, material)
}

#[tokio::test]
async fn decrypt_opens_and_caches_the_dek() {
    let sealed = seal(ORG, SECRET, 1, VALUE);
    let kms = Arc::new(FakeKms {
        dek: Some(sealed.dek),
        calls: AtomicUsize::new(0),
    });
    let (d, material) = decryptor(sealed, kms.clone());
    for _ in 0..3 {
        let v = d.decrypt(SECRET, 1).await.expect("decrypts");
        assert!(v.expose() == VALUE, "value mismatch");
    }
    assert_eq!(material.fetches.load(Ordering::SeqCst), 3);
    assert_eq!(
        kms.calls.load(Ordering::SeqCst),
        1,
        "DEK cached after first unwrap"
    );
    assert_eq!(d.cache().len(), 1);
}

#[tokio::test]
async fn decrypt_failures_name_the_step_only() {
    let sealed = seal(ORG, SECRET, 1, VALUE);
    let kms = Arc::new(FakeKms {
        dek: None,
        calls: AtomicUsize::new(0),
    });
    let (d, _) = decryptor(sealed, kms);
    let e = d.decrypt(SECRET, 1).await.err().unwrap();
    assert_eq!(e, DecryptError::Unwrap(WrapError::Rejected { status: 500 }));
    assert!(d.cache().is_empty(), "nothing cached on failure");
    assert_eq!(
        d.decrypt(SECRET, 2).await.err(),
        Some(DecryptError::Material(MaterialError::NotFound))
    );

    // Wrong DEK: the AEAD refuses; the error says so and nothing more.
    let sealed = seal(ORG, SECRET, 1, VALUE);
    let kms = Arc::new(FakeKms {
        dek: Some([9u8; 32]),
        calls: AtomicUsize::new(0),
    });
    let (d, _) = decryptor(sealed, kms);
    let e = d.decrypt(SECRET, 1).await.err().unwrap();
    assert_eq!(e, DecryptError::Open);
    let text = format!("{e} {e:?}");
    assert!(!text.contains("canary"), "{text}");
}

#[tokio::test]
async fn decrypt_under_another_org_fails() {
    let other = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000ff);
    let sealed = seal(other, SECRET, 1, VALUE);
    let kms = Arc::new(FakeKms {
        dek: Some(sealed.dek),
        calls: AtomicUsize::new(0),
    });
    let (d, _) = decryptor(sealed, kms);
    assert_eq!(d.decrypt(SECRET, 1).await.err(), Some(DecryptError::Open));
}

/// The real `OpenBaoTransit` client against a stub transit endpoint: the gateway token goes
/// out on the decrypt call and the returned key opens the version.
#[tokio::test]
async fn decrypt_through_openbao_transit() {
    let sealed = seal(ORG, SECRET, 1, VALUE);
    let bao = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/transit/decrypt/gateway"))
        .and(header("X-Vault-Token", "gateway-bao-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": { "plaintext": B64.encode(sealed.dek) }
        })))
        .expect(1)
        .mount(&bao)
        .await;
    let transit = OpenBaoTransit::new(
        &bao.uri(),
        key(),
        BaoToken::new("gateway-bao-token".to_owned()),
    )
    .unwrap();
    let (d, _) = decryptor(sealed, Arc::new(transit));
    let v = d.decrypt(SECRET, 1).await.expect("decrypts");
    assert!(v.expose() == VALUE);
    let v = d.decrypt(SECRET, 1).await.expect("cached");
    assert!(v.expose() == VALUE);
}

#[tokio::test]
async fn control_plane_client_sends_token_and_org_and_parses() {
    let sealed = seal(ORG, SECRET, 1, VALUE);
    let cp = MockServer::start().await;
    let token = "s".repeat(32);
    Mock::given(method("GET"))
        .and(path(format!(
            "/internal/v1/secrets/{SECRET}/versions/1/material"
        )))
        .and(header("authorization", format!("Bearer {token}").as_str()))
        .and(header(ORG_HEADER, ORG.to_string().as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(sealed.json(SECRET, 1)))
        .mount(&cp)
        .await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&cp)
        .await;
    let client = ControlPlane::new(cp.uri().parse().unwrap(), ORG, token.into()).unwrap();
    let m = client.fetch(SECRET, 1).await.expect("material");
    assert_eq!(m.ciphertext, sealed.ciphertext);
    assert_eq!(
        client.fetch(SECRET, 2).await.err(),
        Some(MaterialError::NotFound)
    );
}

#[tokio::test]
async fn a_token_being_replaced_is_accepted_but_never_presented() {
    let cp = MockServer::start().await;
    let (new, old) = ("n".repeat(32), "o".repeat(32));
    Mock::given(header("authorization", format!("Bearer {new}").as_str()))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&cp)
        .await;
    let client = ControlPlane::new(cp.uri().parse().unwrap(), ORG, new.clone().into())
        .unwrap()
        .accepting(vec![old.clone().into()])
        .for_org(ORG);
    assert!(client.is_service_token(&new));
    assert!(client.is_service_token(&old));
    assert!(!client.is_service_token(&"x".repeat(32)));
    assert!(!client.is_service_token(""));
    assert_eq!(
        client.fetch(SECRET, 1).await.err(),
        Some(MaterialError::NotFound)
    );
}

#[tokio::test]
async fn signed_calls_move_the_token_and_carry_sigv4() {
    let cp = MockServer::start().await;
    let token = "t".repeat(32);
    // Signed: SigV4 owns Authorization, the service token rides in its own header.
    Mock::given(method("POST"))
            .and(path("/internal/v1/x"))
            .and(header(SIGNED_TOKEN_HEADER, format!("Bearer {token}").as_str()))
            .and(header(ORG_HEADER, ORG.to_string().as_str()))
            .and(header("content-type", "application/json"))
            .and(wiremock::matchers::header_exists("x-amz-date"))
            .and(wiremock::matchers::header_exists("x-amz-content-sha256"))
            .and(wiremock::matchers::header_regex(
                "authorization",
                "^AWS4-HMAC-SHA256 Credential=AKID/[0-9]{8}/us-east-1/lambda/aws4_request, SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date, Signature=[0-9a-f]{64}$",
            ))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&cp)
            .await;
    let signer =
        AwsSigner::new("AKID".into(), "secret".into(), None, "us-east-1", "lambda").unwrap();
    let client = ControlPlane::new(cp.uri().parse().unwrap(), ORG, token.clone().into())
        .unwrap()
        .with_sigv4(Arc::new(signer));
    let (status, _) = client
        .internal_post_json("/internal/v1/x", b"{}".to_vec(), 1024)
        .await
        .unwrap();
    assert_eq!(status, 204);
}

/// The API answers only once its database is awake: a call that waits for that is answered, and the wait is longer
/// than the API's own.
#[tokio::test]
async fn a_call_waits_for_an_api_that_is_waking() {
    let cp = MockServer::start().await;
    Mock::given(wiremock::matchers::any())
        .respond_with(ResponseTemplate::new(204).set_delay(Duration::from_millis(700)))
        .mount(&cp)
        .await;
    let ask = |c: ControlPlane| async move {
        c.internal_post_json("/internal/v1/x", b"{}".to_vec(), 1024)
            .await
    };
    let hurried = client(&cp).with_timeout(Duration::from_millis(100));
    assert!(ask(hurried.unwrap()).await.is_err());
    let (status, _) = ask(client(&cp).waiting_for_wake().unwrap()).await.unwrap();
    assert_eq!(status, 204);
    assert!(WAKING_API_TIMEOUT > ls_control_plane::db::PoolSettings::on_demand().acquire_timeout);
}

fn client(cp: &MockServer) -> ControlPlane {
    ControlPlane::new(cp.uri().parse().unwrap(), ORG, "t".repeat(32).into()).unwrap()
}

#[tokio::test]
async fn a_call_the_platform_had_no_run_for_is_sent_again() {
    let cp = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(429).set_body_string("{}"))
        .up_to_n_times(2)
        .mount(&cp)
        .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&cp)
        .await;
    let answer = client(&cp)
        .internal_post_json("/internal/v1/x", b"{}".to_vec(), 1024)
        .await;
    assert_eq!(answer.unwrap().0, 204);
    assert_eq!(cp.received_requests().await.unwrap().len(), 3);
}

#[tokio::test]
async fn a_platform_that_stays_busy_is_unavailable_and_the_apis_own_429_stands() {
    let busy = MockServer::start().await;
    Mock::given(wiremock::matchers::any())
        .respond_with(ResponseTemplate::new(429))
        .expect(1 + BUSY_WAITS.len() as u64)
        .mount(&busy)
        .await;
    let answer = client(&busy)
        .internal_post_json("/internal/v1/x", b"{}".to_vec(), 1024)
        .await;
    assert_eq!(answer.err(), Some(Internal::Unavailable));

    let own = MockServer::start().await;
    Mock::given(wiremock::matchers::any())
        .respond_with(ResponseTemplate::new(429).set_body_raw("{}", "application/problem+json"))
        .expect(1)
        .mount(&own)
        .await;
    let answer = client(&own)
        .internal_post_json("/internal/v1/x", b"{}".to_vec(), 1024)
        .await;
    assert_eq!(answer.unwrap().0, 429);
}

#[test]
fn material_must_answer_the_question_asked() {
    let sealed = seal(ORG, SECRET, 1, VALUE);
    let ok = sealed.json(SECRET, 1).to_string();
    assert!(parse_material(ok.as_bytes(), SECRET, 1).is_ok());
    assert_eq!(
        parse_material(ok.as_bytes(), SECRET, 2).err(),
        Some(MaterialError::BadResponse)
    );
    let mut wrong_key = sealed.json(SECRET, 1);
    wrong_key["key_id"] = "other:v1".into();
    assert_eq!(
        parse_material(wrong_key.to_string().as_bytes(), SECRET, 1).err(),
        Some(MaterialError::BadResponse)
    );
    assert_eq!(
        parse_material(b"{}", SECRET, 1).err(),
        Some(MaterialError::BadResponse)
    );
}

fn data_key(byte: u8) -> DataKey {
    DataKey::from_parts(
        ls_envelope::KeyId([byte; 16]),
        SecretKey32::from_bytes([byte; 32]),
    )
}

#[test]
fn cache_expires_after_ttl_and_drops_the_key() {
    let cache = DekCache::new(CacheSettings {
        ttl: Duration::from_secs(60),
        max_entries: 10,
    });
    let t0 = Instant::now();
    let weak = Arc::downgrade(&cache.insert_at(SECRET, 1, data_key(1), t0));
    assert!(
        cache
            .get_at(SECRET, 1, t0 + Duration::from_secs(59))
            .is_some()
    );
    assert!(weak.upgrade().is_some());
    assert!(
        cache
            .get_at(SECRET, 1, t0 + Duration::from_secs(60))
            .is_none()
    );
    // Evicted and no other holder: the DataKey (and its zeroize-on-drop key) is gone.
    assert!(weak.upgrade().is_none(), "evicted key still alive");
    assert!(cache.is_empty());

    let weak = Arc::downgrade(&cache.insert_at(SECRET, 2, data_key(2), t0));
    assert_eq!(cache.purge_at(t0 + Duration::from_secs(61)), 1);
    assert!(weak.upgrade().is_none());
}

#[test]
fn cache_is_bounded_and_evicts_oldest() {
    let cache = DekCache::new(CacheSettings {
        ttl: Duration::from_secs(60),
        max_entries: 2,
    });
    let t0 = Instant::now();
    let first = Arc::downgrade(&cache.insert_at(SECRET, 1, data_key(1), t0));
    cache.insert_at(SECRET, 2, data_key(2), t0 + Duration::from_secs(1));
    cache.insert_at(SECRET, 3, data_key(3), t0 + Duration::from_secs(2));
    assert_eq!(cache.len(), 2);
    assert!(first.upgrade().is_none(), "oldest evicted and dropped");
    assert!(
        cache
            .get_at(SECRET, 1, t0 + Duration::from_secs(3))
            .is_none()
    );
    assert!(
        cache
            .get_at(SECRET, 3, t0 + Duration::from_secs(3))
            .is_some()
    );
}

#[test]
fn cache_disabled_keeps_nothing() {
    let cache = DekCache::new(CacheSettings {
        ttl: Duration::ZERO,
        max_entries: 10,
    });
    let weak = Arc::downgrade(&cache.insert(SECRET, 1, data_key(1)));
    assert!(cache.is_empty());
    assert!(weak.upgrade().is_none());
}

#[tokio::test]
async fn sweeper_purges_expired_entries() {
    let cache = Arc::new(DekCache::new(CacheSettings {
        ttl: Duration::from_millis(20),
        max_entries: 10,
    }));
    let weak = Arc::downgrade(&cache.insert(SECRET, 1, data_key(1)));
    let h = cache.spawn_sweeper(Duration::from_millis(10));
    tokio::time::sleep(Duration::from_millis(100)).await;
    h.abort();
    assert!(cache.is_empty());
    assert!(weak.upgrade().is_none());
}

/// t7: a version sealed in the browser opens through the seal key: the KMS unwraps the seal
/// key's private half for (org, environment, 0), which opens the HPKE-sealed data key.
#[tokio::test]
async fn opens_a_browser_sealed_version() {
    opens_sealed(SealKeyKind::XWing).await;
}

/// Versions sealed to a key made before X-Wing (X25519, `alg_id` 3) still open.
#[tokio::test]
async fn opens_a_version_sealed_to_an_older_x25519_key() {
    opens_sealed(SealKeyKind::X25519).await;
}

async fn opens_sealed(kind: SealKeyKind) {
    use ls_envelope::{KeyId, seal_dek_hpke, seal_version};
    const ENV: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000e1);
    let private = [5u8; 32];
    let public = SealPrivateKey::from_secret(kind, SecretKey32::from_bytes(private)).public_key();
    let payload = Binding {
        org_id: *ORG.as_bytes(),
        secret_id: *SECRET.as_bytes(),
        version: 1,
        purpose: Purpose::SecretPayload,
    };
    let (ciphertext, dek) = seal_version(&payload, &SecretBytes::new(VALUE.to_vec()))
        .unwrap()
        .into_parts();
    let seal_id = Uuid::new_v4();
    let wrap = Binding {
        purpose: Purpose::DekWrap,
        ..payload
    };
    let blob = seal_dek_hpke(&dek, &public, KeyId(*seal_id.as_bytes()), &wrap).unwrap();
    let json = |key_id: String| {
        serde_json::json!({
            "secret_id": SECRET,
            "version": 1,
            "key_id": key_id,
            "ciphertext": B64.encode(&ciphertext),
            "wrapped_dek": B64.encode(&blob),
            "seal_key": {
                "environment_id": ENV,
                "wrap_key_id": key().to_string(),
                "wrapped_key": B64.encode(seal(ORG, ENV, 0, b"x").wrapped),
            },
        })
        .to_string()
    };
    let good = json(format!("seal:{seal_id}"));
    // The row's key id must name the seal key in the HPKE header, and a seal key is required.
    assert!(
        parse_material(
            json("seal:00000000-0000-4000-8000-000000000000".into()).as_bytes(),
            SECRET,
            1
        )
        .is_err()
    );
    let mut no_key: serde_json::Value = serde_json::from_str(&good).unwrap();
    no_key.as_object_mut().unwrap().remove("seal_key");
    assert!(parse_material(no_key.to_string().as_bytes(), SECRET, 1).is_err());

    struct One(String);
    impl MaterialSource for One {
        fn fetch(&self, s: Uuid, v: u32) -> BoxFuture<'_, Result<Material, MaterialError>> {
            Box::pin(async move { parse_material(self.0.as_bytes(), s, v) })
        }
    }
    /// Hands back the seal private key, only for the environment binding at version 0.
    struct SealKms([u8; 32], AtomicUsize);
    impl Unwrapper for SealKms {
        fn unwrap_dek<'a>(
            &'a self,
            _w: &'a WrappedDek,
            b: &'a Binding,
        ) -> BoxFuture<'a, Result<SecretKey32, WrapError>> {
            self.1.fetch_add(1, Ordering::SeqCst);
            let ok = b.org_id == *ORG.as_bytes()
                && b.secret_id == *ENV.as_bytes()
                && b.version == 0
                && b.purpose == Purpose::DekWrap;
            let key = self.0;
            Box::pin(async move {
                if ok {
                    Ok(SecretKey32::from_bytes(key))
                } else {
                    Err(WrapError::Rejected { status: 400 })
                }
            })
        }
    }
    let kms = Arc::new(SealKms(private, AtomicUsize::new(0)));
    let d = Decryptor::new(
        ORG,
        Arc::new(One(good.clone())),
        kms.clone(),
        Arc::new(DekCache::new(CacheSettings::default())),
    );
    assert_eq!(d.decrypt(SECRET, 1).await.unwrap().expose(), VALUE);
    // Cached: a second read does not unwrap again.
    assert_eq!(d.decrypt(SECRET, 1).await.unwrap().expose(), VALUE);
    assert_eq!(kms.1.load(Ordering::SeqCst), 1);

    // Another seal private key cannot open it.
    let wrong = Decryptor::new(
        ORG,
        Arc::new(One(good)),
        Arc::new(SealKms([6u8; 32], AtomicUsize::new(0))),
        Arc::new(DekCache::new(CacheSettings::default())),
    );
    assert_eq!(
        wrong.decrypt(SECRET, 1).await.err(),
        Some(DecryptError::Open)
    );
}
