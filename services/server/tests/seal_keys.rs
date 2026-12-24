//! The in-process seal key source: what the API gets from the core without HTTP is a key the
//! core signed, whose private half exists only wrapped.

mod common;

use std::sync::Arc;
use std::sync::atomic::Ordering;

use common::{FakeKms, core_state};
use ls_control_plane::seal_keys::{SealKeyError, SealKeySource};
use ls_envelope::{
    Binding, KeyId, KeyWrapper, Purpose, SealKeyKind, SealPrivateKey, SealPublicKey, WrappedDek,
    verify_seal_key,
};
use ls_server::seal_keys::InProcessSealKeys;
use uuid::Uuid;

#[tokio::test]
async fn the_api_gets_a_key_the_core_signed_and_only_the_wrapped_private_half() {
    let kms = Arc::new(FakeKms::default());
    let core = core_state(kms.clone());
    let verifying_key = core.seal_keys().unwrap().verifying_keys().remove(0);
    let source = InProcessSealKeys::new(core.seal_keys().unwrap());
    let (org, env) = (Uuid::new_v4(), Uuid::new_v4());

    let key = source.provision(org, env).await.unwrap();

    let key_id = KeyId(*key.key_id.as_bytes());
    let public = SealPublicKey::from_bytes(&key.public_key).unwrap();
    verify_seal_key(
        &verifying_key,
        org.as_bytes(),
        env.as_bytes(),
        &key_id,
        &public,
        &key.signature,
    )
    .expect("the signature verifies under the core's published key");
    // Signed for this environment of this org only.
    for (o, e) in [(org, Uuid::new_v4()), (Uuid::new_v4(), env)] {
        assert!(
            verify_seal_key(
                &verifying_key,
                o.as_bytes(),
                e.as_bytes(),
                &key_id,
                &public,
                &key.signature
            )
            .is_err()
        );
    }
    assert_eq!(
        key.signing_key_id,
        core.seal_keys().unwrap().signing_key_id()
    );
    assert_eq!(key.wrap_key_id, "gateway:v1");

    // The private half is reachable only through the KMS, under (org, environment, version 0,
    // dek-wrap), and it is the private half of the public key.
    let wrapped = WrappedDek::from_bytes(key.wrapped_private_key.clone()).unwrap();
    let binding = Binding {
        org_id: *org.as_bytes(),
        secret_id: *env.as_bytes(),
        version: 0,
        purpose: Purpose::DekWrap,
    };
    let private = SealPrivateKey::from_secret(
        SealKeyKind::XWing,
        kms.unwrap(&wrapped, &binding).await.unwrap(),
    );
    assert_eq!(private.public_key().to_bytes(), key.public_key);
    // No field of the answer holds the private key.
    let raw = kms.held.lock().unwrap().values().next().unwrap().0;
    assert!(!key.public_key.windows(32).any(|w| w == raw));
    assert!(!key.wrapped_private_key.windows(32).any(|w| w == raw));
    assert!(!key.signature.windows(32).any(|w| w == raw));
}

#[tokio::test]
async fn every_call_makes_a_new_key() {
    let core = core_state(Arc::new(FakeKms::default()));
    let source = InProcessSealKeys::new(core.seal_keys().unwrap());
    let (org, env) = (Uuid::new_v4(), Uuid::new_v4());
    let a = source.provision(org, env).await.unwrap();
    let b = source.provision(org, env).await.unwrap();
    assert_ne!(a.key_id, b.key_id);
    assert_ne!(a.public_key, b.public_key);
}

#[tokio::test]
async fn a_kms_that_refuses_is_unavailable_and_nothing_is_made() {
    let kms = Arc::new(FakeKms::default());
    kms.down.store(true, Ordering::SeqCst);
    let source = InProcessSealKeys::new(core_state(kms.clone()).seal_keys().unwrap());
    let err = source
        .provision(Uuid::new_v4(), Uuid::new_v4())
        .await
        .unwrap_err();
    assert_eq!(err, SealKeyError::Unavailable);
    assert!(kms.held.lock().unwrap().is_empty());
}

#[test]
fn a_core_without_the_signing_key_or_the_kms_has_no_seal_key_operation() {
    use ls_core_service::app::AppState;
    use ls_core_service::auth::ServiceToken;
    use ls_core_service::seal_key_api::SealSigner;
    use secrecy::SecretString;
    let bare = || AppState::new(ServiceToken::new(SecretString::from("t".to_owned())));
    assert!(bare().seal_keys().is_none());
    assert!(
        bare()
            .with_dek_kms(Arc::new(FakeKms::default()))
            .seal_keys()
            .is_none()
    );
    let signer = Arc::new(SealSigner::from_base64_seed(&common::seal_seed()).unwrap());
    assert!(bare().with_seal_signer(signer).seal_keys().is_none());
}
