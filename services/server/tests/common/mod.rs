//! A stand-in KMS and a core built on it, shared by this crate's integration tests.
#![allow(dead_code)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ls_core_service::app::AppState;
use ls_core_service::auth::ServiceToken;
use ls_core_service::seal_key_api::SealSigner;
use ls_crypto::SecretKey32;
use ls_envelope::{Binding, DataKey, Header, KeyWrapper, WrapError, WrapKeyId, WrappedDek};
use secrecy::SecretString;

pub const CORE_TOKEN: &str = "core-token-for-tests";

/// Wrapped blob -> (key, binding it was wrapped for).
type Held = HashMap<Vec<u8>, ([u8; 32], Binding)>;

/// Records the binding of every wrap, opens what it wrapped, and can be switched off.
#[derive(Default)]
pub struct FakeKms {
    pub held: Mutex<Held>,
    pub down: AtomicBool,
}

impl KeyWrapper for FakeKms {
    async fn wrap(&self, dek: &DataKey, binding: &Binding) -> Result<WrappedDek, WrapError> {
        if self.down.load(Ordering::SeqCst) {
            return Err(WrapError::Rejected { status: 503 });
        }
        let mut blob = Header::v1(WrapKeyId::new("gateway", 1)?.to_key_id())
            .encode()
            .to_vec();
        let mut rest = vec![0u8; 60];
        getrandom::fill(&mut rest).unwrap();
        blob.extend_from_slice(&rest);
        self.held
            .lock()
            .unwrap()
            .insert(blob.clone(), (*dek.expose(), *binding));
        WrappedDek::from_bytes(blob)
    }

    async fn unwrap(&self, w: &WrappedDek, binding: &Binding) -> Result<SecretKey32, WrapError> {
        match self.held.lock().unwrap().get(w.as_bytes()) {
            Some((k, b)) if b == binding => Ok(SecretKey32::from_bytes(*k)),
            _ => Err(WrapError::Rejected { status: 400 }),
        }
    }
}

/// A deterministic seal signing seed (test only).
pub fn seal_seed() -> String {
    B64.encode([5u8; 32])
}

/// The core's state with the stand-in KMS and the test seal signing key.
pub fn core_state(kms: Arc<FakeKms>) -> AppState {
    AppState::new(ServiceToken::new(SecretString::from(CORE_TOKEN.to_owned())))
        .with_dek_kms(kms)
        .with_seal_signer(Arc::new(
            SealSigner::from_base64_seed(&seal_seed()).unwrap(),
        ))
}
