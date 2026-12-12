//! Certificate authority keys.
//!
//! `POST /v1/pki/ca-keys/provision` makes a fresh 32-byte master seed for one certificate
//! authority inside the core, derives the CA's signing key from it (ML-DSA, ECDSA P-256 or both,
//! see `ls_pki::KeySeed::from_master`), and, for a root, signs the root's own certificate with it; for an authority an outside root certifies, it signs
//! a certificate request instead, for the outside root's owner to sign.
//! It then wraps the master seed with the KMS under `(org, ca id, CA_KEY_BINDING_VERSION,
//! dek-wrap)` and answers with the public key, the wrapped seed and the root certificate. The key
//! itself never leaves this process and is zeroized before the response is sent.
//!
//! The core can only wrap (AR-4): after this call, only the gateway, which can unwrap, signs with
//! the key. A root is the one certificate signed here, because nothing exists yet to sign it.

use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use http::{HeaderValue, StatusCode, header};
use ls_crypto::SecretKey32;
use ls_envelope::{Binding, DataKey, KeyId, Purpose};
use ls_pki::wire::{self, ProvisionRequest, ProvisionResponse};
use ls_pki::{CA_KEY_BINDING_VERSION, Error as PkiError};

use crate::app::AppState;
use crate::audit_api::problem;
use crate::kms::DekKeyWrapper;

/// Why no key was made. Carries nothing of the key or of the KMS answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaKeyError {
    /// The request asks for a certificate the rules do not allow.
    Invalid(String),
    /// The operating system gave no randomness.
    KeyGeneration,
    /// The KMS did not wrap the master seed.
    Kms,
}

/// Makes certificate authority keys with the wrap-only KMS. This is how a process that holds the
/// core (`locksmith-server`) provisions without HTTP; it gives out what the route gives out.
/// No `Debug`, `Display` or `Clone`.
pub struct CaKeyProvisioner {
    kms: Arc<dyn DekKeyWrapper>,
}

impl CaKeyProvisioner {
    pub fn new(kms: Arc<dyn DekKeyWrapper>) -> Self {
        Self { kms }
    }

    pub async fn provision(&self, req: &ProvisionRequest) -> Result<ProvisionResponse, CaKeyError> {
        if req.org_id.is_nil() || req.ca_id.is_nil() {
            return Err(CaKeyError::Invalid("ids must not be nil".into()));
        }
        let master = SecretKey32::random().map_err(|_| CaKeyError::KeyGeneration)?;
        let made = wire::provision_with_master(req, master.expose()).map_err(|e| match e {
            PkiError::Rng | PkiError::BadKey | PkiError::Sign | PkiError::CrossCheck => {
                CaKeyError::KeyGeneration
            }
            other => CaKeyError::Invalid(other.to_string()),
        })?;
        let binding = Binding {
            org_id: *req.org_id.as_bytes(),
            secret_id: *req.ca_id.as_bytes(),
            version: CA_KEY_BINDING_VERSION,
            purpose: Purpose::DekWrap,
        };
        let held = DataKey::from_parts(KeyId(*req.ca_id.as_bytes()), master);
        let wrapped = self.kms.wrap(&held, &binding).await;
        drop(held);
        let wrapped = wrapped.map_err(|e| {
            tracing::warn!(error = %e, "KMS refused to wrap a certificate authority key");
            CaKeyError::Kms
        })?;
        Ok(ProvisionResponse {
            ca_id: req.ca_id,
            algorithm: req.algorithm,
            public_key: wire::b64(&made.spki),
            wrapped_key: wire::b64(wrapped.as_bytes()),
            wrap_key_id: wrapped.key_id().to_string(),
            certificate: made.certificate.as_deref().map(wire::b64),
            request: made.request.as_deref().map(wire::b64),
        })
    }
}

pub async fn provision(State(state): State<AppState>, body: Bytes) -> Response {
    let Ok(req) = serde_json::from_slice::<ProvisionRequest>(&body) else {
        return problem(StatusCode::BAD_REQUEST, "malformed request");
    };
    let Some(kms) = state.dek_kms() else {
        return problem(
            StatusCode::SERVICE_UNAVAILABLE,
            "key management not configured",
        );
    };
    match CaKeyProvisioner::new(kms.clone()).provision(&req).await {
        Ok(answer) => (
            [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
            Json(answer),
        )
            .into_response(),
        Err(CaKeyError::Invalid(why)) => problem(StatusCode::BAD_REQUEST, &why),
        Err(CaKeyError::KeyGeneration) => problem(
            StatusCode::SERVICE_UNAVAILABLE,
            "key generation unavailable",
        ),
        Err(CaKeyError::Kms) => problem(
            StatusCode::SERVICE_UNAVAILABLE,
            "key management unavailable",
        ),
    }
}
