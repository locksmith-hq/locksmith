//! What signs an audit checkpoint: the KMS's Ed25519 key, with ML-DSA-65 beside it when its seed is set
//! ([`crate::hybrid`]). The control plane's job and the core's API use the same signers.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ls_envelope::{BaoToken, TransitSigner, WrapError};
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use crate::hybrid::{self, MlDsaCheckpointKey};

/// A checkpoint signature and the key that made it (`<transit key>:<version>`, or for a hybrid
/// key `<transit key>:<version>+ml-dsa-65:<id>`; the `audit_checkpoints.key_id` column).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed {
    pub key_id: String,
    /// Ed25519 (64 bytes), or Ed25519 then ML-DSA-65 (3373 bytes).
    pub signature: Vec<u8>,
}

/// The future [`CheckpointSigner::sign`] returns.
pub type SignFuture<'a> = Pin<Box<dyn Future<Output = Result<Signed, WrapError>> + Send + 'a>>;

/// A checkpoint verifying key, as a verifier pins it: the key id the checkpoints name and the
/// public key (Ed25519, 32 bytes, or Ed25519 then ML-DSA-65, 1984 bytes; `crate::hybrid`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointPublicKey {
    pub key_id: String,
    pub public_key: Vec<u8>,
}

/// Signs checkpoint messages (Ed25519, or hybrid). Object-safe so the job holds `Arc<dyn ...>`.
pub trait CheckpointSigner: Send + Sync {
    fn sign<'a>(&'a self, message: &'a [u8]) -> SignFuture<'a>;

    /// The key it signs with, when it knows it without signing: a local key does; an OpenBao
    /// transit key's id carries a version only the KMS knows, so the operator pins that one.
    fn public_key(&self) -> Option<CheckpointPublicKey> {
        None
    }
}

impl CheckpointSigner for TransitSigner {
    fn sign<'a>(&'a self, message: &'a [u8]) -> SignFuture<'a> {
        Box::pin(async move {
            let s = TransitSigner::sign(self, message).await?;
            if s.signature.len() != hybrid::ED25519_SIGNATURE_LEN {
                return Err(WrapError::BadResponse);
            }
            let signature = s.signature;
            Ok(Signed {
                key_id: format!("{}:{}", self.key(), s.key_version),
                signature,
            })
        })
    }
}

/// Post-quantum checkpoints: the KMS signs with Ed25519, then this adds ML-DSA-65 over the same
/// message (`crate::hybrid`). The key id names both keys.
pub struct HybridSigner {
    ed25519: Arc<dyn CheckpointSigner>,
    ml_dsa: MlDsaCheckpointKey,
}

impl HybridSigner {
    pub fn new(ed25519: Arc<dyn CheckpointSigner>, ml_dsa: MlDsaCheckpointKey) -> Self {
        Self { ed25519, ml_dsa }
    }
}

impl CheckpointSigner for HybridSigner {
    fn sign<'a>(&'a self, message: &'a [u8]) -> SignFuture<'a> {
        Box::pin(async move {
            let ed = self.ed25519.sign(message).await?;
            let (key_id, signature) = self.ml_dsa.combine(&ed.key_id, &ed.signature, message);
            Ok(Signed { key_id, signature })
        })
    }

    fn public_key(&self) -> Option<CheckpointPublicKey> {
        let ed = self.ed25519.public_key()?;
        let mut public_key = ed.public_key;
        public_key.extend_from_slice(self.ml_dsa.verifying_key());
        Some(CheckpointPublicKey {
            key_id: hybrid::hybrid_key_id(&ed.key_id, self.ml_dsa.verifying_key()),
            public_key,
        })
    }
}

/// The ML-DSA-65 seed: 32 bytes, standard base64. Errors say nothing about the value.
pub fn ml_dsa_key(seed: &SecretString) -> Result<MlDsaCheckpointKey, WrapError> {
    let bytes = Zeroizing::new(
        B64.decode(seed.expose_secret().trim())
            .map_err(|_| WrapError::InvalidConfig)?,
    );
    let seed = Zeroizing::new(
        <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| WrapError::InvalidConfig)?,
    );
    Ok(MlDsaCheckpointKey::from_seed(seed))
}

/// Signs with the Ed25519 key `key` of the OpenBao transit engine at `addr`, and with ML-DSA-65 as well when its seed is
/// set. The token is copied once into [`BaoToken`] (zeroized on drop). Errors carry no address, token or seed.
pub fn transit(
    addr: &str,
    key: &str,
    token: &SecretString,
    ml_dsa_seed: Option<&SecretString>,
) -> Result<Arc<dyn CheckpointSigner>, WrapError> {
    let token = BaoToken::new(token.expose_secret().to_owned());
    let ed25519: Arc<dyn CheckpointSigner> = Arc::new(TransitSigner::new(addr, key, token)?);
    Ok(match ml_dsa_seed {
        None => ed25519,
        Some(seed) => Arc::new(HybridSigner::new(ed25519, ml_dsa_key(seed)?)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_seed_is_32_bytes_of_base64() {
        let key = |text: String| ml_dsa_key(&SecretString::from(text));
        assert!(key(format!(" {}\n", B64.encode([7u8; 32]))).is_ok());
        for bad in [
            B64.encode([7u8; 31]),
            "not base64".to_owned(),
            String::new(),
        ] {
            assert!(matches!(key(bad), Err(WrapError::InvalidConfig)));
        }
    }
}
