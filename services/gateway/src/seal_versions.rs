//! Sealing values this gateway holds as new versions of an environment's secrets: a restored version
//! ([`crate::version_restore`]), an import ([`crate::sync_import`]) and what a private build stores.
//!
//! Each value is sealed under a fresh data key bound to its secret and version, and the data key to the environment's
//! X-Wing key. That key's private half is KMS-wrapped and the public key is derived from it, so a control plane cannot
//! slip in a key of its own: one the KMS did not wrap for this environment does not unwrap. Each blob is opened again
//! before it is handed back. The control plane stores the blobs and can open neither.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ls_envelope::{
    Binding, KeyId, Purpose, SealKeyKind, SealPrivateKey, SecretBytes, open_dek_hpke,
    seal_dek_hpke, seal_version,
};
use serde::Serialize;
use uuid::Uuid;

use crate::decrypt::Unwrapper;
use crate::reseal::ResealStore;

/// A value and the version it becomes. No `Debug`: it holds the value.
pub struct NewVersion {
    pub secret_id: Uuid,
    pub version: u32,
    pub value: SecretBytes,
}

/// A sealed version, as the control plane's internal routes take it. Neither blob is secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SealedVersion {
    pub secret_id: Uuid,
    pub version: u32,
    /// The environment's active X-Wing key the data key is sealed to.
    pub key_id: Uuid,
    pub ciphertext: String,
    pub wrapped_dek: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealError {
    /// The environment's key could not be read, or the KMS did not unwrap it for this environment.
    Key,
    /// A value could not be sealed (it is too long).
    Seal,
}

/// Seals `values` for the environment `environment_id` of `org`. All or nothing; the values and keys are wiped.
pub async fn seal_versions<C: ResealStore>(
    cp: &C,
    unwrapper: &dyn Unwrapper,
    org: Uuid,
    environment_id: Uuid,
    values: Vec<NewVersion>,
) -> Result<Vec<SealedVersion>, SealError> {
    let bound = |secret: Uuid, version: u32, purpose: Purpose| Binding {
        org_id: *org.as_bytes(),
        secret_id: *secret.as_bytes(),
        version,
        purpose,
    };
    let seal_key = cp
        .target(environment_id)
        .await
        .map_err(|_| SealError::Key)?;
    let private = unwrapper
        .unwrap_dek(
            &seal_key.wrapped,
            &bound(environment_id, 0, Purpose::DekWrap),
        )
        .await
        .map_err(|_| SealError::Key)?;
    let private = SealPrivateKey::from_secret(SealKeyKind::XWing, private);
    let public = private.public_key();
    let key_id = KeyId(*seal_key.key_id.as_bytes());
    values
        .into_iter()
        .map(|v| {
            let sealed = seal_version(
                &bound(v.secret_id, v.version, Purpose::SecretPayload),
                &v.value,
            )
            .map_err(|_| SealError::Seal)?;
            let (ciphertext, dek) = sealed.into_parts();
            let wrap = bound(v.secret_id, v.version, Purpose::DekWrap);
            let wrapped =
                seal_dek_hpke(&dek, &public, key_id, &wrap).map_err(|_| SealError::Seal)?;
            let check = open_dek_hpke(&private, &wrap, &wrapped).map_err(|_| SealError::Seal)?;
            if check.expose() != dek.expose() {
                return Err(SealError::Seal);
            }
            Ok(SealedVersion {
                secret_id: v.secret_id,
                version: v.version,
                key_id: seal_key.key_id,
                ciphertext: B64.encode(ciphertext),
                wrapped_dek: B64.encode(wrapped),
            })
        })
        .collect()
}
