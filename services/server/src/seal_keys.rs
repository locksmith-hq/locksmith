//! The API's seal key source, answered by the core in this process.
//!
//! [`InProcessSealKeys`] owns the core's
//! [`SealKeyProvisioner`](ls_core_service::seal_key_api::SealKeyProvisioner) and gives the API
//! the same answer the core's `POST /v1/seal-keys/provision` gives over HTTP: public data and
//! the KMS-wrapped private half. The answer passes the same checks as an HTTP answer before
//! the API stores it. Nothing here logs or returns key material; a failure is a static label.

use ls_control_plane::seal_keys::{ProvisionedSealKey, SealKeyError, SealKeyFuture, SealKeySource};
use ls_core_service::seal_key_api::SealKeyProvisioner;
use uuid::Uuid;

/// No `Debug`, `Display` or `Clone`: it reaches the seal signing key through the provisioner.
pub struct InProcessSealKeys(SealKeyProvisioner);

impl InProcessSealKeys {
    pub fn new(keys: SealKeyProvisioner) -> Self {
        Self(keys)
    }
}

impl SealKeySource for InProcessSealKeys {
    fn provision(&self, org_id: Uuid, environment_id: Uuid) -> SealKeyFuture<'_> {
        Box::pin(async move {
            let key = self
                .0
                .provision(org_id, environment_id)
                .await
                .map_err(|_| SealKeyError::Unavailable)?;
            ProvisionedSealKey {
                key_id: key.key_id,
                public_key: key.public_key,
                wrapped_private_key: key.wrapped_private_key,
                wrap_key_id: key.wrap_key_id,
                signature: key.signature,
                signing_key_id: key.signing_key_id,
            }
            .checked()
        })
    }

    fn trusted_signers(&self) -> Option<Vec<String>> {
        Some(self.0.trusted_signers())
    }
}
