//! The API's certificate authority key source, answered by the core in this process.
//!
//! [`InProcessCaKeys`] owns the core's [`CaKeyProvisioner`] and gives the API the same answer the core's
//! `POST /v1/pki/ca-keys/provision` gives over HTTP: public data and the KMS-wrapped master seed. The API checks it
//! as it checks an HTTP answer before it stores it. Nothing here logs or returns key material; a failure is a
//! static label.

use ls_control_plane::pki::{CaKeySource, PkiError, PkiFuture};
use ls_core_service::ca_key_api::{CaKeyError, CaKeyProvisioner};
use ls_pki::wire::{ProvisionRequest, ProvisionResponse};

/// No `Debug`, `Display` or `Clone`: it reaches the KMS through the provisioner.
pub struct InProcessCaKeys(CaKeyProvisioner);

impl InProcessCaKeys {
    pub fn new(keys: CaKeyProvisioner) -> Self {
        Self(keys)
    }
}

impl CaKeySource for InProcessCaKeys {
    fn provision(&self, request: ProvisionRequest) -> PkiFuture<'_, ProvisionResponse> {
        Box::pin(async move {
            self.0.provision(&request).await.map_err(|e| match e {
                CaKeyError::Invalid(_) => PkiError::Refused,
                CaKeyError::KeyGeneration | CaKeyError::Kms => PkiError::Unavailable,
            })
        })
    }
}
