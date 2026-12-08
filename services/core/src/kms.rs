//! The KMS the core wraps environment seal private keys with (t7, `POST /v1/seal-keys/provision`).
//!
//! Wrap only. The core never unwraps: since browser sealing (t7) the only party that opens a
//! wrapped key is the gateway, so the core's role needs `kms:Encrypt` and nothing more
//! (architecture review B4, decision AR-4). The former `POST /v1/deks/wrap` and
//! `POST /v1/deks/unwrap` endpoints and their in-memory handle store are gone: nothing called
//! them after t7, and a process-local handle store could not work across Lambda instances.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use ls_envelope::{
    BaoToken, Binding, DataKey, KeyWrapper, OpenBaoTransit, WrapError, WrapKeyId, WrappedDek,
};
use secrecy::ExposeSecret as _;

use crate::config::{AwsKms as AwsKmsConfig, DekKms};

/// The future [`DekKeyWrapper::wrap`] returns.
pub type WrapFuture<'a> = Pin<Box<dyn Future<Output = Result<WrappedDek, WrapError>> + Send + 'a>>;

/// Object-safe, wrap-only form of [`KeyWrapper`], so the state holds an `Arc<dyn ...>`.
pub trait DekKeyWrapper: Send + Sync {
    fn wrap<'a>(&'a self, dek: &'a DataKey, binding: &'a Binding) -> WrapFuture<'a>;
}

impl<T: KeyWrapper + Send + Sync> DekKeyWrapper for T {
    fn wrap<'a>(&'a self, dek: &'a DataKey, binding: &'a Binding) -> WrapFuture<'a> {
        Box::pin(KeyWrapper::wrap(self, dek, binding))
    }
}

/// Build the OpenBao transit wrapper from configuration (token zeroized on drop).
pub fn openbao(config: &DekKms) -> Result<Arc<dyn DekKeyWrapper>, WrapError> {
    let key = WrapKeyId::new(&config.key, config.key_version)?;
    let token = BaoToken::new(config.token.expose_secret().to_owned());
    Ok(Arc::new(OpenBaoTransit::new(&config.addr, key, token)?))
}

/// Build the AWS KMS wrapper (credentials from the AWS environment: a Lambda function's role,
/// which needs `kms:Encrypt` on the key and no `kms:Decrypt`).
pub fn aws(config: &AwsKmsConfig) -> Result<Arc<dyn DekKeyWrapper>, WrapError> {
    let key = WrapKeyId::new(&config.key, config.key_version)?;
    Ok(Arc::new(ls_envelope::AwsKms::new(
        &config.region,
        &config.key_arn,
        key,
        ls_envelope::AwsCredentials::from_env()?,
    )?))
}

/// Build the local key wrapper of a self-hosted install (decision SH-1) from its base64 key.
pub fn local(kek: &secrecy::SecretString) -> Result<Arc<dyn DekKeyWrapper>, WrapError> {
    Ok(Arc::new(ls_envelope::LocalKeyWrapper::from_base64(
        kek.expose_secret(),
    )?))
}
