//! A key wrapper whose key-encryption key is a local 32-byte key: the default key store of a
//! self-hosted install (decision SH-1). It is labelled **containment**: anyone who has the key
//! file and the database can open every secret, the same as an OpenBao that unseals itself from
//! a volume. OpenBao transit and AWS KMS stay the options that keep the key out of the process.
//!
//! The blob is the same `dek-wrap` layout an OpenBao transit wrap uses
//! (`header | nonce(12) | ciphertext(32) | tag(16)`, AES-256-GCM, alg_id 1), with the same AAD:
//! the 20 header bytes and the version's [`Binding`]. The key id names this key (default
//! `local:v1`), so a blob from another KMS is refused with [`WrapError::KeyMismatch`] before any
//! decryption is tried.

use ls_crypto::SecretKey32;
use ls_crypto::aead::{self, Sealed};
use zeroize::Zeroizing;

use crate::DataKey;
use crate::header::{self, Binding, HEADER_LEN};
use crate::wrap::{self, KeyWrapper, WrapError, WrapKeyId, WrappedDek};

/// The key name recorded in wraps made by a [`LocalKeyWrapper`] unless another is chosen.
pub const DEFAULT_LOCAL_KEY_NAME: &str = "local";

/// Wraps and unwraps data keys with a local key-encryption key. No `Debug`, `Display` or
/// `Clone`: it holds the key.
pub struct LocalKeyWrapper {
    kek: SecretKey32,
    key: WrapKeyId,
}

impl LocalKeyWrapper {
    pub fn new(kek: SecretKey32, key: WrapKeyId) -> Self {
        Self { kek, key }
    }

    /// From a standard-base64 32-byte key, named [`DEFAULT_LOCAL_KEY_NAME`] version 1. The
    /// error says nothing about the value.
    pub fn from_base64(kek: &str) -> Result<Self, WrapError> {
        use base64::Engine as _;
        let raw = Zeroizing::new(
            base64::engine::general_purpose::STANDARD
                .decode(kek.trim())
                .map_err(|_| WrapError::InvalidConfig)?,
        );
        let bytes: Zeroizing<[u8; 32]> = Zeroizing::new(
            raw.as_slice()
                .try_into()
                .map_err(|_| WrapError::InvalidConfig)?,
        );
        Ok(Self::new(
            SecretKey32::from_bytes(*bytes),
            WrapKeyId::new(DEFAULT_LOCAL_KEY_NAME, 1)?,
        ))
    }

    /// The key id this wrapper records and accepts.
    pub fn key_id(&self) -> &WrapKeyId {
        &self.key
    }
}

impl KeyWrapper for LocalKeyWrapper {
    async fn wrap(&self, dek: &DataKey, binding: &Binding) -> Result<WrappedDek, WrapError> {
        wrap::require_dek_wrap(binding)?;
        let header = crate::Header::v1(self.key.to_key_id()).encode();
        let aad = header::aad(&header, binding);
        let sealed =
            aead::seal(&self.kek, dek.expose(), &aad).map_err(|_| WrapError::BadResponse)?;
        let mut body = Vec::with_capacity(12 + sealed.ct.len());
        body.extend_from_slice(&sealed.nonce);
        body.extend_from_slice(&sealed.ct);
        WrappedDek::assemble(&self.key, &body)
    }

    async fn unwrap(
        &self,
        wrapped: &WrappedDek,
        binding: &Binding,
    ) -> Result<SecretKey32, WrapError> {
        wrap::require_dek_wrap(binding)?;
        if wrapped.is_aws_kms() || wrapped.key_id() != &self.key {
            return Err(WrapError::KeyMismatch);
        }
        let body = wrapped.kms_ciphertext();
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&body[..12]);
        let sealed = Sealed {
            nonce,
            ct: body[12..].to_vec(),
        };
        let aad = header::aad(&wrapped.header(), binding);
        // A wrong key, binding or tampered blob all fail authentication the same way.
        let opened = aead::open(&self.kek, &sealed, &aad)
            .map_err(|_| WrapError::Rejected { status: 400 })?;
        let bytes: [u8; 32] = opened
            .expose()
            .try_into()
            .map_err(|_| WrapError::BadResponse)?;
        let bytes = Zeroizing::new(bytes);
        debug_assert_eq!(HEADER_LEN + 12 + 32 + 16, crate::WRAPPED_DEK_LEN);
        Ok(SecretKey32::from_bytes(*bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::Purpose;

    fn binding(version: u32) -> Binding {
        Binding {
            org_id: [1; 16],
            secret_id: [2; 16],
            version,
            purpose: Purpose::DekWrap,
        }
    }

    fn wrapper(b: u8) -> LocalKeyWrapper {
        LocalKeyWrapper::new(
            SecretKey32::from_bytes([b; 32]),
            WrapKeyId::new("local", 1).unwrap(),
        )
    }

    #[tokio::test]
    async fn wraps_and_unwraps_under_the_same_binding_only() {
        let w = wrapper(7);
        let dek = DataKey::from_parts(crate::KeyId([9; 16]), SecretKey32::from_bytes([3; 32]));
        let wrapped = w.wrap(&dek, &binding(1)).await.unwrap();
        assert_eq!(wrapped.as_bytes().len(), crate::WRAPPED_DEK_LEN);
        assert_eq!(wrapped.key_id().to_string(), "local:v1");
        let back = w.unwrap(&wrapped, &binding(1)).await.unwrap();
        assert_eq!(back.expose(), dek.expose());

        // Moved to another version, opened with another key, or tampered: refused.
        assert!(w.unwrap(&wrapped, &binding(2)).await.is_err());
        assert!(wrapper(8).unwrap(&wrapped, &binding(1)).await.is_err());
        let mut bytes = wrapped.into_bytes();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        let tampered = WrappedDek::from_bytes(bytes).unwrap();
        assert!(w.unwrap(&tampered, &binding(1)).await.is_err());
    }

    #[tokio::test]
    async fn refuses_another_kms_key_and_another_purpose() {
        let other = LocalKeyWrapper::new(
            SecretKey32::from_bytes([7; 32]),
            WrapKeyId::new("gateway", 1).unwrap(),
        );
        let dek = DataKey::from_parts(crate::KeyId([9; 16]), SecretKey32::from_bytes([3; 32]));
        let wrapped = other.wrap(&dek, &binding(1)).await.unwrap();
        assert_eq!(
            wrapper(7).unwrap(&wrapped, &binding(1)).await.err(),
            Some(WrapError::KeyMismatch)
        );
        let mut b = binding(1);
        b.purpose = Purpose::SecretPayload;
        assert_eq!(
            wrapper(7).wrap(&dek, &b).await.err(),
            Some(WrapError::Purpose)
        );
    }

    #[test]
    fn reads_a_base64_key_and_refuses_anything_else() {
        let ok =
            LocalKeyWrapper::from_base64("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=").unwrap();
        assert_eq!(ok.key_id().to_string(), "local:v1");
        assert!(LocalKeyWrapper::from_base64("AAEC").is_err());
        assert!(LocalKeyWrapper::from_base64("not base64!").is_err());
    }
}
