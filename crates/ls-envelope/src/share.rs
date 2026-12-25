//! Share links: one secret value handed to someone through a link (secret sharing).
//!
//! The link carries a 32-byte **link key** after `#`, so it never reaches a server. The link key
//! is the seed of an X-Wing (hybrid post-quantum) private key ([`SealPrivateKey::from_secret`]); the server only ever holds its
//! public half, the value's ciphertext and the value's data key sealed with HPKE to that public
//! half. Whoever opens the link opens the data key with the link key, then the value.
//!
//! - A pasted value: the browser seals it under a fresh data key ([`seal_share`]) and seals that
//!   key to the link key. Its binding is `(org, share id, version 1)`.
//! - A saved secret (owner decision, 2026-12-06): the stored ciphertext is shared as it is, and
//!   only the gateway, which already opens values for agents, opens the version's data key and
//!   seals it again to the link key ([`rewrap_for_link`]). Its binding stays the version's own
//!   `(org, secret id, version)`.
//!
//! [`open_share`] opens either one. Nothing here logs; errors never carry key or value bytes.

use crate::header::{Binding, KeyId, Purpose};
use crate::{
    DataKey, EnvelopeError, Header, SealKeyKind, SealPrivateKey, SealPublicKey, SecretBytes,
    SecretKey32, open_dek_hpke, open_version, seal_dek_hpke, seal_version,
};

/// Where a shared value's envelope is bound: the org, the id in the binding (a pasted value's
/// share id, or a saved secret's id) and the version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShareBinding {
    pub org_id: [u8; 16],
    pub bind_id: [u8; 16],
    pub version: u32,
}

impl ShareBinding {
    fn binding(&self, purpose: Purpose) -> Binding {
        Binding {
            org_id: self.org_id,
            secret_id: self.bind_id,
            version: self.version,
            purpose,
        }
    }
}

/// The key id put in the header of a data key sealed to a link: the bind id. Only a label; HPKE
/// authenticates it with the rest of the header.
fn link_key_id(b: &ShareBinding) -> KeyId {
    KeyId(b.bind_id)
}

/// The two blobs a share stores. Neither is secret.
pub struct SealedShare {
    pub ciphertext: Vec<u8>,
    pub wrapped_dek: Vec<u8>,
}

/// A link key's public half, from the link key's 32 bytes.
pub fn link_public_key(link_key: SecretKey32) -> SealPublicKey {
    SealPrivateKey::from_secret(SealKeyKind::XWing, link_key).public_key()
}

/// Seal a pasted `value` for a share bound to `binding` (version 1), with its data key sealed
/// to `link_public`. The data key is zeroized before this returns.
pub fn seal_share(
    binding: &ShareBinding,
    link_public: &SealPublicKey,
    value: &SecretBytes,
) -> Result<SealedShare, EnvelopeError> {
    let sealed = seal_version(&binding.binding(Purpose::SecretPayload), value)?;
    let wrapped_dek = seal_dek_hpke(
        sealed.dek(),
        link_public,
        link_key_id(binding),
        &binding.binding(Purpose::DekWrap),
    )?;
    let (ciphertext, dek) = sealed.into_parts();
    drop(dek);
    Ok(SealedShare {
        ciphertext,
        wrapped_dek,
    })
}

/// The gateway's step for a saved secret: seal the version's opened data key `dek` to the
/// link's public key, bound to the version. `ciphertext` is the version's stored blob; its
/// header names the data key, which is checked against `dek` first.
pub fn rewrap_for_link(
    binding: &ShareBinding,
    ciphertext: &[u8],
    dek: SecretKey32,
    link_public: &SealPublicKey,
) -> Result<Vec<u8>, EnvelopeError> {
    let header = Header::parse(ciphertext)?;
    let dek = DataKey::from_parts(header.key_id, dek);
    seal_dek_hpke(
        &dek,
        link_public,
        link_key_id(binding),
        &binding.binding(Purpose::DekWrap),
    )
}

/// Open a share with the link key: the data key first, then the value.
pub fn open_share(
    link_key: SecretKey32,
    binding: &ShareBinding,
    ciphertext: &[u8],
    wrapped_dek: &[u8],
) -> Result<SecretBytes, EnvelopeError> {
    let private = SealPrivateKey::from_secret(SealKeyKind::XWing, link_key);
    open_with(&private, binding, ciphertext, wrapped_dek)
}

/// [`open_share`] with the private key itself.
pub(crate) fn open_with(
    private: &SealPrivateKey,
    binding: &ShareBinding,
    ciphertext: &[u8],
    wrapped_dek: &[u8],
) -> Result<SecretBytes, EnvelopeError> {
    let key = open_dek_hpke(private, &binding.binding(Purpose::DekWrap), wrapped_dek)?;
    let header = Header::parse(ciphertext)?;
    let dek = DataKey::from_parts(header.key_id, key);
    open_version(&dek, &binding.binding(Purpose::SecretPayload), ciphertext)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding() -> ShareBinding {
        ShareBinding {
            org_id: [1; 16],
            bind_id: [2; 16],
            version: 1,
        }
    }

    fn link() -> [u8; 32] {
        [42; 32]
    }

    #[test]
    fn a_pasted_value_opens_with_the_link_key_only() {
        let b = binding();
        let public = link_public_key(SecretKey32::from_bytes(link()));
        let s = seal_share(&b, &public, &SecretBytes::new(b"canary-value".to_vec())).unwrap();
        assert!(!s.ciphertext.windows(12).any(|x| x == b"canary-value"));
        let v = open_share(
            SecretKey32::from_bytes(link()),
            &b,
            &s.ciphertext,
            &s.wrapped_dek,
        )
        .unwrap();
        assert_eq!(v.expose(), b"canary-value");
        // Another link key opens nothing.
        assert!(
            open_share(
                SecretKey32::from_bytes([7; 32]),
                &b,
                &s.ciphertext,
                &s.wrapped_dek
            )
            .is_err()
        );
        // Nor does the same key for another org, share or version.
        for other in [
            ShareBinding {
                org_id: [9; 16],
                ..b
            },
            ShareBinding {
                bind_id: [9; 16],
                ..b
            },
            ShareBinding { version: 2, ..b },
        ] {
            assert!(
                open_share(
                    SecretKey32::from_bytes(link()),
                    &other,
                    &s.ciphertext,
                    &s.wrapped_dek
                )
                .is_err()
            );
        }
    }

    #[test]
    fn a_saved_version_rewrapped_by_the_gateway_opens_with_the_link_key() {
        // A saved version, as the console seals one: its own binding and a fresh data key.
        let b = ShareBinding {
            org_id: [3; 16],
            bind_id: [4; 16],
            version: 5,
        };
        let sealed = seal_version(
            &b.binding(Purpose::SecretPayload),
            &SecretBytes::new(b"saved-value".to_vec()),
        )
        .unwrap();
        let (ciphertext, dek) = sealed.into_parts();
        // What the gateway holds after it opened the data key.
        let opened = SecretKey32::from_bytes(*dek.expose());
        let public = link_public_key(SecretKey32::from_bytes(link()));
        let wrapped = rewrap_for_link(&b, &ciphertext, opened, &public).unwrap();
        let v = open_share(SecretKey32::from_bytes(link()), &b, &ciphertext, &wrapped).unwrap();
        assert_eq!(v.expose(), b"saved-value");
    }

    #[test]
    fn rewrap_refuses_a_blob_that_is_not_a_version() {
        let public = link_public_key(SecretKey32::from_bytes(link()));
        assert!(
            rewrap_for_link(
                &binding(),
                b"nope",
                SecretKey32::from_bytes([1; 32]),
                &public
            )
            .is_err()
        );
    }
}
