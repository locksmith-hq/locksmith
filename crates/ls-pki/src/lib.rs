//! Private certificate authorities for Locksmith: post-quantum X.509.
//!
//! This crate builds and checks the objects a certificate authority deals in: certificates
//! (RFC 5280), certificate signing requests (PKCS #10, RFC 2986) and certificate revocation lists.
//! It signs with ML-DSA (FIPS 204, RFC 9881) by default, with composite ML-DSA-65 + ECDSA P-256
//! for a migration that wants a classical signature beside the post-quantum one, and with
//! ECDSA P-256 for clients that cannot read post-quantum signatures yet.
//!
//! It holds no state and does no I/O. Where the keys live (wrapped by the KMS, unwrapped only by
//! the gateway) is the services' business; this crate takes a [`Signer`] and signs with it.

pub mod alg;
pub mod cert;
pub mod crl;
pub mod csr;
pub mod error;
pub mod key;
pub mod name;
pub mod pem;
pub mod verify;
pub mod wire;

pub use alg::Algorithm;
pub use error::Error;
pub use key::{CA_KEY_BINDING_VERSION, KeySeed, SigningKey};

/// Something that signs for a certificate authority: a [`SigningKey`] held in memory, or a key
/// held elsewhere (a KMS or an HSM) behind the same interface.
pub trait Signer {
    fn algorithm(&self) -> Algorithm;
    /// The raw public key.
    fn public_key(&self) -> &[u8];
    /// Sign `message`. The result must already be checked.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error>;
}

impl Signer for SigningKey {
    fn algorithm(&self) -> Algorithm {
        SigningKey::algorithm(self)
    }
    fn public_key(&self) -> &[u8] {
        SigningKey::public_key(self)
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        SigningKey::sign(self, message)
    }
}
