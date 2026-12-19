//! libsodium's sealed box (`crypto_box_seal`), as GitHub takes secret values: an ephemeral X25519 key, the nonce
//! BLAKE2b-192(ephemeral public key || recipient public key), and XSalsa20-Poly1305 under HSalsa20 of the shared
//! secret. The output is the ephemeral public key, then the tag, then the ciphertext.
//!
//! Written here on `x25519-dalek` 3 (`curve25519-dalek` 5.1) because `crypto_box` 0.9 pins `curve25519-dalek` 4,
//! which RUSTSEC-2026-0620 flags.

use blake2::Blake2b;
use blake2::digest::Digest as _;
use blake2::digest::consts::{U10, U24};
use crypto_secretbox::aead::{Aead as _, KeyInit as _};
use crypto_secretbox::{Nonce, XSalsa20Poly1305};
use rand_core::RngCore as _;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::error::ProviderError;

/// The size of a public key, and of the ephemeral key at the front of a sealed box.
pub const KEY_SIZE: usize = 32;
/// What a sealed box adds to its value: the ephemeral public key and the Poly1305 tag.
pub const OVERHEAD: usize = KEY_SIZE + 16;

/// Seals `value` to `recipient` with a fresh ephemeral key.
pub fn seal(recipient: &[u8; KEY_SIZE], value: &[u8]) -> Result<Vec<u8>, ProviderError> {
    let mut ephemeral = Zeroizing::new([0u8; KEY_SIZE]);
    rand_core::OsRng
        .try_fill_bytes(ephemeral.as_mut())
        .map_err(|_| ProviderError::Transient)?;
    seal_with(recipient, &ephemeral, value)
}

/// Seals `value` to `recipient` with the given ephemeral secret (known-answer tests only use a fixed one).
pub fn seal_with(
    recipient: &[u8; KEY_SIZE],
    ephemeral: &[u8; KEY_SIZE],
    value: &[u8],
) -> Result<Vec<u8>, ProviderError> {
    let esk = StaticSecret::from(*ephemeral);
    let epk = PublicKey::from(&esk);
    let cipher = cipher(&esk, &PublicKey::from(*recipient))?;
    let sealed = cipher
        .encrypt(&nonce(&epk, recipient), value)
        .map_err(|_| ProviderError::Invalid)?;
    let mut out = Vec::with_capacity(KEY_SIZE + sealed.len());
    out.extend_from_slice(epk.as_bytes());
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// Opens a sealed box with the recipient's secret key (the tests' stand-in for GitHub).
pub fn open(secret: &[u8; KEY_SIZE], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
    if sealed.len() < OVERHEAD {
        return Err(ProviderError::Invalid);
    }
    let (epk, body) = sealed.split_at(KEY_SIZE);
    let epk: [u8; KEY_SIZE] = epk.try_into().map_err(|_| ProviderError::Invalid)?;
    let sk = StaticSecret::from(*secret);
    let me = PublicKey::from(&sk);
    let cipher = cipher(&sk, &PublicKey::from(epk))?;
    cipher
        .decrypt(&nonce(&PublicKey::from(epk), me.as_bytes()), body)
        .map(Zeroizing::new)
        .map_err(|_| ProviderError::Invalid)
}

/// The public key of a secret key.
pub fn public_key(secret: &[u8; KEY_SIZE]) -> [u8; KEY_SIZE] {
    PublicKey::from(&StaticSecret::from(*secret)).to_bytes()
}

fn cipher(mine: &StaticSecret, theirs: &PublicKey) -> Result<XSalsa20Poly1305, ProviderError> {
    let shared = mine.diffie_hellman(theirs);
    // A low-order public key gives an all-zero secret: refuse it, as libsodium does.
    if !shared.was_contributory() {
        return Err(ProviderError::Invalid);
    }
    let key = Zeroizing::new(salsa20::hsalsa::<U10>(
        shared.as_bytes().into(),
        &[0u8; 16].into(),
    ));
    Ok(XSalsa20Poly1305::new(&key))
}

fn nonce(epk: &PublicKey, recipient: &[u8; KEY_SIZE]) -> Nonce {
    let mut h = Blake2b::<U24>::new();
    h.update(epk.as_bytes());
    h.update(recipient);
    h.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opens_what_it_seals_and_refuses_a_changed_box() {
        let secret = [7u8; KEY_SIZE];
        let sealed = seal(&public_key(&secret), b"value").unwrap();
        assert_eq!(sealed.len(), OVERHEAD + 5);
        assert_eq!(open(&secret, &sealed).unwrap().as_slice(), b"value");
        let mut bad = sealed.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(open(&secret, &bad).is_err());
        assert!(open(&[8u8; KEY_SIZE], &sealed).is_err());
        assert!(
            seal(&[0u8; KEY_SIZE], b"v").is_err(),
            "a low-order key is refused"
        );
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Made by libsodium 1.0 (`crypto_box_seal`, through PyNaCl's `SealedBox`) to the public key of the secret key
    /// of 32 sevens.
    #[test]
    fn opens_a_box_libsodium_sealed() {
        let secret = [7u8; KEY_SIZE];
        assert_eq!(
            public_key(&secret).to_vec(),
            hex("13be4feaeaf204c7fd3358fc9c00721881d174278128227ec674f37f7fe97b6d")
        );
        let sealed = hex(
            "69acb0683cb11f550ca5a8446618a0ae1197e83a81dddcee964f30999107da1d12e48741cb1facbfb41d5b572d3e9d88\
             d3337bcddfac6ff03bba6f8f16",
        );
        assert_eq!(open(&secret, &sealed).unwrap().as_slice(), b"libsodium-kat");
    }

    /// The same box libsodium opens (checked with PyNaCl's `SealedBox(sk).decrypt`).
    #[test]
    fn seals_as_libsodium_does() {
        let recipient = public_key(&[7u8; KEY_SIZE]);
        let sealed = seal_with(&recipient, &[9u8; KEY_SIZE], b"locksmith-kat").unwrap();
        assert_eq!(sealed, hex(SEALED_WITH_NINES));
    }

    const SEALED_WITH_NINES: &str = "57db4b359f23ae5e146e4e2512056704722506348c150c14753d0c933d04d421a24784981dc91e8f\
                                     0666ba433111a0f54ffe905086f257e47087a83e06";
}
