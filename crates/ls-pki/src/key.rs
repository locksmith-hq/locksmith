//! Signing keys of a certificate authority.
//!
//! A key is stored as its seed ([`KeySeed`]): the 32-byte FIPS 204 key generation seed for
//! ML-DSA, the 32-byte scalar for ECDSA P-256, and both (ML-DSA seed first) for the composite.
//! Locksmith never stores a seed in the clear: the core wraps it with the KMS the moment it is
//! made, and only the gateway unwraps it, to sign.
//!
//! Every signature is checked before it is returned, by a second implementation:
//!
//! | Algorithm  | Signs with            | Checked with          |
//! |------------|-----------------------|-----------------------|
//! | ML-DSA     | AWS-LC                | RustCrypto `ml-dsa`   |
//! | ECDSA P-256| RustCrypto `p256`     | AWS-LC                |
//! | composite  | RustCrypto (both halves; AWS-LC has no ML-DSA context string) | RustCrypto ML-DSA, AWS-LC ECDSA |
//!
//! A composite signature holds while either of its halves does, which is why RustCrypto's
//! `ml-dsa` (not audited) is used on its own only inside one.
//!
//! No type here implements `Debug`, `Display` or `Clone`; seeds and keys are zeroized on drop.

use aws_lc_rs::signature::{
    self as lc, KeyPair as _, PqdsaKeyPair, PqdsaSigningAlgorithm, UnparsedPublicKey,
};
use der::Encode as _;
use der::asn1::BitString;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams};
use p256::ecdsa::signature::Signer as _;
use sha2::{Digest, Sha512};
use spki::SubjectPublicKeyInfoOwned;
use zeroize::Zeroizing;

use crate::Error;
use crate::alg::Algorithm;

/// Composite signatures' fixed prefix (`CompositeAlgorithmSignatures2025`).
pub const COMPOSITE_PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
/// The label (and ML-DSA context) of `id-MLDSA65-ECDSA-P256-SHA512`.
pub const COMPOSITE_LABEL_MLDSA65_P256: &[u8] = b"COMPSIG-MLDSA65-ECDSA-P256-SHA512";

/// The private key material Locksmith keeps (wrapped). No `Debug`, `Display` or `Clone`.
pub struct KeySeed {
    algorithm: Algorithm,
    bytes: Zeroizing<Vec<u8>>,
}

/// The `version` of the KMS binding a CA's master seed is wrapped under:
/// `(org, ca id, CA_KEY_BINDING_VERSION, dek-wrap)`. Secret versions start at 1 and environment
/// seal keys use 0, so no other key Locksmith wraps shares this binding.
pub const CA_KEY_BINDING_VERSION: u32 = u32::MAX;

/// The label an ECDSA scalar is derived under from a CA's master seed.
const EC_FROM_MASTER: &[u8] = b"locksmith/pki/v1/ecdsa-p256-scalar";

/// Derive a valid P-256 scalar from a master seed: SHA-512(label || counter || master), first
/// 32 bytes, the first counter that gives a valid scalar.
fn ec_scalar_from_master(master: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, Error> {
    for counter in 0u8..16 {
        let mut h = Sha512::new();
        h.update(EC_FROM_MASTER);
        h.update([counter]);
        h.update(master);
        let mut digest = Zeroizing::new([0u8; 64]);
        h.finalize_into((&mut *digest).into());
        let mut s = Zeroizing::new([0u8; 32]);
        s.copy_from_slice(&digest[..32]);
        if p256::ecdsa::SigningKey::from_slice(s.as_ref()).is_ok() {
            return Ok(s);
        }
    }
    Err(Error::BadKey)
}

impl KeySeed {
    /// From stored bytes (for instance just unwrapped by the KMS). Refuses a wrong length.
    pub fn from_bytes(algorithm: Algorithm, bytes: Zeroizing<Vec<u8>>) -> Result<Self, Error> {
        if bytes.len() != algorithm.seed_len() {
            return Err(Error::BadKey);
        }
        Ok(Self { algorithm, bytes })
    }

    /// The seed for `algorithm` derived from a 32-byte master seed, the one secret a
    /// certificate authority keeps (the KMS wraps 32-byte keys). ML-DSA uses the master seed as
    /// its FIPS 204 seed; ECDSA derives its scalar from it ([`EC_FROM_MASTER`]); the composite
    /// does both.
    pub fn from_master(algorithm: Algorithm, master: &[u8; 32]) -> Result<Self, Error> {
        let bytes = match algorithm {
            Algorithm::EcdsaP256 => Zeroizing::new(ec_scalar_from_master(master)?.to_vec()),
            Algorithm::MlDsa65EcdsaP256 => {
                let ec = ec_scalar_from_master(master)?;
                let mut v = Zeroizing::new(Vec::with_capacity(64));
                v.extend_from_slice(master);
                v.extend_from_slice(ec.as_ref());
                v
            }
            _ => Zeroizing::new(master.to_vec()),
        };
        KeySeed::from_bytes(algorithm, bytes)
    }

    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// The bytes to wrap. Never log, print or serialize them.
    pub fn expose(&self) -> &[u8] {
        &self.bytes
    }
}

/// DER length octets.
fn der_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len < 0x100 {
        out.extend_from_slice(&[0x81, len as u8]);
    } else {
        out.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]);
    }
}

/// A DER TLV, built in zeroizing memory (it may hold key bytes).
fn tlv(tag: u8, parts: &[&[u8]]) -> Zeroizing<Vec<u8>> {
    let len: usize = parts.iter().map(|p| p.len()).sum();
    let mut out = Zeroizing::new(Vec::with_capacity(len + 4));
    out.push(tag);
    der_len(&mut out, len);
    for p in parts {
        out.extend_from_slice(p);
    }
    out
}

/// `ECPrivateKey` (RFC 5915) for a P-256 scalar, with or without the curve and the public key.
fn ec_private_key(scalar: &[u8], with_curve: bool, public: Option<&[u8]>) -> Zeroizing<Vec<u8>> {
    let version = [0x02, 0x01, 0x01];
    let key = tlv(0x04, &[scalar]);
    let curve_oid = tlv(0x06, &[crate::alg::SECP256R1.as_bytes()]);
    let curve = tlv(0xa0, &[&curve_oid]);
    let pub_bits = public.map(|p| tlv(0x03, &[&[0u8], p]));
    let pub_field = pub_bits.as_ref().map(|b| tlv(0xa1, &[b]));
    let mut parts: Vec<&[u8]> = vec![&version, &key];
    if with_curve {
        parts.push(&curve);
    }
    if let Some(p) = &pub_field {
        parts.push(p);
    }
    tlv(0x30, &parts)
}

impl KeySeed {
    /// The key as PKCS #8 DER (RFC 5958): ML-DSA in the seed-only form of RFC 9881, ECDSA as an
    /// RFC 5915 key with its public key, the composite as the ML-DSA seed followed by the ECDSA
    /// key (LAMPS composite signatures). The result is secret: write it to a file only the key's
    /// owner can read.
    pub fn to_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let alg = self
            .algorithm
            .key_algorithm_identifier()
            .to_der()
            .map_err(Error::from)?;
        let version = [0x02, 0x01, 0x00];
        let private: Zeroizing<Vec<u8>> = match self.algorithm {
            Algorithm::MlDsa44 | Algorithm::MlDsa65 | Algorithm::MlDsa87 => {
                tlv(0x80, &[self.expose()])
            }
            Algorithm::EcdsaP256 => {
                let key = SigningKey::from_seed(self)?;
                ec_private_key(self.expose(), false, Some(key.public_key()))
            }
            Algorithm::MlDsa65EcdsaP256 => {
                let (ml, ec) = self.expose().split_at(32);
                let ec = ec_private_key(ec, true, None);
                let mut v = Zeroizing::new(Vec::with_capacity(32 + ec.len()));
                v.extend_from_slice(ml);
                v.extend_from_slice(&ec);
                v
            }
        };
        let octets = tlv(0x04, &[&private]);
        Ok(tlv(0x30, &[&version, &alg, &octets]))
    }

    /// The key as a PEM `PRIVATE KEY` block. Secret, as for [`KeySeed::to_pkcs8_der`].
    pub fn to_pkcs8_pem(&self) -> Result<Zeroizing<String>, Error> {
        Ok(Zeroizing::new(crate::pem::encode(
            "PRIVATE KEY",
            &self.to_pkcs8_der()?,
        )))
    }
}

/// Fresh random bytes from the OS.
pub(crate) fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>, Error> {
    let mut b = Zeroizing::new([0u8; N]);
    getrandom::getrandom(b.as_mut()).map_err(|_| Error::Rng)?;
    Ok(b)
}

fn lc_signing(alg: Algorithm) -> &'static PqdsaSigningAlgorithm {
    match alg {
        Algorithm::MlDsa44 => &lc::ML_DSA_44_SIGNING,
        Algorithm::MlDsa87 => &lc::ML_DSA_87_SIGNING,
        _ => &lc::ML_DSA_65_SIGNING,
    }
}

/// A random P-256 scalar that is a valid key (retries the 2^-32 chance of an invalid one).
fn new_p256_scalar() -> Result<Zeroizing<[u8; 32]>, Error> {
    for _ in 0..8 {
        let s = random::<32>()?;
        if p256::ecdsa::SigningKey::from_slice(s.as_ref()).is_ok() {
            return Ok(s);
        }
    }
    Err(Error::Rng)
}

enum Inner {
    MlDsa(Box<PqdsaKeyPair>),
    Ecdsa(Box<p256::ecdsa::SigningKey>),
    Composite {
        ml: Box<ml_dsa::SigningKey<MlDsa65>>,
        ec: Box<p256::ecdsa::SigningKey>,
    },
}

/// A certificate authority's signing key. No `Debug`, `Display` or `Clone`.
pub struct SigningKey {
    algorithm: Algorithm,
    inner: Inner,
    public: Vec<u8>,
}

impl SigningKey {
    /// A new random key and the seed to keep (wrapped) for it.
    pub fn generate(algorithm: Algorithm) -> Result<(SigningKey, KeySeed), Error> {
        let bytes: Zeroizing<Vec<u8>> = match algorithm {
            Algorithm::MlDsa65EcdsaP256 => {
                let ml = random::<32>()?;
                let ec = new_p256_scalar()?;
                let mut v = Zeroizing::new(Vec::with_capacity(64));
                v.extend_from_slice(ml.as_ref());
                v.extend_from_slice(ec.as_ref());
                v
            }
            Algorithm::EcdsaP256 => Zeroizing::new(new_p256_scalar()?.to_vec()),
            _ => Zeroizing::new(random::<32>()?.to_vec()),
        };
        let seed = KeySeed::from_bytes(algorithm, bytes)?;
        let key = SigningKey::from_seed(&seed)?;
        Ok((key, seed))
    }

    /// The key a stored seed stands for.
    pub fn from_seed(seed: &KeySeed) -> Result<SigningKey, Error> {
        let algorithm = seed.algorithm;
        let bytes = seed.expose();
        let (inner, public) = match algorithm {
            Algorithm::MlDsa44 | Algorithm::MlDsa65 | Algorithm::MlDsa87 => {
                let kp = PqdsaKeyPair::from_seed(lc_signing(algorithm), bytes)
                    .map_err(|_| Error::BadKey)?;
                let public = kp.public_key().as_ref().to_vec();
                // The other implementation must derive the same public key from the seed.
                if rustcrypto_ml_dsa_public(algorithm, bytes)? != public {
                    return Err(Error::CrossCheck);
                }
                (Inner::MlDsa(Box::new(kp)), public)
            }
            Algorithm::EcdsaP256 => {
                let ec = p256::ecdsa::SigningKey::from_slice(bytes).map_err(|_| Error::BadKey)?;
                let public = ec.verifying_key().to_sec1_point(false).as_bytes().to_vec();
                (Inner::Ecdsa(Box::new(ec)), public)
            }
            Algorithm::MlDsa65EcdsaP256 => {
                let (ml_seed, ec_scalar) = bytes.split_at(32);
                let ml_seed: Zeroizing<[u8; 32]> =
                    Zeroizing::new(ml_seed.try_into().map_err(|_| Error::BadKey)?);
                let ml = ml_dsa::SigningKey::<MlDsa65>::from_seed(&(*ml_seed).into());
                let ec =
                    p256::ecdsa::SigningKey::from_slice(ec_scalar).map_err(|_| Error::BadKey)?;
                let mut public = ml.expanded_key().verifying_key().encode().to_vec();
                public.extend_from_slice(ec.verifying_key().to_sec1_point(false).as_bytes());
                (
                    Inner::Composite {
                        ml: Box::new(ml),
                        ec: Box::new(ec),
                    },
                    public,
                )
            }
        };
        Ok(SigningKey {
            algorithm,
            inner,
            public,
        })
    }

    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// The raw public key (the BIT STRING of the `SubjectPublicKeyInfo`).
    pub fn public_key(&self) -> &[u8] {
        &self.public
    }

    /// The `SubjectPublicKeyInfo` of this key.
    pub fn spki(&self) -> Result<SubjectPublicKeyInfoOwned, Error> {
        spki_for(self.algorithm, &self.public)
    }

    /// Sign `message`, then check the signature with the other implementation. A signature that
    /// does not check is never returned.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let signature = match &self.inner {
            Inner::MlDsa(kp) => {
                let mut sig = vec![0u8; kp.algorithm().signature_len()];
                let n = kp.sign(message, &mut sig).map_err(|_| Error::Sign)?;
                sig.truncate(n);
                if !rustcrypto_ml_dsa_verify(self.algorithm, &self.public, message, &sig) {
                    return Err(Error::CrossCheck);
                }
                sig
            }
            Inner::Ecdsa(ec) => {
                let sig: p256::ecdsa::Signature = ec.try_sign(message).map_err(|_| Error::Sign)?;
                let der = sig.to_der().as_bytes().to_vec();
                if UnparsedPublicKey::new(&lc::ECDSA_P256_SHA256_ASN1, &self.public)
                    .verify(message, &der)
                    .is_err()
                {
                    return Err(Error::CrossCheck);
                }
                der
            }
            Inner::Composite { ml, ec } => {
                let m = composite_representative(message);
                let ml_sig = ml
                    .expanded_key()
                    .sign_deterministic(&m, COMPOSITE_LABEL_MLDSA65_P256)
                    .map_err(|_| Error::Sign)?
                    .encode()
                    .to_vec();
                let ec_sig: p256::ecdsa::Signature = ec.try_sign(&m).map_err(|_| Error::Sign)?;
                let mut sig = ml_sig;
                sig.extend_from_slice(ec_sig.to_der().as_bytes());
                sig
            }
        };
        // Whatever signed, the general verifier must accept it too.
        if !crate::verify::verify(self.algorithm, &self.public, message, &signature) {
            return Err(Error::CrossCheck);
        }
        Ok(signature)
    }
}

/// `M' = Prefix || Label || len(ctx) || ctx || SHA-512(M)` with an empty `ctx` (X.509 uses none).
pub(crate) fn composite_representative(message: &[u8]) -> Vec<u8> {
    let mut m =
        Vec::with_capacity(COMPOSITE_PREFIX.len() + COMPOSITE_LABEL_MLDSA65_P256.len() + 1 + 64);
    m.extend_from_slice(COMPOSITE_PREFIX);
    m.extend_from_slice(COMPOSITE_LABEL_MLDSA65_P256);
    m.push(0);
    m.extend_from_slice(&Sha512::digest(message));
    m
}

/// The `SubjectPublicKeyInfo` for a raw public key of `algorithm`.
pub fn spki_for(algorithm: Algorithm, public: &[u8]) -> Result<SubjectPublicKeyInfoOwned, Error> {
    if public.len() != algorithm.public_key_len() {
        return Err(Error::BadKey);
    }
    Ok(SubjectPublicKeyInfoOwned {
        algorithm: algorithm.key_algorithm_identifier(),
        subject_public_key: BitString::from_bytes(public).map_err(|_| Error::BadKey)?,
    })
}

fn rustcrypto_public<P: MlDsaParams>(seed: &[u8]) -> Result<Vec<u8>, Error> {
    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(seed.try_into().map_err(|_| Error::BadKey)?);
    let key = ml_dsa::SigningKey::<P>::from_seed(&(*seed).into());
    Ok(key.expanded_key().verifying_key().encode().to_vec())
}

fn rustcrypto_ml_dsa_public(alg: Algorithm, seed: &[u8]) -> Result<Vec<u8>, Error> {
    match alg {
        Algorithm::MlDsa44 => rustcrypto_public::<MlDsa44>(seed),
        Algorithm::MlDsa65 => rustcrypto_public::<MlDsa65>(seed),
        Algorithm::MlDsa87 => rustcrypto_public::<MlDsa87>(seed),
        _ => Err(Error::BadKey),
    }
}

fn rustcrypto_verify<P: MlDsaParams>(
    public: &[u8],
    message: &[u8],
    sig: &[u8],
    ctx: &[u8],
) -> bool {
    let Ok(enc) = EncodedVerifyingKey::<P>::try_from(public) else {
        return false;
    };
    let vk = ml_dsa::VerifyingKey::<P>::decode(&enc);
    let Ok(enc) = EncodedSignature::<P>::try_from(sig) else {
        return false;
    };
    ml_dsa::Signature::<P>::decode(&enc)
        .map(|s| vk.verify_with_context(message, ctx, &s))
        .unwrap_or(false)
}

/// RustCrypto's ML-DSA verification of a pure ML-DSA signature (empty context).
pub(crate) fn rustcrypto_ml_dsa_verify(
    alg: Algorithm,
    public: &[u8],
    message: &[u8],
    sig: &[u8],
) -> bool {
    match alg {
        Algorithm::MlDsa44 => rustcrypto_verify::<MlDsa44>(public, message, sig, &[]),
        Algorithm::MlDsa65 => rustcrypto_verify::<MlDsa65>(public, message, sig, &[]),
        Algorithm::MlDsa87 => rustcrypto_verify::<MlDsa87>(public, message, sig, &[]),
        _ => false,
    }
}

/// RustCrypto's ML-DSA-65 verification with a context string (the composite's ML-DSA half).
pub(crate) fn rustcrypto_ml_dsa65_verify_ctx(
    public: &[u8],
    message: &[u8],
    sig: &[u8],
    ctx: &[u8],
) -> bool {
    rustcrypto_verify::<MlDsa65>(public, message, sig, ctx)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_algorithm_signs_and_round_trips_its_seed() {
        for alg in Algorithm::ALL {
            let (key, seed) = SigningKey::generate(alg).unwrap();
            assert_eq!(seed.expose().len(), alg.seed_len());
            assert_eq!(key.public_key().len(), alg.public_key_len());
            let again = SigningKey::from_seed(&seed).unwrap();
            assert_eq!(again.public_key(), key.public_key(), "{alg}");
            let sig = key.sign(b"hello").unwrap();
            assert!(crate::verify::verify(alg, key.public_key(), b"hello", &sig));
            assert!(!crate::verify::verify(
                alg,
                key.public_key(),
                b"hellO",
                &sig
            ));
            // A signature from the restored key verifies under the original public key.
            let sig2 = again.sign(b"hello").unwrap();
            assert!(crate::verify::verify(
                alg,
                key.public_key(),
                b"hello",
                &sig2
            ));
        }
    }

    #[test]
    fn master_seed_derivation_is_stable_and_distinct() {
        let master = [9u8; 32];
        let mut publics = Vec::new();
        for alg in Algorithm::ALL {
            let a = SigningKey::from_seed(&KeySeed::from_master(alg, &master).unwrap()).unwrap();
            let b = SigningKey::from_seed(&KeySeed::from_master(alg, &master).unwrap()).unwrap();
            assert_eq!(a.public_key(), b.public_key(), "{alg}");
            publics.push(a.public_key().to_vec());
        }
        // The composite's halves are the ML-DSA-65 key and the ECDSA key of the same master.
        let composite = &publics[3];
        assert_eq!(&composite[..1952], publics[1].as_slice());
        assert_eq!(&composite[1952..], publics[4].as_slice());
        let other = KeySeed::from_master(Algorithm::EcdsaP256, &[8u8; 32]).unwrap();
        assert_ne!(
            SigningKey::from_seed(&other).unwrap().public_key(),
            publics[4].as_slice()
        );
    }

    #[test]
    fn wrong_seed_length_is_refused() {
        for alg in Algorithm::ALL {
            let short = Zeroizing::new(vec![7u8; alg.seed_len() - 1]);
            assert!(KeySeed::from_bytes(alg, short).is_err());
        }
    }

    #[test]
    fn both_ml_dsa_implementations_derive_the_same_key() {
        for alg in [Algorithm::MlDsa44, Algorithm::MlDsa65, Algorithm::MlDsa87] {
            let seed = [42u8; 32];
            let kp = PqdsaKeyPair::from_seed(lc_signing(alg), &seed).unwrap();
            assert_eq!(
                rustcrypto_ml_dsa_public(alg, &seed).unwrap(),
                kp.public_key().as_ref()
            );
        }
    }

    #[test]
    fn invalid_p256_scalar_is_refused() {
        let zero = Zeroizing::new(vec![0u8; 32]);
        let seed = KeySeed::from_bytes(Algorithm::EcdsaP256, zero).unwrap();
        assert!(SigningKey::from_seed(&seed).is_err());
    }
}
