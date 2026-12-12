//! Signature verification for every algorithm Locksmith accepts.
//!
//! Pure ML-DSA and ECDSA are verified by AWS-LC. The composite verifies its ML-DSA half with
//! RustCrypto (AWS-LC takes no ML-DSA context string) and its ECDSA half with AWS-LC; both halves
//! must hold.

use aws_lc_rs::signature::{self as lc, UnparsedPublicKey, VerificationAlgorithm};

use crate::alg::Algorithm;
use crate::key::{COMPOSITE_LABEL_MLDSA65_P256, composite_representative};

/// ML-DSA-65's public key and signature sizes (FIPS 204).
const ML_DSA_65_PUBLIC: usize = 1952;
const ML_DSA_65_SIGNATURE: usize = 3309;

fn lc_alg(alg: Algorithm) -> &'static dyn VerificationAlgorithm {
    match alg {
        Algorithm::MlDsa44 => &lc::ML_DSA_44,
        Algorithm::MlDsa65 => &lc::ML_DSA_65,
        Algorithm::MlDsa87 => &lc::ML_DSA_87,
        _ => &lc::ECDSA_P256_SHA256_ASN1,
    }
}

/// Whether `signature` is `public`'s signature of `message` under `alg`.
pub fn verify(alg: Algorithm, public: &[u8], message: &[u8], signature: &[u8]) -> bool {
    if public.len() != alg.public_key_len() {
        return false;
    }
    match alg {
        Algorithm::MlDsa65EcdsaP256 => {
            if signature.len() <= ML_DSA_65_SIGNATURE {
                return false;
            }
            let (ml_pk, ec_pk) = public.split_at(ML_DSA_65_PUBLIC);
            let (ml_sig, ec_sig) = signature.split_at(ML_DSA_65_SIGNATURE);
            let m = composite_representative(message);
            crate::key::rustcrypto_ml_dsa65_verify_ctx(
                ml_pk,
                &m,
                ml_sig,
                COMPOSITE_LABEL_MLDSA65_P256,
            ) && UnparsedPublicKey::new(&lc::ECDSA_P256_SHA256_ASN1, ec_pk)
                .verify(&m, ec_sig)
                .is_ok()
        }
        _ => UnparsedPublicKey::new(lc_alg(alg), public)
            .verify(message, signature)
            .is_ok(),
    }
}

// ---------------------------------------------------------------------------------------------
// Keys in certificate requests. A requester may hold a key of a kind Locksmith does not sign
// with (an RSA key on an old web server, say); Locksmith checks the request's signature with it
// and certifies it, signing the certificate with the CA's own algorithm.

use const_oid::ObjectIdentifier;
use der::asn1::AnyRef;
use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};

use crate::Error;
use crate::alg::{EC_PUBLIC_KEY, SECP256R1};

pub const SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
pub const ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
pub const RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
pub const SHA256_WITH_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
pub const SHA384_WITH_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.12");
pub const SHA512_WITH_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.13");
pub const ECDSA_WITH_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");

/// The kind of a public key Locksmith will certify.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyType {
    /// A key Locksmith can also sign with.
    Locksmith(Algorithm),
    EcdsaP384,
    Ed25519,
    /// RSA, 2048 to 8192 bits.
    Rsa {
        bits: u32,
    },
}

impl KeyType {
    /// The stable name shown in the API (`ml-dsa-65`, `ecdsa-p384`, `ed25519`, `rsa-3072`).
    pub fn name(self) -> String {
        match self {
            KeyType::Locksmith(a) => a.key().to_owned(),
            KeyType::EcdsaP384 => "ecdsa-p384".into(),
            KeyType::Ed25519 => "ed25519".into(),
            KeyType::Rsa { bits } => format!("rsa-{bits}"),
        }
    }

    pub fn is_post_quantum(self) -> bool {
        matches!(self, KeyType::Locksmith(a) if a.is_post_quantum())
    }

    pub fn is_rsa(self) -> bool {
        matches!(self, KeyType::Rsa { .. })
    }

    /// What kind of key a `SubjectPublicKeyInfo` holds. Anything else is refused.
    pub fn of(spki: &SubjectPublicKeyInfoOwned) -> Result<KeyType, Error> {
        let raw = spki.subject_public_key.as_bytes().ok_or(Error::BadKey)?;
        let oid = spki.algorithm.oid;
        let params = spki.algorithm.parameters.as_ref();
        let key = if oid == EC_PUBLIC_KEY {
            let curve = params
                .and_then(|p| p.decode_as::<ObjectIdentifier>().ok())
                .ok_or(Error::BadKey)?;
            if curve == SECP256R1 {
                KeyType::Locksmith(Algorithm::EcdsaP256)
            } else if curve == SECP384R1 {
                KeyType::EcdsaP384
            } else {
                return Err(Error::UnsupportedAlgorithm);
            }
        } else if oid == ED25519 {
            if params.is_some() {
                return Err(Error::BadKey);
            }
            KeyType::Ed25519
        } else if oid == RSA_ENCRYPTION {
            KeyType::Rsa {
                bits: rsa_bits(raw)?,
            }
        } else {
            KeyType::Locksmith(
                Algorithm::from_key_algorithm(&spki.algorithm)
                    .ok_or(Error::UnsupportedAlgorithm)?,
            )
        };
        let ok = match key {
            KeyType::Locksmith(a) => raw.len() == a.public_key_len(),
            KeyType::EcdsaP384 => raw.len() == 97 && raw[0] == 4,
            KeyType::Ed25519 => raw.len() == 32,
            KeyType::Rsa { bits } => (2048..=8192).contains(&bits),
        };
        if !ok {
            return Err(Error::BadKey);
        }
        if let KeyType::Locksmith(Algorithm::EcdsaP256) = key
            && (raw.len() != 65 || raw[0] != 4)
        {
            return Err(Error::BadKey);
        }
        Ok(key)
    }
}

/// The modulus size of an `RSAPublicKey` (RFC 8017), refusing malformed keys.
fn rsa_bits(der_key: &[u8]) -> Result<u32, Error> {
    use der::Decode;
    #[derive(der::Sequence)]
    struct RsaPublicKey<'a> {
        modulus: der::asn1::UintRef<'a>,
        exponent: der::asn1::UintRef<'a>,
    }
    let k = RsaPublicKey::from_der(der_key).map_err(|_| Error::BadKey)?;
    let m = k.modulus.as_bytes();
    let e = k.exponent.as_bytes();
    if m.is_empty() || e.is_empty() || e.len() > 4 || e[e.len() - 1] & 1 == 0 {
        return Err(Error::BadKey);
    }
    Ok((m.len() as u32 - 1) * 8 + (8 - m[0].leading_zeros()))
}

/// Check a signature by any key Locksmith certifies, as named by `sig_alg` (the
/// `AlgorithmIdentifier` the signed object carries). Used for certificate requests (proof of
/// possession) and for certificates of external authorities.
pub fn verify_with_spki(
    spki: &SubjectPublicKeyInfoOwned,
    sig_alg: &AlgorithmIdentifierOwned,
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    let key = KeyType::of(spki)?;
    let raw = spki.subject_public_key.as_bytes().ok_or(Error::BadKey)?;
    let no_params = sig_alg.parameters.is_none();
    let null_params = sig_alg
        .parameters
        .as_ref()
        .is_some_and(|p| AnyRef::from(p) == AnyRef::NULL);
    let lc: &'static dyn VerificationAlgorithm = match (key, sig_alg.oid) {
        (KeyType::Locksmith(a), oid) if oid == a.signature_oid() && no_params => {
            return if verify(a, raw, message, signature) {
                Ok(())
            } else {
                Err(Error::BadRequestSignature)
            };
        }
        (KeyType::Locksmith(Algorithm::EcdsaP256), oid)
            if oid == ECDSA_WITH_SHA384 && no_params =>
        {
            &lc::ECDSA_P256_SHA384_ASN1
        }
        (KeyType::EcdsaP384, oid) if oid == ECDSA_WITH_SHA384 && no_params => {
            &lc::ECDSA_P384_SHA384_ASN1
        }
        (KeyType::EcdsaP384, oid) if oid == crate::alg::ECDSA_WITH_SHA256 && no_params => {
            &lc::ECDSA_P384_SHA256_ASN1
        }
        (KeyType::Ed25519, oid) if oid == ED25519 && no_params => &lc::ED25519,
        (KeyType::Rsa { .. }, oid) if oid == SHA256_WITH_RSA && (no_params || null_params) => {
            &lc::RSA_PKCS1_2048_8192_SHA256
        }
        (KeyType::Rsa { .. }, oid) if oid == SHA384_WITH_RSA && (no_params || null_params) => {
            &lc::RSA_PKCS1_2048_8192_SHA384
        }
        (KeyType::Rsa { .. }, oid) if oid == SHA512_WITH_RSA && (no_params || null_params) => {
            &lc::RSA_PKCS1_2048_8192_SHA512
        }
        _ => return Err(Error::UnsupportedAlgorithm),
    };
    UnparsedPublicKey::new(lc, raw)
        .verify(message, signature)
        .map_err(|_| Error::BadRequestSignature)
}
