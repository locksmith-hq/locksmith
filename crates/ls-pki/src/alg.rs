//! The signature algorithms a Locksmith certificate authority signs with.
//!
//! | Key                    | Standard                                    | Signature OID          |
//! |------------------------|---------------------------------------------|------------------------|
//! | `ml-dsa-44`            | FIPS 204 ML-DSA-44, RFC 9881                | 2.16.840.1.101.3.4.3.17 |
//! | `ml-dsa-65` (default)  | FIPS 204 ML-DSA-65, RFC 9881                | 2.16.840.1.101.3.4.3.18 |
//! | `ml-dsa-87`            | FIPS 204 ML-DSA-87, RFC 9881                | 2.16.840.1.101.3.4.3.19 |
//! | `ml-dsa-65+ecdsa-p256` | composite ML-DSA, `id-MLDSA65-ECDSA-P256-SHA512` (LAMPS composite signatures) | 1.3.6.1.5.5.7.6.45 |
//! | `ecdsa-p256`           | ECDSA P-256 with SHA-256 (RFC 5758), for clients without post-quantum support | 1.2.840.10045.4.3.2 |
//!
//! For ML-DSA and the composite the key OID and the signature OID are the same, and the
//! `AlgorithmIdentifier` has no parameters (RFC 9881 section 2).

use const_oid::ObjectIdentifier;
use der::asn1::AnyRef;
use serde::{Deserialize, Serialize};
use spki::AlgorithmIdentifierOwned;

pub const ML_DSA_44: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.17");
pub const ML_DSA_65: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.18");
pub const ML_DSA_87: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.19");
pub const MLDSA65_ECDSA_P256_SHA512: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.45");
pub const ECDSA_WITH_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
pub const EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
pub const SECP256R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");

/// A signature algorithm. The wire name ([`Algorithm::key`]) is what the API and the database use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Algorithm {
    #[serde(rename = "ml-dsa-44")]
    MlDsa44,
    #[serde(rename = "ml-dsa-65")]
    MlDsa65,
    #[serde(rename = "ml-dsa-87")]
    MlDsa87,
    #[serde(rename = "ml-dsa-65+ecdsa-p256")]
    MlDsa65EcdsaP256,
    #[serde(rename = "ecdsa-p256")]
    EcdsaP256,
}

impl Default for Algorithm {
    /// ML-DSA-65: NIST category 3, the level the rest of Locksmith signs at.
    fn default() -> Self {
        Algorithm::MlDsa65
    }
}

impl Algorithm {
    pub const ALL: [Algorithm; 5] = [
        Algorithm::MlDsa44,
        Algorithm::MlDsa65,
        Algorithm::MlDsa87,
        Algorithm::MlDsa65EcdsaP256,
        Algorithm::EcdsaP256,
    ];

    /// The stable wire name.
    pub fn key(self) -> &'static str {
        match self {
            Algorithm::MlDsa44 => "ml-dsa-44",
            Algorithm::MlDsa65 => "ml-dsa-65",
            Algorithm::MlDsa87 => "ml-dsa-87",
            Algorithm::MlDsa65EcdsaP256 => "ml-dsa-65+ecdsa-p256",
            Algorithm::EcdsaP256 => "ecdsa-p256",
        }
    }

    pub fn from_key(key: &str) -> Option<Algorithm> {
        Algorithm::ALL.into_iter().find(|a| a.key() == key)
    }

    /// Whether a signature with this algorithm stays unforgeable for a quantum attacker.
    pub fn is_post_quantum(self) -> bool {
        !matches!(self, Algorithm::EcdsaP256)
    }

    /// The signature algorithm's OID.
    pub fn signature_oid(self) -> ObjectIdentifier {
        match self {
            Algorithm::MlDsa44 => ML_DSA_44,
            Algorithm::MlDsa65 => ML_DSA_65,
            Algorithm::MlDsa87 => ML_DSA_87,
            Algorithm::MlDsa65EcdsaP256 => MLDSA65_ECDSA_P256_SHA512,
            Algorithm::EcdsaP256 => ECDSA_WITH_SHA256,
        }
    }

    /// The `AlgorithmIdentifier` of a signature (`signatureAlgorithm`, `signature` in a TBS).
    /// Parameters are absent for every algorithm here (RFC 9881, RFC 5758 section 3.2).
    pub fn signature_algorithm_identifier(self) -> AlgorithmIdentifierOwned {
        AlgorithmIdentifierOwned {
            oid: self.signature_oid(),
            parameters: None,
        }
    }

    /// The `AlgorithmIdentifier` of a public key (`SubjectPublicKeyInfo.algorithm`).
    pub fn key_algorithm_identifier(self) -> AlgorithmIdentifierOwned {
        match self {
            Algorithm::EcdsaP256 => AlgorithmIdentifierOwned {
                oid: EC_PUBLIC_KEY,
                parameters: Some(AnyRef::from(&SECP256R1).into()),
            },
            other => AlgorithmIdentifierOwned {
                oid: other.signature_oid(),
                parameters: None,
            },
        }
    }

    /// The algorithm of a `SubjectPublicKeyInfo.algorithm`, if it is one of ours.
    pub fn from_key_algorithm(alg: &AlgorithmIdentifierOwned) -> Option<Algorithm> {
        if alg.oid == EC_PUBLIC_KEY {
            let curve: ObjectIdentifier = alg.parameters.as_ref()?.decode_as().ok()?;
            return (curve == SECP256R1).then_some(Algorithm::EcdsaP256);
        }
        if alg.parameters.is_some() {
            return None;
        }
        Algorithm::ALL
            .into_iter()
            .filter(|a| *a != Algorithm::EcdsaP256)
            .find(|a| a.signature_oid() == alg.oid)
    }

    /// The algorithm of a `signatureAlgorithm`, if it is one of ours. Parameters must be absent.
    pub fn from_signature_algorithm(alg: &AlgorithmIdentifierOwned) -> Option<Algorithm> {
        if alg.parameters.is_some() {
            return None;
        }
        Algorithm::ALL
            .into_iter()
            .find(|a| a.signature_oid() == alg.oid)
    }

    /// Length of the private key material Locksmith stores (wrapped) for a key of this algorithm:
    /// the 32-byte FIPS 204 seed, the 32-byte P-256 scalar, or both for the composite.
    pub fn seed_len(self) -> usize {
        match self {
            Algorithm::MlDsa65EcdsaP256 => 64,
            _ => 32,
        }
    }

    /// Length of the raw public key (the `subjectPublicKey` BIT STRING's bytes).
    pub fn public_key_len(self) -> usize {
        match self {
            Algorithm::MlDsa44 => 1312,
            Algorithm::MlDsa65 => 1952,
            Algorithm::MlDsa87 => 2592,
            Algorithm::MlDsa65EcdsaP256 => 1952 + 65,
            Algorithm::EcdsaP256 => 65,
        }
    }
}

impl std::fmt::Display for Algorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.key())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_round_trip_and_are_unique() {
        for a in Algorithm::ALL {
            assert_eq!(Algorithm::from_key(a.key()), Some(a));
            let json = serde_json::to_string(&a).unwrap();
            assert_eq!(json, format!("\"{}\"", a.key()));
            assert_eq!(serde_json::from_str::<Algorithm>(&json).unwrap(), a);
        }
        assert_eq!(Algorithm::from_key("rsa-2048"), None);
    }

    #[test]
    fn default_is_post_quantum() {
        assert_eq!(Algorithm::default(), Algorithm::MlDsa65);
        assert!(Algorithm::default().is_post_quantum());
        assert!(!Algorithm::EcdsaP256.is_post_quantum());
    }

    #[test]
    fn identifiers_round_trip() {
        for a in Algorithm::ALL {
            assert_eq!(
                Algorithm::from_key_algorithm(&a.key_algorithm_identifier()),
                Some(a)
            );
            assert_eq!(
                Algorithm::from_signature_algorithm(&a.signature_algorithm_identifier()),
                Some(a)
            );
        }
    }

    #[test]
    fn ml_dsa_with_parameters_is_refused() {
        let mut alg = Algorithm::MlDsa65.key_algorithm_identifier();
        alg.parameters = Some(der::asn1::Null.into());
        assert_eq!(Algorithm::from_key_algorithm(&alg), None);
        assert_eq!(Algorithm::from_signature_algorithm(&alg), None);
    }
}
