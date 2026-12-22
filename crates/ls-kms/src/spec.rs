//! Key specs: what a KMS key is, what it may do, and how it stands against a quantum computer.

/// The kind of a KMS key. Fixed when the key is made; every version of a key has the same spec.
///
/// Every spec's secret is one 32-byte seed, so a version is stored the same way whatever its
/// spec: the seed, wrapped by the deployment's key-encryption key. An RSA key cannot be made
/// from a seed; its private key is stored next to the seed, encrypted under it
/// ([`KeySpec::has_sealed_private_key`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeySpec {
    /// AES-256-GCM. Encrypt, decrypt, data keys, rewrap.
    Aes256Gcm,
    /// HMAC-SHA-256. Make and check message authentication codes.
    HmacSha256,
    /// X-Wing (ML-KEM-768 + X25519): the hybrid post-quantum KEM, through HPKE (RFC 9180) with
    /// HKDF-SHA256 and AES-256-GCM. Anyone with the public key can encrypt; only the KMS decrypts.
    XWing,
    /// ML-DSA-65 (FIPS 204). Post-quantum signatures.
    MlDsa65,
    /// ML-DSA-87 (FIPS 204). Post-quantum signatures, highest security category.
    MlDsa87,
    /// Ed25519 and ML-DSA-65 together over the same message; a verifier accepts only when both
    /// hold, so the signature stands while either algorithm does. The default signing spec.
    Ed25519MlDsa65,
    /// Ed25519 alone. Classical: for systems that cannot check a post-quantum signature yet.
    Ed25519,
    /// ECDSA on P-256 with SHA-256 (JOSE `ES256`). Classical: for systems that take only ECDSA.
    EcdsaP256,
    /// RSA 3072 with PKCS #1 v1.5 padding and SHA-256 (JOSE `RS256`). Classical: for systems
    /// that take only RSA.
    Rsa3072,
}

/// What a key is used for. A key does one of these, never two.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Usage {
    EncryptDecrypt,
    Mac,
    SignVerify,
}

/// How a spec stands against an attacker with a large quantum computer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QuantumSafety {
    /// Symmetric with a 256-bit key: Grover's algorithm leaves 128-bit security.
    Symmetric256,
    /// Post-quantum and classical together: safe while either holds.
    Hybrid,
    /// Post-quantum alone (FIPS 204).
    PostQuantum,
    /// Classical alone: broken by a large quantum computer.
    Classical,
}

/// One operation on a key. The grant on a key lists the ones a caller may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Operation {
    Encrypt,
    Decrypt,
    /// Make a fresh data key and return it with its ciphertext under this key.
    GenerateDataKey,
    /// Decrypt and encrypt again under the newest version, without the caller seeing plaintext.
    ReEncrypt,
    Sign,
    Verify,
    GenerateMac,
    VerifyMac,
}

impl Operation {
    pub const ALL: [Operation; 8] = [
        Operation::Encrypt,
        Operation::Decrypt,
        Operation::GenerateDataKey,
        Operation::ReEncrypt,
        Operation::Sign,
        Operation::Verify,
        Operation::GenerateMac,
        Operation::VerifyMac,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Operation::Encrypt => "encrypt",
            Operation::Decrypt => "decrypt",
            Operation::GenerateDataKey => "generate_data_key",
            Operation::ReEncrypt => "re_encrypt",
            Operation::Sign => "sign",
            Operation::Verify => "verify",
            Operation::GenerateMac => "generate_mac",
            Operation::VerifyMac => "verify_mac",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|o| o.as_str() == s)
    }
}

impl KeySpec {
    pub const ALL: [KeySpec; 9] = [
        KeySpec::Aes256Gcm,
        KeySpec::HmacSha256,
        KeySpec::XWing,
        KeySpec::MlDsa65,
        KeySpec::MlDsa87,
        KeySpec::Ed25519MlDsa65,
        KeySpec::Ed25519,
        KeySpec::EcdsaP256,
        KeySpec::Rsa3072,
    ];

    /// The stable name the API and the database use.
    pub fn as_str(self) -> &'static str {
        match self {
            KeySpec::Aes256Gcm => "aes-256-gcm",
            KeySpec::HmacSha256 => "hmac-sha-256",
            KeySpec::XWing => "x-wing",
            KeySpec::MlDsa65 => "ml-dsa-65",
            KeySpec::MlDsa87 => "ml-dsa-87",
            KeySpec::Ed25519MlDsa65 => "ed25519+ml-dsa-65",
            KeySpec::Ed25519 => "ed25519",
            KeySpec::EcdsaP256 => "ecdsa-p256",
            KeySpec::Rsa3072 => "rsa-3072",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == s)
    }

    /// The byte that names the spec in every token ([`crate::wire`]). Never reused.
    pub fn alg_id(self) -> u8 {
        match self {
            KeySpec::Aes256Gcm => 1,
            KeySpec::HmacSha256 => 2,
            KeySpec::XWing => 3,
            KeySpec::MlDsa65 => 4,
            KeySpec::MlDsa87 => 5,
            KeySpec::Ed25519MlDsa65 => 6,
            KeySpec::Ed25519 => 7,
            KeySpec::EcdsaP256 => 8,
            KeySpec::Rsa3072 => 9,
        }
    }

    pub fn from_alg_id(id: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.alg_id() == id)
    }

    pub fn usage(self) -> Usage {
        match self {
            KeySpec::Aes256Gcm | KeySpec::XWing => Usage::EncryptDecrypt,
            KeySpec::HmacSha256 => Usage::Mac,
            KeySpec::MlDsa65
            | KeySpec::MlDsa87
            | KeySpec::Ed25519MlDsa65
            | KeySpec::Ed25519
            | KeySpec::EcdsaP256
            | KeySpec::Rsa3072 => Usage::SignVerify,
        }
    }

    pub fn quantum_safety(self) -> QuantumSafety {
        match self {
            KeySpec::Aes256Gcm | KeySpec::HmacSha256 => QuantumSafety::Symmetric256,
            KeySpec::XWing | KeySpec::Ed25519MlDsa65 => QuantumSafety::Hybrid,
            KeySpec::MlDsa65 | KeySpec::MlDsa87 => QuantumSafety::PostQuantum,
            KeySpec::Ed25519 | KeySpec::EcdsaP256 | KeySpec::Rsa3072 => QuantumSafety::Classical,
        }
    }

    /// Whether a version keeps a private key of its own, encrypted under the version's seed.
    pub fn has_sealed_private_key(self) -> bool {
        matches!(self, KeySpec::Rsa3072)
    }

    /// The operations a key of this spec can do.
    pub fn operations(self) -> &'static [Operation] {
        match self.usage() {
            Usage::EncryptDecrypt => &[
                Operation::Encrypt,
                Operation::Decrypt,
                Operation::GenerateDataKey,
                Operation::ReEncrypt,
            ],
            Usage::Mac => &[Operation::GenerateMac, Operation::VerifyMac],
            Usage::SignVerify => &[Operation::Sign, Operation::Verify],
        }
    }

    pub fn supports(self, op: Operation) -> bool {
        self.operations().contains(&op)
    }

    /// Length of the public key, for asymmetric specs.
    pub fn public_key_len(self) -> Option<usize> {
        match self {
            KeySpec::Aes256Gcm | KeySpec::HmacSha256 => None,
            KeySpec::XWing => Some(crate::XWING_PUBLIC_KEY_LEN),
            KeySpec::MlDsa65 => Some(crate::ML_DSA_65_PUBLIC_KEY_LEN),
            KeySpec::MlDsa87 => Some(crate::ML_DSA_87_PUBLIC_KEY_LEN),
            KeySpec::Ed25519MlDsa65 => Some(32 + crate::ML_DSA_65_PUBLIC_KEY_LEN),
            KeySpec::Ed25519 => Some(32),
            KeySpec::EcdsaP256 => Some(crate::ECDSA_P256_PUBLIC_KEY_LEN),
            KeySpec::Rsa3072 => Some(crate::RSA_3072_PUBLIC_KEY_LEN),
        }
    }

    /// Length of a raw signature (without the token header), for signing specs.
    pub fn signature_len(self) -> Option<usize> {
        match self {
            KeySpec::MlDsa65 => Some(crate::ML_DSA_65_SIGNATURE_LEN),
            KeySpec::MlDsa87 => Some(crate::ML_DSA_87_SIGNATURE_LEN),
            KeySpec::Ed25519MlDsa65 => Some(64 + crate::ML_DSA_65_SIGNATURE_LEN),
            KeySpec::Ed25519 | KeySpec::EcdsaP256 => Some(64),
            KeySpec::Rsa3072 => Some(crate::RSA_3072_SIGNATURE_LEN),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_ids_round_trip_and_are_unique() {
        let mut ids = std::collections::HashSet::new();
        for spec in KeySpec::ALL {
            assert_eq!(KeySpec::parse(spec.as_str()), Some(spec));
            assert_eq!(KeySpec::from_alg_id(spec.alg_id()), Some(spec));
            assert!(ids.insert(spec.alg_id()));
        }
        assert_eq!(KeySpec::parse("rsa-2048"), None);
        assert_eq!(KeySpec::from_alg_id(0), None);
    }

    #[test]
    fn every_spec_supports_only_its_usage() {
        for spec in KeySpec::ALL {
            for op in Operation::ALL {
                let expected = match spec.usage() {
                    Usage::EncryptDecrypt => matches!(
                        op,
                        Operation::Encrypt
                            | Operation::Decrypt
                            | Operation::GenerateDataKey
                            | Operation::ReEncrypt
                    ),
                    Usage::Mac => matches!(op, Operation::GenerateMac | Operation::VerifyMac),
                    Usage::SignVerify => matches!(op, Operation::Sign | Operation::Verify),
                };
                assert_eq!(spec.supports(op), expected, "{spec:?} {op:?}");
            }
        }
    }

    #[test]
    fn operations_round_trip() {
        for op in Operation::ALL {
            assert_eq!(Operation::parse(op.as_str()), Some(op));
        }
        assert_eq!(Operation::parse("export"), None);
    }

    #[test]
    fn only_the_compatibility_specs_are_classical() {
        let classical: Vec<_> = KeySpec::ALL
            .into_iter()
            .filter(|s| s.quantum_safety() == QuantumSafety::Classical)
            .collect();
        assert_eq!(
            classical,
            vec![KeySpec::Ed25519, KeySpec::EcdsaP256, KeySpec::Rsa3072]
        );
    }
}
