//! Locksmith KMS keys: the specs, a key's versions ([`KeyRing`]) and the token formats
//! ([`wire`]). Pure: no IO, no clock, no database. The gateway runs the operations that need a
//! key's secret; the API runs the ones that need only its public key; the core and the API make
//! new versions. All of them use this crate, so every party reads and writes the same bytes.
//!
//! What it offers, by spec ([`KeySpec`]):
//!
//! | Spec | Operations | Against a quantum computer |
//! |---|---|---|
//! | `aes-256-gcm` | encrypt, decrypt, data keys, re-encrypt | 256-bit symmetric |
//! | `x-wing` | the same, and encrypt with the public key alone | hybrid (ML-KEM-768 + X25519) |
//! | `hmac-sha-256` | make and check MACs | 256-bit symmetric |
//! | `ed25519+ml-dsa-65` | sign, verify | hybrid (both must hold) |
//! | `ml-dsa-65`, `ml-dsa-87` | sign, verify | post-quantum (FIPS 204) |
//! | `ed25519`, `ecdsa-p256`, `rsa-3072` | sign, verify | classical, for older verifiers |
//!
//! Every token names the key and the version that made it, so a key rotates without breaking
//! what it made; a key's minimum version retires older ones ([`KeyRing::new`]).
//!
//! Secrets live only in [`KeyMaterial`] and in `ls-crypto`'s [`SecretKey32`] /
//! [`SecretBytes`]: zeroized on drop, without `Debug`, `Display`, `Clone` or serde. Errors
//! ([`KmsError`]) carry no key, plaintext or message bytes.

mod hpke_rng;
mod material;
pub mod spec;
pub mod wire;

pub use ls_crypto::{SecretBytes, SecretKey32};
pub use material::{
    AES_NONCE_LEN, ECDSA_P256_INFO, ECDSA_P256_PUBLIC_KEY_LEN, HYBRID_ML_DSA_INFO, KeyMaterial,
    MAC_LEN, ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SIGNATURE_LEN, ML_DSA_87_PUBLIC_KEY_LEN,
    ML_DSA_87_SIGNATURE_LEN, RSA_3072_INFO, RSA_3072_PUBLIC_KEY_LEN, RSA_3072_SIGNATURE_LEN,
    TAG_LEN, XWING_ENC_LEN, XWING_PUBLIC_KEY_LEN, verify_with_public_key,
};
pub use spec::{KeySpec, Operation, QuantumSafety, Usage};
pub use wire::{HEADER_LEN, TokenHeader, TokenKind};

/// Largest plaintext [`KeyRing::encrypt`] takes. Larger data: encrypt it with a data key
/// ([`KeyRing::generate_data_key`]) and keep the data key's ciphertext next to it.
pub const MAX_PLAINTEXT: usize = 64 * 1024;
/// Largest message to sign or MAC. Larger data: sign its SHA-256 or SHA-512 digest.
pub const MAX_MESSAGE: usize = 64 * 1024;
/// Largest encryption context.
pub const MAX_CONTEXT: usize = 1024;

/// Why an operation failed. No variant carries key, plaintext or message bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KmsError {
    /// Not a token this crate wrote, or its body has the wrong length.
    Malformed,
    /// The token was made by another key.
    WrongKey,
    /// The token's version is older than the key's minimum version.
    VersionRetired,
    /// The token's version is not one this ring holds.
    VersionUnavailable,
    /// Authentication failed: the ciphertext, the header or the context changed, or the key is
    /// not the one that made it.
    Integrity,
    /// The key's spec cannot do this operation.
    Unsupported,
    /// Plaintext, message or context over its limit.
    TooLarge,
    /// The public key does not parse for the spec.
    BadPublicKey,
    /// The OS random source failed.
    Rng,
}

impl std::fmt::Display for KmsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            KmsError::Malformed => "not a Locksmith KMS token",
            KmsError::WrongKey => "the token was made by another key",
            KmsError::VersionRetired => "the token's key version is retired",
            KmsError::VersionUnavailable => "the token's key version is not available",
            KmsError::Integrity => {
                "integrity check failed: the ciphertext, its header or the context changed"
            }
            KmsError::Unsupported => "the key's spec does not support this operation",
            KmsError::TooLarge => "input over its size limit",
            KmsError::BadPublicKey => "the public key does not fit the key's spec",
            KmsError::Rng => "system random number generator failed",
        })
    }
}

impl std::error::Error for KmsError {}

/// A decrypted value and the version that opened it.
pub struct Decrypted {
    pub plaintext: SecretBytes,
    pub key_version: u32,
}

/// A fresh data key: the key itself, and its ciphertext under the KMS key (store this one).
pub struct DataKey {
    pub plaintext: SecretKey32,
    pub ciphertext: Vec<u8>,
    pub key_version: u32,
}

/// The versions of one key the caller holds, and which one new tokens use. No `Debug` or
/// `Clone`: it holds the secrets.
pub struct KeyRing {
    key_id: [u8; 16],
    /// Another id the ring's tokens may name: tokens made before the key's id changed.
    also_reads: Option<[u8; 16]>,
    spec: KeySpec,
    primary: u32,
    min_version: u32,
    versions: Vec<(u32, KeyMaterial)>,
}

impl KeyRing {
    /// An empty ring for key `key_id` of `spec`. `primary` is the version new tokens use;
    /// `min_version` (at least 1) is the oldest version whose tokens still open or verify.
    pub fn new(key_id: [u8; 16], spec: KeySpec, primary: u32, min_version: u32) -> Self {
        Self {
            key_id,
            also_reads: None,
            spec,
            primary,
            min_version: min_version.max(1),
            versions: Vec::new(),
        }
    }

    /// Also open and verify tokens that name `key_id`: tokens made under the key's earlier id.
    /// New tokens always name [`KeyRing::key_id`].
    pub fn also_reading(mut self, key_id: [u8; 16]) -> Self {
        if key_id != self.key_id {
            self.also_reads = Some(key_id);
        }
        self
    }

    fn names_this_key(&self, key_id: &[u8; 16]) -> bool {
        *key_id == self.key_id || self.also_reads.as_ref() == Some(key_id)
    }

    /// Add one version. Its material must be of the ring's spec.
    pub fn insert(&mut self, version: u32, material: KeyMaterial) -> Result<(), KmsError> {
        if material.spec() != self.spec || version == 0 {
            return Err(KmsError::Unsupported);
        }
        self.versions.retain(|(v, _)| *v != version);
        self.versions.push((version, material));
        Ok(())
    }

    pub fn key_id(&self) -> [u8; 16] {
        self.key_id
    }

    pub fn spec(&self) -> KeySpec {
        self.spec
    }

    pub fn primary_version(&self) -> u32 {
        self.primary
    }

    fn get(&self, version: u32) -> Option<&KeyMaterial> {
        self.versions
            .iter()
            .find(|(v, _)| *v == version)
            .map(|(_, m)| m)
    }

    fn primary(&self) -> Result<&KeyMaterial, KmsError> {
        self.get(self.primary).ok_or(KmsError::VersionUnavailable)
    }

    /// The version that reads `header`: same key, same spec, at or above the minimum, held.
    fn reader(&self, header: &TokenHeader, kind: TokenKind) -> Result<&KeyMaterial, KmsError> {
        if header.kind != kind {
            return Err(KmsError::Malformed);
        }
        if !self.names_this_key(&header.key_id) || header.spec != self.spec {
            return Err(KmsError::WrongKey);
        }
        if header.key_version < self.min_version {
            return Err(KmsError::VersionRetired);
        }
        self.get(header.key_version)
            .ok_or(KmsError::VersionUnavailable)
    }

    fn header(&self, kind: TokenKind, version: u32) -> [u8; HEADER_LEN] {
        TokenHeader {
            kind,
            spec: self.spec,
            key_version: version,
            key_id: self.key_id,
        }
        .encode()
    }

    fn require(&self, op: Operation) -> Result<(), KmsError> {
        if self.spec.supports(op) {
            Ok(())
        } else {
            Err(KmsError::Unsupported)
        }
    }

    /// Encrypt `plaintext` (at most [`MAX_PLAINTEXT`]) under the primary version, bound to
    /// `context` (at most [`MAX_CONTEXT`]): the same context must be given to decrypt.
    pub fn encrypt(&self, plaintext: &[u8], context: &[u8]) -> Result<Vec<u8>, KmsError> {
        self.require(Operation::Encrypt)?;
        check_sizes(plaintext, context)?;
        let material = self.primary()?;
        let header = self.header(TokenKind::Ciphertext, self.primary);
        seal(material.spec(), material, None, &header, plaintext, context)
    }

    /// Decrypt a ciphertext this key made, with the context it was made with.
    pub fn decrypt(&self, token: &[u8], context: &[u8]) -> Result<Decrypted, KmsError> {
        self.require(Operation::Decrypt)?;
        if context.len() > MAX_CONTEXT {
            return Err(KmsError::TooLarge);
        }
        let header = TokenHeader::parse(token)?;
        let material = self.reader(&header, TokenKind::Ciphertext)?;
        let h = header.encode();
        let body = &token[HEADER_LEN..];
        let plaintext = match self.spec {
            KeySpec::Aes256Gcm => material.aes_open(body, &wire::aad(&h, context))?,
            KeySpec::XWing => material.xwing_open(body, wire::info(&h).as_bytes(), context)?,
            _ => return Err(KmsError::Unsupported),
        };
        Ok(Decrypted {
            plaintext,
            key_version: header.key_version,
        })
    }

    /// Decrypt and encrypt again under the primary version (after a rotation), with
    /// `new_context` (the same as `context` unless the caller changes it). The plaintext never
    /// leaves this call.
    pub fn re_encrypt(
        &self,
        token: &[u8],
        context: &[u8],
        new_context: &[u8],
    ) -> Result<Vec<u8>, KmsError> {
        self.require(Operation::ReEncrypt)?;
        let opened = self.decrypt(token, context)?;
        self.encrypt(opened.plaintext.expose(), new_context)
    }

    /// A fresh 256-bit data key, and its ciphertext under the primary version.
    pub fn generate_data_key(&self, context: &[u8]) -> Result<DataKey, KmsError> {
        self.require(Operation::GenerateDataKey)?;
        let key = SecretKey32::random().map_err(|_| KmsError::Rng)?;
        let ciphertext = self.encrypt(key.expose(), context)?;
        Ok(DataKey {
            plaintext: key,
            ciphertext,
            key_version: self.primary,
        })
    }

    /// Sign `message` (at most [`MAX_MESSAGE`]) with the primary version. The token is the
    /// header then the raw signature ([`wire`]).
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, KmsError> {
        self.require(Operation::Sign)?;
        if message.len() > MAX_MESSAGE {
            return Err(KmsError::TooLarge);
        }
        let sig = self.primary()?.sign(message)?;
        let mut out = self.header(TokenKind::Signature, self.primary).to_vec();
        out.extend_from_slice(&sig);
        Ok(out)
    }

    /// Whether `token` is this key's signature over `message`. A malformed token, another
    /// key's token or a retired version is an error, not `false`, so the caller can say why.
    pub fn verify(&self, message: &[u8], token: &[u8]) -> Result<bool, KmsError> {
        self.require(Operation::Verify)?;
        if message.len() > MAX_MESSAGE {
            return Err(KmsError::TooLarge);
        }
        let header = TokenHeader::parse(token)?;
        let material = self.reader(&header, TokenKind::Signature)?;
        let pk = material.public_key().ok_or(KmsError::Unsupported)?;
        verify_with_public_key(self.spec, &pk, message, &token[HEADER_LEN..])
    }

    /// The HMAC-SHA-256 of `message` with the primary version, as a token.
    pub fn generate_mac(&self, message: &[u8]) -> Result<Vec<u8>, KmsError> {
        self.require(Operation::GenerateMac)?;
        if message.len() > MAX_MESSAGE {
            return Err(KmsError::TooLarge);
        }
        let tag = self.primary()?.mac(message)?;
        let mut out = self.header(TokenKind::Mac, self.primary).to_vec();
        out.extend_from_slice(&tag);
        Ok(out)
    }

    /// Whether `token` is this key's MAC of `message` (constant-time comparison).
    pub fn verify_mac(&self, message: &[u8], token: &[u8]) -> Result<bool, KmsError> {
        self.require(Operation::VerifyMac)?;
        if message.len() > MAX_MESSAGE {
            return Err(KmsError::TooLarge);
        }
        let header = TokenHeader::parse(token)?;
        let material = self.reader(&header, TokenKind::Mac)?;
        let body = &token[HEADER_LEN..];
        if body.len() != MAC_LEN {
            return Ok(false);
        }
        material.verify_mac(message, body)
    }

    /// The public key of `version` (asymmetric specs).
    pub fn public_key(&self, version: u32) -> Result<Vec<u8>, KmsError> {
        self.get(version)
            .ok_or(KmsError::VersionUnavailable)?
            .public_key()
            .ok_or(KmsError::Unsupported)
    }
}

fn check_sizes(plaintext: &[u8], context: &[u8]) -> Result<(), KmsError> {
    if plaintext.len() > MAX_PLAINTEXT || context.len() > MAX_CONTEXT {
        Err(KmsError::TooLarge)
    } else {
        Ok(())
    }
}

fn seal(
    spec: KeySpec,
    material: &KeyMaterial,
    public_key: Option<&[u8]>,
    header: &[u8; HEADER_LEN],
    plaintext: &[u8],
    context: &[u8],
) -> Result<Vec<u8>, KmsError> {
    let body = match spec {
        KeySpec::Aes256Gcm => material.aes_seal(plaintext, &wire::aad(header, context))?,
        KeySpec::XWing => {
            let pk = match public_key {
                Some(pk) => pk.to_vec(),
                None => material.public_key().ok_or(KmsError::Unsupported)?,
            };
            material::xwing_seal(&pk, plaintext, wire::info(header).as_bytes(), context)?
        }
        _ => return Err(KmsError::Unsupported),
    };
    let mut out = Vec::with_capacity(HEADER_LEN + body.len());
    out.extend_from_slice(header);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Encrypt to an `x-wing` key version with its public key alone (no KMS call, no secret). The
/// KMS decrypts the result like any ciphertext of that key.
pub fn encrypt_with_public_key(
    key_id: [u8; 16],
    key_version: u32,
    public_key: &[u8],
    plaintext: &[u8],
    context: &[u8],
) -> Result<Vec<u8>, KmsError> {
    check_sizes(plaintext, context)?;
    if public_key.len() != XWING_PUBLIC_KEY_LEN || key_version == 0 {
        return Err(KmsError::BadPublicKey);
    }
    let header = TokenHeader {
        kind: TokenKind::Ciphertext,
        spec: KeySpec::XWing,
        key_version,
        key_id,
    }
    .encode();
    let body = material::xwing_seal(
        public_key,
        plaintext,
        wire::info(&header).as_bytes(),
        context,
    )?;
    let mut out = Vec::with_capacity(HEADER_LEN + body.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&body);
    Ok(out)
}

/// The id a key's tokens name in their header: 16 bytes derived from the key's public id
/// (`kms_...`), so a ciphertext, signature or MAC never carries the server's internal id. One-way:
/// a holder of a token learns nothing it could not learn from the public id.
pub fn token_key_id(public_id: &str) -> [u8; 16] {
    use sha2::{Digest, Sha256};
    let d = Sha256::new()
        .chain_update(b"locksmith-kms-token-key-id-v1\0")
        .chain_update(public_id.as_bytes())
        .finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out
}

/// Check a signature token with the public key of the version it names. `public_key_of` gives
/// the public key of a version of the key (or `None` when that version is unknown or retired).
/// `key_ids` are the ids the key's tokens may name (its [`token_key_id`], and its earlier id for
/// tokens made before). Needs no secret: the API answers verify calls with this.
pub fn verify_token(
    key_ids: &[[u8; 16]],
    spec: KeySpec,
    public_key_of: impl FnOnce(u32) -> Option<Vec<u8>>,
    message: &[u8],
    token: &[u8],
) -> Result<bool, KmsError> {
    if message.len() > MAX_MESSAGE {
        return Err(KmsError::TooLarge);
    }
    let header = TokenHeader::parse(token)?;
    if header.kind != TokenKind::Signature {
        return Err(KmsError::Malformed);
    }
    if !key_ids.contains(&header.key_id) || header.spec != spec {
        return Err(KmsError::WrongKey);
    }
    let pk = public_key_of(header.key_version).ok_or(KmsError::VersionUnavailable)?;
    verify_with_public_key(spec, &pk, message, &token[HEADER_LEN..])
}

#[cfg(test)]
mod tests;
