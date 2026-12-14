//! The secret of one key version, and what can be done with it.
//!
//! Every spec's secret is one 32-byte seed ([`SecretKey32`], zeroized and mlocked):
//!
//! - AES-256-GCM and HMAC-SHA-256: the key itself.
//! - X-Wing: the decapsulation seed (draft-connolly-cfrg-xwing-kem).
//! - ML-DSA-65 / ML-DSA-87: the FIPS 204 key generation seed `xi`.
//! - Ed25519: the RFC 8032 secret key.
//! - Ed25519 + ML-DSA-65: the Ed25519 secret key is the seed; the ML-DSA-65 seed is
//!   HKDF-SHA256(seed, [`HYBRID_ML_DSA_INFO`]). One secret, two keys.
//!
//! [`KeyMaterial`] has no `Debug`, `Display`, `Clone` or serde; the expanded keys are dropped
//! (and zeroized by their crates) with it.

use crate::spec::KeySpec;
use crate::{KmsError, hpke_rng::FixedRng};
use ed25519_dalek::Signer as _;
use hpke::aead::{AeadTag, AesGcm256};
use hpke::inout::InOutBuf;
use hpke::kdf::HkdfSha256;
use hpke::kem::{Kem as KemTrait, XWing};
use hpke::{Deserializable, OpModeR, OpModeS, Serializable};
use ls_crypto::{SecretBytes, SecretKey32};
use ml_dsa::{EncodedVerifyingKey, MlDsa65, MlDsa87, Verifier as _};
use zeroize::Zeroizing;

/// HKDF info that turns a hybrid key's seed into its ML-DSA-65 seed.
pub const HYBRID_ML_DSA_INFO: &str = "locksmith.kms.ed25519+ml-dsa-65.v1";

pub const XWING_PUBLIC_KEY_LEN: usize = 1216;
pub const XWING_ENC_LEN: usize = 1120;
pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1952;
pub const ML_DSA_65_SIGNATURE_LEN: usize = 3309;
pub const ML_DSA_87_PUBLIC_KEY_LEN: usize = 2592;
pub const ML_DSA_87_SIGNATURE_LEN: usize = 4627;
pub const AES_NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;
pub const MAC_LEN: usize = 32;

enum Expanded {
    Symmetric,
    XWing(Box<<XWing as KemTrait>::PrivateKey>),
    MlDsa65(Box<ml_dsa::SigningKey<MlDsa65>>),
    MlDsa87(Box<ml_dsa::SigningKey<MlDsa87>>),
    Hybrid(
        Box<ed25519_dalek::SigningKey>,
        Box<ml_dsa::SigningKey<MlDsa65>>,
    ),
    Ed25519(Box<ed25519_dalek::SigningKey>),
}

/// One key version's secret. No `Debug`, `Display`, `Clone` or serde.
pub struct KeyMaterial {
    spec: KeySpec,
    seed: SecretKey32,
    expanded: Expanded,
}

impl KeyMaterial {
    /// A fresh key of `spec` from OS randomness.
    pub fn generate(spec: KeySpec) -> Result<Self, KmsError> {
        let seed = SecretKey32::random().map_err(|_| KmsError::Rng)?;
        Ok(Self::from_seed(spec, seed))
    }

    /// The key of `spec` whose secret is `seed` (for example after the KMS unwraps it).
    pub fn from_seed(spec: KeySpec, seed: SecretKey32) -> Self {
        let s = seed.expose();
        let expanded = match spec {
            KeySpec::Aes256Gcm | KeySpec::HmacSha256 => Expanded::Symmetric,
            KeySpec::XWing => Expanded::XWing(Box::new(
                <XWing as KemTrait>::PrivateKey::from_bytes(s)
                    .expect("32 bytes is the X-Wing seed length"),
            )),
            KeySpec::MlDsa65 => Expanded::MlDsa65(Box::new(
                ml_dsa::SigningKey::<MlDsa65>::from_seed(&(*s).into()),
            )),
            KeySpec::MlDsa87 => Expanded::MlDsa87(Box::new(
                ml_dsa::SigningKey::<MlDsa87>::from_seed(&(*s).into()),
            )),
            KeySpec::Ed25519MlDsa65 => {
                let ml_seed = ls_crypto::kdf::hkdf(s, HYBRID_ML_DSA_INFO);
                Expanded::Hybrid(
                    Box::new(ed25519_dalek::SigningKey::from_bytes(s)),
                    Box::new(ml_dsa::SigningKey::<MlDsa65>::from_seed(
                        &(*ml_seed.expose()).into(),
                    )),
                )
            }
            KeySpec::Ed25519 => {
                Expanded::Ed25519(Box::new(ed25519_dalek::SigningKey::from_bytes(s)))
            }
        };
        Self {
            spec,
            seed,
            expanded,
        }
    }

    pub fn spec(&self) -> KeySpec {
        self.spec
    }

    /// The 32-byte seed, to wrap with the KMS. Keep the borrow short.
    pub fn seed(&self) -> &SecretKey32 {
        &self.seed
    }

    /// The public key of an asymmetric spec; `None` for AES and HMAC.
    pub fn public_key(&self) -> Option<Vec<u8>> {
        match &self.expanded {
            Expanded::Symmetric => None,
            Expanded::XWing(sk) => Some(XWing::sk_to_pk(sk).to_bytes().to_vec()),
            Expanded::MlDsa65(k) => Some(k.expanded_key().verifying_key().encode().to_vec()),
            Expanded::MlDsa87(k) => Some(k.expanded_key().verifying_key().encode().to_vec()),
            Expanded::Hybrid(ed, ml) => {
                let mut pk = Vec::with_capacity(32 + ML_DSA_65_PUBLIC_KEY_LEN);
                pk.extend_from_slice(&ed.verifying_key().to_bytes());
                pk.extend_from_slice(&ml.expanded_key().verifying_key().encode());
                Some(pk)
            }
            Expanded::Ed25519(ed) => Some(ed.verifying_key().to_bytes().to_vec()),
        }
    }

    /// The raw signature over `msg` (deterministic for every spec; ML-DSA with an empty context).
    pub(crate) fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, KmsError> {
        match &self.expanded {
            Expanded::MlDsa65(k) => Ok(k
                .expanded_key()
                .sign_deterministic(msg, &[])
                .map_err(|_| KmsError::Unsupported)?
                .encode()
                .to_vec()),
            Expanded::MlDsa87(k) => Ok(k
                .expanded_key()
                .sign_deterministic(msg, &[])
                .map_err(|_| KmsError::Unsupported)?
                .encode()
                .to_vec()),
            Expanded::Hybrid(ed, ml) => {
                let ml_sig = ml
                    .expanded_key()
                    .sign_deterministic(msg, &[])
                    .map_err(|_| KmsError::Unsupported)?;
                let mut sig = Vec::with_capacity(64 + ML_DSA_65_SIGNATURE_LEN);
                sig.extend_from_slice(&ed.sign(msg).to_bytes());
                sig.extend_from_slice(&ml_sig.encode());
                Ok(sig)
            }
            Expanded::Ed25519(ed) => Ok(ed.sign(msg).to_bytes().to_vec()),
            Expanded::Symmetric | Expanded::XWing(_) => Err(KmsError::Unsupported),
        }
    }

    /// HMAC-SHA-256 of `msg`.
    pub(crate) fn mac(&self, msg: &[u8]) -> Result<[u8; MAC_LEN], KmsError> {
        if self.spec != KeySpec::HmacSha256 {
            return Err(KmsError::Unsupported);
        }
        use hmac::{KeyInit as _, Mac as _};
        let mut m = hmac::Hmac::<sha2::Sha256>::new_from_slice(self.seed.expose())
            .expect("HMAC takes any key length");
        m.update(msg);
        Ok(m.finalize().into_bytes().into())
    }

    /// Whether `tag` is the HMAC-SHA-256 of `msg`, compared in constant time.
    pub(crate) fn verify_mac(&self, msg: &[u8], tag: &[u8]) -> Result<bool, KmsError> {
        if self.spec != KeySpec::HmacSha256 {
            return Err(KmsError::Unsupported);
        }
        use hmac::{KeyInit as _, Mac as _};
        let mut m = hmac::Hmac::<sha2::Sha256>::new_from_slice(self.seed.expose())
            .expect("HMAC takes any key length");
        m.update(msg);
        Ok(m.verify_slice(tag).is_ok())
    }

    /// AES-256-GCM: `nonce | ct | tag` under `aad`.
    pub(crate) fn aes_seal(
        &self,
        plaintext: &[u8],
        aad: &ls_crypto::aead::Aad,
    ) -> Result<Vec<u8>, KmsError> {
        if self.spec != KeySpec::Aes256Gcm {
            return Err(KmsError::Unsupported);
        }
        let sealed =
            ls_crypto::aead::seal(&self.seed, plaintext, aad).map_err(|_| KmsError::Rng)?;
        let mut out = Vec::with_capacity(AES_NONCE_LEN + sealed.ct.len());
        out.extend_from_slice(&sealed.nonce);
        out.extend_from_slice(&sealed.ct);
        Ok(out)
    }

    pub(crate) fn aes_open(
        &self,
        body: &[u8],
        aad: &ls_crypto::aead::Aad,
    ) -> Result<SecretBytes, KmsError> {
        if self.spec != KeySpec::Aes256Gcm {
            return Err(KmsError::Unsupported);
        }
        if body.len() < AES_NONCE_LEN + TAG_LEN {
            return Err(KmsError::Malformed);
        }
        let (nonce, ct) = body.split_at(AES_NONCE_LEN);
        let sealed = ls_crypto::aead::Sealed {
            nonce: nonce.try_into().expect("12 bytes"),
            ct: ct.to_vec(),
        };
        ls_crypto::aead::open(&self.seed, &sealed, aad).map_err(|_| KmsError::Integrity)
    }

    /// X-Wing: open `enc | ct | tag` with this key's private half.
    pub(crate) fn xwing_open(
        &self,
        body: &[u8],
        info: &[u8],
        aad: &[u8],
    ) -> Result<SecretBytes, KmsError> {
        let Expanded::XWing(sk) = &self.expanded else {
            return Err(KmsError::Unsupported);
        };
        if body.len() < XWING_ENC_LEN + TAG_LEN {
            return Err(KmsError::Malformed);
        }
        let (enc, rest) = body.split_at(XWING_ENC_LEN);
        let (ct, tag) = rest.split_at(rest.len() - TAG_LEN);
        let enc =
            <XWing as KemTrait>::EncappedKey::from_bytes(enc).map_err(|_| KmsError::Integrity)?;
        let tag = AeadTag::<AesGcm256>::from_bytes(tag).map_err(|_| KmsError::Integrity)?;
        let mut buf = Zeroizing::new(ct.to_vec());
        hpke::single_shot_open_inout_detached::<AesGcm256, HkdfSha256, XWing>(
            &OpModeR::Base,
            sk,
            &enc,
            info,
            InOutBuf::from(&mut buf[..]),
            aad,
            &tag,
        )
        .map_err(|_| KmsError::Integrity)?;
        Ok(SecretBytes::new(std::mem::take(&mut *buf)))
    }
}

/// X-Wing: seal `plaintext` to `public_key` (1216 bytes). Needs only the public key, so a client
/// can encrypt without the KMS. Returns `enc | ct | tag`.
pub(crate) fn xwing_seal(
    public_key: &[u8],
    plaintext: &[u8],
    info: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, KmsError> {
    let pk = <XWing as KemTrait>::PublicKey::from_bytes(public_key)
        .map_err(|_| KmsError::BadPublicKey)?;
    let mut rnd = Zeroizing::new([0u8; 64]);
    getrandom::fill(&mut rnd[..]).map_err(|_| KmsError::Rng)?;
    xwing_seal_with(&pk, plaintext, info, aad, &rnd[..])
}

fn xwing_seal_with(
    pk: &<XWing as KemTrait>::PublicKey,
    plaintext: &[u8],
    info: &[u8],
    aad: &[u8],
    rnd: &[u8],
) -> Result<Vec<u8>, KmsError> {
    let mut rng = FixedRng::new(rnd);
    let mut buf = Zeroizing::new(plaintext.to_vec());
    let (enc, tag) =
        hpke::single_shot_seal_inout_detached_with_rng::<AesGcm256, HkdfSha256, XWing>(
            &OpModeS::Base,
            pk,
            info,
            InOutBuf::from(&mut buf[..]),
            aad,
            &mut rng,
        )
        .map_err(|_| KmsError::Rng)?;
    if !rng.exactly_consumed() {
        return Err(KmsError::Rng);
    }
    let mut out = Vec::with_capacity(XWING_ENC_LEN + buf.len() + TAG_LEN);
    out.extend_from_slice(&enc.to_bytes());
    out.extend_from_slice(&buf[..]);
    out.extend_from_slice(&tag.to_bytes());
    Ok(out)
}

/// Whether `signature` (raw, without a token header) is a valid signature of `msg` by
/// `public_key` for `spec`. Needs no secret. The hybrid spec needs both halves to hold.
pub fn verify_with_public_key(
    spec: KeySpec,
    public_key: &[u8],
    msg: &[u8],
    signature: &[u8],
) -> Result<bool, KmsError> {
    if Some(public_key.len()) != spec.public_key_len() {
        return Err(KmsError::BadPublicKey);
    }
    if spec.signature_len().is_none() {
        return Err(KmsError::Unsupported);
    }
    if Some(signature.len()) != spec.signature_len() {
        return Ok(false);
    }
    Ok(match spec {
        KeySpec::MlDsa65 => ml_dsa_65_verify(public_key, msg, signature),
        KeySpec::MlDsa87 => {
            let Ok(vk) = EncodedVerifyingKey::<MlDsa87>::try_from(public_key) else {
                return Err(KmsError::BadPublicKey);
            };
            let vk = ml_dsa::VerifyingKey::<MlDsa87>::decode(&vk);
            ml_dsa::Signature::<MlDsa87>::try_from(signature)
                .map(|s| vk.verify(msg, &s).is_ok())
                .unwrap_or(false)
        }
        KeySpec::Ed25519 => ed25519_verify(public_key, msg, signature)?,
        KeySpec::Ed25519MlDsa65 => {
            let (ed_pk, ml_pk) = public_key.split_at(32);
            let (ed_sig, ml_sig) = signature.split_at(64);
            let ed_ok = ed25519_verify(ed_pk, msg, ed_sig)?;
            let ml_ok = ml_dsa_65_verify(ml_pk, msg, ml_sig);
            ed_ok && ml_ok
        }
        _ => return Err(KmsError::Unsupported),
    })
}

fn ml_dsa_65_verify(public_key: &[u8], msg: &[u8], signature: &[u8]) -> bool {
    let Ok(vk) = EncodedVerifyingKey::<MlDsa65>::try_from(public_key) else {
        return false;
    };
    let vk = ml_dsa::VerifyingKey::<MlDsa65>::decode(&vk);
    ml_dsa::Signature::<MlDsa65>::try_from(signature)
        .map(|s| vk.verify(msg, &s).is_ok())
        .unwrap_or(false)
}

fn ed25519_verify(public_key: &[u8], msg: &[u8], signature: &[u8]) -> Result<bool, KmsError> {
    let pk: [u8; 32] = public_key.try_into().map_err(|_| KmsError::BadPublicKey)?;
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk).map_err(|_| KmsError::BadPublicKey)?;
    let Ok(sig) = ed25519_dalek::Signature::from_slice(signature) else {
        return Ok(false);
    };
    Ok(vk.verify_strict(msg, &sig).is_ok())
}

#[cfg(test)]
pub(crate) fn xwing_seal_fixed(
    public_key: &[u8],
    plaintext: &[u8],
    info: &[u8],
    aad: &[u8],
    rnd: &[u8; 64],
) -> Result<Vec<u8>, KmsError> {
    let pk = <XWing as KemTrait>::PublicKey::from_bytes(public_key)
        .map_err(|_| KmsError::BadPublicKey)?;
    xwing_seal_with(&pk, plaintext, info, aad, rnd)
}
