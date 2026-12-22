//! A data key sealed with HPKE to an environment seal key (t7 design decision 1).
//!
//! The browser, CLI and SDK seal a version's DEK to the environment's public key; only the
//! gateway, which holds the private half, can open it. HPKE base mode (RFC 9180) with
//! HKDF-SHA256 and AES-256-GCM, and one of two KEMs, named by the header's `alg_id`:
//!
//! - `alg_id` 4, **X-Wing** (MLKEM768-X25519, `draft-connolly-cfrg-xwing-kem`, KEM id `0x647a`
//!   from `draft-ietf-hpke-pq`): the hybrid post-quantum KEM. An attacker must break both
//!   ML-KEM-768 (FIPS 203) and X25519 to open the data key, so a database copied today stays
//!   closed to a future quantum computer. Every seal key made from now on is an X-Wing key.
//! - `alg_id` 3, DHKEM(X25519, HKDF-SHA256): seal keys made before X-Wing. Still opened, never
//!   sealed to by clients any more (their signature is the older, classical one).
//!
//! Stored form:
//!
//! ```text
//! magic(2) "LS" | format_ver(1) = 1 | alg_id(1) | key_id(16) | enc | ct(32) | tag(16)
//! ```
//!
//! `enc` is 1120 bytes for X-Wing (1188 in all) and 32 for X25519 (100 in all).
//!
//! - `key_id` names the environment seal key (opaque 16 bytes chosen by the key's owner).
//! - `enc` is the HPKE encapsulated key.
//! - `info` = `org_id ‖ secret_id ‖ version(u32 BE) ‖ "dek-wrap"`, each field a big-endian
//!   `u16` length then its bytes (the [`ls_crypto::aead::Aad`] encoding), so the HPKE key
//!   schedule itself is bound to the version.
//! - AAD = the same length-prefixed AAD every A0-7 blob uses ([`crate::header`]): label, the 20
//!   header bytes, then the binding. Any change to the header (alg_id, key_id) or the binding
//!   fails authentication.
//!
//! The KMS-wrapped formats (`alg_id` 1 and 2, [`crate::WrappedDek`]) are unchanged; a reader
//! picks the opener by the header's `alg_id` byte.
//!
//! HPKE's only random input comes from OS randomness (`getrandom`, fallible): 32 bytes for the
//! X25519 ephemeral key (`DeriveKeyPair(ikmE)`, RFC 9180 section 4.1), 64 bytes for an X-Wing
//! encapsulation. An RNG failure is an error rather than a panic, and the seal refuses output if
//! the library asked for any other amount. The seed-taking function is private; only tests call
//! it with chosen bytes.

use crate::header::{self, Binding, HEADER_LEN, Header, KeyId, Purpose, TAG_LEN};
use crate::{DataKey, EnvelopeError};
use hpke::aead::{AeadTag, AesGcm256};
use hpke::inout::InOutBuf;
use hpke::kdf::HkdfSha256;
use hpke::kem::{Kem as KemTrait, X25519HkdfSha256, XWing};
use hpke::rand_core::{TryCryptoRng, TryRng};
use hpke::{Deserializable, OpModeR, OpModeS, Serializable};
use ls_crypto::SecretKey32;
use ls_crypto::aead::Aad;
use std::convert::Infallible;
use zeroize::Zeroizing;

/// Which KEM a seal key uses. Read from a public key's length or a blob's `alg_id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealKeyKind {
    /// X-Wing (ML-KEM-768 + X25519), hybrid post-quantum. `alg_id` 4. Every new key.
    XWing,
    /// DHKEM(X25519, HKDF-SHA256). `alg_id` 3. Keys made before X-Wing; open only.
    X25519,
}

impl SealKeyKind {
    /// The `alg_id` of a data key sealed to this kind of key.
    pub fn alg_id(self) -> u8 {
        match self {
            Self::XWing => header::ALG_HPKE_XWING_SHA256_AES256GCM,
            Self::X25519 => header::ALG_HPKE_X25519_SHA256_AES256GCM,
        }
    }

    /// The kind named by a blob's `alg_id`, if it is an HPKE one.
    pub fn from_alg_id(alg_id: u8) -> Option<Self> {
        match alg_id {
            header::ALG_HPKE_XWING_SHA256_AES256GCM => Some(Self::XWing),
            header::ALG_HPKE_X25519_SHA256_AES256GCM => Some(Self::X25519),
            _ => None,
        }
    }

    /// Length of a public key of this kind.
    pub fn public_key_len(self) -> usize {
        match self {
            Self::XWing => XWING_PUBLIC_KEY_LEN,
            Self::X25519 => X25519_PUBLIC_KEY_LEN,
        }
    }

    /// Length of the HPKE encapsulated key (`Nenc`).
    pub fn enc_len(self) -> usize {
        match self {
            Self::XWing => XWING_ENC_LEN,
            Self::X25519 => HPKE_ENC_LEN,
        }
    }

    /// Length of a data key sealed to a key of this kind: header, `enc`, the 32-byte DEK
    /// ciphertext and the tag.
    pub fn wrapped_dek_len(self) -> usize {
        HEADER_LEN + self.enc_len() + 32 + TAG_LEN
    }
}

/// Length of an X25519 public key.
pub const X25519_PUBLIC_KEY_LEN: usize = 32;
/// Length of an X-Wing public key (ML-KEM-768 encapsulation key, 1184, then X25519, 32).
pub const XWING_PUBLIC_KEY_LEN: usize = 1216;
/// Length of the HPKE encapsulated key for DHKEM(X25519, HKDF-SHA256).
pub const HPKE_ENC_LEN: usize = 32;
/// Length of an X-Wing ciphertext (the HPKE encapsulated key).
pub const XWING_ENC_LEN: usize = 1120;
/// Length of a DEK sealed to an X25519 key (`alg_id` 3).
pub const HPKE_WRAPPED_DEK_LEN: usize = HEADER_LEN + HPKE_ENC_LEN + 32 + TAG_LEN;
/// Length of a DEK sealed to an X-Wing key (`alg_id` 4).
pub const XWING_WRAPPED_DEK_LEN: usize = HEADER_LEN + XWING_ENC_LEN + 32 + TAG_LEN;

/// An environment seal key's public half. Not secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SealPublicKey {
    XWing(Box<<XWing as KemTrait>::PublicKey>),
    X25519(<X25519HkdfSha256 as KemTrait>::PublicKey),
}

impl SealPublicKey {
    /// A public key from its bytes; the kind follows from the length (1216 bytes is X-Wing, 32
    /// is X25519). Any other length, or an X-Wing key that fails ML-KEM's encapsulation-key
    /// check, is [`EnvelopeError::Integrity`]. A low-order X25519 key makes sealing fail.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, EnvelopeError> {
        match bytes.len() {
            XWING_PUBLIC_KEY_LEN => <XWing as KemTrait>::PublicKey::from_bytes(bytes)
                .map(|k| Self::XWing(Box::new(k)))
                .map_err(|_| EnvelopeError::Integrity),
            X25519_PUBLIC_KEY_LEN => <X25519HkdfSha256 as KemTrait>::PublicKey::from_bytes(bytes)
                .map(Self::X25519)
                .map_err(|_| EnvelopeError::Integrity),
            _ => Err(EnvelopeError::Integrity),
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::XWing(k) => k.to_bytes().to_vec(),
            Self::X25519(k) => k.to_bytes().to_vec(),
        }
    }

    pub fn kind(&self) -> SealKeyKind {
        match self {
            Self::XWing(_) => SealKeyKind::XWing,
            Self::X25519(_) => SealKeyKind::X25519,
        }
    }
}

/// An environment seal key's private half. Held only by the gateway (and, for an instant, by
/// the core that makes it). Both kinds are a 32-byte secret: an X-Wing decapsulation key is its
/// 32-byte seed, so the KMS wraps either the same way.
///
/// No `Debug`, `Display`, `Clone` or serde. The inner key is zeroized on drop.
pub enum SealPrivateKey {
    XWing(Box<<XWing as KemTrait>::PrivateKey>),
    X25519(<X25519HkdfSha256 as KemTrait>::PrivateKey),
}

impl SealPrivateKey {
    /// Take a private key of `kind` from its 32 raw bytes (e.g. after the KMS unwraps it). An
    /// X25519 key is clamped as RFC 7748 requires; an X-Wing key is expanded from the seed.
    /// `key` is zeroized when it drops here.
    pub fn from_secret(kind: SealKeyKind, key: SecretKey32) -> Self {
        match kind {
            SealKeyKind::XWing => Self::XWing(Box::new(
                <XWing as KemTrait>::PrivateKey::from_bytes(key.expose())
                    .expect("32 bytes is the X-Wing seed length"),
            )),
            SealKeyKind::X25519 => Self::X25519(
                <X25519HkdfSha256 as KemTrait>::PrivateKey::from_bytes(key.expose())
                    .expect("32 bytes is the X25519 private key length"),
            ),
        }
    }

    /// A fresh random X-Wing key from OS randomness (the kind every new seal key is).
    pub fn generate() -> Result<Self, EnvelopeError> {
        let seed = SecretKey32::random().map_err(|_| EnvelopeError::Seal)?;
        Ok(Self::from_secret(SealKeyKind::XWing, seed))
    }

    pub fn public_key(&self) -> SealPublicKey {
        match self {
            Self::XWing(k) => SealPublicKey::XWing(Box::new(XWing::sk_to_pk(k))),
            Self::X25519(k) => SealPublicKey::X25519(X25519HkdfSha256::sk_to_pk(k)),
        }
    }

    pub fn kind(&self) -> SealKeyKind {
        match self {
            Self::XWing(_) => SealKeyKind::XWing,
            Self::X25519(_) => SealKeyKind::X25519,
        }
    }
}

/// `info` for the HPKE key schedule: `org_id ‖ secret_id ‖ version ‖ purpose`, length-prefixed.
fn info(b: &Binding) -> Aad {
    Aad::new()
        .field(&b.org_id)
        .field(&b.secret_id)
        .field(&b.version.to_be_bytes())
        .field(b.purpose.label())
}

fn require_dek_wrap(b: &Binding) -> Result<(), EnvelopeError> {
    if b.purpose == Purpose::DekWrap {
        Ok(())
    } else {
        Err(EnvelopeError::Purpose)
    }
}

/// Seal `dek` to `recipient` for `binding` (purpose must be [`Purpose::DekWrap`]). `key_id`
/// names the recipient's seal key and goes into the header, with the `alg_id` of the
/// recipient's kind. Returns the stored form ([`SealKeyKind::wrapped_dek_len`] bytes).
pub fn seal_dek_hpke(
    dek: &DataKey,
    recipient: &SealPublicKey,
    key_id: KeyId,
    binding: &Binding,
) -> Result<Vec<u8>, EnvelopeError> {
    match recipient {
        SealPublicKey::XWing(pk) => {
            let mut rnd = Zeroizing::new([0u8; 64]);
            getrandom::fill(&mut rnd[..]).map_err(|_| EnvelopeError::Seal)?;
            seal_with::<XWing>(
                dek.expose(),
                pk,
                SealKeyKind::XWing,
                key_id,
                binding,
                &rnd[..],
            )
        }
        SealPublicKey::X25519(pk) => {
            let ikm_e = SecretKey32::random().map_err(|_| EnvelopeError::Seal)?;
            seal_with::<X25519HkdfSha256>(
                dek.expose(),
                pk,
                SealKeyKind::X25519,
                key_id,
                binding,
                ikm_e.expose(),
            )
        }
    }
}

/// The one sealing path. `rnd` is the only randomness HPKE uses (X25519: the ephemeral key is
/// `DeriveKeyPair(rnd)`, 32 bytes; X-Wing: the 64-byte encapsulation randomness); production
/// passes fresh OS randomness, only tests choose it.
fn seal_with<K: KemTrait>(
    dek: &[u8; 32],
    recipient: &K::PublicKey,
    kind: SealKeyKind,
    key_id: KeyId,
    binding: &Binding,
    rnd: &[u8],
) -> Result<Vec<u8>, EnvelopeError> {
    require_dek_wrap(binding)?;
    let header = Header::hpke_dek(kind, key_id).encode();
    let mut rng = IkmRng::new(rnd);
    // Encrypted in place: after a successful seal the buffer holds ciphertext; on failure it is
    // zeroized on drop.
    let mut buf = Zeroizing::new(*dek);
    let (enc, tag) = hpke::single_shot_seal_inout_detached_with_rng::<AesGcm256, HkdfSha256, K>(
        &OpModeS::Base,
        recipient,
        info(binding).as_bytes(),
        InOutBuf::from(&mut buf[..]),
        header::aad(&header, binding).as_bytes(),
        &mut rng,
    )
    .map_err(|_| EnvelopeError::Seal)?;
    if !rng.exactly_consumed() {
        return Err(EnvelopeError::Seal);
    }
    let mut out = Vec::with_capacity(kind.wrapped_dek_len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&enc.to_bytes());
    out.extend_from_slice(&buf[..]);
    out.extend_from_slice(&tag.to_bytes());
    debug_assert_eq!(out.len(), kind.wrapped_dek_len());
    Ok(out)
}

/// Open an HPKE-wrapped DEK with the environment's private key for `binding` (purpose must be
/// [`Purpose::DekWrap`]). Checks run in order: magic, format_ver, alg_id (which must be the
/// private key's kind), length, then HPKE decapsulation and AEAD authentication (which also
/// covers the header `key_id`).
///
/// Rebuild the [`DataKey`] with [`DataKey::from_parts`] and the payload's header key id.
pub fn open_dek_hpke(
    recipient: &SealPrivateKey,
    binding: &Binding,
    wrapped: &[u8],
) -> Result<SecretKey32, EnvelopeError> {
    require_dek_wrap(binding)?;
    let header = Header::parse_hpke(wrapped)?;
    if header.alg_id != recipient.kind().alg_id() {
        return Err(EnvelopeError::Integrity);
    }
    if wrapped.len() != recipient.kind().wrapped_dek_len() {
        return Err(EnvelopeError::Truncated);
    }
    match recipient {
        SealPrivateKey::XWing(sk) => open_with::<XWing>(sk, &header, binding, wrapped),
        SealPrivateKey::X25519(sk) => open_with::<X25519HkdfSha256>(sk, &header, binding, wrapped),
    }
}

fn open_with<K: KemTrait>(
    recipient: &K::PrivateKey,
    header: &Header,
    binding: &Binding,
    wrapped: &[u8],
) -> Result<SecretKey32, EnvelopeError> {
    let enc_len = wrapped.len() - HEADER_LEN - 32 - TAG_LEN;
    let (enc, rest) = wrapped[HEADER_LEN..].split_at(enc_len);
    let (ct, tag) = rest.split_at(32);
    let enc = K::EncappedKey::from_bytes(enc).map_err(|_| EnvelopeError::Integrity)?;
    let tag = AeadTag::<AesGcm256>::from_bytes(tag).map_err(|_| EnvelopeError::Integrity)?;
    let mut buf = Zeroizing::new([0u8; 32]);
    buf.copy_from_slice(ct);
    hpke::single_shot_open_inout_detached::<AesGcm256, HkdfSha256, K>(
        &OpModeR::Base,
        recipient,
        &enc,
        info(binding).as_bytes(),
        InOutBuf::from(&mut buf[..]),
        header::aad(&header.encode(), binding).as_bytes(),
        &tag,
    )
    .map_err(|_| EnvelopeError::Integrity)?;
    // `from_bytes` wipes its argument; `buf` is zeroized on drop as well.
    Ok(SecretKey32::from_bytes(*buf))
}

/// Hands HPKE exactly the bytes of `rnd`. Any other demand is recorded and makes the seal fail,
/// so a change in how the library draws randomness cannot silently weaken the key.
struct IkmRng<'a> {
    ikm: &'a [u8],
    used: usize,
    overdrawn: bool,
}

impl<'a> IkmRng<'a> {
    fn new(ikm: &'a [u8]) -> Self {
        Self {
            ikm,
            used: 0,
            overdrawn: false,
        }
    }

    fn exactly_consumed(&self) -> bool {
        !self.overdrawn && self.used == self.ikm.len()
    }
}

impl TryRng for IkmRng<'_> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        let end = self.used + dst.len();
        if end > self.ikm.len() {
            self.overdrawn = true;
            dst.fill(0);
        } else {
            dst.copy_from_slice(&self.ikm[self.used..end]);
            self.used = end;
        }
        Ok(())
    }
}

// Sound only because `seal_with` is given fresh OS randomness in production and refuses
// output when the library asked for more than it got.
impl TryCryptoRng for IkmRng<'_> {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::{ALG_AES_256_GCM, FormatField};
    use crate::{open_version, seal_version};
    use ls_crypto::SecretBytes;

    fn binding() -> Binding {
        Binding {
            org_id: [1; 16],
            secret_id: [2; 16],
            version: 7,
            purpose: Purpose::DekWrap,
        }
    }

    fn pair() -> (SealPrivateKey, SealPublicKey) {
        let sk = SealPrivateKey::generate().unwrap();
        let pk = sk.public_key();
        (sk, pk)
    }

    fn dek() -> DataKey {
        DataKey::from_parts(KeyId([9; 16]), SecretKey32::from_bytes([0x5a; 32]))
    }

    /// Compare keys without printing them on failure.
    fn same_key(a: &SecretKey32, b: &DataKey) -> bool {
        a.expose() == b.expose()
    }

    #[test]
    fn hpke_round_trip() {
        let (sk, pk) = pair();
        let d = dek();
        let w = seal_dek_hpke(&d, &pk, KeyId([3; 16]), &binding()).unwrap();
        assert_eq!(w.len(), XWING_WRAPPED_DEK_LEN);
        assert_eq!(w.len(), 1188);
        assert_eq!(
            Header::parse_hpke(&w),
            Ok(Header::hpke_dek(SealKeyKind::XWing, KeyId([3; 16])))
        );
        assert_eq!(w[3], 4);
        assert!(same_key(&open_dek_hpke(&sk, &binding(), &w).unwrap(), &d));
        // Fresh ephemeral key per seal.
        let w2 = seal_dek_hpke(&d, &pk, KeyId([3; 16]), &binding()).unwrap();
        assert_ne!(w[HEADER_LEN..], w2[HEADER_LEN..]);
    }

    #[test]
    fn hpke_wrong_binding_fails() {
        let (sk, pk) = pair();
        let w = seal_dek_hpke(&dek(), &pk, KeyId([3; 16]), &binding()).unwrap();
        let b = binding();
        for other in [
            Binding {
                org_id: [9; 16],
                ..b
            },
            Binding {
                secret_id: [9; 16],
                ..b
            },
            Binding { version: 8, ..b },
        ] {
            assert_eq!(
                open_dek_hpke(&sk, &other, &w).err(),
                Some(EnvelopeError::Integrity)
            );
        }
        let payload = Binding {
            purpose: Purpose::SecretPayload,
            ..b
        };
        assert_eq!(
            open_dek_hpke(&sk, &payload, &w).err(),
            Some(EnvelopeError::Purpose)
        );
        assert_eq!(
            seal_dek_hpke(&dek(), &pk, KeyId([3; 16]), &payload).err(),
            Some(EnvelopeError::Purpose)
        );
    }

    #[test]
    fn hpke_tampered_enc_ct_tag_fail() {
        let (sk, pk) = pair();
        let w = seal_dek_hpke(&dek(), &pk, KeyId([3; 16]), &binding()).unwrap();
        // Every byte of enc, ct and tag.
        for i in HEADER_LEN..w.len() {
            let mut t = w.clone();
            t[i] ^= 0x01;
            assert_eq!(
                open_dek_hpke(&sk, &binding(), &t).err(),
                Some(EnvelopeError::Integrity),
                "byte {i}"
            );
        }
    }

    #[test]
    fn hpke_tampered_header_aad_fails() {
        let (sk, pk) = pair();
        let w = seal_dek_hpke(&dek(), &pk, KeyId([3; 16]), &binding()).unwrap();
        // key_id bytes still parse, so only the AAD catches them.
        for i in 4..HEADER_LEN {
            let mut t = w.clone();
            t[i] ^= 0x80;
            assert_eq!(
                open_dek_hpke(&sk, &binding(), &t).err(),
                Some(EnvelopeError::Integrity),
                "header byte {i}"
            );
        }
        let mut t = w.clone();
        t[3] = ALG_AES_256_GCM;
        assert_eq!(
            open_dek_hpke(&sk, &binding(), &t).err(),
            Some(EnvelopeError::UnsupportedFormat {
                field: FormatField::Algorithm,
                value: ALG_AES_256_GCM
            })
        );
        let mut t = w.clone();
        t[2] = 2;
        assert!(matches!(
            open_dek_hpke(&sk, &binding(), &t),
            Err(EnvelopeError::UnsupportedFormat {
                field: FormatField::Version,
                ..
            })
        ));
        let mut t = w;
        t[0] = b'X';
        assert_eq!(
            open_dek_hpke(&sk, &binding(), &t).err(),
            Some(EnvelopeError::BadMagic)
        );
    }

    #[test]
    fn hpke_wrong_private_key_fails() {
        let (_, pk) = pair();
        let (other, _) = pair();
        let w = seal_dek_hpke(&dek(), &pk, KeyId([3; 16]), &binding()).unwrap();
        assert_eq!(
            open_dek_hpke(&other, &binding(), &w).err(),
            Some(EnvelopeError::Integrity)
        );
    }

    #[test]
    fn hpke_truncated_or_extended_input_fails() {
        let (sk, pk) = pair();
        let w = seal_dek_hpke(&dek(), &pk, KeyId([3; 16]), &binding()).unwrap();
        for n in 0..w.len() {
            let r = open_dek_hpke(&sk, &binding(), &w[..n]).err();
            assert_eq!(r, Some(EnvelopeError::Truncated), "len {n}");
        }
        let mut long = w;
        long.push(0);
        assert_eq!(
            open_dek_hpke(&sk, &binding(), &long).err(),
            Some(EnvelopeError::Truncated)
        );
    }

    #[test]
    fn hpke_low_order_public_key_refused() {
        // The all-zero point gives an all-zero DH output, which RFC 9180 requires refusing.
        let pk = SealPublicKey::from_bytes(&[0; 32]).unwrap();
        assert_eq!(
            seal_dek_hpke(&dek(), &pk, KeyId([3; 16]), &binding()).err(),
            Some(EnvelopeError::Seal)
        );
    }

    #[test]
    fn hpke_rng_seam_refuses_overdraw() {
        let ikm = [7u8; 32];
        let mut r = IkmRng::new(&ikm);
        let mut b = [0u8; 32];
        r.try_fill_bytes(&mut b).unwrap();
        assert!(r.exactly_consumed());
        r.try_fill_bytes(&mut [0u8; 1]).unwrap();
        assert!(!r.exactly_consumed());
    }

    /// The existing formats still work next to `alg_id` 3: a payload sealed with
    /// `seal_version` opens, a KMS-format wrapped DEK still parses, and neither opener accepts
    /// the other's `alg_id`.
    #[test]
    fn hpke_existing_formats_still_work() {
        let pb = Binding {
            purpose: Purpose::SecretPayload,
            ..binding()
        };
        let s = seal_version(&pb, &SecretBytes::new(b"value".to_vec())).unwrap();
        let (sk, pk) = pair();
        let w = seal_dek_hpke(s.dek(), &pk, KeyId([3; 16]), &binding()).unwrap();
        let dek = DataKey::from_parts(
            Header::parse(s.ciphertext()).unwrap().key_id,
            open_dek_hpke(&sk, &binding(), &w).unwrap(),
        );
        assert!(open_version(&dek, &pb, s.ciphertext()).unwrap().expose() == b"value");

        // A payload blob is not an HPKE-wrapped DEK, and vice versa.
        assert_eq!(
            open_dek_hpke(&sk, &binding(), s.ciphertext()).err(),
            Some(EnvelopeError::UnsupportedFormat {
                field: FormatField::Algorithm,
                value: ALG_AES_256_GCM
            })
        );
        assert_eq!(
            open_version(&dek, &pb, &w).err(),
            Some(EnvelopeError::UnsupportedFormat {
                field: FormatField::Algorithm,
                value: header::ALG_HPKE_XWING_SHA256_AES256GCM
            })
        );
        // The KMS wrapped-DEK parser refuses alg_id 4.
        assert!(matches!(
            crate::WrappedDek::from_bytes(w),
            Err(crate::WrapError::Format(EnvelopeError::UnsupportedFormat {
                field: FormatField::Algorithm,
                ..
            }))
        ));
    }

    /// Known-answer vectors (X25519, `alg_id` 3). `seal_with` is the production sealing path with the ephemeral
    /// input fixed; it is private and only this `cfg(test)` module passes a chosen value.
    mod kat {
        use super::*;

        #[derive(serde::Deserialize)]
        struct File {
            vectors: Vec<Vector>,
        }

        #[derive(serde::Deserialize)]
        struct Vector {
            name: String,
            sk_r: String,
            pk_r: String,
            ikm_e: String,
            key_id: String,
            org_id: String,
            secret_id: String,
            version: u32,
            dek: String,
            info: String,
            aad: String,
            wrapped: String,
        }

        fn arr<const N: usize>(h: &str) -> [u8; N] {
            hex::decode(h).unwrap().try_into().unwrap()
        }

        impl Vector {
            fn binding(&self) -> Binding {
                Binding {
                    org_id: arr(&self.org_id),
                    secret_id: arr(&self.secret_id),
                    version: self.version,
                    purpose: Purpose::DekWrap,
                }
            }
            fn sk(&self) -> SealPrivateKey {
                SealPrivateKey::from_secret(
                    SealKeyKind::X25519,
                    SecretKey32::from_bytes(arr(&self.sk_r)),
                )
            }
        }

        /// Generated independently by `vectors/gen_hpke_vectors.py` (RFC 9180 written out over
        /// pyca/cryptography X25519, HMAC-SHA256 and AESGCM), not by the code under test.
        fn vectors() -> Vec<Vector> {
            let f: File = serde_json::from_str(include_str!("../vectors/hpke-v1.json")).unwrap();
            assert!(f.vectors.len() >= 3, "vector file lost entries");
            f.vectors
        }

        #[test]
        fn hpke_kat_public_key_info_and_aad() {
            for v in vectors() {
                assert_eq!(
                    hex::encode(v.sk().public_key().to_bytes()),
                    v.pk_r,
                    "{}",
                    v.name
                );
                assert_eq!(
                    hex::encode(info(&v.binding()).as_bytes()),
                    v.info,
                    "{}",
                    v.name
                );
                let h = Header::hpke_dek(SealKeyKind::X25519, KeyId(arr(&v.key_id))).encode();
                assert_eq!(
                    hex::encode(header::aad(&h, &v.binding()).as_bytes()),
                    v.aad,
                    "{}",
                    v.name
                );
            }
        }

        #[test]
        fn hpke_kat_seal_matches_byte_for_byte() {
            for v in vectors() {
                let SealPublicKey::X25519(pk) =
                    SealPublicKey::from_bytes(&hex::decode(&v.pk_r).unwrap()).unwrap()
                else {
                    panic!("an X25519 vector");
                };
                let w = seal_with::<X25519HkdfSha256>(
                    &arr(&v.dek),
                    &pk,
                    SealKeyKind::X25519,
                    KeyId(arr(&v.key_id)),
                    &v.binding(),
                    &arr::<32>(&v.ikm_e),
                )
                .unwrap();
                assert_eq!(hex::encode(w), v.wrapped, "{}", v.name);
            }
        }

        #[test]
        fn hpke_kat_open_through_production_path() {
            for v in vectors() {
                let w = hex::decode(&v.wrapped).unwrap();
                let k = open_dek_hpke(&v.sk(), &v.binding(), &w).expect("KAT opens");
                assert!(
                    k.expose()[..] == hex::decode(&v.dek).unwrap()[..],
                    "{}: DEK mismatch",
                    v.name
                );
            }
        }
    }

    /// Older X25519 keys still seal and open (`alg_id` 3, 100 bytes), so values sealed before
    /// X-Wing keep opening.
    #[test]
    fn hpke_x25519_round_trip() {
        let sk = SealPrivateKey::from_secret(SealKeyKind::X25519, SecretKey32::random().unwrap());
        let pk = sk.public_key();
        assert_eq!(pk.kind(), SealKeyKind::X25519);
        assert_eq!(pk.to_bytes().len(), X25519_PUBLIC_KEY_LEN);
        let d = dek();
        let w = seal_dek_hpke(&d, &pk, KeyId([3; 16]), &binding()).unwrap();
        assert_eq!(w.len(), HPKE_WRAPPED_DEK_LEN);
        assert_eq!(w[3], 3);
        assert!(same_key(&open_dek_hpke(&sk, &binding(), &w).unwrap(), &d));
    }

    /// A key of one kind never opens a blob of the other, even from the same 32 secret bytes.
    #[test]
    fn hpke_kind_must_match_alg_id() {
        let secret = [0x21; 32];
        let x = SealPrivateKey::from_secret(SealKeyKind::X25519, SecretKey32::from_bytes(secret));
        let xw = SealPrivateKey::from_secret(SealKeyKind::XWing, SecretKey32::from_bytes(secret));
        let to_x = seal_dek_hpke(&dek(), &x.public_key(), KeyId([3; 16]), &binding()).unwrap();
        let to_xw = seal_dek_hpke(&dek(), &xw.public_key(), KeyId([3; 16]), &binding()).unwrap();
        assert_eq!(
            open_dek_hpke(&xw, &binding(), &to_x).err(),
            Some(EnvelopeError::Integrity)
        );
        assert_eq!(
            open_dek_hpke(&x, &binding(), &to_xw).err(),
            Some(EnvelopeError::Integrity)
        );
        // Relabelling the alg_id fails the same way (and the AAD covers the header anyway).
        let mut relabelled = to_xw.clone();
        relabelled[3] = 3;
        assert!(open_dek_hpke(&x, &binding(), &relabelled).is_err());
    }

    #[test]
    fn public_key_lengths_pick_the_kind() {
        let (_, pk) = pair();
        let bytes = pk.to_bytes();
        assert_eq!(bytes.len(), XWING_PUBLIC_KEY_LEN);
        assert_eq!(SealPublicKey::from_bytes(&bytes).unwrap(), pk);
        for n in [0, 31, 33, 1215, 1217] {
            assert_eq!(
                SealPublicKey::from_bytes(&vec![1; n]).err(),
                Some(EnvelopeError::Integrity),
                "len {n}"
            );
        }
    }

    /// X-Wing open vectors (`alg_id` 4), from `vectors/gen_xwing_hpke_vectors.py`: X-Wing and
    /// RFC 9180 written over pyca/cryptography and checked there against the X-Wing draft's own
    /// test vectors. The Rust side derives the same public key from the seed and opens each blob
    /// through the production path.
    mod xwing_kat {
        use super::*;

        #[derive(serde::Deserialize)]
        struct File {
            vectors: Vec<Vector>,
        }

        #[derive(serde::Deserialize)]
        struct Vector {
            name: String,
            sk_r: String,
            pk_r: String,
            key_id: String,
            org_id: String,
            secret_id: String,
            version: u32,
            dek: String,
            wrapped: String,
        }

        fn arr<const N: usize>(h: &str) -> [u8; N] {
            hex::decode(h).unwrap().try_into().unwrap()
        }

        fn vectors() -> Vec<Vector> {
            let f: File =
                serde_json::from_str(include_str!("../vectors/hpke-xwing-v1.json")).unwrap();
            assert!(f.vectors.len() >= 3, "vector file lost entries");
            f.vectors
        }

        #[test]
        fn xwing_kat_public_key_matches() {
            for v in vectors() {
                let sk = SealPrivateKey::from_secret(
                    SealKeyKind::XWing,
                    SecretKey32::from_bytes(arr(&v.sk_r)),
                );
                assert_eq!(
                    hex::encode(sk.public_key().to_bytes()),
                    v.pk_r,
                    "{}",
                    v.name
                );
            }
        }

        #[test]
        fn xwing_kat_open_through_production_path() {
            for v in vectors() {
                let sk = SealPrivateKey::from_secret(
                    SealKeyKind::XWing,
                    SecretKey32::from_bytes(arr(&v.sk_r)),
                );
                let b = Binding {
                    org_id: arr(&v.org_id),
                    secret_id: arr(&v.secret_id),
                    version: v.version,
                    purpose: Purpose::DekWrap,
                };
                let w = hex::decode(&v.wrapped).unwrap();
                assert_eq!(
                    Header::parse_hpke(&w).unwrap().key_id,
                    KeyId(arr(&v.key_id))
                );
                let k = open_dek_hpke(&sk, &b, &w).expect("KAT opens");
                assert!(
                    k.expose()[..] == hex::decode(&v.dek).unwrap()[..],
                    "{}: DEK mismatch",
                    v.name
                );
                let other = Binding {
                    version: v.version.wrapping_add(1),
                    ..b
                };
                assert!(open_dek_hpke(&sk, &other, &w).is_err());
            }
        }
    }
}
