//! The KMS token formats: ciphertexts, signatures and MACs all start with one 25-byte header.
//!
//! ```text
//! magic(2) "LK" | format(1) = 1 | kind(1) | alg_id(1) | key_version(4, u32 BE) | key_id(16) | body
//! ```
//!
//! - `kind` is 1 for a ciphertext, 2 for a signature, 3 for a MAC, so a token of one kind is
//!   never read as another.
//! - `alg_id` is the key's [`KeySpec::alg_id`]; `key_id` and `key_version` name the exact key
//!   version that made the token, so a key can be rotated and old tokens still open (or verify)
//!   with the version that made them.
//!
//! Bodies:
//!
//! - AES-256-GCM ciphertext: `nonce(12) | ct | tag(16)`. AAD: [`aad`] (label, the header, the
//!   caller's context), so changing any header byte or the context fails authentication.
//! - X-Wing ciphertext: `enc(1120) | ct | tag(16)`, HPKE base mode. `info` is the label and the
//!   header, the AAD the caller's context.
//! - Signature: the raw signature (for the hybrid spec, Ed25519's 64 bytes then ML-DSA-65's; for
//!   ECDSA `r | s`, 32 bytes each).
//!   The signature covers the message only, so anyone can check it with the public key and a
//!   standard library; the header only says which key version made it.
//! - MAC: the 32-byte HMAC-SHA-256 tag over the message.

use crate::KmsError;
use crate::spec::KeySpec;
use ls_crypto::aead::Aad;

pub const MAGIC: [u8; 2] = *b"LK";
pub const FORMAT_V1: u8 = 1;
pub const HEADER_LEN: usize = 25;

/// The label every KMS AAD and HPKE `info` starts with.
pub const LABEL: &[u8] = b"locksmith-kms-v1";

/// What a token holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    Ciphertext,
    Signature,
    Mac,
}

impl TokenKind {
    fn byte(self) -> u8 {
        match self {
            TokenKind::Ciphertext => 1,
            TokenKind::Signature => 2,
            TokenKind::Mac => 3,
        }
    }

    fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(TokenKind::Ciphertext),
            2 => Some(TokenKind::Signature),
            3 => Some(TokenKind::Mac),
            _ => None,
        }
    }
}

/// The header of a token. Not secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenHeader {
    pub kind: TokenKind,
    pub spec: KeySpec,
    pub key_version: u32,
    pub key_id: [u8; 16],
}

impl TokenHeader {
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut h = [0u8; HEADER_LEN];
        h[..2].copy_from_slice(&MAGIC);
        h[2] = FORMAT_V1;
        h[3] = self.kind.byte();
        h[4] = self.spec.alg_id();
        h[5..9].copy_from_slice(&self.key_version.to_be_bytes());
        h[9..].copy_from_slice(&self.key_id);
        h
    }

    /// Read the header of `token`. Checks, in order: length, magic, format, kind, alg_id and a
    /// non-zero version. Says nothing about the body.
    pub fn parse(token: &[u8]) -> Result<Self, KmsError> {
        if token.len() < HEADER_LEN {
            return Err(KmsError::Malformed);
        }
        if token[..2] != MAGIC || token[2] != FORMAT_V1 {
            return Err(KmsError::Malformed);
        }
        let kind = TokenKind::from_byte(token[3]).ok_or(KmsError::Malformed)?;
        let spec = KeySpec::from_alg_id(token[4]).ok_or(KmsError::Malformed)?;
        let key_version = u32::from_be_bytes(token[5..9].try_into().expect("4 bytes"));
        if key_version == 0 {
            return Err(KmsError::Malformed);
        }
        let key_id: [u8; 16] = token[9..HEADER_LEN].try_into().expect("16 bytes");
        Ok(Self {
            kind,
            spec,
            key_version,
            key_id,
        })
    }
}

/// The AAD (AES) or the HPKE `info` binding: the label and the header, then (AES only) the
/// caller's context. Every field is length-prefixed, so no two inputs encode the same.
pub fn aad(header: &[u8; HEADER_LEN], context: &[u8]) -> Aad {
    Aad::new().field(LABEL).field(header).field(context)
}

pub fn info(header: &[u8; HEADER_LEN]) -> Aad {
    Aad::new().field(LABEL).field(header)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header() -> TokenHeader {
        TokenHeader {
            kind: TokenKind::Ciphertext,
            spec: KeySpec::XWing,
            key_version: 7,
            key_id: [9; 16],
        }
    }

    #[test]
    fn header_round_trips() {
        let h = header();
        let bytes = h.encode();
        assert_eq!(&bytes[..3], b"LK\x01");
        assert_eq!(TokenHeader::parse(&bytes), Ok(h));
    }

    #[test]
    fn header_refuses_bad_bytes() {
        let good = header().encode();
        assert_eq!(TokenHeader::parse(&good[..24]), Err(KmsError::Malformed));
        for (i, v) in [(0, b'X'), (2, 2), (3, 0), (3, 9), (4, 0), (4, 200)] {
            let mut b = good;
            b[i] = v;
            assert_eq!(TokenHeader::parse(&b), Err(KmsError::Malformed), "byte {i}");
        }
        let mut zero = good;
        zero[5..9].copy_from_slice(&0u32.to_be_bytes());
        assert_eq!(TokenHeader::parse(&zero), Err(KmsError::Malformed));
    }

    #[test]
    fn aad_differs_by_context() {
        let h = header().encode();
        assert_ne!(aad(&h, b"a").as_bytes(), aad(&h, b"b").as_bytes());
        assert_ne!(aad(&h, b"").as_bytes(), info(&h).as_bytes());
    }
}
