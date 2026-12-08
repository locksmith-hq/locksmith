//! Org invite tokens (T6 design decision 9).
//!
//! An invite link is a bearer credential. A token is 32 random bytes as base64url text (43
//! characters, no padding); only its SHA-256 is stored, and an invite is found again by hashing
//! what was presented. The token carries 256 random bits, so a plain SHA-256 is enough (no
//! password-hashing work is needed). Neither type has `Debug`, `Display` or `Clone`, and a token
//! is never logged.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use secrecy::{ExposeSecret, SecretString};
use serde::de::{self, Deserializer, Visitor};
use serde::{Deserialize, Serialize, Serializer};
use sha2::{Digest, Sha256};

/// Length of a token's text: base64url of 32 bytes without padding.
const TOKEN_CHARS: usize = 43;

/// The SHA-256 of a token's text: what the `invites.token_hash` column holds.
pub type TokenHash = [u8; 32];

fn hash(token: &str) -> TokenHash {
    Sha256::digest(token.as_bytes()).into()
}

/// A freshly minted invite token, returned once in the create response.
pub struct InviteToken(SecretString);

impl InviteToken {
    /// A new token and the hash to store. `None` when the random source fails.
    pub fn mint() -> Option<(Self, TokenHash)> {
        let random = ls_crypto::SecretKey32::random().ok()?;
        let token = SecretString::from(URL_SAFE_NO_PAD.encode(random.expose()));
        let token_hash = hash(token.expose_secret());
        Some((Self(token), token_hash))
    }
}

impl InviteToken {
    /// The token's text, for the one place that shows a token outside a response body: the
    /// self-hosted setup link, printed once in the logs ([`crate::install`], decision SH-4).
    pub(crate) fn link_text(&self) -> &str {
        self.0.expose_secret()
    }
}

impl Serialize for InviteToken {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.0.expose_secret())
    }
}

/// The request field that carries a presented invite token, read straight into a `SecretString`.
pub struct PresentedInvite(SecretString);

impl PresentedInvite {
    /// The hash to look the invite up by, or `None` for anything not shaped like a token.
    pub fn hash(&self) -> Option<TokenHash> {
        let token = self.0.expose_secret();
        let well_formed = token.len() == TOKEN_CHARS
            && token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        well_formed.then(|| hash(token))
    }
}

impl<'de> Deserialize<'de> for PresentedInvite {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = PresentedInvite;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a string")
            }
            fn visit_str<E: de::Error>(self, s: &str) -> Result<PresentedInvite, E> {
                Ok(PresentedInvite(SecretString::from(s)))
            }
        }
        d.deserialize_str(V)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn presented(token: &str) -> PresentedInvite {
        PresentedInvite(SecretString::from(token))
    }

    #[test]
    fn hash_is_the_sha256_of_the_token_text() {
        // SHA-256("abc"), FIPS 180-2 appendix B.1.
        assert_eq!(
            hex::encode(hash("abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn a_minted_token_is_43_characters_and_hashes_to_what_is_stored() {
        let (token, stored) = InviteToken::mint().unwrap();
        let text = token.0.expose_secret().to_owned();
        assert_eq!(text.len(), 43);
        assert_eq!(presented(&text).hash(), Some(stored));
    }

    #[test]
    fn only_43_base64url_characters_are_a_token() {
        assert!(presented(&"A".repeat(43)).hash().is_some());
        assert!(
            presented(&format!("{}-_", "a9".repeat(20) + "Z"))
                .hash()
                .is_some()
        );
        for bad in [
            String::new(),
            "A".repeat(42),
            "A".repeat(44),
            format!("{}=", "A".repeat(42)),
            format!("{}+", "A".repeat(42)),
        ] {
            assert!(presented(&bad).hash().is_none(), "{bad}");
        }
    }
}
