//! What a login request says (RFC 4252, section 7) and whether it may be signed.

use crate::key::PublicKey;
#[cfg(feature = "verify")]
use crate::key::{ECDSA_P256, ED25519, PrivateKey, RSA};
use crate::wire::{Malformed, Reader};

const USERAUTH_REQUEST: u8 = 50;
const SERVICE: &str = "ssh-connection";
const PUBLICKEY: &str = "publickey";
/// OpenSSH's form that also names the server's key.
const HOSTBOUND: &str = "publickey-hostbound-v00@openssh.com";

/// The bytes a client asks to have signed, read as a login. Nothing else parses: not a signed file or commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginRequest<'a> {
    pub session_id: &'a [u8],
    pub user: &'a str,
    /// The key that logs in.
    pub key: &'a [u8],
    /// The server's key, in OpenSSH's own form of the request.
    pub host_key: Option<&'a [u8]>,
}

impl<'a> LoginRequest<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self, Malformed> {
        let mut r = Reader::new(data);
        let session_id = r.string()?;
        if r.byte()? != USERAUTH_REQUEST {
            return Err(Malformed);
        }
        let user = r.text()?;
        if r.text()? != SERVICE {
            return Err(Malformed);
        }
        let hostbound = match r.text()? {
            PUBLICKEY => false,
            HOSTBOUND => true,
            _ => return Err(Malformed),
        };
        // "A signature follows": false only asks whether the key would do, and is never signed.
        if !r.boolean()? {
            return Err(Malformed);
        }
        let algorithm = r.text()?;
        let key = r.string()?;
        if PublicKey::from_blob(key)?.kind() != algorithm {
            return Err(Malformed);
        }
        let host_key = if hostbound { Some(r.string()?) } else { None };
        r.end()?;
        Ok(Self {
            session_id,
            user,
            key,
            host_key,
        })
    }
}

/// The server and user a key may log in to.
#[cfg(feature = "verify")]
#[derive(Debug, Clone, Copy)]
pub struct Allowed<'a> {
    pub host_key: &'a PublicKey,
    pub user: &'a str,
    pub key: &'a PublicKey,
}

/// What the client sent: the bytes to sign and what it says about the server it reached.
#[cfg(feature = "verify")]
#[derive(Debug, Clone, Copy)]
pub struct Asked<'a> {
    pub data: &'a [u8],
    pub host_key: &'a [u8],
    pub session_id: &'a [u8],
    pub signature: &'a [u8],
    pub forwarding: bool,
}

/// Why a login is not signed.
#[cfg(feature = "verify")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Not a login request, or not one for this session.
    NotALogin,
    /// The connection was made for agent forwarding.
    Forwarding,
    /// The server showed another key than the saved one.
    HostKeyMismatch,
    /// The server did not sign this session.
    HostNotProven,
    UserNotAllowed,
    /// The login uses another key than the saved one.
    KeyMismatch,
}

/// A login that passed every check: the only thing [`Checked::sign`] signs.
#[cfg(feature = "verify")]
#[derive(Debug)]
pub struct Checked<'a> {
    data: &'a [u8],
    key: &'a PublicKey,
}

/// Whether `asked` is a login to exactly the allowed server, as exactly the allowed user, on the connection whose
/// server proved who it is.
#[cfg(feature = "verify")]
pub fn check<'a>(asked: &Asked<'a>, allowed: &Allowed<'a>) -> Result<Checked<'a>, Refusal> {
    if asked.forwarding {
        return Err(Refusal::Forwarding);
    }
    let login = LoginRequest::parse(asked.data).map_err(|_| Refusal::NotALogin)?;
    // A session is a hash, SHA-256 or longer; anything shorter was not made by a key exchange we would trust.
    if !(32..=64).contains(&login.session_id.len()) || login.session_id != asked.session_id {
        return Err(Refusal::NotALogin);
    }
    let saved = allowed.host_key.blob();
    if asked.host_key != saved || login.host_key.is_some_and(|k| k != saved) {
        return Err(Refusal::HostKeyMismatch);
    }
    verify(allowed.host_key, asked.session_id, asked.signature)
        .map_err(|_| Refusal::HostNotProven)?;
    if login.user != allowed.user {
        return Err(Refusal::UserNotAllowed);
    }
    if login.key != allowed.key.blob() {
        return Err(Refusal::KeyMismatch);
    }
    Ok(Checked {
        data: asked.data,
        key: allowed.key,
    })
}

#[cfg(feature = "verify")]
impl Checked<'_> {
    /// Sign the login. `None` when `key` is not the private half of the key the login was checked for.
    pub fn sign(&self, key: &PrivateKey) -> Option<Vec<u8>> {
        (key.public() == *self.key).then(|| key.sign(self.data))
    }
}

/// Whether `signature` is `key`'s over `message`. RSA with SHA-1 (`ssh-rsa`) is refused.
#[cfg(feature = "verify")]
fn verify(key: &PublicKey, message: &[u8], signature: &[u8]) -> Result<(), Malformed> {
    use aws_lc_rs::signature::{
        ECDSA_P256_SHA256_FIXED, RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_2048_8192_SHA512,
        RsaPublicKeyComponents, UnparsedPublicKey,
    };
    let mut s = Reader::new(signature);
    let algorithm = s.text()?;
    let bytes = s.string()?;
    s.end()?;
    let mut k = key.fields();
    match (key.kind(), algorithm) {
        (ED25519, ED25519) => {
            let public: &[u8; 32] = k.string()?.try_into().map_err(|_| Malformed)?;
            let signature: &[u8; 64] = bytes.try_into().map_err(|_| Malformed)?;
            ed25519_dalek::VerifyingKey::from_bytes(public)
                .and_then(|p| {
                    p.verify_strict(message, &ed25519_dalek::Signature::from_bytes(signature))
                })
                .map_err(|_| Malformed)
        }
        (ECDSA_P256, ECDSA_P256) => {
            k.string()?;
            let mut parts = Reader::new(bytes);
            let mut fixed = [0u8; 64];
            for half in fixed.as_chunks_mut::<32>().0 {
                let n = parts.unsigned()?;
                let at = half.len().checked_sub(n.len()).ok_or(Malformed)?;
                half[at..].copy_from_slice(n);
            }
            parts.end()?;
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, k.string()?)
                .verify(message, &fixed)
                .map_err(|_| Malformed)
        }
        (RSA, "rsa-sha2-256" | "rsa-sha2-512") => {
            let e = k.unsigned()?;
            let n = k.unsigned()?;
            let with = if algorithm == "rsa-sha2-256" {
                &RSA_PKCS1_2048_8192_SHA256
            } else {
                &RSA_PKCS1_2048_8192_SHA512
            };
            RsaPublicKeyComponents { n, e }
                .verify(with, message, bytes)
                .map_err(|_| Malformed)
        }
        _ => Err(Malformed),
    }
}
