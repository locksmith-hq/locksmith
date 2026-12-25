//! Public keys as OpenSSH writes them, and the one kind of private key that logs in: Ed25519.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64, STANDARD_NO_PAD as B64_NO_PAD};
use ed25519_dalek::SigningKey;
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::wire::{Malformed, Reader, put};

pub(crate) const ED25519: &str = "ssh-ed25519";
pub(crate) const ECDSA_P256: &str = "ecdsa-sha2-nistp256";
pub(crate) const RSA: &str = "ssh-rsa";

/// Largest public key read: an RSA key of 8192 bits is about 1 KB.
const MAX_BLOB: usize = 2048;

/// A public key, checked to be of a kind this crate knows and well formed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    kind: &'static str,
    blob: Vec<u8>,
}

impl PublicKey {
    /// The key in its wire form.
    pub fn from_blob(blob: &[u8]) -> Result<Self, Malformed> {
        if blob.len() > MAX_BLOB {
            return Err(Malformed);
        }
        let mut r = Reader::new(blob);
        let kind = match r.text()? {
            ED25519 => {
                if r.string()?.len() != 32 {
                    return Err(Malformed);
                }
                ED25519
            }
            ECDSA_P256 => {
                let curve = r.text()?;
                let point = r.string()?;
                if curve != "nistp256" || point.len() != 65 || point[0] != 4 {
                    return Err(Malformed);
                }
                ECDSA_P256
            }
            RSA => {
                r.unsigned()?;
                // 2048 bits and more: less is not safe, and OpenSSH refuses less than 1024.
                if r.unsigned()?.len() < 256 {
                    return Err(Malformed);
                }
                RSA
            }
            _ => return Err(Malformed),
        };
        r.end()?;
        Ok(Self {
            kind,
            blob: blob.to_vec(),
        })
    }

    /// A line of `authorized_keys`, `known_hosts` without its host, or a `.pub` file: the kind, the key and any comment.
    pub fn parse(line: &str) -> Result<Self, Malformed> {
        let mut words = line.split_ascii_whitespace();
        let (Some(kind), Some(key)) = (words.next(), words.next()) else {
            return Err(Malformed);
        };
        if key.len() > MAX_BLOB * 2 {
            return Err(Malformed);
        }
        let found = Self::from_blob(&B64.decode(key).map_err(|_| Malformed)?)?;
        if found.kind == kind {
            Ok(found)
        } else {
            Err(Malformed)
        }
    }

    /// `ssh-ed25519`, `ecdsa-sha2-nistp256` or `ssh-rsa`.
    pub fn kind(&self) -> &'static str {
        self.kind
    }

    pub fn blob(&self) -> &[u8] {
        &self.blob
    }

    /// `SHA256:…`, as `ssh-keygen -l` shows it.
    pub fn fingerprint(&self) -> String {
        format!("SHA256:{}", B64_NO_PAD.encode(Sha256::digest(&self.blob)))
    }

    /// The parts after the kind.
    #[cfg(feature = "verify")]
    pub(crate) fn fields(&self) -> Reader<'_> {
        let mut r = Reader::new(&self.blob);
        // Checked when the key was made.
        let _ = r.string();
        r
    }
}

/// `ssh-ed25519 AAAA…`: one form for one key, with no comment.
impl std::fmt::Display for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.kind, B64.encode(&self.blob))
    }
}

/// Why a private key can't be used. Says nothing of the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyError {
    /// Not a private key in OpenSSH's format.
    Malformed,
    /// It needs a passphrase.
    Passphrase,
    /// A private key of a kind other than Ed25519.
    Unsupported,
}

impl From<Malformed> for KeyError {
    fn from(_: Malformed) -> Self {
        Self::Malformed
    }
}

impl std::fmt::Display for KeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Malformed => "not an OpenSSH private key",
            Self::Passphrase => "the private key has a passphrase",
            Self::Unsupported => "the private key is not Ed25519",
        })
    }
}

impl std::error::Error for KeyError {}

const BEGIN: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
const END: &str = "-----END OPENSSH PRIVATE KEY-----";
const MAGIC: &[u8] = b"openssh-key-v1\0";
/// Largest file read. An Ed25519 key is about 400 bytes; an RSA key of 16384 bits, to be named as unsupported, 13 KB.
const MAX_FILE: usize = 16 * 1024;
/// With no cipher the private part is padded to this.
const BLOCK: usize = 8;

/// An Ed25519 private key. Wiped when dropped; no `Debug`, `Display` or `Clone`.
pub struct PrivateKey(SigningKey);

impl PrivateKey {
    /// The key of a random 32-byte seed.
    pub fn from_seed(seed: &Zeroizing<[u8; 32]>) -> Self {
        Self(SigningKey::from_bytes(seed))
    }

    /// Read a file `ssh-keygen` wrote without a passphrase.
    pub fn from_openssh(file: &[u8]) -> Result<Self, KeyError> {
        if file.len() > MAX_FILE {
            return Err(KeyError::Malformed);
        }
        let text = std::str::from_utf8(file).map_err(|_| KeyError::Malformed)?;
        let body = text
            .trim()
            .strip_prefix(BEGIN)
            .and_then(|t| t.strip_suffix(END))
            .ok_or(KeyError::Malformed)?;
        // Room for all of it, so no copy is left behind by a buffer that grew.
        let mut packed = Zeroizing::new(Vec::with_capacity(body.len()));
        packed.extend(body.bytes().filter(|b| !b.is_ascii_whitespace()));
        let mut bytes = Zeroizing::new(Vec::with_capacity(packed.len()));
        B64.decode_vec(&*packed, &mut bytes)
            .map_err(|_| KeyError::Malformed)?;

        let mut r = Reader::new(&bytes);
        if r.take(MAGIC.len())? != MAGIC {
            return Err(KeyError::Malformed);
        }
        let cipher = r.string()?;
        let kdf = r.string()?;
        r.string()?;
        if cipher != b"none" || kdf != b"none" {
            return Err(KeyError::Passphrase);
        }
        if r.u32()? != 1 {
            return Err(KeyError::Malformed);
        }
        r.string()?;
        let mut private = Reader::new(r.string()?);
        r.end()?;
        if private.u32()? != private.u32()? {
            return Err(KeyError::Malformed);
        }
        if private.string()? != ED25519.as_bytes() {
            return Err(KeyError::Unsupported);
        }
        let public = private.string()?;
        // The seed, then the public key again.
        let pair = private.string()?;
        let _comment = private.string()?;
        let padded = private.rest();
        let seed: &[u8; 32] = pair.first_chunk().ok_or(KeyError::Malformed)?;
        let key = Self(SigningKey::from_bytes(seed));
        let own = key.0.verifying_key().to_bytes();
        if pair.len() != 64
            || pair[32..] != own
            || public != own
            || padded.len() >= BLOCK
            || !padded.iter().zip(1u8..).all(|(p, n)| *p == n)
        {
            return Err(KeyError::Malformed);
        }
        Ok(key)
    }

    /// The file `ssh-keygen` would write without a passphrase. `check` is any random number.
    pub fn to_openssh(&self, comment: &str, check: u32) -> Zeroizing<String> {
        let public = self.public();
        let own = self.0.verifying_key().to_bytes();
        let mut private = Zeroizing::new(Vec::with_capacity(256 + comment.len()));
        private.extend_from_slice(&check.to_be_bytes());
        private.extend_from_slice(&check.to_be_bytes());
        put(&mut private, ED25519.as_bytes());
        put(&mut private, &own);
        let mut pair = Zeroizing::new([0u8; 64]);
        pair[..32].copy_from_slice(self.0.as_bytes());
        pair[32..].copy_from_slice(&own);
        put(&mut private, &*pair);
        put(&mut private, comment.as_bytes());
        for n in 1u8.. {
            if private.len().is_multiple_of(BLOCK) {
                break;
            }
            private.push(n);
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(256 + private.len()));
        bytes.extend_from_slice(MAGIC);
        put(&mut bytes, b"none");
        put(&mut bytes, b"none");
        put(&mut bytes, b"");
        bytes.extend_from_slice(&1u32.to_be_bytes());
        put(&mut bytes, public.blob());
        put(&mut bytes, &private);
        let mut body = Zeroizing::new(String::with_capacity(bytes.len() * 4 / 3 + 4));
        B64.encode_string(&*bytes, &mut body);
        let mut out = Zeroizing::new(String::with_capacity(body.len() * 71 / 70 + 80));
        out.push_str(BEGIN);
        out.push('\n');
        let mut rest = body.as_str();
        while !rest.is_empty() {
            let (line, more) = rest.split_at(rest.len().min(70));
            out.push_str(line);
            out.push('\n');
            rest = more;
        }
        out.push_str(END);
        out.push('\n');
        out
    }

    pub fn public(&self) -> PublicKey {
        let mut blob = Vec::with_capacity(51);
        put(&mut blob, ED25519.as_bytes());
        put(&mut blob, self.0.verifying_key().as_bytes());
        PublicKey {
            kind: ED25519,
            blob,
        }
    }

    /// A signature in SSH's form: its kind and its bytes.
    #[cfg(feature = "verify")]
    pub(crate) fn sign(&self, data: &[u8]) -> Vec<u8> {
        use ed25519_dalek::Signer as _;
        let mut out = Vec::with_capacity(83);
        put(&mut out, ED25519.as_bytes());
        put(&mut out, &self.0.sign(data).to_bytes());
        out
    }
}
