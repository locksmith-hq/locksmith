//! The messages of the SSH agent protocol (RFC 9987) that a login needs: listing keys, signing, and OpenSSH's
//! `session-bind@openssh.com`, which says which server a connection reached.

use crate::key::PublicKey;
use crate::wire::{Malformed, Reader, put};

/// Largest message taken, its length not counted. A login is well under it; OpenSSH's own limit is 256 KiB.
pub const MAX_MESSAGE: usize = 16 * 1024;

const FAILURE: u8 = 5;
const SUCCESS: u8 = 6;
const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;
const SIGN_REQUEST: u8 = 13;
const SIGN_RESPONSE: u8 = 14;
const EXTENSION: u8 = 27;

const SESSION_BIND: &[u8] = b"session-bind@openssh.com";

/// What `ssh` says about the server it reached: the server's key and its signature over the session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionBind {
    pub host_key: Vec<u8>,
    pub session_id: Vec<u8>,
    pub signature: Vec<u8>,
    /// The connection is for the server to use (agent forwarding), not for this login.
    pub forwarding: bool,
}

/// A message from `ssh`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// Which keys are there?
    List,
    /// Sign `data` with `key`.
    Sign {
        key: Vec<u8>,
        data: Vec<u8>,
    },
    Bind(SessionBind),
    /// Anything else, such as adding or removing a key: answered with [`failure`].
    Other,
}

impl Request {
    /// A message without its length.
    pub fn parse(message: &[u8]) -> Result<Self, Malformed> {
        let mut r = Reader::new(message);
        Ok(match r.byte()? {
            REQUEST_IDENTITIES => Self::List,
            SIGN_REQUEST => {
                let key = r.string()?.to_vec();
                let data = r.string()?.to_vec();
                // Flags choose the hash of an RSA signature; the key here is Ed25519.
                r.u32()?;
                r.end()?;
                Self::Sign { key, data }
            }
            EXTENSION if r.string()? == SESSION_BIND => {
                let host_key = r.string()?.to_vec();
                let session_id = r.string()?.to_vec();
                let signature = r.string()?.to_vec();
                let forwarding = r.boolean()?;
                r.end()?;
                Self::Bind(SessionBind {
                    host_key,
                    session_id,
                    signature,
                    forwarding,
                })
            }
            _ => Self::Other,
        })
    }
}

fn message(kind: u8, body: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut inner = vec![kind];
    body(&mut inner);
    let mut out = Vec::with_capacity(inner.len() + 4);
    put(&mut out, &inner);
    out
}

/// "No", with no reason: the protocol has none. Every answer here has its length in front.
pub fn failure() -> Vec<u8> {
    message(FAILURE, |_| {})
}

pub fn success() -> Vec<u8> {
    message(SUCCESS, |_| {})
}

/// The keys, each with the name `ssh -v` shows.
pub fn identities<'a>(keys: impl IntoIterator<Item = (&'a PublicKey, &'a str)>) -> Vec<u8> {
    let mut list = Vec::new();
    let mut n = 0u32;
    for (key, name) in keys {
        put(&mut list, key.blob());
        put(&mut list, name.as_bytes());
        n += 1;
    }
    message(IDENTITIES_ANSWER, |out| {
        out.extend_from_slice(&n.to_be_bytes());
        out.extend_from_slice(&list);
    })
}

/// A signature the gateway made ([`crate::login::Checked::sign`]).
pub fn signed(signature: &[u8]) -> Vec<u8> {
    message(SIGN_RESPONSE, |out| put(out, signature))
}
