//! SSH logins an agent makes without holding the key (roadmap `docs/design/ssh-for-agents.md`).
//!
//! The agent's own `ssh` connects to the server and asks an SSH agent socket to sign its login. `smith` is that socket
//! and holds no key; the gateway holds the key and signs one login after checking what it is for. This crate has the
//! parts both sides share, with no I/O:
//!
//! - [`key`]: public keys as OpenSSH writes them, and the private key ([`PrivateKey`]), Ed25519 only;
//! - [`agent`]: the messages of the SSH agent protocol (RFC 9987) that a login needs;
//! - [`login`]: what a login request says, and whether it may be signed ([`login::check`]).
//!
//! What makes a signature worth nothing elsewhere: the signed bytes name the session, and the server signed that same
//! session with its own key. [`login::check`] accepts a request only when that server key is the one saved for the
//! server, so the agent cannot turn a signature for one server into a login on another.

pub mod agent;
pub mod key;
pub mod login;
mod wire;

pub use key::{KeyError, PrivateKey, PublicKey};
pub use wire::Malformed;
