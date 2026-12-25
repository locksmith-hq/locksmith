//! What a command answers when it fails. The text is for the user and never holds a token, code or server body.

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// The request itself is wrong, such as an address that is not one.
    BadRequest,
    /// The user or the sign-in service said no.
    Denied,
    /// Nobody is signed in, or the sign-in ended.
    SignedOut,
    /// The server, the browser or the keystore could not be reached.
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Error {
    pub kind: Kind,
    pub message: String,
}

pub type Result<T> = std::result::Result<T, Error>;

pub fn err(kind: Kind, message: impl Into<String>) -> Error {
    Error {
        kind,
        message: message.into(),
    }
}

pub fn signed_out() -> Error {
    err(Kind::SignedOut, "Sign in to continue.")
}
