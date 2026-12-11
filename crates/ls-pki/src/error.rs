//! Errors. None carries key material or request contents.

/// What went wrong. The messages are safe to show to the caller of the API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The operating system's random number generator failed.
    Rng,
    /// A key, seed or public key has the wrong shape for its algorithm.
    BadKey,
    /// The signer refused to sign.
    Sign,
    /// A signature failed the check by the second implementation. Never returned to a caller as
    /// a signed object: it means a fault, and the object is thrown away.
    CrossCheck,
    /// The algorithm is not one Locksmith signs or accepts.
    UnsupportedAlgorithm,
    /// DER or PEM that does not parse.
    Encoding(String),
    /// A certificate request whose signature does not check (no proof the requester holds the key).
    BadRequestSignature,
    /// A name, a validity period or an extension that breaks a rule. The text says which.
    Invalid(String),
    /// The request asks for something the issuing authority's constraints do not allow.
    NotPermitted(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Rng => f.write_str("the random number generator failed"),
            Error::BadKey => f.write_str("the key is not valid for its algorithm"),
            Error::Sign => f.write_str("signing failed"),
            Error::CrossCheck => f.write_str("the signature failed its independent check"),
            Error::UnsupportedAlgorithm => f.write_str("unsupported signature algorithm"),
            Error::Encoding(m) => write!(f, "malformed encoding: {m}"),
            Error::BadRequestSignature => {
                f.write_str("the certificate request's signature does not verify")
            }
            Error::Invalid(m) => f.write_str(m),
            Error::NotPermitted(m) => write!(f, "not permitted: {m}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<der::Error> for Error {
    fn from(e: der::Error) -> Self {
        Error::Encoding(e.to_string())
    }
}
