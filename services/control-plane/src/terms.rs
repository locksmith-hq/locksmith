//! Terms of service acceptance: which version of the terms a user accepted, and when.
//!
//! An install that has terms of its own (Locksmith Cloud) names their current version and address with
//! [`crate::config::ENV_TERMS_VERSION`] and [`crate::config::ENV_TERMS_URL`]. `GET /v1/me` then says which version
//! the user accepted, the console asks a user who has not accepted the current one, and `POST /v1/me/terms`
//! records the version and the time on the user's row (migration 0100). With neither set (a self-hosted install,
//! whose operator has their own arrangement with their users) nothing is asked or recorded.
//!
//! Acceptance is asked in the console only: the API, the CLI and agents keep working, so new terms never stop
//! anyone from reading or exporting their secrets.

/// The terms this install asks users to accept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Terms {
    /// The current version, as the terms page shows it (`2027-02-01`).
    pub version: String,
    /// Where the terms are published.
    pub url: String,
}

/// The longest version name.
pub const MAX_VERSION_CHARS: usize = 64;

/// A version name the API stores: 1 to 64 letters, digits, `.`, `_` or `-`.
pub fn is_version(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= MAX_VERSION_CHARS
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

#[cfg(test)]
mod tests {
    use super::is_version;

    #[test]
    fn a_version_is_a_short_plain_name() {
        for ok in ["2027-02-01", "v1", "1.2.0", "tos_2027"] {
            assert!(is_version(ok), "{ok}");
        }
        let long = "a".repeat(65);
        for bad in ["", " 1", "1 2", "v1/2", "<b>", long.as_str()] {
            assert!(!is_version(bad), "{bad}");
        }
    }
}
