//! The kinds of keys that the recorder knows by their form, whatever they are called. The desktop app looks for the ones it
//! was told of with the same forms (`apps/desktop/src-tauri/src/findings/left.rs`), and includes only this file, so it uses
//! nothing of the rest.

/// What only one kind of key looks like, and what that kind is called.
pub const KINDS: [(&str, &str); 11] = [
    (PRIVATE_KEY, r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    ("aws-access-key-id", r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    (
        "github-token",
        r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})",
    ),
    ("gitlab-token", r"\bglpat-[A-Za-z0-9_-]{20,}"),
    ("slack-token", r"\bxox[abposr]-[0-9]+-[A-Za-z0-9-]{10,}"),
    ("stripe-live-key", r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}"),
    ("anthropic-api-key", r"\bsk-ant-[A-Za-z0-9_-]{30,}"),
    (
        "openai-api-key",
        r"\bsk-(?:proj|svcacct)-[A-Za-z0-9_-]{30,}",
    ),
    ("gcp-api-key", r"\bAIza[A-Za-z0-9_-]{35}\b"),
    ("npm-token", r"\bnpm_[A-Za-z0-9]{36}\b"),
    (
        "locksmith-token",
        r"\bls(?:k|e|w|uk|sk|rec|enr)_[A-Za-z0-9_-]{24,}",
    ),
];
pub const PRIVATE_KEY: &str = "private-key";

/// The keys that AWS prints in its documentation end like this, and are in the tests of many programs. They open nothing.
pub fn is_printed(value: &str) -> bool {
    value.ends_with("EXAMPLE") || value.ends_with("EXAMPLEKEY")
}
