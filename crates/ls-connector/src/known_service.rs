//! Which service a key is for, told from its first letters.

/// Known services by the start of their keys, as in `packages/service-catalog` (a test of the desktop app compares them). The API learns only the service's name
/// and lets agents use the key at that service's address.
pub const KNOWN_SERVICES: &[(&str, &[&str])] = &[
    (
        "github",
        &["ghp_", "github_pat_", "gho_", "ghu_", "ghs_", "ghr_"],
    ),
    ("gitlab", &["glpat-"]),
    ("anthropic", &["sk-ant-"]),
    ("openai", &["sk-proj-", "sk-svcacct-", "sk-"]),
    ("stripe", &["sk_live_", "sk_test_", "rk_live_", "rk_test_"]),
    ("slack", &["xoxb-", "xoxp-", "xoxe-"]),
    ("sendgrid", &["SG."]),
    ("resend", &["re_"]),
    ("huggingface", &["hf_"]),
    ("npm", &["npm_"]),
    ("linear", &["lin_api_"]),
    ("groq", &["gsk_"]),
    ("digitalocean", &["dop_v1_"]),
];

/// The service whose keys start like `value`.
pub fn known_service(value: &[u8]) -> Option<&'static str> {
    KNOWN_SERVICES
        .iter()
        .flat_map(|(id, starts)| starts.iter().map(move |s| (*id, s.as_bytes())))
        .filter(|(_, s)| value.starts_with(s) && value.len() > s.len())
        .max_by_key(|(_, s)| s.len())
        .map(|(id, _)| id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_longest_start_decides_and_a_start_alone_is_no_key() {
        assert_eq!(known_service(b"sk-ant-abc"), Some("anthropic"));
        assert_eq!(known_service(b"sk-abc"), Some("openai"));
        assert_eq!(known_service(b"ghp_"), None);
        assert_eq!(known_service(b"hunter2"), None);
    }
}
