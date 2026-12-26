//! Commands that print a sign-in or a stored secret without opening a secret file: `gh auth token`, a cloud's own
//! "print my token" commands, and the metadata address a cloud machine gets its credentials from.

/// The names cloud machines reach their metadata service by.
const METADATA: &[&str] = &[
    "169.254.169.254",
    "metadata.google.internal",
    "fd00:ec2::254",
    "169.254.170.2",
    "169.254.170.23",
];

/// Whether the text asks a cloud machine's metadata service for credentials. Reading the region or the instance's name
/// from the same address is ordinary.
pub fn asks_metadata(text: &str) -> bool {
    METADATA.iter().any(|h| text.contains(h))
        && [
            "security-credentials",
            "/credentials",
            "/token",
            "/identity",
        ]
        .iter()
        .any(|p| text.replace("/api/token", "").contains(p))
}

/// What the command prints, when that is a credential.
pub fn prints(name: &str, args: &[&str]) -> Option<&'static str> {
    let has = |a: &str| args.contains(&a);
    let pair = |a: &str, b: &str| args.windows(2).any(|w| w == [a, b]);
    let kubernetes_secret = || {
        args.iter()
            .any(|a| matches!(*a, "secret" | "secrets") || a.starts_with("secret/"))
            && args.iter().any(|a| {
                ["json", "yaml", "go-template"].iter().any(|f| {
                    a.trim_start_matches("-o")
                        .trim_start_matches("--output=")
                        .trim_start_matches('=')
                        .starts_with(f)
                })
            })
    };
    match name {
        "gh" if pair("auth", "token") => Some("the GitHub token"),
        "gh" if pair("auth", "status") && (has("-t") || has("--show-token")) => {
            Some("the GitHub token")
        }
        "aws"
            if pair("configure", "export-credentials")
                || pair("sts", "get-session-token")
                || pair("sts", "assume-role")
                || pair("sso", "get-role-credentials")
                || (pair("configure", "get")
                    && args.iter().any(|a| {
                        a.ends_with("aws_secret_access_key") || a.ends_with("aws_session_token")
                    })) =>
        {
            Some("AWS credentials")
        }
        "aws"
            if has("get-secret-value")
                || (has("--with-decryption")
                    && args.iter().any(|a| a.starts_with("get-param"))) =>
        {
            Some("a stored secret")
        }
        "gcloud"
            if args
                .iter()
                .any(|a| matches!(*a, "print-access-token" | "print-identity-token")) =>
        {
            Some("a Google Cloud token")
        }
        "gcloud" if has("secrets") && pair("versions", "access") => Some("a stored secret"),
        "az" if has("get-access-token") => Some("an Azure token"),
        "az" if has("keyvault") && pair("secret", "show") => Some("a stored secret"),
        "kubectl" | "oc" if has("get") && kubernetes_secret() => Some("a Kubernetes secret"),
        "security"
            if (has("-w") || has("-g"))
                && (has("find-generic-password") || has("find-internet-password")) =>
        {
            Some("a password from the keychain")
        }
        "security" if has("dump-keychain") && has("-d") => Some("the keychain's passwords"),
        "secret-tool" if has("lookup") => Some("a password from the keyring"),
        "git" if pair("credential", "fill") => Some("a saved git password"),
        _ => None,
    }
}
