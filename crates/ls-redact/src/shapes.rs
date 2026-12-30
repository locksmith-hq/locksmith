//! The secret-shape scanner every telemetry exit runs (observability design, "Secret redaction,
//! enforced in code", layer 3). Pure text in, text out: no `tracing` or OpenTelemetry types, so
//! every sink (the console, JSON stdout, log files, the in-memory ring, OTLP) and every export
//! path (the diagnostics export API, `smith support-bundle`) reuses the same rules. It lives
//! here, in an Apache-2.0 crate, so the `smith` CLI can scan a support bundle with it; the
//! services reach it as `ls_service::telemetry::redact`.
//!
//! Two rules, applied to every event and span:
//! - **Deny-listed names.** A field or attribute whose name contains one of [`DENY_SUBSTRINGS`]
//!   has its whole value replaced with [`REDACTED`], whatever the value looks like. Names that end
//!   in `_id` / `.id` / `_ids` (`secret_id`, `api_key_id`, `credential.id`) and `critical_flow`
//!   are identifiers, not secrets, and stay.
//! - **Secret shapes.** Every message and string value is scanned for credentials that are
//!   recognisable by their form: bearer and basic authorization values, JWTs, PEM blocks, cloud
//!   and Git provider key formats, Locksmith's own token prefixes, URL userinfo, sensitive query
//!   parameters and `name=value` / `name: value` pairs whose name is deny-listed. Each match
//!   becomes [`REDACTED`] (a prefix such as `Bearer ` or `?token=` is kept for readability).
//!
//! An operator can add names and patterns with [`EXTRA_ENV`]; nothing can remove the built-in
//! ones, so secret values stay redacted whatever the settings.
//!
//! Personal data is a separate, switchable rule: unless [`PERSONAL_DATA_ENV`] is `true`, fields
//! named for an email address or a client IP address ([`PERSONAL_NAMES`]) are redacted like
//! secrets, and email addresses are cut out of messages and values
//! ([`Redactor::with_personal_data`]).

use std::borrow::Cow;
use std::sync::LazyLock;

use aho_corasick::{AhoCorasick, AhoCorasickKind};
use regex::{Captures, Regex};

/// What a redacted value is replaced with.
pub const REDACTED: &str = "[REDACTED]";

/// Extra deny-listed names and patterns, comma-separated: a plain entry is a name substring
/// (case-insensitive, like the built-in list), an entry starting with `re:` is a regular
/// expression whose matches are redacted in every message and value (write a comma inside a
/// pattern as `\x2c`). Entries only add to the built-in rules.
pub const EXTRA_ENV: &str = "LOCKSMITH_LOG_REDACT_FIELDS";

/// `true` lets user emails and client IP addresses into the logs (for an investigation); anything
/// else, or unset, keeps them out. Secret values are redacted either way.
pub const PERSONAL_DATA_ENV: &str = "LOCKSMITH_LOG_PERSONAL_DATA";

/// Field names that carry personal data: an email address or the client's IP address. A name
/// matches when it equals one of these or ends in `.` or `_` and one of them (`user.email`,
/// `invitee_email`, `client.address`, `client_ip`), case-insensitive.
pub const PERSONAL_NAMES: [&str; 8] = [
    "email",
    "ip",
    "client.address",
    "client_address",
    "client_ip",
    "source.address",
    "remote_addr",
    "user_agent",
];

/// A field or attribute whose lower-cased name contains one of these is always redacted
/// (unless it names an identifier, see [`Redactor::is_denied_name`]).
pub const DENY_SUBSTRINGS: [&str; 12] = [
    "password",
    "secret",
    "token",
    "key",
    "authorization",
    "cookie",
    "plaintext",
    "value",
    "dsn",
    "private",
    "seed",
    "otp",
];

fn any_of(words: &[&str]) -> AhoCorasick {
    AhoCorasick::builder()
        .ascii_case_insensitive(true)
        .kind(Some(AhoCorasickKind::DFA))
        .build(words)
        .expect("built-in names")
}
static DENIED: LazyLock<AhoCorasick> = LazyLock::new(|| any_of(&DENY_SUBSTRINGS));
static PERSONAL: LazyLock<AhoCorasick> = LazyLock::new(|| any_of(&PERSONAL_NAMES));

/// Names that contain a deny-listed word but carry no secret.
const ALLOWED_NAMES: [&str; 1] = ["critical_flow"];

/// Query parameter names that carry a credential although no deny-listed word is in them.
const SENSITIVE_QUERY_NAMES: [&str; 8] = [
    "code",
    "sig",
    "signature",
    "auth",
    "session",
    "x-amz-signature",
    "x-amz-credential",
    "jwt",
];

/// Locksmith's own secret token prefixes: daemon and proxy tokens (`lsk_`), enrollment secrets
/// (`lse_`), workload handles (`lsw_`), the gateway's short-lived tokens (`lsst_`), OAuth
/// authorization codes (`lsac_`), Kubernetes cluster tokens (`lskc_`) and API keys of users (`lsuk_`) and service accounts
/// (`lssk_`). OAuth client ids (`lsc_`) are public and not listed.
pub const LOCKSMITH_TOKEN_PREFIXES: [&str; 8] = [
    "lsk_", "lse_", "lsw_", "lsst_", "lsac_", "lskc_", "lsuk_", "lssk_",
];

/// The built-in shapes. A `keep` capture group, when present and matched, survives in front of
/// the redaction marker, and an `after` group behind it.
static SHAPES: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    let locksmith = LOCKSMITH_TOKEN_PREFIXES
        .iter()
        .map(|p| p.trim_end_matches('_'))
        .collect::<Vec<_>>()
        .join("|");
    [
        // PEM blocks (keys, certificates); an unterminated block is redacted to the end.
        r"-----BEGIN [A-Z0-9 ]+-----(?s:.*?)(?:-----END [A-Z0-9 ]+-----|\z)".to_owned(),
        // Authorization header values.
        r"(?i)(?P<keep>\b(?:bearer|basic)\s+)[A-Za-z0-9._~+/=\-]{8,}".to_owned(),
        // JWTs and JWS/JWE compact forms (a base64url JSON header starts with `eyJ`).
        r"\beyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{2,}(?:\.[A-Za-z0-9_\-]*){0,3}".to_owned(),
        // AWS access key ids.
        r"\b(?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[A-Z0-9]{16}\b".to_owned(),
        // GitHub tokens.
        r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{22,})".to_owned(),
        // Slack tokens.
        r"\bxox[abposre]-[A-Za-z0-9\-]{10,}".to_owned(),
        r"\bxapp-[A-Za-z0-9\-]{10,}".to_owned(),
        // Stripe secret and restricted keys, and webhook signing secrets.
        r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,}".to_owned(),
        r"\bwhsec_[A-Za-z0-9+/=]{10,}".to_owned(),
        // Locksmith's own tokens (a short display prefix such as `lsk_1234abcd` stays).
        format!(r"\b(?:{locksmith})_[A-Za-z0-9_\-]{{16,}}"),
    ]
    .iter()
    .map(|p| Regex::new(p).expect("built-in redaction pattern"))
    .collect()
});

/// URL userinfo (`https://user:pass@host`, `https://token@host`).
static USERINFO: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?P<keep>\b[A-Za-z][A-Za-z0-9+.\-]*://)[^/\s@?#]+(?P<after>@)")
        .expect("userinfo pattern")
});

/// Whether [`USERINFO`] can match: a few in a thousand long texts have it, and the pattern begins with any letter, so
/// looking for it takes as long as for all the other shapes.
fn may_have_userinfo(text: &str) -> bool {
    text.match_indices("://").any(|(i, sep)| {
        let rest = &text[i + sep.len()..];
        let ends = |c: char| matches!(c, '/' | '@' | '?' | '#') || c.is_whitespace();
        rest.find(ends)
            .is_some_and(|end| rest[end..].starts_with('@'))
    })
}

/// `?name=value` / `&name=value` in URLs and query strings.
static QUERY_PARAM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?P<keep>[?&;](?P<name>[A-Za-z0-9_.\-\[\]]+)=)(?P<value>[^&#\s"'<>]*)"#)
        .expect("query pattern")
});

/// The `name=` / `name:` / `"name":` that starts a pair in free text and `Debug` output. Only
/// the name and separator are matched, so a pair inside another pair's value is still seen.
static PAIR_START: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\b(?P<name>[A-Za-z_][A-Za-z0-9_.\-]*)"?\s*(?:=|:)\s*"#).expect("pair pattern")
});

/// The length of the value at the start of `rest`: a quoted string (to its closing quote, or the
/// end), a bracketed `Debug` value with an optional type name in front (`Some("…")`,
/// `[11, 22, …]`, `Wrapper(…)`, `Config { … }`, to the matching bracket, or the end), or a bare
/// word.
fn value_len(rest: &str) -> usize {
    match rest.chars().next() {
        Some(q @ ('"' | '\'')) => quoted_len(rest, q),
        _ => {
            // A type name in front of a bracket (`Some(`, `SecretString(`, `Config {`).
            let name = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == ':'))
                .unwrap_or(rest.len());
            let gap = rest[name..].len() - rest[name..].trim_start_matches(' ').len();
            let open = name + gap;
            match rest[open..].chars().next() {
                // `Some(`, `[`, `Wrapper(` touch their bracket; a struct is `Config {`.
                Some('(' | '[' | '{') if gap == 0 => open + bracketed_len(&rest[open..]),
                Some('{') if name > 0 => open + bracketed_len(&rest[open..]),
                _ => rest
                    .find(|c: char| c.is_whitespace() || ",;&})]\"'".contains(c))
                    .unwrap_or(rest.len()),
            }
        }
    }
}

/// The length of the quoted string at the start of `rest` (quote `q`), or all of `rest`.
fn quoted_len(rest: &str, q: char) -> usize {
    let mut escaped = false;
    for (i, c) in rest.char_indices().skip(1) {
        if escaped {
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == q {
            return i + c.len_utf8();
        }
    }
    rest.len()
}

/// The length of the bracketed value at the start of `rest`, to its matching bracket (quoted
/// brackets do not count), or all of `rest` when it never closes.
fn bracketed_len(rest: &str) -> usize {
    let mut depth = 0usize;
    let mut i = 0;
    while i < rest.len() {
        let c = rest[i..].chars().next().unwrap_or(' ');
        match c {
            '"' | '\'' => {
                i += quoted_len(&rest[i..], c);
                continue;
            }
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return i + 1;
                }
            }
            _ => {}
        }
        i += c.len_utf8();
    }
    rest.len()
}

/// Whether a value holds nothing but redaction markers inside its quotes, brackets and type
/// name (`"[REDACTED]"`, `Some("[REDACTED]")`), so it is already safe.
fn only_markers(value: &str) -> bool {
    if !value.contains(REDACTED) {
        return false;
    }
    let rest = value.replace(REDACTED, "");
    let body = rest.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_' || c == ':');
    !body.chars().any(|c| c.is_alphanumeric())
}

/// Whether a pair's name names an authorization header, whose value is a scheme word followed
/// by the credential (`Token …`, `Digest …`, `AWS4-HMAC-SHA256 Credential=…`).
fn is_authorization_name(name: &str) -> bool {
    name.to_ascii_lowercase().contains("authorization")
}

/// An email address in free text.
static EMAIL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}\b")
        .expect("email pattern")
});

/// The scanner, with the operator's extra names and patterns.
#[derive(Debug, Default, Clone)]
pub struct Redactor {
    extra_names: Vec<String>,
    extra_patterns: Vec<Regex>,
    /// Whether emails and client addresses may stay ([`PERSONAL_DATA_ENV`]); off by default.
    personal_data: bool,
}

/// Whether `name` (lower-cased) names a personal-data field ([`PERSONAL_NAMES`]).
pub fn is_personal_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let lower = lower.strip_prefix("r#").unwrap_or(&lower);
    PERSONAL_NAMES.iter().any(|p| {
        lower == *p
            || lower
                .strip_suffix(p)
                .is_some_and(|head| head.ends_with('.') || head.ends_with('_'))
    })
}

/// Whether a [`PERSONAL_DATA_ENV`] value turns personal data on: `true` or `1`, any case.
pub fn personal_data_enabled(value: Option<&str>) -> bool {
    value.is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1"))
}

/// An entry of [`EXTRA_ENV`] that could not be used (only its position, never its text).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidEntry(pub usize);

impl Redactor {
    /// The built-in rules only.
    pub fn new() -> Self {
        Self::default()
    }

    /// The built-in rules plus the entries of a [`EXTRA_ENV`]-style list. Entries that do not
    /// parse are skipped and returned, so the caller can warn without echoing them.
    pub fn with_extra(list: &str) -> (Self, Vec<InvalidEntry>) {
        let mut r = Self::default();
        let mut invalid = Vec::new();
        for (i, entry) in list.split(',').map(str::trim).enumerate() {
            if entry.is_empty() {
                continue;
            }
            if let Some(pattern) = entry.strip_prefix("re:") {
                match Regex::new(pattern) {
                    Ok(re) if !pattern.is_empty() => r.extra_patterns.push(re),
                    _ => invalid.push(InvalidEntry(i)),
                }
            } else {
                r.extra_names.push(entry.to_ascii_lowercase());
            }
        }
        (r, invalid)
    }

    /// The built-in rules plus [`EXTRA_ENV`] and [`PERSONAL_DATA_ENV`] from the process
    /// environment.
    pub fn from_env() -> (Self, Vec<InvalidEntry>) {
        let (r, invalid) = Self::with_extra(&std::env::var(EXTRA_ENV).unwrap_or_default());
        let personal = personal_data_enabled(std::env::var(PERSONAL_DATA_ENV).ok().as_deref());
        (r.with_personal_data(personal), invalid)
    }

    /// Let personal data (emails, client IP addresses) through when `on`; redact it when not
    /// (the default).
    pub fn with_personal_data(mut self, on: bool) -> Self {
        self.personal_data = on;
        self
    }

    /// Whether personal data is let through.
    pub fn personal_data(&self) -> bool {
        self.personal_data
    }

    /// Whether a field or attribute named `name` must have its value replaced whole.
    pub fn is_denied_name(&self, name: &str) -> bool {
        // Most names in a text are ordinary ones, and this is asked for each.
        let may_be = DENIED.is_match(name)
            || !self.extra_names.is_empty()
            || !self.personal_data && PERSONAL.is_match(name);
        if !may_be {
            return false;
        }
        let lower = name.to_ascii_lowercase();
        let lower = lower.strip_prefix("r#").unwrap_or(&lower);
        if !self.personal_data && is_personal_name(lower) {
            return true;
        }
        if ALLOWED_NAMES.contains(&lower)
            || lower.ends_with("_id")
            || lower.ends_with(".id")
            || lower.ends_with("_ids")
        {
            return false;
        }
        DENY_SUBSTRINGS.iter().any(|d| lower.contains(d))
            || self.extra_names.iter().any(|d| lower.contains(d.as_str()))
    }

    /// Whether a URL query parameter with this name carries a credential: a denied name, or one that does so only in
    /// a query (`sig`, `code`).
    pub fn is_denied_query_name(&self, name: &str) -> bool {
        self.is_denied_name(name)
            || SENSITIVE_QUERY_NAMES.contains(&name.to_ascii_lowercase().as_str())
    }

    /// `value` as it may leave the process when it is the value of the field `name`.
    pub fn redact_field<'a>(&self, name: &str, value: &'a str) -> Cow<'a, str> {
        if self.is_denied_name(name) {
            Cow::Borrowed(REDACTED)
        } else {
            self.scrub(value)
        }
    }

    /// `text` with every secret shape replaced. Borrowed when nothing matched.
    pub fn scrub<'a>(&self, text: &'a str) -> Cow<'a, str> {
        let mut out = Cow::Borrowed(text);
        for re in SHAPES.iter() {
            replace(&mut out, re, keep_then_marker);
        }
        if may_have_userinfo(&out) {
            replace(&mut out, &USERINFO, keep_then_marker);
        }
        for re in &self.extra_patterns {
            replace(&mut out, re, keep_then_marker);
        }
        replace(&mut out, &QUERY_PARAM, |c: &Captures<'_>| {
            if self.is_denied_query_name(&c["name"])
                && !c["value"].is_empty()
                && !already_redacted(&c["value"])
            {
                format!("{}{REDACTED}", &c["keep"])
            } else {
                c[0].to_owned()
            }
        });
        if let Some(o) = self.redact_pairs(&out) {
            out = Cow::Owned(o);
        }
        if !self.personal_data {
            // `git@host:org/repo` is an SSH remote, not a person.
            replace(&mut out, &EMAIL, |c: &Captures<'_>| {
                if c[0].starts_with("git@") {
                    c[0].to_owned()
                } else {
                    REDACTED.to_owned()
                }
            });
        }
        out
    }
}

impl Redactor {
    /// `text` with the value of every deny-listed `name=value` pair replaced, or `None`.
    fn redact_pairs(&self, text: &str) -> Option<String> {
        let mut out = String::new();
        let mut last = 0;
        for c in PAIR_START.captures_iter(text) {
            let whole = c.get(0)?;
            if whole.start() < last || !self.is_denied_name(&c["name"]) {
                continue;
            }
            let rest = &text[whole.end()..];
            let value = &rest[..value_len(rest)];
            let after = &rest[value.len()..];
            // `crate::path` is a path, not a pair.
            if value.starts_with(':') || value.trim_matches(['"', '\'']).is_empty() {
                continue;
            }
            let bare = !value.starts_with(['"', '\'']) && !value.ends_with([')', ']', '}']);
            // An authorization value is a scheme word and then the credential, to the end of
            // the line: the scheme stays and everything after it goes.
            if bare && is_authorization_name(&c["name"]) {
                let line_end = after.find(['\n', '\r']).unwrap_or(after.len());
                let credential = after[..line_end].trim();
                if !credential.is_empty() {
                    if !only_markers(credential) {
                        let start = whole.end() + value.len();
                        let gap = after.len() - after.trim_start().len();
                        out.push_str(&text[last..start + gap]);
                        out.push_str(REDACTED);
                        last = start + gap + credential.len();
                    }
                    continue;
                }
            }
            // An already-redacted value stays as it is (`token: Bearer [REDACTED]` included).
            let scheme_then_marker = ["bearer", "basic"]
                .contains(&value.to_ascii_lowercase().as_str())
                && after.trim_start().starts_with(REDACTED_START);
            // `"private": true` in a package's own file. These words are nobody's secret.
            let no_secret = matches!(value, "true" | "false" | "null");
            if only_markers(value) || scheme_then_marker || no_secret {
                continue;
            }
            out.push_str(&text[last..whole.end()]);
            out.push_str(REDACTED);
            last = whole.end() + value.len();
        }
        if last == 0 {
            return None;
        }
        out.push_str(&text[last..]);
        Some(out)
    }
}

/// The marker as far as a value pattern can see it (`]` ends an unquoted value).
const REDACTED_START: &str = "[REDACTED";

fn already_redacted(value: &str) -> bool {
    value
        .trim_start_matches(['"', '\''])
        .starts_with(REDACTED_START)
}

/// Replace `re`'s matches in `out`, leaving it borrowed when no text changed.
fn replace(out: &mut Cow<'_, str>, re: &Regex, f: impl FnMut(&Captures<'_>) -> String) {
    let changed = match re.replace_all(out, f) {
        Cow::Owned(s) if s != **out => Some(s),
        _ => None,
    };
    if let Some(s) = changed {
        *out = Cow::Owned(s);
    }
}

fn keep_then_marker(c: &Captures<'_>) -> String {
    let part = |name| c.name(name).map_or("", |m| m.as_str());
    format!("{}{REDACTED}{}", part("keep"), part("after"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A value no rule knows by its shape (only its name or its context can give it away).
    const PLAIN: &str = "hunter2-correct-horse-battery";

    fn scrub(s: &str) -> String {
        Redactor::new().scrub(s).into_owned()
    }

    fn assert_redacted(input: &str, secret: &str) {
        let out = scrub(input);
        assert!(!out.contains(secret), "{secret:?} survived in {out:?}");
        assert!(out.contains(REDACTED), "no marker in {out:?}");
    }

    #[test]
    fn deny_listed_names_are_redacted_and_ids_are_kept() {
        let r = Redactor::new();
        for name in [
            "password",
            "db_password",
            "client_secret",
            "token",
            "access_token",
            "api_key",
            "Authorization",
            "http.request.header.authorization",
            "cookie",
            "set_cookie",
            "plaintext",
            "value",
            "secret_value",
            "sentry_dsn",
            "private_key",
            "seed",
            "otp",
            "r#token",
        ] {
            assert!(r.is_denied_name(name), "{name} should be denied");
            assert_eq!(r.redact_field(name, PLAIN), REDACTED);
        }
        for name in [
            "secret_id",
            "key_id",
            "api_key_id",
            "token_id",
            "secret_ids",
            "credential.id",
            "critical_flow",
            "org_id",
            "message",
            "status",
            "http.route",
        ] {
            assert!(!r.is_denied_name(name), "{name} should be allowed");
        }
        assert_eq!(r.redact_field("secret_id", "0193"), "0193");
    }

    #[test]
    fn authorization_values_are_redacted_but_the_scheme_stays() {
        assert_eq!(
            scrub("sent Authorization: Bearer abcdefgh12345678"),
            "sent Authorization: Bearer [REDACTED]"
        );
        assert_redacted("basic dXNlcjpwYXNzd29yZA==", "dXNlcjpwYXNzd29yZA");
        // Any other scheme: the scheme word stays and the rest of the line goes.
        for (header, secret) in [
            (format!("Authorization: Token {PLAIN}"), PLAIN),
            (format!("authorization=ApiKey {PLAIN}, retry=1"), PLAIN),
            (
                format!(r#"Authorization: Digest username="u", response="{PLAIN}""#),
                PLAIN,
            ),
            (
                format!(
                    "Authorization: AWS4-HMAC-SHA256 Credential=AK/20261215/x, Signature={PLAIN}"
                ),
                PLAIN,
            ),
        ] {
            assert_redacted(&header, secret);
            assert!(!scrub(&header).contains("Credential=AK"), "{header}");
        }
        assert_eq!(
            scrub(&format!("sent Authorization: Token {PLAIN}\nnext line")),
            "sent Authorization: Token [REDACTED]\nnext line"
        );
        // A short word after the scheme is prose, not a credential.
        assert_eq!(scrub("missing Bearer realm"), "missing Bearer realm");
    }

    #[test]
    fn jwts_and_pem_blocks_are_redacted() {
        // Built in pieces so secret scanners of the repo do not flag the fixture.
        let jwt = concat!(
            "eyJhbGciOiJIUzI1NiJ9",
            ".eyJzdWIiOiIxMjM0In0",
            ".c2lnbmF0dXJlLXZhbHVl"
        );
        assert_eq!(scrub(&format!("token was {jwt}!")), "token was [REDACTED]!");
        let pem = concat!(
            "-----BEGIN PRIVATE",
            " KEY-----\nMIIBVgIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE",
            " KEY-----"
        );
        assert_eq!(scrub(&format!("key: {pem} done")), "key: [REDACTED] done");
        // A truncated block is redacted to the end.
        assert_redacted(
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA",
            "MIIEowIBAAKCAQEA",
        );
    }

    #[test]
    fn provider_key_formats_are_redacted() {
        // Shapes only: none of these is a real credential.
        for (text, secret) in [
            (
                concat!("id AKIA", "ABCDEFGHIJKLMNOP used"),
                concat!("AKIA", "ABCDEFGHIJKLMNOP"),
            ),
            (
                concat!("id ASIA", "ABCDEFGHIJKLMNOP used"),
                concat!("ASIA", "ABCDEFGHIJKLMNOP"),
            ),
            (
                "ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ),
            (
                "gho_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            ),
            (
                "ghs_cccccccccccccccccccccccccccccccccccc",
                "cccccccccccccccccccccccccccccccccccc",
            ),
            (
                "github_pat_11AAAAAAA0aaaaaaaaaaaa_bbbbbbbbbbbbbbbb",
                "aaaaaaaaaaaa_bbbbbbbbbbbbbbbb",
            ),
            ("xoxb-1234567890-abcdefghij", "1234567890-abcdefghij"),
            (concat!("sk_", "live_abcdefghijklmnop"), "abcdefghijklmnop"),
            (concat!("rk_", "test_abcdefghijklmnop"), "abcdefghijklmnop"),
            ("whsec_abcdefghijklmnop", "abcdefghijklmnop"),
        ] {
            assert_redacted(text, secret);
        }
    }

    #[test]
    fn locksmith_tokens_are_redacted_but_short_prefixes_stay() {
        for p in LOCKSMITH_TOKEN_PREFIXES {
            assert_redacted(
                &format!("got {p}AbCdEfGhIjKlMnOpQrStUv-_09"),
                "AbCdEfGhIjKlMnOp",
            );
        }
        assert_eq!(scrub("prefix lsk_1234abcd"), "prefix lsk_1234abcd");
        // OAuth client ids are public.
        assert_eq!(
            scrub("client lsc_eyJ0eXAiOiJjbGllbnQifQ"),
            "client lsc_eyJ0eXAiOiJjbGllbnQifQ"
        );
        // Crate and module names are not tokens.
        assert_eq!(
            scrub("ls_control_plane::app started"),
            "ls_control_plane::app started"
        );
    }

    #[test]
    fn url_userinfo_and_query_tokens_are_redacted() {
        assert_eq!(
            scrub("calling https://user:pa55@example.test/x?a=1"),
            "calling https://[REDACTED]@example.test/x?a=1"
        );
        assert_eq!(
            scrub("https://ghtoken@github.test/o/r.git"),
            "https://[REDACTED]@github.test/o/r.git"
        );
        assert_eq!(
            scrub("GET /cb?code=abc123&state=xyz&access_token=t0k"),
            "GET /cb?code=[REDACTED]&state=xyz&access_token=[REDACTED]"
        );
        assert_eq!(
            scrub("https://s3.test/o?X-Amz-Signature=deadbeef&X-Amz-Date=1"),
            "https://s3.test/o?X-Amz-Signature=[REDACTED]&X-Amz-Date=1"
        );
        // An email address is not userinfo (and is personal data, kept here only because the
        // redactor lets it through).
        let personal = Redactor::new().with_personal_data(true);
        assert_eq!(personal.scrub("mail a@b.test"), "mail a@b.test");
    }

    #[test]
    fn named_values_in_text_and_debug_output_are_redacted() {
        assert_eq!(
            scrub(&format!("login failed password={PLAIN} user=7")),
            "login failed password=[REDACTED] user=7"
        );
        assert_eq!(
            scrub(&format!(r#"Header {{ name: "x", value: "{PLAIN}" }}"#)),
            r#"Header { name: "x", value: [REDACTED] }"#
        );
        assert_eq!(
            scrub(&format!(
                r#"{{"client_secret":"{PLAIN}","secret_id":"s1"}}"#
            )),
            r#"{"client_secret":[REDACTED],"secret_id":"s1"}"#
        );
        // A pair inside another pair's value is still seen.
        assert_eq!(
            scrub(&format!("upstream said: token={PLAIN}")),
            "upstream said: token=[REDACTED]"
        );
        // Wrapped and array values are redacted whole, not only their first word.
        assert_eq!(
            scrub(&format!(r#"Request {{ token: Some("{PLAIN}"), id: 7 }}"#)),
            "Request { token: [REDACTED], id: 7 }"
        );
        assert_eq!(
            scrub("Keys { signing_key: [11, 22, 33, 44], len: 4 }"),
            "Keys { signing_key: [REDACTED], len: 4 }"
        );
        assert_eq!(
            scrub(&format!(r#"secret=SecretString("{PLAIN}") ok"#)),
            "secret=[REDACTED] ok"
        );
        assert_eq!(
            scrub(&format!(
                r#"Cfg {{ password: Inner {{ a: "{PLAIN}", b: ")" }}, n: 1 }}"#
            )),
            "Cfg { password: [REDACTED], n: 1 }"
        );
        assert_eq!(
            scrub(&format!("token: Some(Some(\"{PLAIN}\"")),
            "token: [REDACTED]"
        );
        // A value that is already only a marker stays as it is.
        assert_eq!(
            scrub(r#"Request { token: Some("[REDACTED]") }"#),
            r#"Request { token: Some("[REDACTED]") }"#
        );
        // Paths and identifiers stay.
        assert_eq!(
            scrub("tokenizer::run secret_id=abc"),
            "tokenizer::run secret_id=abc"
        );
    }

    #[test]
    fn clean_text_is_borrowed_unchanged() {
        let r = Redactor::new();
        let text = "request finished status=200 latency_ms=3 route=/v1/projects/{project_id}";
        assert!(matches!(r.scrub(text), Cow::Borrowed(t) if t == text));
    }

    #[test]
    fn extra_names_and_patterns_only_add() {
        let (r, invalid) = Redactor::with_extra(" Customer_Ref , re:acct-[0-9]{6} ,re:(,");
        assert_eq!(invalid, vec![InvalidEntry(2)]);
        assert!(r.is_denied_name("customer_ref_number"));
        assert_eq!(r.scrub("for acct-123456 now"), "for [REDACTED] now");
        // Built-in rules still apply.
        assert!(r.is_denied_name("password"));
        assert_redacted("Bearer abcdefgh12345678", "abcdefgh12345678");
    }

    #[test]
    fn personal_data_is_redacted_unless_turned_on() {
        let off = Redactor::new();
        for name in [
            "email",
            "user.email",
            "invitee_email",
            "ip",
            "client_ip",
            "client.address",
            "Client.Address",
            "user_agent",
        ] {
            assert!(off.is_denied_name(name), "{name} should be redacted");
        }
        for name in [
            "zip",
            "email_count",
            "ipc_channel",
            "member_id",
            "description",
        ] {
            assert!(!off.is_denied_name(name), "{name} is not personal data");
        }
        assert_eq!(
            off.scrub("invite sent to ada.l@example.test now"),
            "invite sent to [REDACTED] now"
        );
        assert_eq!(off.scrub("pull git@git.test:o/r"), "pull git@git.test:o/r");

        let on = Redactor::new().with_personal_data(true);
        assert!(!on.is_denied_name("user.email"));
        assert!(!on.is_denied_name("client.address"));
        assert_eq!(
            on.redact_field("email", "ada@example.test"),
            "ada@example.test"
        );
        // Secrets stay redacted whatever the personal-data switch says.
        assert!(on.is_denied_name("password"));
        assert_redacted_with(&on, "Bearer abcdefgh12345678", "abcdefgh12345678");

        assert!(personal_data_enabled(Some("true")));
        assert!(personal_data_enabled(Some(" TRUE ")));
        assert!(personal_data_enabled(Some("1")));
        assert!(!personal_data_enabled(Some("yes")));
        assert!(!personal_data_enabled(Some("")));
        assert!(!personal_data_enabled(None));
    }

    fn assert_redacted_with(r: &Redactor, input: &str, secret: &str) {
        let out = r.scrub(input);
        assert!(!out.contains(secret), "{secret:?} survived in {out:?}");
    }

    #[test]
    fn yes_no_and_nothing_are_no_secrets() {
        let r = Redactor::new();
        for t in [r#"{"private": true}"#, "auth: false", "token=null"] {
            assert_eq!(r.scrub(t), t);
        }
        assert!(!r.scrub("password=trueblue12").contains("trueblue"));
    }
}
