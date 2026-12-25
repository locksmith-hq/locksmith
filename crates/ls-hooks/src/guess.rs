//! Secrets with no format of their own, known by what they are assigned to: a password, a token or a key written into
//! code or configuration, and a password inside a URL. The name says it is a secret; whether the value is one, and not a
//! sample, a reference or another name, is judged by its look.

use crate::random::{looks_random, made_up};
use crate::rules::{Confidence, Hit};
use regex::bytes::{Regex, RegexSet};
use std::ops::Range;
use std::sync::OnceLock;

pub(crate) const PASSWORD: &str = "hard-coded-password";
pub(crate) const SECRET: &str = "hard-coded-secret";
pub(crate) const URL: &str = "password-in-url";
pub(crate) const HEADER: &str = "authorization-header";
pub(crate) const JWT: &str = "json-web-token";

struct Patterns {
    /// From the word that says "secret" to the end of the value. The rest of the name stands before it.
    assigned: Regex,
    url: Regex,
    header: Regex,
    jwt: Regex,
    /// Names that hold one of the words and no secret.
    other_name: RegexSet,
    /// What stands where a secret would.
    no_secret: RegexSet,
    /// Passwords nobody protects anything with.
    sample_password: Regex,
    /// Files whose values are written without quotes.
    plain_values: Regex,
    /// Tests, samples and documentation.
    sample_file: Regex,
}

fn patterns() -> &'static Patterns {
    static P: OnceLock<Patterns> = OnceLock::new();
    let re = |p: &str| Regex::new(p).expect("a pattern of ours compiles");
    let set = |p: &[&str]| RegexSet::new(p).expect("patterns of ours compile");
    P.get_or_init(|| Patterns {
        assigned: re(concat!(
            r"(?i-u)(?P<word>passw(?:or)?d|passphrase|passwd|pwd|secret|token|credential|api[_.-]?key|apikey|",
            r"(?:access|private|auth|encryption|signing|master|account|service|shared|client|license)[_.-]?key|key\b)",
            r"(?P<rest>[\w.-]{0,30})",
            // The end of a quoted name, of an index (`env["X"]`) or of a type (`x: &str`).
            r#"["'`]?\]?(?::[ \t]?&?(?:'static[ \t])?(?:str|string|text|bytes))?"#,
            r#"(?:[ \t]{0,8}(?:=>|:=|\?=|\|\||={1,3}|:|,)[ \t]{0,8}|>|["'`]?[ \t]*,?\s{0,40}["']?value["']?[ \t]{0,8}[:=][ \t]{0,8})"#,
            r#"(?:[bru]?"(?P<double>[^"\r\n]{6,512})"|[bru]?'(?P<single>[^'\r\n]{6,512})'|`(?P<back>[^`\r\n]{6,512})`|"#,
            r#"(?P<bare>[^\s"'`<>,;(){}\[\]]{6,512}))"#,
        )),
        url: re(
            r#"(?-u)\b[A-Za-z][A-Za-z0-9+.-]{1,24}://(?P<user>[^\s:/@"'`<>]{0,64}):(?P<pass>[^\s/@"'`<>]{3,256})@(?P<host>[A-Za-z0-9\[][^\s/"'`<>]{0,253})"#,
        ),
        header: re(
            r#"(?i-u)authorization["'`]?\]?[ \t]*[:=,>][ \t]*[bf]?["'`]?(?P<scheme>basic|bearer|token)[ \t]+(?P<value>[\w.~+/=-]{8,2048})"#,
        ),
        jwt: re(
            r"(?-u)\beyJ(?P<head>[\w-]{10,2000})\.(?P<claims>eyJ[\w-]{10,8000})\.[\w-]{16,2000}",
        ),
        other_name: set(&[
            r"(?i)public|publishable|csrf|xsrf|example|sample|dummy|fake|mock|placeholder",
            r"(?i)(?:id|name|names|type|types|hash|digest|checksum|sha\d*|fingerprint|path|file|dir|url|uri|endpoint|host|length|len|size|count|limit|expir\w*|ttl|age|header|field|column|label|title|hint|help|text|message|error|prefix|suffix|pattern|regex|format|algorithm|alg|version|index|ref|arn|alias|location|scope|scopes|status|state|kind|env|var|variable|param|parameter|policy|class|selector|input|provider|store|manager|strategy|usage|description|enabled|required|valid|at)$",
            r"(?i)^(?:foreign|primary|cache|sort|partition|object|row|translation|i18n)[_.-]?key$",
            r"(?i)token(?:iz|_?type|s_?per|_?budget|_?symbol|_?address|_?contract)",
            // Counts and marks of a language model. The word starts there: `admin_token` is a secret.
            r"(?i)(?:^|[_.-])(?:max|min|num|total|input|output|prompt|completion|pad|eos|bos|unk|sep|mask|stop|special)[_-]?tokens?",
            r"(?:Max|Min|Num|Total|Input|Output|Prompt|Completion|Pad|Eos|Bos|Unk|Sep|Mask|Stop|Special)Tokens?",
        ]),
        no_secret: set(&[
            // A reference: ${NAME}, $(cmd), {{ value }}, <your-key>, %NAME%, @Value@, !Ref.
            r"^[$<%@!*&#{\[(\\]|\$\{|\$\(|\{\{|\{\d*\}|%[sdv(]|^\.\.?/|^~?/[a-z]|\.\.\.|…",
            r"(?i)^(?:os\.|env\.|process\.|config\.|settings\.|self\.|this\.|var\.|vars\.|local\.|secrets?\.|data\.|module\.|params?\.|args\.|options\.|ctx\.|req\.|request\.|props\.|vault:|op://|arn:|ssm:|secretsmanager:|aws-sm:|gcp-sm:|file:|env:|keychain:|encrypted|enc\[|sha\d+[-:])",
            r"(?i)x{4}|\*{3}|your|change.?(?:me|it|this)|replace|insert|placeholder|example|redact|dummy|sample|todo|fixme|not.?(?:set|used|real|needed)|undefined|^(?:null|none|nil|true|false|empty|optional|required|string|boolean|number|unknown|default|disabled|enabled)$",
            // Code, prose and addresses.
            r"[(){}]|::|->|=>|^https?://|^[A-Za-z_]+(?:\.[A-Za-z_]+)+$|^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$|^[a-z]+(?:[-_][a-z]+)+$|^[a-z]+(?:[A-Z][a-z]+)+$|^[A-Za-z]+$",
            r"\.(?:pem|key|crt|cer|json|ya?ml|txt|env|js|ts|tsx|py|rb|go|rs|java|html|md|conf|cfg|ini|p12|pfx|jks)$",
            // A date, a version, a plain number.
            r"^\d{4}-\d\d-\d\d|^v?\d+(?:\.\d+)*$",
        ]),
        sample_password: re(
            r"(?i)^(?:my|the|test|dev|local|demo|user|admin|root|super|default|new|old|some|db|foo|bar|baz|temp|tmp|secure|strong|weak|wrong|bad|good|in|valid|correct|long|short|top|very|_|-|\.)*(?:p(?:a|@|%40)ss(?:w(?:or)?d|phrase)?|pwd|pw|secret|token|key|postgres(?:ql)?|mysql|mongo|redis|rabbitmq|guest|test|admin|root|user|qwerty|letmein|hunter|welcome|foobar|hello|abc|asdf)*[\d!@#$%?._-]*$",
        ),
        plain_values: re(
            r"(?i)(?:^|/)(?:[^/.]*|\.env[^/]*|[^/]*\.(?:env|ya?ml|ini|cfg|conf|config|cnf|properties|props|toml|sh|bash|zsh|ps1|bat|cmd|tf|tfvars|txt|log|xml|plist|service|netrc|npmrc|pypirc|dockerfile|envrc|local|production|staging|development))$",
        ),
        sample_file: re(
            r"(?i)(?:^|[/_.-])(?:tests?|testing|testdata|specs?|e2e|fixtures?|mocks?|__\w+__|examples?|samples?|demos?|docs?|documentation|tutorials?|templates?|stories|benches|benchmarks?|readme|changelog)(?:[/_.-]|$)|\.(?:md|mdx|rst|adoc|dist|po|ipynb)$",
        ),
    })
}

/// Whether what `path` holds is likely a sample: a test, an example, documentation.
pub(crate) fn sample_file(path: &str) -> bool {
    patterns().sample_file.is_match(path.as_bytes())
}

/// The whole name that ends at `end`, from as much as 60 characters before `start`.
fn name(text: &[u8], start: usize, end: usize) -> &[u8] {
    let before = text[..start]
        .iter()
        .rev()
        .take(60)
        .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        .count();
    &text[start - before..end]
}

fn letters(s: &[u8]) -> Vec<u8> {
    s.iter()
        .filter(|b| b.is_ascii_alphanumeric())
        .map(u8::to_ascii_lowercase)
        .collect()
}

fn no_secret(value: &[u8]) -> bool {
    patterns().no_secret.is_match(value) || made_up(value) || !value.is_ascii()
}

/// How sure we are that `value` is a password, or `None` when it is none.
fn password(value: &[u8]) -> Option<Confidence> {
    if no_secret(value) || value.contains(&b' ') || value.len() > 128 {
        return None;
    }
    let has = |f: fn(&u8) -> bool| value.iter().any(f);
    let digit = has(u8::is_ascii_digit);
    let mark = has(u8::is_ascii_punctuation);
    if patterns().sample_password.is_match(value) || !(digit || mark) {
        return None;
    }
    let letters = has(u8::is_ascii_lowercase) || has(u8::is_ascii_uppercase);
    (letters && digit && looks_random(value))
        .then_some(Confidence::Medium)
        .or(Some(Confidence::Low))
}

fn assigned(path: &str, text: &[u8], out: &mut Vec<Hit>) {
    let p = patterns();
    let plain = p.plain_values.is_match(path.as_bytes());
    for c in p.assigned.captures_iter(text) {
        let quoted = ["double", "single", "back"].iter().find_map(|g| c.name(g));
        let Some(value) = quoted.or_else(|| c.name("bare").filter(|_| plain)) else {
            continue;
        };
        let (Some(word), Some(rest)) = (c.name("word"), c.name("rest")) else {
            continue;
        };
        let name = name(text, word.start(), rest.end());
        let v = value.as_bytes();
        if p.other_name.is_match(name) || letters(name).ends_with(&letters(v)) {
            continue;
        }
        // `key` alone names many things, a cache entry's say, so its value has to be long.
        let weak = word.as_bytes().eq_ignore_ascii_case(b"key");
        let is_password = word.as_bytes()[0].eq_ignore_ascii_case(&b'p')
            && !word.as_bytes().to_ascii_lowercase().ends_with(b"key");
        let (rule, confidence) = if is_password {
            (PASSWORD, password(v))
        } else {
            let key = v.len() >= if weak { 24 } else { 16 }
                && v.iter().any(u8::is_ascii_digit)
                && v.iter()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_+/=.~!@#$%^&*:".contains(b))
                && !no_secret(v)
                && looks_random(v)
                // Text in base64 is read for what it holds, and so is a JWT.
                && !v.starts_with(b"eyJ")
                && std::str::from_utf8(v).is_ok_and(|v| encoded(v).is_empty());
            // Beside `key` alone, a hexadecimal value is most often a test vector or a cache entry.
            let sure = if weak && v.iter().all(u8::is_ascii_hexdigit) {
                Confidence::Low
            } else {
                Confidence::Medium
            };
            (SECRET, key.then_some(sure))
        };
        if let Some(confidence) = confidence {
            out.push(Hit {
                rule,
                at: value.range(),
                confidence,
            });
        }
    }
}

fn urls(text: &[u8], out: &mut Vec<Hit>) {
    for c in patterns().url.captures_iter(text) {
        let (Some(user), Some(pass), Some(host)) = (c.name("user"), c.name("pass"), c.name("host"))
        else {
            continue;
        };
        let near = host.as_bytes().starts_with(b"localhost")
            || host.as_bytes().starts_with(b"127.")
            || host.as_bytes().windows(7).any(|w| w == b"example");
        if user.as_bytes() == pass.as_bytes() || user.as_bytes().starts_with(b"$") {
            continue;
        }
        if let Some(confidence) = password(pass.as_bytes()) {
            out.push(Hit {
                rule: URL,
                at: pass.range(),
                confidence: if near { Confidence::Low } else { confidence },
            });
        }
    }
}

fn headers(text: &[u8], out: &mut Vec<Hit>) {
    use base64::Engine;
    for c in patterns().header.captures_iter(text) {
        let (Some(scheme), Some(value)) = (c.name("scheme"), c.name("value")) else {
            continue;
        };
        let v = value.as_bytes();
        let confidence = if scheme.as_bytes().eq_ignore_ascii_case(b"basic") {
            let Ok(pair) = base64::engine::general_purpose::STANDARD.decode(v) else {
                continue;
            };
            pair.iter()
                .position(|b| *b == b':')
                .and_then(|colon| password(&pair[colon + 1..]))
        } else {
            (v.len() >= 16 && !v.starts_with(b"eyJ") && !no_secret(v) && looks_random(v))
                .then_some(Confidence::Medium)
        };
        if let Some(confidence) = confidence {
            out.push(Hit {
                rule: HEADER,
                at: value.range(),
                confidence,
            });
        }
    }
}

/// JSON Web Tokens that still work: most in a repository are samples or ran out long ago, and say so themselves.
fn jwts(text: &[u8], out: &mut Vec<Hit>) {
    use base64::Engine;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    for c in patterns().jwt.captures_iter(text) {
        let (Some(whole), Some(claims)) = (c.get(0), c.name("claims")) else {
            continue;
        };
        let Some(claims) = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(claims.as_bytes())
            .ok()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        else {
            continue;
        };
        let ends = claims["exp"].as_f64();
        // The sample of jwt.io, and a key made for browsers.
        let sample = claims["sub"] == "1234567890" || claims["role"] == "anon";
        if !sample && ends.is_none_or(|at| at > now as f64) {
            out.push(Hit {
                rule: JWT,
                at: whole.range(),
                confidence: Confidence::Medium,
            });
        }
    }
}

/// Every secret in `text` known only by where it stands. Where two of them overlap the first is kept: what a URL or a
/// header says of a value is worth more than the name before it.
pub(crate) fn find(path: &str, text: &[u8]) -> Vec<Hit> {
    let mut found = Vec::new();
    urls(text, &mut found);
    headers(text, &mut found);
    jwts(text, &mut found);
    assigned(path, text, &mut found);
    let mut out: Vec<Hit> = Vec::new();
    for hit in found {
        if !out.iter().any(|o| o.overlaps(&hit)) {
            out.push(hit);
        }
    }
    out
}

/// The bytes of `at` that hold readable text once decoded from base64, and that text.
pub(crate) fn encoded(text: &str) -> Vec<(Range<usize>, String)> {
    use base64::Engine;
    use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
    static RUN: OnceLock<regex::Regex> = OnceLock::new();
    RUN.get_or_init(|| {
        regex::Regex::new(r"[A-Za-z0-9+/]{16,}|[A-Za-z0-9_-]{16,}").expect("compiles")
    })
    .find_iter(text)
    .filter_map(|m| {
        let bytes = STANDARD_NO_PAD
            .decode(m.as_str())
            .or_else(|_| URL_SAFE_NO_PAD.decode(m.as_str()))
            .ok()?;
        let text = String::from_utf8(bytes).ok()?;
        text.chars()
            .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
            .then_some((m.range(), text))
    })
    .collect()
}

#[cfg(test)]
mod tests {
    use crate::rules::{Confidence, Hit};
    use base64::Engine;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};

    // Not a key of anything. It is joined to its name at run time, so a scanner reading this file finds nothing.
    const KEY: &str = "Vb7Qp2xLzT9dKe3MwR5s";
    const PASS: &str = "tR9#kq2Lw7zP";

    fn find(path: &str, text: &str) -> Vec<Hit> {
        crate::rules::find(path, text)
    }

    /// The one finding of `text`: its rule, the value and how sure it is.
    fn one<'t>(path: &str, text: &'t str) -> (&'static str, &'t str, Confidence) {
        let hits = find(path, text);
        assert_eq!(hits.len(), 1, "{text}: {hits:?}");
        (hits[0].rule, &text[hits[0].at.clone()], hits[0].confidence)
    }

    #[test]
    fn a_secret_is_known_by_the_name_it_is_assigned_to() {
        for text in [
            format!("billing_api_key = \"{KEY}\""),
            format!("const ACME_SECRET: &str = \"{KEY}\";"),
            format!("{{\"acmeToken\": \"{KEY}\"}}"),
            format!("os.environ['ACME_TOKEN'] = '{KEY}'"),
            format!("- name: ACME_TOKEN\n  value: \"{KEY}\""),
        ] {
            let (rule, value, sure) = one("src/app.py", &text);
            assert_eq!(
                (rule, value, sure),
                (super::SECRET, KEY, Confidence::Medium),
                "{text}"
            );
        }
        // Without quotes only where values are written so.
        let bare = format!("ACME_SECRET={KEY}\n");
        assert_eq!(one("deploy/.env", &bare).1, KEY);
        assert!(find("src/app.rs", &bare).is_empty());
    }

    #[test]
    fn a_name_that_only_holds_a_word_of_another_thing_still_counts() {
        for name in [
            "ADMIN_TOKEN",
            "adminToken",
            "npm_publish_token",
            "primary_api_key",
        ] {
            let text = format!("{name} = \"{KEY}\"");
            assert_eq!(one("a.py", &text).0, super::SECRET, "{name}");
        }
        let text = format!("cache_password = \"{PASS}\"");
        assert_eq!(one("a.py", &text).0, super::PASSWORD);
        for name in [
            "max_tokens",
            "maxTokens",
            "modelMaxTokens",
            "model.stop_token",
            "cacheKey",
            "primary_key",
        ] {
            let text = format!("{name} = \"{KEY}8hN4\"");
            assert!(find("a.py", &text).is_empty(), "{name}");
        }
    }

    #[test]
    fn a_private_key_is_no_password_however_it_is_written() {
        // As long as an EC key in PKCS#8.
        let long = STANDARD.encode(
            (0..138u32)
                .map(|i| (i * i * 31 + i * 77 + 13) as u8 ^ 0xa5)
                .collect::<Vec<_>>(),
        );
        for name in ["private_key", "privateKey", "PrivateKey", "PRIVATE_KEY"] {
            let text = format!("{name} = \"{long}\"");
            assert_eq!(one("a.js", &text).0, super::SECRET, "{name}");
        }
    }

    #[test]
    fn a_name_that_ends_in_key_needs_a_long_value() {
        let long = format!("{KEY}8hN4");
        let text = |v: &str| format!("solarwindsKey = \"{v}\"");
        assert_eq!(one("a.js", &text(&long)).2, Confidence::Medium);
        assert!(find("a.js", &text(KEY)).is_empty());
        // A test vector looks like this.
        let hex = "9f2c4e7a1b3d5068c7e1f4a29b8d6035";
        assert_eq!(one("a.js", &text(hex)).2, Confidence::Low);
    }

    #[test]
    fn what_stands_where_a_secret_would_is_none() {
        for text in [
            "api_key = \"${ACME_API_KEY}\"".to_owned(),
            "api_key = \"your-api-key-goes-here-123\"".into(),
            "secret = \"projects/acme/secrets/billing-key-2024\"".into(),
            "tokenUrl = \"https://acme.test/oauth/v2/token\"".into(),
            "password = \"changeme123\"".into(),
            "password = \"Password1!\"".into(),
            "password = \"tr\u{e4}umen9#kQ\"".into(),
            format!("public_key = \"{KEY}\""),
            format!("secret_name = \"{KEY}\""),
            format!("cache_key_hash = \"{KEY}\""),
        ] {
            let hits = find("src/app.py", &text);
            assert!(hits.is_empty(), "{text}: {hits:?}");
        }
    }

    #[test]
    fn a_password_is_judged_by_its_look_and_its_file() {
        let text = format!("password: \"{PASS}\"");
        let found = |sure| (super::PASSWORD, PASS, sure);
        assert_eq!(one("config/prod.yaml", &text), found(Confidence::Medium));
        for sample in ["tests/config.yaml", "docs/setup.md", "a/example.yaml"] {
            assert_eq!(one(sample, &text), found(Confidence::Low), "{sample}");
        }
        assert_eq!(
            one("a.yaml", "password: \"winter-garden!\"").2,
            Confidence::Low
        );
    }

    #[test]
    fn a_password_in_a_url_is_found_without_the_rest_of_it() {
        let url = |pass: &str, host: &str| format!("fetch(\"amqps://app:{pass}@{host}/v\")");
        let real = url("tR9kq2Lw7zP", "mq.acme.net");
        assert_eq!(
            one("a.js", &real),
            (super::URL, "tR9kq2Lw7zP", Confidence::Medium)
        );
        let local = url("tR9kq2Lw7zP", "localhost:5672");
        assert_eq!(one("a.js", &local).2, Confidence::Low);
        for none in ["app", "password", "${PASS}"] {
            assert!(find("a.js", &url(none, "mq.acme.net")).is_empty(), "{none}");
        }
    }

    #[test]
    fn a_header_is_read_for_its_credential() {
        let header = |v: &str| format!("\"Authorization\": \"{v}\",\n");
        let bearer = header(&format!("Bearer {KEY}"));
        assert_eq!(
            one("a.js", &bearer),
            (super::HEADER, KEY, Confidence::Medium)
        );
        let pair = STANDARD.encode(format!("app:{PASS}"));
        assert_eq!(one("a.js", &header(&format!("Basic {pair}"))).1, pair);
        for none in [
            "Bearer $TOKEN_FROM_ENV",
            "Basic notbase64!",
            "Basic YXBwOmFwcA==",
        ] {
            assert!(find("a.js", &header(none)).is_empty(), "{none}");
        }
    }

    #[test]
    fn a_json_web_token_counts_while_it_can_still_be_used() {
        let token = |claims: &str| {
            let head = URL_SAFE_NO_PAD.encode("{\"alg\":\"HS256\",\"typ\":\"JWT\"}");
            format!("{head}.{}.{KEY}{KEY}", URL_SAFE_NO_PAD.encode(claims))
        };
        for (claims, counts) in [
            ("{\"sub\":\"svc-billing\"}", true),
            ("{\"sub\":\"svc-billing\",\"exp\":99999999999}", true),
            ("{\"sub\":\"svc-billing\",\"exp\":1500000000}", false),
            ("{\"sub\":\"1234567890\",\"name\":\"John Doe\"}", false),
            ("{\"role\":\"anon\",\"exp\":99999999999}", false),
        ] {
            let t = token(claims);
            let hits = find("a.js", &format!("send(\"{t}\")"));
            assert_eq!(hits.len(), usize::from(counts), "{claims}: {hits:?}");
        }
        assert!(
            find(
                "a.js",
                &format!("send(\"eyJhbGciOiJ9.eyJub3QganNvbg.{KEY}\")")
            )
            .is_empty()
        );
    }

    #[test]
    fn text_in_base64_is_read_too() {
        let inner = format!("db:\n  password: {PASS}\n");
        let once = STANDARD.encode(&inner);
        let twice = STANDARD.encode(&once);
        for coded in [once, twice] {
            let text = format!("data:\n  config.yaml: {coded}\n");
            let (rule, value, _) = one("k8s/app.yaml", &text);
            assert_eq!(rule, super::PASSWORD);
            assert_eq!(value, coded.trim_end_matches('='));
        }
    }
}
