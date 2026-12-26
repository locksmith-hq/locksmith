//! Contract for the gateway's MCP upstream proxy (change m2-mcp-gateway, task 1.1).
//!
//! The proxy holds an `Arc<dyn ToolPolicy>` and asks it, once per catalogue, what to do with each
//! tool; it never reads a rule table itself, so a later change can swap in a remote evaluator
//! without touching the proxy. An evaluator error fails closed.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;

/// What the proxy does with one upstream tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ToolDecision {
    /// Listed and callable.
    Allow,
    /// Not in `tools/list`; a call gets the same error as an unknown name.
    Hide,
    /// Listed; a call is refused as denied.
    Deny,
    /// Listed; a call needs approval and is refused until an approver exists (fail closed).
    Hold,
}

impl ToolDecision {
    /// The stable lower-case name (config value, ledger attribute).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Hide => "hide",
            Self::Deny => "deny",
            Self::Hold => "hold",
        }
    }
}

/// Longest tool description kept, in characters.
pub const MAX_DESCRIPTION: usize = 2000;

/// One tool of an upstream catalogue, as far as a policy may look at it. The hints are the
/// upstream's own claim (`readOnlyHint`, `destructiveHint`); a policy must not trust them alone.
/// The description's SHA-256 tells a remote evaluator when it changed; the text itself, capped,
/// goes to the control plane only so an admin can read it when reviewing the tool.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CatalogueEntry {
    pub name: String,
    /// The tool's display title, if the upstream gave one.
    pub title: Option<String>,
    /// SHA-256 of the tool's description, lowercase hex; `None` when it has none.
    pub description_sha256: Option<String>,
    /// The tool's description as the upstream gave it: control characters dropped, capped at
    /// [`MAX_DESCRIPTION`] characters. Untrusted text, shown to admins as plain text only.
    pub description: Option<String>,
    pub read_only_hint: Option<bool>,
    pub destructive_hint: Option<bool>,
    /// The tool's input schema without its texts, or its digest when too large: what tells a remote evaluator that a
    /// change can refuse old calls. `None` for what has no schema.
    pub input_schema: Option<serde_json::Value>,
}

/// A batched question: who is calling which upstream, and what the whole catalogue holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolQuery {
    pub org: String,
    pub agent: String,
    pub upstream: String,
    pub catalogue: Vec<CatalogueEntry>,
}

/// The evaluator could not decide. The proxy treats it as "hide everything and refuse the call".
/// The reason is a fixed slug, never upstream text or a secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyError {
    pub code: &'static str,
}

impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "tool policy unavailable: {}", self.code)
    }
}

impl std::error::Error for PolicyError {}

/// A boxed future, so the trait stays object safe without a macro dependency.
pub type PolicyFuture<'a> =
    Pin<Box<dyn Future<Output = Result<HashMap<String, ToolDecision>, PolicyError>> + Send + 'a>>;

/// One tool's decision and, when the evaluator knows it, the rule that made it (an opaque id the
/// proxy only records).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub decision: ToolDecision,
    pub rule_id: Option<String>,
}

/// A whole catalogue's answer: whether the agent reaches the upstream at all, and each tool's
/// verdict. An unreachable upstream lists nothing and refuses every call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decisions {
    pub reachable: bool,
    pub tools: HashMap<String, Verdict>,
}

/// The future of [`ToolPolicy::decide_detailed`].
pub type DecisionsFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Decisions, PolicyError>> + Send + 'a>>;

/// Decides every tool of a catalogue in one call (one round trip for a remote evaluator). A tool
/// missing from the answer is treated as hidden by the caller.
pub trait ToolPolicy: Send + Sync {
    fn decide<'a>(&'a self, query: &'a ToolQuery) -> PolicyFuture<'a>;

    /// [`Self::decide`] with reachability and the deciding rules. The default answers from
    /// `decide`: reachable, and no rule.
    fn decide_detailed<'a>(&'a self, query: &'a ToolQuery) -> DecisionsFuture<'a> {
        Box::pin(async move {
            let tools = self.decide(query).await?;
            Ok(Decisions {
                reachable: true,
                tools: tools
                    .into_iter()
                    .map(|(name, decision)| {
                        (
                            name,
                            Verdict {
                                decision,
                                rule_id: None,
                            },
                        )
                    })
                    .collect(),
            })
        })
    }

    /// Tells the evaluator how an exchange of `agent` of `org` with `upstream` went: `Some(reason)` (a fixed slug)
    /// when the server could not be reached, `None` when a call worked. An evaluator that keeps the upstream's status
    /// counts them; the default does nothing. Never fails: the agent's answer does not wait on it beyond a short time.
    fn link_outcome<'a>(
        &'a self,
        _org: &'a str,
        _agent: &'a str,
        _upstream: &'a str,
        _failure: Option<&'static str>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async {})
    }

    /// What to do with a call of a `hold` tool. The default has no approver: the call is refused (fail closed).
    fn held_call<'a>(&'a self, _query: &'a HeldQuery) -> HeldFuture<'a> {
        Box::pin(async {
            Err(PolicyError {
                code: "no_approver",
            })
        })
    }
}

/// Most arguments a preview names.
pub const PREVIEW_KEYS: usize = 20;
/// Longest value a preview shows, in characters.
pub const PREVIEW_VALUE: usize = 60;

/// Whether an argument's name says it may hold a credential, so its value is never shown.
fn secret_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    [
        "token",
        "secret",
        "password",
        "passwd",
        "key",
        "auth",
        "cookie",
        "credential",
        "session",
        "signature",
        "private",
    ]
    .iter()
    .any(|w| n.contains(w))
}

/// Whether a string value looks like it holds a credential, whatever its argument is called: an `Authorization`
/// scheme, a PEM block, a URL with a password, a well-known token prefix, a JWT, an AWS access key id, or a long
/// random-looking word. Masking a harmless value now and then is the price of never showing a real one.
fn secret_value(s: &str) -> bool {
    let lower = s.trim_start().to_ascii_lowercase();
    if ["bearer ", "basic ", "token ", "digest "]
        .iter()
        .any(|p| lower.starts_with(p))
        || lower.contains("-----begin")
    {
        return true;
    }
    // `scheme://user:password@host`
    if let Some(at) = lower.find("://") {
        let rest = &lower[at + 3..];
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority
            .rsplit_once('@')
            .is_some_and(|(userinfo, _)| userinfo.contains(':'))
        {
            return true;
        }
    }
    const PREFIXES: [&str; 17] = [
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "glpat-",
        "sk-",
        "sk_live_",
        "sk_test_",
        "rk_live_",
        "xoxb-",
        "xoxa-",
        "xoxp-",
        "xoxs-",
        "aiza",
        "npm_",
    ];
    let words = s.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\''
                    | '='
                    | ','
                    | ';'
                    | '&'
                    | '?'
                    | '<'
                    | '>'
                    | '('
                    | ')'
                    | '['
                    | ']'
                    | '{'
                    | '}'
                    | ':'
                    | '/'
            )
    });
    for word in words.filter(|w| !w.is_empty()) {
        let w = word.to_ascii_lowercase();
        if PREFIXES
            .iter()
            .any(|p| w.starts_with(p) && w.len() >= p.len() + 8)
        {
            return true;
        }
        // A JWT: three base64url parts, the first a JSON header.
        if word.starts_with("eyJ") && word.matches('.').count() == 2 && word.len() >= 30 {
            return true;
        }
        // An AWS access key id.
        if (word.starts_with("AKIA") || word.starts_with("ASIA"))
            && word.len() == 20
            && word
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
        {
            return true;
        }
        // A long random-looking word (longer than a UUID): letters and digits mixed, no spaces.
        if word.len() >= 40
            && word
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '_' | '.' | '~'))
            && word.chars().any(|c| c.is_ascii_digit())
            && word.chars().any(|c| c.is_ascii_alphabetic())
        {
            return true;
        }
    }
    false
}

/// Draws nothing, or changes the order of what is around it. Newlines and tabs are not hidden.
pub fn hidden(c: char) -> bool {
    (c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        || matches!(c,
            '\u{ad}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}' | '\u{ffa0}' | '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e007f}'
            | '\u{e0100}'..='\u{e01ef}')
}

/// `text` with every character that hides or reorders others written out (`\u{202e}`), so what a person reads is what
/// the text holds. Newlines and tabs stay, and so does the one selector that gives a symbol its colour.
pub fn visible(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut before = None;
    for c in text.chars() {
        let colours = c == '\u{fe0f}' && before.is_some_and(|b: char| !b.is_ascii() && !hidden(b));
        if hidden(c) && !colours {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
        before = Some(c);
    }
    out
}

/// A preview of a call's arguments for the person deciding it: at most [`PREVIEW_KEYS`] top-level names in order,
/// each with its value cut to [`PREVIEW_VALUE`] characters; a value whose name or text looks like a credential is
/// masked ([`secret_name`], [`secret_value`]), and
/// a nested object or list shows only its shape. Never the full arguments.
pub fn args_preview(
    args: Option<&serde_json::Map<String, serde_json::Value>>,
) -> serde_json::Map<String, serde_json::Value> {
    use serde_json::Value;
    let mut out = serde_json::Map::new();
    let Some(args) = args else {
        return out;
    };
    for (name, value) in args.iter().take(PREVIEW_KEYS) {
        let plain: String = name.chars().filter(|c| !c.is_control()).collect();
        let name: String = visible(&plain).chars().take(PREVIEW_VALUE).collect();
        // A hidden character inside a word does not keep a credential from being seen as one.
        let bare = |s: &str| s.chars().filter(|c| !hidden(*c)).collect::<String>();
        let shown = if secret_name(&bare(&plain)) {
            Value::String("••••".to_owned())
        } else {
            match value {
                Value::Object(_) => Value::String("{…}".to_owned()),
                Value::Array(a) => Value::String(format!("[{} items]", a.len())),
                Value::String(s) if secret_value(s) || secret_value(&bare(s)) => {
                    Value::String("••••".to_owned())
                }
                Value::String(s) => {
                    let start: String = s
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(PREVIEW_VALUE + 1)
                        .collect();
                    let text = visible(&start);
                    let cut: String = text.chars().take(PREVIEW_VALUE).collect();
                    if s.chars().count() > PREVIEW_VALUE || text.len() > cut.len() {
                        Value::String(format!("{cut}…"))
                    } else {
                        Value::String(cut)
                    }
                }
                other => other.clone(),
            }
        };
        out.insert(name, shown);
    }
    if args.len() > PREVIEW_KEYS {
        out.insert(
            "…".to_owned(),
            Value::String(format!("{} more", args.len() - PREVIEW_KEYS)),
        );
    }
    out
}

/// A call of a `hold` tool, for the evaluator to say what to do with it: who called which tool, and the arguments
/// only as their SHA-256 and a masked preview for the person deciding.
#[derive(Debug, Clone, PartialEq)]
pub struct HeldQuery {
    pub org: String,
    pub agent: String,
    pub upstream: String,
    pub tool: String,
    /// SHA-256 of the call's arguments (JSON text), lowercase hex.
    pub args_sha256: String,
    /// The arguments' names and short values, credentials masked ([`args_preview`]).
    pub args_preview: serde_json::Map<String, serde_json::Value>,
}

/// What to do with a held call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeldAnswer {
    /// A person approved it (or the rules allow it now): forward it.
    Pass,
    /// A request waits for a person: the request's id (`mrq_...`), when the evaluator gives one.
    Waiting(Option<String>),
    /// A person denied this call a short while ago.
    Denied(Option<String>),
    /// Nobody can approve it for this agent (an agent no person connected).
    NoApprover,
    /// The agent has too many requests waiting already.
    Busy,
    /// The tool is not the agent's to call any more.
    Hidden,
}

/// The future of [`ToolPolicy::held_call`].
pub type HeldFuture<'a> =
    Pin<Box<dyn Future<Output = Result<HeldAnswer, PolicyError>> + Send + 'a>>;

/// The MCP tool-name rule the proxy applies to upstream tools: `[A-Za-z0-9_.-]{1,128}`.
pub fn valid_tool_name(name: &str) -> bool {
    (1..=128).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_name_rule() {
        for ok in ["a", "list_issues", "a.b-c_D9", &"x".repeat(128)] {
            assert!(valid_tool_name(ok), "{ok}");
        }
        for bad in [
            "",
            &"x".repeat(129),
            "has space",
            "slash/name",
            "caf\u{e9}",
            "tab\t",
            "nul\0",
            "new\nline",
            "a:b",
        ] {
            assert!(!valid_tool_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn a_preview_masks_credentials_and_cuts_long_values() {
        let args: serde_json::Map<String, serde_json::Value> = serde_json::from_str(
            r#"{"to":"ana@example.com","api_key":"sk_live_123","Authorization":"Bearer x",
                "body":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "opts":{"deep":"x"},"ids":[1,2,3],"n":4}"#,
        )
        .unwrap();
        let p = args_preview(Some(&args));
        assert_eq!(p["to"], "ana@example.com");
        assert_eq!(p["api_key"], "••••");
        assert_eq!(p["Authorization"], "••••");
        assert_eq!(
            p["body"].as_str().unwrap().chars().count(),
            PREVIEW_VALUE + 1
        );
        assert_eq!(p["opts"], "{…}");
        assert_eq!(p["ids"], "[3 items]");
        assert_eq!(p["n"], 4);
        let text = serde_json::to_string(&p).unwrap();
        assert!(
            !text.contains("sk_live") && !text.contains("Bearer"),
            "{text}"
        );
        assert!(args_preview(None).is_empty());
    }

    #[test]
    fn a_preview_masks_a_credential_under_a_harmless_name() {
        // Fake tokens are built at runtime, so secret scanners don't flag the source.
        let jwt = [
            "eyJhbGciOiJIUzI1NiJ9",
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
            "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
        ]
        .join(".");
        let ghp = format!("ghp_{}ABCD", "0123456789abcdef".repeat(2));
        for secret in [
            ghp,
            "github_pat_11ABCDEFG0123456789_abcdefghijklmnop".to_owned(),
            "Bearer eyJ.anything".to_owned(),
            format!("token={jwt}"),
            "https://ana:hunter2@db.example.com/prod".to_owned(),
            "AKIAIOSFODNN7EXAMPLE".to_owned(),
            "xoxb-1234-5678-abcdefghij".to_owned(),
            "sk-proj-abcdef0123456789".to_owned(),
            "-----BEGIN PRIVATE KEY-----\nMIIE".to_owned(),
            "the key is 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
                .to_owned(),
        ] {
            let args: serde_json::Map<String, serde_json::Value> =
                [("query".to_owned(), serde_json::json!(secret))]
                    .into_iter()
                    .collect();
            assert_eq!(args_preview(Some(&args))["query"], "••••", "{secret}");
        }
        for plain in [
            "SELECT name FROM users WHERE id = 7",
            "https://docs.example.com/guide?page=2",
            "ana@example.com",
            "0190a5f2-7c1e-7d3b-9f4a-2b6c8e1d0a3f",
            "Fix the login page: Bearer tokens expire too early",
        ] {
            let args: serde_json::Map<String, serde_json::Value> =
                [("query".to_owned(), serde_json::json!(plain))]
                    .into_iter()
                    .collect();
            assert_eq!(args_preview(Some(&args))["query"], plain, "{plain}");
        }
    }

    #[test]
    fn a_preview_writes_out_what_would_hide_or_reorder_its_text() {
        let args: serde_json::Map<String, serde_json::Value> = serde_json::from_value(
            serde_json::json!({ "to\u{202e}": "a\u{200b}b\n", "pass\u{200b}word": "x", "long": "\u{200b}".repeat(60) }),
        )
        .unwrap();
        let p = args_preview(Some(&args));
        assert_eq!(p[r"to\u{202e}"], r"a\u{200b}b");
        assert_eq!(p[r"pass\u{200b}word"], "••••");
        assert_eq!(visible("a\u{fe01}\u{e0101}"), r"a\u{fe01}\u{e0101}");
        // One selector after a symbol is ordinary; more of them, or one after a letter, are not.
        assert_eq!(
            visible("\u{2764}\u{fe0f}\u{fe0f} a\u{fe0f}"),
            "\u{2764}\u{fe0f}\\u{fe0f} a\\u{fe0f}"
        );
        let long = p["long"].as_str().unwrap();
        assert!(long.ends_with('…') && long.chars().count() == PREVIEW_VALUE + 1);
        // Ordinary text in any script stays as it is.
        assert_eq!(
            visible("Zo\u{eb} \u{5e9}\u{5dc}\u{5d5}\u{5dd}\n"),
            "Zo\u{eb} \u{5e9}\u{5dc}\u{5d5}\u{5dd}\n"
        );
    }

    #[test]
    fn a_preview_names_at_most_twenty_arguments() {
        let args: serde_json::Map<String, serde_json::Value> = (0..30)
            .map(|i| (format!("a{i:02}"), serde_json::json!(i)))
            .collect();
        let p = args_preview(Some(&args));
        assert_eq!(p.len(), PREVIEW_KEYS + 1);
        assert_eq!(p["…"], "10 more");
    }

    #[test]
    fn decision_serde_round_trip() {
        for (d, text) in [
            (ToolDecision::Allow, "allow"),
            (ToolDecision::Hide, "hide"),
            (ToolDecision::Deny, "deny"),
            (ToolDecision::Hold, "hold"),
        ] {
            let json = serde_json::to_string(&d).unwrap();
            assert_eq!(json, format!("\"{text}\""));
            assert_eq!(d.as_str(), text);
            assert_eq!(serde_json::from_str::<ToolDecision>(&json).unwrap(), d);
        }
        for bad in ["\"Allow\"", "\"ALLOW\"", "\"permit\"", "\"\"", "1", "null"] {
            assert!(serde_json::from_str::<ToolDecision>(bad).is_err(), "{bad}");
        }
    }

    struct Fixed(Result<HashMap<String, ToolDecision>, PolicyError>);
    impl ToolPolicy for Fixed {
        fn decide<'a>(&'a self, _q: &'a ToolQuery) -> PolicyFuture<'a> {
            let r = self.0.clone();
            Box::pin(async move { r })
        }
    }

    fn query() -> ToolQuery {
        ToolQuery {
            org: "o".into(),
            agent: "a".into(),
            upstream: "github".into(),
            catalogue: vec![CatalogueEntry {
                name: "list_issues".into(),
                read_only_hint: Some(true),
                ..CatalogueEntry::default()
            }],
        }
    }

    #[tokio::test]
    async fn policy_trait_is_object_safe_and_batched() {
        let ok: std::sync::Arc<dyn ToolPolicy> = std::sync::Arc::new(Fixed(Ok(HashMap::from([(
            "list_issues".to_owned(),
            ToolDecision::Allow,
        )]))));
        let got = ok.decide(&query()).await.unwrap();
        assert_eq!(got["list_issues"], ToolDecision::Allow);
        // The detailed answer defaults to reachable, with no rule.
        let detailed = ok.decide_detailed(&query()).await.unwrap();
        assert!(detailed.reachable);
        assert_eq!(
            detailed.tools["list_issues"],
            Verdict {
                decision: ToolDecision::Allow,
                rule_id: None
            }
        );

        let err: std::sync::Arc<dyn ToolPolicy> = std::sync::Arc::new(Fixed(Err(PolicyError {
            code: "unavailable",
        })));
        let e = err.decide(&query()).await.unwrap_err();
        assert_eq!(e.to_string(), "tool policy unavailable: unavailable");
        assert!(err.decide_detailed(&query()).await.is_err());
    }
}
