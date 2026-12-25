//! Limits on what an agent may do with what it reaches (agent data model v2, slice V5): a versioned document on a
//! grant, or on the agent itself, that the control plane validates and the gateway checks on every relayed call. The
//! control plane never reads a request; it only stores and serves these rules.
//!
//! A document holds ordered rules. Each rule matches a call by its HTTP method, its upstream host and its path, and
//! says what happens to a matching call: `allow` it (optionally at most `rate.max` calls per `rate.per`), wait for a
//! person's `approve`al, or `deny` it. The first rule that matches decides; once a document has any rule, a call that
//! matches none is denied. A grant's limits and its agent's limits both apply: a call goes through only when every
//! document allows it.
//!
//! Patterns are a closed set, so a rule never runs arbitrary matching: a method is one of the HTTP methods; a host is
//! a name (`api.stripe.com`) or a wildcard for its subdomains (`*.stripe.com`); a path starts with `/` and may end in
//! `*` to match anything after it. A rule with no methods, hosts or paths matches every call on that count.
//!
//! The rules speak of HTTP calls. Git, databases, cloud credentials and MCP servers have no method and path to match,
//! so a version 2 document answers for each of them on its own (roadmap docs/design/agent-approvals-part-2.md, A3).
//! A version 1 document does not name them: with any rule set, it refuses them all.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// The newest document version; version 1 is still read.
pub const VERSION: u8 = 2;
/// Most rules in one document.
pub const MAX_RULES: usize = 32;
/// Most patterns of one kind in one rule.
pub const MAX_PATTERNS: usize = 16;
/// Longest host or path pattern.
pub const MAX_PATTERN_LEN: usize = 256;
/// Highest `rate.max`.
pub const MAX_RATE: u32 = 100_000;

const METHODS: [&str; 7] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];

/// What a matching rule does with the call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[schema(as = LimitEffect)]
#[serde(rename_all = "lowercase")]
pub enum Effect {
    Allow,
    /// A person must approve it first.
    Approve,
    Deny,
}

/// The window of a rate limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[schema(as = LimitPer)]
#[serde(rename_all = "lowercase")]
pub enum Per {
    Second,
    Minute,
    Hour,
}

impl Per {
    pub fn seconds(self) -> u64 {
        match self {
            Per::Second => 1,
            Per::Minute => 60,
            Per::Hour => 3600,
        }
    }
}

/// At most `max` matching calls per window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[schema(as = LimitRate)]
#[serde(deny_unknown_fields)]
pub struct Rate {
    pub max: u32,
    pub per: Per,
}

/// One rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[schema(as = LimitRule)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// HTTP methods, upper case. Empty: any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    /// Upstream hosts: a name, or `*.` and a name for its subdomains. Empty: any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
    /// Paths: start with `/`, may end in `*`. Empty: any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    pub effect: Effect,
    /// For `allow` only: at most this many matching calls per window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate: Option<Rate>,
}

/// What an agent may do over Git. Ordered from the loosest to the strictest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[schema(as = LimitGit)]
#[serde(rename_all = "snake_case")]
pub enum GitAccess {
    Allow,
    /// A person approves a push that removes a branch or tag, or that may drop commits from one.
    ApproveDelete,
    /// A person approves every push. Cloning and fetching are allowed.
    ApprovePush,
    /// No Git at all, cloning and fetching included.
    Deny,
}

/// Whether an agent may use MCP servers. Ordered from the loosest to the strictest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[schema(as = LimitMcp)]
#[serde(rename_all = "snake_case")]
pub enum McpAccess {
    /// What the server's own access rules say.
    Rules,
    Deny,
}

/// A limits document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[schema(as = AgentLimits)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// 2, or 1 for a document of rules alone (no other version is taken): with any rule set, version 1 refuses Git,
    /// databases, cloud credentials and MCP servers.
    pub v: u8,
    #[schema(max_items = 32)]
    pub rules: Vec<Rule>,
    /// Git over HTTPS. Version 2 only, and required there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git: Option<GitAccess>,
    /// Connections to databases: `approve` asks a person before the agent connects. Version 2 only, and required there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub databases: Option<Effect>,
    /// Short-lived cloud credentials: `approve` asks a person before they are issued. Version 2 only, and required
    /// there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud: Option<Effect>,
    /// MCP servers that use one of the agent's keys. Version 2 only, and required there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp: Option<McpAccess>,
}

/// A call as the gateway sees it.
#[derive(Debug, Clone, Copy)]
pub struct Call<'a> {
    pub method: &'a str,
    pub host: &'a str,
    pub path: &'a str,
}

/// What a document decides for a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Allowed; with the index of the rule and its rate, when it has one, for the caller to count.
    Allow {
        rule: usize,
        rate: Option<Rate>,
    },
    Approve {
        rule: usize,
    },
    /// Denied by a rule, or (`rule` is `None`) by matching none.
    Deny {
        rule: Option<usize>,
    },
}

impl Limits {
    /// Why the document is not acceptable, in a sentence that names no value.
    pub fn validate(&self) -> Result<(), String> {
        let kinds = [
            self.git.is_some(),
            self.databases.is_some(),
            self.cloud.is_some(),
            self.mcp.is_some(),
        ];
        match self.v {
            1 if kinds.contains(&true) => {
                return Err("`git`, `databases`, `cloud` and `mcp` need `v` 2".into());
            }
            2 if kinds.contains(&false) => {
                return Err("with `v` 2, set `git`, `databases`, `cloud` and `mcp`".into());
            }
            1 | 2 => {}
            _ => return Err("`v` must be 1 or 2".into()),
        }
        if self.rules.len() > MAX_RULES {
            return Err(format!("at most {MAX_RULES} rules"));
        }
        for (i, r) in self.rules.iter().enumerate() {
            let n = i + 1;
            if r.methods.len() > MAX_PATTERNS
                || r.hosts.len() > MAX_PATTERNS
                || r.paths.len() > MAX_PATTERNS
            {
                return Err(format!(
                    "rule {n}: at most {MAX_PATTERNS} methods, hosts or paths"
                ));
            }
            if let Some(m) = r.methods.iter().find(|m| !METHODS.contains(&m.as_str())) {
                let _ = m;
                return Err(format!(
                    "rule {n}: a method must be one of {}",
                    METHODS.join(", ")
                ));
            }
            if !r.hosts.iter().all(|h| host_pattern_ok(h)) {
                return Err(format!(
                    "rule {n}: a host is a lowercase name, or `*.` and a name for its subdomains"
                ));
            }
            if !r.paths.iter().all(|p| path_pattern_ok(p)) {
                return Err(format!(
                    "rule {n}: a path starts with `/` and may end in `*`; it has no spaces, `?`, `#`, `\\`, `.` or `..` \
                     segments, broken escapes, or escaped `/`, `\\` or `%`"
                ));
            }
            if let Some(rate) = r.rate {
                if r.effect != Effect::Allow {
                    return Err(format!("rule {n}: only an `allow` rule takes a rate"));
                }
                if rate.max == 0 || rate.max > MAX_RATE {
                    return Err(format!("rule {n}: `rate.max` is 1 to {MAX_RATE}"));
                }
            }
        }
        Ok(())
    }

    /// "Read only, ask before changes": what the console's choice of that name saves (`PRESETS` in
    /// `apps/web/src/console/AgentLimits.tsx`).
    pub fn ask_before_changes() -> Self {
        let rule = |methods: &[&str], effect| Rule {
            methods: methods.iter().map(|m| (*m).to_owned()).collect(),
            hosts: Vec::new(),
            paths: Vec::new(),
            effect,
            rate: None,
        };
        Self {
            v: VERSION,
            rules: vec![
                rule(&["GET", "HEAD", "OPTIONS"], Effect::Allow),
                rule(&[], Effect::Approve),
            ],
            git: Some(GitAccess::ApprovePush),
            databases: Some(Effect::Approve),
            cloud: Some(Effect::Approve),
            mcp: Some(McpAccess::Rules),
        }
    }

    /// The document limits nothing.
    pub fn is_open(&self) -> bool {
        self.rules.is_empty()
            && self.git() == GitAccess::Allow
            && self.databases() == Effect::Allow
            && self.cloud() == Effect::Allow
            && self.mcp() == McpAccess::Rules
    }

    /// Some of what the agent does waits for a person.
    pub fn asks(&self) -> bool {
        self.rules.iter().any(|r| r.effect == Effect::Approve)
            || matches!(
                self.git(),
                GitAccess::ApproveDelete | GitAccess::ApprovePush
            )
            || self.databases() == Effect::Approve
            || self.cloud() == Effect::Approve
    }

    /// What a document says of a kind of access: a version 1 document that has rules refuses it, and so does one that
    /// should name it and doesn't.
    fn kind<T>(&self, said: Option<T>, open: T, refused: T) -> T {
        match said {
            Some(t) if self.v >= 2 => t,
            None if self.v == 1 && self.rules.is_empty() => open,
            _ => refused,
        }
    }

    pub fn git(&self) -> GitAccess {
        self.kind(self.git, GitAccess::Allow, GitAccess::Deny)
    }

    pub fn databases(&self) -> Effect {
        self.kind(self.databases, Effect::Allow, Effect::Deny)
    }

    pub fn cloud(&self) -> Effect {
        self.kind(self.cloud, Effect::Allow, Effect::Deny)
    }

    pub fn mcp(&self) -> McpAccess {
        self.kind(self.mcp, McpAccess::Rules, McpAccess::Deny)
    }

    /// The first matching rule's decision; no match denies once there is any rule.
    ///
    /// The path is compared in one canonical form, so that a deny or approve rule can't be stepped around by
    /// writing the same route another way: a character and its `%XX` escape are the same, repeated `/` collapse, a
    /// trailing `/` is dropped and letters compare without case. The rules' own paths are put in that form too. A path that can't be put in that form safely
    /// (an encoded `/` or `\`, a `.` or `..` segment, a broken escape) is denied whatever the rules say.
    ///
    /// Some servers drop `;x=1` from a path segment before they route, others keep it. The gateway can't know which one
    /// it calls, so such a path is decided both ways and has to pass both.
    ///
    /// The answers are one per reading; [`decide_all`] applies them all, the rates of both included.
    fn decisions(&self, call: Call<'_>) -> Vec<Decision> {
        if self.rules.is_empty() {
            return vec![Decision::Allow {
                rule: 0,
                rate: None,
            }];
        }
        let Some(path) = canonical_path(call.path) else {
            return vec![Decision::Deny { rule: None }];
        };
        let mut out = vec![self.first_match(call, &path)];
        match without_parameters(&path) {
            Parameters::None => {}
            Parameters::Unsafe => out = vec![Decision::Deny { rule: None }],
            Parameters::Dropped(plain) => {
                let dropped = self.first_match(call, &plain);
                // The same rule twice is one rule: its rate counts the call once.
                if dropped != out[0] {
                    out.push(dropped);
                }
            }
        }
        out
    }

    /// The strictest of [`Self::decisions`].
    #[cfg(test)]
    fn decide(&self, call: Call<'_>) -> Decision {
        let rank = |d: &Decision| match d {
            Decision::Deny { .. } => 0,
            Decision::Approve { .. } => 1,
            Decision::Allow { .. } => 2,
        };
        self.decisions(call).into_iter().min_by_key(rank).unwrap()
    }

    fn first_match(&self, call: Call<'_>, path: &str) -> Decision {
        let call = Call { path, ..call };
        for (i, r) in self.rules.iter().enumerate() {
            if r.matches(call) {
                return match r.effect {
                    Effect::Allow => Decision::Allow {
                        rule: i,
                        rate: r.rate,
                    },
                    Effect::Approve => Decision::Approve { rule: i },
                    Effect::Deny => Decision::Deny { rule: Some(i) },
                };
            }
        }
        Decision::Deny { rule: None }
    }
}

impl Rule {
    fn matches(&self, call: Call<'_>) -> bool {
        (self.methods.is_empty()
            || self
                .methods
                .iter()
                .any(|m| m.eq_ignore_ascii_case(call.method)))
            && (self.hosts.is_empty() || self.hosts.iter().any(|h| host_matches(h, call.host)))
            && (self.paths.is_empty()
                || self
                    .paths
                    .iter()
                    .any(|p| path_matches(p, call.path, self.effect)))
    }
}

fn host_pattern_ok(h: &str) -> bool {
    let name = h.strip_prefix("*.").unwrap_or(h);
    !name.is_empty()
        && h.len() <= MAX_PATTERN_LEN
        && name.split('.').all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

fn path_pattern_ok(p: &str) -> bool {
    let body = p.strip_suffix('*').unwrap_or(p);
    p.starts_with('/')
        && p.len() <= MAX_PATTERN_LEN
        && !body.contains('*')
        && !p
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        // A rule no call can meet would look like it protects something.
        && canonical_pattern(p).is_some()
}

fn host_matches(pattern: &str, host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    match pattern.strip_prefix("*.") {
        Some(base) => {
            host.len() > base.len() + 1
                && host.ends_with(base)
                && host[..host.len() - base.len()].ends_with('.')
        }
        None => host == pattern,
    }
}

/// `path` is already canonical (see [`canonical_path`]); the pattern is put in the same form here.
fn path_matches(pattern: &str, path: &str, effect: Effect) -> bool {
    match canonical_pattern(pattern).or_else(|| stored_pattern(pattern, effect)) {
        Some(Pattern::Exact(p)) => path == p,
        Some(Pattern::Prefix(prefix)) => {
            // `/v1/charges/*` also covers `/v1/charges`, which a trailing `/` would otherwise lose.
            path.starts_with(&prefix)
                || prefix
                    .strip_suffix('/')
                    .is_some_and(|p| !p.is_empty() && path == p)
        }
        None => false,
    }
}

/// A path pattern in the form of [`canonical_path`].
enum Pattern {
    Exact(String),
    Prefix(String),
}

/// How a pattern [`path_pattern_ok`] refuses today, but once saved, is read: a rule that protects something never stops.
fn stored_pattern(pattern: &str, effect: Effect) -> Option<Pattern> {
    let Some(prefix) = pattern.strip_suffix('*') else {
        // Up to its `?` or `#`, as the path of a call is.
        return canonical_path(pattern).map(Pattern::Exact);
    };
    // Cut inside an escape (`/a/%2*`): everything before it is held back, and nothing more is allowed.
    let cut = prefix.rfind('%').filter(|at| prefix.len() - at < 3)?;
    match effect {
        Effect::Allow => None,
        Effect::Approve | Effect::Deny => canonical_pattern(&format!("{}*", &prefix[..cut])),
    }
}

/// `None` for a pattern no call can match: a `?` or `#`, or a path [`canonical_path`] refuses.
fn canonical_pattern(pattern: &str) -> Option<Pattern> {
    if pattern.contains(['?', '#']) {
        return None;
    }
    let Some(prefix) = pattern.strip_suffix('*') else {
        return canonical_path(pattern).map(Pattern::Exact);
    };
    let prefix = one_spelling(prefix)?;
    // The last segment goes on after the `*`: `/v1/.*` is every name that starts with a dot.
    let whole = prefix.rsplit_once('/').map_or("", |(whole, _)| whole);
    (!has_dot_segment(whole)).then_some(Pattern::Prefix(prefix))
}

fn collapse_slashes(p: &str) -> String {
    let mut out = String::with_capacity(p.len());
    for c in p.chars() {
        if c == '/' && out.ends_with('/') {
            continue;
        }
        out.push(c);
    }
    out
}

/// A request path in the one form rules compare against, or `None` when it can't be put in that form safely.
fn canonical_path(raw: &str) -> Option<String> {
    let raw = raw.split(['?', '#']).next().unwrap_or_default();
    let mut out = one_spelling(raw)?;
    if has_dot_segment(&out) {
        return None;
    }
    if out.len() > 1 && out.ends_with('/') {
        out.pop();
    }
    Some(out)
}

fn has_dot_segment(path: &str) -> bool {
    path.split('/').any(|seg| seg == "." || seg == "..")
}

/// `raw` with every character written in one way, whichever way it came: letters in lower case, visible ASCII as it is
/// and everything else as an upper-case `%XX`, so `:` and `%3A`, or `\u{e9}` and `%C3%89`, are the same. Repeated `/`
/// collapse. `None` for a broken escape, a control character, a `\`, or an escaped `/` or `%`.
fn one_spelling(raw: &str) -> Option<String> {
    if !raw.starts_with('/') {
        return None;
    }
    let bytes = raw.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let mut b = bytes[i];
        i += 1;
        if b == b'%' {
            let digit = |at: usize| char::from(*bytes.get(at)?).to_digit(16);
            b = u8::try_from(digit(i)? * 16 + digit(i + 1)?).ok()?;
            if b == b'/' || b == b'%' {
                return None;
            }
            i += 2;
        }
        if b == b'\\' || b.is_ascii_control() {
            return None;
        }
        decoded.push(b);
    }
    let mut out = String::with_capacity(decoded.len());
    for chunk in decoded.utf8_chunks() {
        for c in chunk.valid().chars().flat_map(char::to_lowercase) {
            // A decoded `?` or `#` is part of the path, so it stays apart from the ones that end it.
            if c.is_ascii_graphic() && !matches!(c, '?' | '#') {
                out.push(c);
            } else {
                escape(c.encode_utf8(&mut [0; 4]).as_bytes(), &mut out);
            }
        }
        escape(chunk.invalid(), &mut out);
    }
    Some(collapse_slashes(&out))
}

fn escape(bytes: &[u8], out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for b in bytes {
        out.push('%');
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 15)]));
    }
}

/// A canonical path as a server that drops path parameters (`;x=1`, RFC 3986 section 3.3) reads it.
enum Parameters {
    /// It has none.
    None,
    Dropped(String),
    /// Without them it has a `.` or `..` segment (`/a/..;/b`).
    Unsafe,
}

fn without_parameters(path: &str) -> Parameters {
    if !path.contains(';') {
        return Parameters::None;
    }
    let plain: Vec<&str> = path
        .split('/')
        .map(|seg| seg.split(';').next().unwrap_or_default())
        .collect();
    // Written again as a request would be: an emptied segment collapses and dots are refused.
    match canonical_path(&plain.join("/")) {
        Some(p) => Parameters::Dropped(p),
        None => Parameters::Unsafe,
    }
}

/// The decision of several documents that all apply (an agent's and its grant's): the strictest wins (deny, then
/// approve, then allow). Allowed: every allowing rule's rate, with the document's index, for the caller to count.
pub fn decide_all<'a>(docs: impl IntoIterator<Item = &'a Limits>, call: Call<'_>) -> Combined {
    let mut out = Combined::Allow { rates: Vec::new() };
    let decisions = docs
        .into_iter()
        .enumerate()
        .flat_map(|(d, doc)| doc.decisions(call).into_iter().map(move |x| (d, x)));
    for (d, decision) in decisions {
        match (decision, &mut out) {
            (Decision::Deny { .. }, _) => return Combined::Deny,
            (Decision::Approve { rule }, Combined::Allow { .. }) => {
                out = Combined::Approve { doc: d, rule }
            }
            (
                Decision::Allow {
                    rule,
                    rate: Some(rate),
                },
                Combined::Allow { rates },
            ) => rates.push((d, rule, rate)),
            _ => {}
        }
    }
    out
}

/// See [`decide_all`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Combined {
    Allow { rates: Vec<(usize, usize, Rate)> },
    Approve { doc: usize, rule: usize },
    Deny,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(json: serde_json::Value) -> Limits {
        let l: Limits = serde_json::from_value(json).unwrap();
        l.validate().unwrap();
        l
    }

    fn call<'a>(method: &'a str, host: &'a str, path: &'a str) -> Call<'a> {
        Call { method, host, path }
    }

    #[test]
    fn a_rule_and_a_call_meet_however_each_is_written() {
        for (rule, paths) in [
            (
                "/caf\u{e9}/*",
                vec!["/caf%C3%A9/x", "/caf%c3%a9", "/CAF%C3%89/x"],
            ),
            ("/caf%c3%a9/*", vec!["/caf%C3%A9/x", "/caf\u{e9}/x"]),
            ("/caf\u{e9}", vec!["/caf%C3%A9", "/caf%C3%89/"]),
            ("/v1/@me/*", vec!["/v1/@me/1", "/v1/%40me/1"]),
            ("/v1/%40me/*", vec!["/v1/@me/1", "/v1/%40me"]),
            ("/x+y/*", vec!["/x%2By/1", "/x%2by/1", "/x+y/1"]),
            (
                "/v1/x:destroy",
                vec!["/v1/x:destroy", "/v1/x%3Adestroy", "/v1/%78%3adestroy"],
            ),
            ("/v1/x%3Adestroy", vec!["/v1/x:destroy"]),
            ("/a%20b/*", vec!["/a%20b/c"]),
            ("/v1/%61dmin/*", vec!["/v1/admin/x"]),
            ("/v1/.*", vec!["/v1/.env"]),
            ("/v1/%FF*", vec!["/v1/%ff1"]),
        ] {
            let l = doc(serde_json::json!({"v": 1, "rules": [
                {"paths": [rule], "effect": "deny"},
                {"effect": "allow"},
            ]}));
            for path in paths {
                assert_eq!(
                    l.decide(call("GET", "h.example.com", path)),
                    Decision::Deny { rule: Some(0) },
                    "{rule} {path}"
                );
            }
            for path in ["/", "/v1/other", "/cafe/x", "/x%20y/1", "/v1/x%3Fdestroy"] {
                assert_eq!(
                    l.decide(call("GET", "h.example.com", path)),
                    Decision::Allow {
                        rule: 1,
                        rate: None
                    },
                    "{rule} {path}"
                );
            }
        }
    }

    #[test]
    fn a_path_no_call_can_have_is_refused_in_a_rule() {
        for bad in [
            "/a%", "/a%2*", "/a%zz/*", "/a%2Fb", "/a%5cb/*", "/a\\b", "/a%25", "/a/../b", "/a/./*",
            "/a%00*", "/a?b=1", "/a?b=*", "/a#b*",
        ] {
            let l: Limits = serde_json::from_value(serde_json::json!({"v": 1, "rules": [
                {"paths": [bad], "effect": "deny"},
            ]}))
            .unwrap();
            assert!(l.validate().is_err(), "{bad}");
        }
    }

    #[test]
    fn a_stored_rule_that_can_no_longer_be_saved_still_protects() {
        for (rule, path) in [
            ("/files/%2*", "/files/%20x"),
            ("/files/%2*", "/files/+x"),
            ("/files/%*", "/files/%C3%A9"),
            ("/files?x=1", "/files"),
            ("/files#x", "/files/"),
        ] {
            for effect in ["deny", "approve"] {
                let l = limits(serde_json::json!({"v": 1, "rules": [
                    {"paths": [rule], "effect": effect},
                    {"effect": "allow"},
                ]}));
                assert!(l.validate().is_err(), "{rule}");
                assert!(
                    !matches!(
                        l.decide(call("GET", "h.example.com", path)),
                        Decision::Allow { .. }
                    ),
                    "{effect} {rule} {path}"
                );
            }
        }
        // What such a rule allows grows by nothing.
        let l = limits(serde_json::json!({"v": 1, "rules": [
            {"paths": ["/files/%2*"], "effect": "allow"},
        ]}));
        assert_eq!(
            l.decide(call("GET", "h.example.com", "/files/x")),
            Decision::Deny { rule: None }
        );
    }

    #[test]
    fn a_path_parameter_never_passes_a_deny_or_an_approval() {
        let l = doc(serde_json::json!({"v": 1, "rules": [
            {"paths": ["/admin/*"], "effect": "deny"},
            {"paths": ["/v1/refunds"], "effect": "approve"},
            {"effect": "allow"},
        ]}));
        for path in [
            "/admin;x=1/x",
            "/admin;/x",
            "/;a/admin/x",
            "/admin%3Bx=1/x",
            "/admin%3bx/x",
            "/Admin;x/x;y",
            "/admin;x",
        ] {
            assert_eq!(
                l.decide(call("GET", "h.example.com", path)),
                Decision::Deny { rule: Some(0) },
                "{path}"
            );
        }
        for path in ["/v1/x/..;/refunds", "/v1/.;a/x", "/v1/..%3B/admin/x"] {
            assert_eq!(
                l.decide(call("GET", "h.example.com", path)),
                Decision::Deny { rule: None },
                "{path}"
            );
        }
        assert_eq!(
            l.decide(call("POST", "h.example.com", "/v1/refunds;a=b")),
            Decision::Approve { rule: 1 }
        );
        // An ordinary use of them still goes through, and one after `?` is no path parameter.
        for path in ["/v1/maps;zoom=3/tiles", "/v1/charges?next=/admin;x/x"] {
            assert_eq!(
                l.decide(call("GET", "h.example.com", path)),
                Decision::Allow {
                    rule: 2,
                    rate: None
                },
                "{path}"
            );
        }
    }

    #[test]
    fn a_path_parameter_never_passes_a_rate() {
        let rate = |max, per| Rate { max, per };
        let l = doc(serde_json::json!({"v": 1, "rules": [
            {"paths": ["/v1/charges"], "effect": "allow", "rate": {"max": 1, "per": "hour"}},
            {"paths": ["/v1/*"], "effect": "allow", "rate": {"max": 9, "per": "minute"}},
            {"effect": "allow"},
        ]}));
        let rates = |path| match decide_all([&l], call("POST", "h.example.com", path)) {
            Combined::Allow { rates } => rates,
            other => panic!("{path}: {other:?}"),
        };
        let (charges, v1) = ((0, 0, rate(1, Per::Hour)), (0, 1, rate(9, Per::Minute)));
        assert_eq!(rates("/v1/charges"), [charges]);
        // The rates of both readings count, and one that both share counts the call once.
        assert_eq!(rates("/v1/charges;x=1"), [v1, charges]);
        assert_eq!(rates("/v1/other;x=1"), [v1]);
        // Also when the path as it is written has none.
        assert_eq!(rates("/v1;x=1/charges"), [charges]);
        assert_eq!(rates("/v2;x=1"), []);
    }

    #[test]
    fn a_path_parameter_widens_no_allow_rule() {
        let l = doc(serde_json::json!({"v": 1, "rules": [
            {"paths": ["/v1/status"], "effect": "allow"},
        ]}));
        assert_eq!(
            l.decide(call("GET", "h.example.com", "/v1/status;admin")),
            Decision::Deny { rule: None }
        );
        // A rule may name one itself.
        let named = doc(serde_json::json!({"v": 1, "rules": [
            {"paths": ["/v1/a;b"], "effect": "deny"},
            {"effect": "allow"},
        ]}));
        assert_eq!(
            named.decide(call("GET", "h.example.com", "/v1/a;b")),
            Decision::Deny { rule: Some(0) }
        );
    }

    #[test]
    fn the_first_matching_rule_decides_and_no_match_denies() {
        let l = doc(serde_json::json!({"v": 1, "rules": [
            {"methods": ["GET"], "paths": ["/v1/charges*"], "effect": "allow", "rate": {"max": 120, "per": "minute"}},
            {"methods": ["POST"], "paths": ["/v1/refunds"], "effect": "approve"},
            {"hosts": ["*.example.com"], "effect": "deny"},
        ]}));
        assert_eq!(
            l.decide(call("GET", "api.stripe.com", "/v1/charges/ch_1")),
            Decision::Allow {
                rule: 0,
                rate: Some(Rate {
                    max: 120,
                    per: Per::Minute
                })
            }
        );
        assert_eq!(
            l.decide(call("post", "api.stripe.com", "/v1/refunds")),
            Decision::Approve { rule: 1 }
        );
        assert_eq!(
            l.decide(call("GET", "a.example.com", "/x")),
            Decision::Deny { rule: Some(2) }
        );
        assert_eq!(
            l.decide(call("POST", "api.stripe.com", "/v1/refunds/x")),
            Decision::Deny { rule: None }
        );
        assert_eq!(
            doc(serde_json::json!({"v": 1, "rules": []})).decide(call("DELETE", "h", "/")),
            Decision::Allow {
                rule: 0,
                rate: None
            }
        );
    }

    #[test]
    fn a_route_written_another_way_still_meets_its_deny_or_approve_rule() {
        let l = doc(serde_json::json!({"v": 1, "rules": [
            {"methods": ["POST"], "paths": ["/v1/refunds"], "effect": "approve"},
            {"paths": ["/admin/*"], "effect": "deny"},
            {"effect": "allow"},
        ]}));
        for p in [
            "/v1/refunds",
            "/v1/%72efunds",
            "/v1/%52EFUNDS",
            "/v1/refunds/",
            "//v1/refunds",
            "/v1//refunds",
            "/V1/Refunds",
            "/v1/refunds?x=1",
        ] {
            assert_eq!(
                l.decide(call("POST", "api.stripe.com", p)),
                Decision::Approve { rule: 0 },
                "{p}"
            );
        }
        for p in [
            "/admin",
            "/admin/",
            "/ADMIN/users",
            "//admin/x",
            "/%61dmin/x",
        ] {
            assert_eq!(
                l.decide(call("GET", "h", p)),
                Decision::Deny { rule: Some(1) },
                "{p}"
            );
        }
        // A path that can't be put in one form safely is denied, whatever the rules say.
        for p in [
            "/v1%2Frefunds",
            "/v1/%2frefunds",
            "/v1/./refunds",
            "/x/../v1/refunds",
            "/v1/refunds%",
            "/v1/re%zzfunds",
            "/v1\\refunds",
            "/v1/%25",
        ] {
            assert_eq!(
                l.decide(call("POST", "h", p)),
                Decision::Deny { rule: None },
                "{p}"
            );
        }
        // Other paths are untouched by the approve rule.
        assert_eq!(
            l.decide(call("POST", "h", "/v1/refundsx")),
            Decision::Allow {
                rule: 2,
                rate: None
            }
        );
    }

    #[test]
    fn hosts_match_by_name_or_subdomain_only() {
        assert!(host_matches("api.stripe.com", "API.stripe.com."));
        assert!(host_matches("*.stripe.com", "api.stripe.com"));
        assert!(!host_matches("*.stripe.com", "stripe.com"));
        assert!(!host_matches("*.stripe.com", "evilstripe.com"));
        assert!(!host_matches("api.stripe.com", "api.stripe.com.evil.io"));
    }

    #[test]
    fn only_closed_patterns_are_accepted() {
        for bad in [
            serde_json::json!({"v": 2, "rules": []}),
            serde_json::json!({"v": 1, "rules": [{"methods": ["TRACE"], "effect": "allow"}]}),
            serde_json::json!({"v": 1, "rules": [{"hosts": ["API.example.com"], "effect": "allow"}]}),
            serde_json::json!({"v": 1, "rules": [{"hosts": ["a.*.com"], "effect": "allow"}]}),
            serde_json::json!({"v": 1, "rules": [{"paths": ["v1/x"], "effect": "allow"}]}),
            serde_json::json!({"v": 1, "rules": [{"paths": ["/a*/b"], "effect": "allow"}]}),
            serde_json::json!({"v": 1, "rules": [{"effect": "deny", "rate": {"max": 1, "per": "second"}}]}),
            serde_json::json!({"v": 1, "rules": [{"effect": "allow", "rate": {"max": 0, "per": "second"}}]}),
        ] {
            let l: Limits = serde_json::from_value(bad.clone()).unwrap();
            assert!(l.validate().is_err(), "{bad}");
        }
        assert!(
            serde_json::from_value::<Limits>(
                serde_json::json!({"v": 1, "rules": [{"effect": "maybe"}]})
            )
            .is_err()
        );
        assert!(
            serde_json::from_value::<Limits>(serde_json::json!({"v": 1, "rules": [], "x": 1}))
                .is_err()
        );
    }

    #[test]
    fn every_document_must_allow_and_the_strictest_wins() {
        let only_get =
            doc(serde_json::json!({"v": 1, "rules": [{"methods": ["GET"], "effect": "allow"}]}));
        let approve_all = doc(serde_json::json!({"v": 1, "rules": [{"effect": "approve"}]}));
        let rated = doc(
            serde_json::json!({"v": 1, "rules": [{"effect": "allow", "rate": {"max": 5, "per": "second"}}]}),
        );
        let get = call("GET", "h", "/");
        assert_eq!(
            decide_all([&only_get, &approve_all], get),
            Combined::Approve { doc: 1, rule: 0 }
        );
        assert_eq!(
            decide_all([&only_get, &approve_all], call("PUT", "h", "/")),
            Combined::Deny
        );
        assert_eq!(
            decide_all([&only_get, &rated], get),
            Combined::Allow {
                rates: vec![(
                    1,
                    0,
                    Rate {
                        max: 5,
                        per: Per::Second
                    }
                )]
            }
        );
    }

    /// A document as it was sent, checked or not.
    fn limits(json: serde_json::Value) -> Limits {
        serde_json::from_value(json).unwrap()
    }

    #[test]
    fn version_2_answers_for_each_kind_of_access() {
        let v2 = |git: &str, databases: &str, cloud: &str, mcp: &str| {
            doc(
                serde_json::json!({"v": 2, "rules": [], "git": git, "databases": databases, "cloud": cloud, "mcp": mcp}),
            )
        };
        let open = v2("allow", "allow", "allow", "rules");
        assert_eq!(open.validate(), Ok(()));
        assert!(open.is_open() && !open.asks());
        let some = v2("approve_delete", "approve", "deny", "deny");
        assert!(!some.is_open() && some.asks());
        assert_eq!(some.git(), GitAccess::ApproveDelete);
        assert_eq!(some.databases(), Effect::Approve);
        assert_eq!(some.cloud(), Effect::Deny);
        assert_eq!(some.mcp(), McpAccess::Deny);
        for one in [
            v2("approve_push", "allow", "allow", "rules"),
            v2("allow", "allow", "approve", "rules"),
        ] {
            assert!(one.asks());
        }
        assert!(!v2("deny", "deny", "deny", "deny").asks());
        // Kinds left out, or set in version 1, are a mistake, and never open anything.
        let short = limits(serde_json::json!({"v": 2, "rules": [], "git": "allow"}));
        assert!(short.validate().is_err());
        assert_eq!(short.databases(), Effect::Deny);
        let old = limits(serde_json::json!({"v": 1, "rules": [], "git": "allow"}));
        assert!(old.validate().is_err());
        assert_eq!(old.git(), GitAccess::Deny);
        assert!(
            limits(serde_json::json!({"v": 3, "rules": []}))
                .validate()
                .is_err()
        );
    }

    #[test]
    fn asking_before_changes_is_what_the_console_saves() {
        let l = Limits::ask_before_changes();
        assert_eq!(l.validate(), Ok(()));
        assert_eq!(
            serde_json::to_value(&l).unwrap(),
            serde_json::json!({
                "v": 2,
                "rules": [
                    {"effect": "allow", "methods": ["GET", "HEAD", "OPTIONS"]},
                    {"effect": "approve"}
                ],
                "git": "approve_push", "databases": "approve", "cloud": "approve", "mcp": "rules"
            })
        );
    }

    #[test]
    fn version_1_with_rules_refuses_every_other_kind() {
        let none = limits(serde_json::json!({"v": 1, "rules": []}));
        assert!(none.validate().is_ok() && none.is_open());
        let some = limits(serde_json::json!({"v": 1, "rules": [{"effect": "allow"}]}));
        assert!(!some.is_open() && !some.asks());
        assert_eq!(some.git(), GitAccess::Deny);
        assert_eq!(some.databases(), Effect::Deny);
        assert_eq!(some.cloud(), Effect::Deny);
        assert_eq!(some.mcp(), McpAccess::Deny);
        assert!(limits(serde_json::json!({"v": 1, "rules": [{"effect": "approve"}]})).asks());
    }
}
