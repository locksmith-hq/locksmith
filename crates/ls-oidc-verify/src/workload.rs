//! Workload identity trust policies (D4 design decisions 2, 3, 4).
//!
//! Pure functions only: create-time validation of a policy, the claim matcher, and the
//! `lsw_` routing handle. Nothing here holds a secret; the handle carries ids, like `lse_`.
//!
//! Handle format: `lsw_` + base64url (no padding) of `org_id(16) || policy_id(16)`. The ids
//! are routing data so the exchange endpoint can open the org under row-level security and
//! load exactly one policy before it looks at the external token.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

pub const HANDLE_PREFIX: &str = "lsw_";
/// The prefix of the handle of a service account's trust.
pub const TRUST_HANDLE_PREFIX: &str = "lst_";
/// The only issuer a `github` policy can name.
pub const GITHUB_ISSUER: &str = "https://token.actions.githubusercontent.com";
/// The issuer of Claude Tag's agents. Every organization that uses Claude Tag gets its tokens from this one issuer.
pub const CLAUDE_TAG_ISSUER: &str = "https://identity.anthropic.com/agents";
const MAX_CONDITIONS: usize = 16;
const MAX_VALUE_LEN: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IssuerKind {
    Github,
    Oidc,
    /// An agent platform that signs Workload Authorization Grants (`typ: oauth-wag+jwt`,
    /// draft-carleton-workload-authz-grant), presented at the OAuth token endpoint as a JWT
    /// bearer grant. Its audience is always the authorization server's issuer.
    Wag,
}

impl IssuerKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Github => "github",
            Self::Oidc => "oidc",
            Self::Wag => "wag",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "github" => Some(Self::Github),
            "oidc" => Some(Self::Oidc),
            "wag" => Some(Self::Wag),
            _ => None,
        }
    }

    /// The claim that must be pinned by an `eq` or `prefix` condition.
    fn subject_claims(self) -> &'static [&'static str] {
        match self {
            Self::Github => &["repository", "sub"],
            Self::Oidc | Self::Wag => &["sub"],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Op {
    /// The claim equals the value.
    Eq,
    /// The claim starts with the value (an `eq`-style pattern with one trailing `*`).
    Prefix,
}

/// One claim test. Conditions are ANDed; a missing claim fails.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Condition {
    pub claim: String,
    pub op: Op,
    pub value: String,
}

/// Why a policy was refused at create time. Static text, safe to return to the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyError {
    Name,
    IssuerNotHttps,
    IssuerNotAllowed,
    Audience,
    NoConditions,
    TooManyConditions,
    BadCondition,
    BareWildcard,
    NoSubjectPin,
    NoCustomerPin,
}

impl PolicyError {
    pub fn detail(self) -> &'static str {
        match self {
            Self::Name => "name must not be empty",
            Self::IssuerNotHttps => {
                "issuer must be an https URL without credentials, query or fragment"
            }
            Self::IssuerNotAllowed => "a github policy can only use the GitHub Actions issuer",
            Self::Audience => "audience is required",
            Self::NoConditions => "at least one condition is required",
            Self::TooManyConditions => "too many conditions",
            Self::BadCondition => {
                "a condition needs a claim name and a value (a trailing * is the only wildcard)"
            }
            Self::BareWildcard => "a bare * is not allowed; pin the claim to a value",
            Self::NoSubjectPin => {
                "a condition must pin the subject (repository or sub), and a pattern must hold the whole owner name (`acme/*`, not `acme*`)"
            }
            Self::NoCustomerPin => {
                "every customer of this agent platform shares this issuer, so a condition must name your organization there: `tenant` set to its organization ID, or `sub` up to and including `/agent/`"
            }
        }
    }
}

/// A validated policy ready to store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedPolicy {
    pub issuer_kind: IssuerKind,
    pub issuer: String,
    pub audience: String,
    pub conditions: Vec<Condition>,
}

/// A condition as sent by the caller: `value` may end in one `*`.
#[derive(Debug, Clone, Deserialize)]
pub struct ConditionInput {
    pub claim: String,
    pub value: String,
}

/// Validate a create request. `issuer` is ignored (fixed) for `github`.
pub fn validate(
    name: &str,
    kind: IssuerKind,
    issuer: Option<&str>,
    audience: &str,
    inputs: &[ConditionInput],
) -> Result<ValidatedPolicy, PolicyError> {
    if name.trim().is_empty() {
        return Err(PolicyError::Name);
    }
    let issuer = match kind {
        IssuerKind::Github => match issuer {
            None => GITHUB_ISSUER.to_owned(),
            Some(i) if i.trim_end_matches('/') == GITHUB_ISSUER => GITHUB_ISSUER.to_owned(),
            Some(_) => return Err(PolicyError::IssuerNotAllowed),
        },
        IssuerKind::Oidc | IssuerKind::Wag => normalise_issuer(issuer.unwrap_or(""))?,
    };
    if audience.trim().is_empty() {
        return Err(PolicyError::Audience);
    }
    // Most WAG issuers name one platform account (one customer), so conditions only narrow which of that account's
    // agents sign in, and none means every one. A shared issuer needs the one that names the customer (below).
    if inputs.is_empty() && kind != IssuerKind::Wag {
        return Err(PolicyError::NoConditions);
    }
    if inputs.len() > MAX_CONDITIONS {
        return Err(PolicyError::TooManyConditions);
    }
    let mut conditions = Vec::with_capacity(inputs.len());
    for i in inputs {
        conditions.push(parse_condition(i)?);
    }
    if !names_one_owner(kind, &issuer, &conditions) {
        return Err(if kind == IssuerKind::Wag {
            PolicyError::NoCustomerPin
        } else {
            PolicyError::NoSubjectPin
        });
    }
    Ok(ValidatedPolicy {
        issuer_kind: kind,
        issuer,
        audience: audience.trim().to_owned(),
        conditions,
    })
}

/// How the subject names its owner on an issuer that all customers of a platform share: what comes before the owner,
/// and the character that ends it. `None` for an issuer of one customer, such as a cluster of their own.
fn owner_in_subject(issuer: &str) -> Option<(&'static str, char)> {
    let host = issuer.strip_prefix("https://")?.split(['/', ':']).next()?;
    match host.to_ascii_lowercase().as_str() {
        "token.actions.githubusercontent.com" => Some(("repo:", '/')),
        "gitlab.com" => Some(("project_path:", '/')),
        "app.terraform.io" | "app.eu.terraform.io" | "agent.buildkite.com" => {
            Some(("organization:", ':'))
        }
        _ => None,
    }
}

/// A subject pin must narrow the caller to one owner. An exact value always does. A prefix on a shared issuer must fix
/// the owner: `repo:*`, `project_path:acme*` or `organization:acme*` would let `acme-evil` in, so the character that
/// ends the owner's name must be in the prefix.
fn pins_subject(issuer: &str, c: &Condition) -> bool {
    if c.op == Op::Eq {
        return true;
    }
    let Some((before, end)) = owner_in_subject(issuer) else {
        return true;
    };
    let owner_and_rest = if c.claim == "sub" {
        match c.value.strip_prefix(before) {
            Some(r) => r,
            None => return false,
        }
    } else {
        c.value.as_str()
    };
    matches!(owner_and_rest.split_once(end), Some((owner, _)) if !owner.is_empty())
}

/// Whether the conditions hold the caller to one owner. Asked when a policy is made and at every exchange, so a policy
/// stored before this rule cannot let another owner in.
fn names_one_owner(kind: IssuerKind, issuer: &str, conditions: &[Condition]) -> bool {
    if kind == IssuerKind::Wag {
        return !shared_wag_issuer(issuer) || conditions.iter().any(names_platform_customer);
    }
    conditions
        .iter()
        .any(|c| kind.subject_claims().contains(&c.claim.as_str()) && pins_subject(issuer, c))
}

/// The host that signs for Anthropic's agent platforms, and the path under which each customer has an issuer of its own.
const ANTHROPIC_HOST: &str = "identity.anthropic.com";
const ANTHROPIC_OWN_ISSUERS: &str = "issuers/";
/// What comes before the organization in the subject of a token from [`ANTHROPIC_HOST`]'s shared issuer.
pub const CLAUDE_TAG_SUBJECT: &str = "wimse://identity.anthropic.com/org/";

/// Whether several customers of an agent platform share this issuer, so that a token's issuer does not say whose agent
/// it is. On a host known to have one, every issuer counts as shared unless its path says it is one customer's own.
pub fn shared_wag_issuer(issuer: &str) -> bool {
    let Some(rest) = issuer.strip_prefix("https://") else {
        return false;
    };
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let host = authority.split(':').next().unwrap_or_default();
    host.eq_ignore_ascii_case(ANTHROPIC_HOST)
        && path
            .strip_prefix(ANTHROPIC_OWN_ISSUERS)
            .is_none_or(str::is_empty)
}

/// Whether a condition holds a token of a shared WAG issuer to one customer: its exact `tenant`, or a `sub` that is
/// exact or fixes the whole organization id (`.../org/acme*` would let `acme-evil` in).
fn names_platform_customer(c: &Condition) -> bool {
    match (c.claim.as_str(), c.op) {
        ("tenant" | "sub", Op::Eq) => true,
        ("sub", Op::Prefix) => matches!(
            c.value.strip_prefix(CLAUDE_TAG_SUBJECT).and_then(|r| r.split_once('/')),
            Some((org, _)) if !org.is_empty()
        ),
        _ => false,
    }
}

/// Whether a stored policy lets a caller with these verified `claims` in.
pub fn admits(kind: IssuerKind, issuer: &str, conditions: &[Condition], claims: &Value) -> bool {
    names_one_owner(kind, issuer, conditions) && matches(conditions, claims)
}

/// Whether a stored `wag` registration lets the agent of a grant with these verified `claims` in. With no conditions it
/// lets every agent of its issuer in, unless customers share that issuer.
pub fn admits_grant(issuer: &str, conditions: &[Condition], claims: &Value) -> bool {
    names_one_owner(IssuerKind::Wag, issuer, conditions)
        && (conditions.is_empty() || matches(conditions, claims))
}

/// `raw` without a trailing slash, when it is a plain https URL.
pub fn normalise_issuer(raw: &str) -> Result<String, PolicyError> {
    let rest = raw
        .strip_prefix("https://")
        .ok_or(PolicyError::IssuerNotHttps)?;
    let host_part = rest.split('/').next().unwrap_or("");
    if host_part.is_empty()
        || host_part.contains('@')
        || raw.contains('?')
        || raw.contains('#')
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(PolicyError::IssuerNotHttps);
    }
    Ok(raw.trim_end_matches('/').to_owned())
}

fn parse_condition(i: &ConditionInput) -> Result<Condition, PolicyError> {
    let claim = i.claim.trim();
    let value = i.value.as_str();
    if claim.is_empty() || value.is_empty() || value.len() > MAX_VALUE_LEN || claim.len() > 64 {
        return Err(PolicyError::BadCondition);
    }
    if value == "*" {
        return Err(PolicyError::BareWildcard);
    }
    let star = value.matches('*').count();
    let (op, v) = match value.strip_suffix('*') {
        Some(prefix) if star == 1 => (Op::Prefix, prefix),
        None if star == 0 => (Op::Eq, value),
        _ => return Err(PolicyError::BadCondition),
    };
    Ok(Condition {
        claim: claim.to_owned(),
        op,
        value: v.to_owned(),
    })
}

/// True when every condition holds on `claims`. A missing or non-string claim fails; an
/// empty condition list never matches (fail closed).
pub fn matches(conditions: &[Condition], claims: &Value) -> bool {
    if conditions.is_empty() {
        return false;
    }
    conditions
        .iter()
        .all(|c| match claims.get(&c.claim).and_then(Value::as_str) {
            Some(actual) => match c.op {
                Op::Eq => actual == c.value,
                // An empty stored prefix would match everything: treat it as no match.
                Op::Prefix => !c.value.is_empty() && actual.starts_with(&c.value),
            },
            None => false,
        })
}

/// The `lsw_` handle for a policy.
pub fn encode_handle(org_id: Uuid, policy_id: Uuid) -> String {
    encode_ids(HANDLE_PREFIX, org_id, policy_id)
}

/// Parse a handle into `(org_id, policy_id)`; `None` for anything malformed.
pub fn parse_handle(text: &str) -> Option<(Uuid, Uuid)> {
    parse_ids(HANDLE_PREFIX, text)
}

/// The `lst_` handle of a service account's trust: the same routing value under a prefix of its own.
pub fn encode_trust_handle(org_id: Uuid, trust_id: Uuid) -> String {
    encode_ids(TRUST_HANDLE_PREFIX, org_id, trust_id)
}

/// Parse a trust's handle into `(org_id, trust_id)`; `None` for anything malformed.
pub fn parse_trust_handle(text: &str) -> Option<(Uuid, Uuid)> {
    parse_ids(TRUST_HANDLE_PREFIX, text)
}

/// A handle for the row `id` of `org_id` that a caller with no sign-in names it by: `prefix`, then both ids.
pub fn encode_ids(prefix: &str, org_id: Uuid, id: Uuid) -> String {
    let mut raw = [0u8; 32];
    raw[..16].copy_from_slice(org_id.as_bytes());
    raw[16..].copy_from_slice(id.as_bytes());
    format!("{prefix}{}", URL_SAFE_NO_PAD.encode(raw))
}

/// The `(org_id, id)` of a handle [`encode_ids`] made with `prefix`.
pub fn parse_ids(prefix: &str, text: &str) -> Option<(Uuid, Uuid)> {
    let raw = URL_SAFE_NO_PAD
        .decode(text.trim().strip_prefix(prefix)?)
        .ok()?;
    if raw.len() != 32 {
        return None;
    }
    Some((
        Uuid::from_slice(&raw[..16]).ok()?,
        Uuid::from_slice(&raw[16..]).ok()?,
    ))
}

/// Whether every customer of a platform shares this issuer, so that a subject alone does not say whose it is.
pub fn shared_issuer(issuer: &str) -> bool {
    owner_in_subject(issuer).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ci(claim: &str, value: &str) -> ConditionInput {
        ConditionInput {
            claim: claim.into(),
            value: value.into(),
        }
    }

    #[test]
    fn a_policy_stored_before_the_owner_rule_lets_nobody_in() {
        let prefix = |claim: &str, value: &str| Condition {
            claim: claim.into(),
            op: Op::Prefix,
            value: value.into(),
        };
        let gitlab = "https://gitlab.com";
        let evil = json!({ "sub": "project_path:acme-evil/shop:ref_type:branch:ref:main" });
        let ours = json!({ "sub": "project_path:acme/shop:ref_type:branch:ref:main" });
        let loose = [prefix("sub", "project_path:acme")];
        assert!(
            matches(&loose, &evil),
            "the conditions alone would let it in"
        );
        assert!(!admits(IssuerKind::Oidc, gitlab, &loose, &evil));
        assert!(!admits(IssuerKind::Oidc, gitlab, &loose, &ours));
        let whole = [prefix("sub", "project_path:acme/")];
        assert!(admits(IssuerKind::Oidc, gitlab, &whole, &ours));
        assert!(!admits(IssuerKind::Oidc, gitlab, &whole, &evil));
        // A cluster of their own has one owner, so its older policies stay good.
        let cluster = [prefix("sub", "system:serviceaccount:ci")];
        let pod = json!({ "sub": "system:serviceaccount:ci:runner" });
        assert!(admits(
            IssuerKind::Oidc,
            "https://oidc.example.com",
            &cluster,
            &pod
        ));
    }

    #[test]
    fn workload_policy_wag_conditions_are_optional_narrowing() {
        let iss = "https://identity.platform.example/issuers/iss_abc";
        let p = validate(
            "claude",
            IssuerKind::Wag,
            Some(iss),
            "https://as.example/v1/oauth",
            &[],
        )
        .unwrap();
        assert_eq!(p.issuer, iss);
        assert!(p.conditions.is_empty());
        let p = validate(
            "triage",
            IssuerKind::Wag,
            Some(iss),
            "https://as.example/v1/oauth",
            &[ci("agent_id", "agent_011")],
        )
        .unwrap();
        assert_eq!(p.conditions.len(), 1);
        assert_eq!(
            validate("x", IssuerKind::Wag, Some("http://a"), "aud", &[]).unwrap_err(),
            PolicyError::IssuerNotHttps
        );
        assert_eq!(
            validate(
                "x",
                IssuerKind::Wag,
                Some(iss),
                "aud",
                &[ci("agent_id", "*")]
            )
            .unwrap_err(),
            PolicyError::BareWildcard
        );
        assert_eq!(IssuerKind::parse("wag"), Some(IssuerKind::Wag));
        assert_eq!(IssuerKind::Wag.as_str(), "wag");
    }

    #[test]
    fn a_shared_platform_issuer_needs_a_condition_that_names_the_customer() {
        let make = |issuer: &str, c: &[ConditionInput]| {
            validate(
                "tag",
                IssuerKind::Wag,
                Some(issuer),
                "https://as.example",
                c,
            )
        };
        let org = "wimse://identity.anthropic.com/org/org_acme/agent/";
        for loose in [
            vec![],
            vec![ci("agent_id", "cagt_1")],
            vec![ci("tenant", "org_acme*")],
            vec![ci("sub", "wimse://identity.anthropic.com/org/*")],
            vec![ci("sub", "wimse://identity.anthropic.com/org/org_acme*")],
            vec![ci("sub", "wimse://identity.anthropic.com/org//*")],
            vec![ci("sub", "wimse://other.example/org/org_acme/agent/*")],
        ] {
            assert_eq!(
                make(CLAUDE_TAG_ISSUER, &loose).unwrap_err(),
                PolicyError::NoCustomerPin,
                "{loose:?}"
            );
        }
        for exact in [
            ci("tenant", "org_acme"),
            ci("sub", &format!("{org}*")),
            ci("sub", &format!("{org}cagt_1")),
        ] {
            assert!(make(CLAUDE_TAG_ISSUER, &[exact]).is_ok());
        }
        // Every spelling of that host's shared issuers, and none of a customer's own.
        for shared in [
            "https://identity.anthropic.com",
            "https://identity.anthropic.com/agents/",
            "https://IDENTITY.anthropic.com:443/agents",
            "https://identity.anthropic.com/issuers",
            "https://identity.anthropic.com/issuers/",
            "https://identity.anthropic.com/new",
        ] {
            assert_eq!(
                make(shared, &[]).unwrap_err(),
                PolicyError::NoCustomerPin,
                "{shared}"
            );
        }
        assert!(make("https://identity.anthropic.com/issuers/iss_1", &[]).is_ok());
        assert!(!shared_wag_issuer("http://127.0.0.1:9"));
        assert!(PolicyError::NoCustomerPin.detail().contains("tenant"));
    }

    #[test]
    fn a_registration_stored_before_the_customer_rule_lets_nobody_in() {
        let ours = json!({
            "sub": "wimse://identity.anthropic.com/org/org_acme/agent/cagt_1", "tenant": "org_acme",
        });
        let theirs = json!({
            "sub": "wimse://identity.anthropic.com/org/org_other/agent/cagt_1", "tenant": "org_other",
        });
        assert!(!admits_grant(CLAUDE_TAG_ISSUER, &[], &ours));
        let pinned = [Condition {
            claim: "tenant".into(),
            op: Op::Eq,
            value: "org_acme".into(),
        }];
        assert!(admits_grant(CLAUDE_TAG_ISSUER, &pinned, &ours));
        assert!(!admits_grant(CLAUDE_TAG_ISSUER, &pinned, &theirs));
        // An issuer of one customer may have no condition.
        assert!(admits_grant("https://identity.example/a", &[], &theirs));
    }

    fn gh(inputs: &[ConditionInput]) -> Result<ValidatedPolicy, PolicyError> {
        validate(
            "ci",
            IssuerKind::Github,
            None,
            "https://locksmith.example",
            inputs,
        )
    }

    #[test]
    fn github_policy_pins_repository_and_fixes_issuer() {
        let p = gh(&[ci("repository", "acme/app"), ci("ref", "refs/heads/main")]).unwrap();
        assert_eq!(p.issuer, GITHUB_ISSUER);
        assert_eq!(p.conditions[0].op, Op::Eq);
    }

    #[test]
    fn github_issuer_cannot_be_overridden() {
        let r = validate(
            "ci",
            IssuerKind::Github,
            Some("https://evil.example"),
            "a",
            &[ci("repository", "a/b")],
        );
        assert_eq!(r.unwrap_err(), PolicyError::IssuerNotAllowed);
    }

    #[test]
    fn subject_pin_is_required() {
        assert_eq!(
            gh(&[ci("ref", "refs/heads/main")]).unwrap_err(),
            PolicyError::NoSubjectPin
        );
        assert_eq!(gh(&[]).unwrap_err(), PolicyError::NoConditions);
    }

    #[test]
    fn github_prefix_pins_must_fix_the_owner() {
        for (claim, value) in [
            ("sub", "repo:*"),
            ("sub", "repo:acme*"),
            ("sub", "repo:/*"),
            ("sub", "*"),
            ("repository", "a*"),
            ("repository", "acme*"),
            ("repository", "/x*"),
        ] {
            assert_eq!(
                gh(&[ci(claim, value)]).unwrap_err(),
                if value == "*" {
                    PolicyError::BareWildcard
                } else {
                    PolicyError::NoSubjectPin
                },
                "{claim}={value}"
            );
        }
        assert!(gh(&[ci("repository", "acme/*")]).is_ok());
        assert!(gh(&[ci("sub", "repo:acme/app:*")]).is_ok());
        assert!(gh(&[ci("sub", "repo:acme/*")]).is_ok());
    }

    #[test]
    fn bare_wildcard_and_inner_wildcards_are_refused() {
        assert_eq!(
            gh(&[ci("repository", "*")]).unwrap_err(),
            PolicyError::BareWildcard
        );
        assert_eq!(
            gh(&[ci("repository", "ac*me/app")]).unwrap_err(),
            PolicyError::BadCondition
        );
        assert_eq!(
            gh(&[ci("repository", "a**")]).unwrap_err(),
            PolicyError::BadCondition
        );
        assert_eq!(
            gh(&[ci("repository", "")]).unwrap_err(),
            PolicyError::BadCondition
        );
    }

    #[test]
    fn trailing_star_becomes_a_prefix_condition() {
        let p = gh(&[ci("repository", "acme/*")]).unwrap();
        assert_eq!(
            p.conditions[0],
            Condition {
                claim: "repository".into(),
                op: Op::Prefix,
                value: "acme/".into()
            }
        );
    }

    #[test]
    fn oidc_policy_on_github_issuer_gets_the_owner_pin_rule() {
        let v = |val: &str| {
            validate(
                "k",
                IssuerKind::Oidc,
                Some(GITHUB_ISSUER),
                "a",
                &[ci("sub", val)],
            )
        };
        assert!(v("repo:acme*").is_err());
        assert!(v("repo:*").is_err());
        assert!(v("repo:acme/api:*").is_ok());
    }

    #[test]
    fn a_prefix_on_any_shared_issuer_must_fix_the_owner() {
        let v = |issuer: &str, val: &str| {
            validate("k", IssuerKind::Oidc, Some(issuer), "a", &[ci("sub", val)])
        };
        for (issuer, loose, closed) in [
            (
                "https://gitlab.com",
                "project_path:acme*",
                "project_path:acme/*",
            ),
            (
                "https://GitLab.com/",
                "project_path:*",
                "project_path:acme/app:*",
            ),
            (
                "https://gitlab.com:443",
                "project_path:/*",
                "project_path:acme/app:ref_type:branch:*",
            ),
            (
                "https://app.terraform.io",
                "organization:acme*",
                "organization:acme:*",
            ),
            (
                "https://app.eu.terraform.io",
                "organization::*",
                "organization:acme:project:x:*",
            ),
            (
                "https://agent.buildkite.com",
                "org*",
                "organization:acme:pipeline:*",
            ),
        ] {
            assert_eq!(
                v(issuer, loose).unwrap_err(),
                PolicyError::NoSubjectPin,
                "{issuer} {loose}"
            );
            assert!(v(issuer, closed).is_ok(), "{issuer} {closed}");
        }
        // An issuer of one customer has no other owner to let in.
        assert!(v("https://k8s.example", "system:serviceaccount:ci:*").is_ok());
        assert!(v("https://gitlab.acme.example", "project_path:acme*").is_ok());
    }

    #[test]
    fn oidc_issuer_must_be_plain_https() {
        let ok = |i: &str| {
            validate(
                "k",
                IssuerKind::Oidc,
                Some(i),
                "a",
                &[ci("sub", "system:serviceaccount:ns:sa")],
            )
        };
        assert_eq!(
            ok("https://k8s.example/").unwrap().issuer,
            "https://k8s.example"
        );
        for bad in [
            "http://k8s.example",
            "k8s.example",
            "https://",
            "https://u:p@k8s.example",
            "https://k8s.example?x=1",
            "https://k8s.example#f",
            "https://a b",
        ] {
            assert_eq!(ok(bad).unwrap_err(), PolicyError::IssuerNotHttps, "{bad}");
        }
        assert_eq!(
            validate("k", IssuerKind::Oidc, None, "a", &[ci("sub", "x")]).unwrap_err(),
            PolicyError::IssuerNotHttps
        );
    }

    #[test]
    fn oidc_needs_a_sub_pin_not_repository() {
        let r = validate(
            "k",
            IssuerKind::Oidc,
            Some("https://k8s.example"),
            "a",
            &[ci("repository", "a/b")],
        );
        assert_eq!(r.unwrap_err(), PolicyError::NoSubjectPin);
    }

    #[test]
    fn audience_and_name_are_required() {
        assert_eq!(
            validate(
                "ci",
                IssuerKind::Github,
                None,
                " ",
                &[ci("repository", "a/b")]
            )
            .unwrap_err(),
            PolicyError::Audience
        );
        assert_eq!(
            validate(
                " ",
                IssuerKind::Github,
                None,
                "a",
                &[ci("repository", "a/b")]
            )
            .unwrap_err(),
            PolicyError::Name
        );
    }

    #[test]
    fn matcher_uses_and_semantics_and_fails_on_missing_claims() {
        let p = gh(&[ci("repository", "acme/app"), ci("ref", "refs/heads/*")]).unwrap();
        let ok = json!({"repository": "acme/app", "ref": "refs/heads/main", "actor": "x"});
        assert!(matches(&p.conditions, &ok));
        assert!(!matches(&p.conditions, &json!({"repository": "acme/app"})));
        assert!(!matches(
            &p.conditions,
            &json!({"repository": "acme/other", "ref": "refs/heads/main"})
        ));
        assert!(!matches(
            &p.conditions,
            &json!({"repository": "acme/app", "ref": "refs/tags/v1"})
        ));
        assert!(!matches(
            &p.conditions,
            &json!({"repository": ["acme/app"], "ref": "refs/heads/main"})
        ));
        assert!(!matches(&[], &ok));
    }

    #[test]
    fn kubernetes_sub_form_matches_exactly() {
        let p = validate(
            "k",
            IssuerKind::Oidc,
            Some("https://k8s.example"),
            "a",
            &[ci("sub", "system:serviceaccount:prod:deployer")],
        )
        .unwrap();
        assert!(matches(
            &p.conditions,
            &json!({"sub": "system:serviceaccount:prod:deployer"})
        ));
        assert!(!matches(
            &p.conditions,
            &json!({"sub": "system:serviceaccount:prod:deployer2"})
        ));
    }

    /// A GitHub Actions ID token claim set (shape from GitHub's OIDC documentation).
    fn github_claims(repository: &str, git_ref: &str, environment: Option<&str>) -> Value {
        let mut c = json!({
            "jti": "example-id",
            "sub": format!("repo:{repository}:ref:{git_ref}"),
            "aud": "https://locksmith.example",
            "ref": git_ref,
            "sha": "example-sha",
            "repository": repository,
            "repository_owner": repository.split('/').next().unwrap(),
            "repository_owner_id": "65",
            "repository_id": "35",
            "repository_visibility": "private",
            "actor": "octocat",
            "actor_id": "12",
            "run_id": "example-run-id",
            "run_number": "10",
            "run_attempt": "2",
            "workflow": "example-workflow",
            "event_name": "workflow_dispatch",
            "ref_type": "branch",
            "job_workflow_ref": format!("{repository}/.github/workflows/deploy.yml@{git_ref}"),
            "runner_environment": "github-hosted",
            "iss": GITHUB_ISSUER,
            "nbf": 1632492967,
            "exp": 1632493867,
            "iat": 1632493567
        });
        if let Some(env) = environment {
            c["environment"] = json!(env);
            c["sub"] = json!(format!("repo:{repository}:environment:{env}"));
        }
        c
    }

    /// A projected Kubernetes service account token claim set.
    fn k8s_claims(namespace: &str, sa: &str) -> Value {
        json!({
            "aud": ["https://locksmith.example"],
            "exp": 1731613413,
            "iat": 1700077413,
            "iss": "https://kubernetes.default.svc.cluster.local",
            "jti": "ea28ed49-2e11-4280-9ec5-bc3d1d84661a",
            "kubernetes.io": {
                "namespace": namespace,
                "pod": {"name": "deployer-5d8f", "uid": "7c4e0d6c-2b7c-4c2f-9f3b-0c4f1c6a9c1e"},
                "serviceaccount": {"name": sa, "uid": "a087d5a0-e1dd-43ec-93ac-f13d89cd13af"}
            },
            "nbf": 1700077413,
            "sub": format!("system:serviceaccount:{namespace}:{sa}")
        })
    }

    #[test]
    fn matcher_table_github_claim_sets() {
        let main = github_claims("acme/api", "refs/heads/main", None);
        let feature = github_claims("acme/api", "refs/heads/feature", None);
        let other_repo = github_claims("acme/web", "refs/heads/main", None);
        let lookalike = github_claims("acme/api-evil", "refs/heads/main", None);
        let prod = github_claims("acme/api", "refs/heads/main", Some("production"));
        let tag = github_claims("acme/api", "refs/tags/v1.2.0", None);

        type Case<'a> = (&'a str, &'a [(&'a str, &'a str)], &'a Value, bool);
        let cases: &[Case] = &[
            (
                "repo pin matches",
                &[("repository", "acme/api")],
                &main,
                true,
            ),
            (
                "repo and ref",
                &[("repository", "acme/api"), ("ref", "refs/heads/main")],
                &main,
                true,
            ),
            (
                "ref mismatch",
                &[("repository", "acme/api"), ("ref", "refs/heads/main")],
                &feature,
                false,
            ),
            (
                "other repo",
                &[("repository", "acme/api")],
                &other_repo,
                false,
            ),
            (
                "exact is not prefix",
                &[("repository", "acme/api")],
                &lookalike,
                false,
            ),
            ("org prefix", &[("repository", "acme/*")], &lookalike, true),
            (
                "environment pin",
                &[("repository", "acme/api"), ("environment", "production")],
                &prod,
                true,
            ),
            (
                "environment missing fails",
                &[("repository", "acme/api"), ("environment", "production")],
                &main,
                false,
            ),
            (
                "tag prefix",
                &[("repository", "acme/api"), ("ref", "refs/tags/v*")],
                &tag,
                true,
            ),
            (
                "tag prefix refuses branch",
                &[("repository", "acme/api"), ("ref", "refs/tags/v*")],
                &main,
                false,
            ),
            (
                "job workflow ref",
                &[
                    ("repository", "acme/api"),
                    (
                        "job_workflow_ref",
                        "acme/api/.github/workflows/deploy.yml@refs/heads/main",
                    ),
                ],
                &main,
                true,
            ),
            (
                "owner id is a string claim",
                &[("repository", "acme/api"), ("repository_owner_id", "65")],
                &main,
                true,
            ),
            (
                "sub form",
                &[("sub", "repo:acme/api:ref:refs/heads/main")],
                &main,
                true,
            ),
            (
                "sub environment form",
                &[("sub", "repo:acme/api:environment:production")],
                &prod,
                true,
            ),
            ("case matters", &[("repository", "ACME/api")], &main, false),
            (
                "unknown claim fails",
                &[("repository", "acme/api"), ("nonexistent", "x")],
                &main,
                false,
            ),
            (
                "non-string claim fails",
                &[("repository", "acme/api"), ("nbf", "1632492967")],
                &main,
                false,
            ),
        ];
        for (name, conds, claims, want) in cases {
            let inputs: Vec<_> = conds.iter().map(|(c, v)| ci(c, v)).collect();
            let p = gh(&inputs).unwrap_or_else(|e| panic!("{name}: {e:?}"));
            assert_eq!(matches(&p.conditions, claims), *want, "{name}");
        }
    }

    #[test]
    fn matcher_table_kubernetes_sub_form() {
        let deployer = k8s_claims("prod", "deployer");
        let cases: &[(&str, &str, &Value, bool)] = &[
            (
                "exact sa",
                "system:serviceaccount:prod:deployer",
                &deployer,
                true,
            ),
            (
                "other sa",
                "system:serviceaccount:prod:deployer",
                &k8s_claims("prod", "builder"),
                false,
            ),
            (
                "other namespace",
                "system:serviceaccount:prod:deployer",
                &k8s_claims("staging", "deployer"),
                false,
            ),
            (
                "namespace prefix",
                "system:serviceaccount:prod:*",
                &k8s_claims("prod", "builder"),
                true,
            ),
            (
                "namespace prefix is not a namespace prefix match",
                "system:serviceaccount:prod:*",
                &k8s_claims("production", "deployer"),
                false,
            ),
            (
                "namespace name prefix",
                "system:serviceaccount:prod*",
                &k8s_claims("production", "deployer"),
                true,
            ),
        ];
        for (name, sub, claims, want) in cases {
            let p = validate(
                "k",
                IssuerKind::Oidc,
                Some("https://kubernetes.default.svc.cluster.local"),
                "https://locksmith.example",
                &[ci("sub", sub)],
            )
            .unwrap();
            assert_eq!(matches(&p.conditions, claims), *want, "{name}");
        }
        // Nested claims are not addressable by name: only top-level string claims match.
        let nested = [Condition {
            claim: "kubernetes.io".into(),
            op: Op::Eq,
            value: "prod".into(),
        }];
        assert!(!matches(&nested, &deployer));
    }

    #[test]
    fn handle_round_trips_and_rejects_junk() {
        let (o, p) = (Uuid::now_v7(), Uuid::now_v7());
        let h = encode_handle(o, p);
        assert!(h.starts_with(HANDLE_PREFIX));
        assert_eq!(parse_handle(&h), Some((o, p)));
        for bad in ["", "lsw_", "lsw_!!", "lse_AAAA", &h[..h.len() - 2]] {
            assert_eq!(parse_handle(bad), None, "{bad}");
        }
    }
}
