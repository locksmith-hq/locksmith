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
mod tests;
