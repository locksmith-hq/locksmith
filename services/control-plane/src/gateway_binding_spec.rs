//! Gateway bindings as org data (change g1-multi-tenant-gateway, owner decision GW-1): which
//! secret may go to which upstream, and how the shared gateway injects it.
//!
//! The rules mirror the gateway's own checks (`services/gateway/src/config.rs`, `git.rs`,
//! `aws_policy.rs`) and are stricter where the shared gateway is: no plain `http`, no fields the
//! gateway does not know. The gateway validates the whole document again, so a row that slipped
//! past these rules would make the org's agents get `503`, never reach an upstream.
//!
//! Never a secret value: a template holds the `{secret}` placeholder, not the secret. An error
//! names a field, never what was sent.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::problem::ApiError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
#[schema(as = GatewayBindingKind)]
pub enum BindingKind {
    /// Relay (`binding` in the gateway's document).
    Http,
    /// Git over `/git/...` (`git_binding`).
    Git,
    /// AWS credential vending (`aws_binding`).
    Aws,
    /// Google Cloud access with no stored key (`gcp_binding`).
    Gcp,
    /// Logins to an SSH server, signed with a key the agent never holds (`ssh_binding`).
    Ssh,
    /// Queries on a PostgreSQL database, signed in with a password the agent never holds (`pg`).
    Pg,
    /// An upstream MCP server at `/mcp/upstream/{name}` (`mcp_upstream`).
    Mcp,
}

impl BindingKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Git => "git",
            Self::Aws => "aws",
            Self::Gcp => "gcp",
            Self::Ssh => "ssh",
            Self::Pg => "pg",
            Self::Mcp => "mcp",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [
            Self::Http,
            Self::Git,
            Self::Aws,
            Self::Gcp,
            Self::Ssh,
            Self::Pg,
            Self::Mcp,
        ]
        .into_iter()
        .find(|k| k.as_str() == s)
    }
}

fn invalid(field: &str, rule: &str) -> ApiError {
    ApiError::validation(format!("`{field}` {rule}"))
}

/// A hyphenated UUID, in any letter case.
pub fn uuid_text(s: &str) -> Option<Uuid> {
    (s.len() == 36).then(|| Uuid::try_parse(s).ok()).flatten()
}

fn secret_id(field: &str, s: &str) -> Result<Uuid, ApiError> {
    uuid_text(s).ok_or_else(|| invalid(field, "must be a UUID"))
}

fn has_control(s: &str) -> bool {
    s.chars().any(char::is_control)
}

/// Unique in the org; for `mcp` it is also the upstream's path segment.
pub fn name(s: &str) -> Result<(), ApiError> {
    let mut bytes = s.bytes();
    let first = bytes.next();
    let ok = s.len() <= 32
        && first.is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if ok {
        Ok(())
    } else {
        Err(invalid(
            "name",
            "must be 1 to 32 lowercase letters, digits or hyphens, not starting with a hyphen",
        ))
    }
}

/// The gateway's `valid_header_name`: ASCII letters, digits and hyphens.
pub(crate) fn header(field: &str, s: &str) -> Result<(), ApiError> {
    let ok =
        (1..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    if ok {
        Ok(())
    } else {
        Err(invalid(field, "must be 1 to 64 letters, digits or hyphens"))
    }
}

/// Exactly one `{secret}` and no control character.
pub(crate) fn template(field: &str, s: &str) -> Result<(), ApiError> {
    if s.is_empty() || s.chars().count() > 512 {
        return Err(invalid(field, "must be 1 to 512 characters"));
    }
    if s.matches("{secret}").count() != 1 {
        return Err(invalid(field, "must hold {secret} exactly once"));
    }
    if has_control(s) {
        return Err(invalid(field, "must not hold a control character"));
    }
    Ok(())
}

fn version(field: &str, v: Option<u32>) -> Result<(), ApiError> {
    match v {
        Some(0) => Err(invalid(field, "must be at least 1")),
        _ => Ok(()),
    }
}

/// A public `https` URL with a host and no credentials, query or fragment.
pub fn https_url(s: &str) -> Option<url::Url> {
    let u = url::Url::parse(s).ok()?;
    let plain = u.scheme() == "https"
        && u.host_str().is_some_and(|h| !h.is_empty())
        && u.username().is_empty()
        && u.password().is_none()
        && u.query().is_none()
        && u.fragment().is_none();
    plain.then_some(u)
}

/// `https://host[:port]`: no path, no wildcard. Returns the host.
pub fn origin(field: &str, s: &str) -> Result<String, ApiError> {
    let bad = || invalid(field, "must be an https origin with no path");
    if s.len() > 512 || s.contains('*') {
        return Err(bad());
    }
    let u = https_url(s).filter(|u| u.path() == "/").ok_or_else(bad)?;
    u.host_str().map(str::to_owned).ok_or_else(bad)
}

/// How a relay binding signs in (owner decisions SB-1, SB-5). The gateway's
/// `services/gateway/src/http_auth.rs` builds the credential; these rules mirror its checks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HttpAuth {
    /// `header: template`, the template holding `{secret}` once (every binding before SB).
    #[default]
    Header,
    /// `Authorization: Basic base64(username:secret)`.
    Basic,
    /// The secret in the query parameter `param`.
    Query,
    /// A token from `token_url` (client credentials: `client_id` and the secret), sent as
    /// `Bearer`.
    OauthClient,
}

impl HttpAuth {
    fn is_header(&self) -> bool {
        *self == Self::Header
    }
}

/// A non-secret part of a credential: a typed value (a username, a client id), or a secret or
/// one part of it (`user`/`pass` of `user:pass`, or a JSON key). Never a password typed in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Slot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
}

fn part_name(f: &str) -> bool {
    (1..=64).contains(&f.len())
        && f.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

impl Slot {
    fn checked(mut self, field: &str) -> Result<Self, ApiError> {
        match (&self.value, &self.secret_id, &self.field) {
            (Some(v), None, None) => {
                if v.is_empty() || v.len() > 256 || has_control(v) {
                    return Err(invalid(field, "must hold a value of 1 to 256 characters"));
                }
            }
            (None, Some(id), f) => {
                let id = secret_id(&format!("{field}.secret_id"), id)?;
                self.secret_id = Some(id.to_string());
                if f.as_deref().is_some_and(|f| !part_name(f)) {
                    return Err(invalid(
                        &format!("{field}.field"),
                        "must be user, pass or a JSON key",
                    ));
                }
            }
            _ => return Err(invalid(field, "must hold either a value or a secret_id")),
        }
        Ok(self)
    }
}

/// Relay: the secret goes to one origin. With no `auth` (the default) it goes in one header
/// from a template; `basic`, `query` and `oauth_client` combine it with the binding's other
/// fields. `secret_id` is always the secret part: the key, the password or the client secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpSpec {
    pub secret_id: String,
    pub origin: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub header: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub template: String,
    #[serde(default, skip_serializing_if = "HttpAuth::is_header")]
    pub auth: HttpAuth,
    /// The part of `secret_id`'s value used (`pass` of `user:pass`, or a JSON key).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<Slot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub param: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<Slot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

impl HttpSpec {
    /// A header binding, as the catalog and first-use pins make.
    pub fn header(secret_id: String, origin: String, header: String, template: String) -> Self {
        Self {
            secret_id,
            origin,
            header,
            template,
            auth: HttpAuth::Header,
            field: None,
            username: None,
            param: None,
            client_id: None,
            token_url: None,
            scope: None,
        }
    }

    /// Checks every field and lower-cases the secret ids. `at` prefixes the field names
    /// (`spec.` for a binding, nothing for a pin request).
    pub fn checked(mut self, at: &str) -> Result<Self, ApiError> {
        let id = secret_id(&format!("{at}secret_id"), &self.secret_id)?;
        self.secret_id = id.to_string();
        origin(&format!("{at}origin"), &self.origin)?;
        if self.field.as_deref().is_some_and(|f| !part_name(f)) {
            return Err(invalid(
                &format!("{at}field"),
                "must be user, pass or a JSON key",
            ));
        }
        let extra = |name: &str, set: bool| {
            if set {
                Err(invalid(
                    &format!("{at}{name}"),
                    &format!("is not a field of `{}` auth", self.auth_name()),
                ))
            } else {
                Ok(())
            }
        };
        let header_set = !self.header.is_empty() || !self.template.is_empty();
        match self.auth {
            HttpAuth::Header => {
                extra("username", self.username.is_some())?;
                extra("param", self.param.is_some())?;
                extra("client_id", self.client_id.is_some())?;
                extra("token_url", self.token_url.is_some())?;
                extra("scope", self.scope.is_some())?;
                header(&format!("{at}header"), &self.header)?;
                template(&format!("{at}template"), &self.template)?;
            }
            HttpAuth::Basic => {
                extra("header", header_set)?;
                extra("param", self.param.is_some())?;
                extra("client_id", self.client_id.is_some())?;
                extra(
                    "token_url",
                    self.token_url.is_some() || self.scope.is_some(),
                )?;
            }
            HttpAuth::Query => {
                extra("header", header_set)?;
                extra("username", self.username.is_some())?;
                extra("client_id", self.client_id.is_some())?;
                extra(
                    "token_url",
                    self.token_url.is_some() || self.scope.is_some(),
                )?;
                if !self.param.as_deref().is_some_and(part_name) {
                    return Err(invalid(
                        &format!("{at}param"),
                        "must be 1 to 64 letters, digits, `_`, `-` or `.`",
                    ));
                }
            }
            HttpAuth::OauthClient => {
                extra("header", header_set)?;
                extra("username", self.username.is_some())?;
                extra("param", self.param.is_some())?;
                let url = self.token_url.as_deref().unwrap_or_default();
                if url.len() > 2048 || https_url(url).is_none() {
                    return Err(invalid(
                        &format!("{at}token_url"),
                        "must be an https URL with no credentials, query or fragment",
                    ));
                }
                if self
                    .scope
                    .as_deref()
                    .is_some_and(|s| s.len() > 512 || has_control(s))
                {
                    return Err(invalid(
                        &format!("{at}scope"),
                        "must be at most 512 characters",
                    ));
                }
            }
        }
        let needs =
            |slot: Option<Slot>, name: &str, wanted: bool| -> Result<Option<Slot>, ApiError> {
                match slot {
                    Some(s) => s.checked(&format!("{at}{name}")).map(Some),
                    None if wanted => Err(invalid(&format!("{at}{name}"), "is required")),
                    None => Ok(None),
                }
            };
        self.username = needs(
            self.username.take(),
            "username",
            self.auth == HttpAuth::Basic,
        )?;
        self.client_id = needs(
            self.client_id.take(),
            "client_id",
            self.auth == HttpAuth::OauthClient,
        )?;
        Ok(self)
    }

    fn auth_name(&self) -> &'static str {
        match self.auth {
            HttpAuth::Header => "header",
            HttpAuth::Basic => "basic",
            HttpAuth::Query => "query",
            HttpAuth::OauthClient => "oauth_client",
        }
    }

    /// The other secrets the binding combines with `secret_id` (a username or client id kept
    /// as a secret). Each must be the org's, and the agent needs a grant on each (SB-2).
    pub fn other_secrets(&self) -> Vec<Uuid> {
        [&self.username, &self.client_id]
            .into_iter()
            .flatten()
            .filter_map(|s| s.secret_id.as_deref().and_then(uuid_text))
            .filter(|id| Some(*id) != uuid_text(&self.secret_id))
            .collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum GitService {
    Fetch,
    Push,
}

/// `plain_http` and private hosts are not offered.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GitSpec {
    secret_id: String,
    host: String,
    repo_prefix: String,
    services: Vec<GitService>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    version: Option<u32>,
}

impl GitSpec {
    fn checked(mut self) -> Result<Self, ApiError> {
        self.secret_id = secret_id("spec.secret_id", &self.secret_id)?.to_string();
        let host_ok = (1..=253).contains(&self.host.len())
            && self
                .host
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-'));
        if !host_ok {
            return Err(invalid("spec.host", "must be a lowercase host name"));
        }
        let segment = |p: &str| {
            !p.is_empty()
                && p != "."
                && p != ".."
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        };
        let parts: Vec<&str> = self.repo_prefix.split('/').collect();
        if self.repo_prefix.len() > 201 || parts.len() > 2 || !parts.into_iter().all(segment) {
            return Err(invalid("spec.repo_prefix", "must be owner or owner/repo"));
        }
        let distinct: BTreeSet<GitService> = self.services.iter().copied().collect();
        if self.services.is_empty() || distinct.len() != self.services.len() {
            return Err(invalid(
                "spec.services",
                "must hold fetch, push or both, each once",
            ));
        }
        if self.port == Some(0) {
            return Err(invalid("spec.port", "must be 1 to 65535"));
        }
        version("spec.version", self.version)?;
        Ok(self)
    }
}

/// How the gateway signs in to assume the role.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AwsSignIn {
    /// With the access key the secret holds.
    #[default]
    Key,
    /// With the gateway's own identity, no key anywhere: the secret is a cloud role, and its public id is the external
    /// id the role must require.
    Role,
}

impl AwsSignIn {
    fn is_key(&self) -> bool {
        *self == Self::Key
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AwsSpec {
    secret_id: String,
    role_arn: String,
    region: String,
    #[serde(default, skip_serializing_if = "AwsSignIn::is_key")]
    sign_in: AwsSignIn,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    external_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    vend: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unrestricted: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_duration_secs: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    version: Option<u32>,
}

/// `arn:aws[partition]:iam::<12 digits>:role/<path and name>`.
pub(crate) fn role_arn(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("arn:aws") else {
        return false;
    };
    let Some((partition, rest)) = rest.split_once(":iam::") else {
        return false;
    };
    let Some((account, role)) = rest.split_once(":role/") else {
        return false;
    };
    s.len() <= 600
        && partition
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b == b'-')
        && account.len() == 12
        && account.bytes().all(|b| b.is_ascii_digit())
        && (1..=512).contains(&role.len())
        && role
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+=,.@_/-".contains(&b))
}

/// Two or more lowercase-alphanumeric parts joined by hyphens (`eu-west-1`).
pub(crate) fn region(s: &str) -> bool {
    let mut parts = s.split('-');
    let word = |p: &str| {
        !p.is_empty()
            && p.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    };
    s.len() <= 32 && parts.clone().count() >= 2 && parts.all(word)
}

impl AwsSpec {
    fn checked(mut self) -> Result<Self, ApiError> {
        self.secret_id = secret_id("spec.secret_id", &self.secret_id)?.to_string();
        if !role_arn(&self.role_arn) {
            return Err(invalid("spec.role_arn", "must be an IAM role ARN"));
        }
        if !region(&self.region) {
            return Err(invalid("spec.region", "must be an AWS region"));
        }
        if self.sign_in == AwsSignIn::Role {
            if self.external_id.is_some() {
                return Err(invalid(
                    "spec.external_id",
                    "is the cloud role's own id, which Locksmith fills in",
                ));
            }
            if self.version.is_some() {
                return Err(invalid("spec.version", "is not a field of a cloud role"));
            }
        }
        if let Some(id) = &self.external_id {
            let n = id.chars().count();
            if !(2..=1224).contains(&n) || has_control(id) {
                return Err(invalid(
                    "spec.external_id",
                    "must be 2 to 1224 characters with no control character",
                ));
            }
        }
        if self
            .max_duration_secs
            .is_some_and(|d| !(900..=3600).contains(&d))
        {
            return Err(invalid("spec.max_duration_secs", "must be 900 to 3600"));
        }
        version("spec.version", self.version)?;
        Ok(self)
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GcpSpec {
    /// Always a cloud role: there is no Google binding with a stored key.
    secret_id: String,
    provider: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    service_account: Option<String>,
    /// Whether agents may be handed a token of the service account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    vend: Option<bool>,
}

/// The gateway's own checks (`gcp_calls.rs`). `prefix` is how the request names the fields.
pub(crate) fn gcp_fields(
    prefix: &str,
    provider: &str,
    service_account: Option<&str>,
) -> Result<(), ApiError> {
    let id = |s: &str| {
        (1..=63).contains(&s.len())
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    let parts: Vec<&str> = provider.split('/').collect();
    let known = matches!(parts.as_slice(),
        ["projects", number, "locations", "global", "workloadIdentityPools", pool, "providers", name]
            if (1..=20).contains(&number.len()) && number.bytes().all(|b| b.is_ascii_digit())
                && id(pool) && id(name));
    if !known {
        return Err(invalid(
            &format!("{prefix}provider"),
            "must be projects/NUMBER/locations/global/workloadIdentityPools/POOL/providers/PROVIDER, with the project's number",
        ));
    }
    let word = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.'))
    };
    let account = |email: &str| {
        email.len() <= 254
            && email
                .strip_suffix(".gserviceaccount.com")
                .and_then(|rest| rest.split_once('@'))
                .is_some_and(|(name, domain)| word(name) && word(domain))
    };
    if service_account.is_some_and(|a| !account(a)) {
        return Err(invalid(
            &format!("{prefix}service_account"),
            "must be a service account's email address",
        ));
    }
    Ok(())
}

impl GcpSpec {
    fn checked(mut self) -> Result<Self, ApiError> {
        self.secret_id = secret_id("spec.secret_id", &self.secret_id)?.to_string();
        gcp_fields("spec.", &self.provider, self.service_account.as_deref())?;
        // The account's own roles are the only bound on what a token that was handed out can do.
        if self.vend == Some(true) && self.service_account.is_none() {
            return Err(invalid(
                "spec.vend",
                "needs `spec.service_account`: a token is only handed out as a service account",
            ));
        }
        Ok(self)
    }
}

fn ssh_port() -> u16 {
    22
}

/// One server and one user on it. Both keys are public.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SshSpec {
    /// The private key, Ed25519, in OpenSSH's format.
    secret_id: String,
    host: String,
    #[serde(default = "ssh_port")]
    port: u16,
    user: String,
    /// The server's own key, as `ssh-keyscan` shows it: a login is signed for the server that has it and for no other.
    host_key: String,
    /// The public half of the private key.
    public_key: String,
}

impl SshSpec {
    fn checked(mut self) -> Result<Self, ApiError> {
        self.secret_id = secret_id("spec.secret_id", &self.secret_id)?.to_string();
        // Both are given to `ssh` as arguments, so neither may look like an option.
        let word = |s: &str, also: &[u8]| {
            !s.starts_with('-')
                && s.bytes().all(|b| {
                    b.is_ascii_lowercase()
                        || b.is_ascii_digit()
                        || matches!(b, b'.' | b'-')
                        || also.contains(&b)
                })
        };
        // A login is only signed once the audit log has it, so a host the log refuses could never be logged in to.
        if !word(&self.host, b"")
            || self.host.ends_with('.')
            || ls_audit::Host::parse(&self.host).is_err()
        {
            return Err(invalid(
                "spec.host",
                "must be a lowercase host name or an IPv4 address",
            ));
        }
        if self.port == 0 {
            return Err(invalid("spec.port", "must be 1 to 65535"));
        }
        if !(1..=64).contains(&self.user.len()) || !word(&self.user.to_ascii_lowercase(), b"_@") {
            return Err(invalid(
                "spec.user",
                "must be 1 to 64 letters, digits, `_`, `.`, `@` or hyphens, not starting with a hyphen",
            ));
        }
        self.host_key = ls_ssh::PublicKey::parse(&self.host_key)
            .map_err(|_| {
                invalid(
                    "spec.host_key",
                    "must be a server's public key: ssh-ed25519, ecdsa-sha2-nistp256 or ssh-rsa of 2048 bits or more",
                )
            })?
            .to_string();
        self.public_key = ls_ssh::PublicKey::parse(&self.public_key)
            .ok()
            .filter(|k| k.kind() == "ssh-ed25519")
            .ok_or_else(|| invalid("spec.public_key", "must be an ssh-ed25519 public key"))?
            .to_string();
        Ok(self)
    }
}

fn pg_port() -> u16 {
    5432
}

/// How the connection to the database is encrypted. Never plain: that is for a self-hosted gateway's own bindings file.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum PgTls {
    /// The server proves with a public certificate that it is `host`.
    #[default]
    VerifyFull,
    /// Encrypted, with whatever certificate the server shows.
    Require,
}

/// One PostgreSQL database and one user of it. Agents name it by the binding's name.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PgSpec {
    /// The user's password, or a `postgresql://` URL that holds it.
    secret_id: String,
    host: String,
    #[serde(default = "pg_port")]
    port: u16,
    user: String,
    database: String,
    #[serde(default)]
    tls: PgTls,
    /// Agents may only read. The database user's own rights are the real limit.
    #[serde(default)]
    read_only: bool,
}

impl PgSpec {
    fn checked(mut self) -> Result<Self, ApiError> {
        self.secret_id = secret_id("spec.secret_id", &self.secret_id)?.to_string();
        // A session starts only once the audit log has it, so a host the log refuses could never be reached.
        let host_ok = self
            .host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-'))
            && !self.host.ends_with('.')
            && ls_audit::Host::parse(&self.host).is_ok();
        if !host_ok {
            return Err(invalid(
                "spec.host",
                "must be a lowercase host name or an IPv4 address",
            ));
        }
        if self.port == 0 {
            return Err(invalid("spec.port", "must be 1 to 65535"));
        }
        // PostgreSQL cuts a longer name short. Some providers put more than the name in it (`user.project`).
        for (field, name) in [("spec.user", &self.user), ("spec.database", &self.database)] {
            if !(1..=128).contains(&name.len()) || has_control(name) {
                return Err(invalid(field, "must be 1 to 128 characters"));
            }
        }
        Ok(self)
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Decision {
    Allow,
    Hide,
    Deny,
    Hold,
}

/// The upstream's name is the binding's name.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct McpSpec {
    url: String,
    secret_id: String,
    header: String,
    template: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    default: Option<Decision>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    version: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tools: Option<BTreeMap<String, Decision>>,
}

impl McpSpec {
    fn checked(mut self) -> Result<Self, ApiError> {
        if self.url.len() > 2048 || https_url(&self.url).is_none() {
            return Err(invalid(
                "spec.url",
                "must be an https URL with no credentials, query or fragment",
            ));
        }
        self.secret_id = secret_id("spec.secret_id", &self.secret_id)?.to_string();
        header("spec.header", &self.header)?;
        template("spec.template", &self.template)?;
        version("spec.version", self.version)?;
        if let Some(tools) = &self.tools {
            let tool = |k: &String| {
                (1..=128).contains(&k.len())
                    && k.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
            };
            if tools.len() > 500 || !tools.keys().all(tool) {
                return Err(invalid(
                    "spec.tools",
                    "must hold at most 500 rules, with tool names of [A-Za-z0-9_.-]{1,128}",
                ));
            }
        }
        Ok(self)
    }
}

/// A checked spec, as it is stored, and the secret it binds.
#[derive(Debug)]
pub struct Spec {
    pub json: Value,
    pub secret_id: Uuid,
    /// Other secrets the binding combines (SB-1): each must be the org's.
    pub others: Vec<Uuid>,
    /// It signs in with the gateway's own identity, so its secret must be a cloud role; every other binding needs a
    /// secret that has a value.
    pub cloud_role: bool,
}

/// Parse `spec` as `kind`'s spec. An unknown field, a missing one or a wrong type is a `400`
/// that names the kind; a field that breaks a rule is a `400` that names the field.
pub fn parse(kind: BindingKind, spec: Map<String, Value>) -> Result<Spec, ApiError> {
    fn shaped<T: serde::de::DeserializeOwned>(kind: BindingKind, v: Value) -> Result<T, ApiError> {
        serde_json::from_value(v).map_err(|_| {
            ApiError::validation(format!(
                "`spec` does not have the fields of a {} binding",
                kind.as_str()
            ))
        })
    }
    fn stored<T: Serialize>(spec: &T, secret: &str) -> Result<Spec, ApiError> {
        let json = serde_json::to_value(spec)
            .map_err(|_| ApiError::bare(crate::problem::Kind::Internal))?;
        let secret_id =
            uuid_text(secret).ok_or_else(|| ApiError::bare(crate::problem::Kind::Internal))?;
        Ok(Spec {
            json,
            secret_id,
            others: Vec::new(),
            cloud_role: false,
        })
    }
    let v = Value::Object(spec);
    match kind {
        BindingKind::Http => {
            let s = shaped::<HttpSpec>(kind, v)?.checked("spec.")?;
            let mut out = stored(&s, &s.secret_id)?;
            out.others = s.other_secrets();
            Ok(out)
        }
        BindingKind::Git => {
            let s = shaped::<GitSpec>(kind, v)?.checked()?;
            stored(&s, &s.secret_id)
        }
        BindingKind::Aws => {
            let s = shaped::<AwsSpec>(kind, v)?.checked()?;
            let mut out = stored(&s, &s.secret_id)?;
            out.cloud_role = s.sign_in == AwsSignIn::Role;
            Ok(out)
        }
        BindingKind::Gcp => {
            let s = shaped::<GcpSpec>(kind, v)?.checked()?;
            let mut out = stored(&s, &s.secret_id)?;
            out.cloud_role = true;
            Ok(out)
        }
        BindingKind::Ssh => {
            let s = shaped::<SshSpec>(kind, v)?.checked()?;
            stored(&s, &s.secret_id)
        }
        BindingKind::Pg => {
            let s = shaped::<PgSpec>(kind, v)?.checked()?;
            stored(&s, &s.secret_id)
        }
        BindingKind::Mcp => {
            let s = shaped::<McpSpec>(kind, v)?.checked()?;
            stored(&s, &s.secret_id)
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const SECRET: &str = "22222222-2222-4222-8222-222222222222";

    fn check(kind: BindingKind, spec: Value) -> Result<Value, String> {
        let Value::Object(map) = spec else {
            panic!("a spec is an object")
        };
        parse(kind, map)
            .map(|s| s.json)
            .map_err(|e| e.detail.unwrap_or_default())
    }

    fn http(change: impl FnOnce(&mut Value)) -> Result<Value, String> {
        let mut spec = json!({
            "secret_id": SECRET, "origin": "https://api.example.com",
            "header": "Authorization", "template": "Bearer {secret}",
        });
        change(&mut spec);
        check(BindingKind::Http, spec)
    }

    #[test]
    fn a_relay_binding_is_kept_as_sent_with_a_lowercase_secret_id() {
        let upper = SECRET.replace('2', "A");
        let got = http(|s| s["secret_id"] = json!(upper)).unwrap();
        assert_eq!(got["secret_id"], upper.to_lowercase());
        assert_eq!(got["origin"], "https://api.example.com");
        assert!(http(|s| s["origin"] = json!("https://api.example.com:8443")).is_ok());
    }

    #[test]
    fn an_origin_is_https_with_no_path_credentials_query_or_wildcard() {
        for bad in [
            "http://api.example.com",
            "https://api.example.com/v1",
            "https://user:pw@api.example.com",
            "https://api.example.com?x=1",
            "https://api.example.com#top",
            "https://*.example.com",
            "api.example.com",
            "",
        ] {
            let e = http(|s| s["origin"] = json!(bad)).unwrap_err();
            assert_eq!(
                e, "`spec.origin` must be an https origin with no path",
                "{bad}"
            );
        }
    }

    fn relay(spec: Value) -> Result<Spec, String> {
        let Value::Object(map) = spec else {
            panic!("a spec is an object")
        };
        parse(BindingKind::Http, map).map_err(|e| e.detail.unwrap_or_default())
    }

    const USER: &str = "33333333-3333-4333-8333-333333333333";

    #[test]
    fn auth_types_combine_secrets_as_people_saved_them() {
        let o = "https://api.example.com";
        // JIRA_USER + JIRA_TOKEN, saved apart.
        let basic = relay(json!({
            "secret_id": SECRET, "origin": o, "auth": "basic",
            "username": { "secret_id": USER },
        }))
        .unwrap();
        assert_eq!(basic.others, vec![USER.parse::<Uuid>().unwrap()]);
        assert_eq!(basic.json["auth"], "basic");
        assert!(basic.json.get("header").is_none());
        // One secret saved as user:token.
        let split = relay(json!({
            "secret_id": SECRET, "origin": o, "auth": "basic", "field": "pass",
            "username": { "secret_id": SECRET, "field": "user" },
        }))
        .unwrap();
        assert!(split.others.is_empty());
        // A typed username.
        assert!(relay(json!({
            "secret_id": SECRET, "origin": o, "auth": "basic", "username": { "value": "bot@acme.com" },
        }))
        .is_ok());
        assert!(
            relay(json!({ "secret_id": SECRET, "origin": o, "auth": "query", "param": "api_key" }))
                .is_ok()
        );
        assert!(relay(json!({
            "secret_id": SECRET, "origin": o, "auth": "oauth_client",
            "client_id": { "value": "abc" }, "token_url": "https://auth.example.com/oauth/token", "scope": "read",
        }))
        .is_ok());
        // A header binding is stored exactly as before.
        let plain = http(|_| {}).unwrap();
        assert!(plain.get("auth").is_none());
    }

    #[test]
    fn each_auth_type_needs_its_fields_and_refuses_the_others() {
        let o = "https://api.example.com";
        let err = |spec: Value| relay(spec).err().unwrap_or_default();
        assert!(
            err(json!({ "secret_id": SECRET, "origin": o, "auth": "basic" }))
                .contains("spec.username")
        );
        assert!(
            err(json!({ "secret_id": SECRET, "origin": o, "auth": "basic",
                "username": { "value": "u", "secret_id": USER } }))
            .contains("either a value or a secret_id")
        );
        assert!(
            err(json!({ "secret_id": SECRET, "origin": o, "auth": "basic",
                "username": { "value": "u" }, "header": "X-Key" }))
            .contains("spec.header")
        );
        assert!(
            err(json!({ "secret_id": SECRET, "origin": o, "auth": "query", "param": "a b" }))
                .contains("spec.param")
        );
        assert!(
            err(
                json!({ "secret_id": SECRET, "origin": o, "auth": "oauth_client",
                "client_id": { "value": "c" }, "token_url": "http://auth.example.com/t" })
            )
            .contains("spec.token_url")
        );
        assert!(
            err(json!({ "secret_id": SECRET, "origin": o,
                "header": "A", "template": "{secret}", "param": "k" }))
            .contains("spec.param")
        );
        assert!(
            err(json!({ "secret_id": SECRET, "origin": o, "auth": "basic",
                "username": { "secret_id": "nope" } }))
            .contains("spec.username.secret_id")
        );
        assert!(
            err(json!({ "secret_id": SECRET, "origin": o, "auth": "digest" }))
                .contains("fields of a http")
        );
    }

    #[test]
    fn a_header_and_a_template_follow_the_gateways_rules() {
        for bad in ["", "X Header", "X_Header", &"h".repeat(65)] {
            assert!(http(|s| s["header"] = json!(bad)).is_err(), "{bad}");
        }
        for bad in [
            "Bearer",
            "{secret} {secret}",
            "Bearer {secret}\n",
            "",
            &format!("{}{{secret}}", "x".repeat(512)),
        ] {
            assert!(http(|s| s["template"] = json!(bad)).is_err(), "{bad:?}");
        }
        assert!(http(|s| s["template"] = json!("{secret}")).is_ok());
    }

    #[test]
    fn an_unknown_missing_or_mistyped_field_names_the_kind_and_nothing_sent() {
        let wrong = "`spec` does not have the fields of a http binding";
        assert_eq!(
            http(|s| s["extra"] = json!("canary-value")).unwrap_err(),
            wrong
        );
        assert_eq!(http(|s| s["header"] = json!(7)).unwrap_err(), wrong);
        let no_origin = json!({ "secret_id": SECRET, "header": "A", "template": "{secret}" });
        assert_eq!(check(BindingKind::Http, no_origin).unwrap_err(), wrong);
        let e = http(|s| s["secret_id"] = json!("canary-value")).unwrap_err();
        assert_eq!(e, "`spec.secret_id` must be a UUID");
        // The simple form of a UUID is not the hyphenated one.
        assert!(http(|s| s["secret_id"] = json!(SECRET.replace('-', ""))).is_err());
    }

    fn git(change: impl FnOnce(&mut Value)) -> Result<Value, String> {
        let mut spec = json!({
            "secret_id": SECRET, "host": "github.com", "repo_prefix": "acme/app",
            "services": ["fetch", "push"],
        });
        change(&mut spec);
        check(BindingKind::Git, spec)
    }

    #[test]
    fn a_git_binding_names_a_host_an_owner_or_repo_and_services_once() {
        let got = git(|_| {}).unwrap();
        assert!(got.get("port").is_none() && got.get("version").is_none());
        assert!(git(|s| s["repo_prefix"] = json!("acme")).is_ok());
        assert_eq!(git(|s| s["port"] = json!(8443)).unwrap()["port"], 8443);
        for (field, bad) in [
            ("host", json!("GitHub.com")),
            ("host", json!("")),
            ("repo_prefix", json!("acme/app/extra")),
            ("repo_prefix", json!("acme/..")),
            ("repo_prefix", json!("")),
            ("services", json!([])),
            ("services", json!(["fetch", "fetch"])),
            ("services", json!(["clone"])),
            ("port", json!(0)),
            ("port", json!(70000)),
            ("version", json!(0)),
            ("plain_http", json!(true)),
        ] {
            assert!(git(|s| s[field] = bad.clone()).is_err(), "{field} {bad}");
        }
    }

    fn aws(change: impl FnOnce(&mut Value)) -> Result<Value, String> {
        let mut spec = json!({
            "secret_id": SECRET, "role_arn": "arn:aws:iam::123456789012:role/deploy",
            "region": "eu-west-1",
        });
        change(&mut spec);
        check(BindingKind::Aws, spec)
    }

    #[test]
    fn an_ssh_binding_names_one_server_one_user_and_two_public_keys() {
        const ED: &str =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcH";
        let spec = json!({
            "secret_id": SECRET, "host": "web-1.example.com", "user": "deploy",
            "host_key": format!("{ED} root@web-1"), "public_key": format!("  {ED} agent"),
        });
        // Comments go, and the port is said.
        assert_eq!(
            check(BindingKind::Ssh, spec.clone()).unwrap(),
            json!({
                "secret_id": SECRET, "host": "web-1.example.com", "port": 22, "user": "deploy",
                "host_key": ED, "public_key": ED,
            })
        );
        let ecdsa = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBA";
        for (field, bad) in [
            ("secret_id", json!("x")),
            ("host", json!("")),
            ("host", json!("-oProxyCommand=id")),
            ("host", json!("web 1")),
            ("host", json!("web/1")),
            ("port", json!(0)),
            ("user", json!("")),
            ("user", json!("-l")),
            ("user", json!("a b")),
            ("user", json!("a".repeat(65))),
            ("host_key", json!("web-1")),
            ("host_key", json!(ecdsa)),
            ("public_key", json!("ssh-rsa AAAA")),
        ] {
            let mut s = spec.clone();
            s[field] = bad.clone();
            let e = check(BindingKind::Ssh, s).unwrap_err();
            assert!(
                e.starts_with(&format!("`spec.{field}`")),
                "{field} {bad}: {e}"
            );
        }
        for (field, not) in [("port", json!(70_000)), ("password", json!("x"))] {
            let mut s = spec.clone();
            s[field] = not;
            assert!(check(BindingKind::Ssh, s).is_err(), "{field}");
        }
    }

    #[test]
    fn a_google_binding_names_a_provider_by_project_number_and_nothing_locksmith_fills_in() {
        let good = json!({
            "secret_id": SECRET,
            "provider": "projects/123/locations/global/workloadIdentityPools/agents/providers/locksmith",
            "service_account": "reports@acme-prod.iam.gserviceaccount.com",
        });
        assert_eq!(check(BindingKind::Gcp, good.clone()).unwrap(), good);
        let with = |field: &str, v: &str| {
            let mut spec = good.clone();
            spec[field] = v.into();
            check(BindingKind::Gcp, spec).unwrap_err()
        };
        for provider in [
            "projects/acme/locations/global/workloadIdentityPools/agents/providers/locksmith",
            "projects/123/locations/global/workloadIdentityPools/a?b/providers/locksmith",
            "projects/123",
        ] {
            assert!(with("provider", provider).starts_with("`spec.provider`"));
        }
        for account in ["me@example.com", "a/b@p.iam.gserviceaccount.com", ""] {
            assert!(with("service_account", account).starts_with("`spec.service_account`"));
        }
        let mut handed_out = good.clone();
        handed_out["vend"] = json!(true);
        assert_eq!(
            check(BindingKind::Gcp, handed_out.clone()).unwrap(),
            handed_out
        );
        handed_out
            .as_object_mut()
            .unwrap()
            .remove("service_account");
        assert!(
            check(BindingKind::Gcp, handed_out)
                .unwrap_err()
                .starts_with("`spec.vend`")
        );
        // The token's subject and issuer are the control plane's to say.
        for field in ["subject", "workspace"] {
            assert!(with(field, "sec_other").contains("does not have the fields of a gcp binding"));
        }
    }

    #[test]
    fn an_aws_binding_names_a_role_a_region_and_bounded_options() {
        assert!(aws(|_| {}).is_ok());
        assert!(
            aws(|s| s["role_arn"] = json!("arn:aws-us-gov:iam::123456789012:role/a/b")).is_ok()
        );
        let full = aws(|s| {
            s["external_id"] = json!("ext-1");
            s["vend"] = json!(true);
            s["max_duration_secs"] = json!(900);
            s["version"] = json!(3);
        });
        assert_eq!(full.unwrap()["max_duration_secs"], 900);
        for (field, bad) in [
            ("role_arn", json!("arn:aws:iam::12345:role/deploy")),
            ("role_arn", json!("arn:aws:iam::123456789012:user/deploy")),
            ("role_arn", json!("arn:aws:iam::123456789012:role/")),
            ("role_arn", json!("arn:aws:iam::123456789012:role/a b")),
            ("region", json!("euwest1")),
            ("region", json!("EU-west-1")),
            ("region", json!("eu--west")),
            ("external_id", json!("x")),
            ("external_id", json!("a\u{7}b")),
            ("max_duration_secs", json!(899)),
            ("max_duration_secs", json!(3601)),
        ] {
            assert!(aws(|s| s[field] = bad.clone()).is_err(), "{field} {bad}");
        }
    }

    fn mcp(change: impl FnOnce(&mut Value)) -> Result<Value, String> {
        let mut spec = json!({
            "url": "https://mcp.example.com/v1/mcp", "secret_id": SECRET,
            "header": "Authorization", "template": "Bearer {secret}",
        });
        change(&mut spec);
        check(BindingKind::Mcp, spec)
    }

    #[test]
    fn an_mcp_upstream_is_an_https_url_with_tool_rules() {
        assert!(mcp(|_| {}).is_ok());
        let ruled = mcp(|s| {
            s["default"] = json!("hide");
            s["tools"] = json!({ "search.docs": "allow", "delete_all": "deny" });
        });
        assert_eq!(ruled.unwrap()["tools"]["delete_all"], "deny");
        for (field, bad) in [
            ("url", json!("http://mcp.example.com/mcp")),
            ("url", json!("https://mcp.example.com/mcp?token=x")),
            ("url", json!("https://u:p@mcp.example.com/mcp")),
            ("default", json!("maybe")),
            ("tools", json!({ "bad name": "allow" })),
            ("tools", json!({ "ok": "maybe" })),
        ] {
            assert!(mcp(|s| s[field] = bad.clone()).is_err(), "{field} {bad}");
        }
        let many: Map<String, Value> = (0..501)
            .map(|i| (format!("t{i}"), json!("allow")))
            .collect();
        assert!(mcp(|s| s["tools"] = Value::Object(many)).is_err());
    }

    #[test]
    fn a_name_is_a_short_lowercase_slug() {
        for ok in ["a", "github", "my-api-2", &"a".repeat(32)] {
            assert!(name(ok).is_ok(), "{ok}");
        }
        for bad in ["", "-a", "A", "a_b", "a.b", &"a".repeat(33)] {
            assert!(name(bad).is_err(), "{bad}");
        }
    }
}
