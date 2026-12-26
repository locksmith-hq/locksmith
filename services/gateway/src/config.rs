//! Configuration: environment variables for service settings, a TOML file for bindings
//! (S3 design decision 4). Errors name the variable or the field, never a value.
//!
//! No type here derives `Debug` or `Clone` where it holds a token or a URL with credentials.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::net::SocketAddr;

use ls_mcp_server::upstream::{ToolDecision, valid_tool_name};
use secrecy::SecretString;
use serde::Deserialize;
use url::Url;
use uuid::Uuid;

pub const ENV_BIND: &str = "LOCKSMITH_GATEWAY_BIND";
pub const ENV_OTLP_ENDPOINT: &str = "OTEL_EXPORTER_OTLP_ENDPOINT";
pub const ENV_CONTROL_PLANE_URL: &str = "LOCKSMITH_CONTROL_PLANE_URL";
pub const ENV_SERVICE_TOKEN: &str = "LOCKSMITH_GATEWAY_SERVICE_TOKEN";
pub const ENV_OPENBAO_ADDR: &str = "OPENBAO_ADDR";
pub const ENV_OPENBAO_TOKEN: &str = "OPENBAO_GATEWAY_TOKEN";
pub const ENV_OPENBAO_KEY: &str = "OPENBAO_TRANSIT_KEY";
pub const ENV_BINDINGS: &str = "LOCKSMITH_GATEWAY_BINDINGS";
/// STS endpoint override for `/v1/aws/credentials` (D2): local and test use only (Floci or a stub). Unset in
/// production, where the regional `https://sts.<region>.amazonaws.com/` is called.
pub const ENV_AWS_STS_ENDPOINT: &str = "LOCKSMITH_GATEWAY_AWS_STS_ENDPOINT";
/// Postgres listener address (D3). Unset: no listener.
pub const ENV_PG_LISTEN: &str = "LOCKSMITH_GATEWAY_PG_LISTEN";
/// PEM certificate chain the Postgres listener presents (required with [`ENV_PG_LISTEN`]).
pub const ENV_PG_TLS_CERT: &str = "LOCKSMITH_GATEWAY_PG_TLS_CERT";
/// PEM private key for [`ENV_PG_TLS_CERT`] (required with [`ENV_PG_LISTEN`]).
pub const ENV_PG_TLS_KEY: &str = "LOCKSMITH_GATEWAY_PG_TLS_KEY";
/// Comma-separated public host names (`host` or `host:port`) `/mcp` accepts in the `Host`
/// header, on top of loopback (DNS rebinding protection). Optional.
pub const ENV_MCP_ALLOWED_HOSTS: &str = "LOCKSMITH_GATEWAY_MCP_ALLOWED_HOSTS";
/// `true` serves `/mcp` without sessions, so any instance can answer any call (Lambda, several
/// containers). Default `false`.
pub const ENV_MCP_STATELESS: &str = "LOCKSMITH_GATEWAY_MCP_STATELESS";
/// The gateway's public URL (`https://gw.example`). Set, it turns on OAuth discovery for MCP
/// clients (change c1-connect-agent): a `401` on `/mcp` names the protected-resource metadata,
/// served under `/.well-known/oauth-protected-resource`. Without [`ENV_AUTHORIZATION_SERVER`] the
/// gateway is the authorization server's front door: `<public>/v1/oauth` and its metadata are
/// forwarded to the control plane (which may sit behind `AWS_IAM`, where an MCP client could not
/// call it).
pub const ENV_PUBLIC_URL: &str = "LOCKSMITH_GATEWAY_PUBLIC_URL";
/// The issuer of the control plane's agent sign-in when MCP clients reach it directly
/// (`<console>/v1/oauth`); see [`ENV_PUBLIC_URL`].
pub const ENV_AUTHORIZATION_SERVER: &str = "LOCKSMITH_GATEWAY_AUTHORIZATION_SERVER";
/// ARN (or id) of the AWS KMS key that unwraps DEKs. Set, the gateway unwraps with AWS KMS
/// (credentials from the AWS environment, e.g. a Lambda function's role) instead of OpenBao,
/// and the `OPENBAO_*` variables must be unset.
pub const ENV_AWS_KMS_KEY_ARN: &str = "LOCKSMITH_GATEWAY_AWS_KMS_KEY_ARN";
/// The key name recorded in wrapped DEKs (the core's `LOCKSMITH_CORE_AWS_KMS_KEY_NAME`).
/// Default `aws`.
pub const ENV_AWS_KMS_KEY_NAME: &str = "LOCKSMITH_GATEWAY_AWS_KMS_KEY_NAME";
/// The AWS region of the KMS key (required with [`ENV_AWS_KMS_KEY_ARN`]; Lambda sets it).
pub const ENV_AWS_REGION: &str = "AWS_REGION";
/// How background upkeep runs: `timer` (default; a long-running server sends the session
/// heartbeat and purges expired keys on timers) or `request` (a host that freezes the process
/// between requests, such as Lambda: both run from the request path when due).
pub const ENV_UPKEEP: &str = "LOCKSMITH_GATEWAY_UPKEEP";
/// The bindings TOML itself, instead of a file named by [`ENV_BINDINGS`] (set only one). For
/// hosts that hand settings in as values, such as Lambda reading them from SSM
/// ([`crate::ssm_env`]).
pub const ENV_BINDINGS_TOML: &str = "LOCKSMITH_GATEWAY_BINDINGS_TOML";
/// The SigV4 signing name (`lambda`) when the control plane sits behind an `AWS_IAM` endpoint,
/// such as a Lambda function URL. Set, every control-plane and JWKS call is signed with the
/// AWS credentials from the environment (region `AWS_REGION`), and the service token moves to
/// `X-Locksmith-Authorization`, which the control plane's host moves back to `Authorization`.
pub const ENV_CONTROL_PLANE_SIGV4: &str = "LOCKSMITH_GATEWAY_CONTROL_PLANE_SIGV4";
/// Whose requests the gateway serves: `fixed` (default; one org and its bindings from
/// [`ENV_BINDINGS`] or [`ENV_BINDINGS_TOML`], tokens of any other org refused: self-hosted and
/// on-premise) or `token` (the cloud: every org, each request in the org of its verified agent
/// token, that org's bindings read from the control plane; no bindings setting). Owner decision GW-1, change g1-multi-tenant-gateway.
pub const ENV_ORG_MODE: &str = "LOCKSMITH_GATEWAY_ORG_MODE";
/// Self-hosted key store (decision SH-1): the local key-encryption key (32 bytes, standard base64) that unwraps data
/// keys when neither OpenBao nor AWS KMS is set. The same variable the API and the core read. Secret value.
pub const ENV_LOCAL_KEK: &str = "LOCKSMITH_LOCAL_KEK";
/// The API's install mode (`ls_control_plane::install`): `single` for a self-hosted install with
/// one workspace. The gateway reads it only to accept [`ENV_INTERNAL_HOSTS`] in [`OrgMode::Token`].
pub const ENV_INSTALL: &str = "LOCKSMITH_INSTALL";
/// The console's address (`https://console.example`). Set, Smith MCP sends an agent's user links of its own: to the
/// request of a call that waits for an approval, and to a server's settings when its credential is missing. Unset, no
/// such link is sent. Optional.
pub const ENV_CONSOLE_URL: &str = "LOCKSMITH_GATEWAY_CONSOLE_URL";
/// Key material (32 bytes or more, base64) the state of a Smith MCP call between rounds is sealed with; every
/// instance of one deployment must have the same. Unset, the key is derived from [`ENV_LOCAL_KEK`] on a self-hosted
/// install, else from the service token. Optional.
pub const ENV_MCP_STATE_KEY: &str = "LOCKSMITH_GATEWAY_MCP_STATE_KEY";
/// Comma- or space-separated hosts and networks a self-hosted gateway may reach although they
/// are not public ([`crate::internal_hosts`]). Empty by default: nothing internal is reachable.
pub const ENV_INTERNAL_HOSTS: &str = "LOCKSMITH_GATEWAY_INTERNAL_HOSTS";
/// Requests a minute from one address without a credential, or with a refused one (`0` disables).
pub const ENV_RATE_LIMIT_PER_IP: &str = "LOCKSMITH_GATEWAY_RATE_LIMIT_PER_IP";
/// Requests a minute with one agent credential (`0` disables).
pub const ENV_RATE_LIMIT_PER_TOKEN: &str = "LOCKSMITH_GATEWAY_RATE_LIMIT_PER_TOKEN";
/// Requests a minute from one address to the OAuth routes (`0` disables).
pub const ENV_RATE_LIMIT_SIGN_IN: &str = "LOCKSMITH_GATEWAY_RATE_LIMIT_SIGN_IN";

/// Shortest accepted bearer token, in bytes. Shorter values are rejected, not accepted as a
/// guessable credential.
pub const MIN_TOKEN_BYTES: usize = 32;

const DEFAULT_BIND: &str = "127.0.0.1:8090";
const DEFAULT_TRANSIT_KEY: &str = "gateway";
const DEFAULT_AWS_KMS_KEY_NAME: &str = "aws";

/// Why configuration was rejected. Holds only names, never values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    Missing(&'static str),
    Invalid(&'static str),
    /// The bindings file could not be read or parsed.
    BindingsUnreadable,
    /// A binding is invalid; names the binding's index and the field.
    Binding {
        index: usize,
        field: &'static str,
    },
    /// A `[[pg]]` binding is invalid; names the binding's index and the field.
    PgBinding {
        index: usize,
        field: &'static str,
    },
    /// An `[[mcp_upstream]]` is invalid; names the upstream's index and the field.
    McpUpstream {
        index: usize,
        field: &'static str,
    },
    /// An entry of [`ENV_INTERNAL_HOSTS`] is refused: its position and the rule it breaks.
    InternalHost(crate::internal_hosts::BadEntry),
    /// [`ENV_INTERNAL_HOSTS`] is set on the hosted (multi-workspace) gateway.
    InternalHostsNotSingle,
    /// An OAuth app's client id or secret is set without the other: names the missing variable.
    OAuthAppHalf(String),
    /// The GitHub App file ([`crate::github_app_setup::ENV_FILE`]) is there but cannot be read: names it.
    GithubAppFile(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing(var) => write!(f, "required environment variable {var} is not set"),
            Self::Invalid(var) => write!(f, "environment variable {var} has an invalid value"),
            Self::BindingsUnreadable => {
                write!(
                    f,
                    "the bindings file ({ENV_BINDINGS}) cannot be read or parsed"
                )
            }
            Self::Binding { index, field } => {
                write!(f, "binding #{index} has an invalid `{field}`")
            }
            Self::PgBinding { index, field } => {
                write!(f, "pg binding #{index} has an invalid `{field}`")
            }
            Self::McpUpstream { index, field } => {
                write!(f, "mcp upstream #{index} has an invalid `{field}`")
            }
            Self::InternalHost(bad) => write!(
                f,
                "{ENV_INTERNAL_HOSTS} (LOCKSMITH_INTERNAL_HOSTS in the compose .env): {bad}"
            ),
            Self::OAuthAppHalf(var) => write!(
                f,
                "environment variable {var} is not set or not valid, but the rest of that app's settings are"
            ),
            Self::GithubAppFile(path) => write!(
                f,
                "the GitHub App file {path} cannot be read or its key does not parse; fix it, or move it away and \
                 create the app again"
            ),
            Self::InternalHostsNotSingle => write!(
                f,
                "{ENV_INTERNAL_HOSTS} is for a self-hosted install only: set LOCKSMITH_INSTALL=single, \
                 or leave it empty"
            ),
        }
    }
}

impl std::error::Error for ConfigError {}

/// Gateway settings. No `Debug`/`Clone`: it holds tokens.
pub struct Config {
    pub bind: SocketAddr,
    pub otlp_endpoint: Option<String>,
    /// The control plane: internal endpoints (material, grants) and the agent-token JWKS
    /// (`/.well-known/jwks.json`) that authenticates callers (S4 task 2.1).
    pub control_plane_url: Url,
    /// Presented to the control plane's internal material endpoint (S3 task 1).
    pub service_token: SecretString,
    /// Accepted from the control plane too, while the token is being replaced: what follows the first comma of
    /// [`ENV_SERVICE_TOKEN`].
    pub service_tokens_also_accepted: Vec<SecretString>,
    /// Which KMS unwraps DEKs.
    pub unwrap: UnwrapConfig,
    /// The org and its bindings in [`OrgMode::Fixed`]; `None` in [`OrgMode::Token`].
    pub bindings: Option<Bindings>,
    /// [`ENV_ORG_MODE`].
    pub org_mode: OrgMode,
    /// [`ENV_AWS_STS_ENDPOINT`]: tests and the local Floci smoke only.
    pub aws_sts_endpoint: Option<String>,
    /// The Postgres listener (D3), when [`ENV_PG_LISTEN`] is set.
    pub pg_listen: Option<PgListenConfig>,
    /// Extra `Host` values `/mcp` accepts ([`ENV_MCP_ALLOWED_HOSTS`], plus the host of
    /// [`ENV_PUBLIC_URL`]).
    pub mcp_allowed_hosts: Vec<String>,
    /// `/mcp` without sessions ([`ENV_MCP_STATELESS`]).
    pub mcp_stateless: bool,
    /// OAuth discovery for MCP clients ([`ENV_PUBLIC_URL`], [`ENV_AUTHORIZATION_SERVER`]).
    pub mcp_oauth: Option<crate::mcp_endpoint::McpOAuth>,
    /// [`ENV_UPKEEP`].
    pub upkeep: Upkeep,
    /// [`ENV_CONTROL_PLANE_SIGV4`]: the SigV4 service name, when control-plane calls are signed.
    pub control_plane_sigv4: Option<String>,
    /// [`ENV_INTERNAL_HOSTS`]: what a self-hosted install may reach besides public addresses.
    pub internal_hosts: crate::internal_hosts::InternalHosts,
    /// Per-caller rate limits ([`ENV_RATE_LIMIT_PER_IP`] and the two after it).
    pub rate_limits: ls_service::rate_limit::RateLimits,
    /// The store short-lived credentials share across instances
    /// ([`crate::short_lived_redis::ENV_URL`]); `None`: this process's memory.
    pub short_lived_store: Option<crate::short_lived_redis::StoreSettings>,
    /// [`ENV_CONSOLE_URL`].
    pub console_url: Option<Url>,
    /// [`ENV_MCP_STATE_KEY`], decoded.
    pub mcp_state_key: Option<SecretBytes>,
    /// [`ENV_PUBLIC_URL`]: where browsers reach this gateway (the OAuth broker's redirect URI is under it).
    pub public_url: Option<Url>,
    /// Signs identity tokens Google Cloud accepts ([`crate::workload_issuer::ENV_KEY`]).
    pub issuer: Option<std::sync::Arc<crate::workload_issuer::Issuer>>,
    /// The install's OAuth apps for connections (`LOCKSMITH_OAUTH_<PROVIDER>_CLIENT_ID` and `_CLIENT_SECRET`).
    pub oauth_apps: crate::oauth_broker::Apps,
    /// Making the install's own GitHub App ([`crate::github_app_setup::ENV_FILE`]).
    pub github_setup: crate::github_app_setup::Setup,
}

/// Bytes that are a secret: never printed.
pub struct SecretBytes(zeroize::Zeroizing<Vec<u8>>);

impl SecretBytes {
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretBytes(..)")
    }
}

/// [`ENV_ORG_MODE`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrgMode {
    Fixed,
    Token,
}

/// [`ENV_UPKEEP`]: where the session heartbeat and the DEK purge run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Upkeep {
    Timer,
    Request,
}

/// The KMS that unwraps DEKs: exactly one is configured.
pub enum UnwrapConfig {
    OpenBao(OpenBaoConfig),
    AwsKms(AwsKmsConfig),
    /// [`ENV_LOCAL_KEK`]: the local key (containment), when neither OpenBao nor AWS KMS is set.
    Local(SecretString),
}

/// AWS KMS settings (no secret: credentials come from the AWS environment).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AwsKmsConfig {
    pub region: String,
    pub key_arn: String,
    /// The key name recorded in wrapped DEKs.
    pub key: String,
}

/// Where the Postgres listener binds and the TLS files it serves (paths only; the key is read
/// at startup).
pub struct PgListenConfig {
    pub addr: SocketAddr,
    pub cert_path: String,
    pub key_path: String,
}

/// OpenBao transit settings for unwrapping DEKs: the gateway's decrypt-capable token.
pub struct OpenBaoConfig {
    pub addr: String,
    pub token: SecretString,
    pub key: String,
}

/// One allowed use of a secret: which upstream origin it may be sent to and how it is injected.
/// `auth` says how the gateway signs in ([`crate::http_auth`], SB-1); a binding without it is
/// today's header template.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    /// The secret part of the credential: the key, the password or the client secret.
    pub secret_id: Uuid,
    /// Exact `scheme://host[:port]` the secret may be sent to; no path, no wildcard.
    pub origin: String,
    /// `header` auth: the header the secret is injected into.
    #[serde(default)]
    pub header: String,
    /// `header` auth: the header value with a `{secret}` placeholder, e.g. `Bearer {secret}`.
    #[serde(default)]
    pub template: String,
    #[serde(default)]
    pub auth: crate::http_auth::AuthType,
    /// The part of `secret_id`'s value to use (`pass` of `user:pass`, or a JSON key).
    #[serde(default)]
    pub field: Option<String>,
    /// `basic`: the username.
    #[serde(default)]
    pub username: Option<crate::http_auth::Slot>,
    /// `query`: the parameter the key goes in.
    #[serde(default)]
    pub param: Option<String>,
    /// `oauth_client`: the client id, the token endpoint and the scope asked for.
    #[serde(default)]
    pub client_id: Option<crate::http_auth::Slot>,
    #[serde(default)]
    pub token_url: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
    /// Permit this origin to resolve to a private or loopback address (the local mock upstream).
    #[serde(default)]
    pub allow_private_hosts: bool,
    /// Pinned on an agent's first relay (GW-2), not saved by a person: it never reaches the
    /// install's internal hosts ([`crate::internal_hosts`]), whatever its host resolves to later.
    /// The control plane sets it on the bindings it serves; the gateway on the pins it makes.
    #[serde(default)]
    pub first_use: bool,
}

impl Binding {
    /// Every secret the binding combines: `secret_id` first, then any slot that names one.
    pub fn secret_ids(&self) -> Vec<Uuid> {
        let mut ids = vec![self.secret_id];
        for s in [&self.username, &self.client_id].into_iter().flatten() {
            if let Some(id) = s.secret_id
                && !ids.contains(&id)
            {
                ids.push(id);
            }
        }
        ids
    }

    /// The fields `auth` needs, and none of the others.
    fn check_auth(&self) -> Result<(), &'static str> {
        use crate::http_auth::{AuthType, valid_field, valid_param, valid_scope, valid_token_url};
        if self.field.as_deref().is_some_and(|f| !valid_field(f)) {
            return Err("field");
        }
        let header_set = !self.header.is_empty() || !self.template.is_empty();
        let (username, param, client) = (
            self.username.is_some(),
            self.param.is_some(),
            self.client_id.is_some() || self.token_url.is_some() || self.scope.is_some(),
        );
        match self.auth {
            AuthType::Header => {
                if username || param || client {
                    return Err("auth");
                }
                if !valid_header_name(&self.header) {
                    return Err("header");
                }
                if self.template.matches("{secret}").count() != 1
                    || self.template.chars().any(|c| c.is_control())
                {
                    return Err("template");
                }
            }
            AuthType::Basic => {
                if header_set || param || client {
                    return Err("auth");
                }
                if !self.username.as_ref().is_some_and(|u| u.valid()) {
                    return Err("username");
                }
            }
            AuthType::Query => {
                if header_set || username || client {
                    return Err("auth");
                }
                if !self.param.as_deref().is_some_and(valid_param) {
                    return Err("param");
                }
            }
            AuthType::OauthClient => {
                if header_set || username || param {
                    return Err("auth");
                }
                if !self.client_id.as_ref().is_some_and(|c| c.valid()) {
                    return Err("client_id");
                }
                let url_ok = self
                    .token_url
                    .as_deref()
                    .is_some_and(|u| valid_token_url(u, self.allow_private_hosts));
                if !url_ok {
                    return Err("token_url");
                }
                if self.scope.as_deref().is_some_and(|s| !valid_scope(s)) {
                    return Err("scope");
                }
            }
        }
        Ok(())
    }
}

/// TLS mode for the upstream Postgres leg of a `[[pg]]` binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PgTls {
    Require,
    VerifyFull,
    Disable,
}

fn default_pg_port() -> u16 {
    5432
}

fn default_pg_tls() -> PgTls {
    PgTls::Require
}

fn default_pg_version() -> u32 {
    1
}

/// One Postgres database an agent may reach through the relay (D3). There is deliberately no
/// password field: the password is the secret `secret_id`, decrypted per session.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PgBinding {
    /// The client's `database` startup parameter.
    pub name: String,
    pub secret_id: Uuid,
    /// Secret version decrypted for the session (as `[[git_binding]]`). Default 1.
    #[serde(default = "default_pg_version")]
    pub version: u32,
    pub host: String,
    #[serde(default = "default_pg_port")]
    pub port: u16,
    pub user: String,
    pub database: String,
    #[serde(default = "default_pg_tls")]
    pub tls: PgTls,
    #[serde(default)]
    pub allow_private_hosts: bool,
    /// Agents only read: `query_database` refuses to write, and sessions through the listener start read-only. It
    /// guards against a mistake. What agents can really do is what `user` may do.
    #[serde(default)]
    pub read_only: bool,
}

impl PgBinding {
    /// Where the gateway signs in with it, as an address without the password.
    pub fn origin(&self) -> String {
        format!(
            "postgresql://{}@{}:{}/{}",
            self.user, self.host, self.port, self.database
        )
    }
}

fn default_mcp_decision() -> ToolDecision {
    ToolDecision::Hide
}

/// One upstream MCP server the gateway proxies at `/mcp/upstream/{name}` (change m2-mcp-gateway).
/// The credential, when there is one, is the secret `secret_id`, injected per request; it is never
/// published in the inventory.
///
/// Two shapes are accepted:
/// - a config-file upstream (no `server_id`): the credential is required, the agent needs a relay
///   grant on it, and `default` and `tools` decide each tool ([`StaticToolPolicy`]);
/// - an org's MCP server, as the control plane serves it (`server_id` set): the credential is
///   optional (`auth: none` has none), the relay grant is asked only with `require_secret_grant`,
///   and the server's access rules decide each tool (`RulesToolPolicy`); `tools` must be empty.
///
/// [`StaticToolPolicy`]: crate::mcp_upstream::policy::StaticToolPolicy
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpUpstream {
    /// `[a-z0-9-]{1,32}`, unique: the path segment and the ledger code.
    pub name: String,
    /// Exact Streamable HTTP endpoint: https, no credentials, query or fragment (http only with
    /// `allow_private_hosts`).
    pub url: String,
    /// The org's MCP server this upstream is (the control plane's id); its rules decide the tools.
    #[serde(default)]
    pub server_id: Option<Uuid>,
    /// Also require an unexpired `relay` grant on `secret_id` (servers moved from old bindings).
    #[serde(default)]
    pub require_secret_grant: bool,
    /// The credential's secret. `secret_id`, `header` and `template` come all together or not at
    /// all.
    #[serde(default)]
    pub secret_id: Option<Uuid>,
    #[serde(default)]
    pub header: Option<String>,
    /// Header value with exactly one `{secret}` placeholder.
    #[serde(default)]
    pub template: Option<String>,
    /// Each user signs in to the server with OAuth: an agent uses its user's account ([`crate::mcp_accounts`]). Only
    /// for an org's server, which then has no secret.
    #[serde(default)]
    pub oauth: bool,
    /// Decision for a tool without a rule in `tools` (config-file upstreams). Default `hide`.
    #[serde(default = "default_mcp_decision")]
    pub default: ToolDecision,
    #[serde(default)]
    pub allow_private_hosts: bool,
    /// Secret version injected (MCP requests carry none). The control plane names the newest; 1 in a bindings file.
    #[serde(default = "default_pg_version")]
    pub version: u32,
    /// Per-tool decisions (config-file upstreams); keys are exact, case-sensitive tool names.
    #[serde(default)]
    pub tools: BTreeMap<String, ToolDecision>,
    /// What the server may ask the agent's user (elicitation) and which skills it may serve.
    #[serde(default)]
    pub user_input: McpUserInput,
}

/// An upstream's user input settings (design smith-mcp-elicitation-and-skills, ES-2): forms on, links off with an
/// empty domain allowlist, dynamic skills off.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpUserInput {
    /// The server may ask the user to fill in a form.
    #[serde(default = "yes")]
    pub forms: bool,
    /// The server may send the user to a web page.
    #[serde(default)]
    pub links: bool,
    /// Hosts a link may point to (exact host, or `*.example.com` for its subdomains). Empty: none.
    #[serde(default)]
    pub link_domains: Vec<String>,
    /// Skills whose files are `dynamic` (no digests to check) are served.
    #[serde(default)]
    pub dynamic_skills: bool,
}

fn yes() -> bool {
    true
}

impl Default for McpUserInput {
    fn default() -> Self {
        Self {
            forms: true,
            links: false,
            link_domains: Vec::new(),
            dynamic_skills: false,
        }
    }
}

/// The credential an upstream sends: which secret, and how it is rendered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct McpCredential<'a> {
    pub secret_id: Uuid,
    pub version: u32,
    pub header: &'a str,
    pub template: &'a str,
}

/// Who passes the `/mcp/upstream/{name}` gate before any tool is decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpGate {
    /// An agent with an unexpired `relay` grant on this secret.
    Grant(Uuid),
    /// Every agent of the org: the server's rules decide.
    Rules,
    /// Nobody (a server that asks for a grant but has no secret to grant).
    Closed,
}

impl McpUpstream {
    /// The credential, when the upstream has one.
    pub fn credential(&self) -> Option<McpCredential<'_>> {
        match (self.secret_id, &self.header, &self.template) {
            (Some(secret_id), Some(header), Some(template)) => Some(McpCredential {
                secret_id,
                version: self.version,
                header,
                template,
            }),
            _ => None,
        }
    }

    /// The gate in front of this upstream.
    pub fn gate(&self) -> McpGate {
        match (self.server_id, self.secret_id) {
            // A config-file upstream always has a secret (validated).
            (None, Some(secret)) => McpGate::Grant(secret),
            (None, None) => McpGate::Closed,
            (Some(_), secret) if self.require_secret_grant => {
                secret.map_or(McpGate::Closed, McpGate::Grant)
            }
            (Some(_), _) => McpGate::Rules,
        }
    }
}

fn valid_mcp_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

impl McpUpstream {
    pub(crate) fn validate(&self) -> Result<(), &'static str> {
        if !valid_mcp_name(&self.name) {
            return Err("name");
        }
        let url = Url::parse(&self.url).map_err(|_| "url")?;
        let scheme_ok =
            url.scheme() == "https" || (url.scheme() == "http" && self.allow_private_hosts);
        if !scheme_ok
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err("url");
        }
        match (&self.secret_id, &self.header, &self.template) {
            (Some(_), Some(header), Some(template)) => {
                if !valid_header_name(header) {
                    return Err("header");
                }
                if template.matches("{secret}").count() != 1
                    || template.chars().any(|c| c.is_control())
                {
                    return Err("template");
                }
            }
            // No credential: only an org's server (its rules gate it), never a config file.
            (None, None, None) if self.server_id.is_some() => {}
            (None, _, _) => return Err("secret_id"),
            (_, None, _) => return Err("header"),
            (_, _, None) => return Err("template"),
        }
        if self.oauth && (self.server_id.is_none() || self.secret_id.is_some()) {
            return Err("oauth");
        }
        if self.version == 0 {
            return Err("version");
        }
        if !self.tools.keys().all(|k| valid_tool_name(k)) {
            return Err("tools");
        }
        // An org's server is decided by its rules alone.
        if self.server_id.is_some() && !self.tools.is_empty() {
            return Err("tools");
        }
        if self.user_input.link_domains.len() > 50
            || !self
                .user_input
                .link_domains
                .iter()
                .all(|d| crate::mcp_upstream::elicit::valid_domain_pattern(d))
        {
            return Err("user_input");
        }
        Ok(())
    }
}

/// The bindings file: the org the gateway acts for, and its bindings.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bindings {
    pub org_id: Uuid,
    #[serde(default, rename = "binding")]
    pub bindings: Vec<Binding>,
    /// AWS credential-vending bindings (D2); none by default.
    #[serde(default, rename = "aws_binding")]
    pub aws_bindings: Vec<crate::aws_policy::AwsBinding>,
    /// Google Cloud access for agents, with no stored key; none by default.
    #[serde(default, rename = "gcp_binding")]
    pub gcp_bindings: Vec<crate::gcp_calls::GcpBinding>,
    /// SSH servers agents log in to with a key they never hold; none by default.
    #[serde(default, rename = "ssh_binding")]
    pub ssh_bindings: Vec<crate::ssh_sign::SshBinding>,
    #[serde(default, rename = "pg")]
    pub pg: Vec<PgBinding>,
    /// Git repositories a secret may be used for through `/git/...` (D1).
    #[serde(default, rename = "git_binding")]
    pub git_bindings: Vec<crate::git::GitBinding>,
    /// Upstream MCP servers proxied at `/mcp/upstream/{name}`; none by default.
    #[serde(default, rename = "mcp_upstream")]
    pub mcp_upstreams: Vec<McpUpstream>,
}

impl Bindings {
    /// No org (the nil id) and no bindings: the shared gateway's closed app, which refuses
    /// every request.
    pub fn none() -> Self {
        Self {
            org_id: Uuid::nil(),
            bindings: Vec::new(),
            aws_bindings: Vec::new(),
            gcp_bindings: Vec::new(),
            ssh_bindings: Vec::new(),
            pg: Vec::new(),
            git_bindings: Vec::new(),
            mcp_upstreams: Vec::new(),
        }
    }

    /// Parse and validate a bindings TOML document.
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let parsed: Bindings = toml::from_str(text).map_err(|_| ConfigError::BindingsUnreadable)?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// Parse and validate the same document as JSON: an org's bindings as the control plane
    /// serves them to a [`OrgMode::Token`] gateway. Every `allow_private_hosts` is forced off,
    /// so a binding in the shared gateway never reaches a loopback, private or link-local
    /// address, whatever its row says.
    pub fn from_control_plane(body: &[u8]) -> Result<Self, ConfigError> {
        let mut parsed: Bindings =
            serde_json::from_slice(body).map_err(|_| ConfigError::BindingsUnreadable)?;
        parsed.forbid_private_hosts();
        parsed.validate()?;
        Ok(parsed)
    }

    /// Turn off every `allow_private_hosts` (and Git's `plain_http`).
    pub fn forbid_private_hosts(&mut self) {
        for b in &mut self.bindings {
            b.allow_private_hosts = false;
        }
        for b in &mut self.pg {
            b.allow_private_hosts = false;
        }
        for b in &mut self.git_bindings {
            b.allow_private_hosts = false;
            // Plain HTTP is for a local Git server; the shared gateway speaks HTTPS only.
            b.plain_http = false;
        }
        for b in &mut self.mcp_upstreams {
            b.allow_private_hosts = false;
        }
    }

    fn validate(&self) -> Result<(), ConfigError> {
        let mut seen = HashSet::new();
        let mut git_seen = HashSet::new();
        let mut aws_seen = HashSet::new();
        for (index, a) in self.aws_bindings.iter().enumerate() {
            a.validate()
                .map_err(|field| ConfigError::Binding { index, field })?;
            if !aws_seen.insert(a.secret_id) {
                return Err(ConfigError::Binding {
                    index,
                    field: "aws_binding.secret_id",
                });
            }
        }
        let mut gcp_seen = HashSet::new();
        for (index, g) in self.gcp_bindings.iter().enumerate() {
            g.validate()
                .map_err(|field| ConfigError::Binding { index, field })?;
            if !gcp_seen.insert(g.secret_id) {
                return Err(ConfigError::Binding {
                    index,
                    field: "gcp_binding.secret_id",
                });
            }
        }
        let mut ssh_seen = HashSet::new();
        for (index, s) in self.ssh_bindings.iter().enumerate() {
            s.validate()
                .map_err(|field| ConfigError::Binding { index, field })?;
            if !ssh_seen.insert(s.secret_id) {
                return Err(ConfigError::Binding {
                    index,
                    field: "ssh_binding.secret_id",
                });
            }
        }
        for (index, g) in self.git_bindings.iter().enumerate() {
            g.validate()
                .map_err(|field| ConfigError::Binding { index, field })?;
            if !git_seen.insert(g.secret_id) {
                return Err(ConfigError::Binding {
                    index,
                    field: "git_binding.secret_id",
                });
            }
        }
        for (index, b) in self.bindings.iter().enumerate() {
            let bad = |field| ConfigError::Binding { index, field };
            if !seen.insert(b.secret_id) {
                return Err(bad("secret_id"));
            }
            let url = Url::parse(&b.origin).map_err(|_| bad("origin"))?;
            let origin_only = matches!(url.scheme(), "http" | "https")
                && url.host_str().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.path() == "/"
                && url.query().is_none()
                && url.fragment().is_none();
            if !origin_only {
                return Err(bad("origin"));
            }
            b.check_auth().map_err(bad)?;
        }
        let mut mcp_names = HashSet::new();
        let mut mcp_secrets = HashSet::new();
        for (index, m) in self.mcp_upstreams.iter().enumerate() {
            let bad = |field| ConfigError::McpUpstream { index, field };
            m.validate().map_err(bad)?;
            if !mcp_names.insert(m.name.as_str()) {
                return Err(bad("name"));
            }
            if let Some(secret) = m.secret_id
                && !mcp_secrets.insert(secret)
            {
                return Err(bad("secret_id"));
            }
        }
        let mut names = HashSet::new();
        let mut pg_secrets = HashSet::new();
        for (index, b) in self.pg.iter().enumerate() {
            let bad = |field| ConfigError::PgBinding { index, field };
            if b.name.is_empty() || !names.insert(b.name.as_str()) {
                return Err(bad("name"));
            }
            if !pg_secrets.insert(b.secret_id) {
                return Err(bad("secret_id"));
            }
            if b.version == 0 {
                return Err(bad("version"));
            }
            if b.host.is_empty()
                || b.host
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control() || c == '/')
            {
                return Err(bad("host"));
            }
            if b.user.is_empty() || b.database.is_empty() {
                return Err(bad("user"));
            }
            if b.tls == PgTls::Disable && !b.allow_private_hosts {
                return Err(bad("tls"));
            }
        }
        Ok(())
    }

    /// The AWS binding for `secret_id`, if any.
    pub fn aws_for_secret(&self, secret_id: Uuid) -> Option<&crate::aws_policy::AwsBinding> {
        self.aws_bindings.iter().find(|b| b.secret_id == secret_id)
    }

    /// The Google Cloud binding for `secret_id`, if any.
    pub fn gcp_for_secret(&self, secret_id: Uuid) -> Option<&crate::gcp_calls::GcpBinding> {
        self.gcp_bindings.iter().find(|b| b.secret_id == secret_id)
    }

    /// The SSH server `secret_id` is the key of, if any.
    pub fn ssh_for_secret(&self, secret_id: Uuid) -> Option<&crate::ssh_sign::SshBinding> {
        self.ssh_bindings.iter().find(|b| b.secret_id == secret_id)
    }

    /// The Postgres binding named `name`, if any.
    pub fn pg_by_name(&self, name: &str) -> Option<&PgBinding> {
        self.pg.iter().find(|b| b.name == name)
    }

    /// The Postgres binding whose login is `secret_id`, if any.
    pub fn pg_for_secret(&self, secret_id: Uuid) -> Option<&PgBinding> {
        self.pg.iter().find(|b| b.secret_id == secret_id)
    }

    /// The Git binding for `secret_id`, if any.
    pub fn git_for_secret(&self, secret_id: Uuid) -> Option<&crate::git::GitBinding> {
        self.git_bindings.iter().find(|b| b.secret_id == secret_id)
    }

    /// Whether `secret_id` has a binding of any kind (relay, Git, AWS, Google Cloud, SSH, Postgres or MCP), or is
    /// one part of a relay binding's credential (a username or client id secret).
    pub fn binds(&self, secret_id: Uuid) -> bool {
        self.bindings
            .iter()
            .any(|b| b.secret_ids().contains(&secret_id))
            || self.git_for_secret(secret_id).is_some()
            || self.aws_for_secret(secret_id).is_some()
            || self.gcp_for_secret(secret_id).is_some()
            || self.ssh_for_secret(secret_id).is_some()
            || self.pg.iter().any(|b| b.secret_id == secret_id)
            || self
                .mcp_upstreams
                .iter()
                .any(|m| m.secret_id == Some(secret_id))
    }

    /// The binding for `secret_id`, if any.
    pub fn for_secret(&self, secret_id: Uuid) -> Option<&Binding> {
        self.bindings.iter().find(|b| b.secret_id == secret_id)
    }

    /// The relay binding an agent reaches by naming `secret_id`: the one whose secret it is, else
    /// the only one that uses it for another part (`JIRA_USER` of a Basic binding). A secret that
    /// is a part of several bindings reaches none: the agent names the key instead.
    pub fn relay_for(&self, secret_id: Uuid) -> Option<&Binding> {
        if let Some(b) = self.for_secret(secret_id) {
            return Some(b);
        }
        let mut parts = self
            .bindings
            .iter()
            .filter(|b| b.secret_ids().contains(&secret_id));
        match (parts.next(), parts.next()) {
            (Some(b), None) => Some(b),
            _ => None,
        }
    }
}

fn valid_header_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

impl Config {
    /// Load from the process environment, reading the bindings file named by [`ENV_BINDINGS`].
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(
            |k| std::env::var(k).ok(),
            |path| std::fs::read_to_string(path).ok(),
        )
    }

    /// Load through lookups (used by tests to avoid the environment and the file system).
    pub fn from_lookup(
        get: impl Fn(&str) -> Option<String>,
        read_file: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, ConfigError> {
        let required = |var: &'static str| -> Result<String, ConfigError> {
            match get(var) {
                Some(v) if !v.trim().is_empty() => Ok(v),
                _ => Err(ConfigError::Missing(var)),
            }
        };

        let token = |var: &'static str| -> Result<SecretString, ConfigError> {
            let v = required(var)?;
            if v.trim() != v || v.len() < MIN_TOKEN_BYTES {
                return Err(ConfigError::Invalid(var));
            }
            Ok(SecretString::from(v))
        };

        let bind = get(ENV_BIND).unwrap_or_else(|| DEFAULT_BIND.to_owned());
        let bind: SocketAddr = bind.parse().map_err(|_| ConfigError::Invalid(ENV_BIND))?;

        let otlp_endpoint = get(ENV_OTLP_ENDPOINT).filter(|v| !v.trim().is_empty());
        let service_tokens =
            ls_service::auth::ServiceTokens::parse(&required(ENV_SERVICE_TOKEN)?, MIN_TOKEN_BYTES)
                .ok_or(ConfigError::Invalid(ENV_SERVICE_TOKEN))?;

        let control_plane_url = Url::parse(&required(ENV_CONTROL_PLANE_URL)?)
            .ok()
            .filter(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some())
            .ok_or(ConfigError::Invalid(ENV_CONTROL_PLANE_URL))?;

        let aws_kms = get(ENV_AWS_KMS_KEY_ARN).filter(|v| !v.trim().is_empty());
        let unwrap = match aws_kms {
            Some(_) if get(ENV_OPENBAO_ADDR).is_some_and(|v| !v.trim().is_empty()) => {
                return Err(ConfigError::Invalid(ENV_AWS_KMS_KEY_ARN));
            }
            Some(key_arn) => UnwrapConfig::AwsKms(AwsKmsConfig {
                region: get(ENV_AWS_REGION)
                    .filter(|v| !v.trim().is_empty())
                    .ok_or(ConfigError::Missing(ENV_AWS_REGION))?,
                key_arn: key_arn.trim().to_owned(),
                key: get(ENV_AWS_KMS_KEY_NAME)
                    .filter(|v| !v.trim().is_empty())
                    .unwrap_or_else(|| DEFAULT_AWS_KMS_KEY_NAME.to_owned()),
            }),
            None if get(ENV_OPENBAO_ADDR).is_none_or(|v| v.trim().is_empty())
                && get(ENV_LOCAL_KEK).is_some_and(|v| !v.trim().is_empty()) =>
            {
                UnwrapConfig::Local(SecretString::from(get(ENV_LOCAL_KEK).unwrap_or_default()))
            }
            None => UnwrapConfig::OpenBao(OpenBaoConfig {
                addr: required(ENV_OPENBAO_ADDR)?,
                token: token(ENV_OPENBAO_TOKEN).or_else(|e| match e {
                    // OpenBao tokens are not required to be 32 bytes; only reject emptiness.
                    ConfigError::Invalid(var) => get(var)
                        .filter(|v| !v.trim().is_empty() && v.trim() == v)
                        .map(SecretString::from)
                        .ok_or(ConfigError::Invalid(var)),
                    other => Err(other),
                })?,
                key: get(ENV_OPENBAO_KEY)
                    .filter(|v| !v.trim().is_empty())
                    .unwrap_or_else(|| DEFAULT_TRANSIT_KEY.to_owned()),
            }),
        };

        let org_mode = match get(ENV_ORG_MODE).as_deref().map(str::trim) {
            None | Some("" | "fixed") => OrgMode::Fixed,
            Some("token") => OrgMode::Token,
            Some(_) => return Err(ConfigError::Invalid(ENV_ORG_MODE)),
        };
        let inline = get(ENV_BINDINGS_TOML).filter(|v| !v.trim().is_empty());
        let path = get(ENV_BINDINGS).filter(|v| !v.trim().is_empty());
        let bindings = match (org_mode, inline, path) {
            // The shared gateway never acts for an org named in its settings.
            (OrgMode::Token, Some(_), _) => return Err(ConfigError::Invalid(ENV_BINDINGS_TOML)),
            (OrgMode::Token, None, Some(_)) => return Err(ConfigError::Invalid(ENV_BINDINGS)),
            (OrgMode::Token, None, None) => None,
            (OrgMode::Fixed, Some(_), Some(_)) => {
                return Err(ConfigError::Invalid(ENV_BINDINGS_TOML));
            }
            (OrgMode::Fixed, Some(text), None) => Some(Bindings::parse(&text)?),
            (OrgMode::Fixed, None, Some(path)) => Some(Bindings::parse(
                &read_file(&path).ok_or(ConfigError::BindingsUnreadable)?,
            )?),
            (OrgMode::Fixed, None, None) => return Err(ConfigError::Missing(ENV_BINDINGS)),
        };

        let aws_sts_endpoint = match get(ENV_AWS_STS_ENDPOINT).filter(|v| !v.trim().is_empty()) {
            None => None,
            Some(v) => Some(
                Url::parse(&v)
                    .ok()
                    .filter(|u| {
                        matches!(u.scheme(), "http" | "https")
                            && u.host_str().is_some()
                            && u.username().is_empty()
                            && u.password().is_none()
                    })
                    .map(|_| v)
                    .ok_or(ConfigError::Invalid(ENV_AWS_STS_ENDPOINT))?,
            ),
        };

        let pg_listen = match get(ENV_PG_LISTEN).filter(|v| !v.trim().is_empty()) {
            None => None,
            Some(v) => Some(PgListenConfig {
                addr: v.parse().map_err(|_| ConfigError::Invalid(ENV_PG_LISTEN))?,
                cert_path: required(ENV_PG_TLS_CERT)?,
                key_path: required(ENV_PG_TLS_KEY)?,
            }),
        };

        let mut mcp_allowed_hosts: Vec<String> = get(ENV_MCP_ALLOWED_HOSTS)
            .map(|v| {
                v.split(',')
                    .map(str::trim)
                    .filter(|h| !h.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();

        let mcp_stateless = match get(ENV_MCP_STATELESS).as_deref().map(str::trim) {
            None | Some("" | "false" | "0") => false,
            Some("true" | "1") => true,
            Some(_) => return Err(ConfigError::Invalid(ENV_MCP_STATELESS)),
        };

        let nonempty = |name| {
            get(name)
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };
        let mcp_oauth = match (nonempty(ENV_PUBLIC_URL), nonempty(ENV_AUTHORIZATION_SERVER)) {
            (None, None) => None,
            (None, Some(_)) => return Err(ConfigError::Missing(ENV_PUBLIC_URL)),
            (Some(public), issuer) => Some(
                crate::mcp_endpoint::McpOAuth::new(&public, issuer.as_deref())
                    .ok_or(ConfigError::Invalid(ENV_PUBLIC_URL))?,
            ),
        };
        // `/mcp` always accepts the gateway's own public host: behind a proxy every request carries
        // it, and an operator who set the public URL should not have to repeat its host.
        if let Some(host) = nonempty(ENV_PUBLIC_URL)
            .and_then(|u| url::Url::parse(&u).ok())
            .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
            && !mcp_allowed_hosts.contains(&host)
        {
            mcp_allowed_hosts.push(host);
        }

        let upkeep = match get(ENV_UPKEEP).as_deref().map(str::trim) {
            None | Some("" | "timer") => Upkeep::Timer,
            Some("request") => Upkeep::Request,
            Some(_) => return Err(ConfigError::Invalid(ENV_UPKEEP)),
        };

        let control_plane_sigv4 = match get(ENV_CONTROL_PLANE_SIGV4)
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            None => None,
            Some(v)
                if v.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') =>
            {
                if get(ENV_AWS_REGION).is_none_or(|r| r.trim().is_empty()) {
                    return Err(ConfigError::Missing(ENV_AWS_REGION));
                }
                Some(v.to_owned())
            }
            Some(_) => return Err(ConfigError::Invalid(ENV_CONTROL_PLANE_SIGV4)),
        };

        // Internal hosts are for a self-hosted install only: a fixed-org gateway, or the shared
        // gateway of a single-workspace install. The hosted service refuses to start with them.
        let rate_limits = ls_service::rate_limit::RateLimits::from_lookup(
            &get,
            [
                ENV_RATE_LIMIT_PER_IP,
                ENV_RATE_LIMIT_PER_TOKEN,
                ENV_RATE_LIMIT_SIGN_IN,
            ],
        )
        .map_err(ConfigError::Invalid)?;
        let internal_hosts = match get(ENV_INTERNAL_HOSTS).filter(|v| !v.trim().is_empty()) {
            None => crate::internal_hosts::InternalHosts::default(),
            Some(v) => {
                let single =
                    get(ENV_INSTALL).is_some_and(|m| m.trim().eq_ignore_ascii_case("single"));
                if org_mode == OrgMode::Token && !single {
                    return Err(ConfigError::InternalHostsNotSingle);
                }
                crate::internal_hosts::InternalHosts::parse(&v)
                    .map_err(ConfigError::InternalHost)?
            }
        };

        let short_lived_store = crate::short_lived_redis::StoreSettings::from_lookup(&get)
            .map_err(|e| match e {
                crate::short_lived_redis::SettingsError::Missing(v) => ConfigError::Missing(v),
                crate::short_lived_redis::SettingsError::Invalid(v) => ConfigError::Invalid(v),
            })?;

        let console_url = match nonempty(ENV_CONSOLE_URL) {
            None => None,
            Some(v) => {
                let url = Url::parse(&v).map_err(|_| ConfigError::Invalid(ENV_CONSOLE_URL))?;
                let ok = matches!(url.scheme(), "https" | "http")
                    && url.host_str().is_some()
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.query().is_none()
                    && url.fragment().is_none();
                if !ok {
                    return Err(ConfigError::Invalid(ENV_CONSOLE_URL));
                }
                Some(url)
            }
        };
        let mcp_state_key = match nonempty(ENV_MCP_STATE_KEY) {
            None => None,
            Some(v) => {
                use base64::Engine as _;
                let raw = base64::engine::general_purpose::STANDARD
                    .decode(v.as_bytes())
                    .map_err(|_| ConfigError::Invalid(ENV_MCP_STATE_KEY))?;
                if raw.len() < 32 {
                    return Err(ConfigError::Invalid(ENV_MCP_STATE_KEY));
                }
                Some(SecretBytes(zeroize::Zeroizing::new(raw)))
            }
        };

        let public_url = match nonempty(ENV_PUBLIC_URL) {
            None => None,
            Some(v) => Some(Url::parse(&v).map_err(|_| ConfigError::Invalid(ENV_PUBLIC_URL))?),
        };
        let issuer = {
            use crate::workload_issuer::{BadIssuer, ENV_KEY, ENV_OTHER_KEYS, Issuer};
            Issuer::from_settings(
                nonempty(ENV_KEY).map(zeroize::Zeroizing::new),
                nonempty(ENV_OTHER_KEYS).as_deref(),
                public_url.as_ref(),
            )
            .map_err(|e| {
                ConfigError::Invalid(match e {
                    BadIssuer::Key => ENV_KEY,
                    BadIssuer::OtherKeys => ENV_OTHER_KEYS,
                    BadIssuer::PublicUrl => ENV_PUBLIC_URL,
                })
            })?
            .map(std::sync::Arc::new)
        };
        let oauth_apps =
            crate::oauth_broker::Apps::from_lookup(&get).map_err(ConfigError::OAuthAppHalf)?;
        // With no app in the environment, the one the manifest flow saved.
        let github_setup = crate::github_app_setup::Setup::new(
            // Only a self-hosted install makes its own app; the hosted gateway never reads or writes one.
            nonempty(crate::github_app_setup::ENV_FILE)
                .filter(|_| {
                    get(ENV_INSTALL).is_some_and(|m| m.trim().eq_ignore_ascii_case("single"))
                })
                .map(std::path::PathBuf::from),
            oauth_apps.github().is_some(),
        );
        github_setup
            .load(&oauth_apps)
            .map_err(ConfigError::GithubAppFile)?;
        // An OAuth app needs a redirect URI on this gateway.
        if !oauth_apps.is_empty() && public_url.is_none() {
            return Err(ConfigError::Missing(ENV_PUBLIC_URL));
        }
        // ...and the console's origin: a sign-in goes on to the provider only with the binding the console hands the
        // popup from that origin.
        if !oauth_apps.is_empty() && console_url.is_none() {
            return Err(ConfigError::Missing(ENV_CONSOLE_URL));
        }

        Ok(Self {
            public_url,
            issuer,
            oauth_apps,
            github_setup,
            console_url,
            mcp_state_key,
            bind,
            otlp_endpoint,
            control_plane_url,
            service_token: service_tokens.presented,
            service_tokens_also_accepted: service_tokens.also_accepted,
            unwrap,
            bindings,
            org_mode,
            aws_sts_endpoint,
            pg_listen,
            mcp_allowed_hosts,
            mcp_stateless,
            mcp_oauth,
            upkeep,
            control_plane_sigv4,
            internal_hosts,
            rate_limits,
            short_lived_store,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    const ORG: &str = "0197c1f0-0000-7000-8000-000000000001";
    const SECRET: &str = "0197c1f0-0000-7000-8000-000000000002";

    fn bindings_toml(extra: &str) -> String {
        format!(
            "org_id = \"{ORG}\"\n[[binding]]\nsecret_id = \"{SECRET}\"\norigin = \"https://api.example.com\"\nheader = \"Authorization\"\ntemplate = \"Bearer {{secret}}\"\n{extra}"
        )
    }

    fn env() -> HashMap<&'static str, String> {
        HashMap::from([
            (ENV_SERVICE_TOKEN, "s".repeat(32)),
            (ENV_CONTROL_PLANE_URL, "http://localhost:8080".to_owned()),
            (ENV_OPENBAO_ADDR, "http://localhost:8200".to_owned()),
            (ENV_OPENBAO_TOKEN, "bao-token".to_owned()),
            (ENV_BINDINGS, "/etc/bindings.toml".to_owned()),
        ])
    }

    fn load(env: &HashMap<&'static str, String>, toml: &str) -> Result<Config, ConfigError> {
        Config::from_lookup(|k| env.get(k).cloned(), |_| Some(toml.to_owned()))
    }

    #[test]
    fn aws_kms_replaces_openbao() {
        let toml = bindings_toml("");
        let arn = "arn:aws:kms:us-east-1:111122223333:key/0000";
        let mut e = env();
        e.remove(ENV_OPENBAO_ADDR);
        e.remove(ENV_OPENBAO_TOKEN);
        e.insert(ENV_AWS_KMS_KEY_ARN, arn.to_owned());
        // The region is required with the key.
        assert_eq!(
            load(&e, &toml).err(),
            Some(ConfigError::Missing(ENV_AWS_REGION))
        );
        e.insert(ENV_AWS_REGION, "us-east-1".to_owned());
        match load(&e, &toml).unwrap().unwrap {
            UnwrapConfig::AwsKms(k) => assert_eq!(
                k,
                AwsKmsConfig {
                    region: "us-east-1".to_owned(),
                    key_arn: arn.to_owned(),
                    key: "aws".to_owned(),
                }
            ),
            UnwrapConfig::OpenBao(_) | UnwrapConfig::Local(_) => panic!("expected AWS KMS"),
        }
        e.insert(ENV_AWS_KMS_KEY_NAME, "prod".to_owned());
        match load(&e, &toml).unwrap().unwrap {
            UnwrapConfig::AwsKms(k) => assert_eq!(k.key, "prod"),
            UnwrapConfig::OpenBao(_) | UnwrapConfig::Local(_) => panic!("expected AWS KMS"),
        }
        // Both KMSes configured is ambiguous: refused.
        e.insert(ENV_OPENBAO_ADDR, "http://localhost:8200".to_owned());
        assert_eq!(
            load(&e, &toml).err(),
            Some(ConfigError::Invalid(ENV_AWS_KMS_KEY_ARN))
        );
    }

    #[test]
    fn mcp_accepts_the_public_url_host() {
        let toml = bindings_toml("");
        let mut e = env();
        assert!(load(&e, &toml).unwrap().mcp_allowed_hosts.is_empty());
        e.insert(
            ENV_PUBLIC_URL,
            "https://Gateway.Example.com:8443/".to_owned(),
        );
        assert_eq!(
            load(&e, &toml).unwrap().mcp_allowed_hosts,
            vec!["gateway.example.com".to_owned()]
        );
        // Listed names stay, and the public host is not repeated.
        e.insert(
            ENV_MCP_ALLOWED_HOSTS,
            "gateway.example.com, mcp.internal".to_owned(),
        );
        assert_eq!(
            load(&e, &toml).unwrap().mcp_allowed_hosts,
            vec!["gateway.example.com".to_owned(), "mcp.internal".to_owned()]
        );
    }

    #[test]
    fn upkeep_is_timer_by_default_and_parsed_strictly() {
        let toml = bindings_toml("");
        for (v, want) in [
            ("timer", Upkeep::Timer),
            ("", Upkeep::Timer),
            ("request", Upkeep::Request),
        ] {
            let mut e = env();
            e.insert(ENV_UPKEEP, v.to_owned());
            assert_eq!(load(&e, &toml).unwrap().upkeep, want, "{v:?}");
        }
        let mut e = env();
        e.insert(ENV_UPKEEP, "lambda".to_owned());
        assert_eq!(
            load(&e, &toml).err(),
            Some(ConfigError::Invalid(ENV_UPKEEP))
        );
    }

    #[test]
    fn internal_hosts_only_on_a_self_hosted_install() {
        let toml = bindings_toml("");
        // Unset: nothing internal.
        assert!(load(&env(), &toml).unwrap().internal_hosts.is_empty());
        // A fixed-org gateway is self-hosted by definition.
        let mut e = env();
        e.insert(ENV_INTERNAL_HOSTS, "git.corp, 10.0.0.0/8".to_owned());
        let c = load(&e, &toml).unwrap();
        assert!(
            c.internal_hosts
                .permits(Some("git.corp"), "10.1.2.3".parse().unwrap())
        );
        // The shared gateway: only with LOCKSMITH_INSTALL=single (the hosted service refuses).
        e.remove(ENV_BINDINGS);
        e.insert(ENV_ORG_MODE, "token".to_owned());
        assert_eq!(
            load(&e, &toml).err(),
            Some(ConfigError::InternalHostsNotSingle)
        );
        e.insert(ENV_INSTALL, "shared".to_owned());
        assert_eq!(
            load(&e, &toml).err(),
            Some(ConfigError::InternalHostsNotSingle)
        );
        e.insert(ENV_INSTALL, "single".to_owned());
        assert!(!load(&e, &toml).unwrap().internal_hosts.is_empty());
        // A bad entry stops the start rather than being skipped.
        e.insert(ENV_INTERNAL_HOSTS, "git.corp, 0.0.0.0/0".to_owned());
        let err = load(&e, &toml).err().unwrap();
        assert_eq!(
            err,
            ConfigError::InternalHost(crate::internal_hosts::BadEntry(
                2,
                crate::internal_hosts::Reason::NotPrivate
            ))
        );
        assert!(err.to_string().contains("entry 2 is refused"), "{err}");
        // Blank is unset, in any mode.
        e.insert(ENV_INTERNAL_HOSTS, "  ".to_owned());
        e.remove(ENV_INSTALL);
        assert!(load(&e, &toml).unwrap().internal_hosts.is_empty());
    }

    #[test]
    fn org_mode_token_takes_no_bindings() {
        let toml = bindings_toml("");
        let mut e = env();
        e.insert(ENV_ORG_MODE, "token".to_owned());
        assert_eq!(
            load(&e, &toml).err(),
            Some(ConfigError::Invalid(ENV_BINDINGS))
        );
        e.remove(ENV_BINDINGS);
        let c = load(&e, &toml).unwrap();
        assert_eq!(c.org_mode, OrgMode::Token);
        assert!(c.bindings.is_none());
        e.insert(ENV_BINDINGS_TOML, toml.clone());
        assert_eq!(
            load(&e, &toml).err(),
            Some(ConfigError::Invalid(ENV_BINDINGS_TOML))
        );
        e.remove(ENV_BINDINGS_TOML);
        // The Postgres listener takes the org from each connection's agent token.
        e.insert(ENV_PG_LISTEN, "127.0.0.1:5433".to_owned());
        assert_eq!(
            load(&e, &toml).err(),
            Some(ConfigError::Missing(ENV_PG_TLS_CERT))
        );
        e.insert(ENV_PG_TLS_CERT, "/etc/pg.crt".to_owned());
        e.insert(ENV_PG_TLS_KEY, "/etc/pg.key".to_owned());
        assert!(load(&e, &toml).unwrap().pg_listen.is_some());
        let mut e = env();
        e.insert(ENV_ORG_MODE, "shared".to_owned());
        assert_eq!(
            load(&e, &toml).err(),
            Some(ConfigError::Invalid(ENV_ORG_MODE))
        );
        assert_eq!(load(&env(), &toml).unwrap().org_mode, OrgMode::Fixed);
    }

    #[test]
    fn control_plane_bindings_never_allow_private_hosts() {
        let body = serde_json::json!({
            "org_id": ORG,
            "binding": [{
                "secret_id": SECRET,
                "origin": "https://api.example.com",
                "header": "Authorization",
                "template": "Bearer {secret}",
                "allow_private_hosts": true,
            }],
        });
        let b = Bindings::from_control_plane(&serde_json::to_vec(&body).unwrap()).unwrap();
        assert!(!b.bindings[0].allow_private_hosts);
        assert!(Bindings::from_control_plane(b"{\"org_id\": 1}").is_err());
        assert!(
            Bindings::from_control_plane(
                br#"{"org_id": "0197c1f0-0000-7000-8000-000000000001", "extra": 1}"#
            )
            .is_err()
        );
    }

    #[test]
    fn a_control_plane_database_is_never_private_or_unencrypted() {
        let parse = |change: serde_json::Value| {
            let mut pg = serde_json::json!({
                "name": "shop", "secret_id": SECRET, "version": 2, "host": "db.example.com", "port": 5432,
                "user": "agent", "database": "shop", "tls": "verify-full", "read_only": true,
                "allow_private_hosts": true,
            });
            for (k, v) in change.as_object().unwrap() {
                pg[k] = v.clone();
            }
            let body = serde_json::json!({ "org_id": ORG, "pg": [pg] });
            Bindings::from_control_plane(&serde_json::to_vec(&body).unwrap())
        };
        let found = parse(serde_json::json!({})).unwrap();
        let pg = found.pg_by_name("shop").unwrap();
        assert!(pg.read_only && !pg.allow_private_hosts && pg.tls == PgTls::VerifyFull);
        assert!(parse(serde_json::json!({ "tls": "disable" })).is_err());
    }

    #[test]
    fn bindings_come_inline_or_from_a_file_never_both() {
        let toml = bindings_toml("");
        let mut e = env();
        e.remove(ENV_BINDINGS);
        e.insert(ENV_BINDINGS_TOML, toml.clone());
        // No file is read for inline bindings.
        let c = Config::from_lookup(|k| e.get(k).cloned(), |_| None).unwrap();
        assert_eq!(c.bindings.as_ref().unwrap().org_id.to_string(), ORG);
        e.insert(ENV_BINDINGS, "/etc/bindings.toml".to_owned());
        assert_eq!(
            load(&e, &toml).err(),
            Some(ConfigError::Invalid(ENV_BINDINGS_TOML))
        );
        e.remove(ENV_BINDINGS);
        e.remove(ENV_BINDINGS_TOML);
        assert_eq!(
            load(&e, &toml).err(),
            Some(ConfigError::Missing(ENV_BINDINGS))
        );
    }

    #[test]
    fn control_plane_sigv4_is_off_by_default_and_needs_a_region() {
        let toml = bindings_toml("");
        assert_eq!(load(&env(), &toml).unwrap().control_plane_sigv4, None);
        let mut e = env();
        e.insert(ENV_CONTROL_PLANE_SIGV4, "lambda".to_owned());
        assert_eq!(
            load(&e, &toml).err(),
            Some(ConfigError::Missing(ENV_AWS_REGION))
        );
        e.insert(ENV_AWS_REGION, "us-east-1".to_owned());
        assert_eq!(
            load(&e, &toml).unwrap().control_plane_sigv4.as_deref(),
            Some("lambda")
        );
        e.insert(ENV_CONTROL_PLANE_SIGV4, "Lambda Url".to_owned());
        assert_eq!(
            load(&e, &toml).err(),
            Some(ConfigError::Invalid(ENV_CONTROL_PLANE_SIGV4))
        );
    }

    #[test]
    fn mcp_stateless_is_off_by_default_and_parsed_strictly() {
        let toml = bindings_toml("");
        assert!(!load(&env(), &toml).unwrap().mcp_stateless);
        for (v, want) in [
            ("true", true),
            ("1", true),
            ("false", false),
            ("0", false),
            ("", false),
        ] {
            let mut e = env();
            e.insert(ENV_MCP_STATELESS, v.to_owned());
            assert_eq!(load(&e, &toml).unwrap().mcp_stateless, want, "{v:?}");
        }
        let mut e = env();
        e.insert(ENV_MCP_STATELESS, "yes".to_owned());
        assert_eq!(
            load(&e, &toml).err(),
            Some(ConfigError::Invalid(ENV_MCP_STATELESS))
        );
    }

    #[test]
    fn the_local_key_is_used_only_without_openbao() {
        let toml = bindings_toml("");
        let mut e = env();
        e.insert(
            ENV_LOCAL_KEK,
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=".to_owned(),
        );
        // OpenBao is configured in env(): it wins.
        assert!(matches!(
            load(&e, &toml).unwrap().unwrap,
            UnwrapConfig::OpenBao(_)
        ));
        e.remove(ENV_OPENBAO_ADDR);
        e.remove(ENV_OPENBAO_TOKEN);
        assert!(matches!(
            load(&e, &toml).unwrap().unwrap,
            UnwrapConfig::Local(_)
        ));
    }

    #[test]
    fn config_loads_with_defaults() {
        let c = load(&env(), &bindings_toml("")).expect("valid config");
        assert_eq!(c.bind, DEFAULT_BIND.parse().unwrap());
        match &c.unwrap {
            UnwrapConfig::OpenBao(o) => assert_eq!(o.key, "gateway"),
            UnwrapConfig::AwsKms(_) | UnwrapConfig::Local(_) => panic!("OpenBao is the default"),
        }
        assert_eq!(c.upkeep, Upkeep::Timer);
        assert_eq!(c.bindings.as_ref().unwrap().bindings.len(), 1);
        assert!(!c.bindings.as_ref().unwrap().bindings[0].allow_private_hosts);
        assert!(
            c.bindings
                .as_ref()
                .unwrap()
                .for_secret(SECRET.parse().unwrap())
                .is_some()
        );
    }

    #[test]
    fn config_requires_each_variable() {
        for var in [
            ENV_SERVICE_TOKEN,
            ENV_CONTROL_PLANE_URL,
            ENV_OPENBAO_ADDR,
            ENV_OPENBAO_TOKEN,
            ENV_BINDINGS,
        ] {
            let mut e = env();
            e.remove(var);
            assert_eq!(
                load(&e, &bindings_toml("")).err(),
                Some(ConfigError::Missing(var))
            );
        }
    }

    #[test]
    fn config_rejects_short_or_padded_tokens() {
        for var in [ENV_SERVICE_TOKEN] {
            for bad in ["short".to_owned(), format!(" {}", "x".repeat(32))] {
                let mut e = env();
                e.insert(var, bad);
                assert_eq!(
                    load(&e, &bindings_toml("")).err(),
                    Some(ConfigError::Invalid(var))
                );
            }
        }
    }

    #[test]
    fn config_errors_never_contain_values() {
        let mut e = env();
        e.insert(ENV_SERVICE_TOKEN, "hunter2".to_owned());
        let msg = load(&e, &bindings_toml("")).err().unwrap().to_string();
        assert!(!msg.contains("hunter2"), "{msg}");
    }

    const PG: &str = "\n[[pg]]\nname = \"app\"\nsecret_id = \"0197c1f0-0000-7000-8000-000000000003\"\nhost = \"postgres\"\nuser = \"app_rw\"\ndatabase = \"app\"\n";

    #[test]
    fn pg_config_accepts_fixture_and_defaults() {
        let c = load(&env(), &bindings_toml(PG)).expect("valid");
        let b = c
            .bindings
            .as_ref()
            .unwrap()
            .pg_by_name("app")
            .expect("binding");
        assert_eq!(
            (b.port, b.tls, b.allow_private_hosts, b.version),
            (5432, PgTls::Require, false, 1)
        );
        assert!(c.pg_listen.is_none(), "the pg listener is off by default");
    }

    #[test]
    fn pg_config_listener_needs_an_address_and_tls_files() {
        let mut e = env();
        e.insert(ENV_PG_LISTEN, "127.0.0.1:6432".to_owned());
        assert_eq!(
            load(&e, &bindings_toml("")).err(),
            Some(ConfigError::Missing(ENV_PG_TLS_CERT))
        );
        e.insert(ENV_PG_TLS_CERT, "/etc/pg.crt".to_owned());
        assert_eq!(
            load(&e, &bindings_toml("")).err(),
            Some(ConfigError::Missing(ENV_PG_TLS_KEY))
        );
        e.insert(ENV_PG_TLS_KEY, "/etc/pg.key".to_owned());
        let c = load(&e, &bindings_toml("")).expect("valid");
        let l = c.pg_listen.expect("listener configured");
        assert_eq!(l.addr, "127.0.0.1:6432".parse().unwrap());
        e.insert(ENV_PG_LISTEN, "not an address".to_owned());
        assert_eq!(
            load(&e, &bindings_toml("")).err(),
            Some(ConfigError::Invalid(ENV_PG_LISTEN))
        );
    }

    #[test]
    fn pg_config_rejects_bad_bindings() {
        let err = |extra: &str| load(&env(), &bindings_toml(extra)).err();
        let field = |f| Some(ConfigError::PgBinding { index: 1, field: f });
        // Password fields do not exist.
        assert!(err(&format!("{PG}password = \"x\"\n")).is_some());
        // Duplicate name.
        let dup_name = PG.replace("000000000003", "000000000004");
        assert_eq!(err(&format!("{PG}{dup_name}")), field("name"));
        // Duplicate secret.
        let dup_secret = PG.replace("\"app\"\nsecret", "\"app2\"\nsecret");
        assert_eq!(err(&format!("{PG}{dup_secret}")), field("secret_id"));
        // tls disable only with allow_private_hosts.
        let off = format!("{PG}tls = \"disable\"\n");
        assert_eq!(
            err(&off),
            Some(ConfigError::PgBinding {
                index: 0,
                field: "tls"
            })
        );
        assert!(err(&format!("{off}allow_private_hosts = true\n")).is_none());
    }

    #[test]
    fn auth_types_need_their_fields_and_no_others() {
        let base = format!(
            "org_id = \"{ORG}\"\n[[binding]]\nsecret_id = \"{SECRET}\"\norigin = \"https://api.example.com\"\n"
        );
        let other = "0197c1f0-0000-7000-8000-000000000009";
        let parse = |extra: &str| Bindings::parse(&format!("{base}{extra}"));
        assert!(parse("auth = \"basic\"\nusername = { value = \"bot@acme\" }\n").is_ok());
        let split = format!(
            "auth = \"basic\"\nfield = \"pass\"\nusername = {{ secret_id = \"{other}\", field = \"user\" }}\n"
        );
        let b = parse(&split).unwrap();
        assert_eq!(b.bindings[0].secret_ids().len(), 2);
        assert!(
            b.binds(other.parse().unwrap()),
            "a username secret is bound, never pinned"
        );
        assert_eq!(
            b.relay_for(other.parse().unwrap())
                .unwrap()
                .secret_id
                .to_string(),
            SECRET
        );
        assert!(parse("auth = \"query\"\nparam = \"api_key\"\n").is_ok());
        assert!(
            parse("auth = \"oauth_client\"\nclient_id = { value = \"c\" }\ntoken_url = \"https://auth.example.com/token\"\n")
                .is_ok()
        );
        let field = |extra: &str| match parse(extra) {
            Err(ConfigError::Binding { field, .. }) => field,
            other => panic!("{other:?}"),
        };
        assert_eq!(field("auth = \"basic\"\n"), "username");
        assert_eq!(
            field(&format!(
                "auth = \"basic\"\nusername = {{ value = \"u\", secret_id = \"{other}\" }}\n"
            )),
            "username"
        );
        assert_eq!(
            field("auth = \"basic\"\nusername = { value = \"u\" }\nheader = \"X\"\n"),
            "auth"
        );
        assert_eq!(field("auth = \"query\"\nparam = \"a b\"\n"), "param");
        assert_eq!(
            field(
                "auth = \"oauth_client\"\nclient_id = { value = \"c\" }\ntoken_url = \"http://auth.example.com/token\"\n"
            ),
            "token_url"
        );
        assert_eq!(
            field("header = \"A\"\ntemplate = \"{secret}\"\nparam = \"k\"\n"),
            "auth"
        );
        assert_eq!(field("header = \"A\"\ntemplate = \"x\"\n"), "template");
    }

    #[test]
    fn config_rejects_bad_bindings() {
        let bad_origins = [
            "api.example.com",
            "ftp://api.example.com",
            "https://api.example.com/v1",
            "https://user:pw@api.example.com",
            "https://api.example.com?x=1",
        ];
        for origin in bad_origins {
            let t = bindings_toml("").replace("https://api.example.com", origin);
            assert_eq!(
                load(&env(), &t).err(),
                Some(ConfigError::Binding {
                    index: 0,
                    field: "origin"
                }),
                "{origin}"
            );
        }
        let t = bindings_toml("").replace("{secret}", "no placeholder");
        assert_eq!(
            load(&env(), &t).err(),
            Some(ConfigError::Binding {
                index: 0,
                field: "template"
            })
        );
        let t = bindings_toml("").replace("Authorization", "Bad Header");
        assert_eq!(
            load(&env(), &t).err(),
            Some(ConfigError::Binding {
                index: 0,
                field: "header"
            })
        );
        let t = format!(
            "{}\n[[binding]]\nsecret_id = \"{SECRET}\"\norigin = \"https://b.example.com\"\nheader = \"X-Key\"\ntemplate = \"{{secret}}\"\n",
            bindings_toml("")
        );
        assert_eq!(
            load(&env(), &t).err(),
            Some(ConfigError::Binding {
                index: 1,
                field: "secret_id"
            })
        );
        assert_eq!(
            load(&env(), "not toml [").err(),
            Some(ConfigError::BindingsUnreadable)
        );
        assert_eq!(
            load(&env(), &bindings_toml("unknown = 1")).err(),
            Some(ConfigError::BindingsUnreadable)
        );
    }

    const MCP_SECRET: &str = "0197c1f0-0000-7000-8000-0000000000aa";

    fn mcp_toml(body: &str) -> String {
        format!(
            "org_id = \"{ORG}\"\n[[mcp_upstream]]\nname = \"github\"\nurl = \"https://api.githubcopilot.com/mcp/\"\nsecret_id = \"{MCP_SECRET}\"\nheader = \"Authorization\"\ntemplate = \"Bearer {{secret}}\"\n{body}"
        )
    }

    fn mcp_err(toml: &str) -> Option<ConfigError> {
        Bindings::parse(toml).err()
    }

    fn mcp_bad(field: &'static str) -> Option<ConfigError> {
        Some(ConfigError::McpUpstream { index: 0, field })
    }

    #[test]
    fn mcp_upstream_parses_with_defaults_and_rules() {
        let b = Bindings::parse(&mcp_toml(
            "default = \"deny\"\n[mcp_upstream.tools]\nlist_issues = \"allow\"\ncreate_issue = \"hold\"\ndelete_repository = \"deny\"\n",
        ))
        .expect("valid");
        let m = &b.mcp_upstreams[0];
        assert_eq!(m.default, ToolDecision::Deny);
        assert_eq!(m.tools["create_issue"], ToolDecision::Hold);
        assert!(!m.allow_private_hosts);
        assert_eq!(m.version, 1);
        let d = Bindings::parse(&mcp_toml("")).unwrap();
        assert_eq!(d.mcp_upstreams[0].default, ToolDecision::Hide);
        assert!(d.mcp_upstreams[0].tools.is_empty());
    }

    #[test]
    fn mcp_upstream_rejects_bad_fields() {
        for name in ["", "Github", "git_hub", "a b", &"x".repeat(33), "g\u{e9}"] {
            let t = mcp_toml("").replace("name = \"github\"", &format!("name = \"{name}\""));
            assert_eq!(mcp_err(&t), mcp_bad("name"), "{name:?}");
        }
        for url in [
            "http://api.example.com/mcp",
            "ftp://api.example.com/mcp",
            "https://user:pw@api.example.com/mcp",
            "https://api.example.com/mcp?x=1",
            "https://api.example.com/mcp#f",
            "api.example.com/mcp",
        ] {
            let t = mcp_toml("").replace("https://api.githubcopilot.com/mcp/", url);
            assert_eq!(mcp_err(&t), mcp_bad("url"), "{url}");
        }
        let t = mcp_toml("allow_private_hosts = true").replace(
            "https://api.githubcopilot.com/mcp/",
            "http://127.0.0.1:9000/mcp",
        );
        assert!(Bindings::parse(&t).is_ok());
        let t = mcp_toml("").replace("Authorization", "Bad Header");
        assert_eq!(mcp_err(&t), mcp_bad("header"));
        for tpl in ["no placeholder", "{secret}{secret}", "Bearer {secret}\\n"] {
            let t = mcp_toml("").replace("Bearer {secret}", tpl);
            assert_eq!(mcp_err(&t), mcp_bad("template"), "{tpl}");
        }
        let t = mcp_toml("[mcp_upstream.tools]\n\"bad name\" = \"allow\"\n");
        assert_eq!(mcp_err(&t), mcp_bad("tools"));
        assert_eq!(mcp_err(&mcp_toml("version = 0")), mcp_bad("version"));
        for bad in [
            "default = \"permit\"",
            "default = \"Allow\"",
            "[mcp_upstream.tools]\nx = \"maybe\"",
            "extra = 1",
        ] {
            assert_eq!(
                mcp_err(&mcp_toml(bad)),
                Some(ConfigError::BindingsUnreadable),
                "{bad}"
            );
        }
    }

    #[test]
    fn mcp_upstream_names_and_secrets_are_unique() {
        let one = mcp_toml("");
        let dup_name = format!(
            "{one}\n[[mcp_upstream]]\nname = \"github\"\nurl = \"https://b.example.com/mcp\"\nsecret_id = \"{SECRET}\"\nheader = \"X-Key\"\ntemplate = \"{{secret}}\"\n"
        );
        assert_eq!(
            mcp_err(&dup_name),
            Some(ConfigError::McpUpstream {
                index: 1,
                field: "name"
            })
        );
        let dup_secret = format!(
            "{one}\n[[mcp_upstream]]\nname = \"other\"\nurl = \"https://b.example.com/mcp\"\nsecret_id = \"{MCP_SECRET}\"\nheader = \"X-Key\"\ntemplate = \"{{secret}}\"\n"
        );
        assert_eq!(
            mcp_err(&dup_secret),
            Some(ConfigError::McpUpstream {
                index: 1,
                field: "secret_id"
            })
        );
    }

    fn org_doc(upstreams: serde_json::Value) -> Result<Bindings, ConfigError> {
        let body = serde_json::json!({"org_id": ORG, "mcp_upstream": upstreams});
        Bindings::from_control_plane(&serde_json::to_vec(&body).unwrap())
    }

    const SERVER: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000f1);

    fn mcp_secret() -> Uuid {
        MCP_SECRET.parse().unwrap()
    }

    #[test]
    fn mcp_server_from_the_org_document_parses_with_and_without_a_credential() {
        let b = org_doc(serde_json::json!([
            {
                "name": "github", "server_id": SERVER, "url": "https://api.githubcopilot.com/mcp/",
                "require_secret_grant": true, "secret_id": MCP_SECRET, "version": 2,
                "header": "Authorization", "template": "Bearer {secret}"
            },
            {
                "name": "docs", "server_id": Uuid::from_u128(2), "url": "https://docs.example.com/mcp",
                "require_secret_grant": false
            }
        ]))
        .expect("valid");
        let gh = &b.mcp_upstreams[0];
        assert_eq!(gh.server_id, Some(SERVER));
        assert!(gh.require_secret_grant);
        let c = gh.credential().expect("credential");
        assert_eq!(
            (c.secret_id, c.version, c.header, c.template),
            (mcp_secret(), 2, "Authorization", "Bearer {secret}")
        );
        assert_eq!(gh.gate(), McpGate::Grant(mcp_secret()));
        assert!(b.binds(mcp_secret()));

        // `auth: none`: no credential, the rules gate it.
        let docs = &b.mcp_upstreams[1];
        assert!(docs.credential().is_none());
        assert!(!docs.require_secret_grant);
        assert_eq!(docs.gate(), McpGate::Rules);
        assert!(docs.tools.is_empty());

        // `require_secret_grant` defaults to false; with a credential, the rules still gate it.
        let b = org_doc(serde_json::json!([{
            "name": "github", "server_id": SERVER, "url": "https://api.githubcopilot.com/mcp/",
            "secret_id": MCP_SECRET, "header": "Authorization", "template": "Bearer {secret}"
        }]))
        .unwrap();
        assert_eq!(b.mcp_upstreams[0].gate(), McpGate::Rules);
        assert_eq!(b.mcp_upstreams[0].version, 1);
    }

    #[test]
    fn mcp_server_needs_all_of_the_credential_or_none() {
        let full = serde_json::json!({
            "name": "github", "server_id": SERVER, "url": "https://api.githubcopilot.com/mcp/",
            "require_secret_grant": false, "secret_id": MCP_SECRET,
            "header": "Authorization", "template": "Bearer {secret}"
        });
        for (drop, field) in [
            (vec!["secret_id"], "secret_id"),
            (vec!["secret_id", "header"], "secret_id"),
            (vec!["secret_id", "template"], "secret_id"),
            (vec!["header"], "header"),
            (vec!["header", "template"], "header"),
            (vec!["template"], "template"),
        ] {
            let mut u = full.clone();
            for k in &drop {
                u.as_object_mut().unwrap().remove(*k);
            }
            assert_eq!(
                org_doc(serde_json::json!([u])).err(),
                mcp_bad(field),
                "{drop:?}"
            );
        }
        // A credential's header and template are still checked.
        let mut u = full.clone();
        u["template"] = "no placeholder".into();
        assert_eq!(org_doc(serde_json::json!([u])).err(), mcp_bad("template"));
        // An org's server is decided by its rules, never by a static table.
        let mut u = full.clone();
        u["tools"] = serde_json::json!({"list": "allow"});
        assert_eq!(org_doc(serde_json::json!([u])).err(), mcp_bad("tools"));
        // Unknown fields are refused.
        let mut u = full.clone();
        u["extra"] = 1.into();
        assert_eq!(
            org_doc(serde_json::json!([u])).err(),
            Some(ConfigError::BindingsUnreadable)
        );
        // A server that asks for a grant but has no secret lets nobody in.
        let b = org_doc(serde_json::json!([{
            "name": "docs", "server_id": SERVER, "url": "https://docs.example.com/mcp",
            "require_secret_grant": true
        }]))
        .unwrap();
        assert_eq!(b.mcp_upstreams[0].gate(), McpGate::Closed);
    }

    #[test]
    fn mcp_upstream_in_a_config_file_still_needs_its_credential() {
        let none = format!(
            "org_id = \"{ORG}\"\n[[mcp_upstream]]\nname = \"docs\"\nurl = \"https://docs.example.com/mcp\"\n"
        );
        assert_eq!(mcp_err(&none), mcp_bad("secret_id"));
        let t = mcp_toml("").replace("header = \"Authorization\"\n", "");
        assert_eq!(mcp_err(&t), mcp_bad("header"));
        let t = mcp_toml("").replace("template = \"Bearer {secret}\"\n", "");
        assert_eq!(mcp_err(&t), mcp_bad("template"));
        let b = Bindings::parse(&mcp_toml("")).unwrap();
        assert_eq!(b.mcp_upstreams[0].server_id, None);
        assert_eq!(b.mcp_upstreams[0].gate(), McpGate::Grant(mcp_secret()));
    }

    #[test]
    fn mcp_upstream_error_never_shows_a_value() {
        let t = mcp_toml("").replace("Bearer {secret}", "tok-12345-no-placeholder");
        let e = mcp_err(&t).unwrap().to_string();
        assert_eq!(e, "mcp upstream #0 has an invalid `template`");
        assert!(!e.contains("tok-12345"));
    }
}
