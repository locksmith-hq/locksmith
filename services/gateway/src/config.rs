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

mod bindings;
mod env;

pub use bindings::*;
pub use env::*;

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
mod tests;
