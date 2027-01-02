//! Configuration from environment variables only (design decision 14).
//!
//! Errors name the variable, never its value. `Config` deliberately has no `Debug`
//! because it carries database URLs that contain passwords.

use std::fmt;
use std::net::SocketAddr;

use secrecy::{ExposeSecret, SecretString};

use crate::app::AgentOAuth;
use crate::auth::abuse::{
    AbuseLimits, DEFAULT_JTI_ENTRIES, DEFAULT_PER_POLICY, DEFAULT_PER_SOURCE,
};
use crate::auth::human::HumanAuthConfig;
use crate::auth::issuers::IssuerAccess;
use crate::issuer_admin::IssuerAdminConfig;
use crate::notify::mailer::{MailConfig, QueueConfig, SmtpConfig};
use crate::seal_keys::CoreConfig;

mod env;
mod parts;

pub use env::*;
pub use parts::*;

/// Shortest accepted gateway service token, in bytes (a 256-bit random token in hex or base64
/// is longer). Shorter values are rejected rather than accepted as a guessable credential.
pub const MIN_SERVICE_TOKEN_BYTES: usize = 32;

const DEFAULT_TRANSIT_KEY: &str = "gateway";
const DEFAULT_CHECKPOINT_KEY: &str = "audit-checkpoint";

const DEFAULT_BIND: &str = "127.0.0.1:8080";

/// Why configuration was rejected. Holds only variable names, never values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    Missing(&'static str),
    Invalid(&'static str),
    /// Dev auth is on but the bind address is not loopback.
    DevAuthNonLoopback(&'static str),
    /// Dev auth is on in a release build without the explicit override.
    DevAuthInRelease,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing(var) => write!(f, "required environment variable {var} is not set"),
            Self::Invalid(var) => write!(f, "environment variable {var} has an invalid value"),
            Self::DevAuthInRelease => write!(
                f,
                "{ENV_DEV_AUTH}=1 is refused in release builds unless {ENV_ALLOW_DEV_AUTH}=1 is also set"
            ),
            Self::DevAuthNonLoopback(var) => write!(
                f,
                "{ENV_DEV_AUTH}=1 is only allowed with a loopback bind address; fix {var} or unset {ENV_DEV_AUTH}"
            ),
        }
    }
}

impl std::error::Error for ConfigError {}

/// A release build refuses dev header auth unless the override flag is set (t1 design decision 7).
fn check_release_dev_auth(dev_auth: bool, release: bool, allowed: bool) -> Result<(), ConfigError> {
    if dev_auth && release && !allowed {
        return Err(ConfigError::DevAuthInRelease);
    }
    Ok(())
}

/// Service configuration. No `Debug`/`Clone`: it holds secret-bearing URLs.
pub struct Config {
    pub database_url: SecretString,
    /// The owner role's URL, for migrations at start. `None` when `LOCKSMITH_MIGRATE_ON_START=0`.
    pub database_owner_url: Option<SecretString>,
    pub bind: SocketAddr,
    /// `LOCKSMITH_DB_ON_DEMAND=1`: background work touches the database only after a request did.
    pub db_on_demand: bool,
    pub otlp_endpoint: Option<String>,
    pub dev_auth: bool,
    /// The KMS that wraps secret-version DEKs (S2). `None` when `OPENBAO_ADDR` is unset; secret
    /// version writes then answer `503`.
    pub kms: Option<KmsConfig>,
    /// AWS KMS instead of OpenBao for DEK wrapping. `None` when `LOCKSMITH_AWS_KMS_KEY_ARN` is
    /// unset; never set together with `kms`. Credentials come from the AWS environment.
    pub aws_kms: Option<AwsKmsConfig>,
    /// The OpenBao transit key that signs audit checkpoints (S5 design decision 4). `None` when
    /// `OPENBAO_AUDIT_CHECKPOINT_TOKEN` is unset: the checkpoint job then does not run.
    pub audit_checkpoint: Option<CheckpointKmsConfig>,
    /// [`ENV_LOCAL_KEK`]: used only when neither [`Self::kms`] nor [`Self::aws_kms`] is set.
    pub local_kek: Option<SecretString>,
    /// [`ENV_LOCAL_CHECKPOINT_KEY`]: used only when [`Self::audit_checkpoint`] is not set.
    pub local_checkpoint: Option<LocalCheckpointConfig>,
    /// The bearer token the gateway presents on `/internal/v1` (S3 design decision 2). `None`
    /// when unset: every internal request is then refused (`401`, fail closed).
    pub gateway_service_token: Option<SecretString>,
    /// Accepted from the gateway too, while its token is being replaced: what follows the first comma of
    /// [`ENV_GATEWAY_SERVICE_TOKEN`].
    pub gateway_service_tokens_also_accepted: Vec<SecretString>,
    /// The gateway's base URL (`LOCKSMITH_GATEWAY_URL`), which seals a saved secret's data key to a share link.
    /// `None` when unset: sharing a saved secret then answers `503`. Needs the gateway service token.
    pub gateway_url: Option<String>,
    /// [`ENV_GATEWAY_INTERNAL_URL`]: where this API calls the gateway, when not at [`Self::gateway_url`].
    pub gateway_internal_url: Option<String>,
    /// [`ENV_AWS_TRUST_PRINCIPAL`], validated.
    pub aws_trust_principal: Option<String>,
    /// [`ENV_AWS_TEMPLATE_URL`], validated.
    pub aws_template_url: Option<String>,
    /// [`ENV_GCP_TRUST_PRINCIPAL`], validated.
    pub gcp_trust_principal: Option<String>,
    /// The agent-token signing seed (S4 design decision 1), validated. `None` when unset: with
    /// dev auth an ephemeral key is generated at startup, otherwise token requests answer `503`.
    pub agent_signing_key: Option<SecretString>,
    /// The OIDC issuer human tokens are verified against (T1). `None` when
    /// `LOCKSMITH_OIDC_ISSUER` is unset: every bearer token is then refused. Public values only.
    pub human_auth: Option<HumanAuthConfig>,
    /// How far workload issuer discovery may reach (D4 decision 3). Default: public https only.
    pub workload_issuers: IssuerAccess,
    /// Replay cache size and rate limits for the workload token exchange (D4 decision 6).
    pub workload_limits: AbuseLimits,
    /// Per-caller rate limits of every route but `/internal/` ([`ENV_RATE_LIMIT_PER_IP`] and the two after it).
    pub rate_limits: ls_service::rate_limit::RateLimits,
    /// See [`ENV_CLIENT_IP_HEADER`].
    pub client_ip_header: Option<axum::http::HeaderName>,
    /// The `Strict-Transport-Security` value ([`ENV_HSTS`]); `None` for an http console.
    pub hsts: Option<axum::http::HeaderValue>,
    /// The canonical hub MCP resource URL (M1 2.1). `None` when unset. Public value only.
    pub mcp_resource_url: Option<String>,
    /// The issuer admin client for the consent revoke (M1 4.2). `None` when
    /// `LOCKSMITH_ISSUER_ADMIN_URL` is unset: the issuer step is then skipped.
    pub issuer_admin: Option<IssuerAdminConfig>,
    /// The core, which makes environment seal keys (t7). `None` when `LOCKSMITH_CORE_URL` is
    /// unset: an environment without a seal key then answers `503`.
    pub core: Option<CoreConfig>,
    /// The agent sign-in for MCP clients (c1). `None` when `LOCKSMITH_CONSOLE_URL` is unset.
    /// Public values only.
    pub agent_oauth: Option<AgentOAuth>,
    /// The mail transport for notification email (N1): SMTP, else the queue. `None`: no email
    /// channel.
    pub mail: Option<MailConfig>,
    /// Cookie sign-in for the console. `None` when `LOCKSMITH_OIDC_CLIENT_ID` is unset.
    pub console_sessions: Option<ConsoleSessionsConfig>,
    /// [`ENV_CONSOLE_OIDC_CLIENT_ID`]. A public value.
    pub console_client: Option<String>,
    /// The shared Redis store ([`ENV_REDIS_URL`]). `None`: process memory.
    pub redis: Option<RedisConfig>,
    /// The web console's origins allowed by CORS (`LOCKSMITH_WEB_ORIGINS`). Public values only.
    pub web_origins: Vec<String>,
    /// `single` for a self-hosted install with one workspace ([`crate::install`]).
    pub install: crate::install::Install,
    /// `LOCKSMITH_UPDATE_CHECK` (default on). Used only by a self-hosted install with one workspace.
    pub update_check: bool,
    /// `LOCKSMITH_MCP_REGISTRY` (default on).
    pub mcp_registry: bool,
    /// The terms of service users accept ([`ENV_TERMS_VERSION`], [`ENV_TERMS_URL`]). `None`: nothing is asked.
    pub terms: Option<crate::terms::Terms>,
    /// [`ENV_MAX_OWNED_WORKSPACES`], at least 1.
    pub max_owned_workspaces: Option<u32>,
    /// [`ENV_PURGE_DELETED_AFTER_DAYS`]. `None`: nothing is purged.
    pub purge_deleted_after_days: Option<u32>,
}

/// OpenBao transit settings for wrapping DEKs. No `Debug`/`Clone`: it holds the control
/// plane's token (encrypt-only by policy, S2 design decision 4).
pub struct KmsConfig {
    pub addr: String,
    pub token: SecretString,
    pub key: String,
    pub key_version: u32,
}

/// AWS KMS settings for wrapping DEKs. Holds no secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AwsKmsConfig {
    pub region: String,
    pub key_arn: String,
    pub key: String,
    pub key_version: u32,
}

/// OpenBao transit settings for signing audit checkpoints. No `Debug`/`Clone`: it holds the
/// control plane's sign-only token (a policy allowing `transit/sign/audit-checkpoint` only).
pub struct CheckpointKmsConfig {
    pub addr: String,
    pub token: SecretString,
    pub key: String,
    /// [`ENV_AUDIT_CHECKPOINT_ML_DSA_SEED`]: when set, checkpoints are hybrid Ed25519 + ML-DSA-65.
    pub ml_dsa_seed: Option<SecretString>,
}

/// A local Ed25519 key for audit checkpoints (self-hosted). No `Debug`/`Clone`: it holds the seed.
pub struct LocalCheckpointConfig {
    pub seed: SecretString,
    /// [`ENV_AUDIT_CHECKPOINT_ML_DSA_SEED`]: when set, checkpoints are hybrid Ed25519 + ML-DSA-65.
    pub ml_dsa_seed: Option<SecretString>,
}

impl Config {
    /// Load from the process environment.
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    /// Load through an arbitrary lookup (used by tests to avoid touching the environment).
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let required = |var: &'static str| -> Result<SecretString, ConfigError> {
            match get(var) {
                Some(v) if !v.trim().is_empty() => Ok(SecretString::from(v)),
                _ => Err(ConfigError::Missing(var)),
            }
        };
        let database_url = required(ENV_DATABASE_URL)?;
        let migrate_on_start = match get(ENV_MIGRATE_ON_START).as_deref().map(str::trim) {
            None | Some("") | Some("1") => true,
            Some("0") => false,
            Some(_) => return Err(ConfigError::Invalid(ENV_MIGRATE_ON_START)),
        };
        let database_owner_url = if migrate_on_start {
            Some(required(ENV_DATABASE_OWNER_URL)?)
        } else {
            None
        };

        let db_on_demand = match get(ENV_DB_ON_DEMAND).as_deref().map(str::trim) {
            None | Some("") | Some("0") => false,
            Some("1") => true,
            Some(_) => return Err(ConfigError::Invalid(ENV_DB_ON_DEMAND)),
        };
        let bind = get(ENV_BIND).unwrap_or_else(|| DEFAULT_BIND.to_owned());
        let bind: SocketAddr = bind.parse().map_err(|_| ConfigError::Invalid(ENV_BIND))?;

        let otlp_endpoint = get(ENV_OTLP_ENDPOINT).filter(|v| !v.trim().is_empty());

        let dev_auth = match get(ENV_DEV_AUTH).as_deref() {
            None | Some("") | Some("0") => false,
            Some("1") => true,
            Some(_) => return Err(ConfigError::Invalid(ENV_DEV_AUTH)),
        };

        if dev_auth && !bind.ip().is_loopback() {
            return Err(ConfigError::DevAuthNonLoopback(ENV_BIND));
        }
        check_release_dev_auth(
            dev_auth,
            !cfg!(debug_assertions),
            get(ENV_ALLOW_DEV_AUTH).as_deref() == Some("1"),
        )?;

        let openbao_addr = get(ENV_OPENBAO_ADDR).filter(|v| !v.trim().is_empty());
        let audit_checkpoint = match get(ENV_AUDIT_CHECKPOINT_TOKEN).filter(|v| !v.is_empty()) {
            None => None,
            Some(token) => Some(CheckpointKmsConfig {
                addr: openbao_addr
                    .clone()
                    .ok_or(ConfigError::Missing(ENV_OPENBAO_ADDR))?,
                token: SecretString::from(token),
                key: get(ENV_AUDIT_CHECKPOINT_KEY)
                    .filter(|v| !v.trim().is_empty())
                    .unwrap_or_else(|| DEFAULT_CHECKPOINT_KEY.to_owned()),
                ml_dsa_seed: get(ENV_AUDIT_CHECKPOINT_ML_DSA_SEED)
                    .filter(|v| !v.trim().is_empty())
                    .map(SecretString::from),
            }),
        };

        let local_checkpoint = match get(ENV_LOCAL_CHECKPOINT_KEY).filter(|v| !v.trim().is_empty())
        {
            Some(seed) if audit_checkpoint.is_none() => Some(LocalCheckpointConfig {
                seed: SecretString::from(seed),
                ml_dsa_seed: get(ENV_AUDIT_CHECKPOINT_ML_DSA_SEED)
                    .filter(|v| !v.trim().is_empty())
                    .map(SecretString::from),
            }),
            _ => None,
        };

        let kms = match openbao_addr {
            None => None,
            Some(addr) => {
                let token = required(ENV_OPENBAO_TOKEN)?;
                let key = get(ENV_OPENBAO_KEY)
                    .filter(|v| !v.trim().is_empty())
                    .unwrap_or_else(|| DEFAULT_TRANSIT_KEY.to_owned());
                let key_version = match get(ENV_OPENBAO_KEY_VERSION) {
                    None => 1,
                    Some(v) => v
                        .parse::<u32>()
                        .ok()
                        .filter(|&v| v >= 1)
                        .ok_or(ConfigError::Invalid(ENV_OPENBAO_KEY_VERSION))?,
                };
                Some(KmsConfig {
                    addr,
                    token,
                    key,
                    key_version,
                })
            }
        };

        let aws_kms = match get(ENV_AWS_KMS_KEY_ARN).filter(|v| !v.trim().is_empty()) {
            None => None,
            Some(_) if kms.is_some() => return Err(ConfigError::Invalid(ENV_AWS_KMS_KEY_ARN)),
            Some(key_arn) => Some(AwsKmsConfig {
                region: get(ENV_AWS_REGION)
                    .filter(|v| !v.trim().is_empty())
                    .ok_or(ConfigError::Missing(ENV_AWS_REGION))?,
                key_arn,
                key: get(ENV_AWS_KMS_KEY_NAME)
                    .filter(|v| !v.trim().is_empty())
                    .unwrap_or_else(|| DEFAULT_AWS_KMS_KEY_NAME.to_owned()),
                key_version: match get(ENV_AWS_KMS_KEY_VERSION) {
                    None => 1,
                    Some(v) => v
                        .parse::<u32>()
                        .ok()
                        .filter(|&v| v >= 1)
                        .ok_or(ConfigError::Invalid(ENV_AWS_KMS_KEY_VERSION))?,
                },
            }),
        };

        let (gateway_service_token, gateway_service_tokens_also_accepted) =
            match get(ENV_GATEWAY_SERVICE_TOKEN).filter(|v| !v.is_empty()) {
                None => (None, Vec::new()),
                Some(v) => {
                    let tokens =
                        ls_service::auth::ServiceTokens::parse(&v, MIN_SERVICE_TOKEN_BYTES)
                            .ok_or(ConfigError::Invalid(ENV_GATEWAY_SERVICE_TOKEN))?;
                    (Some(tokens.presented), tokens.also_accepted)
                }
            };

        let agent_signing_key = match get(ENV_AGENT_SIGNING_KEY) {
            None => None,
            Some(v) if v.is_empty() => None,
            Some(v) => {
                let v = SecretString::from(v);
                crate::agent_token::AgentTokenSigner::from_base64_seed(v.expose_secret())
                    .map_err(|_| ConfigError::Invalid(ENV_AGENT_SIGNING_KEY))?;
                Some(v)
            }
        };

        let human_auth = human_auth_from(&get)?;
        let mcp_resource_url = match get(ENV_MCP_RESOURCE_URL)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
        {
            None => None,
            // The issuer settings verify the token, so the resource URL is useless without them.
            Some(_) if human_auth.is_none() => return Err(ConfigError::Missing(ENV_OIDC_ISSUER)),
            Some(v) if !is_http_url(&v) => return Err(ConfigError::Invalid(ENV_MCP_RESOURCE_URL)),
            Some(v) => Some(v),
        };

        let issuer_admin = issuer_admin_from(&get, human_auth.is_some())?;
        let core = core_from(&get)?;
        let terms = terms_from(&get)?;
        let gateway_url = match get(ENV_GATEWAY_URL).map(|v| v.trim().to_owned()) {
            None => None,
            Some(v) if v.is_empty() => None,
            Some(v) if !is_http_url(&v) => return Err(ConfigError::Invalid(ENV_GATEWAY_URL)),
            Some(_) if gateway_service_token.is_none() => {
                return Err(ConfigError::Missing(ENV_GATEWAY_SERVICE_TOKEN));
            }
            Some(v) => Some(v),
        };
        let aws_trust_principal = match get(ENV_AWS_TRUST_PRINCIPAL).map(|v| v.trim().to_owned()) {
            None => None,
            Some(v) if v.is_empty() => None,
            Some(v) if crate::api::aws_role::valid_principal(&v) => Some(v),
            Some(_) => return Err(ConfigError::Invalid(ENV_AWS_TRUST_PRINCIPAL)),
        };
        let gcp_trust_principal = match get(ENV_GCP_TRUST_PRINCIPAL).map(|v| v.trim().to_owned()) {
            None => None,
            Some(v) if v.is_empty() => None,
            Some(v) if crate::api::gcp_service_account::valid_principal(&v) => Some(v),
            Some(_) => return Err(ConfigError::Invalid(ENV_GCP_TRUST_PRINCIPAL)),
        };
        let aws_template_url = match get(ENV_AWS_TEMPLATE_URL).map(|v| v.trim().to_owned()) {
            None => None,
            Some(v) if v.is_empty() => None,
            Some(v) if v.starts_with("https://") && is_http_url(&v) => Some(v),
            Some(_) => return Err(ConfigError::Invalid(ENV_AWS_TEMPLATE_URL)),
        };
        let gateway_internal_url = match get(ENV_GATEWAY_INTERNAL_URL).map(|v| v.trim().to_owned())
        {
            None => None,
            Some(v) if v.is_empty() => None,
            Some(v) if !is_http_url(&v) => {
                return Err(ConfigError::Invalid(ENV_GATEWAY_INTERNAL_URL));
            }
            Some(_) if gateway_service_token.is_none() => {
                return Err(ConfigError::Missing(ENV_GATEWAY_SERVICE_TOKEN));
            }
            Some(v) => Some(v),
        };
        let agent_oauth = agent_oauth_from(&get)?;
        let mail = mail_from(&get)?;
        let redis = redis_from(&get)?;
        let console_sessions = console_sessions_from(
            &get,
            human_auth.is_some(),
            agent_oauth.is_some(),
            redis.is_some(),
        )?;

        let workload_issuers = IssuerAccess {
            allow_private_hosts: match get(ENV_WORKLOAD_ALLOW_PRIVATE_ISSUERS).as_deref() {
                None | Some("") | Some("0") => false,
                Some("1") => true,
                Some(_) => return Err(ConfigError::Invalid(ENV_WORKLOAD_ALLOW_PRIVATE_ISSUERS)),
            },
        };

        let number = |var: &'static str| -> Result<Option<u64>, ConfigError> {
            match get(var).as_deref().map(str::trim) {
                None | Some("") => Ok(None),
                Some(v) => v.parse().map(Some).map_err(|_| ConfigError::Invalid(var)),
            }
        };
        let rate = |var: &'static str, default: u32| -> Result<u32, ConfigError> {
            match number(var)? {
                None => Ok(default),
                Some(v) => u32::try_from(v).map_err(|_| ConfigError::Invalid(var)),
            }
        };
        let workload_limits = AbuseLimits {
            per_policy: rate(ENV_WORKLOAD_RATE_PER_POLICY, DEFAULT_PER_POLICY)?,
            per_source: rate(ENV_WORKLOAD_RATE_PER_SOURCE, DEFAULT_PER_SOURCE)?,
            jti_entries: match number(ENV_WORKLOAD_JTI_ENTRIES)? {
                None => DEFAULT_JTI_ENTRIES,
                Some(0) => return Err(ConfigError::Invalid(ENV_WORKLOAD_JTI_ENTRIES)),
                Some(v) => v,
            },
        };

        let rate_limits = ls_service::rate_limit::RateLimits::from_lookup(
            &get,
            [
                ENV_RATE_LIMIT_PER_IP,
                ENV_RATE_LIMIT_PER_TOKEN,
                ENV_RATE_LIMIT_SIGN_IN,
            ],
        )
        .map_err(ConfigError::Invalid)?;
        let client_ip_header = get(ENV_CLIENT_IP_HEADER)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .map(|v| {
                v.parse::<axum::http::HeaderName>()
                    .map_err(|_| ConfigError::Invalid(ENV_CLIENT_IP_HEADER))
            })
            .transpose()?;
        let hsts = hsts_from(&get)?;

        // Exact origins only: a path, a wildcard or another scheme is a configuration error, never
        // a silently wider rule.
        let web_origins = get(ENV_WEB_ORIGINS)
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|o| !o.is_empty())
            .map(|o| {
                if is_origin(o) {
                    Ok(o.to_owned())
                } else {
                    Err(ConfigError::Invalid(ENV_WEB_ORIGINS))
                }
            })
            .collect::<Result<Vec<_>, _>>()?;

        // The local key store is the fallback: OpenBao or AWS KMS, when set, always wins.
        let local_kek = if kms.is_none() && aws_kms.is_none() {
            get(ENV_LOCAL_KEK)
                .filter(|v| !v.trim().is_empty())
                .map(SecretString::from)
        } else {
            None
        };

        let install = crate::install::Install::from_lookup(&get)?;
        let update_check = match get(ENV_UPDATE_CHECK).as_deref().map(str::trim) {
            None | Some("") | Some("1") => true,
            Some("0") => false,
            Some(_) => return Err(ConfigError::Invalid(ENV_UPDATE_CHECK)),
        };
        let mcp_registry = match get(ENV_MCP_REGISTRY).as_deref().map(str::trim) {
            None | Some("") | Some("1") => true,
            Some("0") => false,
            Some(_) => return Err(ConfigError::Invalid(ENV_MCP_REGISTRY)),
        };
        let max_owned_workspaces = match get(ENV_MAX_OWNED_WORKSPACES).as_deref().map(str::trim) {
            None | Some("") => None,
            Some(v) => match v.parse::<u32>() {
                Ok(n) if n >= 1 => Some(n),
                _ => return Err(ConfigError::Invalid(ENV_MAX_OWNED_WORKSPACES)),
            },
        };
        let purge_deleted_after_days =
            match get(ENV_PURGE_DELETED_AFTER_DAYS).as_deref().map(str::trim) {
                None | Some("") => None,
                Some(v) => match v.parse::<u32>() {
                    Ok(n) if n >= crate::purge::MIN_DAYS => Some(n),
                    _ => return Err(ConfigError::Invalid(ENV_PURGE_DELETED_AFTER_DAYS)),
                },
            };

        Ok(Self {
            install,
            update_check,
            mcp_registry,
            terms,
            max_owned_workspaces,
            purge_deleted_after_days,
            database_url,
            database_owner_url,
            bind,
            db_on_demand,
            otlp_endpoint,
            dev_auth,
            local_kek,
            kms,
            aws_kms,
            audit_checkpoint,
            local_checkpoint,
            gateway_service_token,
            gateway_service_tokens_also_accepted,
            gateway_url,
            gateway_internal_url,
            aws_trust_principal,
            aws_template_url,
            gcp_trust_principal,
            agent_signing_key,
            human_auth,
            workload_issuers,
            workload_limits,
            rate_limits,
            client_ip_header,
            hsts,
            mcp_resource_url,
            issuer_admin,
            core,
            agent_oauth,
            mail,
            console_sessions,
            console_client: get(ENV_CONSOLE_OIDC_CLIENT_ID)
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty()),
            redis,
            web_origins,
        })
    }
}

#[cfg(test)]
mod tests;
