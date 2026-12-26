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

pub const ENV_DATABASE_URL: &str = "DATABASE_URL";
pub const ENV_DATABASE_OWNER_URL: &str = "DATABASE_OWNER_URL";
/// `1` (the default) applies pending schema migrations at start, through `DATABASE_OWNER_URL`.
/// `0` does no migration work at start and needs no owner URL: a deployment then applies them
/// once with `locksmith-migrate` before it starts the new version (the cloud console does this,
/// so a database waking from a pause is never migrated).
pub const ENV_MIGRATE_ON_START: &str = "LOCKSMITH_MIGRATE_ON_START";
pub const ENV_BIND: &str = "LOCKSMITH_BIND";
/// `1` for a database that pauses when idle (a serverless database such as Aurora Serverless v2): nothing but a
/// request reaches it. The readiness probe, the notification pass and automatic syncs then run only in the minutes
/// after a request used the database, and an unauthenticated request never looks anything up. Default `0`.
pub const ENV_DB_ON_DEMAND: &str = "LOCKSMITH_DB_ON_DEMAND";
pub const ENV_OTLP_ENDPOINT: &str = "OTEL_EXPORTER_OTLP_ENDPOINT";
/// `0` turns off the update check of a self-hosted install ([`crate::update_check`]): once a day the server reads the
/// list of Locksmith releases from GitHub and tells owners and admins in the console when a newer one is out. It sends
/// nothing about the install. Default `1`; the hosted service never checks.
pub const ENV_UPDATE_CHECK: &str = "LOCKSMITH_UPDATE_CHECK";
/// `0` turns off the MCP Registry mirror ([`crate::mcp_registry`]): once a day the API reads the official MCP
/// Registry's public list of servers for Smith MCP's directory. It sends nothing about the install. Default `1`.
pub const ENV_MCP_REGISTRY: &str = "LOCKSMITH_MCP_REGISTRY";
/// The most workspaces one user may create and still own, the first one included (`POST /v1/orgs` refuses one more). Unset: no
/// limit.
pub const ENV_MAX_OWNED_WORKSPACES: &str = "LOCKSMITH_MAX_OWNED_WORKSPACES";
/// Remove deleted data for good this many days after it was deleted ([`crate::purge`]), at least
/// [`crate::purge::MIN_DAYS`]. Unset: it is kept.
pub const ENV_PURGE_DELETED_AFTER_DAYS: &str = "LOCKSMITH_PURGE_DELETED_AFTER_DAYS";
pub const ENV_DEV_AUTH: &str = "LOCKSMITH_DEV_AUTH";
/// Explicit override that lets a release build start with `LOCKSMITH_DEV_AUTH=1`.
pub const ENV_ALLOW_DEV_AUTH: &str = "LOCKSMITH_ALLOW_DEV_AUTH";
pub const ENV_OPENBAO_ADDR: &str = "OPENBAO_ADDR";
pub const ENV_OPENBAO_TOKEN: &str = "OPENBAO_CONTROL_PLANE_TOKEN";
pub const ENV_OPENBAO_KEY: &str = "OPENBAO_TRANSIT_KEY";
pub const ENV_OPENBAO_KEY_VERSION: &str = "OPENBAO_TRANSIT_KEY_VERSION";
/// The AWS KMS key (ARN) that wraps secret-version DEKs instead of OpenBao (cloud deployments).
pub const ENV_AWS_KMS_KEY_ARN: &str = "LOCKSMITH_AWS_KMS_KEY_ARN";
/// Name and version recorded in each AWS KMS wrap (default `aws`, version 1).
pub const ENV_AWS_KMS_KEY_NAME: &str = "LOCKSMITH_AWS_KMS_KEY_NAME";
pub const ENV_AWS_KMS_KEY_VERSION: &str = "LOCKSMITH_AWS_KMS_KEY_VERSION";
/// The region of the AWS KMS key; Lambda sets it.
pub const ENV_AWS_REGION: &str = "AWS_REGION";
pub const DEFAULT_AWS_KMS_KEY_NAME: &str = "aws";
/// S5: the OpenBao token that may only sign with the audit checkpoint key.
pub const ENV_AUDIT_CHECKPOINT_TOKEN: &str = "OPENBAO_AUDIT_CHECKPOINT_TOKEN";
/// S5: the transit key audit checkpoints are signed with (default `audit-checkpoint`).
pub const ENV_AUDIT_CHECKPOINT_KEY: &str = "OPENBAO_AUDIT_CHECKPOINT_KEY";
/// Post-quantum: the ML-DSA-65 seed (32 bytes, base64) that signs each audit checkpoint together
/// with the transit Ed25519 key (`ls_audit::hybrid`). Unset: checkpoints are Ed25519 only.
pub const ENV_AUDIT_CHECKPOINT_ML_DSA_SEED: &str = "LOCKSMITH_AUDIT_CHECKPOINT_ML_DSA_SEED";
pub const ENV_GATEWAY_SERVICE_TOKEN: &str = "LOCKSMITH_GATEWAY_SERVICE_TOKEN";
/// S4: the Ed25519 seed (32 bytes, base64) that signs agent tokens.
pub const ENV_AGENT_SIGNING_KEY: &str = "LOCKSMITH_AGENT_SIGNING_KEY";
/// Self-hosted key store (decision SH-1): a local 32-byte key-encryption key (standard base64) that wraps secret-version
/// DEKs when neither OpenBao nor AWS KMS is set. Secret value: never logged.
pub const ENV_LOCAL_KEK: &str = "LOCKSMITH_LOCAL_KEK";
/// Self-hosted key store: the Ed25519 seed (32 bytes, standard base64) that signs audit checkpoints when OpenBao transit
/// does not. With [`ENV_AUDIT_CHECKPOINT_ML_DSA_SEED`] they are hybrid, as with OpenBao. Secret value: never logged.
pub const ENV_LOCAL_CHECKPOINT_KEY: &str = "LOCKSMITH_LOCAL_CHECKPOINT_KEY";

/// T1: the OIDC issuer (`iss`) human access tokens must carry.
pub const ENV_OIDC_ISSUER: &str = "LOCKSMITH_OIDC_ISSUER";
/// T1: the audience (`aud`) human access tokens must include.
pub const ENV_OIDC_AUDIENCE: &str = "LOCKSMITH_OIDC_AUDIENCE";
/// T1: where the issuer publishes its JWKS (an `http` or `https` URL).
pub const ENV_OIDC_JWKS_URL: &str = "LOCKSMITH_OIDC_JWKS_URL";
/// The console's OAuth client at the issuer, for cookie sign-in (design console-sessions-bff-redis).
/// Set: this API signs the console in itself and keeps its tokens in a session
/// (`/v1/auth/login`); it then needs the issuer settings, [`ENV_CONSOLE_URL`] and the two URLs
/// below. Unset: the console signs in with bearer tokens only.
pub const ENV_OIDC_CLIENT_ID: &str = "LOCKSMITH_OIDC_CLIENT_ID";
/// The console's OAuth client where the browser signs in by itself (a self-hosted install, which also gives it to the
/// console). What only the console may do is refused to tokens of every other client.
pub const ENV_CONSOLE_OIDC_CLIENT_ID: &str = "LOCKSMITH_CONSOLE_OIDC_CLIENT_ID";
/// The secret of [`ENV_OIDC_CLIENT_ID`], for a confidential client (Cognito). Unset: a public client. Secret
/// value: never logged.
pub const ENV_OIDC_CLIENT_SECRET: &str = "LOCKSMITH_OIDC_CLIENT_SECRET";
/// The issuer's authorization endpoint, as the browser reaches it.
pub const ENV_OIDC_AUTHORIZE_URL: &str = "LOCKSMITH_OIDC_AUTHORIZE_URL";
/// The issuer's token endpoint, as this API reaches it.
pub const ENV_OIDC_TOKEN_URL: &str = "LOCKSMITH_OIDC_TOKEN_URL";
/// The issuer's token revocation endpoint (RFC 7009), to end the refresh token on sign-out.
/// Optional.
pub const ENV_OIDC_REVOKE_URL: &str = "LOCKSMITH_OIDC_REVOKE_URL";
/// The `resource` (RFC 8707) cookie sign-in asks for, when the issuer needs one to put the API in
/// the audience (Cognito). Optional.
pub const ENV_OIDC_RESOURCE: &str = "LOCKSMITH_OIDC_RESOURCE";
/// The API's shared Redis-protocol store, for short-lived data every API instance must see (today
/// console sessions, sign-in state and 2FA codes): `rediss://[user]:password@host:port` (plain
/// `redis://` only on loopback). Unset: each process keeps them in its own memory. Secret value
/// (it holds the password): never logged.
pub const ENV_REDIS_URL: &str = "LOCKSMITH_REDIS_URL";
/// The key that names and seals every entry in that store (each use derives its own keys from
/// it): standard base64 of at least 32 random bytes, one per environment. Required with
/// [`ENV_REDIS_URL`]. Secret value: never logged.
pub const ENV_REDIS_KEY: &str = "LOCKSMITH_REDIS_KEY";
/// Optional PEM bundle of the CAs to trust for that store, instead of the OS trust store.
pub const ENV_REDIS_CA_PEM: &str = "LOCKSMITH_REDIS_CA_PEM";
/// `true` when that store speaks only the cluster protocol (ElastiCache Serverless, a cluster-mode
/// cluster); unset or `false` for one server (Upstash, Valkey, Redis).
pub const ENV_REDIS_CLUSTER: &str = "LOCKSMITH_REDIS_CLUSTER";
/// Sign in to an ElastiCache store with IAM instead of a password: a serverless cache's name, or
/// `replication-group:<id>`, in `AWS_REGION`. The URL then names the IAM-enabled user and no
/// password (`rediss://<user>@<endpoint>:6379`), and tokens are signed with the process's AWS
/// credentials. Unset: the URL's password, if any.
pub const ENV_REDIS_IAM_CACHE: &str = "LOCKSMITH_REDIS_IAM_CACHE";
/// D4, local development only: `1` lets workload issuers live on loopback or private addresses
/// (and plain http), for a stub issuer. Cloud metadata addresses stay refused.
pub const ENV_WORKLOAD_ALLOW_PRIVATE_ISSUERS: &str = "LOCKSMITH_WORKLOAD_ALLOW_PRIVATE_ISSUERS";
/// D4: workload token exchanges allowed per policy per minute (default 60, `0` disables).
pub const ENV_WORKLOAD_RATE_PER_POLICY: &str = "LOCKSMITH_WORKLOAD_RATE_PER_POLICY";
/// D4: workload token exchanges allowed per source address per minute (default 30, `0` disables).
pub const ENV_WORKLOAD_RATE_PER_SOURCE: &str = "LOCKSMITH_WORKLOAD_RATE_PER_SOURCE";
/// D4: how many external-token `jti` values the replay cache remembers (default 100000).
pub const ENV_WORKLOAD_JTI_ENTRIES: &str = "LOCKSMITH_WORKLOAD_JTI_CACHE_ENTRIES";
/// Requests a minute from one address without a credential, or with a refused one (`0` disables).
pub const ENV_RATE_LIMIT_PER_IP: &str = "LOCKSMITH_RATE_LIMIT_PER_IP";
/// Requests a minute with one credential (`0` disables).
pub const ENV_RATE_LIMIT_PER_TOKEN: &str = "LOCKSMITH_RATE_LIMIT_PER_TOKEN";
/// Requests a minute from one address to the sign-in routes (`0` disables).
pub const ENV_RATE_LIMIT_SIGN_IN: &str = "LOCKSMITH_RATE_LIMIT_SIGN_IN";
/// The header the proxy in front of the API writes the caller's address in, over anything the caller sent. Unset: the
/// right-most `X-Forwarded-For` entry. Set it only when every request passes a proxy that sets it.
pub const ENV_CLIENT_IP_HEADER: &str = "LOCKSMITH_CLIENT_IP_HEADER";
/// `1` (default): send `Strict-Transport-Security` when [`ENV_CONSOLE_URL`] is https; `0`: never.
pub const ENV_HSTS: &str = "LOCKSMITH_HSTS";

/// M1 2.1: the canonical public URL of the hub `/mcp` route (RFC 8707 resource). MCP tokens must
/// carry it as `aud`. Needs the `LOCKSMITH_OIDC_*` issuer settings; unset leaves `/mcp` answering `401`.
pub const ENV_MCP_RESOURCE_URL: &str = "LOCKSMITH_MCP_RESOURCE_URL";
/// The web console's origins, comma-separated (for example `https://console.example.com`): a
/// browser on one of them may call this API cross-origin. Unset, only the desktop app may.
pub const ENV_WEB_ORIGINS: &str = "LOCKSMITH_WEB_ORIGINS";

/// M1 4.2: the server base URL of the issuer's admin API, e.g. `http://localhost:8180` for
/// Keycloak. It is used to revoke a person's consent for an MCP client after the database
/// revoke. This and the three variables below go together; unset skips the step.
/// The console's public URL. Set: the agent sign-in for MCP clients (`/v1/oauth`) is served and
/// names `<console>/connect` as its authorization endpoint. Unset: those routes answer `404`.
pub const ENV_CONSOLE_URL: &str = "LOCKSMITH_CONSOLE_URL";
/// The agent sign-in's issuer when MCP clients reach it through another front door than the
/// console (default `<console>/v1/oauth`).
pub const ENV_OAUTH_ISSUER: &str = "LOCKSMITH_OAUTH_ISSUER";
/// The address scripts call this API at, when it is another than the console's (Locksmith Cloud, where the console's
/// address cannot take a script's `Authorization` header). CI jobs sign in with an identity token made for it.
pub const ENV_PUBLIC_API_URL: &str = "LOCKSMITH_PUBLIC_API_URL";
/// The core's base URL (seal keys, t7). Unset: an environment without a seal key cannot get one.
pub const ENV_CORE_URL: &str = "LOCKSMITH_CORE_URL";
/// The gateway's public base URL, as agents and MCP clients reach it (the workload authorization resource). Also
/// where this API calls the gateway to share a saved secret by link, unless [`ENV_GATEWAY_INTERNAL_URL`] is set: the
/// gateway seals the version's data key to the link (`/internal/v1/shares/{id}/rewrap`, with
/// [`ENV_GATEWAY_SERVICE_TOKEN`]). Optional.
pub const ENV_GATEWAY_URL: &str = "LOCKSMITH_GATEWAY_URL";
/// The AWS identity the gateway signs in to AWS with (`arn:aws:iam::123456789012:role/locksmith-gateway`, or an
/// account id): what a customer's role trusts for an `aws-role` connection. Unset: the console offers no role sign-in.
pub const ENV_AWS_TRUST_PRINCIPAL: &str = "LOCKSMITH_AWS_TRUST_PRINCIPAL";
/// Where this install publishes the role template (an `https://` S3 object URL): the console then links to the AWS
/// console's quick-create page for it. Optional: without it the template is downloaded and deployed by hand.
pub const ENV_AWS_TEMPLATE_URL: &str = "LOCKSMITH_AWS_TEMPLATE_URL";
/// The Google service account the gateway signs in to Google Cloud as (`name@project.iam.gserviceaccount.com`): what a
/// customer's service account trusts for a `gcp-impersonation` connection. Unset: the console offers a key only.
pub const ENV_GCP_TRUST_PRINCIPAL: &str = "LOCKSMITH_GCP_TRUST_PRINCIPAL";
/// The current version of this install's terms of service (`2027-02-01`), which the console asks each user to
/// accept ([`crate::terms`]). Set with [`ENV_TERMS_URL`]. Unset (a self-hosted install): nothing is asked.
pub const ENV_TERMS_VERSION: &str = "LOCKSMITH_TERMS_VERSION";
/// Where those terms are published (`https://www.withlocksmith.com/terms/`). Required with [`ENV_TERMS_VERSION`].
pub const ENV_TERMS_URL: &str = "LOCKSMITH_TERMS_URL";
/// The gateway's base URL as this API reaches it, when that differs from the public one (`http://gateway:8081` in
/// the compose bundle, where `localhost` inside the server's container is the server itself). Optional.
pub const ENV_GATEWAY_INTERNAL_URL: &str = "LOCKSMITH_GATEWAY_INTERNAL_URL";
/// The service token this API presents to the core. Required with [`ENV_CORE_URL`].
pub const ENV_CORE_SERVICE_TOKEN: &str = "LOCKSMITH_CORE_SERVICE_TOKEN";
/// The SMTP relay for notification email (N1): Mailpit locally, any relay in a self-hosted
/// install. Set with [`ENV_SMTP_PORT`] and [`ENV_SMTP_FROM`]; it wins over the mail queue.
pub const ENV_SMTP_HOST: &str = "SMTP_HOST";
pub const ENV_SMTP_PORT: &str = "SMTP_PORT";
/// The sender, e.g. `Locksmith <alerts@example.com>`.
pub const ENV_SMTP_FROM: &str = "SMTP_FROM";
/// `1`: TLS from the first byte (port 465).
pub const ENV_SMTP_SECURE: &str = "SMTP_SECURE";
pub const ENV_SMTP_USER: &str = "SMTP_USER";
/// Secret value: never logged.
pub const ENV_SMTP_PASSWORD: &str = "SMTP_PASSWORD";
/// The SQS queue a mailer function reads (Locksmith Cloud). Needs the AWS keys the process runs
/// with ([`ENV_AWS_ACCESS_KEY_ID`], [`ENV_AWS_SECRET_ACCESS_KEY`]), which Lambda sets.
pub const ENV_MAIL_QUEUE_URL: &str = "LOCKSMITH_MAIL_QUEUE_URL";
pub const ENV_AWS_ACCESS_KEY_ID: &str = "AWS_ACCESS_KEY_ID";
/// Secret value: never logged.
pub const ENV_AWS_SECRET_ACCESS_KEY: &str = "AWS_SECRET_ACCESS_KEY";
/// Secret value: never logged.
pub const ENV_AWS_SESSION_TOKEN: &str = "AWS_SESSION_TOKEN";
pub const ENV_ISSUER_ADMIN_URL: &str = "LOCKSMITH_ISSUER_ADMIN_URL";
/// The realm whose users and clients the admin client manages.
pub const ENV_ISSUER_ADMIN_REALM: &str = "LOCKSMITH_ISSUER_ADMIN_REALM";
/// The confidential client the control plane authenticates as (service account).
pub const ENV_ISSUER_ADMIN_CLIENT_ID: &str = "LOCKSMITH_ISSUER_ADMIN_CLIENT_ID";
/// That client's secret. Secret value: never logged.
pub const ENV_ISSUER_ADMIN_CLIENT_SECRET: &str = "LOCKSMITH_ISSUER_ADMIN_CLIENT_SECRET";
/// Instead of [`ENV_ISSUER_ADMIN_CLIENT_SECRET`]: a file that holds it. The server makes the file with a new
/// random secret when it is missing, so a self-hosted install needs no setting for it: the bundled sign-in service
/// reads the same file (compose shares it through a volume) and gives its `locksmith-server` client that secret.
pub const ENV_ISSUER_ADMIN_CLIENT_SECRET_FILE: &str = "LOCKSMITH_ISSUER_ADMIN_CLIENT_SECRET_FILE";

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

/// The `Strict-Transport-Security` value ([`ENV_HSTS`]). Also read by the server for the console's own files.
pub fn hsts_from(
    get: impl Fn(&str) -> Option<String>,
) -> Result<Option<axum::http::HeaderValue>, ConfigError> {
    let on = match get(ENV_HSTS).as_deref().map(str::trim) {
        None | Some("" | "1") => true,
        Some("0") => false,
        Some(_) => return Err(ConfigError::Invalid(ENV_HSTS)),
    };
    Ok(ls_service::rate_limit::hsts(
        get(ENV_CONSOLE_URL).as_deref(),
        on,
    ))
}

/// All three `LOCKSMITH_OIDC_*` variables or none; an unset or empty issuer means none.
fn human_auth_from(
    get: &impl Fn(&str) -> Option<String>,
) -> Result<Option<HumanAuthConfig>, ConfigError> {
    let value = |var: &'static str| {
        get(var)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    };
    let Some(issuer) = value(ENV_OIDC_ISSUER) else {
        return Ok(None);
    };
    let audience = value(ENV_OIDC_AUDIENCE).ok_or(ConfigError::Missing(ENV_OIDC_AUDIENCE))?;
    let jwks_url = value(ENV_OIDC_JWKS_URL).ok_or(ConfigError::Missing(ENV_OIDC_JWKS_URL))?;
    if !is_http_url(&jwks_url) {
        return Err(ConfigError::Invalid(ENV_OIDC_JWKS_URL));
    }
    Ok(Some(HumanAuthConfig {
        issuer,
        audience,
        jwks_url,
    }))
}

/// Cookie sign-in settings (sessions live in [`Config::redis`], else in memory). No `Debug` or
/// `Clone`: they hold the client secret.
pub struct ConsoleSessionsConfig {
    pub client: crate::console_sessions::web::ClientConfig,
}

/// The shared Redis store. No `Debug` or `Clone`: the URL holds its password.
pub struct RedisConfig {
    pub url: SecretString,
    pub key: SecretString,
    pub ca_pem: Option<String>,
    /// [`ENV_REDIS_CLUSTER`].
    pub mode: ls_redis::Mode,
    /// [`ENV_REDIS_IAM_CACHE`].
    pub iam: Option<ls_redis::Iam>,
}

/// [`ENV_REDIS_URL`] and what goes with it, or none.
fn redis_from(get: &impl Fn(&str) -> Option<String>) -> Result<Option<RedisConfig>, ConfigError> {
    let value = |var: &'static str| {
        get(var)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    };
    let Some(url) = value(ENV_REDIS_URL) else {
        return Ok(None);
    };
    let mode = ls_redis::Mode::from_setting(get(ENV_REDIS_CLUSTER).as_deref())
        .ok_or(ConfigError::Invalid(ENV_REDIS_CLUSTER))?;
    ls_redis::check_url(&url, mode).map_err(|_| ConfigError::Invalid(ENV_REDIS_URL))?;
    let iam = match value(ENV_REDIS_IAM_CACHE) {
        None => None,
        Some(cache) => {
            let region = value(ENV_AWS_REGION).ok_or(ConfigError::Missing(ENV_AWS_REGION))?;
            let iam = ls_redis::Iam::from_setting(&cache, &region)
                .ok_or(ConfigError::Invalid(ENV_REDIS_IAM_CACHE))?;
            // A user, TLS and no password: checked by building a store, without connecting.
            ls_redis::Store::new("check", &url, None, mode, Some(iam.clone()))
                .map_err(|_| ConfigError::Invalid(ENV_REDIS_URL))?;
            Some(iam)
        }
    };
    let key = get(ENV_REDIS_KEY)
        .filter(|v| !v.is_empty())
        .ok_or(ConfigError::Missing(ENV_REDIS_KEY))?;
    {
        use base64::Engine as _;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(key.trim())
            .map(zeroize::Zeroizing::new)
            .map_err(|_| ConfigError::Invalid(ENV_REDIS_KEY))?;
        if bytes.len() < 32 {
            return Err(ConfigError::Invalid(ENV_REDIS_KEY));
        }
    }
    let ca_pem = value(ENV_REDIS_CA_PEM);
    if let Some(pem) = &ca_pem {
        ls_redis::check_ca(pem).map_err(|_| ConfigError::Invalid(ENV_REDIS_CA_PEM))?;
    }
    Ok(Some(RedisConfig {
        url: SecretString::from(url),
        key: SecretString::from(key),
        ca_pem,
        mode,
        iam,
    }))
}

/// `LOCKSMITH_OIDC_CLIENT_ID` and what goes with it, or none.
fn console_sessions_from(
    get: &impl Fn(&str) -> Option<String>,
    has_issuer: bool,
    has_console_url: bool,
    has_redis: bool,
) -> Result<Option<ConsoleSessionsConfig>, ConfigError> {
    let value = |var: &'static str| {
        get(var)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    };
    let Some(client_id) = value(ENV_OIDC_CLIENT_ID) else {
        return Ok(None);
    };
    if !has_issuer {
        return Err(ConfigError::Missing(ENV_OIDC_ISSUER));
    }
    if !has_console_url {
        return Err(ConfigError::Missing(ENV_CONSOLE_URL));
    }
    let url = |var: &'static str| -> Result<String, ConfigError> {
        let v = value(var).ok_or(ConfigError::Missing(var))?;
        if is_http_url(&v) {
            Ok(v)
        } else {
            Err(ConfigError::Invalid(var))
        }
    };
    let authorize_url = url(ENV_OIDC_AUTHORIZE_URL)?;
    let token_url = url(ENV_OIDC_TOKEN_URL)?;
    let revoke_url = match value(ENV_OIDC_REVOKE_URL) {
        Some(_) => Some(url(ENV_OIDC_REVOKE_URL)?),
        None => None,
    };
    // On Lambda every instance has its own memory: a session made on one would be unknown to the
    // next, and people would be signed out at random. (The runtime sets this name.)
    if !has_redis && get("AWS_LAMBDA_FUNCTION_NAME").is_some_and(|v| !v.trim().is_empty()) {
        return Err(ConfigError::Missing(ENV_REDIS_URL));
    }
    Ok(Some(ConsoleSessionsConfig {
        client: crate::console_sessions::web::ClientConfig {
            client_id,
            client_secret: value(ENV_OIDC_CLIENT_SECRET).map(SecretString::from),
            authorize_url,
            token_url,
            revoke_url,
            resource: value(ENV_OIDC_RESOURCE),
        },
    }))
}

/// `LOCKSMITH_CONSOLE_URL`, with `LOCKSMITH_OAUTH_ISSUER` when the issuer is another front door.
/// Both are http(s) URLs.
fn agent_oauth_from(
    get: &impl Fn(&str) -> Option<String>,
) -> Result<Option<AgentOAuth>, ConfigError> {
    let value = |var: &'static str| {
        get(var)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    };
    let Some(console) = value(ENV_CONSOLE_URL) else {
        return Ok(None);
    };
    if !is_http_url(&console) {
        return Err(ConfigError::Invalid(ENV_CONSOLE_URL));
    }
    let issuer = value(ENV_OAUTH_ISSUER);
    if issuer.as_deref().is_some_and(|i| !is_http_url(i)) {
        return Err(ConfigError::Invalid(ENV_OAUTH_ISSUER));
    }
    let api = value(ENV_PUBLIC_API_URL);
    if api.as_deref().is_some_and(|u| !is_http_url(u)) {
        return Err(ConfigError::Invalid(ENV_PUBLIC_API_URL));
    }
    let mut oauth = AgentOAuth::new(&console, issuer.as_deref());
    oauth.public_api_url = api.map(|u| u.trim_end_matches('/').to_owned());
    Ok(Some(oauth))
}

/// The mail transport: SMTP when `SMTP_HOST`, `SMTP_PORT` and `SMTP_FROM` are all set, else the
/// queue when `LOCKSMITH_MAIL_QUEUE_URL` is set (it then needs the AWS keys), else none.
fn mail_from(get: &impl Fn(&str) -> Option<String>) -> Result<Option<MailConfig>, ConfigError> {
    let value = |var: &'static str| {
        get(var)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    };
    let secret = |var: &'static str| value(var).map(SecretString::from);
    if let (Some(host), Some(port), Some(from)) = (
        value(ENV_SMTP_HOST),
        value(ENV_SMTP_PORT),
        value(ENV_SMTP_FROM),
    ) {
        return Ok(Some(MailConfig::Smtp(SmtpConfig {
            host,
            port: port
                .parse()
                .ok()
                .filter(|p| *p != 0)
                .ok_or(ConfigError::Invalid(ENV_SMTP_PORT))?,
            from,
            secure: match value(ENV_SMTP_SECURE).as_deref() {
                None | Some("0") => false,
                Some("1") => true,
                Some(_) => return Err(ConfigError::Invalid(ENV_SMTP_SECURE)),
            },
            user: value(ENV_SMTP_USER),
            password: secret(ENV_SMTP_PASSWORD),
        })));
    }
    let Some(queue_url) = value(ENV_MAIL_QUEUE_URL) else {
        return Ok(None);
    };
    if !is_http_url(&queue_url) {
        return Err(ConfigError::Invalid(ENV_MAIL_QUEUE_URL));
    }
    Ok(Some(MailConfig::Queue(QueueConfig {
        queue_url,
        region: value(ENV_AWS_REGION),
        access_key_id: value(ENV_AWS_ACCESS_KEY_ID)
            .ok_or(ConfigError::Missing(ENV_AWS_ACCESS_KEY_ID))?,
        secret_access_key: secret(ENV_AWS_SECRET_ACCESS_KEY)
            .ok_or(ConfigError::Missing(ENV_AWS_SECRET_ACCESS_KEY))?,
        session_token: secret(ENV_AWS_SESSION_TOKEN),
    })))
}

/// `LOCKSMITH_CORE_URL` with `LOCKSMITH_CORE_SERVICE_TOKEN`, or neither (an unset or empty URL
/// means none).
fn core_from(get: &impl Fn(&str) -> Option<String>) -> Result<Option<CoreConfig>, ConfigError> {
    let value = |var: &'static str| {
        get(var)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    };
    let Some(url) = value(ENV_CORE_URL) else {
        return Ok(None);
    };
    if !is_http_url(&url) {
        return Err(ConfigError::Invalid(ENV_CORE_URL));
    }
    Ok(Some(CoreConfig {
        url,
        service_token: SecretString::from(
            value(ENV_CORE_SERVICE_TOKEN).ok_or(ConfigError::Missing(ENV_CORE_SERVICE_TOKEN))?,
        ),
    }))
}

/// All four `LOCKSMITH_ISSUER_ADMIN_*` variables or none (an unset or empty URL means none). The
/// admin client acts on the OIDC issuer, so it needs the `LOCKSMITH_OIDC_*` settings too.
fn issuer_admin_from(
    get: &impl Fn(&str) -> Option<String>,
    has_oidc: bool,
) -> Result<Option<IssuerAdminConfig>, ConfigError> {
    let value = |var: &'static str| {
        get(var)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    };
    let Some(url) = value(ENV_ISSUER_ADMIN_URL) else {
        return Ok(None);
    };
    if !has_oidc {
        return Err(ConfigError::Missing(ENV_OIDC_ISSUER));
    }
    if !is_http_url(&url) {
        return Err(ConfigError::Invalid(ENV_ISSUER_ADMIN_URL));
    }
    Ok(Some(IssuerAdminConfig {
        url,
        realm: value(ENV_ISSUER_ADMIN_REALM).ok_or(ConfigError::Missing(ENV_ISSUER_ADMIN_REALM))?,
        client_id: value(ENV_ISSUER_ADMIN_CLIENT_ID)
            .ok_or(ConfigError::Missing(ENV_ISSUER_ADMIN_CLIENT_ID))?,
        client_secret: match (
            value(ENV_ISSUER_ADMIN_CLIENT_SECRET),
            value(ENV_ISSUER_ADMIN_CLIENT_SECRET_FILE),
        ) {
            (Some(secret), _) => SecretString::from(secret),
            (None, Some(file)) => secret_file(std::path::Path::new(&file))
                .ok_or(ConfigError::Invalid(ENV_ISSUER_ADMIN_CLIENT_SECRET_FILE))?,
            (None, None) => return Err(ConfigError::Missing(ENV_ISSUER_ADMIN_CLIENT_SECRET)),
        },
    }))
}

/// The secret in `path`, after making the file with a new random one (256 bits, base64url) when it is missing.
/// `None` when it cannot be read or made, or holds less than 32 characters.
fn secret_file(path: &std::path::Path) -> Option<SecretString> {
    use base64::Engine as _;
    use std::io::Write as _;
    if !path.exists() {
        let random = ls_crypto::SecretKey32::random().ok()?;
        let text = zeroize::Zeroizing::new(
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(random.expose()),
        );
        // `create_new`: when two starts race, the second reads the first one's file.
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
        {
            f.write_all(text.as_bytes()).ok()?;
            f.sync_all().ok()?;
        }
    }
    let text = zeroize::Zeroizing::new(std::fs::read_to_string(path).ok()?);
    let secret = text.trim();
    (secret.len() >= 32).then(|| SecretString::from(secret.to_owned()))
}

/// `scheme://host[:port]` with an http(s) scheme and nothing after the authority.
fn is_origin(s: &str) -> bool {
    s.strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
        .is_some_and(|rest| {
            !rest.is_empty() && !rest.contains(['/', '?', '#', '*', '@', ' ']) && is_http_url(s)
        })
}

/// [`ENV_TERMS_VERSION`] and [`ENV_TERMS_URL`]: both or neither; the version a plain name, the address http(s).
fn terms_from(
    get: &impl Fn(&str) -> Option<String>,
) -> Result<Option<crate::terms::Terms>, ConfigError> {
    let read = |k| {
        get(k)
            .map(|v: String| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    };
    match (read(ENV_TERMS_VERSION), read(ENV_TERMS_URL)) {
        (None, None) => Ok(None),
        (Some(_), None) => Err(ConfigError::Missing(ENV_TERMS_URL)),
        (None, Some(_)) => Err(ConfigError::Missing(ENV_TERMS_VERSION)),
        (Some(v), _) if !crate::terms::is_version(&v) => {
            Err(ConfigError::Invalid(ENV_TERMS_VERSION))
        }
        (_, Some(u)) if !is_http_url(&u) => Err(ConfigError::Invalid(ENV_TERMS_URL)),
        (Some(version), Some(url)) => Ok(Some(crate::terms::Terms { version, url })),
    }
}

fn is_http_url(s: &str) -> bool {
    s.parse::<http::Uri>()
        .is_ok_and(|u| matches!(u.scheme_str(), Some("http" | "https")) && u.authority().is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn lookup(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let m: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |k| m.get(k).cloned()
    }

    const DB: [(&str, &str); 2] = [
        (ENV_DATABASE_URL, "postgres://u:hunter2@h/db"),
        (ENV_DATABASE_OWNER_URL, "postgres://o:hunter3@h/db"),
    ];

    fn with(extra: &[(&'static str, &'static str)]) -> Vec<(&'static str, &'static str)> {
        let mut v = DB.to_vec();
        v.extend_from_slice(extra);
        v
    }

    #[test]
    fn workload_private_issuers_are_off_unless_set_to_1() {
        let c = Config::from_lookup(lookup(&DB)).ok().unwrap();
        assert!(!c.workload_issuers.allow_private_hosts);
        let c = Config::from_lookup(lookup(&with(&[(ENV_WORKLOAD_ALLOW_PRIVATE_ISSUERS, "1")])))
            .ok()
            .unwrap();
        assert!(c.workload_issuers.allow_private_hosts);
        let err = Config::from_lookup(lookup(&with(&[(
            ENV_WORKLOAD_ALLOW_PRIVATE_ISSUERS,
            "yes",
        )])))
        .err()
        .unwrap();
        assert_eq!(
            err,
            ConfigError::Invalid(ENV_WORKLOAD_ALLOW_PRIVATE_ISSUERS)
        );
    }

    #[test]
    fn rate_limits_and_hsts_from_env() {
        let c = Config::from_lookup(lookup(&DB)).ok().unwrap();
        assert_eq!(c.rate_limits, ls_service::rate_limit::RateLimits::DEFAULT);
        assert!(c.hsts.is_none());
        let https = (ENV_CONSOLE_URL, "https://locksmith.example.com");
        let c = Config::from_lookup(lookup(&with(&[https, (ENV_RATE_LIMIT_PER_TOKEN, "0")])))
            .ok()
            .unwrap();
        assert_eq!(c.rate_limits.per_token, 0);
        assert_eq!(c.hsts.unwrap(), "max-age=31536000");
        let c = Config::from_lookup(lookup(&with(&[https, (ENV_HSTS, "0")])))
            .ok()
            .unwrap();
        assert!(c.hsts.is_none());
        let bad = Config::from_lookup(lookup(&with(&[(ENV_RATE_LIMIT_SIGN_IN, "lots")])));
        assert_eq!(
            bad.err(),
            Some(ConfigError::Invalid(ENV_RATE_LIMIT_SIGN_IN))
        );
    }

    #[test]
    fn workload_limits_default_and_override_from_env() {
        let c = Config::from_lookup(lookup(&DB)).ok().unwrap();
        assert_eq!(c.workload_limits, AbuseLimits::default());
        let c = Config::from_lookup(lookup(&with(&[
            (ENV_WORKLOAD_RATE_PER_POLICY, "5"),
            (ENV_WORKLOAD_RATE_PER_SOURCE, "0"),
            (ENV_WORKLOAD_JTI_ENTRIES, "42"),
        ])))
        .ok()
        .unwrap();
        assert_eq!(
            c.workload_limits,
            AbuseLimits {
                per_policy: 5,
                per_source: 0,
                jti_entries: 42
            }
        );
        for (var, bad) in [
            (ENV_WORKLOAD_RATE_PER_POLICY, "many"),
            (ENV_WORKLOAD_RATE_PER_SOURCE, "-1"),
            (ENV_WORKLOAD_JTI_ENTRIES, "0"),
        ] {
            let err = Config::from_lookup(lookup(&with(&[(var, bad)])))
                .err()
                .unwrap();
            assert_eq!(err, ConfigError::Invalid(var));
        }
    }

    #[test]
    fn defaults_to_loopback_without_dev_auth() {
        let c = Config::from_lookup(lookup(&DB)).ok().unwrap();
        assert!(c.bind.ip().is_loopback());
        assert!(!c.dev_auth);
    }

    #[test]
    fn missing_variable_is_named_without_values() {
        let err = Config::from_lookup(lookup(&[(ENV_DATABASE_URL, "postgres://u:hunter2@h/db")]))
            .err()
            .unwrap();
        assert_eq!(err, ConfigError::Missing(ENV_DATABASE_OWNER_URL));
        assert!(err.to_string().contains(ENV_DATABASE_OWNER_URL));
        assert!(!err.to_string().contains("hunter"));
    }

    #[test]
    fn migrate_on_start_is_the_default_and_0_needs_no_owner_url() {
        let c = Config::from_lookup(lookup(&DB)).ok().unwrap();
        assert!(c.database_owner_url.is_some());
        let app_only = [
            (ENV_DATABASE_URL, "postgres://u:hunter2@h/db"),
            (ENV_MIGRATE_ON_START, "0"),
        ];
        let c = Config::from_lookup(lookup(&app_only)).ok().unwrap();
        assert!(c.database_owner_url.is_none());
        // An owner URL given anyway is not kept: nothing at start may migrate.
        let c = Config::from_lookup(lookup(&with(&[(ENV_MIGRATE_ON_START, "0")])))
            .ok()
            .unwrap();
        assert!(c.database_owner_url.is_none());
        let err = Config::from_lookup(lookup(&with(&[(ENV_MIGRATE_ON_START, "no")])))
            .err()
            .unwrap();
        assert_eq!(err, ConfigError::Invalid(ENV_MIGRATE_ON_START));
    }

    #[test]
    fn the_mcp_registry_mirror_is_on_by_default_and_0_turns_it_off() {
        assert!(Config::from_lookup(lookup(&DB)).ok().unwrap().mcp_registry);
        let off = Config::from_lookup(lookup(&with(&[(ENV_MCP_REGISTRY, "0")])));
        assert!(!off.ok().unwrap().mcp_registry);
    }

    #[test]
    fn deleted_data_is_kept_unless_the_purge_is_set_to_30_days_or_more() {
        let of = |v: &'static str| {
            Config::from_lookup(lookup(&with(&[(ENV_PURGE_DELETED_AFTER_DAYS, v)])))
                .map(|c| c.purge_deleted_after_days)
        };
        assert_eq!(of("").ok().unwrap(), None);
        assert_eq!(of("30").ok().unwrap(), Some(30));
        for bad in ["0", "29", "-1", "a month"] {
            assert!(of(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_client_ip_header_is_a_header_name_or_unset() {
        let of = |v: &'static str| {
            Config::from_lookup(lookup(&with(&[(ENV_CLIENT_IP_HEADER, v)])))
                .map(|c| c.client_ip_header.map(|h| h.to_string()))
        };
        assert_eq!(of("X-Real-IP").unwrap().as_deref(), Some("x-real-ip"));
        assert_eq!(of(" ").unwrap(), None);
        assert!(matches!(
            of("not a header"),
            Err(ConfigError::Invalid(ENV_CLIENT_IP_HEADER))
        ));
    }

    #[test]
    fn owned_workspaces_are_unlimited_by_default_and_capped_when_set() {
        let open = Config::from_lookup(lookup(&DB)).ok().unwrap();
        assert_eq!(open.max_owned_workspaces, None);
        let set = Config::from_lookup(lookup(&with(&[(ENV_MAX_OWNED_WORKSPACES, "3")])));
        assert_eq!(set.ok().unwrap().max_owned_workspaces, Some(3));
        for v in ["0", "x"] {
            let bad = Config::from_lookup(lookup(&with(&[(ENV_MAX_OWNED_WORKSPACES, v)])));
            assert!(matches!(
                bad,
                Err(ConfigError::Invalid(ENV_MAX_OWNED_WORKSPACES))
            ));
        }
    }

    #[test]
    fn the_update_check_is_on_by_default_and_0_turns_it_off() {
        assert!(Config::from_lookup(lookup(&DB)).ok().unwrap().update_check);
        let off = Config::from_lookup(lookup(&with(&[(ENV_UPDATE_CHECK, "0")])));
        assert!(!off.ok().unwrap().update_check);
        let bad = Config::from_lookup(lookup(&with(&[(ENV_UPDATE_CHECK, "off")])));
        assert!(matches!(bad, Err(ConfigError::Invalid(ENV_UPDATE_CHECK))));
    }

    #[test]
    fn an_on_demand_database_is_off_by_default_and_only_1_turns_it_on() {
        assert!(!Config::from_lookup(lookup(&DB)).ok().unwrap().db_on_demand);
        let on = Config::from_lookup(lookup(&with(&[(ENV_DB_ON_DEMAND, "1")])));
        assert!(on.ok().unwrap().db_on_demand);
        let off = Config::from_lookup(lookup(&with(&[(ENV_DB_ON_DEMAND, "0")])));
        assert!(!off.ok().unwrap().db_on_demand);
        let err = Config::from_lookup(lookup(&with(&[(ENV_DB_ON_DEMAND, "yes")])))
            .err()
            .unwrap();
        assert_eq!(err, ConfigError::Invalid(ENV_DB_ON_DEMAND));
    }

    #[test]
    fn oidc_is_off_unless_an_issuer_is_set() {
        let c = Config::from_lookup(lookup(&DB)).ok().unwrap();
        assert!(c.human_auth.is_none());
    }

    #[test]
    fn web_origins_are_exact_origins_or_a_config_error() {
        let c = Config::from_lookup(lookup(&DB)).ok().unwrap();
        assert!(c.web_origins.is_empty());
        let two = (
            ENV_WEB_ORIGINS,
            "https://console.example.com, http://localhost:5173,",
        );
        let c = Config::from_lookup(lookup(&with(&[two]))).ok().unwrap();
        assert_eq!(
            c.web_origins,
            ["https://console.example.com", "http://localhost:5173"]
        );
        for bad in [
            "*",
            "https://*.example.com",
            "https://console.example.com/app",
            "console.example.com",
            "ftp://console.example.com",
            "https://user@console.example.com",
        ] {
            let err = Config::from_lookup(lookup(&with(&[(ENV_WEB_ORIGINS, bad)])))
                .err()
                .unwrap();
            assert_eq!(err, ConfigError::Invalid(ENV_WEB_ORIGINS), "{bad}");
        }
    }

    #[test]
    fn mcp_resource_url_needs_the_oidc_issuer_and_a_url() {
        let url = (ENV_MCP_RESOURCE_URL, "https://hub.example/mcp");
        let err = Config::from_lookup(lookup(&with(&[url]))).err().unwrap();
        assert_eq!(err, ConfigError::Missing(ENV_OIDC_ISSUER));
        let oidc = [
            (ENV_OIDC_ISSUER, "https://idp.example/realms/x"),
            (ENV_OIDC_AUDIENCE, "api"),
            (ENV_OIDC_JWKS_URL, "http://localhost:8081/certs"),
        ];
        let mut bad = oidc.to_vec();
        bad.push((ENV_MCP_RESOURCE_URL, "not a url"));
        let err = Config::from_lookup(lookup(&with(&bad))).err().unwrap();
        assert_eq!(err, ConfigError::Invalid(ENV_MCP_RESOURCE_URL));
        let mut ok = oidc.to_vec();
        ok.push(url);
        let c = Config::from_lookup(lookup(&with(&ok))).ok().unwrap();
        assert_eq!(
            c.mcp_resource_url.as_deref(),
            Some("https://hub.example/mcp")
        );
    }

    #[test]
    fn the_console_client_is_read_and_an_empty_one_is_none() {
        let client = |v| {
            let c = Config::from_lookup(lookup(&with(&[(ENV_CONSOLE_OIDC_CLIENT_ID, v)])));
            c.ok().unwrap().console_client
        };
        assert_eq!(client(" acme-console ").as_deref(), Some("acme-console"));
        assert_eq!(client(" "), None);
    }

    #[test]
    fn cookie_sign_in_needs_its_issuer_urls_and_a_keyed_store() {
        let err = |extra: &[(&'static str, &'static str)]| {
            Config::from_lookup(lookup(&with(extra))).err()
        };
        let ok = |extra: &[(&'static str, &'static str)]| {
            Config::from_lookup(lookup(&with(extra)))
                .ok()
                .unwrap()
                .console_sessions
        };
        let redis = |extra: &[(&'static str, &'static str)]| {
            Config::from_lookup(lookup(&with(extra)))
                .ok()
                .unwrap()
                .redis
        };
        assert!(ok(&[]).is_none());
        let issuer = [
            (ENV_OIDC_ISSUER, "https://idp.example/realms/x"),
            (ENV_OIDC_AUDIENCE, "api"),
            (ENV_OIDC_JWKS_URL, "https://idp.example/certs"),
        ];
        let client = (ENV_OIDC_CLIENT_ID, "locksmith-web");
        let console = (ENV_CONSOLE_URL, "https://console.example.com");
        let urls = [
            (ENV_OIDC_AUTHORIZE_URL, "https://idp.example/auth"),
            (ENV_OIDC_TOKEN_URL, "https://idp.example/token"),
        ];
        assert_eq!(err(&[client]), Some(ConfigError::Missing(ENV_OIDC_ISSUER)));
        let mut v = issuer.to_vec();
        v.push(client);
        assert_eq!(err(&v), Some(ConfigError::Missing(ENV_CONSOLE_URL)));
        v.push(console);
        assert_eq!(err(&v), Some(ConfigError::Missing(ENV_OIDC_AUTHORIZE_URL)));
        v.extend(urls);
        let c = ok(&v).unwrap();
        assert!(redis(&v).is_none(), "memory by default");
        let mut lambda = v.clone();
        lambda.push(("AWS_LAMBDA_FUNCTION_NAME", "console-api"));
        assert_eq!(
            err(&lambda),
            Some(ConfigError::Missing(ENV_REDIS_URL)),
            "no memory store on Lambda"
        );
        assert!(c.client.client_secret.is_none());
        let mut bad = v.clone();
        bad.push((ENV_OIDC_REVOKE_URL, "not a url"));
        assert_eq!(err(&bad), Some(ConfigError::Invalid(ENV_OIDC_REVOKE_URL)));
        v.push((ENV_REDIS_URL, "rediss://default:pw@store.example:6379"));
        assert_eq!(err(&v), Some(ConfigError::Missing(ENV_REDIS_KEY)));
        let mut short = v.clone();
        short.push((ENV_REDIS_KEY, "short"));
        assert_eq!(err(&short), Some(ConfigError::Invalid(ENV_REDIS_KEY)));
        let mut hex = v.clone();
        hex.push((
            ENV_REDIS_KEY,
            concat!("0123456789abcdef", "0123456789abcdef"),
        ));
        assert_eq!(
            err(&hex),
            Some(ConfigError::Invalid(ENV_REDIS_KEY)),
            "32 hex characters are 16 bytes"
        );
        v.push((
            ENV_REDIS_KEY,
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
        ));
        let store = redis(&v).unwrap();
        assert_eq!(store.mode, ls_redis::Mode::Plain, "one server by default");
        let mut cluster = v.clone();
        cluster.push((ENV_REDIS_CLUSTER, "true"));
        assert_eq!(redis(&cluster).unwrap().mode, ls_redis::Mode::Cluster);
        let mut vague = v.clone();
        vague.push((ENV_REDIS_CLUSTER, "yes"));
        assert_eq!(err(&vague), Some(ConfigError::Invalid(ENV_REDIS_CLUSTER)));
        cluster.retain(|(k, _)| *k != ENV_REDIS_URL);
        cluster.push((ENV_REDIS_URL, "rediss://store.example:6379/2"));
        assert_eq!(
            err(&cluster),
            Some(ConfigError::Invalid(ENV_REDIS_URL)),
            "a cluster has database 0 only"
        );
        let mut iam = v.clone();
        iam.push((ENV_REDIS_IAM_CACHE, "locksmith-dev"));
        assert_eq!(err(&iam), Some(ConfigError::Missing(ENV_AWS_REGION)));
        iam.push((ENV_AWS_REGION, "us-east-1"));
        assert_eq!(
            err(&iam),
            Some(ConfigError::Invalid(ENV_REDIS_URL)),
            "IAM signs in without the URL's password"
        );
        iam.retain(|(k, _)| *k != ENV_REDIS_URL);
        iam.push((ENV_REDIS_URL, "rediss://locksmith-api@cache.example:6379"));
        assert!(redis(&iam).unwrap().iam.is_some());
        let mut plain = v.clone();
        plain.push((ENV_REDIS_URL, "redis://store.example:6379"));
        plain.retain(|(k, val)| *k != ENV_REDIS_URL || val.starts_with("redis://"));
        assert_eq!(err(&plain), Some(ConfigError::Invalid(ENV_REDIS_URL)));
    }

    #[test]
    fn the_agent_sign_in_needs_the_console_url() {
        assert!(
            Config::from_lookup(lookup(&DB))
                .ok()
                .unwrap()
                .agent_oauth
                .is_none()
        );
        let console = (ENV_CONSOLE_URL, "https://console.example.com/");
        let c = Config::from_lookup(lookup(&with(&[console]))).ok().unwrap();
        let oauth = c.agent_oauth.unwrap();
        assert_eq!(oauth.console_url, "https://console.example.com");
        assert_eq!(oauth.issuer, "https://console.example.com/v1/oauth");
        let gateway = (ENV_OAUTH_ISSUER, "https://gw.example/v1/oauth/");
        let c = Config::from_lookup(lookup(&with(&[console, gateway])))
            .ok()
            .unwrap();
        assert_eq!(c.agent_oauth.unwrap().issuer, "https://gw.example/v1/oauth");
        let api = (ENV_PUBLIC_API_URL, "https://api.example/");
        let c = Config::from_lookup(lookup(&with(&[console, gateway, api])))
            .ok()
            .unwrap();
        let oauth = c.agent_oauth.unwrap();
        assert_eq!(oauth.issuer, "https://gw.example/v1/oauth");
        assert_eq!(oauth.job_audience(), "https://api.example/v1/oauth");
        // An issuer alone serves nothing.
        let c = Config::from_lookup(lookup(&with(&[gateway]))).ok().unwrap();
        assert!(c.agent_oauth.is_none());
        for (var, bad) in [
            (ENV_CONSOLE_URL, "console"),
            (ENV_OAUTH_ISSUER, "gw"),
            (ENV_PUBLIC_API_URL, "api"),
        ] {
            let err = Config::from_lookup(lookup(&with(&[console, (var, bad)])));
            assert_eq!(err.err().unwrap(), ConfigError::Invalid(var));
        }
    }

    #[test]
    fn mail_prefers_smtp_then_the_queue_else_none() {
        let mail = |extra: &[(&'static str, &'static str)]| {
            Config::from_lookup(lookup(&with(extra))).map(|c| c.mail)
        };
        assert!(mail(&[]).ok().unwrap().is_none());
        let smtp = [
            (ENV_SMTP_HOST, "localhost"),
            (ENV_SMTP_PORT, "1025"),
            (ENV_SMTP_FROM, "Locksmith <alerts@locksmith.test>"),
        ];
        let queue = [
            (
                ENV_MAIL_QUEUE_URL,
                "https://sqs.us-east-1.amazonaws.com/1/mail",
            ),
            (ENV_AWS_ACCESS_KEY_ID, "AKIDEXAMPLE"),
            (ENV_AWS_SECRET_ACCESS_KEY, "test-only"),
        ];
        match mail(&smtp).ok().unwrap() {
            Some(MailConfig::Smtp(c)) => {
                assert_eq!(
                    (c.host.as_str(), c.port, c.secure),
                    ("localhost", 1025, false)
                );
                assert!(c.user.is_none() && c.password.is_none());
            }
            _ => panic!("expected SMTP"),
        }
        match mail(&queue).ok().unwrap() {
            Some(MailConfig::Queue(c)) => {
                assert_eq!(c.access_key_id, "AKIDEXAMPLE");
                assert!(c.region.is_none() && c.session_token.is_none());
            }
            _ => panic!("expected the queue"),
        }
        // SMTP wins when both are set; half an SMTP configuration is not one.
        let both: Vec<_> = smtp.iter().chain(&queue).copied().collect();
        assert!(matches!(
            mail(&both).ok().unwrap(),
            Some(MailConfig::Smtp(_))
        ));
        assert!(mail(&smtp[..2]).ok().unwrap().is_none());
        // The compose bundle passes every SMTP variable through, empty unless set: empty is unset.
        let empty = [
            (ENV_SMTP_HOST, ""),
            (ENV_SMTP_PORT, ""),
            (ENV_SMTP_FROM, ""),
            (ENV_SMTP_SECURE, ""),
            (ENV_SMTP_USER, ""),
            (ENV_SMTP_PASSWORD, ""),
        ];
        assert!(mail(&empty).ok().unwrap().is_none());
        let with_empty_options: Vec<_> = smtp.iter().chain(&empty[3..]).copied().collect();
        match mail(&with_empty_options).ok().unwrap() {
            Some(MailConfig::Smtp(c)) => assert!(!c.secure && c.user.is_none()),
            _ => panic!("expected SMTP"),
        }
        for (extra, err) in [
            (
                vec![smtp[0], (ENV_SMTP_PORT, "smtp"), smtp[2]],
                ConfigError::Invalid(ENV_SMTP_PORT),
            ),
            (
                smtp.iter()
                    .copied()
                    .chain([(ENV_SMTP_SECURE, "yes")])
                    .collect(),
                ConfigError::Invalid(ENV_SMTP_SECURE),
            ),
            (
                vec![(ENV_MAIL_QUEUE_URL, "mail")],
                ConfigError::Invalid(ENV_MAIL_QUEUE_URL),
            ),
            (
                queue[..2].to_vec(),
                ConfigError::Missing(ENV_AWS_SECRET_ACCESS_KEY),
            ),
            (vec![queue[0]], ConfigError::Missing(ENV_AWS_ACCESS_KEY_ID)),
        ] {
            assert_eq!(mail(&extra).err(), Some(err));
        }
    }

    #[test]
    fn core_needs_its_url_and_token_together() {
        assert!(
            Config::from_lookup(lookup(&DB))
                .ok()
                .unwrap()
                .core
                .is_none()
        );
        let url = (ENV_CORE_URL, "http://127.0.0.1:8090");
        let err = Config::from_lookup(lookup(&with(&[url]))).err().unwrap();
        assert_eq!(err, ConfigError::Missing(ENV_CORE_SERVICE_TOKEN));
        let c = Config::from_lookup(lookup(&with(&[
            url,
            (ENV_CORE_SERVICE_TOKEN, "core-token"),
        ])))
        .ok()
        .unwrap();
        assert_eq!(c.core.unwrap().url, "http://127.0.0.1:8090");
        let err = Config::from_lookup(lookup(&with(&[(ENV_CORE_URL, "not a url")])))
            .err()
            .unwrap();
        assert_eq!(err, ConfigError::Invalid(ENV_CORE_URL));
    }

    #[test]
    fn issuer_admin_is_all_or_nothing_and_needs_oidc() {
        // Unset: skipped.
        assert!(
            Config::from_lookup(lookup(&DB))
                .ok()
                .unwrap()
                .issuer_admin
                .is_none()
        );
        let oidc = [
            (ENV_OIDC_ISSUER, "https://idp.example/realms/x"),
            (ENV_OIDC_AUDIENCE, "api"),
            (ENV_OIDC_JWKS_URL, "http://localhost:8081/certs"),
        ];
        let url = (ENV_ISSUER_ADMIN_URL, "http://localhost:8180");
        let err = Config::from_lookup(lookup(&with(&[url]))).err().unwrap();
        assert_eq!(err, ConfigError::Missing(ENV_OIDC_ISSUER));
        let mut v = oidc.to_vec();
        v.push(url);
        let err = Config::from_lookup(lookup(&with(&v))).err().unwrap();
        assert_eq!(err, ConfigError::Missing(ENV_ISSUER_ADMIN_REALM));
        v.push((ENV_ISSUER_ADMIN_REALM, "locksmith"));
        let err = Config::from_lookup(lookup(&with(&v))).err().unwrap();
        assert_eq!(err, ConfigError::Missing(ENV_ISSUER_ADMIN_CLIENT_ID));
        v.push((ENV_ISSUER_ADMIN_CLIENT_ID, "locksmith-control-plane"));
        let err = Config::from_lookup(lookup(&with(&v))).err().unwrap();
        assert_eq!(err, ConfigError::Missing(ENV_ISSUER_ADMIN_CLIENT_SECRET));
        // The error names the variable, never a value.
        assert!(!err.to_string().contains("localhost:8180"));
        v.push((ENV_ISSUER_ADMIN_CLIENT_SECRET, "s3cret-value"));
        let c = Config::from_lookup(lookup(&with(&v))).ok().unwrap();
        let admin = c.issuer_admin.unwrap();
        assert_eq!(admin.realm, "locksmith");
        assert_eq!(admin.url, "http://localhost:8180");
        // A bad URL is refused.
        let mut bad = oidc.to_vec();
        bad.push((ENV_ISSUER_ADMIN_URL, "not a url"));
        let err = Config::from_lookup(lookup(&with(&bad))).err().unwrap();
        assert_eq!(err, ConfigError::Invalid(ENV_ISSUER_ADMIN_URL));
    }

    #[test]
    fn the_issuer_admin_secret_file_is_made_once_and_then_read() {
        use secrecy::ExposeSecret as _;
        let dir = std::env::temp_dir().join(format!("ls-issuer-secret-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("secret");
        let first = secret_file(&path).expect("made");
        assert!(first.expose_secret().len() >= 43);
        let again = secret_file(&path).expect("read");
        assert_eq!(first.expose_secret(), again.expose_secret());
        std::fs::write(&path, "short\n").unwrap();
        assert!(secret_file(&path).is_none(), "a short secret is refused");
        assert!(secret_file(&dir.join("no-such-dir/secret")).is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn oidc_needs_all_three_variables() {
        let issuer = (ENV_OIDC_ISSUER, "https://idp.example/realms/x");
        let err = Config::from_lookup(lookup(&with(&[issuer]))).err().unwrap();
        assert_eq!(err, ConfigError::Missing(ENV_OIDC_AUDIENCE));
        let err = Config::from_lookup(lookup(&with(&[issuer, (ENV_OIDC_AUDIENCE, "api")])))
            .err()
            .unwrap();
        assert_eq!(err, ConfigError::Missing(ENV_OIDC_JWKS_URL));
        let c = Config::from_lookup(lookup(&with(&[
            issuer,
            (ENV_OIDC_AUDIENCE, "api"),
            (ENV_OIDC_JWKS_URL, "http://localhost:8081/certs"),
        ])))
        .ok()
        .unwrap();
        let h = c.human_auth.unwrap();
        assert_eq!(h.issuer, "https://idp.example/realms/x");
        assert_eq!(h.audience, "api");
    }

    #[test]
    fn oidc_jwks_url_must_be_http_or_https() {
        for bad in ["ftp://h/x", "not a url", "/relative", "file:///etc/passwd"] {
            let err = Config::from_lookup(lookup(&with(&[
                (ENV_OIDC_ISSUER, "https://idp.example"),
                (ENV_OIDC_AUDIENCE, "api"),
                (ENV_OIDC_JWKS_URL, bad),
            ])))
            .err()
            .unwrap();
            assert_eq!(err, ConfigError::Invalid(ENV_OIDC_JWKS_URL), "{bad}");
        }
    }

    #[test]
    fn dev_auth_on_non_loopback_bind_is_refused() {
        let err = Config::from_lookup(lookup(&with(&[
            (ENV_DEV_AUTH, "1"),
            (ENV_BIND, "0.0.0.0:8080"),
        ])))
        .err()
        .unwrap();
        assert_eq!(err, ConfigError::DevAuthNonLoopback(ENV_BIND));
        assert!(err.to_string().contains(ENV_BIND));
    }

    #[test]
    fn release_build_refuses_dev_auth_without_override() {
        assert_eq!(
            check_release_dev_auth(true, true, false),
            Err(ConfigError::DevAuthInRelease)
        );
        assert!(check_release_dev_auth(true, true, true).is_ok());
        assert!(check_release_dev_auth(true, false, false).is_ok());
        assert!(check_release_dev_auth(false, true, false).is_ok());
    }

    #[test]
    fn dev_auth_on_loopback_is_allowed() {
        for bind in ["127.0.0.1:9000", "[::1]:9000"] {
            let c = Config::from_lookup(lookup(&with(&[(ENV_DEV_AUTH, "1"), (ENV_BIND, bind)])))
                .ok()
                .unwrap();
            assert!(c.dev_auth);
        }
    }

    #[test]
    fn non_loopback_without_dev_auth_is_allowed() {
        let c = Config::from_lookup(lookup(&with(&[(ENV_BIND, "0.0.0.0:8080")])))
            .ok()
            .unwrap();
        assert!(!c.dev_auth);
    }

    #[test]
    fn the_local_key_store_is_only_the_fallback() {
        let c = Config::from_lookup(lookup(&with(&[
            (
                ENV_LOCAL_KEK,
                "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
            ),
            (
                ENV_LOCAL_CHECKPOINT_KEY,
                "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
            ),
        ])))
        .ok()
        .unwrap();
        assert!(c.local_kek.is_some() && c.kms.is_none());
        assert!(c.local_checkpoint.is_some_and(|l| l.ml_dsa_seed.is_none()));

        // OpenBao set: it wraps and signs; the local keys are ignored.
        let c = Config::from_lookup(lookup(&with(&[
            (
                ENV_LOCAL_KEK,
                "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
            ),
            (
                ENV_LOCAL_CHECKPOINT_KEY,
                "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
            ),
            (ENV_OPENBAO_ADDR, "http://127.0.0.1:8200"),
            (ENV_OPENBAO_TOKEN, "tok-hunter4"),
            (ENV_AUDIT_CHECKPOINT_TOKEN, "tok-sign"),
        ])))
        .ok()
        .unwrap();
        assert!(c.kms.is_some() && c.local_kek.is_none());
        assert!(c.audit_checkpoint.is_some() && c.local_checkpoint.is_none());
    }

    #[test]
    fn kms_is_optional_and_needs_a_token_when_set() {
        let c = Config::from_lookup(lookup(&DB)).ok().unwrap();
        assert!(c.kms.is_none());
        let err = Config::from_lookup(lookup(&with(&[(
            ENV_OPENBAO_ADDR,
            "http://127.0.0.1:8200",
        )])))
        .err()
        .unwrap();
        assert_eq!(err, ConfigError::Missing(ENV_OPENBAO_TOKEN));
        let c = Config::from_lookup(lookup(&with(&[
            (ENV_OPENBAO_ADDR, "http://127.0.0.1:8200"),
            (ENV_OPENBAO_TOKEN, "tok-hunter4"),
        ])))
        .ok()
        .unwrap();
        let kms = c.kms.unwrap();
        assert_eq!((kms.key.as_str(), kms.key_version), ("gateway", 1));
        let err = Config::from_lookup(lookup(&with(&[
            (ENV_OPENBAO_ADDR, "http://127.0.0.1:8200"),
            (ENV_OPENBAO_TOKEN, "tok-hunter4"),
            (ENV_OPENBAO_KEY_VERSION, "0"),
        ])))
        .err()
        .unwrap();
        assert_eq!(err, ConfigError::Invalid(ENV_OPENBAO_KEY_VERSION));
        assert!(!err.to_string().contains("hunter"));
    }

    #[test]
    fn aws_kms_needs_a_region_and_excludes_openbao() {
        let arn = "arn:aws:kms:us-east-1:111122223333:key/k";
        assert!(
            Config::from_lookup(lookup(&DB))
                .ok()
                .unwrap()
                .aws_kms
                .is_none()
        );
        let err = Config::from_lookup(lookup(&with(&[(ENV_AWS_KMS_KEY_ARN, arn)])))
            .err()
            .unwrap();
        assert_eq!(err, ConfigError::Missing(ENV_AWS_REGION));
        let c = Config::from_lookup(lookup(&with(&[
            (ENV_AWS_KMS_KEY_ARN, arn),
            (ENV_AWS_REGION, "us-east-1"),
        ])))
        .ok()
        .unwrap();
        assert_eq!(
            c.aws_kms,
            Some(AwsKmsConfig {
                region: "us-east-1".into(),
                key_arn: arn.into(),
                key: "aws".into(),
                key_version: 1,
            })
        );
        let err = Config::from_lookup(lookup(&with(&[
            (ENV_AWS_KMS_KEY_ARN, arn),
            (ENV_AWS_REGION, "us-east-1"),
            (ENV_OPENBAO_ADDR, "http://127.0.0.1:8200"),
            (ENV_OPENBAO_TOKEN, "tok"),
        ])))
        .err()
        .unwrap();
        assert_eq!(err, ConfigError::Invalid(ENV_AWS_KMS_KEY_ARN));
    }

    #[test]
    fn audit_checkpoint_signing_is_optional_and_needs_the_openbao_address() {
        let c = Config::from_lookup(lookup(&DB)).ok().unwrap();
        assert!(c.audit_checkpoint.is_none());
        let err = Config::from_lookup(lookup(&with(&[(
            ENV_AUDIT_CHECKPOINT_TOKEN,
            "tok-hunter9",
        )])))
        .err()
        .unwrap();
        assert_eq!(err, ConfigError::Missing(ENV_OPENBAO_ADDR));
        assert!(!err.to_string().contains("hunter"));
        let c = Config::from_lookup(lookup(&with(&[
            (ENV_OPENBAO_ADDR, "http://127.0.0.1:8200"),
            (ENV_OPENBAO_TOKEN, "tok-hunter4"),
            (ENV_AUDIT_CHECKPOINT_TOKEN, "tok-hunter9"),
        ])))
        .ok()
        .unwrap();
        let ck = c.audit_checkpoint.unwrap();
        assert_eq!(
            (ck.addr.as_str(), ck.key.as_str(), ck.token.expose_secret()),
            ("http://127.0.0.1:8200", "audit-checkpoint", "tok-hunter9")
        );
        let c = Config::from_lookup(lookup(&with(&[
            (ENV_OPENBAO_ADDR, "http://127.0.0.1:8200"),
            (ENV_OPENBAO_TOKEN, "tok-hunter4"),
            (ENV_AUDIT_CHECKPOINT_TOKEN, "tok-hunter9"),
            (ENV_AUDIT_CHECKPOINT_KEY, "other-key"),
        ])))
        .ok()
        .unwrap();
        assert_eq!(c.audit_checkpoint.unwrap().key, "other-key");
    }

    #[test]
    fn terms_need_both_a_plain_version_and_an_address() {
        let c = Config::from_lookup(lookup(&with(&[]))).ok().unwrap();
        assert!(c.terms.is_none());
        let c = Config::from_lookup(lookup(&with(&[
            (ENV_TERMS_VERSION, "2027-02-01"),
            (ENV_TERMS_URL, "https://www.withlocksmith.com/terms/"),
        ])))
        .ok()
        .unwrap();
        assert_eq!(c.terms.unwrap().version, "2027-02-01");
        for (pairs, err) in [
            (
                &[(ENV_TERMS_VERSION, "1")][..],
                ConfigError::Missing(ENV_TERMS_URL),
            ),
            (
                &[(ENV_TERMS_URL, "https://x.test/terms")][..],
                ConfigError::Missing(ENV_TERMS_VERSION),
            ),
            (
                &[
                    (ENV_TERMS_VERSION, "v 1"),
                    (ENV_TERMS_URL, "https://x.test/terms"),
                ][..],
                ConfigError::Invalid(ENV_TERMS_VERSION),
            ),
            (
                &[
                    (ENV_TERMS_VERSION, "1"),
                    (ENV_TERMS_URL, "javascript:alert(1)"),
                ][..],
                ConfigError::Invalid(ENV_TERMS_URL),
            ),
        ] {
            assert_eq!(Config::from_lookup(lookup(&with(pairs))).err(), Some(err));
        }
    }

    #[test]
    fn aws_trust_settings_are_optional_trimmed_and_checked() {
        let c = Config::from_lookup(lookup(&with(&[]))).ok().unwrap();
        assert!(c.aws_trust_principal.is_none() && c.aws_template_url.is_none());
        let c = Config::from_lookup(lookup(&with(&[
            (ENV_AWS_TRUST_PRINCIPAL, ""),
            (ENV_AWS_TEMPLATE_URL, " "),
        ])))
        .ok()
        .unwrap();
        assert!(c.aws_trust_principal.is_none() && c.aws_template_url.is_none());
        let c = Config::from_lookup(lookup(&with(&[
            (
                ENV_AWS_TRUST_PRINCIPAL,
                " arn:aws:iam::111122223333:role/locksmith-gateway ",
            ),
            (
                ENV_AWS_TEMPLATE_URL,
                " https://t.s3.amazonaws.com/role.yaml",
            ),
        ])))
        .ok()
        .unwrap();
        assert_eq!(
            c.aws_trust_principal.as_deref(),
            Some("arn:aws:iam::111122223333:role/locksmith-gateway")
        );
        assert_eq!(
            c.aws_template_url.as_deref(),
            Some("https://t.s3.amazonaws.com/role.yaml")
        );
        let err = Config::from_lookup(lookup(&with(&[(
            ENV_AWS_TRUST_PRINCIPAL,
            "arn:aws:sts::111122223333:assumed-role/gw/session",
        )])))
        .err()
        .unwrap();
        assert_eq!(err, ConfigError::Invalid(ENV_AWS_TRUST_PRINCIPAL));
        let err = Config::from_lookup(lookup(&with(&[(
            ENV_AWS_TEMPLATE_URL,
            "http://t.s3.amazonaws.com/role.yaml",
        )])))
        .err()
        .unwrap();
        assert_eq!(err, ConfigError::Invalid(ENV_AWS_TEMPLATE_URL));
    }

    #[test]
    fn gateway_url_is_optional_must_be_http_and_needs_the_service_token() {
        let c = Config::from_lookup(lookup(&with(&[]))).ok().unwrap();
        assert!(c.gateway_url.is_none());
        let token = (
            ENV_GATEWAY_SERVICE_TOKEN,
            "0123456789abcdef0123456789abcdef",
        );
        let url = (ENV_GATEWAY_URL, "http://127.0.0.1:8080");
        let c = Config::from_lookup(lookup(&with(&[token, url])))
            .ok()
            .unwrap();
        assert_eq!(c.gateway_url.as_deref(), Some("http://127.0.0.1:8080"));
        let err = Config::from_lookup(lookup(&with(&[url]))).err().unwrap();
        assert_eq!(err, ConfigError::Missing(ENV_GATEWAY_SERVICE_TOKEN));
        let err = Config::from_lookup(lookup(&with(&[token, (ENV_GATEWAY_URL, "gw")])))
            .err()
            .unwrap();
        assert_eq!(err, ConfigError::Invalid(ENV_GATEWAY_URL));
    }

    #[test]
    fn the_internal_gateway_url_is_separate_from_the_public_one() {
        let token = (
            ENV_GATEWAY_SERVICE_TOKEN,
            "0123456789abcdef0123456789abcdef",
        );
        let public = (ENV_GATEWAY_URL, "http://localhost:8081");
        let internal = (ENV_GATEWAY_INTERNAL_URL, "http://gateway:8081");
        let c = Config::from_lookup(lookup(&with(&[token, public, internal])))
            .ok()
            .unwrap();
        assert_eq!(c.gateway_url.as_deref(), Some("http://localhost:8081"));
        assert_eq!(
            c.gateway_internal_url.as_deref(),
            Some("http://gateway:8081")
        );
        let err = Config::from_lookup(lookup(&with(&[internal])))
            .err()
            .unwrap();
        assert_eq!(err, ConfigError::Missing(ENV_GATEWAY_SERVICE_TOKEN));
        let err = Config::from_lookup(lookup(&with(&[token, (ENV_GATEWAY_INTERNAL_URL, "gw")])))
            .err()
            .unwrap();
        assert_eq!(err, ConfigError::Invalid(ENV_GATEWAY_INTERNAL_URL));
    }

    #[test]
    fn gateway_service_token_is_optional_and_must_be_long() {
        let c = Config::from_lookup(lookup(&DB)).ok().unwrap();
        assert!(c.gateway_service_token.is_none());
        let c = Config::from_lookup(lookup(&with(&[(ENV_GATEWAY_SERVICE_TOKEN, "")])))
            .ok()
            .unwrap();
        assert!(c.gateway_service_token.is_none());
        for bad in [
            "short-hunter5",
            " hunter5-padded-to-be-long-enough-xx ",
            "hunter5-0123456789abcdef0123456789abcdef,short-hunter5",
        ] {
            let err = Config::from_lookup(lookup(&with(&[(ENV_GATEWAY_SERVICE_TOKEN, bad)])))
                .err()
                .unwrap();
            assert_eq!(err, ConfigError::Invalid(ENV_GATEWAY_SERVICE_TOKEN));
            assert!(!err.to_string().contains("hunter"));
        }
        let c = Config::from_lookup(lookup(&with(&[(
            ENV_GATEWAY_SERVICE_TOKEN,
            "hunter5-0123456789abcdef0123456789abcdef",
        )])))
        .ok()
        .unwrap();
        assert!(c.gateway_service_token.is_some());
        assert!(c.gateway_service_tokens_also_accepted.is_empty());
    }

    #[test]
    fn a_service_token_being_replaced_is_presented_first_and_both_are_accepted() {
        let (new, old) = ("n".repeat(32), "o".repeat(32));
        let both: &'static str = format!("{new},{old}").leak();
        let c = Config::from_lookup(lookup(&with(&[(ENV_GATEWAY_SERVICE_TOKEN, both)])))
            .ok()
            .unwrap();
        assert_eq!(c.gateway_service_token.unwrap().expose_secret(), new);
        assert_eq!(c.gateway_service_tokens_also_accepted.len(), 1);
        assert_eq!(
            c.gateway_service_tokens_also_accepted[0].expose_secret(),
            old
        );
    }

    #[test]
    fn agent_signing_key_is_optional_and_must_be_a_32_byte_seed() {
        let c = Config::from_lookup(lookup(&DB)).ok().unwrap();
        assert!(c.agent_signing_key.is_none());
        for bad in ["hunter8", "aHVudGVyOA", "aHVudGVyOC1ub3QtMzItYnl0ZXM="] {
            let err = Config::from_lookup(lookup(&with(&[(ENV_AGENT_SIGNING_KEY, bad)])))
                .err()
                .unwrap();
            assert_eq!(err, ConfigError::Invalid(ENV_AGENT_SIGNING_KEY));
            assert!(!err.to_string().contains(bad));
        }
        let c = Config::from_lookup(lookup(&with(&[(
            ENV_AGENT_SIGNING_KEY,
            "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A",
        )])))
        .ok()
        .unwrap();
        assert!(c.agent_signing_key.is_some());
    }

    #[test]
    fn invalid_values_name_the_variable_only() {
        let err = Config::from_lookup(lookup(&with(&[(ENV_BIND, "not-an-addr")])))
            .err()
            .unwrap();
        assert_eq!(err, ConfigError::Invalid(ENV_BIND));
        assert!(!err.to_string().contains("not-an-addr"));
        let err = Config::from_lookup(lookup(&with(&[(ENV_DEV_AUTH, "yes")])))
            .err()
            .unwrap();
        assert_eq!(err, ConfigError::Invalid(ENV_DEV_AUTH));
    }
}
