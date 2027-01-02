//! The environment variables the API reads.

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
