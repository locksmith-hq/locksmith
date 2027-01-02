//! The environment variables the gateway reads.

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
