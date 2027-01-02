//! Locksmith gateway: the service that holds the decrypt capability and relays HTTP calls with
//! a secret injected, so the caller never holds the value (S3).
//!
//! Modules: [`config`], [`auth`] (agent tokens verified through the control plane's JWKS),
//! [`grants`] (`GET /v1/grants`), [`decrypt`] (material fetch, DEK unwrap and cache, open), [`egress`]
//! (host allowlist, address guard, pinned client), [`internal_hosts`] (the internal hosts a self-hosted install may reach), [`relay`] (`POST /v1/relay`: inject, call,
//! redact), [`pg`] (the Postgres listener, D3), [`mcp_endpoint`] (`/mcp`, the agent MCP server), [`short_lived`] (the MCP short-lived credentials `/v1/relay` accepts), [`aws`] (`POST /v1/aws/credentials`: short-lived STS credentials, D2), [`audit`] (relay events in the org's audit ledger), [`app`] (the router).

pub mod access_requests;
pub mod agent_access;
mod answer;
pub mod app;
pub mod approvals;
pub mod audit;
pub mod auth;
pub mod aws;
pub mod aws_calls;
pub mod aws_policy;
pub mod aws_role;
pub mod aws_sign;
pub mod bindings_publish;
pub mod client_credentials;
pub mod client_meta;
pub mod cluster_rewrap;
pub mod config;
pub mod credential;
pub mod decrypt;
pub mod delivery;
pub mod egress;
pub mod gcp_calls;
pub mod gcp_credentials;
pub mod gcp_key;
pub mod gcp_trust;
pub mod git;
mod git_push;
pub mod github_app;
pub mod github_app_setup;
pub mod grants;
pub mod http_auth;
pub mod http_client;
pub mod internal_hosts;
pub mod internal_route;
pub mod kms;
pub mod mcp_accounts;
pub mod mcp_apps;
pub mod mcp_check;
pub mod mcp_clients;
pub mod mcp_endpoint;
pub mod mcp_oauth;
pub mod mcp_registry;
pub mod mcp_settings;
pub mod mcp_skills;
mod mcp_tools;
pub mod mcp_upstream;
pub mod oauth_broker;
pub mod oauth_proxy;
pub mod org_app;
pub mod pg;
pub mod pin;
pub mod pki_sign;
pub mod rate_limit;
pub mod read_rewrap;
pub mod relay;
pub mod reseal;
pub mod scan_match;
pub mod seal_versions;
pub mod server;
pub mod session;
pub mod share_rewrap;
pub mod short_lived;
pub mod short_lived_redis;
pub mod ssh_sign;
pub mod ssm_env;
pub mod sync_import;
pub mod sync_run;
pub mod tenants;
#[cfg(test)]
mod test_capture;
pub mod ttl;
pub mod upkeep;
pub mod version_restore;
pub mod workload_issuer;
