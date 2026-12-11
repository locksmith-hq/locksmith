//! Locksmith control-plane API service.

pub use ls_agent_token as agent_token;
pub mod agent_profile;
pub mod agent_rights;
pub mod announcements;
pub mod api;
pub mod app;
pub mod audit;
pub mod auth;
pub mod caller;
pub mod checkpoint;
pub mod client_product;
pub mod config;
pub mod db;
pub mod enrollment;
pub mod gateway_binding_spec;
pub mod install;
pub mod invite_token;
pub mod issuer_admin;
pub mod kms;
pub mod mcp_access;
pub mod mcp_catalog;
pub mod mcp_endpoint;
pub mod mcp_store;
pub mod mcp_tools;
pub mod migrate;
pub mod notify;
pub mod oauth_clients;
pub mod plans;
pub mod policy;
pub mod problem;
pub mod project_access;
pub mod public_id;
pub mod public_id_layer;
pub mod reset_link;
pub mod seal_keys;
pub mod second_step;
pub mod server;
pub mod service_catalog;
pub mod share_rewrap;
pub mod sign_in_policy;
pub mod sign_in_reset;
pub mod sync_run;
pub mod users;

// Moved to `ls-service` (shared with the gateway); re-exported so paths stay the same.
pub use ls_oidc_verify::workload;
pub use ls_service::{readiness, telemetry};
