//! Locksmith core service (change b2-rust-core): the internal Rust service the NestJS API
//! calls for audit, token, seal-key and CA-key operations. Never exposed publicly and never
//! returns plaintext vault secrets or key bytes.

pub mod agent_token_api;
pub mod app;
pub mod audit_api;
pub mod audit_event;
pub mod auth;
pub mod ca_key_api;
pub mod checkpoint_api;
pub mod config;
pub mod kms;
pub mod seal_key_api;
pub mod server;
pub mod workload_api;

/// The shared telemetry (`ls-service`), re-exported for `main`.
pub use ls_service::telemetry;
