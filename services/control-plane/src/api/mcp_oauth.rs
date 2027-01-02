//! OAuth sign-in to MCP servers (migration 0157): each user signs in to a server with their own accounts, several if
//! they want, and the agents they connected use those accounts and nobody else's.
//!
//! - `POST /v1/mcp-servers/oauth-flows`: an owner or admin starts signing in to a server they are adding (or whose
//!   sign-in they are changing), by its address or its catalog entry. The server is then saved with
//!   `credential: {auth: "oauth", flow_id}`, and the sign-in becomes that person's own first account.
//! - `POST /v1/mcp-servers/{server_id}/accounts/oauth-flows`: any member adds an account of theirs to a saved server,
//!   or signs in again to one they have.
//! - `GET`, `PATCH`, `DELETE /v1/mcp-servers/{server_id}/accounts...`: the caller's own accounts, never another
//!   user's, not even for an admin. `PUT .../agents/{agent_id}/account` picks the account one of their agents uses;
//!   any other agent of theirs uses the default account.
//!
//! The popup and its steps are the integrations' (`integration_oauth.rs`), with the provider `mcp`. What differs is
//! where the client comes from: the gateway discovers the server's authorization server and registers there
//! (`PUT /internal/v1/oauth-flows/{flow_id}/mcp-client`) instead of using an app from its settings.
//!
//! No token or client secret reaches this API in the clear: it keeps what the gateway (or the admin's browser) sealed
//! to the workspace's key, and nothing here answers a user with one.

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use ls_audit::kind;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::extract::{ApiJson, ApiPath};
use super::integration_oauth::{
    FLOW_WINDOW_SECS, OAuthFlowStarted, REFRESH_LEASE_SECS, RefreshAsk, RefreshLease,
    RefreshedTokenSet, START_WINDOW_SECS, SealedTokenSet, random, state_for, state_hash,
    store_token_set,
};
use super::integrations::{credential_id, names_token};
use super::mcp_servers::{McpServer, ServerAuth, caller_of, load_server, open_to_me, server_url};
use super::responses::{
    CreateErrors, DeleteErrors, InternalReadErrors, InternalWriteErrors, ListErrors, WriteErrors,
};
use super::{created, utc};
use crate::app::AppState;
use crate::audit;
use crate::auth::{OrgBinding, ServiceOrgBinding};
use crate::authz::Permission;
use crate::db::sql::{self, PgConnection, PgRow, Row};
use crate::live::{self, Topic};
use crate::problem::{ApiError, Kind};

/// What [`account_from_row`] reads, from `mcp_server_accounts a`.
macro_rules! account_columns {
    () => {
        "a.id, a.name, a.is_default, a.status, a.signed_in_at, \
         (SELECT o.install_url FROM mcp_oauth_clients o WHERE o.id = a.client_id) AS install_url"
    };
}

macro_rules! client_columns {
    () => {
        "o.issuer, o.authorization_endpoint, o.token_endpoint, o.client_id AS oauth_client_id, o.token_auth, \
         o.secret_credential_id, o.scope, o.resource, o.iss_required, o.redirect_uri, o.source"
    };
}

mod accounts;
mod client;
mod finish;
mod start;

pub use accounts::*;
pub use client::*;
pub(crate) use finish::*;
pub use start::*;

/// The provider of an MCP server's sign-in, in `integration_oauth_flows` and `integration_credentials`. No manifest
/// has this id, so no connection ever offers or names one.
pub const PROVIDER: &str = "mcp";
/// Most accounts one user keeps at one server.
pub const MAX_ACCOUNTS: i64 = 20;
/// How long a finished sign-in may wait for its server to be saved. Shorter than [`UNCLAIMED_SECS`].
const CLAIM_WINDOW_SECS: f64 = 3000.0;
/// How long a token set or client secret nothing names is kept.
const UNCLAIMED_SECS: f64 = 3600.0;

#[cfg(test)]
mod tests;
