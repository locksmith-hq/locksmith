//! Secrets-provider integrations (roadmap docs/design/secrets-provider-integrations.md, slices IN3 and IN4).
//!
//! - `GET /v1/integrations/providers`: the built-in providers (`ls_providers::registry`), with the fields a
//!   connection and a sync ask for. Anyone signed in may read it.
//! - Connections: how Locksmith signs in to another system, for the workspace (no project: owners and admins manage
//!   it) or for one project. A secret sign-in field names a token
//!   typed in the connect dialog and sealed in the browser for the project (`{"credential_ref": ...}`,
//!   `integration_credentials`), or a secret of the same project (`{"secret_id": ...}`); the value stays sealed and
//!   only the gateway opens it when it signs in.
//!   Fields that are not secret are plain (`{"text": ...}`), like the provider's settings (`config`).
//! - Syncs: one environment of the project copied one way to a place in that system (`scope`). The gateway runs
//!   them ([`crate::sync_run`]); this API records the result: a state, a short error code and counts.
//!
//! Only those who manage the project (workspace owners and admins, the project's admins) see and change a project's
//! connections and syncs, and run them. Nothing here reads, logs or returns a value; the ledger gets
//! `integration.*` events with ids and the provider only.

use std::collections::{BTreeMap, BTreeSet};

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use ls_providers::Manifest;
use ls_providers::manifest::{Adapter, Field, Granularity};
use ls_providers::runtime::{Deletion, Existing};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx_core::sql_str::AssertSqlSafe;
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::extract::{ApiJson, ApiPath, ApiQuery};
use super::responses::{CreateErrors, DeleteErrors, ListErrors, ReadErrors, WriteErrors};
use super::{created, utc};
use crate::app::AppState;
use crate::audit::{self, IntegrationFacts, RunCounts};
use crate::auth::{OrgBinding, ServiceOrgBinding};
use crate::authz::Permission;
use crate::db::Database;
use crate::db::sql::{self, PgConnection, PgRow, Row};
use crate::live::{self, Topic};
use crate::policy;
use crate::problem::{ApiError, Kind};
use crate::project_access::Access;
use crate::sync_run::{RunError, RunReport};
use ls_audit::Actor;

/// Why a sync that stopped without a result did: which of the three it was doing. A removal says so, because running the
/// sync again would write its keys back.
macro_rules! stopped_as {
    ($row:literal) => {
        concat!(
            "CASE WHEN ",
            $row,
            ".importing IS NOT NULL THEN 'import_interrupted' \
                  WHEN ",
            $row,
            ".removing THEN 'removal_interrupted' ELSE 'interrupted' END"
        )
    };
}

mod connection_changes;
mod connections;
mod credentials;
mod imports;
mod providers;
mod runs;
mod spec;
mod syncs;
mod verify;

pub use connection_changes::*;
pub use connections::*;
pub use credentials::*;
pub use imports::*;
pub use providers::*;
pub use runs::*;
pub use spec::*;
pub use syncs::*;
pub use verify::*;

const MAX_FIELD_CHARS: usize = 2000;
const MAX_AFFIX_CHARS: usize = 64;
/// Most entries a sync's report keeps by name.
const MAX_REPORT_NAMES: usize = 200;
/// Most connections or syncs one list returns.
const MAX_LIST: i64 = 500;

#[cfg(test)]
mod tests;
