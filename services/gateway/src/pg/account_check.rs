//! What a saved database user can do, before an agent signs in as it.
//!
//! `POST /internal/v1/database-checks/{secret_id}/run`, called by the control plane with the gateway service token and
//! the org header when a user tests a database. The request names only the secret: the gateway reads the binding back
//! from the control plane, so a caller holding the token cannot point a workspace's password at an address of its
//! choosing. It then signs in as an agent's query would, with the same address guard, and asks the server's own
//! catalogs what the user may do. It reads no table of the workspace and changes nothing.
//!
//! The answer is a list of rights and counts, or a fixed slug: never the server's own text, a name or the password.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::client::{PgClient, PgClientError, PgClients, PgServer, Row};
use crate::config::PgTls;
use crate::credential;
use crate::decrypt::{CacheSettings, ControlPlane, Decryptor, DekCache, Unwrapper};
use crate::tenants::BindingsSource;

/// The route, relative to the gateway's root.
pub const PATH: &str = "/internal/v1/database-checks/{secret_id}/run";
/// The longest a check may take. The control plane waits a little longer.
const CHECK_LIMIT: Duration = Duration::from_secs(20);

/// Read-only, short, and with names that mean the server's own whatever the user's `search_path` says.
const BEGIN: &str =
    "BEGIN READ ONLY; SET LOCAL statement_timeout = '10s'; SET LOCAL search_path = pg_catalog";

/// One row of `t`, `f` and counts. The rights of a role the user may take on count as the user's own.
const RIGHTS: &str = "\
WITH mine AS (
  SELECT * FROM pg_roles WHERE pg_has_role(oid, 'MEMBER')
), tables AS (
  SELECT EXISTS (SELECT FROM mine m WHERE has_schema_privilege(m.oid, n.oid, 'USAGE')
           AND has_any_column_privilege(m.oid, c.oid, 'SELECT')) AS readable,
         EXISTS (SELECT FROM mine m WHERE has_schema_privilege(m.oid, n.oid, 'USAGE')
           AND (m.oid = c.relowner OR has_table_privilege(m.oid, c.oid, 'DELETE, TRUNCATE')
             OR has_any_column_privilege(m.oid, c.oid, 'INSERT, UPDATE'))) AS writable
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f') AND n.nspname <> 'information_schema' AND n.nspname !~ '^pg_'
)
SELECT (SELECT rolsuper FROM mine WHERE rolname = current_user),
       (SELECT bool_or(rolsuper AND rolname <> current_user) FROM mine),
       (SELECT bool_or(rolcreaterole) FROM mine),
       (SELECT bool_or(rolcreatedb) FROM mine),
       (SELECT bool_or(rolbypassrls) FROM mine),
       (SELECT bool_or(rolreplication) FROM mine),
       (SELECT coalesce(bool_or(rolname IN
          ('pg_read_server_files', 'pg_write_server_files', 'pg_execute_server_program')), false) FROM mine),
       (SELECT count(*) FILTER (WHERE readable) FROM tables),
       (SELECT count(*) FILTER (WHERE writable) FROM tables)";

/// What the route needs. No `Debug`: the control-plane client holds the token.
#[derive(Clone)]
pub struct AccountCheckState {
    pub control_plane: Arc<ControlPlane>,
    pub unwrapper: Arc<dyn Unwrapper>,
    pub databases: Arc<PgClients>,
    /// A fixed-org gateway serves only its own org; the shared gateway serves every org.
    pub fixed_org: Option<Uuid>,
    /// Tests only: the server has no TLS.
    pub local_test_database: bool,
}

/// What the database user may do.
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct Account {
    /// Itself: being a member of a superuser role does not count, because `query_database` lets that user in.
    pub superuser: bool,
    /// May switch to another role that is a superuser.
    pub become_superuser: bool,
    /// May make users and change their rights.
    pub create_role: bool,
    pub create_db: bool,
    /// Row-level security does not hold it back.
    pub bypass_rls: bool,
    pub replication: bool,
    /// May read or write the server's files or run its programs.
    pub server_files: bool,
    /// Tables and views it can read, at least one column of each.
    pub readable: u64,
    /// Tables and views it can change, or owns.
    pub writable: u64,
}

/// The answer: the rights, or why there are none to tell.
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct Checked {
    pub secret_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<Account>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub fn router(state: AccountCheckState) -> Router {
    Router::new().route(PATH, post(run)).with_state(state)
}

async fn run(
    State(state): State<AccountCheckState>,
    Path(secret_id): Path<Uuid>,
    headers: HeaderMap,
) -> Response {
    let org = match state
        .control_plane
        .admit_internal(state.fixed_org, &headers)
    {
        Ok(org) => org,
        Err(status) => return status.into_response(),
    };
    let outcome = tokio::time::timeout(CHECK_LIMIT, carry_out(&state, org, secret_id))
        .await
        .unwrap_or(Err("timeout"));
    tracing::info!(
        org_id = %org,
        secret_id = %secret_id,
        outcome = outcome.as_ref().err().copied().unwrap_or("ok"),
        "database user checked"
    );
    let (account, error) = match outcome {
        Ok(account) => (Some(account), None),
        Err(code) => (None, Some(code.to_owned())),
    };
    Json(Checked {
        secret_id,
        account,
        error,
    })
    .into_response()
}

async fn carry_out(
    state: &AccountCheckState,
    org: Uuid,
    secret_id: Uuid,
) -> Result<Account, &'static str> {
    let bindings = state
        .control_plane
        .bindings(org)
        .await
        .map_err(|_| "unavailable")?;
    let binding = bindings
        .pg
        .iter()
        .find(|b| b.secret_id == secret_id)
        .ok_or("not_found")?;
    let decryptor = Decryptor::new(
        org,
        Arc::new(state.control_plane.for_org(org)),
        state.unwrapper.clone(),
        Arc::new(DekCache::new(CacheSettings::default())),
    );
    let login = credential::stored(&decryptor, binding)
        .await
        .map_err(|_| "password_unavailable")?;
    let server = PgServer {
        host: binding.host.clone(),
        port: binding.port,
        tls: if state.local_test_database {
            PgTls::Disable
        } else {
            binding.tls
        },
    };
    let mut client = state
        .databases
        .open(&server, &binding.database, &login.user, &login.password)
        .await
        .map_err(slug)?;
    let account = rights(&mut client).await;
    client.close().await;
    account
}

async fn rights(client: &mut PgClient) -> Result<Account, &'static str> {
    client.run(BEGIN).await.map_err(slug)?;
    let rows = client.run(RIGHTS).await.map_err(slug)?;
    rows.first().and_then(account).ok_or("failed")
}

fn account(row: &Row) -> Option<Account> {
    let text = |i: usize| row.get(i)?.as_deref();
    let flag = |i| text(i).map(|v| v == "t");
    let count = |i| text(i)?.parse().ok();
    Some(Account {
        superuser: flag(0)?,
        become_superuser: flag(1)?,
        create_role: flag(2)?,
        create_db: flag(3)?,
        bypass_rls: flag(4)?,
        replication: flag(5)?,
        server_files: flag(6)?,
        readable: count(7)?,
        writable: count(8)?,
    })
}

fn slug(e: PgClientError) -> &'static str {
    const NO_SUCH_DATABASE: &str = "3D000";
    /// `statement_timeout` ran out: the server has very many tables or roles.
    const QUERY_CANCELED: &str = "57014";
    match e {
        PgClientError::Address => "address_refused",
        PgClientError::Unreachable => "unreachable",
        PgClientError::SignIn(Some(code)) if code.as_str() == NO_SUCH_DATABASE => {
            "database_missing"
        }
        PgClientError::SignIn(_) => "sign_in_refused",
        PgClientError::Statement(code) if code.as_str() == QUERY_CANCELED => "timeout",
        PgClientError::Statement(_) | PgClientError::Broken => "failed",
    }
}

#[cfg(test)]
#[path = "account_check_tests.rs"]
mod tests;
