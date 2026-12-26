//! The MCP tool `query_database`: one statement on a database the agent has access to.
//!
//! The way in is the listener's ([`super::access`]): the same grant, limits, address guard, approval and credential, the
//! same events in the audit log, and the same watch that ends a session whose access is taken away. The agent never
//! gets the password: the gateway signs in, and cuts the password out of whatever the server answers.
//!
//! Each call is a connection of its own, so nothing an agent sets reaches its next call.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use ls_redact::{MIN_ENCODED_LEN, Redactor, Secret};
use rmcp::ErrorData as McpError;
use rmcp::model::{CallToolResult, JsonObject};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::Semaphore;
use tracing::Instrument as _;

use super::access::{self, Denied, Recorded};
use super::client::{PgClientError, sign_in};
use super::query::{
    Answer, MAX_ROWS, QueryError, STATEMENT_TIMEOUT, ServerError, Statement, Truncated,
};
use super::upstream::{Connector, Target};
use crate::auth::AgentIdentity;
use crate::relay::Relay;

/// The rows of an answer when the agent asks for no number.
const DEFAULT_ROWS: u32 = 100;
/// The longest statement.
const MAX_SQL: usize = 100 * 1024;
/// Queries of one workspace that run at once on this gateway.
const MAX_RUNNING: usize = 16;
/// The checks and the credential, a login made for the agent included.
const CHECK_TIMEOUT: Duration = Duration::from_secs(20);
/// The longest a call may take in all. The agent's token was valid when it began.
const SESSION_TIMEOUT: Duration = Duration::from_secs(90);

/// What the tool needs beside the relay: how to connect, and how much runs at once.
pub struct Databases {
    connector: Arc<Connector>,
    slots: Arc<Semaphore>,
    watch_interval: Duration,
}

impl Databases {
    pub fn new(connector: Arc<Connector>) -> Self {
        Self {
            connector,
            slots: Arc::new(Semaphore::new(MAX_RUNNING)),
            watch_interval: crate::agent_access::HEARTBEAT,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Args {
    database: String,
    sql: String,
    max_rows: Option<u32>,
    #[serde(default)]
    write: bool,
}

/// Why there is no answer.
enum Failure {
    Denied(Denied),
    /// The database is saved as one that agents only read.
    ReadOnly,
    /// The password is too short to be found in an answer.
    ShortPassword,
    NotRecorded,
    Connect(PgClientError),
    Query(QueryError),
    /// The agent's access ended while the statement ran.
    Ended,
}

pub(crate) async fn query_database(
    relay: &Arc<Relay>,
    agent: &AgentIdentity,
    args: Option<JsonObject>,
) -> Result<CallToolResult, McpError> {
    let args: Args = serde_json::from_value(Value::Object(args.unwrap_or_default()))
        .map_err(|_| McpError::invalid_params("invalid arguments", None))?;
    let rows = args.max_rows.unwrap_or(DEFAULT_ROWS);
    if !(1..=MAX_ROWS).contains(&rows)
        || args.sql.len() > MAX_SQL
        || args.sql.trim().is_empty()
        || args.sql.contains('\0')
    {
        return Err(McpError::invalid_params("invalid arguments", None));
    }
    let Some(databases) = relay.databases().cloned() else {
        return Ok(refusal(
            "unavailable",
            503,
            "This gateway runs no database queries.",
        ));
    };
    // A hold that stops the relay stops this use of a key too.
    if let Err(e) = relay.auth().check_relay().await {
        tracing::info!(reason = e.as_str(), "database query refused by a hold");
        return Ok(match e {
            crate::auth::AuthError::Held => refusal(
                "workspace_held",
                403,
                "A hold on this workspace stops agents from using its keys. The Locksmith console says why.",
            ),
            _ => refusal("unavailable", 503, "Try again in a moment."),
        });
    }
    let Ok(slot) = databases.slots.clone().try_acquire_owned() else {
        return Ok(refusal(
            "too_many_queries",
            429,
            "Too many database queries of this workspace are running. Send this one again when others have ended.",
        ));
    };
    let write = args.write;
    // On its own task: a client that hangs up does not cut the session off before its end is in the audit log.
    let (relay, agent) = (relay.clone(), *agent);
    let meta = crate::client_meta::current().unwrap_or_default();
    let work = async move {
        let done = run(&relay, &databases, agent, &args, rows).await;
        drop(slot);
        done
    };
    let work = crate::client_meta::scope(meta, work).in_current_span();
    let Ok(done) = tokio::spawn(work).await else {
        return Ok(refusal("internal", 500, "The query was not run."));
    };
    Ok(match done {
        Ok(answer) => CallToolResult::structured(answered(answer, write)),
        Err(failure) => failed(failure),
    })
}

async fn run(
    relay: &Relay,
    databases: &Databases,
    agent: AgentIdentity,
    args: &Args,
    max_rows: u32,
) -> Result<Answer, Failure> {
    let ends = time::OffsetDateTime::now_utc() + SESSION_TIMEOUT;
    let checked = access::check(
        relay,
        agent,
        ends.unix_timestamp(),
        &args.database,
        BTreeMap::new(),
    );
    let session = tokio::time::timeout(CHECK_TIMEOUT, checked)
        .await
        .map_err(|_| Failure::Denied(Denied::Unreachable))?
        .map_err(Failure::Denied)?;
    if args.write && session.binding.read_only {
        return Err(Failure::ReadOnly);
    }
    if session.password.expose().len() < MIN_ENCODED_LEN {
        return Err(Failure::ShortPassword);
    }
    let recorded = Recorded::open(relay, &session)
        .await
        .map_err(|_| Failure::NotRecorded)?;
    let target = Target {
        addrs: session.addrs.clone(),
        host: session.binding.host.clone(),
        tls: session.binding.tls,
    };
    let statement = Statement {
        sql: &args.sql,
        max_rows,
        timeout: STATEMENT_TIMEOUT,
        write: args.write,
    };
    let served = async {
        let client = sign_in(
            &databases.connector,
            &target,
            &session.binding.database,
            &session.user,
            &session.password,
        )
        .await
        .map_err(Failure::Connect)?;
        client
            .query(&statement, &session.stats)
            .await
            .map_err(Failure::Query)
    };
    let done = recorded
        .run(databases.watch_interval, served)
        .await
        .unwrap_or(Err(Failure::Ended));
    let redactor = Redactor::new(&[Secret::new("pg-password", session.password.expose())]);
    match done {
        Ok(answer) => Ok(clean_answer(answer, &redactor)),
        Err(Failure::Query(QueryError::Server(e))) => Err(Failure::Query(QueryError::Server(
            clean_error(e, &redactor),
        ))),
        Err(e) => Err(e),
    }
}

/// `text` without the database password.
fn clean(text: String, redactor: &Redactor) -> String {
    if redactor.find(text.as_bytes()).is_empty() {
        return text;
    }
    String::from_utf8_lossy(&redactor.redact_all(text.as_bytes())).into_owned()
}

fn clean_answer(answer: Answer, r: &Redactor) -> Answer {
    let row = |row: Vec<Option<String>>| row.into_iter().map(|v| v.map(|v| clean(v, r))).collect();
    Answer {
        columns: answer.columns.into_iter().map(|c| clean(c, r)).collect(),
        rows: answer.rows.into_iter().map(row).collect(),
        ..answer
    }
}

fn clean_error(e: ServerError, r: &Redactor) -> ServerError {
    ServerError {
        message: clean(e.message, r),
        detail: e.detail.map(|t| clean(t, r)),
        hint: e.hint.map(|t| clean(t, r)),
        ..e
    }
}

fn answered(answer: Answer, write: bool) -> Value {
    // `INSERT 0 3`, `UPDATE 3`: the last word is the number of rows. `SELECT 3` counts what it read.
    let affected = answer
        .command
        .as_deref()
        .filter(|_| write)
        .filter(|c| !c.starts_with("SELECT"))
        .and_then(|c| c.rsplit(' ').next())
        .and_then(|n| n.parse::<u64>().ok());
    json!({
        "columns": answer.columns,
        "row_count": answer.rows.len(),
        "rows": answer.rows,
        "truncated_by": answer.truncated.map(|t| match t {
            Truncated::Rows => "rows",
            Truncated::Size => "size",
        }),
        "command": answer.command,
        "rows_affected": affected,
        "saved": write,
    })
}

/// A refusal with a fixed sentence for the agent and its user.
fn refusal(code: &str, status: u16, message: &str) -> CallToolResult {
    ls_mcp_server::error_result(
        json!({"error": {"code": code, "status": status, "message": message}}),
    )
}

fn failed(failure: Failure) -> CallToolResult {
    let (code, status, message) = match failure {
        Failure::Denied(d) => return denied(d),
        Failure::ReadOnly => (
            "read_only_database",
            403,
            "This database is saved in Locksmith as one that agents only read, so nothing was run. Send the query \
             without write, or tell your user that a change needs another database entry.",
        ),
        Failure::ShortPassword => (
            "secret_too_short",
            409,
            "The database password is shorter than 8 characters, too short for the gateway to keep out of answers, so \
             nothing was run. Tell your user to set a longer one.",
        ),
        Failure::NotRecorded => (
            "audit_unavailable",
            503,
            "The audit log could not record the session, so the query was not run.",
        ),
        Failure::Connect(PgClientError::SignIn(_)) => (
            "sign_in_refused",
            409,
            "The database refused the saved user or password. Tell your user to check them in Locksmith.",
        ),
        Failure::Connect(_) => return denied(Denied::Unreachable),
        Failure::Ended => (
            "access_ended",
            403,
            "This agent's access to the database ended while the query ran. Nothing it changed was saved, unless the \
             access ended in the very moment of saving.",
        ),
        Failure::Query(e) => match e {
            QueryError::Server(e) => return server_error(e),
            QueryError::Copy => (
                "copy_refused",
                400,
                "COPY to or from the client is not possible here. Use SELECT or INSERT.",
            ),
            QueryError::Superuser => (
                "superuser_refused",
                403,
                "The saved database user is a superuser, which could reach the server's files and programs. Tell your \
                 user to save a user with only the rights this agent needs.",
            ),
            QueryError::Timeout => (
                "query_timeout",
                408,
                "The query ran for more than 30 seconds and was stopped. Nothing was saved. Narrow it down.",
            ),
            QueryError::Broken => (
                "connection_lost",
                502,
                "The connection to the database broke. Nothing was saved.",
            ),
            QueryError::Unknown => (
                "outcome_unknown",
                409,
                "The connection broke while the changes were being saved. Read the data to see whether they are there \
                 before you send this again.",
            ),
        },
    };
    refusal(code, status, message)
}

fn denied(d: Denied) -> CallToolResult {
    let (code, status, message) = match d {
        Denied::Unknown => (
            "unknown_database",
            404,
            "No database here has that name, or your access to it has ended. list_my_keys gives the name of each \
             database you can use, as database.",
        ),
        Denied::NoGrant => (
            "no_grant",
            403,
            "This agent has no access to that database. A user gives it in the Locksmith console.",
        ),
        Denied::NotPermitted => (
            "denied",
            403,
            "The gateway does not connect to that database's address, or its login was refused.",
        ),
        Denied::GrantsUnavailable => ("grants_unavailable", 502, "Try again in a moment."),
        Denied::Unreachable => (
            "upstream_unreachable",
            502,
            "The gateway could not reach the database. Nothing was run.",
        ),
        Denied::Held(refused) => {
            let mut error = json!({
                "code": refused.slug,
                "status": refused.status().as_u16(),
                "message": refused.line(
                    "This database",
                    "Once a person approves it, send the same call again.",
                ),
            });
            if let Some(id) = refused.approval_id {
                error["approval_id"] = id.into();
            }
            if let Some(url) = refused.approval_url {
                error["approval_url"] = url.into();
            }
            return ls_mcp_server::error_result(json!({ "error": error }));
        }
    };
    refusal(code, status, message)
}

/// The server's own words, which the agent needs to fix its statement.
fn server_error(e: ServerError) -> CallToolResult {
    const READ_ONLY: &str = "25006";
    const STOPPED: &str = "57014";
    const NOT_IN_A_TRANSACTION: &str = "25001";
    if e.code == STOPPED {
        tracing::debug!(
            timeout_secs = STATEMENT_TIMEOUT.as_secs(),
            "database query stopped"
        );
        return failed(Failure::Query(QueryError::Timeout));
    }
    let next_step = match e.code.as_str() {
        READ_ONLY => Some(
            "Queries only read unless you send write: true. Ask your user first when you are not sure they want the change.",
        ),
        NOT_IN_A_TRANSACTION => {
            Some("Each query runs in a transaction, which this statement does not allow.")
        }
        _ => None,
    };
    let mut error = json!({
        "code": "query_failed",
        "status": 400,
        "sqlstate": e.code,
        "message": e.message,
    });
    for (name, text) in [
        ("detail", e.detail),
        ("hint", e.hint),
        ("next_step", next_step.map(str::to_owned)),
    ] {
        if let Some(text) = text {
            error[name] = text.into();
        }
    }
    if let Some(p) = e.position {
        error["position"] = p.into();
    }
    ls_mcp_server::error_result(json!({ "error": error }))
}

#[cfg(test)]
#[path = "tool_tests.rs"]
mod tests;
