//! Ends critical flow runs (`ls-flows`) from the API's own error types, so a call site stays one
//! line. Only fixed text reaches the failure event: an error kind's slug and title, or a database
//! error's class and SQLSTATE code, never a statement, a parameter or a database message.

use ls_flows::FlowGuard;

use crate::db::sql;
use crate::problem::ApiError;

/// Ends `flow` by an API result: a server error (5xx) is a failure; any other error is the
/// caller's (validation, not found, forbidden, conflict), a refusal.
pub(crate) fn end_api<T>(flow: FlowGuard, result: &Result<T, ApiError>) {
    match result {
        Ok(_) => flow.ok(),
        Err(e) if e.kind.status().is_server_error() => {
            flow.fail_with(e.kind.slug(), &e.kind.title());
        }
        Err(e) => flow.refused(e.kind.slug()),
    }
}

/// Fails `flow` with a database error: its class as `error.type`, its SQLSTATE code (when the
/// database gave one) as the message.
pub(crate) fn fail_sql(flow: &FlowGuard, e: &sql::Error) {
    let class = match e {
        sql::Error::Database(_) => "database",
        sql::Error::PoolTimedOut => "pool_timed_out",
        sql::Error::PoolClosed => "pool_closed",
        sql::Error::Io(_) => "io",
        sql::Error::Tls(_) => "tls",
        sql::Error::Protocol(_) => "protocol",
        sql::Error::RowNotFound => "row_not_found",
        sql::Error::Configuration(_) => "configuration",
        _ => "other",
    };
    match e.as_database_error().and_then(|d| d.code()) {
        Some(code) => flow.fail_with(class, &format_args!("database error {code}")),
        None => flow.fail_with(class, &format_args!("database error ({class})")),
    }
}
