//! Diagnostics (observability design, "On-premise: the organization controls its own logs"):
//! `GET /v1/admin/diagnostics/logs` searches the API process's ring of recent log events, and
//! `GET /v1/admin/diagnostics/logs/export` downloads what the same filters find as NDJSON, OTLP
//! JSON or CSV. Both need the `diagnostics.export` permission (owners and admins), and every
//! export is an audit-ledger event (`diagnostics.logs_exported`: who, when, the time range, the
//! format and the size; never a log line). Reading the logs is recorded too
//! (`diagnostics.logs_viewed`), at most once every [`VIEW_AUDIT_EVERY`] per person and process,
//! so paging through them is one ledger event and not one per page.
//!
//! The ring is per process: it holds what this API process logged since it started, up to
//! `LOCKSMITH_LOG_RING_SIZE` events (10,000 by default). The gateway and the core keep their own
//! rings, which these routes do not read yet. The routes exist only on a self-hosted install
//! with one workspace ([`AppState::with_diagnostics`]); on a shared install they answer `404`,
//! because one process's logs belong to every workspace on it.
//!
//! Every record was redacted when it was logged, and an export scans each one a second time
//! before it leaves ([`diagnostics::rescan_all`]). Logs are operational data: ids in them are
//! the install's own (uuids), not public ids, so these routes are outside the public-id layer.

use axum::Json;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};
use ls_service::telemetry::diagnostics::{self, ExportFormat, LogQuery};
use ls_service::telemetry::{LogRecord, Redactor, Severity};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use utoipa::{IntoParams, ToSchema};

use super::audit_append;
use super::extract::ApiQuery;
use super::responses::ListErrors;
use crate::app::AppState;
use crate::audit::{LogExport, diagnostics_logs_exported, diagnostics_logs_viewed};
use crate::auth::OrgBinding;
use crate::authz::Permission;
use crate::problem::ApiError;

/// The path prefix of these routes (kept out of the public-id layer).
pub const PATH_PREFIX: &str = "/v1/admin/diagnostics/";
/// The default and largest page.
const DEFAULT_LIMIT: usize = 100;
const MAX_LIMIT: usize = 500;
/// The longest text filter, and the longest id filter.
const MAX_TEXT: usize = 200;
const MAX_ID: usize = 128;

/// Declares a query struct with the filters both routes take (all optional; together they
/// narrow, AND) and the route's own fields.
macro_rules! log_params {
    ($(#[$m:meta])* $name:ident { $($(#[$fm:meta])* $field:ident: $ty:ty,)* }) => {
        $(#[$m])*
        #[derive(Debug, Default, Deserialize, IntoParams)]
        #[serde(deny_unknown_fields)]
        #[into_params(parameter_in = Query)]
        pub struct $name {
            /// RFC 3339; events at or after it.
            from: Option<String>,
            /// RFC 3339; events before it.
            to: Option<String>,
            /// Levels, comma-separated: `trace`, `debug`, `info`, `warn`, `error`, `critical`.
            level: Option<String>,
            /// The service that logged it (`service.name`), exactly.
            service: Option<String>,
            /// The critical flow (`critical_flow` attribute), exactly, e.g. `secret.read`.
            flow: Option<String>,
            /// The trace id, 32 hex digits.
            trace_id: Option<String>,
            /// The console session id (`session_id` attribute), exactly.
            session_id: Option<String>,
            /// Text to find, case-insensitive, in the message or any attribute value. At most 200 characters.
            q: Option<String>,
            $($(#[$fm])* $field: $ty,)*
        }

        impl $name {
            fn filters(&mut self) -> LogFilters {
                LogFilters {
                    from: self.from.take(),
                    to: self.to.take(),
                    level: self.level.take(),
                    service: self.service.take(),
                    flow: self.flow.take(),
                    trace_id: self.trace_id.take(),
                    session_id: self.session_id.take(),
                    q: self.q.take(),
                }
            }
        }
    };
}

log_params!(LogSearchParams {
    /// Page size, 1 to 500 (default 100).
    limit: Option<u32>,
    /// Opaque cursor: the `next` value of the previous page.
    cursor: Option<String>,
});

log_params!(LogExportParams {
    /// `ndjson` (one JSON record per line, the default), `otlp-json` (an OTLP/JSON logs request) or `csv`.
    format: Option<String>,
});

/// The filters, as the query sent them.
#[derive(Debug, Default)]
struct LogFilters {
    from: Option<String>,
    to: Option<String>,
    level: Option<String>,
    service: Option<String>,
    flow: Option<String>,
    trace_id: Option<String>,
    session_id: Option<String>,
    q: Option<String>,
}

fn time_param(name: &str, v: Option<&String>) -> Result<Option<OffsetDateTime>, ApiError> {
    v.map(|v| {
        OffsetDateTime::parse(v, &Rfc3339)
            .map_err(|_| ApiError::validation(format!("`{name}` must be an RFC 3339 time")))
    })
    .transpose()
}

fn id_param(name: &str, v: Option<String>) -> Result<Option<String>, ApiError> {
    let v = v.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
    if let Some(s) = &v
        && (s.len() > MAX_ID || s.chars().any(char::is_control))
    {
        return Err(ApiError::validation(format!(
            "`{name}` must be at most {MAX_ID} characters"
        )));
    }
    Ok(v)
}

impl LogFilters {
    fn query(self) -> Result<LogQuery, ApiError> {
        let from = time_param("from", self.from.as_ref())?;
        let to = time_param("to", self.to.as_ref())?;
        if let (Some(f), Some(t)) = (from, to)
            && f > t
        {
            return Err(ApiError::validation("`from` must be before `to`"));
        }
        let mut levels = Vec::new();
        for l in self
            .level
            .as_deref()
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|l| !l.is_empty())
        {
            let level = Severity::parse(l).ok_or_else(|| {
                ApiError::validation(
                    "`level` takes trace, debug, info, warn, error and critical, comma-separated",
                )
            })?;
            if !levels.contains(&level) {
                levels.push(level);
            }
        }
        let trace_id = id_param("trace_id", self.trace_id)?;
        if trace_id
            .as_deref()
            .is_some_and(|t| t.len() != 32 || !t.chars().all(|c| c.is_ascii_hexdigit()))
        {
            return Err(ApiError::validation("`trace_id` must be 32 hex digits"));
        }
        let text = self
            .q
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        if text.as_ref().is_some_and(|t| t.chars().count() > MAX_TEXT) {
            return Err(ApiError::validation(format!(
                "`q` must be at most {MAX_TEXT} characters"
            )));
        }
        Ok(LogQuery {
            from,
            to,
            levels,
            service: id_param("service", self.service)?,
            critical_flow: id_param("flow", self.flow)?,
            trace_id,
            session_id: id_param("session_id", self.session_id)?,
            text,
        })
    }
}

/// One log event, redacted, with OpenTelemetry's field names.
#[derive(Debug, Serialize, ToSchema)]
pub struct DiagnosticLog {
    /// Its position in the ring (increasing; a restart starts again at 1).
    pub id: String,
    /// RFC 3339, UTC.
    pub timestamp: String,
    /// `TRACE`, `DEBUG`, `INFO`, `WARN`, `ERROR` or `CRITICAL`.
    pub severity_text: &'static str,
    /// OTel severity number (`CRITICAL` is 21, `FATAL`).
    pub severity_number: u8,
    pub body: String,
    /// The event's fields and those of the spans around it, redacted.
    #[schema(value_type = Object)]
    pub attributes: serde_json::Map<String, serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub span_id: Option<String>,
    /// `service.name`.
    pub service: &'static str,
}

impl DiagnosticLog {
    fn new(seq: u64, r: &LogRecord) -> Self {
        Self {
            id: seq.to_string(),
            timestamp: r.timestamp(),
            severity_text: r.severity.text(),
            severity_number: r.severity.number(),
            body: r.body.clone(),
            attributes: r.attributes.clone(),
            trace_id: r.trace_id.clone(),
            span_id: r.span_id.clone(),
            service: r.service,
        }
    }
}

/// One page of events, newest first. `next` is absent on the last page.
#[derive(Debug, Serialize, ToSchema)]
pub struct DiagnosticLogPage {
    pub items: Vec<DiagnosticLog>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
    /// How many events this process's ring holds now, matching or not.
    pub held: usize,
    /// How many events it keeps at most (`LOCKSMITH_LOG_RING_SIZE`).
    pub capacity: usize,
}

/// The ring, after the permission check; `404` when this install does not serve diagnostics.
fn ring(
    state: &AppState,
    org: &OrgBinding,
) -> Result<std::sync::Arc<ls_service::telemetry::LogRing>, ApiError> {
    let ring = state
        .diagnostics()
        .cloned()
        .ok_or_else(ApiError::not_found)?;
    org.require(Permission::DiagnosticsExport)?;
    Ok(ring)
}

/// How long one `diagnostics.logs_viewed` event covers a person's further searches.
pub const VIEW_AUDIT_EVERY: std::time::Duration = std::time::Duration::from_secs(10 * 60);

/// When each person (org and actor) last had a `diagnostics.logs_viewed` event in this process.
static LAST_VIEW_AUDIT: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<(uuid::Uuid, String), std::time::Instant>>,
> = std::sync::LazyLock::new(Default::default);

/// Whether this search needs a `diagnostics.logs_viewed` event: the person's first in
/// [`VIEW_AUDIT_EVERY`]. Marks it as recorded, so a caller whose ledger write fails must
/// [`forget_view`] it.
fn view_needs_audit(key: &(uuid::Uuid, String), now: std::time::Instant) -> bool {
    let mut seen = LAST_VIEW_AUDIT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    seen.retain(|_, at| now.saturating_duration_since(*at) < VIEW_AUDIT_EVERY);
    if seen.contains_key(key) {
        return false;
    }
    seen.insert(key.clone(), now);
    true
}

/// Undo [`view_needs_audit`]'s mark after the event could not be written.
fn forget_view(key: &(uuid::Uuid, String)) {
    LAST_VIEW_AUDIT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(key);
}

/// `GET /v1/admin/diagnostics/logs`: search the recent log events of this API process.
#[utoipa::path(
    get,
    path = "/v1/admin/diagnostics/logs",
    operation_id = "list_diagnostic_logs",
    tag = "diagnostics",
    summary = "Search recent log events. Needs diagnostics.export (owners and admins); self-hosted installs only.",
    description = "Newest first, from the in-memory ring of this API process (the last `LOCKSMITH_LOG_RING_SIZE` events it logged, 10,000 by default; the gateway and the core keep their own). Every value was redacted when it was logged. Reading is an audit-ledger event (`diagnostics.logs_viewed`), written at most once every ten minutes per caller and API process. A shared install answers 404.",
    params(LogSearchParams),
    responses(
        (status = 200, description = "A page of log events", body = DiagnosticLogPage),
        (status = 403, description = "The caller's role does not grant diagnostics.export", content_type = "application/problem+json"),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn search(
    State(state): State<AppState>,
    org: OrgBinding,
    params: Result<ApiQuery<LogSearchParams>, ApiError>,
) -> Result<Json<DiagnosticLogPage>, ApiError> {
    let ring = ring(&state, &org)?;
    let ApiQuery(mut params) = params?;
    let query = params.filters().query()?;
    let limit = params.limit.map_or(DEFAULT_LIMIT, |l| l as usize);
    if limit == 0 || limit > MAX_LIMIT {
        return Err(ApiError::validation(format!(
            "`limit` must be between 1 and {MAX_LIMIT}"
        )));
    }
    let before = params
        .cursor
        .map(|c| {
            c.parse::<u64>()
                .map_err(|_| ApiError::validation("`cursor` is not a cursor this route gave"))
        })
        .transpose()?;
    let page = diagnostics::search(&ring, &query, before, limit);
    // Recorded before anything is sent, like an export: a read the ledger cannot record does not
    // happen.
    let key = (org.org_id, format!("{:?}", org.actor()));
    if view_needs_audit(&key, std::time::Instant::now()) {
        let records = i64::try_from(page.items.len()).unwrap_or(i64::MAX);
        let event = diagnostics_logs_viewed(org.actor(), org.org_id, records);
        if let Err(e) = audit_append(&state, org.org_id, event).await {
            forget_view(&key);
            return Err(e);
        }
    }
    Ok(Json(DiagnosticLogPage {
        items: page
            .items
            .iter()
            .map(|e| DiagnosticLog::new(e.seq, &e.record))
            .collect(),
        next: page.next.map(|n| n.to_string()),
        held: page.held,
        capacity: ring.capacity(),
    }))
}

/// `GET /v1/admin/diagnostics/logs/export`: download what the filters find.
#[utoipa::path(
    get,
    path = "/v1/admin/diagnostics/logs/export",
    operation_id = "export_diagnostic_logs",
    tag = "diagnostics",
    summary = "Export recent log events as NDJSON, OTLP JSON or CSV. Needs diagnostics.export; written to the audit log.",
    description = "Oldest first, the events of this API process's ring that the filters find (see `GET /v1/admin/diagnostics/logs`). Each record is scanned for secrets a second time before it is sent. Every export is an audit-ledger event (`diagnostics.logs_exported`) with the caller, the time range, the format and the size. A shared install answers 404.",
    params(LogExportParams),
    responses(
        (status = 200, description = "The export, as an attachment", content_type = "application/x-ndjson", body = String),
        (status = 403, description = "The caller's role does not grant diagnostics.export", content_type = "application/problem+json"),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn export(
    State(state): State<AppState>,
    org: OrgBinding,
    params: Result<ApiQuery<LogExportParams>, ApiError>,
) -> Result<Response, ApiError> {
    let ring = ring(&state, &org)?;
    let ApiQuery(mut params) = params?;
    let query = params.filters().query()?;
    let format = match params.format.as_deref() {
        None => ExportFormat::Ndjson,
        Some(f) => ExportFormat::parse(f)
            .ok_or_else(|| ApiError::validation("`format` takes ndjson, otlp-json or csv"))?,
    };
    let entries = diagnostics::select(&ring, &query);
    // The second scan, with the process's own rules (built-in, the operator's extra ones and the
    // personal-data switch).
    let (redactor, _) = Redactor::from_env();
    let (records, redacted) = diagnostics::rescan_all(&redactor, &entries);
    let chunks = diagnostics::export_chunks(&records, format);
    let bytes: usize = chunks.iter().map(String::len).sum();
    let first = records.first().map(|r| r.time.unix_timestamp());
    let last = records.last().map(|r| r.time.unix_timestamp());
    let range = |q: Option<OffsetDateTime>, seen: Option<i64>| {
        q.map(OffsetDateTime::unix_timestamp).or(seen).unwrap_or(0)
    };
    let event = diagnostics_logs_exported(
        org.actor(),
        org.org_id,
        LogExport {
            format: match format {
                ExportFormat::Ndjson => ls_audit::Code::new("ndjson"),
                ExportFormat::OtlpJson => ls_audit::Code::new("otlp_json"),
                ExportFormat::Csv => ls_audit::Code::new("csv"),
            },
            from: range(query.from, first),
            to: range(query.to, last),
            records: i64::try_from(records.len()).unwrap_or(i64::MAX),
            bytes: i64::try_from(bytes).unwrap_or(i64::MAX),
            redacted: i64::try_from(redacted).unwrap_or(i64::MAX),
        },
    );
    // Written before anything is sent: an export the ledger cannot record does not happen.
    audit_append(&state, org.org_id, event).await?;

    let stamp = OffsetDateTime::now_utc();
    let name = format!(
        "locksmith-logs-{:04}{:02}{:02}T{:02}{:02}{:02}Z.{}",
        stamp.year(),
        u8::from(stamp.month()),
        stamp.day(),
        stamp.hour(),
        stamp.minute(),
        stamp.second(),
        format.extension()
    );
    let stream = futures_util::stream::iter(
        chunks
            .into_iter()
            .map(|c| Ok::<_, std::convert::Infallible>(axum::body::Bytes::from(c))),
    );
    let mut res = Body::from_stream(stream).into_response();
    let headers = res.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(format.content_type()),
    );
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{name}\"")) {
        headers.insert(header::CONTENT_DISPOSITION, v);
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filters(f: impl FnOnce(&mut LogFilters)) -> Result<LogQuery, ApiError> {
        let mut p = LogFilters::default();
        f(&mut p);
        p.query()
    }

    #[test]
    fn filters_are_checked() {
        assert_eq!(filters(|_| {}).unwrap(), LogQuery::default());
        let q = filters(|p| {
            p.level = Some("warn, critical,warn".into());
            p.trace_id = Some("0AF7651916CD43DD8448EB211C80319C".into());
            p.from = Some("2026-12-15T10:00:00Z".into());
            p.q = Some("  retried ".into());
        })
        .unwrap();
        assert_eq!(q.levels, [Severity::Warn, Severity::Critical]);
        assert_eq!(q.text.as_deref(), Some("retried"));
        assert!(q.from.is_some());
        for bad in [
            filters(|p| p.level = Some("loud".into())),
            filters(|p| p.trace_id = Some("xyz".into())),
            filters(|p| p.from = Some("yesterday".into())),
            filters(|p| {
                p.from = Some("2026-12-15T11:00:00Z".into());
                p.to = Some("2026-12-15T10:00:00Z".into());
            }),
            filters(|p| p.q = Some("x".repeat(201))),
            filters(|p| p.session_id = Some("s".repeat(129))),
        ] {
            assert!(bad.is_err());
        }
    }
}
