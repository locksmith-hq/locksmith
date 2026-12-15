//! Searching the in-memory ring and exporting what a search finds (observability design,
//! "Console Diagnostics page" and "Export API"): the filters, the paging, and the three export
//! formats (NDJSON, OTLP JSON and CSV). The HTTP routes live in the API; this is the part with
//! no database and no HTTP, so it is tested on its own.
//!
//! Every exported record passes the redactor a second time ([`rescan`]), as every export path
//! must, and the number of values that second pass changed is reported (normally 0).

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::{Map, Value, json};
use time::OffsetDateTime;

use super::record::{LogRecord, Severity};
use super::redact::{REDACTED, Redactor};
use super::sinks::{LogRing, RingEntry};

/// The attribute a critical flow's id is in.
pub const FLOW_ATTRIBUTE: &str = "critical_flow";
/// The attribute the browser session id is in (see [`super::propagation::SESSION_FIELD`]).
pub const SESSION_ATTRIBUTE: &str = super::propagation::SESSION_FIELD;

/// What a search keeps. Every set filter must match; an empty one matches everything.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct LogQuery {
    /// At or after.
    pub from: Option<OffsetDateTime>,
    /// Before.
    pub to: Option<OffsetDateTime>,
    /// Any of these levels (empty: every level).
    pub levels: Vec<Severity>,
    /// `service.name`, exactly.
    pub service: Option<String>,
    /// The `critical_flow` attribute, exactly.
    pub critical_flow: Option<String>,
    /// The trace id, 32 hex digits, any case.
    pub trace_id: Option<String>,
    /// The `session_id` attribute, exactly.
    pub session_id: Option<String>,
    /// Text to find, case-insensitive, in the body or any attribute value.
    pub text: Option<String>,
}

impl LogQuery {
    pub fn matches(&self, r: &LogRecord) -> bool {
        if self.from.is_some_and(|f| r.time < f) || self.to.is_some_and(|t| r.time >= t) {
            return false;
        }
        if !self.levels.is_empty() && !self.levels.contains(&r.severity) {
            return false;
        }
        if self.service.as_deref().is_some_and(|s| s != r.service) {
            return false;
        }
        let attr_is = |name: &str, want: &Option<String>| {
            want.as_deref()
                .is_none_or(|w| r.attribute_str(name) == Some(w))
        };
        if !attr_is(FLOW_ATTRIBUTE, &self.critical_flow)
            || !attr_is(SESSION_ATTRIBUTE, &self.session_id)
        {
            return false;
        }
        if let Some(t) = &self.trace_id
            && !r
                .trace_id
                .as_deref()
                .is_some_and(|id| id.eq_ignore_ascii_case(t))
        {
            return false;
        }
        if let Some(text) = &self.text {
            let needle = text.to_lowercase();
            let hit = r.body.to_lowercase().contains(&needle)
                || r.attributes.values().any(|v| match v {
                    Value::String(s) => s.to_lowercase().contains(&needle),
                    other => other.to_string().contains(&needle),
                });
            if !hit {
                return false;
            }
        }
        true
    }
}

/// One page of a search, newest first.
#[derive(Debug, Clone)]
pub struct LogPage {
    pub items: Vec<RingEntry>,
    /// Pass as `before` for the next (older) page; `None` on the last page.
    pub next: Option<u64>,
    /// How many events the ring holds now, matching or not.
    pub held: usize,
}

/// The events matching `q`, newest first, older than the position `before` (when set), at most
/// `limit` of them.
pub fn search(ring: &LogRing, q: &LogQuery, before: Option<u64>, limit: usize) -> LogPage {
    let all = ring.snapshot();
    let held = all.len();
    let mut items = Vec::with_capacity(limit.min(held));
    let mut more = false;
    for e in all.into_iter().rev() {
        if before.is_some_and(|b| e.seq >= b) || !q.matches(&e.record) {
            continue;
        }
        if items.len() == limit {
            more = true;
            break;
        }
        items.push(e);
    }
    let next = if more {
        items.last().map(|e| e.seq)
    } else {
        None
    };
    LogPage { items, next, held }
}

/// Every event matching `q`, oldest first (what an export holds).
pub fn select(ring: &LogRing, q: &LogQuery) -> Vec<RingEntry> {
    ring.snapshot()
        .into_iter()
        .filter(|e| q.matches(&e.record))
        .collect()
}

/// Scan a record again before it leaves through an export: the body and every string value,
/// and the names. The new record and how many values changed (0 unless a rule was added after
/// the record was kept, or a sink missed something).
pub fn rescan(r: &Redactor, record: &LogRecord) -> (LogRecord, usize) {
    let mut changed = 0;
    let mut out = record.clone();
    if let Cow::Owned(b) = r.scrub(&record.body) {
        out.body = b;
        changed += 1;
    }
    let mut attributes = Map::new();
    for (k, v) in &record.attributes {
        let new = match v {
            Value::String(s) if s == REDACTED => None,
            _ if r.is_denied_name(k) => Some(Value::String(REDACTED.to_owned())),
            Value::String(s) => match r.scrub(s) {
                Cow::Owned(o) => Some(Value::String(o)),
                Cow::Borrowed(_) => None,
            },
            _ => None,
        };
        if new.is_some() {
            changed += 1;
        }
        attributes.insert(k.clone(), new.unwrap_or_else(|| v.clone()));
    }
    out.attributes = attributes;
    (out, changed)
}

/// The rescanned records and how many values the second scan changed.
pub fn rescan_all(r: &Redactor, entries: &[RingEntry]) -> (Vec<Arc<LogRecord>>, usize) {
    let mut changed = 0;
    let records = entries
        .iter()
        .map(|e| {
            let (rec, n) = rescan(r, &e.record);
            changed += n;
            if n == 0 {
                Arc::clone(&e.record)
            } else {
                Arc::new(rec)
            }
        })
        .collect();
    (records, changed)
}

/// An export format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    /// One JSON record per line, as the files and JSON stdout write them.
    Ndjson,
    /// One OTLP/JSON `ExportLogsServiceRequest`, which any OTLP tooling reads.
    OtlpJson,
    /// A spreadsheet: timestamp, level, service, body, trace id, span id and the attributes as
    /// JSON.
    Csv,
}

impl ExportFormat {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "ndjson" => Some(Self::Ndjson),
            "otlp-json" => Some(Self::OtlpJson),
            "csv" => Some(Self::Csv),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ndjson => "ndjson",
            Self::OtlpJson => "otlp-json",
            Self::Csv => "csv",
        }
    }

    pub fn content_type(self) -> &'static str {
        match self {
            Self::Ndjson => "application/x-ndjson",
            Self::OtlpJson => "application/json",
            Self::Csv => "text/csv; charset=utf-8",
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Self::Ndjson => "ndjson",
            Self::OtlpJson => "json",
            Self::Csv => "csv",
        }
    }
}

/// Records per chunk of an export.
const CHUNK: usize = 256;

/// The export of `records` in `format`, as chunks of text to send one after another.
pub fn export_chunks(records: &[Arc<LogRecord>], format: ExportFormat) -> Vec<String> {
    match format {
        ExportFormat::Ndjson => records
            .chunks(CHUNK)
            .map(|c| {
                let mut s = String::new();
                for r in c {
                    s.push_str(&r.to_json_line());
                    s.push('\n');
                }
                s
            })
            .collect(),
        ExportFormat::Csv => std::iter::once(CSV_HEADER.to_owned())
            .chain(records.chunks(CHUNK).map(|c| {
                let mut s = String::new();
                for r in c {
                    csv_row(&mut s, r);
                }
                s
            }))
            .collect(),
        ExportFormat::OtlpJson => vec![otlp_json(records)],
    }
}

const CSV_HEADER: &str =
    "timestamp,severity_text,service.name,body,trace_id,span_id,attributes\r\n";

/// A CSV cell: quoted when needed, and with a leading `'` when a spreadsheet would read it as a
/// formula.
fn csv_cell(out: &mut String, value: &str) {
    let guarded: Cow<'_, str> = if value.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        Cow::Owned(format!("'{value}"))
    } else {
        Cow::Borrowed(value)
    };
    if guarded.contains([',', '"', '\n', '\r']) {
        out.push('"');
        out.push_str(&guarded.replace('"', "\"\""));
        out.push('"');
    } else {
        out.push_str(&guarded);
    }
}

fn csv_row(out: &mut String, r: &LogRecord) {
    let attrs = Value::Object(r.attributes.clone()).to_string();
    let cells = [
        r.timestamp(),
        r.severity.text().to_owned(),
        r.service.to_owned(),
        r.body.clone(),
        r.trace_id.clone().unwrap_or_default(),
        r.span_id.clone().unwrap_or_default(),
        attrs,
    ];
    for (i, c) in cells.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        csv_cell(out, c);
    }
    out.push_str("\r\n");
}

/// An OTLP/JSON `AnyValue`.
fn any_value(v: &Value) -> Value {
    match v {
        Value::String(s) => json!({ "stringValue": s }),
        Value::Bool(b) => json!({ "boolValue": b }),
        Value::Number(n) if n.is_i64() || n.is_u64() => json!({ "intValue": n.to_string() }),
        Value::Number(n) => json!({ "doubleValue": n.as_f64() }),
        other => json!({ "stringValue": other.to_string() }),
    }
}

/// One OTLP/JSON `ExportLogsServiceRequest`, a resource per service, records in time order.
fn otlp_json(records: &[Arc<LogRecord>]) -> String {
    let mut by_service: BTreeMap<&str, Vec<Value>> = BTreeMap::new();
    for r in records {
        let nanos = r.time.unix_timestamp_nanos().max(0).to_string();
        let attributes: Vec<Value> = r
            .attributes
            .iter()
            .map(|(k, v)| json!({ "key": k, "value": any_value(v) }))
            .collect();
        let mut rec = json!({
            "timeUnixNano": nanos,
            "observedTimeUnixNano": nanos,
            "severityNumber": r.severity.number(),
            "severityText": r.severity.text(),
            "body": { "stringValue": r.body },
            "attributes": attributes,
        });
        if let (Some(t), Some(s)) = (&r.trace_id, &r.span_id) {
            rec["traceId"] = Value::String(t.clone());
            rec["spanId"] = Value::String(s.clone());
        }
        by_service.entry(r.service).or_default().push(rec);
    }
    let resource_logs: Vec<Value> = by_service
        .into_iter()
        .map(|(service, logs)| {
            json!({
                "resource": {
                    "attributes": [{ "key": "service.name", "value": { "stringValue": service } }],
                },
                "scopeLogs": [{ "scope": { "name": "locksmith" }, "logRecords": logs }],
            })
        })
        .collect();
    let mut s = json!({ "resourceLogs": resource_logs }).to_string();
    s.push('\n');
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::Duration;

    fn rec(at: i64, sev: Severity, body: &str, attrs: &[(&str, &str)]) -> LogRecord {
        LogRecord {
            time: OffsetDateTime::from_unix_timestamp(1_765_800_000 + at).unwrap(),
            severity: sev,
            body: body.into(),
            attributes: attrs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), Value::from(*v)))
                .collect(),
            trace_id: (at % 2 == 0).then(|| format!("{at:032x}")),
            span_id: (at % 2 == 0).then(|| format!("{at:016x}")),
            service: if at < 5 {
                "locksmith-api"
            } else {
                "locksmith-gateway"
            },
        }
    }

    fn ring() -> LogRing {
        let ring = LogRing::new(100);
        ring.push(rec(0, Severity::Info, "started", &[]));
        ring.push(rec(
            1,
            Severity::Debug,
            "policy matched",
            &[("session_id", "s-1")],
        ));
        ring.push(rec(
            2,
            Severity::Warn,
            "provider call retried",
            &[("session_id", "s-1")],
        ));
        ring.push(rec(
            3,
            Severity::Critical,
            "critical flow failed",
            &[("critical", "true"), ("critical_flow", "secret.read")],
        ));
        ring.push(rec(
            4,
            Severity::Error,
            "sync run failed",
            &[("sync_id", "x")],
        ));
        ring.push(rec(6, Severity::Info, "relay ok", &[]));
        ring
    }

    fn bodies(p: &[RingEntry]) -> Vec<&str> {
        p.iter().map(|e| e.record.body.as_str()).collect()
    }

    fn query(f: impl FnOnce(&mut LogQuery)) -> LogQuery {
        let mut q = LogQuery::default();
        f(&mut q);
        q
    }

    #[test]
    fn every_filter_narrows_the_search() {
        let ring = ring();
        let base = OffsetDateTime::from_unix_timestamp(1_765_800_000).unwrap();
        let all = search(&ring, &LogQuery::default(), None, 50);
        assert_eq!(all.items.len(), 6);
        assert_eq!(all.items[0].record.body, "relay ok", "newest first");
        let find = |q: LogQuery| {
            bodies(&search(&ring, &q, None, 50).items)
                .into_iter()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            find(query(|q| {
                q.from = Some(base + Duration::seconds(1));
                q.to = Some(base + Duration::seconds(3));
            })),
            ["provider call retried", "policy matched"]
        );
        assert_eq!(
            find(query(
                |q| q.levels = vec![Severity::Critical, Severity::Error]
            )),
            ["sync run failed", "critical flow failed"]
        );
        assert_eq!(
            find(query(|q| q.service = Some("locksmith-gateway".into()))),
            ["relay ok"]
        );
        assert_eq!(
            find(query(|q| q.critical_flow = Some("secret.read".into()))),
            ["critical flow failed"]
        );
        assert_eq!(
            find(query(|q| q.session_id = Some("s-1".into()))),
            ["provider call retried", "policy matched"]
        );
        assert_eq!(
            find(query(|q| q.trace_id = Some(format!("{:032X}", 2)))),
            ["provider call retried"]
        );
        assert_eq!(
            find(query(|q| q.text = Some("SYNC".into()))),
            ["sync run failed"]
        );
        // Text matches attribute values too.
        assert_eq!(
            find(query(|q| q.text = Some("secret.read".into()))),
            ["critical flow failed"]
        );
    }

    #[test]
    fn pages_follow_on_without_gaps() {
        let ring = ring();
        let first = search(&ring, &LogQuery::default(), None, 4);
        assert_eq!(first.items.len(), 4);
        let second = search(&ring, &LogQuery::default(), first.next, 4);
        assert_eq!(bodies(&second.items), ["policy matched", "started"]);
        assert_eq!(second.next, None);
        assert_eq!(second.held, 6);
        // Exactly a page left: no next.
        let exact = search(&ring, &LogQuery::default(), None, 6);
        assert_eq!(exact.next, None);
    }

    #[test]
    fn rescan_catches_what_slipped_through() {
        let r = Redactor::new();
        let leaked = rec(
            0,
            Severity::Info,
            "got Bearer abcdefgh12345678",
            &[
                ("api_key", "k-plain"),
                ("note", "fine"),
                ("password", REDACTED),
            ],
        );
        let (out, changed) = rescan(&r, &leaked);
        assert_eq!(changed, 2);
        let line = out.to_json_line();
        assert!(
            !line.contains("abcdefgh12345678") && !line.contains("k-plain"),
            "{line}"
        );
        assert_eq!(out.attribute_str("note"), Some("fine"));
        let (_, again) = rescan(&r, &out);
        assert_eq!(again, 0);
    }

    fn export(format: ExportFormat) -> String {
        let ring = ring();
        let (records, _) = rescan_all(&Redactor::new(), &select(&ring, &LogQuery::default()));
        export_chunks(&records, format).concat()
    }

    #[test]
    fn ndjson_export_is_one_record_per_line_oldest_first() {
        let out = export(ExportFormat::Ndjson);
        let lines: Vec<Value> = out
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 6);
        assert_eq!(lines[0]["body"], "started");
        assert_eq!(lines[3]["severity_text"], "CRITICAL");
        assert_eq!(lines[5]["service.name"], "locksmith-gateway");
    }

    #[test]
    fn otlp_json_export_groups_by_service() {
        let v: Value = serde_json::from_str(&export(ExportFormat::OtlpJson)).unwrap();
        let rl = v["resourceLogs"].as_array().unwrap();
        assert_eq!(rl.len(), 2);
        assert_eq!(
            rl[0]["resource"]["attributes"][0]["value"]["stringValue"],
            "locksmith-api"
        );
        let logs = rl[0]["scopeLogs"][0]["logRecords"].as_array().unwrap();
        assert_eq!(logs.len(), 5);
        assert_eq!(logs[3]["severityNumber"], 21);
        assert_eq!(logs[3]["severityText"], "CRITICAL");
        assert_eq!(logs[0]["traceId"], format!("{:032x}", 0));
        assert!(logs[1].get("traceId").is_none());
        assert_eq!(logs[3]["attributes"][0]["key"], "critical");
    }

    #[test]
    fn csv_export_quotes_and_guards_formulas() {
        let out = export(ExportFormat::Csv);
        let mut lines = out.split("\r\n");
        assert_eq!(
            lines.next().unwrap(),
            "timestamp,severity_text,service.name,body,trace_id,span_id,attributes"
        );
        assert!(
            lines
                .next()
                .unwrap()
                .contains(",INFO,locksmith-api,started,")
        );
        let mut s = String::new();
        csv_cell(&mut s, "=HYPERLINK(\"x\")");
        assert_eq!(s, "\"'=HYPERLINK(\"\"x\"\")\"");
        let mut s = String::new();
        csv_cell(&mut s, "a,b");
        assert_eq!(s, "\"a,b\"");
    }

    #[test]
    fn formats_parse() {
        for f in [
            ExportFormat::Ndjson,
            ExportFormat::OtlpJson,
            ExportFormat::Csv,
        ] {
            assert_eq!(ExportFormat::parse(f.as_str()), Some(f));
        }
        assert_eq!(ExportFormat::parse("xml"), None);
    }
}
