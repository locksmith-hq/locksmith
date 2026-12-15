//! One log event as the local sinks keep it: JSON stdout, the rotating files and the in-memory
//! ring (observability design, "On-premise: the organization controls its own logs").
//!
//! A [`LogRecord`] is built once per event per sink from the event's fields and the fields of
//! the spans around it, every value passing the [`Redactor`] on the way in, so no sink ever
//! holds an unredacted value. It serializes as one JSON object with OpenTelemetry's field
//! names: `timestamp`, `severity_text` (`CRITICAL` for the critical level), `severity_number`,
//! `body`, `attributes`, `trace_id`, `span_id` and `service.name`.

use std::fmt::{self, Write as _};

use opentelemetry::trace::TraceContextExt as _;
use serde::Serialize;
use serde::ser::SerializeMap;
use serde_json::{Map, Value};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Subscriber};
use tracing_log::NormalizeEvent;
use tracing_subscriber::layer::Context;
use tracing_subscriber::registry::LookupSpan;

use super::redact::{REDACTED, Redactor};
use super::stage::is_critical;

/// The attribute that holds the event's `tracing` target (its module path).
pub const TARGET_ATTRIBUTE: &str = "code.namespace";

/// A record's level, with the critical level above `ERROR`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
    /// An `ERROR` event with `critical = true`; OTel severity `FATAL` with the text `CRITICAL`.
    Critical,
}

impl Severity {
    /// Every level, lowest first.
    pub const ALL: [Self; 6] = [
        Self::Trace,
        Self::Debug,
        Self::Info,
        Self::Warn,
        Self::Error,
        Self::Critical,
    ];

    /// The OTel severity text.
    pub fn text(self) -> &'static str {
        match self {
            Self::Trace => "TRACE",
            Self::Debug => "DEBUG",
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
            Self::Critical => super::stage::CRITICAL_TEXT,
        }
    }

    /// The OTel severity number (`FATAL`, 21, for critical).
    pub fn number(self) -> u8 {
        match self {
            Self::Trace => 1,
            Self::Debug => 5,
            Self::Info => 9,
            Self::Warn => 13,
            Self::Error => 17,
            Self::Critical => 21,
        }
    }

    /// The level a severity text names, any case (`warning` and `fatal` too).
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "trace" => Some(Self::Trace),
            "debug" => Some(Self::Debug),
            "info" => Some(Self::Info),
            "warn" | "warning" => Some(Self::Warn),
            "error" => Some(Self::Error),
            "critical" | "fatal" => Some(Self::Critical),
            _ => None,
        }
    }

    fn of(level: &Level, critical: bool) -> Self {
        match *level {
            Level::TRACE => Self::Trace,
            Level::DEBUG => Self::Debug,
            Level::INFO => Self::Info,
            Level::WARN => Self::Warn,
            Level::ERROR if critical => Self::Critical,
            Level::ERROR => Self::Error,
        }
    }
}

/// One redacted log event.
#[derive(Debug, Clone, PartialEq)]
pub struct LogRecord {
    /// When the event happened, UTC.
    pub time: OffsetDateTime,
    pub severity: Severity,
    /// The event's message, scanned.
    pub body: String,
    /// The event's fields and those of the spans around it (the event's win), redacted, plus
    /// [`TARGET_ATTRIBUTE`].
    pub attributes: Map<String, Value>,
    /// 32 lowercase hex digits, when the event happened inside a traced span.
    pub trace_id: Option<String>,
    /// 16 lowercase hex digits, with `trace_id`.
    pub span_id: Option<String>,
    /// The service that logged it (`locksmith-api`, `locksmith-gateway`, `locksmith-core`).
    pub service: &'static str,
}

impl LogRecord {
    /// `timestamp` as RFC 3339 UTC.
    pub fn timestamp(&self) -> String {
        self.time.format(&Rfc3339).unwrap_or_default()
    }

    /// A string attribute, if the record has it.
    pub fn attribute_str(&self, name: &str) -> Option<&str> {
        self.attributes.get(name).and_then(Value::as_str)
    }

    /// The record as one JSON line, without the newline.
    pub fn to_json_line(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }
}

impl Serialize for LogRecord {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut m = s.serialize_map(None)?;
        m.serialize_entry("timestamp", &self.timestamp())?;
        m.serialize_entry("severity_text", self.severity.text())?;
        m.serialize_entry("severity_number", &self.severity.number())?;
        m.serialize_entry("body", &self.body)?;
        m.serialize_entry("attributes", &self.attributes)?;
        if let Some(t) = &self.trace_id {
            m.serialize_entry("trace_id", t)?;
        }
        if let Some(s) = &self.span_id {
            m.serialize_entry("span_id", s)?;
        }
        m.serialize_entry("service.name", self.service)?;
        m.end()
    }
}

/// Collects fields through the redactor: deny-listed names become [`REDACTED`], every string is
/// scanned, `message` becomes the body.
pub(crate) struct FieldCollector<'r> {
    redactor: &'r Redactor,
    pub(crate) fields: Map<String, Value>,
    pub(crate) message: Option<String>,
}

impl<'r> FieldCollector<'r> {
    pub(crate) fn new(redactor: &'r Redactor) -> Self {
        Self {
            redactor,
            fields: Map::new(),
            message: None,
        }
    }

    fn name(field: &Field) -> Option<&str> {
        let name = field.name();
        // `log` crate metadata (shown as the target) and tracing-opentelemetry's own span
        // settings (`otel.name`, `otel.kind`) are not attributes.
        if name.starts_with("log.") || name.starts_with("otel.") {
            return None;
        }
        Some(name.strip_prefix("r#").unwrap_or(name))
    }

    fn text(&mut self, field: &Field, value: &str) {
        let Some(name) = Self::name(field) else {
            return;
        };
        if name == "message" {
            self.message = Some(self.redactor.scrub(value).into_owned());
            return;
        }
        let v = self.redactor.redact_field(name, value).into_owned();
        self.fields.insert(name.to_owned(), Value::String(v));
    }

    fn plain(&mut self, field: &Field, value: Value) {
        let Some(name) = Self::name(field) else {
            return;
        };
        let v = if self.redactor.is_denied_name(name) {
            Value::String(REDACTED.to_owned())
        } else {
            value
        };
        self.fields.insert(name.to_owned(), v);
    }
}

impl Visit for FieldCollector<'_> {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.text(field, value);
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.plain(field, Value::Bool(value));
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.plain(field, Value::from(value));
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.plain(field, Value::from(value));
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        self.plain(field, Value::from(value));
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        let mut text = value.to_string();
        let mut source = value.source();
        while let Some(e) = source {
            let _ = write!(text, ": {e}");
            source = e.source();
        }
        self.text(field, &text);
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.text(field, &format!("{value:?}"));
    }
}

/// A span's fields, redacted, kept in its extensions for the events inside it.
#[derive(Debug, Default, Clone)]
pub(crate) struct SpanFields(Map<String, Value>);

impl SpanFields {
    /// The string value of the field `name`, if the span has recorded it.
    pub(crate) fn str(&self, name: &str) -> Option<&str> {
        self.0.get(name)?.as_str()
    }
}

/// Store `attrs` on the new span `id` (once, whichever local sink sees it first).
pub(crate) fn on_new_span<S>(
    redactor: &Redactor,
    attrs: &Attributes<'_>,
    id: &Id,
    ctx: &Context<'_, S>,
) where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    let Some(span) = ctx.span(id) else {
        return;
    };
    let mut ext = span.extensions_mut();
    if ext.get_mut::<SpanFields>().is_some() {
        return;
    }
    let mut c = FieldCollector::new(redactor);
    attrs.record(&mut c);
    ext.insert(SpanFields(c.fields));
}

/// Add the values recorded later (`span.record(...)`) to the span `id`'s fields.
pub(crate) fn on_record<S>(redactor: &Redactor, id: &Id, values: &Record<'_>, ctx: &Context<'_, S>)
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    let Some(span) = ctx.span(id) else {
        return;
    };
    let mut c = FieldCollector::new(redactor);
    values.record(&mut c);
    let mut ext = span.extensions_mut();
    match ext.get_mut::<SpanFields>() {
        Some(f) => f.0.extend(c.fields),
        None => ext.insert(SpanFields(c.fields)),
    }
}

/// The trace and span id of the innermost span around the event that has one.
fn trace_ids<S>(event: &Event<'_>, ctx: &Context<'_, S>) -> Option<(String, String)>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    let scope = ctx.event_scope(event)?;
    let ids: Vec<Id> = scope.map(|s| s.id()).collect();
    tracing::dispatcher::get_default(|dispatch| {
        ids.iter().find_map(|id| {
            let cx = tracing_opentelemetry::get_otel_context(id, dispatch)?;
            let sc = cx.span().span_context().clone();
            sc.is_valid()
                .then(|| (sc.trace_id().to_string(), sc.span_id().to_string()))
        })
    })
}

/// The record of `event`: its fields over its spans' fields, all redacted.
pub(crate) fn build<S>(
    event: &Event<'_>,
    ctx: &Context<'_, S>,
    redactor: &Redactor,
    service: &'static str,
) -> LogRecord
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    let normalized = event.normalized_metadata();
    let meta = normalized.as_ref().unwrap_or_else(|| event.metadata());
    let mut attributes = Map::new();
    if let Some(scope) = ctx.event_scope(event) {
        for span in scope.from_root() {
            if let Some(f) = span.extensions().get::<SpanFields>() {
                attributes.extend(f.0.iter().map(|(k, v)| (k.clone(), v.clone())));
            }
        }
    }
    let mut c = FieldCollector::new(redactor);
    event.record(&mut c);
    attributes.extend(c.fields);
    attributes.insert(
        TARGET_ATTRIBUTE.to_owned(),
        Value::String(meta.target().to_owned()),
    );
    let (trace_id, span_id) = trace_ids(event, ctx).unzip();
    LogRecord {
        time: OffsetDateTime::now_utc(),
        severity: Severity::of(meta.level(), is_critical(event)),
        body: c.message.unwrap_or_default(),
        attributes,
        trace_id,
        span_id,
        service,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severities_map_to_otel() {
        assert_eq!(Severity::Critical.text(), "CRITICAL");
        assert_eq!(Severity::Critical.number(), 21);
        assert_eq!(Severity::Warn.number(), 13);
        assert_eq!(Severity::parse("Warning"), Some(Severity::Warn));
        assert_eq!(Severity::parse("FATAL"), Some(Severity::Critical));
        assert_eq!(Severity::parse("loud"), None);
        assert!(Severity::Critical > Severity::Error);
    }

    #[test]
    fn records_serialize_with_otel_field_names() {
        let mut attributes = Map::new();
        attributes.insert("critical_flow".into(), Value::from("secret.read"));
        let r = LogRecord {
            time: OffsetDateTime::from_unix_timestamp(1_765_800_000).unwrap(),
            severity: Severity::Critical,
            body: "critical flow failed".into(),
            attributes,
            trace_id: Some("0af7651916cd43dd8448eb211c80319c".into()),
            span_id: Some("b7ad6b7169203331".into()),
            service: "locksmith-api",
        };
        let v: Value = serde_json::from_str(&r.to_json_line()).unwrap();
        assert_eq!(v["timestamp"], "2025-12-15T12:00:00Z");
        assert_eq!(v["severity_text"], "CRITICAL");
        assert_eq!(v["severity_number"], 21);
        assert_eq!(v["body"], "critical flow failed");
        assert_eq!(v["attributes"]["critical_flow"], "secret.read");
        assert_eq!(v["trace_id"], "0af7651916cd43dd8448eb211c80319c");
        assert_eq!(v["span_id"], "b7ad6b7169203331");
        assert_eq!(v["service.name"], "locksmith-api");
    }
}
