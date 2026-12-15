//! The redaction stage (observability design, "Secret redaction, enforced in code", layer 3):
//! every event and span passes through it before any sink.
//!
//! - [`RedactingLogProcessor`] rewrites each OTel log record before the batch processor queues
//!   it, and maps the critical level (an `ERROR` event with `critical = true`) to severity
//!   `FATAL` with the text `CRITICAL`.
//! - [`RedactingSpanExporter`] rewrites span names, attributes, events, links and status before
//!   the wrapped exporter sends them.
//! - [`RedactingFields`] is the console's field formatter (`FormatFields`). A JSON or file
//!   formatter added later reuses the same [`Redactor`] through [`RedactingFields`] or
//!   [`Redactor::redact_field`] directly.

use std::fmt::{self, Write as _};
use std::sync::Arc;
use std::time::Duration;

use opentelemetry::logs::{AnyValue, LogRecord as _, Severity};
use opentelemetry::trace::Status;
use opentelemetry::{InstrumentationScope, Key, KeyValue, StringValue, Value};
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::error::OTelSdkResult;
use opentelemetry_sdk::logs::{LogProcessor, SdkLogRecord, SdkLoggerProvider};
use opentelemetry_sdk::trace::{SpanData, SpanExporter};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::field::{MakeVisitor, VisitFmt, VisitOutput};
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::layer::Context as LayerContext;
use tracing_subscriber::registry::LookupSpan;

use super::propagation::SESSION_FIELD;
use super::redact::{REDACTED, Redactor};

/// The field that marks an `ERROR` event as critical. Only critical-flow failures set it (the
/// future `ls-flows` crate, through [`crate::critical!`]).
pub const CRITICAL_FIELD: &str = "critical";

/// The severity text a critical event is exported with (OTel severity `FATAL`, 21).
pub const CRITICAL_TEXT: &str = "CRITICAL";

/// Whether `event` is at the critical level: `ERROR` with `critical = true`.
pub fn is_critical(event: &Event<'_>) -> bool {
    struct Flag(bool);
    impl Visit for Flag {
        fn record_bool(&mut self, field: &Field, value: bool) {
            if field.name() == CRITICAL_FIELD {
                self.0 = value;
            }
        }
        fn record_debug(&mut self, _field: &Field, _value: &dyn fmt::Debug) {}
    }
    let meta = event.metadata();
    if *meta.level() != Level::ERROR || meta.fields().field(CRITICAL_FIELD).is_none() {
        return false;
    }
    let mut flag = Flag(false);
    event.record(&mut flag);
    flag.0
}

/// `Some(new value)` when `value` (of the field `name`, if any) must change before export.
fn redact_any(r: &Redactor, name: Option<&str>, value: &AnyValue) -> Option<AnyValue> {
    if name.is_some_and(|n| r.is_denied_name(n)) {
        return match value {
            AnyValue::String(s) if s.as_str() == REDACTED => None,
            _ => Some(AnyValue::String(REDACTED.into())),
        };
    }
    match value {
        AnyValue::String(s) => match r.scrub(s.as_str()) {
            std::borrow::Cow::Owned(o) => Some(AnyValue::String(o.into())),
            std::borrow::Cow::Borrowed(_) => None,
        },
        AnyValue::Bytes(b) => {
            let text = std::str::from_utf8(b).ok()?;
            match r.scrub(text) {
                std::borrow::Cow::Owned(o) => Some(AnyValue::Bytes(Box::new(o.into_bytes()))),
                std::borrow::Cow::Borrowed(_) => None,
            }
        }
        AnyValue::ListAny(items) => {
            let new: Vec<Option<AnyValue>> = items.iter().map(|v| redact_any(r, None, v)).collect();
            if new.iter().all(Option::is_none) {
                return None;
            }
            Some(AnyValue::ListAny(Box::new(
                new.into_iter()
                    .zip(items.iter())
                    .map(|(n, old)| n.unwrap_or_else(|| old.clone()))
                    .collect(),
            )))
        }
        AnyValue::Map(map) => {
            let mut changed = false;
            let out = map
                .iter()
                .map(|(k, v)| match redact_any(r, Some(k.as_str()), v) {
                    Some(n) => {
                        changed = true;
                        (k.clone(), n)
                    }
                    None => (k.clone(), v.clone()),
                })
                .collect();
            changed.then(|| AnyValue::Map(Box::new(out)))
        }
        _ => None,
    }
}

/// Redacts one log record in place and applies the critical level.
fn redact_log_record(r: &Redactor, blank: &SdkLogRecord, record: &mut SdkLogRecord) {
    let critical = record.severity_number() == Some(Severity::Error)
        && record
            .attributes_iter()
            .any(|(k, v)| k.as_str() == CRITICAL_FIELD && *v == AnyValue::Boolean(true));

    if let Some(body) = record.body().and_then(|b| redact_any(r, None, b)) {
        record.set_body(body);
    }

    let mut changed = false;
    let attributes: Vec<(Key, AnyValue)> = record
        .attributes_iter()
        .map(|(k, v)| match redact_any(r, Some(k.as_str()), v) {
            Some(n) => {
                changed = true;
                (k.clone(), n)
            }
            None => (k.clone(), v.clone()),
        })
        .collect();
    if changed {
        // The SDK has no way to change or remove an attribute, so the record is rebuilt from a
        // blank one with every other part copied over.
        let mut fresh = blank.clone();
        if let Some(name) = record.event_name() {
            fresh.set_event_name(name);
        }
        if let Some(target) = record.target() {
            fresh.set_target(target.clone());
        }
        if let Some(t) = record.timestamp() {
            fresh.set_timestamp(t);
        }
        if let Some(t) = record.observed_timestamp() {
            fresh.set_observed_timestamp(t);
        }
        if let Some(cx) = record.trace_context() {
            fresh.set_trace_context(cx.trace_id, cx.span_id, cx.trace_flags);
        }
        if let Some(text) = record.severity_text() {
            fresh.set_severity_text(text);
        }
        if let Some(n) = record.severity_number() {
            fresh.set_severity_number(n);
        }
        if let Some(body) = record.body() {
            fresh.set_body(body.clone());
        }
        fresh.add_attributes(attributes);
        *record = fresh;
    }

    if critical {
        record.set_severity_number(Severity::Fatal);
        record.set_severity_text(CRITICAL_TEXT);
    }
}

/// A [`LogProcessor`] that redacts each record, then hands it to `inner` (the batch processor).
#[derive(Debug)]
pub struct RedactingLogProcessor<P> {
    inner: P,
    redactor: Arc<Redactor>,
    blank: SdkLogRecord,
}

impl<P: LogProcessor> RedactingLogProcessor<P> {
    pub fn new(inner: P, redactor: Arc<Redactor>) -> Self {
        // A record with nothing set, to rebuild records from (the SDK keeps its constructor
        // private; a logger of a provider with no processors hands one out).
        let blank = {
            use opentelemetry::logs::{Logger as _, LoggerProvider as _};
            let provider = SdkLoggerProvider::builder().build();
            let record = provider.logger("ls-service.redaction").create_log_record();
            let _ = provider.shutdown();
            record
        };
        Self {
            inner,
            redactor,
            blank,
        }
    }
}

impl<P: LogProcessor> LogProcessor for RedactingLogProcessor<P> {
    fn emit(&self, data: &mut SdkLogRecord, instrumentation: &InstrumentationScope) {
        add_request_context(data);
        redact_log_record(&self.redactor, &self.blank, data);
        self.inner.emit(data, instrumentation);
    }

    fn force_flush(&self) -> OTelSdkResult {
        self.inner.force_flush()
    }

    fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
        self.inner.shutdown_with_timeout(timeout)
    }

    fn event_enabled(&self, level: Severity, target: &str, name: Option<&str>) -> bool {
        self.inner.event_enabled(level, target, name)
    }

    fn set_resource(&mut self, resource: &Resource) {
        self.inner.set_resource(resource);
    }
}

/// Request fields copied from the event's enclosing spans onto each OTLP log record (when the
/// event has no field of that name itself), so a session's or an organization's log lines can be
/// found by those fields directly, not only through their traces.
const REQUEST_CONTEXT_FIELDS: [&str; 2] = [SESSION_FIELD, "org.id"];

/// The request fields a span has recorded, kept in its extensions by [`RequestContextLayer`].
#[derive(Debug, Default)]
struct RequestContext(Vec<(&'static str, String)>);

impl Visit for RequestContext {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.set(field, value.to_owned());
    }
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.set(field, format!("{value:?}"));
    }
}

impl RequestContext {
    fn set(&mut self, field: &Field, value: String) {
        if let Some(name) = REQUEST_CONTEXT_FIELDS
            .into_iter()
            .find(|n| *n == field.name())
        {
            self.0.retain(|(n, _)| *n != name);
            self.0.push((name, value));
        }
    }
}

/// Records [`REQUEST_CONTEXT_FIELDS`] on every span that declares one, whatever the sinks' filters,
/// so the OTLP log bridge finds them (see [`request_context_layer`]).
pub(crate) struct RequestContextLayer;

impl<S: Subscriber + for<'a> LookupSpan<'a>> tracing_subscriber::Layer<S> for RequestContextLayer {
    fn on_new_span(&self, attrs: &Attributes<'_>, id: &Id, ctx: LayerContext<'_, S>) {
        if let Some(span) = ctx.span(id) {
            let mut c = RequestContext::default();
            attrs.record(&mut c);
            span.extensions_mut().insert(c);
        }
    }

    fn on_record(&self, id: &Id, values: &Record<'_>, ctx: LayerContext<'_, S>) {
        if let Some(span) = ctx.span(id)
            && let Some(c) = span.extensions_mut().get_mut::<RequestContext>()
        {
            values.record(c);
        }
    }
}

/// [`RequestContextLayer`], enabled only for spans that declare a request field: no event and no
/// other span is enabled by it.
pub(crate) fn request_context_layer<S: Subscriber + for<'a> LookupSpan<'a>>()
-> impl tracing_subscriber::Layer<S> {
    use tracing_subscriber::Layer as _;
    RequestContextLayer.with_filter(tracing_subscriber::filter::filter_fn(|m| {
        m.is_span()
            && REQUEST_CONTEXT_FIELDS
                .iter()
                .any(|n| m.fields().field(n).is_some())
    }))
}

thread_local! {
    /// The request fields of the event the OTLP bridge is turning into a record on this thread.
    static EVENT_CONTEXT: std::cell::RefCell<Vec<(&'static str, String)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Wraps the OTLP log bridge: before it emits a record for an event, looks up the request fields
/// of the event's own parent span (explicit `parent:` or the current span, through the registry,
/// so the bridge's filter does not hide it) for [`RedactingLogProcessor`] to add.
pub(crate) struct ContextBridge<L>(pub(crate) L);

impl<S, L> tracing_subscriber::Layer<S> for ContextBridge<L>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    L: tracing_subscriber::Layer<S>,
{
    fn on_event(&self, event: &Event<'_>, ctx: LayerContext<'_, S>) {
        let fields = event_context(event);
        EVENT_CONTEXT.with(|c| *c.borrow_mut() = fields);
        self.0.on_event(event, ctx);
        EVENT_CONTEXT.with(|c| c.borrow_mut().clear());
    }

    fn event_enabled(&self, event: &Event<'_>, ctx: LayerContext<'_, S>) -> bool {
        self.0.event_enabled(event, ctx)
    }
}

fn event_context(event: &Event<'_>) -> Vec<(&'static str, String)> {
    use tracing_subscriber::registry::{LookupSpan as _, Registry};
    tracing::dispatcher::get_default(|dispatch| {
        let Some(registry) = dispatch.downcast_ref::<Registry>() else {
            return Vec::new();
        };
        let parent = if event.is_root() {
            None
        } else if let Some(id) = event.parent() {
            Some(id.clone())
        } else {
            registry.current_span().id().cloned()
        };
        let Some(span) = parent.and_then(|id| registry.span(&id)) else {
            return Vec::new();
        };
        let mut out: Vec<(&'static str, String)> = Vec::new();
        for s in span.scope() {
            if let Some(c) = s.extensions().get::<RequestContext>() {
                for (name, value) in &c.0 {
                    if !out.iter().any(|(n, _)| n == name) {
                        out.push((name, value.clone()));
                    }
                }
            }
        }
        out
    })
}

fn add_request_context(record: &mut SdkLogRecord) {
    EVENT_CONTEXT.with(|c| {
        for (name, value) in c.borrow().iter() {
            if !record.attributes_iter().any(|(k, _)| k.as_str() == *name) {
                record.add_attribute(Key::from_static_str(name), AnyValue::from(value.clone()));
            }
        }
    });
}

fn redact_value(r: &Redactor, name: Option<&str>, value: &Value) -> Option<Value> {
    if name.is_some_and(|n| r.is_denied_name(n)) {
        return match value {
            Value::String(s) if s.as_str() == REDACTED => None,
            _ => Some(Value::String(REDACTED.into())),
        };
    }
    match value {
        Value::String(s) => match r.scrub(s.as_str()) {
            std::borrow::Cow::Owned(o) => Some(Value::String(o.into())),
            std::borrow::Cow::Borrowed(_) => None,
        },
        Value::Array(opentelemetry::Array::String(items)) => {
            let mut changed = false;
            let out: Vec<StringValue> = items
                .iter()
                .map(|s| match r.scrub(s.as_str()) {
                    std::borrow::Cow::Owned(o) => {
                        changed = true;
                        o.into()
                    }
                    std::borrow::Cow::Borrowed(_) => s.clone(),
                })
                .collect();
            changed.then(|| Value::Array(out.into()))
        }
        _ => None,
    }
}

fn redact_key_values(r: &Redactor, kvs: &mut [KeyValue]) {
    for kv in kvs {
        if let Some(v) = redact_value(r, Some(kv.key.as_str()), &kv.value) {
            kv.value = v;
        }
    }
}

fn redact_cow(r: &Redactor, text: &mut std::borrow::Cow<'static, str>) {
    if let std::borrow::Cow::Owned(o) = r.scrub(text) {
        *text = o.into();
    }
}

/// Redacts one span in place: its name, attributes, events (a `tracing` event inside a span
/// becomes a span event named by its message), links and status description.
pub fn redact_span(r: &Redactor, span: &mut SpanData) {
    redact_cow(r, &mut span.name);
    redact_key_values(r, &mut span.attributes);
    for event in &mut span.events.events {
        redact_cow(r, &mut event.name);
        redact_key_values(r, &mut event.attributes);
    }
    for link in &mut span.links.links {
        redact_key_values(r, &mut link.attributes);
    }
    if let Status::Error { description } = &mut span.status {
        redact_cow(r, description);
    }
}

/// A [`SpanExporter`] that redacts each span, then hands the batch to `inner`.
#[derive(Debug)]
pub struct RedactingSpanExporter<E> {
    inner: E,
    redactor: Arc<Redactor>,
}

impl<E> RedactingSpanExporter<E> {
    pub fn new(inner: E, redactor: Arc<Redactor>) -> Self {
        Self { inner, redactor }
    }
}

impl<E: SpanExporter> SpanExporter for RedactingSpanExporter<E> {
    fn export(
        &self,
        mut batch: Vec<SpanData>,
    ) -> impl std::future::Future<Output = OTelSdkResult> + Send {
        for span in &mut batch {
            redact_span(&self.redactor, span);
        }
        self.inner.export(batch)
    }

    fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
        self.inner.shutdown_with_timeout(timeout)
    }

    fn force_flush(&self) -> OTelSdkResult {
        self.inner.force_flush()
    }

    fn set_resource(&mut self, resource: &Resource) {
        self.inner.set_resource(resource);
    }
}

/// The console's field formatter: the default `message name=value` layout, with deny-listed
/// fields replaced and every value scanned. Used for event fields and for the span fields shown
/// in each line's context.
#[derive(Debug, Clone)]
pub struct RedactingFields {
    redactor: Arc<Redactor>,
}

impl RedactingFields {
    pub fn new(redactor: Arc<Redactor>) -> Self {
        Self { redactor }
    }
}

impl<'a> MakeVisitor<Writer<'a>> for RedactingFields {
    type Visitor = RedactingVisitor<'a>;

    fn make_visitor(&self, target: Writer<'a>) -> Self::Visitor {
        RedactingVisitor {
            writer: target,
            redactor: Arc::clone(&self.redactor),
            empty: true,
            result: Ok(()),
        }
    }
}

/// Writes one event's or span's fields for [`RedactingFields`].
pub struct RedactingVisitor<'a> {
    writer: Writer<'a>,
    redactor: Arc<Redactor>,
    empty: bool,
    result: fmt::Result,
}

/// Terminal control characters are printed escaped, so a value cannot rewrite the console.
fn escape_controls(text: &str) -> std::borrow::Cow<'_, str> {
    if !text.contains('\x1b') {
        return std::borrow::Cow::Borrowed(text);
    }
    std::borrow::Cow::Owned(text.replace('\x1b', "\\x1b"))
}

impl RedactingVisitor<'_> {
    fn write(&mut self, name: &str, value: &str, quoted: bool) {
        // `log` crate metadata already shown by the event format.
        if self.result.is_err() || name.starts_with("log.") {
            return;
        }
        let pad = if self.empty { "" } else { " " };
        self.empty = false;
        let r = &self.redactor;
        self.result = if name == "message" {
            write!(self.writer, "{pad}{}", escape_controls(&r.scrub(value)))
        } else {
            let name = name.strip_prefix("r#").unwrap_or(name);
            if r.is_denied_name(name) {
                write!(self.writer, "{pad}{name}={REDACTED}")
            } else if quoted {
                write!(self.writer, "{pad}{name}={:?}", r.scrub(value))
            } else {
                write!(
                    self.writer,
                    "{pad}{name}={}",
                    escape_controls(&r.scrub(value))
                )
            }
        };
    }
}

impl Visit for RedactingVisitor<'_> {
    fn record_str(&mut self, field: &Field, value: &str) {
        let quoted = field.name() != "message";
        self.write(field.name(), value, quoted);
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        let mut text = value.to_string();
        let mut source = value.source();
        while let Some(e) = source {
            let _ = write!(text, ": {e}");
            source = e.source();
        }
        self.write(field.name(), &text, false);
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.write(field.name(), &format!("{value:?}"), false);
    }
}

impl VisitOutput<fmt::Result> for RedactingVisitor<'_> {
    fn finish(self) -> fmt::Result {
        self.result
    }
}

impl VisitFmt for RedactingVisitor<'_> {
    fn writer(&mut self) -> &mut dyn fmt::Write {
        &mut self.writer
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use opentelemetry::trace::{SpanContext, SpanKind, TraceState};
    use opentelemetry::{SpanId, TraceFlags, TraceId};
    use std::borrow::Cow;
    use std::time::SystemTime;

    #[test]
    fn span_names_attributes_events_and_status_are_redacted() {
        let r = Redactor::new();
        let mut span = SpanData {
            span_context: SpanContext::new(
                TraceId::from(1),
                SpanId::from(1),
                TraceFlags::SAMPLED,
                false,
                TraceState::NONE,
            ),
            parent_span_id: SpanId::INVALID,
            parent_span_is_remote: false,
            span_kind: SpanKind::Internal,
            name: Cow::Owned("call Bearer abcdefgh12345678".into()),
            start_time: SystemTime::now(),
            end_time: SystemTime::now(),
            attributes: vec![
                KeyValue::new("token", "t-1"),
                KeyValue::new("secret_id", "s-1"),
                KeyValue::new("url", "https://u:p@h.test/x"),
                KeyValue::new("count", 3),
            ],
            dropped_attributes_count: 0,
            events: Default::default(),
            links: Default::default(),
            status: Status::error("password=hunter2-xyz"),
            instrumentation_scope: InstrumentationScope::builder("t").build(),
        };
        span.events.events.push(opentelemetry::trace::Event::new(
            concat!("got sk_", "live_abcdefghijklmnop"),
            SystemTime::now(),
            vec![KeyValue::new("value", 42)],
            0,
        ));
        redact_span(&r, &mut span);
        let text = format!("{span:?}");
        for leaked in [
            "abcdefgh12345678",
            "t-1",
            "u:p",
            "hunter2",
            "abcdefghijklmnop",
        ] {
            assert!(!text.contains(leaked), "{leaked} in {text}");
        }
        assert!(text.contains("s-1"), "ids stay: {text}");
        assert_eq!(span.attributes[3].value, Value::I64(3));
        assert_eq!(
            span.events.events[0].attributes[0].value,
            Value::String(REDACTED.into())
        );
    }

    #[test]
    fn nested_log_values_are_redacted() {
        let r = Redactor::new();
        let map = AnyValue::Map(Box::new(
            [
                (Key::new("password"), AnyValue::from("p")),
                (Key::new("note"), AnyValue::from("Bearer abcdefgh12345678")),
                (Key::new("key_id"), AnyValue::from("k1")),
            ]
            .into_iter()
            .collect(),
        ));
        let out = redact_any(&r, Some("details"), &map).expect("changed");
        let text = format!("{out:?}");
        assert!(!text.contains("\"p\"") && !text.contains("abcdefgh12345678"));
        assert!(text.contains("k1"));
        assert!(redact_any(&r, Some("status"), &AnyValue::Int(5)).is_none());
        assert_eq!(
            redact_any(&r, Some("otp"), &AnyValue::Int(123456)),
            Some(AnyValue::String(REDACTED.into()))
        );
    }
}
