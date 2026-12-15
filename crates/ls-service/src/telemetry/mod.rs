//! Telemetry (design decision 12, and the observability design): `tracing` spans and logs, and
//! OTel metrics, exported over OTLP HTTP/protobuf.
//!
//! Export is off unless `OTEL_EXPORTER_OTLP_ENDPOINT` is set. It can never fail or slow a
//! request: the batch processors queue on bounded channels, drop on overflow and export from
//! their own threads. Failures surface as `opentelemetry*` internal log events; those are
//! never fed back into the exporters (no feedback loop) and reach the console at most once
//! per [`INTERNAL_LOG_INTERVAL`], as the fixed line [`EXPORT_FAILURE_MESSAGE`]. Their own
//! text is never printed: HTTP client errors can embed the request URL, and the endpoint may
//! carry credentials (userinfo or a query token).
//!
//! Every event and span passes the redaction stage ([`stage`], rules in [`redact`]) before any
//! sink: the console, the OTLP log processor and the OTLP span exporter. Deny-listed fields
//! become `[REDACTED]` and secret shapes are cut out of every message and value, at every level.
//!
//! The critical level is an `ERROR` event with `critical = true` ([`crate::critical!`]): the
//! console prints it as `CRITICAL`, and it is exported with OTel severity `FATAL` (21) and the
//! text `CRITICAL`.
//!
//! The resource carries `service.name`, `service.version`, `deployment.environment`
//! ([`ENVIRONMENT_ENV`], default `development`), `cloud.region` (`AWS_REGION`, when set) and
//! `locksmith.edition` ([`EDITION_ENV`], default `free`); `OTEL_RESOURCE_ATTRIBUTES` overrides
//! any of them except `service.name`.
//!
//! Traces continue the W3C `traceparent` of incoming requests ([`propagation`]) and are always
//! sampled: the caller's sampled flag is ignored, so a client cannot make us store more.
//!
//! Metrics go through the global meter ([`meter`]). Labels must stay low-cardinality: route
//! templates, status classes, flow ids and outcomes, never ids, users or paths.
//!
//! Only method, route template, status code, org id and session id are recorded on request spans.
//! Headers and bodies are never read here (apart from `traceparent` and `baggage`).

pub mod propagation;
pub mod redact;
pub mod stage;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use opentelemetry::KeyValue;
use opentelemetry::metrics::Meter;
use opentelemetry::trace::TracerProvider as _;
use opentelemetry_appender_tracing::layer::OpenTelemetryTracingBridge;
use opentelemetry_otlp::{LogExporter, MetricExporter, Protocol, SpanExporter, WithExportConfig};
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::logs::{
    BatchConfigBuilder as LogBatchConfig, BatchLogProcessor, SdkLoggerProvider,
};
use opentelemetry_sdk::metrics::{PeriodicReader, SdkMeterProvider};
use opentelemetry_sdk::resource::{
    EnvResourceDetector, SdkProvidedResourceDetector, TelemetryResourceDetector,
};
use opentelemetry_sdk::trace::{
    BatchConfigBuilder, BatchSpanProcessor, Sampler, SdkTracerProvider,
};
use tracing::{Event, Level, Metadata, Subscriber};
use tracing_log::NormalizeEvent;
use tracing_subscriber::filter::EnvFilter;
use tracing_subscriber::fmt::format::{self, Writer};
use tracing_subscriber::fmt::time::{FormatTime, SystemTime};
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields, MakeWriter};
use tracing_subscriber::layer::{Context, Filter, SubscriberExt};
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{Layer, Registry};

pub use propagation::{continue_trace, inject_headers, trace_requests};
pub use redact::{REDACTED, Redactor};
pub use stage::{CRITICAL_FIELD, CRITICAL_TEXT, is_critical};

/// The control plane's OTel `service.name` (the default in [`Options`]).
pub const SERVICE_NAME: &str = "locksmith-api";

/// Minimum spacing between console lines about exporter-internal failures.
pub const INTERNAL_LOG_INTERVAL: Duration = Duration::from_secs(60);

/// The only text printed for an exporter-internal event; the event's own message and fields
/// are dropped because they can contain the endpoint URL.
pub const EXPORT_FAILURE_MESSAGE: &str = "OTLP export failed (details withheld)";

/// The deployment environment (`production`, `staging`, ...), exported as
/// `deployment.environment`.
pub const ENVIRONMENT_ENV: &str = "LOCKSMITH_ENVIRONMENT";

/// The edition (`free`, `enterprise`, `cloud`), exported as `locksmith.edition`.
pub const EDITION_ENV: &str = "LOCKSMITH_EDITION";

/// The name of the global meter [`meter`] returns.
pub const METER_NAME: &str = "locksmith";

/// The meter for Locksmith's own metrics (critical-flow counters, for one). A no-op until
/// [`init`] installs an exporter, so recording is always safe.
pub fn meter() -> Meter {
    opentelemetry::global::meter(METER_NAME)
}

/// Tunables; the defaults are what the service runs with.
#[derive(Debug, Clone)]
pub struct Options {
    /// How often queued spans and logs are flushed.
    pub export_interval: Duration,
    /// Per-export HTTP timeout, so a black-holed endpoint cannot stall the exporter thread.
    pub export_timeout: Duration,
    /// How often metrics are collected and exported.
    pub metric_interval: Duration,
    /// OTel `service.name` and tracer name ([`SERVICE_NAME`] for the control plane).
    pub service_name: &'static str,
    /// Extra redaction rules in the [`redact::EXTRA_ENV`] format; they only add to the
    /// built-in ones. Defaults to that variable's value.
    pub extra_redaction: String,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            export_interval: Duration::from_secs(5),
            export_timeout: Duration::from_secs(3),
            metric_interval: Duration::from_secs(60),
            service_name: SERVICE_NAME,
            extra_redaction: std::env::var(redact::EXTRA_ENV).unwrap_or_default(),
        }
    }
}

/// Why telemetry could not be set up. Carries no endpoint text.
#[derive(Debug)]
pub enum TelemetryError {
    /// A global tracing subscriber was already installed.
    SubscriberInstalled,
}

impl std::fmt::Display for TelemetryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SubscriberInstalled => f.write_str("a tracing subscriber is already installed"),
        }
    }
}

impl std::error::Error for TelemetryError {}

/// Holds the exporters; call [`Telemetry::shutdown`] to flush on exit.
#[derive(Default)]
pub struct Telemetry {
    traces: Option<SdkTracerProvider>,
    logs: Option<SdkLoggerProvider>,
    metrics: Option<SdkMeterProvider>,
}

impl Telemetry {
    /// Whether an OTLP exporter is active.
    pub fn exporting(&self) -> bool {
        self.traces.is_some()
    }

    /// Export everything queued so far. Blocking (bounded by the export timeout).
    pub fn force_flush(&self) {
        if let Some(t) = &self.traces {
            let _ = t.force_flush();
        }
        if let Some(l) = &self.logs {
            let _ = l.force_flush();
        }
        if let Some(m) = &self.metrics {
            let _ = m.force_flush();
        }
    }

    /// Flush and stop the exporters. Blocking (bounded by the export timeout); run it off the
    /// async runtime.
    pub fn shutdown(self) {
        if let Some(t) = self.traces {
            let _ = t.shutdown();
        }
        if let Some(l) = self.logs {
            let _ = l.shutdown();
        }
        if let Some(m) = self.metrics {
            let _ = m.shutdown();
        }
    }
}

struct Providers {
    traces: SdkTracerProvider,
    logs: SdkLoggerProvider,
    metrics: Option<SdkMeterProvider>,
}

/// `{base}/v1/{signal}`, keeping any query string after the path.
fn signal_url(base: &str, signal: &str) -> String {
    let base = base.trim();
    let (path, query) = match base.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (base, None),
    };
    let mut url = format!("{}/v1/{signal}", path.trim_end_matches('/'));
    if let Some(q) = query {
        url.push('?');
        url.push_str(q);
    }
    url
}

fn build_otlp_providers(
    base: &str,
    opts: &Options,
    redactor: &Arc<Redactor>,
) -> Result<Providers, Box<dyn std::error::Error>> {
    let span_exporter = SpanExporter::builder()
        .with_http()
        .with_protocol(Protocol::HttpBinary)
        .with_endpoint(signal_url(base, "traces"))
        .with_timeout(opts.export_timeout)
        .build()?;
    let log_exporter = LogExporter::builder()
        .with_http()
        .with_protocol(Protocol::HttpBinary)
        .with_endpoint(signal_url(base, "logs"))
        .with_timeout(opts.export_timeout)
        .build()?;
    let metric_exporter = MetricExporter::builder()
        .with_http()
        .with_protocol(Protocol::HttpBinary)
        .with_endpoint(signal_url(base, "metrics"))
        .with_timeout(opts.export_timeout)
        .build()?;
    let mut providers = build_providers(span_exporter, log_exporter, opts, redactor);
    providers.metrics = Some(build_meter_provider(metric_exporter, opts));
    Ok(providers)
}

/// The resource of every signal: see the module docs. `lookup` reads the environment.
fn resource(service_name: &'static str, lookup: impl Fn(&str) -> Option<String>) -> Resource {
    let setting = |key: &str| {
        lookup(key)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    };
    let mut ours = vec![
        KeyValue::new("service.version", env!("CARGO_PKG_VERSION")),
        KeyValue::new(
            "deployment.environment",
            setting(ENVIRONMENT_ENV).unwrap_or_else(|| "development".to_owned()),
        ),
        KeyValue::new(
            "locksmith.edition",
            setting(EDITION_ENV).unwrap_or_else(|| "free".to_owned()),
        ),
    ];
    if let Some(region) = setting("AWS_REGION") {
        ours.push(KeyValue::new("cloud.region", region));
    }
    Resource::builder_empty()
        .with_detectors(&[
            Box::new(SdkProvidedResourceDetector),
            Box::new(TelemetryResourceDetector),
        ])
        .with_attributes(ours)
        // `OTEL_RESOURCE_ATTRIBUTES` wins over our defaults...
        .with_detector(Box::new(EnvResourceDetector::new()))
        // ...but not over the service's own name.
        .with_service_name(service_name)
        .build()
}

fn build_providers<S, L>(
    span_exporter: S,
    log_exporter: L,
    opts: &Options,
    redactor: &Arc<Redactor>,
) -> Providers
where
    S: opentelemetry_sdk::trace::SpanExporter + 'static,
    L: opentelemetry_sdk::logs::LogExporter + 'static,
{
    let resource = resource(opts.service_name, |k| std::env::var(k).ok());

    let span_processor = BatchSpanProcessor::builder(stage::RedactingSpanExporter::new(
        span_exporter,
        Arc::clone(redactor),
    ))
    .with_batch_config(
        BatchConfigBuilder::default()
            .with_scheduled_delay(opts.export_interval)
            .build(),
    )
    .build();
    let traces = SdkTracerProvider::builder()
        .with_resource(resource.clone())
        // Root sampling for every span, remote parent or not: the caller's sampled flag is
        // ignored, so a client can neither force nor suppress what we store.
        .with_sampler(Sampler::AlwaysOn)
        .with_span_processor(span_processor)
        .build();

    let batch = BatchLogProcessor::builder(log_exporter)
        .with_batch_config(
            LogBatchConfig::default()
                .with_scheduled_delay(opts.export_interval)
                .build(),
        )
        .build();
    let logs = SdkLoggerProvider::builder()
        .with_resource(resource)
        .with_log_processor(stage::RedactingLogProcessor::new(
            batch,
            Arc::clone(redactor),
        ))
        .build();

    Providers {
        traces,
        logs,
        metrics: None,
    }
}

fn build_meter_provider<M>(exporter: M, opts: &Options) -> SdkMeterProvider
where
    M: opentelemetry_sdk::metrics::exporter::PushMetricExporter + 'static,
{
    let reader = PeriodicReader::builder(exporter)
        .with_interval(opts.metric_interval)
        .build();
    SdkMeterProvider::builder()
        .with_resource(resource(opts.service_name, |k| std::env::var(k).ok()))
        .with_reader(reader)
        .build()
}

/// Targets whose events describe the exporter machinery itself. OTel's `otel_*!` macros use
/// the package name as target (`opentelemetry-otlp`), while `tracing` macros use the module
/// path (`opentelemetry_sdk::trace`), so both `-` and `_` separators count. `tower_http` is
/// the app's own request tracing (its 5xx "response failed" events), not the exporter.
fn is_internal(target: &str) -> bool {
    if target == "tower_http" || target.starts_with("tower_http::") {
        return false;
    }
    ["opentelemetry", "reqwest", "hyper", "h2", "tower"]
        .iter()
        .any(|p| {
            target.strip_prefix(p).is_some_and(|rest| {
                rest.is_empty()
                    || rest.starts_with('_')
                    || rest.starts_with('-')
                    || rest.starts_with("::")
            })
        })
}

/// Whether an event comes from the exporter machinery. Events bridged from the `log` crate
/// (reqwest, hyper) carry the target `log`; their real target is in the normalized metadata.
fn is_internal_event(event: &Event<'_>) -> bool {
    match event.normalized_metadata() {
        Some(meta) => is_internal(meta.target()),
        None => is_internal(event.metadata().target()),
    }
}

/// Keeps exporter-internal events out of the OTel layers, so export failures never loop back
/// into export.
struct NotInternal;

impl<S: Subscriber> Filter<S> for NotInternal {
    fn enabled(&self, meta: &Metadata<'_>, _cx: &Context<'_, S>) -> bool {
        !is_internal(meta.target())
    }

    fn event_enabled(&self, event: &Event<'_>, _cx: &Context<'_, S>) -> bool {
        !is_internal_event(event)
    }
}

/// Allows one event per interval; the clock is passed in so it can be tested.
pub struct RateLimiter {
    interval: Duration,
    last: Mutex<Option<Instant>>,
}

impl RateLimiter {
    pub fn new(interval: Duration) -> Self {
        Self {
            interval,
            last: Mutex::new(None),
        }
    }

    pub fn allow_at(&self, now: Instant) -> bool {
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        match *last {
            Some(prev) if now.saturating_duration_since(prev) < self.interval => false,
            _ => {
                *last = Some(now);
                true
            }
        }
    }

    pub fn allow(&self) -> bool {
        self.allow_at(Instant::now())
    }
}

/// Console filter: ordinary events pass; exporter-internal events pass only at WARN or above
/// and at most once per interval.
struct InternalLogLimiter(RateLimiter);

impl<S: Subscriber> Filter<S> for InternalLogLimiter {
    fn enabled(&self, _meta: &Metadata<'_>, _cx: &Context<'_, S>) -> bool {
        true
    }

    fn event_enabled(&self, event: &Event<'_>, _cx: &Context<'_, S>) -> bool {
        if !is_internal_event(event) {
            return true;
        }
        *event.metadata().level() <= Level::WARN && self.0.allow()
    }
}

/// Console format: ordinary events use the wrapped format; critical events show the level
/// `CRITICAL`; exporter-internal events print only a timestamp, their level and
/// [`EXPORT_FAILURE_MESSAGE`].
struct ConsoleFormat<F>(F);

impl<S, N, F> FormatEvent<S, N> for ConsoleFormat<F>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
    F: FormatEvent<S, N>,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> std::fmt::Result {
        let meta = event.metadata();
        if is_internal_event(event) {
            SystemTime.format_time(&mut writer)?;
            return writeln!(
                writer,
                " {:>5} telemetry: {EXPORT_FAILURE_MESSAGE}",
                meta.level()
            );
        }
        if !is_critical(event) {
            return self.0.format_event(ctx, writer, event);
        }
        // Formatted without colour, then the level word swapped: the timestamp comes first and
        // never contains it.
        let mut line = String::new();
        self.0.format_event(ctx, Writer::new(&mut line), event)?;
        writer.write_str(&line.replacen("ERROR", CRITICAL_TEXT, 1))
    }
}

/// Install the global subscriber: console output to `writer`, plus OTLP export of spans and
/// logs when `endpoint` is set. A failure to build the exporter is logged and the service
/// carries on without export.
pub fn init<W>(
    endpoint: Option<&str>,
    env_filter: EnvFilter,
    writer: W,
    opts: &Options,
) -> Result<Telemetry, TelemetryError>
where
    W: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    // reqwest is built with `rustls-no-provider` workspace-wide (ls-envelope, via feature
    // unification), so a process-wide provider must exist before any client is built.
    // Err means one is already installed, which is fine.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let (redactor, invalid) = Redactor::with_extra(&opts.extra_redaction);
    let redactor = Arc::new(redactor);
    let built = endpoint.map(|e| build_otlp_providers(e, opts, &redactor));
    let (providers, build_failed) = match built {
        Some(Ok(p)) => (Some(p), false),
        Some(Err(_)) => (None, true),
        None => (None, false),
    };
    install(
        providers,
        Setup {
            build_failed,
            invalid_redaction: invalid.len(),
            redactor,
        },
        env_filter,
        writer,
        opts.service_name,
    )
}

/// Like [`init`], but exporting spans and logs to the given exporters instead of OTLP HTTP, and
/// no metrics (for tests). The resource, redaction, batching and filtering are the same as in
/// production.
pub fn init_with_exporters<S, L, W>(
    span_exporter: S,
    log_exporter: L,
    env_filter: EnvFilter,
    writer: W,
    opts: &Options,
) -> Result<Telemetry, TelemetryError>
where
    S: opentelemetry_sdk::trace::SpanExporter + 'static,
    L: opentelemetry_sdk::logs::LogExporter + 'static,
    W: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    install_exporters(
        span_exporter,
        log_exporter,
        None::<NoMetrics>,
        env_filter,
        writer,
        opts,
    )
}

/// Like [`init_with_exporters`], with metrics exported to `metric_exporter` too.
pub fn init_with_all_exporters<S, L, M, W>(
    span_exporter: S,
    log_exporter: L,
    metric_exporter: M,
    env_filter: EnvFilter,
    writer: W,
    opts: &Options,
) -> Result<Telemetry, TelemetryError>
where
    S: opentelemetry_sdk::trace::SpanExporter + 'static,
    L: opentelemetry_sdk::logs::LogExporter + 'static,
    M: opentelemetry_sdk::metrics::exporter::PushMetricExporter + 'static,
    W: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    install_exporters(
        span_exporter,
        log_exporter,
        Some(metric_exporter),
        env_filter,
        writer,
        opts,
    )
}

/// Stands in for "no metric exporter" in [`init_with_exporters`]; never built.
enum NoMetrics {}

impl opentelemetry_sdk::metrics::exporter::PushMetricExporter for NoMetrics {
    async fn export(
        &self,
        _metrics: &opentelemetry_sdk::metrics::data::ResourceMetrics,
    ) -> opentelemetry_sdk::error::OTelSdkResult {
        match *self {}
    }
    fn force_flush(&self) -> opentelemetry_sdk::error::OTelSdkResult {
        match *self {}
    }
    fn shutdown_with_timeout(&self, _timeout: Duration) -> opentelemetry_sdk::error::OTelSdkResult {
        match *self {}
    }
    fn temporality(&self) -> opentelemetry_sdk::metrics::Temporality {
        match *self {}
    }
}

impl std::fmt::Debug for NoMetrics {
    fn fmt(&self, _f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {}
    }
}

fn install_exporters<S, L, M, W>(
    span_exporter: S,
    log_exporter: L,
    metric_exporter: Option<M>,
    env_filter: EnvFilter,
    writer: W,
    opts: &Options,
) -> Result<Telemetry, TelemetryError>
where
    S: opentelemetry_sdk::trace::SpanExporter + 'static,
    L: opentelemetry_sdk::logs::LogExporter + 'static,
    M: opentelemetry_sdk::metrics::exporter::PushMetricExporter + 'static,
    W: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    let (redactor, invalid) = Redactor::with_extra(&opts.extra_redaction);
    let redactor = Arc::new(redactor);
    let mut providers = build_providers(span_exporter, log_exporter, opts, &redactor);
    providers.metrics = metric_exporter.map(|m| build_meter_provider(m, opts));
    install(
        Some(providers),
        Setup {
            build_failed: false,
            invalid_redaction: invalid.len(),
            redactor,
        },
        env_filter,
        writer,
        opts.service_name,
    )
}

/// What [`install`] needs besides the providers.
struct Setup {
    build_failed: bool,
    /// How many extra redaction entries could not be used.
    invalid_redaction: usize,
    redactor: Arc<Redactor>,
}

fn install<W>(
    providers: Option<Providers>,
    setup: Setup,
    env_filter: EnvFilter,
    writer: W,
    service_name: &'static str,
) -> Result<Telemetry, TelemetryError>
where
    W: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    let trace_layer = providers.as_ref().map(|p| {
        tracing_opentelemetry::layer()
            .with_tracer(p.traces.tracer(service_name))
            .with_filter(NotInternal)
    });
    let log_layer = providers
        .as_ref()
        .map(|p| OpenTelemetryTracingBridge::new(&p.logs).with_filter(NotInternal));

    Registry::default()
        .with(env_filter)
        .with(
            tracing_subscriber::fmt::layer()
                // Colour codes only on a terminal: `docker compose logs` and log files get plain text.
                .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stdout()))
                .with_writer(writer)
                .fmt_fields(stage::RedactingFields::new(Arc::clone(&setup.redactor)))
                .event_format(ConsoleFormat(format::Format::default()))
                .with_filter(InternalLogLimiter(RateLimiter::new(INTERNAL_LOG_INTERVAL))),
        )
        .with(trace_layer)
        .with(log_layer)
        .try_init()
        .map_err(|_| TelemetryError::SubscriberInstalled)?;

    // Incoming `traceparent` / `baggage` are read, and outgoing calls to our services write them.
    opentelemetry::global::set_text_map_propagator(propagation::propagator());
    if let Some(m) = providers.as_ref().and_then(|p| p.metrics.as_ref()) {
        opentelemetry::global::set_meter_provider(m.clone());
    }

    if setup.build_failed {
        tracing::warn!("OTLP exporter could not be configured; telemetry export is disabled");
    }
    if setup.invalid_redaction > 0 {
        // The entries themselves are not echoed: an operator may have pasted a value by mistake.
        tracing::warn!(
            entries = setup.invalid_redaction,
            "some {} entries are not valid patterns and were skipped; the built-in redaction still applies",
            redact::EXTRA_ENV
        );
    }
    Ok(match providers {
        Some(p) => Telemetry {
            traces: Some(p.traces),
            logs: Some(p.logs),
            metrics: p.metrics,
        },
        None => Telemetry::default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limiter_allows_once_per_interval() {
        let l = RateLimiter::new(Duration::from_secs(60));
        let t0 = Instant::now();
        assert!(l.allow_at(t0));
        assert!(!l.allow_at(t0 + Duration::from_secs(1)));
        assert!(!l.allow_at(t0 + Duration::from_secs(59)));
        assert!(l.allow_at(t0 + Duration::from_secs(60)));
        assert!(!l.allow_at(t0 + Duration::from_secs(61)));
    }

    #[test]
    fn internal_targets_are_recognised() {
        assert!(is_internal("opentelemetry_sdk::trace"));
        assert!(is_internal("opentelemetry"));
        assert!(is_internal("reqwest::connect"));
        // Package-name targets used by OTel's internal-logging macros.
        assert!(is_internal("opentelemetry-otlp"));
        assert!(is_internal("opentelemetry-http"));
        assert!(is_internal("opentelemetry-appender-tracing"));
        assert!(is_internal("opentelemetry_sdk"));
        assert!(is_internal("hyper-util"));
        assert!(!is_internal("tower_http::trace::on_failure"));
        assert!(!is_internal("ls_control_plane::app"));
        assert!(!is_internal("opentelemetryish"));
    }

    #[test]
    fn resource_has_version_environment_region_and_edition() {
        let get = |r: &Resource, k: &str| {
            r.get(&opentelemetry::Key::new(k.to_owned()))
                .map(|v| v.as_str().into_owned())
        };
        let defaults = resource("locksmith-core", |_| None);
        assert_eq!(
            get(&defaults, "service.name").as_deref(),
            Some("locksmith-core")
        );
        assert_eq!(
            get(&defaults, "service.version").as_deref(),
            Some(env!("CARGO_PKG_VERSION"))
        );
        assert_eq!(
            get(&defaults, "deployment.environment").as_deref(),
            Some("development")
        );
        assert_eq!(get(&defaults, "locksmith.edition").as_deref(), Some("free"));
        assert_eq!(get(&defaults, "cloud.region"), None);

        let set = resource("locksmith-api", |k| match k {
            ENVIRONMENT_ENV => Some("production".into()),
            EDITION_ENV => Some("cloud".into()),
            "AWS_REGION" => Some("us-east-1".into()),
            _ => None,
        });
        assert_eq!(
            get(&set, "deployment.environment").as_deref(),
            Some("production")
        );
        assert_eq!(get(&set, "locksmith.edition").as_deref(), Some("cloud"));
        assert_eq!(get(&set, "cloud.region").as_deref(), Some("us-east-1"));
    }

    #[test]
    fn signal_urls_append_path_once() {
        assert_eq!(
            signal_url("http://h:4318/", "traces"),
            "http://h:4318/v1/traces"
        );
        assert_eq!(signal_url("http://h:4318", "logs"), "http://h:4318/v1/logs");
        assert_eq!(
            signal_url("http://h:4318/otlp/?token=t", "traces"),
            "http://h:4318/otlp/v1/traces?token=t"
        );
    }
}
