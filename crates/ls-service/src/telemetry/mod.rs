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
//! The resource carries `service.name`, `service.version`, `deployment.environment.name` and,
//! for older dashboards, `deployment.environment` (both [`ENVIRONMENT_ENV`], default
//! `development`; the alert rules of `ls-flows` group by the first), `cloud.region` (`AWS_REGION`, when set) and
//! `locksmith.edition` ([`EDITION_ENV`], default `free`); `OTEL_RESOURCE_ATTRIBUTES` overrides
//! any of them except `service.name`.
//!
//! Traces continue the W3C `traceparent` of incoming requests ([`propagation`]) and are always
//! sampled: the caller's sampled flag is ignored, so a client cannot make us store more.
//!
//! Metrics go through the global meter ([`meter`]). Labels must stay low-cardinality: route
//! templates, status classes, flow ids and outcomes, never ids, users or paths.
//!
//! Request spans record the method, route template, status code and ids (request, org, user, agent, session). Headers
//! and bodies are never read here (apart from `traceparent`, `baggage` and a UUID `x-request-id`). Every request ends
//! with one `request finished` line, and panics are logged ([`requests`]).
//!
//! Besides the console and OTLP, an install controls three local sinks ([`settings`]): JSON
//! lines on stdout (`LOCKSMITH_LOG_FORMAT=json`), rotating NDJSON files (`LOCKSMITH_LOG_DIR`)
//! and the in-memory ring of recent events ([`Telemetry::ring`], read by the diagnostics API).
//! Each sink has its own filter, and each builds its records ([`record`]) through the same
//! redaction as the console and OTLP. Personal data (emails, client addresses) is redacted in
//! every sink unless `LOCKSMITH_LOG_PERSONAL_DATA=true`.

pub mod calls;
pub mod diagnostics;
pub mod propagation;
pub mod record;
pub mod redact;
pub mod requests;
pub mod settings;
pub mod sinks;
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
use tracing_subscriber::filter::FilterExt as _;
use tracing_subscriber::fmt::format::{self, Writer};
use tracing_subscriber::fmt::time::{FormatTime, SystemTime};
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields, MakeWriter};
use tracing_subscriber::layer::{Context, Filter, SubscriberExt};
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{Layer, Registry};

pub use calls::{call_refused, call_unanswered};
pub use propagation::{continue_trace, inject_headers, note_route, trace_requests};
pub use record::{LogRecord, Severity};
pub use redact::{REDACTED, Redactor};
pub use requests::{Refusal, request_finished};
pub use settings::{LogFormat, LogSettings, stdout_filter};
pub use sinks::LogRing;
pub use stage::{CRITICAL_FIELD, CRITICAL_TEXT, is_critical};

/// The control plane's OTel `service.name` (the default in [`Options`]).
pub const SERVICE_NAME: &str = "locksmith-api";

/// Minimum spacing between console lines about exporter-internal failures.
pub const INTERNAL_LOG_INTERVAL: Duration = Duration::from_secs(60);

/// The only text printed for an exporter-internal event; the event's own message and fields
/// are dropped because they can contain the endpoint URL.
pub const EXPORT_FAILURE_MESSAGE: &str = "OTLP export failed (details withheld)";

/// The deployment environment (`production`, `staging`, ...), exported as
/// `deployment.environment.name` (the current semantic convention, which the critical-flow
/// alert rules group by) and `deployment.environment`.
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

/// The meter provider to flush after each request, set when [`Options::flush_metrics_per_request`]
/// is on (AWS Lambda; see [`flush_metrics`]).
static LAMBDA_METERS: std::sync::OnceLock<SdkMeterProvider> = std::sync::OnceLock::new();

/// Whether this process runs in AWS Lambda, where the runtime sets `AWS_LAMBDA_FUNCTION_NAME`.
fn on_lambda(lookup: impl Fn(&str) -> Option<String>) -> bool {
    lookup("AWS_LAMBDA_FUNCTION_NAME").is_some_and(|v| !v.trim().is_empty())
}

/// How long a request waits for its metrics to reach the local collector.
const METRIC_FLUSH_TIMEOUT: Duration = Duration::from_secs(2);

/// Push the metrics recorded so far when [`Options::flush_metrics_per_request`] is on (AWS Lambda);
/// otherwise it does nothing.
///
/// Metrics are otherwise pushed on a timer ([`Options::metric_interval`]), but Lambda freezes the
/// process between invocations, so the timer rarely fires and counters such as the critical-flow
/// counter would never arrive. [`trace_requests`] calls this when the handler has answered, before
/// the response leaves the function; the push goes to the collector extension on loopback, which
/// forwards it after the invocation. Bounded by [`METRIC_FLUSH_TIMEOUT`]; a failure is dropped
/// like any other export failure.
///
/// The per-request flush runs once the response headers are ready, so a metric recorded while a
/// streamed body is still being written, or by a background task (such as the audit checkpoint
/// pass), goes out with the next flush. A background task that records a metric calls this itself.
pub async fn flush_metrics() {
    let Some(provider) = LAMBDA_METERS.get() else {
        return;
    };
    let provider = provider.clone();
    let push = tokio::task::spawn_blocking(move || provider.force_flush());
    let _ = tokio::time::timeout(METRIC_FLUSH_TIMEOUT, push).await;
}

/// Axum middleware for a service whose request span comes from elsewhere (the control plane's
/// `TraceLayer`): answer, then [`flush_metrics`]. [`trace_requests`] does the same itself.
pub async fn flush_metrics_after(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let res = next.run(req).await;
    flush_metrics().await;
    res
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
    /// Let emails and client addresses into every sink ([`redact::PERSONAL_DATA_ENV`]); off by
    /// default.
    pub personal_data: bool,
    /// The local sinks and the per-sink filters ([`LogSettings::from_env`] by default).
    pub logs: LogSettings,
    /// Settings that did not parse and fell back to their default (names only), warned about
    /// once logging is up.
    pub invalid_settings: Vec<&'static str>,
    /// Applied to every sink's filter, whatever the settings say (the gateway caps rmcp's
    /// logs this way).
    pub cap_filter: fn(EnvFilter) -> EnvFilter,
    /// Push metrics at the end of every request ([`flush_metrics`]). On by default on AWS
    /// Lambda (`AWS_LAMBDA_FUNCTION_NAME` set), where the process is frozen between
    /// invocations and the timed push rarely runs; off elsewhere.
    pub flush_metrics_per_request: bool,
}

impl Default for Options {
    fn default() -> Self {
        let (logs, invalid_settings) = LogSettings::from_env();
        Self {
            export_interval: Duration::from_secs(5),
            export_timeout: Duration::from_secs(3),
            metric_interval: Duration::from_secs(60),
            service_name: SERVICE_NAME,
            extra_redaction: std::env::var(redact::EXTRA_ENV).unwrap_or_default(),
            personal_data: redact::personal_data_enabled(
                std::env::var(redact::PERSONAL_DATA_ENV).ok().as_deref(),
            ),
            logs,
            invalid_settings,
            cap_filter: |f| f,
            flush_metrics_per_request: on_lambda(|k| std::env::var(k).ok()),
        }
    }
}

impl Options {
    /// The redactor every sink shares, and how many extra redaction entries were unusable.
    fn redactor(&self) -> (Arc<Redactor>, usize) {
        let (r, invalid) = Redactor::with_extra(&self.extra_redaction);
        (
            Arc::new(r.with_personal_data(self.personal_data)),
            invalid.len(),
        )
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

/// Holds the exporters and the local sinks; call [`Telemetry::shutdown`] to flush on exit.
#[derive(Default)]
pub struct Telemetry {
    traces: Option<SdkTracerProvider>,
    logs: Option<SdkLoggerProvider>,
    metrics: Option<SdkMeterProvider>,
    /// Gives spans trace ids for the local sinks when nothing is exported (it exports nothing).
    local_traces: Option<SdkTracerProvider>,
    ring: Option<Arc<LogRing>>,
    files: Option<sinks::FileHandle>,
}

/// How long shutdown waits for queued log lines to reach the files.
const FILE_FLUSH_TIMEOUT: Duration = Duration::from_secs(2);

impl Telemetry {
    /// Whether an OTLP exporter is active.
    pub fn exporting(&self) -> bool {
        self.traces.is_some()
    }

    /// The in-memory ring of recent events (redacted), unless `LOCKSMITH_LOG_RING_SIZE=0`. It
    /// holds this process's events only.
    pub fn ring(&self) -> Option<Arc<LogRing>> {
        self.ring.clone()
    }

    /// Export everything queued so far. Blocking (bounded by the export timeout).
    pub fn force_flush(&self) {
        if let Some(f) = &self.files {
            f.flush(FILE_FLUSH_TIMEOUT);
        }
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
        if let Some(f) = &self.files {
            f.flush(FILE_FLUSH_TIMEOUT);
        }
        if let Some(t) = self.local_traces {
            let _ = t.shutdown();
        }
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
    let environment = setting(ENVIRONMENT_ENV).unwrap_or_else(|| "development".to_owned());
    let mut ours = vec![
        KeyValue::new("service.version", env!("CARGO_PKG_VERSION")),
        KeyValue::new("deployment.environment.name", environment.clone()),
        KeyValue::new("deployment.environment", environment),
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
    let (redactor, invalid_redaction) = opts.redactor();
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
            invalid_redaction,
            redactor,
        },
        env_filter,
        writer,
        opts,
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
    let (redactor, invalid_redaction) = opts.redactor();
    let mut providers = build_providers(span_exporter, log_exporter, opts, &redactor);
    providers.metrics = metric_exporter.map(|m| build_meter_provider(m, opts));
    install(
        Some(providers),
        Setup {
            build_failed: false,
            invalid_redaction,
            redactor,
        },
        env_filter,
        writer,
        opts,
    )
}

/// What [`install`] needs besides the providers.
struct Setup {
    build_failed: bool,
    /// How many extra redaction entries could not be used.
    invalid_redaction: usize,
    redactor: Arc<Redactor>,
}

/// `text` as a filter capped by `cap`; `None` when it does not parse.
fn sink_filter(text: &str, cap: fn(EnvFilter) -> EnvFilter) -> Option<EnvFilter> {
    EnvFilter::try_new(text).ok().map(cap)
}

fn install<W>(
    providers: Option<Providers>,
    setup: Setup,
    env_filter: EnvFilter,
    writer: W,
    opts: &Options,
) -> Result<Telemetry, TelemetryError>
where
    W: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    let service_name = opts.service_name;
    let logs = &opts.logs;
    let cap = opts.cap_filter;
    // The stdout filter is also every other sink's default.
    let stdout_text = env_filter.to_string();
    let mut bad_filters: Vec<&'static str> = Vec::new();
    let mut filter_for = |own: Option<&String>, name: &'static str| {
        let text = own.unwrap_or(&stdout_text);
        sink_filter(text, cap).unwrap_or_else(|| {
            bad_filters.push(name);
            sink_filter(&stdout_text, cap).unwrap_or_else(|| cap(EnvFilter::new("info")))
        })
    };
    let otlp_text = logs.otlp_filter.as_ref();
    let any_local = logs.format == LogFormat::Json || logs.file.is_some() || logs.ring_size > 0;

    // Spans get trace ids for the local sinks even when nothing is exported: a provider with no
    // exporter, whose spans end in nothing.
    let local_traces = (providers.is_none() && any_local).then(|| {
        SdkTracerProvider::builder()
            .with_sampler(Sampler::AlwaysOn)
            .build()
    });
    let tracer = providers
        .as_ref()
        .map(|p| p.traces.tracer(service_name))
        .or_else(|| local_traces.as_ref().map(|t| t.tracer(service_name)));
    let trace_layer = tracer.map(|t| {
        tracing_opentelemetry::layer()
            .with_tracer(t)
            .with_filter(filter_for(otlp_text, settings::LOG_OTLP_ENV).and(NotInternal))
    });
    let log_layer = providers.as_ref().map(|p| {
        stage::ContextBridge(OpenTelemetryTracingBridge::new(&p.logs))
            .with_filter(filter_for(otlp_text, settings::LOG_OTLP_ENV).and(NotInternal))
    });

    // The session and org ids the OTLP log records carry, recorded whatever the sinks' filters.
    let log_layer_context = providers.as_ref().map(|_| stage::request_context_layer());

    let stdout_filter = cap(env_filter);
    let limiter = || InternalLogLimiter(RateLimiter::new(INTERNAL_LOG_INTERVAL));
    let (text_layer, json_layer) = match logs.format {
        LogFormat::Text => (
            Some(
                tracing_subscriber::fmt::layer()
                    // Colour codes only on a terminal: `docker compose logs` and log files get plain text.
                    .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stdout()))
                    .with_writer(writer)
                    .fmt_fields(stage::RedactingFields::new(Arc::clone(&setup.redactor)))
                    .event_format(ConsoleFormat(format::Format::default()))
                    .with_filter(stdout_filter.and(limiter())),
            ),
            None,
        ),
        LogFormat::Json => (
            None,
            Some(
                sinks::JsonLayer::new(writer, Arc::clone(&setup.redactor), service_name)
                    .with_filter(stdout_filter.and(limiter())),
            ),
        ),
    };

    let ring = (logs.ring_size > 0).then(|| Arc::new(LogRing::new(logs.ring_size)));
    let ring_layer = ring.as_ref().map(|r| {
        sinks::RingLayer::new(Arc::clone(r), Arc::clone(&setup.redactor), service_name).with_filter(
            filter_for(logs.ring_filter.as_ref(), settings::LOG_RING_ENV).and(NotInternal),
        )
    });

    let mut file_failed = false;
    let mut files = None;
    let file_layer = logs.file.as_ref().and_then(|f| {
        match sinks::FileLayer::start(f, Arc::clone(&setup.redactor), service_name) {
            Ok((layer, handle)) => {
                files = Some(handle);
                Some(layer.with_filter(
                    filter_for(f.filter.as_ref(), settings::LOG_FILE_ENV).and(NotInternal),
                ))
            }
            Err(_) => {
                file_failed = true;
                None
            }
        }
    });

    Registry::default()
        .with(text_layer)
        .with(json_layer)
        .with(ring_layer)
        .with(file_layer)
        .with(trace_layer)
        .with(log_layer)
        .with(log_layer_context)
        .try_init()
        .map_err(|_| TelemetryError::SubscriberInstalled)?;
    requests::log_panics();

    // Incoming `traceparent` / `baggage` are read, and outgoing calls to our services write them.
    opentelemetry::global::set_text_map_propagator(propagation::propagator());
    if let Some(m) = providers.as_ref().and_then(|p| p.metrics.as_ref()) {
        opentelemetry::global::set_meter_provider(m.clone());
        if opts.flush_metrics_per_request {
            let _ = LAMBDA_METERS.set(m.clone());
        }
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
    for name in opts.invalid_settings.iter().chain(&bad_filters) {
        // Only the name: the value is the operator's and may be anything.
        tracing::warn!(
            setting = *name,
            "invalid log setting ignored; its default applies"
        );
    }
    if file_failed {
        tracing::warn!(
            "{} could not be opened for writing; logs are not written to files",
            settings::LOG_DIR_ENV
        );
    }
    let mut t = match providers {
        Some(p) => Telemetry {
            traces: Some(p.traces),
            logs: Some(p.logs),
            metrics: p.metrics,
            ..Telemetry::default()
        },
        None => Telemetry::default(),
    };
    t.local_traces = local_traces;
    t.ring = ring;
    t.files = files;
    Ok(t)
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
    fn lambda_is_detected_by_its_function_name() {
        assert!(on_lambda(
            |k| (k == "AWS_LAMBDA_FUNCTION_NAME").then(|| "api".to_owned())
        ));
        assert!(!on_lambda(
            |k| (k == "AWS_LAMBDA_FUNCTION_NAME").then(|| " ".to_owned())
        ));
        assert!(!on_lambda(|_| None));
    }

    #[tokio::test]
    async fn flush_without_lambda_meters_is_a_no_op() {
        // Nothing is set outside Lambda, so this returns at once.
        flush_metrics().await;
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
        assert_eq!(
            get(&defaults, "deployment.environment.name").as_deref(),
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
        assert_eq!(
            get(&set, "deployment.environment.name").as_deref(),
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
