//! W3C trace context (observability design, "End-to-end tracing from a web session to the
//! backend"): a request carrying `traceparent` continues the caller's trace, and a valid
//! `ls.session_id` from `baggage` is recorded on the request span as `session_id`.
//!
//! Incoming headers are untrusted:
//! - only the trace id and parent span id are taken; `tracestate` and every other baggage key
//!   are dropped, so nothing a client sends rides along into our telemetry or onward calls;
//! - the sampler installed by [`super::init`] ignores the caller's sampled flag, so a client
//!   cannot make us store more (or less) than our own rule;
//! - a malformed `traceparent` starts a new trace; a session id that is not a UUID is dropped.
//!
//! Outbound calls to our own services forward the current trace with [`inject_headers`]. Never
//! use it for a third-party destination: trace ids stay within Locksmith.

use axum::extract::{MatchedPath, Request};
use axum::http::{HeaderMap, HeaderName, HeaderValue};
use axum::middleware::Next;
use axum::response::Response;
use opentelemetry::baggage::BaggageExt as _;
use opentelemetry::propagation::{Extractor, Injector, TextMapCompositePropagator};
use opentelemetry::trace::{SpanContext, TraceContextExt as _, TraceState};
use opentelemetry::{Context, KeyValue};
use opentelemetry_sdk::propagation::{BaggagePropagator, TraceContextPropagator};
use tracing::Instrument as _;
use tracing_opentelemetry::OpenTelemetrySpanExt as _;

/// The baggage key the console sets to a random UUID per browser tab session.
pub const SESSION_BAGGAGE_KEY: &str = "ls.session_id";

/// The span field a valid session id is recorded in. A request span that should carry it
/// declares `session_id = tracing::field::Empty`.
pub const SESSION_FIELD: &str = "session_id";

/// The only request headers read here.
const TRACE_HEADERS: [&str; 2] = ["traceparent", "baggage"];

/// The propagators installed globally by [`super::init`]: W3C Trace Context and Baggage.
pub fn propagator() -> TextMapCompositePropagator {
    TextMapCompositePropagator::new(vec![
        Box::new(TraceContextPropagator::new()),
        Box::new(BaggagePropagator::new()),
    ])
}

/// Reads only the trace headers from an incoming request.
struct TraceHeaders<'a>(&'a HeaderMap);

impl Extractor for TraceHeaders<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        if !TRACE_HEADERS.contains(&key) {
            return None;
        }
        self.0.get(key).and_then(|v| v.to_str().ok())
    }

    fn keys(&self) -> Vec<&str> {
        TRACE_HEADERS
            .iter()
            .copied()
            .filter(|k| self.0.contains_key(*k))
            .collect()
    }
}

/// A canonical hyphenated UUID, or nothing.
fn session_id(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.len() != 36 {
        return None;
    }
    uuid::Uuid::try_parse(raw)
        .ok()
        .map(|u| u.hyphenated().to_string())
}

/// The caller's trace and session id from `headers`, reduced to what we trust: the remote span
/// context without its trace state, and a valid `ls.session_id` as the only baggage. `None`
/// when the request carries no valid `traceparent` and no valid session id.
pub fn extract(headers: &HeaderMap) -> (Option<SpanContext>, Option<String>) {
    let cx = opentelemetry::global::get_text_map_propagator(|p| p.extract(&TraceHeaders(headers)));
    let remote = cx.span().span_context().clone();
    let parent = remote.is_valid().then(|| {
        SpanContext::new(
            remote.trace_id(),
            remote.span_id(),
            remote.trace_flags(),
            true,
            TraceState::NONE,
        )
    });
    let session = cx
        .baggage()
        .get(SESSION_BAGGAGE_KEY)
        .and_then(|v| session_id(v.as_str()));
    (parent, session)
}

/// Make `span` continue the trace in `headers` and record a valid session id on it. Call it
/// right after creating the request span, before it is entered.
pub fn continue_trace(span: &tracing::Span, headers: &HeaderMap) {
    let (parent, session) = extract(headers);
    if parent.is_none() && session.is_none() {
        return;
    }
    let mut cx = Context::new();
    if let Some(sc) = parent {
        cx = cx.with_remote_span_context(sc);
    }
    if let Some(id) = &session {
        span.record(SESSION_FIELD, id.as_str());
        cx = cx.with_baggage([KeyValue::new(SESSION_BAGGAGE_KEY, id.clone())]);
    }
    // Fails only when the span is disabled or already started; either way it runs untraced.
    let _ = span.set_parent(cx);
}

/// `traceparent` (and the validated session id as `baggage`) for the current span, to send on a
/// call to another Locksmith service. Empty when no trace is active.
pub fn inject_headers() -> Vec<(HeaderName, HeaderValue)> {
    struct Headers(Vec<(HeaderName, HeaderValue)>);
    impl Injector for Headers {
        fn set(&mut self, key: &str, value: String) {
            if let (Ok(k), Ok(v)) = (
                HeaderName::try_from(key),
                HeaderValue::try_from(value.as_str()),
            ) {
                self.0.push((k, v));
            }
        }
    }
    let cx = tracing::Span::current().context();
    let mut out = Headers(Vec::new());
    opentelemetry::global::get_text_map_propagator(|p| p.inject_context(&cx, &mut out));
    out.0
}

/// The server span of one request: named by route template (`GET /v1/things/{id}`), never by
/// the raw path; method and route now, status code when the response is ready; continuing the
/// caller's trace. No headers, no bodies.
pub fn request_span(req: &Request) -> tracing::Span {
    let method = req.method().as_str();
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map_or("unmatched", MatchedPath::as_str);
    let span = tracing::info_span!(
        "http.request",
        otel.name = %format_args!("{method} {route}"),
        otel.kind = "server",
        http.request.method = method,
        http.route = route,
        http.response.status_code = tracing::field::Empty,
        request_id = tracing::field::Empty,
        session_id = tracing::field::Empty,
    );
    continue_trace(&span, req.headers());
    span
}

/// Axum middleware for the routes of a router another router calls as its fallback: tells [`trace_requests`] around the
/// outer one, which matched no route itself, which template answered.
pub async fn note_route(
    route: Option<axum::Extension<MatchedPath>>,
    req: Request,
    next: Next,
) -> Response {
    let mut res = next.run(req).await;
    if let Some(axum::Extension(route)) = route {
        res.extensions_mut().insert(route);
    }
    res
}

/// Axum middleware: run the request inside [`request_span`] and log its closing line
/// ([`super::request_finished`]). For a
/// service with no request span of its own (the gateway); the control plane's `TraceLayer` calls
/// [`continue_trace`] instead.
pub async fn trace_requests(req: Request, next: Next) -> Response {
    let routed = req.extensions().get::<MatchedPath>().cloned();
    let method = req.method().clone();
    let span = request_span(&req);
    let probe = matches!(req.uri().path(), "/healthz" | "/readyz");
    let started = std::time::Instant::now();
    let res = next.run(req).instrument(span.clone()).await;
    if let (None, Some(route)) = (&routed, res.extensions().get::<MatchedPath>()) {
        let route = route.as_str();
        span.record("otel.name", format!("{method} {route}"));
        span.record("http.route", route);
    }
    // The id a handler answered with, which the caller may quote.
    if let Some(id) = super::requests::request_id(res.headers()) {
        span.record("request_id", id);
    }
    super::request_finished(&span, &res, started.elapsed(), probe);
    // On Lambda, push this request's metrics before the function is frozen (no-op elsewhere).
    super::flush_metrics().await;
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(
                HeaderName::try_from(*k).unwrap(),
                HeaderValue::try_from(*v).unwrap(),
            );
        }
        h
    }

    fn with_propagator<T>(f: impl FnOnce() -> T) -> T {
        opentelemetry::global::set_text_map_propagator(propagator());
        f()
    }

    #[test]
    fn traceparent_and_session_id_are_taken_and_the_rest_dropped() {
        with_propagator(|| {
            let h = headers(&[
                (
                    "traceparent",
                    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00",
                ),
                ("tracestate", "vendor=opaque"),
                (
                    "baggage",
                    "ls.session_id=0193a3c4-5b6d-7e8f-9a0b-1c2d3e4f5a6b,user=alice",
                ),
            ]);
            let (parent, session) = extract(&h);
            let parent = parent.expect("parent");
            assert_eq!(
                parent.trace_id().to_string(),
                "4bf92f3577b34da6a3ce929d0e0e4736"
            );
            assert!(parent.is_remote());
            assert_eq!(parent.trace_state().header(), "");
            assert_eq!(
                session.as_deref(),
                Some("0193a3c4-5b6d-7e8f-9a0b-1c2d3e4f5a6b")
            );
        });
    }

    #[test]
    fn malformed_values_are_ignored() {
        with_propagator(|| {
            let h = headers(&[
                ("traceparent", "00-zz-00f067aa0ba902b7-01"),
                ("baggage", "ls.session_id=not-a-uuid"),
            ]);
            assert_eq!(extract(&h), (None, None));
            let h = headers(&[("baggage", "ls.session_id=0193a3c45b6d7e8f9a0b1c2d3e4f5a6b")]);
            assert_eq!(extract(&h).1, None, "only the hyphenated form");
        });
    }
}
