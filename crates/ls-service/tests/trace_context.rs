//! W3C trace context and metrics end to end: a request with `traceparent` and `baggage`
//! continues the caller's trace even when the caller asked not to sample, records only a valid
//! `ls.session_id`, and forwards the trace (and nothing else from the caller's baggage) on calls
//! to our own services; the global meter exports with the service resource. Runs in its own
//! process because it installs the global tracing subscriber.

use std::io::Write;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::http::Request;
use axum::routing::get;
use ls_service::telemetry::{self, Options};
use opentelemetry::{Key, KeyValue, Value};
use opentelemetry_sdk::logs::InMemoryLogExporter;
use opentelemetry_sdk::metrics::InMemoryMetricExporter;
use opentelemetry_sdk::trace::{InMemorySpanExporter, SpanData};
use tower::ServiceExt;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::MakeWriter;

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Capture {
    type Writer = Capture;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

fn attr<'a>(span: &'a SpanData, key: &str) -> Option<&'a Value> {
    span.attributes
        .iter()
        .find(|kv| kv.key.as_str() == key)
        .map(|kv| &kv.value)
}

/// Answers with the headers it would send to another Locksmith service.
async fn forward() -> String {
    tracing::info!("handled");
    telemetry::inject_headers()
        .iter()
        .map(|(k, v)| format!("{k}: {}\n", v.to_str().unwrap()))
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn requests_continue_the_callers_trace_and_metrics_export() {
    let spans = InMemorySpanExporter::default();
    let logs = InMemoryLogExporter::default();
    let metrics = InMemoryMetricExporter::default();
    let telemetry = telemetry::init_with_all_exporters(
        spans.clone(),
        logs.clone(),
        metrics.clone(),
        EnvFilter::new("info"),
        Capture::default(),
        &Options {
            service_name: "locksmith-gateway",
            ..Options::default()
        },
    )
    .unwrap();

    let app = Router::new()
        .route("/v1/things/{id}", get(forward))
        .layer(axum::middleware::from_fn(telemetry::trace_requests));

    let trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
    let parent_id = "00f067aa0ba902b7";
    let session = "0193a3c4-5b6d-7e8f-9a0b-1c2d3e4f5a6b";
    let res = app
        .clone()
        .oneshot(
            Request::get("/v1/things/42")
                // Flags 00: the caller did not sample. We record it anyway.
                .header("traceparent", format!("00-{trace_id}-{parent_id}-00"))
                .header("tracestate", "vendor=opaque")
                .header("baggage", format!("ls.session_id={session},user=alice"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let forwarded = String::from_utf8(
        axum::body::to_bytes(res.into_body(), 4096)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();

    // A request with a malformed header and a bad session id starts a new trace.
    let res = app
        .oneshot(
            Request::get("/v1/things/43")
                .header("traceparent", "00-not-a-trace-01")
                .header("baggage", "ls.session_id=not-a-uuid")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), 200);

    telemetry::meter()
        .u64_counter("locksmith_critical_flow_total")
        .build()
        .add(
            1,
            &[
                KeyValue::new("flow", "secret.read"),
                KeyValue::new("outcome", "failure"),
            ],
        );

    let telemetry = tokio::task::spawn_blocking(move || {
        telemetry.force_flush();
        telemetry
    })
    .await
    .unwrap();

    let finished = spans.get_finished_spans().unwrap();
    let server: Vec<&SpanData> = finished
        .iter()
        .filter(|s| s.name == "GET /v1/things/{id}")
        .collect();
    assert_eq!(server.len(), 2, "{finished:#?}");
    let continued = server
        .iter()
        .find(|s| s.span_context.trace_id().to_string() == trace_id)
        .expect("the first request continues the caller's trace");
    assert_eq!(continued.parent_span_id.to_string(), parent_id);
    assert!(continued.parent_span_is_remote);
    assert!(continued.span_context.is_sampled());
    assert_eq!(continued.span_kind, opentelemetry::trace::SpanKind::Server);
    assert_eq!(
        attr(continued, "session_id").map(Value::as_str).as_deref(),
        Some(session)
    );
    assert_eq!(
        attr(continued, "http.response.status_code"),
        Some(&Value::I64(200))
    );
    let fresh = server
        .iter()
        .find(|s| s.span_context.trace_id().to_string() != trace_id)
        .expect("the second request starts a trace");
    assert!(!fresh.parent_span_is_remote);
    assert_eq!(attr(fresh, "session_id"), None);

    // The log line inside the request carries the session id, so logs are found by session.
    let emitted = logs.get_emitted_logs().unwrap();
    let handled: Vec<_> = emitted
        .iter()
        .filter(|l| format!("{:?}", l.record.body()).contains("handled"))
        .collect();
    assert_eq!(handled.len(), 2, "{emitted:#?}");
    let sessions: Vec<Option<String>> = handled
        .iter()
        .map(|l| {
            l.record
                .attributes_iter()
                .find(|(k, _)| k.as_str() == "session_id")
                .map(|(_, v)| format!("{v:?}"))
        })
        .collect();
    assert_eq!(
        sessions
            .iter()
            .filter(|s| s.as_deref().is_some_and(|v| v.contains(session)))
            .count(),
        1,
        "{sessions:?}"
    );
    assert_eq!(
        sessions.iter().filter(|s| s.is_none()).count(),
        1,
        "{sessions:?}"
    );

    // Nothing else the caller sent reaches our telemetry.
    let exported = format!("{finished:?}\n{:?}", logs.get_emitted_logs().unwrap());
    for foreign in ["alice", "vendor=opaque", "not-a-uuid"] {
        assert!(!exported.contains(foreign), "{foreign} exported");
    }

    // The forwarded headers carry this trace and the validated session id only.
    assert!(
        forwarded.contains(&format!("traceparent: 00-{trace_id}-")),
        "{forwarded}"
    );
    assert!(
        forwarded.contains(&format!("baggage: ls.session_id={session}")),
        "{forwarded}"
    );
    assert!(
        !forwarded.contains("alice") && !forwarded.contains("vendor"),
        "{forwarded}"
    );

    // Metrics: exported with the service's resource.
    let exported = metrics.get_finished_metrics().unwrap();
    let rm = exported
        .iter()
        .find(|rm| {
            rm.scope_metrics()
                .flat_map(|sm| sm.metrics())
                .any(|m| m.name() == "locksmith_critical_flow_total")
        })
        .expect("the counter is exported");
    assert_eq!(
        rm.resource().get(&Key::new("service.name")),
        Some(Value::from("locksmith-gateway"))
    );
    assert!(rm.resource().get(&Key::new("service.version")).is_some());

    tokio::task::spawn_blocking(move || telemetry.shutdown())
        .await
        .unwrap();
}
