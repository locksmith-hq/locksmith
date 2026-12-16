//! On AWS Lambda the process is frozen between invocations, so the periodic metrics push rarely
//! runs: the request middleware (`flush_metrics_after`, or `trace_requests`) pushes the request's metrics before answering. Its own process,
//! because it installs the global subscriber and meter.

use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::Request;
use axum::routing::get;
use ls_service::telemetry::{self, Options};
use opentelemetry_sdk::logs::InMemoryLogExporter;
use opentelemetry_sdk::metrics::InMemoryMetricExporter;
use opentelemetry_sdk::trace::InMemorySpanExporter;
use tower::ServiceExt;
use tracing_subscriber::EnvFilter;

async fn count() -> &'static str {
    telemetry::meter()
        .u64_counter("lambda_flush_test")
        .build()
        .add(1, &[]);
    "ok"
}

async fn count_traced() -> &'static str {
    telemetry::meter()
        .u64_counter("lambda_flush_traced_test")
        .build()
        .add(1, &[]);
    "ok"
}

fn pushed(metrics: &InMemoryMetricExporter, name: &str) -> bool {
    metrics.get_finished_metrics().unwrap().iter().any(|rm| {
        rm.scope_metrics()
            .any(|sm| sm.metrics().any(|m| m.name() == name))
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn on_lambda_each_request_pushes_its_metrics() {
    let metrics = InMemoryMetricExporter::default();
    let _telemetry = telemetry::init_with_all_exporters(
        InMemorySpanExporter::default(),
        InMemoryLogExporter::default(),
        metrics.clone(),
        EnvFilter::new("info"),
        std::io::sink,
        &Options {
            service_name: "locksmith-api",
            // Far beyond the test: only the per-request flush can push.
            metric_interval: Duration::from_secs(3600),
            // What AWS_LAMBDA_FUNCTION_NAME turns on.
            flush_metrics_per_request: true,
            ..Options::default()
        },
    )
    .unwrap();

    let app = Router::new()
        .route("/count", get(count))
        .layer(axum::middleware::from_fn(telemetry::flush_metrics_after));
    let res = app
        .oneshot(Request::get("/count").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert!(res.status().is_success());
    assert!(
        pushed(&metrics, "lambda_flush_test"),
        "the request's counter was pushed before the answer"
    );

    // The gateway and core path: `trace_requests` flushes by itself. Same process, since the
    // global meter is already set.
    let app = Router::new()
        .route("/count", get(count_traced))
        .layer(axum::middleware::from_fn(telemetry::trace_requests));
    let res = app
        .oneshot(Request::get("/count").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert!(res.status().is_success());
    assert!(
        pushed(&metrics, "lambda_flush_traced_test"),
        "trace_requests pushed the request's counter before the answer"
    );
}
