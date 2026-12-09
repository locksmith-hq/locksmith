//! Exporter failure must never fail a request, and export errors reach the console at most
//! once a minute, as a fixed line that never echoes the endpoint (design decision 12). Runs in its own process because it installs the
//! global tracing subscriber.

mod common;

use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use ls_control_plane::telemetry::{self, Options};
use tower::ServiceExt;
use tracing_subscriber::EnvFilter;

#[tokio::test(flavor = "multi_thread")]
async fn unreachable_otlp_endpoint_never_fails_requests_and_logs_once_without_credentials() {
    let capture = common::Capture::default();
    // Port 1 on loopback refuses connections immediately. The endpoint carries credentials in
    // both userinfo and the query; neither may reach the console.
    let telemetry = telemetry::init(
        Some("http://user:SECRET@127.0.0.1:1?token=SECRET"),
        EnvFilter::new("info"),
        capture.clone(),
        &Options {
            export_interval: Duration::from_millis(100),
            export_timeout: Duration::from_millis(500),
            ..Options::default()
        },
    )
    .unwrap();
    assert!(telemetry.exporting());

    let app = common::unreachable_app();
    // Spread requests over several flush intervals so many exports fail.
    for _ in 0..30 {
        let res = app
            .clone()
            // Not a health probe: those finish at debug level.
            .oneshot(Request::get("/nope").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
        // A health probe in between: its "request finished" line is at debug, so it must not
        // reach this info-level console.
        let probe = app
            .clone()
            .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(probe.status(), StatusCode::OK);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let out = capture.contents();
    let internal: Vec<&str> = out
        .lines()
        .filter(|l| l.contains(telemetry::EXPORT_FAILURE_MESSAGE))
        .collect();
    assert_eq!(
        internal.len(),
        1,
        "export failures are logged exactly once inside the window, got {}:\n{}",
        internal.len(),
        internal.join("\n")
    );
    let finished = out
        .lines()
        .filter(|l| l.contains("request finished"))
        .count();
    assert_eq!(
        finished, 30,
        "only the 30 non-probe requests log \"request finished\" at info:\n{out}"
    );
    assert!(
        !out.contains("SECRET"),
        "endpoint credentials leaked:\n{out}"
    );
    assert!(
        !out.contains("127.0.0.1:1"),
        "exporter error text (endpoint) reached the console:\n{out}"
    );

    tokio::task::spawn_blocking(move || telemetry.shutdown())
        .await
        .unwrap();
}
