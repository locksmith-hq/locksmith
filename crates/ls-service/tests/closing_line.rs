//! What a request leaves in the log: one closing line that says how it ended, why and where that was decided, and for
//! a panic the line of code, never a payload built at run time (it can quote what was being handled). Runs in its own
//! process because it installs the global subscriber and the panic hook.

use std::io::Write;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use ls_service::telemetry::propagation::trace_requests;
use ls_service::telemetry::{self, Options, Refusal};
use tower::ServiceExt as _;
use tracing_subscriber::EnvFilter;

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

const REQUEST_ID: &str = "0193a3c4-5b6d-7e8f-9a0b-1c2d3e4f5a6b";

async fn refused() -> Response {
    let mut res = StatusCode::FORBIDDEN.into_response();
    res.headers_mut()
        .insert("x-request-id", REQUEST_ID.parse().unwrap());
    Refusal {
        error_type: "no_grant",
        message: Some("this agent has no grant for the secret"),
        at: Some(std::panic::Location::caller()),
    }
    .note(&mut res);
    res
}

#[tokio::test]
async fn a_request_and_a_panic_explain_themselves() {
    let capture = Capture::default();
    let writer = capture.clone();
    let _telemetry = telemetry::init(
        None,
        EnvFilter::new("info"),
        move || writer.clone(),
        &Options::default(),
    )
    .unwrap();
    let app = Router::new()
        .route("/v1/things/{id}", get(refused))
        .route(
            "/broken",
            get(|| async { StatusCode::INTERNAL_SERVER_ERROR }),
        )
        .route("/healthz", get(|| async { "ok" }))
        .layer(axum::middleware::from_fn(trace_requests));
    let lines_of = |path: &'static str| {
        let (app, capture) = (app.clone(), capture.clone());
        async move {
            capture.0.lock().unwrap().clear();
            app.oneshot(Request::get(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let out = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
            out.lines().map(str::to_owned).collect::<Vec<_>>()
        }
    };

    let lines = lines_of("/v1/things/typed-by-a-person?token=abc").await;
    assert_eq!(lines.len(), 1, "{lines:#?}");
    for part in [
        "INFO",
        "request finished",
        "/v1/things/{id}",
        "403",
        "duration_ms",
        "no_grant",
        "this agent has no grant for the secret",
        "crates/ls-service/tests/closing_line.rs:",
        REQUEST_ID,
    ] {
        assert!(lines[0].contains(part), "no {part} in {}", lines[0]);
    }
    assert!(!lines[0].contains("typed-by-a-person"), "{}", lines[0]);

    let lines = lines_of("/broken").await;
    assert!(lines[0].contains("ERROR"), "{lines:#?}");
    assert_eq!(lines_of("/healthz").await, Vec::<String>::new());

    capture.0.lock().unwrap().clear();
    let sample = String::from("canary-in-a-panic");
    let _ = std::thread::spawn(move || panic!("cannot read {sample}")).join();
    let out = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    assert!(out.contains("panicked"), "{out}");
    assert!(
        out.contains("crates/ls-service/tests/closing_line.rs:"),
        "{out}"
    );
    assert!(!out.contains("canary-in-a-panic"), "{out}");
}
