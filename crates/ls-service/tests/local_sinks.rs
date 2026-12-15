//! The local sinks an install controls (observability design, "On-premise: the organization
//! controls its own logs"): JSON lines on stdout with OTel field names, a filter per sink
//! (OTLP at debug while stdout stays at info), the in-memory ring with its own filter, and the
//! personal-data switch, off by default.
//!
//! Runs in its own process because it installs the global tracing subscriber.

use std::io::Write;
use std::sync::{Arc, Mutex};

use ls_service::telemetry::{self, LogFormat, LogSettings, Options};
use opentelemetry_sdk::logs::InMemoryLogExporter;
use opentelemetry_sdk::trace::InMemorySpanExporter;
use serde_json::Value;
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

#[test]
fn json_stdout_per_sink_filters_and_personal_data() {
    let spans = InMemorySpanExporter::default();
    let logs = InMemoryLogExporter::default();
    let console = Capture::default();
    let telemetry = telemetry::init_with_exporters(
        spans.clone(),
        logs.clone(),
        EnvFilter::new("info"),
        console.clone(),
        &Options {
            service_name: "locksmith-gateway",
            logs: LogSettings {
                format: LogFormat::Json,
                otlp_filter: Some("debug".into()),
                ring_size: 100,
                ring_filter: Some("warn".into()),
                file: None,
            },
            // Off: the default.
            personal_data: false,
            ..Options::default()
        },
    )
    .unwrap();

    {
        let span = tracing::info_span!(
            "http.request",
            otel.name = "GET /v1/x",
            http.route = "/v1/x",
            session_id = "0193a3c4-5b6d-7e8f-9a0b-1c2d3e4f5a6b",
        );
        let _e = span.enter();
        tracing::info!(
            user.email = "ada@example.test",
            client.address = "203.0.113.7",
            member_id = "usr_1",
            "invite sent to ada@example.test"
        );
        tracing::debug!(policy = "p1", "policy matched");
        tracing::warn!(attempt = 2, "provider call retried");
        ls_service::critical!(critical_flow = "secret.read", "critical flow failed");
    }
    telemetry.force_flush();

    let out = String::from_utf8(console.0.lock().unwrap().clone()).unwrap();
    let lines: Vec<Value> = out
        .lines()
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{e}: {l}")))
        .collect();
    // stdout at info: the debug line is not there.
    let bodies: Vec<&str> = lines.iter().map(|l| l["body"].as_str().unwrap()).collect();
    assert_eq!(
        bodies,
        [
            "invite sent to [REDACTED]",
            "provider call retried",
            "critical flow failed"
        ],
        "{out}"
    );
    let invite = &lines[0];
    assert_eq!(invite["severity_text"], "INFO");
    assert_eq!(invite["severity_number"], 9);
    assert_eq!(invite["service.name"], "locksmith-gateway");
    assert!(invite["timestamp"].as_str().unwrap().ends_with('Z'));
    assert_eq!(invite["trace_id"].as_str().unwrap().len(), 32);
    assert_eq!(invite["span_id"].as_str().unwrap().len(), 16);
    let attrs = &invite["attributes"];
    assert_eq!(attrs["user.email"], "[REDACTED]");
    assert_eq!(attrs["client.address"], "[REDACTED]");
    assert_eq!(attrs["member_id"], "usr_1");
    // Span fields reach the event's attributes; tracing-opentelemetry's own settings do not.
    assert_eq!(attrs["http.route"], "/v1/x");
    assert_eq!(attrs["session_id"], "0193a3c4-5b6d-7e8f-9a0b-1c2d3e4f5a6b");
    assert!(attrs.get("otel.name").is_none());
    assert!(
        attrs["code.namespace"]
            .as_str()
            .unwrap()
            .starts_with("local_sinks")
    );
    let critical = &lines[2];
    assert_eq!(critical["severity_text"], "CRITICAL");
    assert_eq!(critical["severity_number"], 21);
    assert_eq!(critical["attributes"]["critical_flow"], "secret.read");
    assert!(
        !out.contains("ada@") && !out.contains("203.0.113.7"),
        "{out}"
    );

    // OTLP at debug: the debug event is exported, and personal data is redacted there too.
    let emitted = format!("{:?}", logs.get_emitted_logs().unwrap());
    assert!(emitted.contains("policy matched"), "OTLP gets debug");
    assert!(!emitted.contains("ada@") && !emitted.contains("203.0.113.7"));

    // The ring at warn: only the warning and the critical event.
    let ring = telemetry.ring().unwrap();
    let held: Vec<String> = ring
        .snapshot()
        .iter()
        .map(|e| e.record.body.clone())
        .collect();
    assert_eq!(held, ["provider call retried", "critical flow failed"]);

    telemetry.shutdown();
}
