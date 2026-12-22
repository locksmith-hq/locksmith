//! OTLP log records carry the request's `session_id` and `org_id` whatever the local sinks'
//! filters (here: text to stdout at `warn`, no ring, no file, OTLP at `info`), and take them from
//! the event's own parent span, also when the event names one with `parent:`. Runs in its own
//! process because it installs the global tracing subscriber.

use ls_service::telemetry::settings::{LogFormat, LogSettings};
use ls_service::telemetry::{self, Options};
use opentelemetry_sdk::logs::InMemoryLogExporter;
use opentelemetry_sdk::trace::InMemorySpanExporter;
use tracing_subscriber::EnvFilter;

fn attr(
    log: &opentelemetry_sdk::logs::in_memory_exporter::LogDataWithResource,
    key: &str,
) -> Option<String> {
    log.record
        .attributes_iter()
        .find(|(k, _)| k.as_str() == key)
        .map(|(_, v)| format!("{v:?}"))
}

#[tokio::test(flavor = "multi_thread")]
async fn log_records_carry_their_own_requests_ids() {
    let spans = InMemorySpanExporter::default();
    let logs = InMemoryLogExporter::default();
    let telemetry = telemetry::init_with_exporters(
        spans,
        logs.clone(),
        EnvFilter::new("warn"),
        std::io::sink,
        &Options {
            service_name: "locksmith-test",
            logs: LogSettings {
                format: LogFormat::Text,
                file: None,
                ring_size: 0,
                ring_filter: None,
                otlp_filter: Some("info".into()),
            },
            ..Options::default()
        },
    )
    .unwrap();

    let a = tracing::info_span!(
        "http.request",
        session_id = "session-a",
        org_id = tracing::field::Empty
    );
    a.record("org_id", tracing::field::display("org-a"));
    let b = tracing::info_span!("http.request", session_id = "session-b");
    {
        let _in_b = b.enter();
        tracing::info!("in b");
        tracing::info!(parent: &a, "in a, while b is current");
    }
    tracing::info!("outside");

    let telemetry = tokio::task::spawn_blocking(move || {
        telemetry.force_flush();
        telemetry
    })
    .await
    .unwrap();
    let emitted = logs.get_emitted_logs().unwrap();
    let by_body = |body: &str| {
        emitted
            .iter()
            .find(|l| format!("{:?}", l.record.body()).contains(body))
            .unwrap_or_else(|| panic!("no record {body}: {emitted:#?}"))
    };
    let in_b = by_body("in b");
    assert!(attr(in_b, "session_id").unwrap().contains("session-b"));
    assert_eq!(attr(in_b, "org_id"), None);
    let in_a = by_body("in a, while b is current");
    assert!(attr(in_a, "session_id").unwrap().contains("session-a"));
    assert!(attr(in_a, "org_id").unwrap().contains("org-a"));
    assert_eq!(attr(by_body("outside"), "session_id"), None);

    tokio::task::spawn_blocking(move || telemetry.shutdown())
        .await
        .unwrap();
}
