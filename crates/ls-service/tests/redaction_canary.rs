//! The canary test (observability design, "Secret redaction, enforced in code"): a random
//! secret is logged through every risky route, at every level including debug and trace and the
//! critical level, and must appear nowhere: not in the exported logs, not in the exported spans,
//! not on the console, not in the log files, not in the in-memory ring, and not in what the
//! diagnostics export writes from it. Identifiers that only look sensitive (`secret_id`) must
//! survive.
//!
//! Runs in its own process because it installs the global tracing subscriber.

use std::io::Write;
use std::sync::{Arc, Mutex};

use ls_service::telemetry::diagnostics::{self, ExportFormat, LogQuery};
use ls_service::telemetry::settings::FileSettings;
use ls_service::telemetry::{self, LogSettings, Options, Redactor};
use opentelemetry::logs::Severity;
use opentelemetry_sdk::logs::InMemoryLogExporter;
use opentelemetry_sdk::trace::InMemorySpanExporter;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::MakeWriter;

/// Console capture.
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

/// A `Debug` type that carries a credential, as request and header types do.
#[derive(Debug)]
#[allow(dead_code, reason = "only formatted with Debug")]
struct OutboundRequest {
    url: String,
    authorization: String,
}

/// A `Debug` type whose credential is wrapped, so its value is not one bare word.
#[derive(Debug)]
#[allow(dead_code, reason = "only formatted with Debug")]
struct WrappedCredential {
    token: Option<String>,
    api_key: Vec<String>,
}

/// An error whose source chain carries the secret.
#[derive(Debug)]
struct Wrapped(std::io::Error);

impl std::fmt::Display for Wrapped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("upstream call failed")
    }
}

impl std::error::Error for Wrapped {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

#[test]
fn canary_secret_reaches_no_sink() {
    let canary = format!("CaNaRy{}", uuid::Uuid::new_v4().simple());
    let safe_id = format!("sid{}", uuid::Uuid::new_v4().simple());

    let spans = InMemorySpanExporter::default();
    let logs = InMemoryLogExporter::default();
    let console = Capture::default();
    let dir = std::env::temp_dir().join(format!("ls-canary-{}", uuid::Uuid::new_v4().simple()));
    let telemetry = telemetry::init_with_exporters(
        spans.clone(),
        logs.clone(),
        // Every level, the most dangerous setting.
        EnvFilter::new("trace"),
        console.clone(),
        &Options {
            // An operator's own rules add to the built-in ones.
            extra_redaction: "customer_ref, re:INTERNAL-[0-9a-f]{8}".to_owned(),
            logs: LogSettings {
                file: Some(FileSettings {
                    dir: dir.clone(),
                    filter: None,
                    max_bytes: 10 * 1024 * 1024,
                    max_files: 2,
                    max_age: None,
                }),
                ring_size: 1000,
                ..LogSettings::default()
            },
            ..Options::default()
        },
    )
    .unwrap();

    let jwt = format!("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZ2VudCJ9.{canary}");
    let pem = format!("-----BEGIN PRIVATE KEY-----\n{canary}\n-----END PRIVATE KEY-----");
    let query_url = format!("https://api.example.test/cb?state=ok&access_token={canary}");
    let userinfo_url = format!("https://deploy:{canary}@git.example.test/repo.git");
    let request = OutboundRequest {
        url: "https://api.example.test/v1".to_owned(),
        authorization: canary.clone(),
    };
    let extra = format!(
        "INTERNAL-{}",
        &uuid::Uuid::new_v4().simple().to_string()[..8]
    );

    {
        // A span carrying the secret in its own attributes, set at creation and recorded later.
        let span = tracing::info_span!(
            "relay",
            secret_id = %safe_id,
            password = %canary,
            url = %query_url,
            token = tracing::field::Empty,
        );
        span.record("token", canary.as_str());
        let _entered = span.enter();

        // Deny-listed field names, every formatting route.
        tracing::info!(password = %canary, secret_id = %safe_id, "login attempt");
        tracing::info!(token = canary.as_str(), "token issued");
        tracing::info!(value = ?canary, "secret written");
        tracing::warn!(api_key = %canary, client_secret = %canary, "provider call retried");
        tracing::info!(customer_ref = %canary, "operator-listed field");
        // Secret shapes inside messages and ordinary fields.
        tracing::info!("sent header Authorization: Bearer {canary}");
        tracing::info!(header = %format!("Basic {canary}"), "proxy auth");
        tracing::info!(jwt_seen = %jwt, "token parsed: {jwt}");
        tracing::error!(detail = %pem, "key rejected: {pem}");
        tracing::info!(url = %query_url, "callback {query_url}");
        tracing::info!(remote = %userinfo_url, "cloning {userinfo_url}");
        tracing::info!(token_shape = %format!("lsk_{canary}"), "daemon token lsk_{canary}");
        tracing::info!(req = ?request, "outbound request");
        tracing::info!(note = %format!("password={canary}"), "form posted");
        tracing::info!("sent header Authorization: Token {canary}");
        tracing::info!(header = %format!("Authorization: Digest response=\"{canary}\""), "proxy auth");
        let wrapped = WrappedCredential {
            token: Some(canary.clone()),
            api_key: vec![String::from("first"), canary.clone()],
        };
        tracing::info!(creds = ?wrapped, "wrapped credential");
        tracing::info!("loaded {wrapped:?}");
        tracing::info!("operator pattern {extra}");
        let err = Wrapped(std::io::Error::other(format!(
            "auth failed with Bearer {canary}"
        )));
        tracing::error!(
            error = &err as &(dyn std::error::Error + 'static),
            "relay failed"
        );
        // Debug and trace: where secrets leak most.
        tracing::debug!(secret = %canary, "policy matched for Bearer {canary}");
        tracing::trace!(plaintext = %canary, frame = %jwt, "frame decoded");
        // The critical level.
        ls_service::critical!(
            critical_flow = "secret.read",
            error = %format!("upstream said: token={canary}"),
            "critical flow failed"
        );
    }

    telemetry.force_flush();
    let finished = spans.get_finished_spans().unwrap();
    let emitted = logs.get_emitted_logs().unwrap();
    let exported_spans = format!("{finished:?}");
    let exported_logs = format!("{emitted:?}");
    let out = String::from_utf8(console.0.lock().unwrap().clone()).unwrap();
    let ring = telemetry.ring().expect("the ring is on by default");
    let ring_text = ring
        .snapshot()
        .iter()
        .map(|e| e.record.to_json_line())
        .collect::<Vec<_>>()
        .join("\n");
    let files = std::fs::read_to_string(dir.join("locksmith-api.ndjson")).unwrap();
    let (records, rescanned) = diagnostics::rescan_all(
        &Redactor::new(),
        &diagnostics::select(&ring, &LogQuery::default()),
    );
    assert_eq!(
        rescanned, 0,
        "the ring held nothing the second scan had to change"
    );
    let exports: String = [
        ExportFormat::Ndjson,
        ExportFormat::OtlpJson,
        ExportFormat::Csv,
    ]
    .into_iter()
    .map(|f| diagnostics::export_chunks(&records, f).concat())
    .collect();

    assert!(!finished.is_empty(), "spans exported");
    assert!(ring.len() >= 22, "ring holds the events: {}", ring.len());
    assert!(files.lines().count() >= 22, "files hold the events");
    assert!(emitted.len() >= 22, "logs exported: {}", emitted.len());
    for (sink, text) in [
        ("exported spans", &exported_spans),
        ("exported logs", &exported_logs),
        ("console", &out),
        ("ring", &ring_text),
        ("log files", &files),
        ("diagnostics exports", &exports),
    ] {
        assert!(
            !text.contains(&canary),
            "the canary secret reached the {sink}:\n{text}"
        );
        assert!(
            !text.contains(&extra),
            "an operator-listed pattern reached the {sink}"
        );
        assert!(
            text.contains(&safe_id),
            "secret_id is an identifier and must stay in the {sink}"
        );
        assert!(text.contains("[REDACTED]"), "{sink} shows the marker");
    }

    // The critical level: FATAL (21) with the text CRITICAL in the export, CRITICAL on the console.
    let critical = emitted
        .iter()
        .find(|l| format!("{:?}", l.record.body()).contains("critical flow failed"))
        .expect("critical event exported");
    assert_eq!(critical.record.severity_number(), Some(Severity::Fatal));
    assert_eq!(critical.record.severity_text(), Some("CRITICAL"));
    let line = out
        .lines()
        .find(|l| l.contains("critical flow failed"))
        .expect("critical line on the console");
    assert!(line.contains("CRITICAL"), "{line}");
    assert!(!line.contains("ERROR"), "{line}");
    assert!(line.contains("critical_flow=\"secret.read\""), "{line}");
    // An ordinary error stays an error.
    let plain = emitted
        .iter()
        .find(|l| format!("{:?}", l.record.body()).contains("relay failed"))
        .expect("error event exported");
    assert_eq!(plain.record.severity_number(), Some(Severity::Error));

    // The local sinks show the critical level the same way.
    let critical = ring
        .snapshot()
        .into_iter()
        .find(|e| e.record.body == "critical flow failed")
        .expect("critical event in the ring");
    assert_eq!(critical.record.severity.text(), "CRITICAL");
    assert_eq!(
        critical.record.attribute_str("critical_flow"),
        Some("secret.read")
    );
    // Spans carry trace ids into the local records even though they come from span context.
    assert!(critical.record.trace_id.is_some());

    telemetry.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}
