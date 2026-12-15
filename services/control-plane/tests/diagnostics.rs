//! Diagnostics (observability design, "On-premise"): owners and admins of a self-hosted install
//! search and export the API process's recent log events; members cannot; a shared install
//! does not serve the routes; every export is an audit-ledger event; nothing secret leaves.
//! Needs a Docker daemon (throwaway `postgres:18`).

mod common;

use std::sync::Arc;

use axum::http::StatusCode;
use common::people::World;
use ls_control_plane::install::SingleWorkspace;
use ls_service::telemetry::{LogRecord, LogRing, Redactor, Severity};
use serde_json::{Map, Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

const SETUP: &str = "/v1/setup";
const LOGS: &str = "/v1/admin/diagnostics/logs";
const EXPORT: &str = "/v1/admin/diagnostics/logs/export";
const TRACE: &str = "4bf92f3577b34da6a3ce929d0e0e4736";

/// A secret-shaped value built in pieces, so no scanner flags this file. The ring holds what the
/// redaction stage let through; this one is planted straight in, as if a field had slipped past.
fn canary() -> String {
    ["ls", "k_", "Zx9QwErTyUiOp4AsDfGhJkL7"].concat()
}

fn at(text: &str) -> OffsetDateTime {
    OffsetDateTime::parse(text, &Rfc3339).unwrap()
}

fn record(at: OffsetDateTime, severity: Severity, body: &str, attrs: Value) -> LogRecord {
    let attributes: Map<String, Value> = attrs.as_object().cloned().unwrap_or_default();
    LogRecord {
        time: at,
        severity,
        body: body.to_owned(),
        attributes,
        trace_id: None,
        span_id: None,
        service: "locksmith-api",
    }
}

fn seeded_ring() -> Arc<LogRing> {
    let ring = Arc::new(LogRing::new(100));
    ring.push(record(
        at("2026-12-01T10:00:00Z"),
        Severity::Info,
        "server started",
        json!({ "code.namespace": "ls_control_plane::server" }),
    ));
    let mut traced = record(
        at("2026-12-01T10:05:00Z"),
        Severity::Critical,
        "secret read failed",
        json!({ "critical_flow": "secret.read", "session_id": "sess-1" }),
    );
    traced.trace_id = Some(TRACE.to_owned());
    traced.span_id = Some("00f067aa0ba902b7".to_owned());
    ring.push(traced);
    ring.push(record(
        at("2026-12-01T10:10:00Z"),
        Severity::Warn,
        &format!("=SUM(1) token was {}", canary()),
        json!({ "note": canary() }),
    ));
    ring.push(record(
        at("2026-12-01T10:15:00Z"),
        Severity::Debug,
        "pool checked",
        json!({}),
    ));
    ring
}

/// A self-hosted install whose owner is ada, with bob a member and cleo an admin.
async fn install(ring: Arc<LogRing>) -> (World, Uuid) {
    let single = Arc::new(SingleWorkspace::new("Acme vault".into()));
    let token = single.open_setup().unwrap();
    let token = serde_json::to_value(&token)
        .unwrap()
        .as_str()
        .unwrap()
        .to_owned();
    let w =
        World::start_with(move |s| s.with_single_workspace(single).with_diagnostics(ring)).await;
    let done = w
        .as_("ada")
        .post(SETUP, json!({ "token": token }))
        .await
        .expect(StatusCode::OK);
    let org = w.internal_id(done.body["org_id"].as_str().unwrap()).await;
    for (who, role) in [("bob", "member"), ("cleo", "admin")] {
        w.as_("ada")
            .org(org)
            .post(
                "/v1/orgs/current/invites",
                json!({ "email": format!("{who}@acme.test"), "role": role }),
            )
            .await
            .expect(StatusCode::CREATED);
        // The first sign-in accepts the invite.
        w.as_(who).get("/v1/orgs").await.expect(StatusCode::OK);
    }
    (w, org)
}

fn bodies(page: &Value) -> Vec<String> {
    page["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["body"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn diagnostics_need_the_permission_and_a_self_hosted_install() {
    let (w, org) = install(seeded_ring()).await;

    w.as_("bob")
        .org(org)
        .get(LOGS)
        .await
        .expect(StatusCode::FORBIDDEN);
    w.as_("bob")
        .org(org)
        .get(EXPORT)
        .await
        .expect(StatusCode::FORBIDDEN);
    let owner = w.as_("ada").org(org).get(LOGS).await.expect(StatusCode::OK);
    assert_eq!(owner.body["items"].as_array().unwrap().len(), 4);
    assert_eq!(owner.body["capacity"], json!(100));
    w.as_("cleo")
        .org(org)
        .get(LOGS)
        .await
        .expect(StatusCode::OK);
    w.anonymous()
        .get(LOGS)
        .await
        .expect(StatusCode::UNAUTHORIZED);

    // A shared install never serves them, even when a ring is set.
    let shared = World::start_with(|s| s.with_diagnostics(seeded_ring())).await;
    let ada = shared.person("ada").await;
    shared
        .as_("ada")
        .org(ada.org)
        .get(LOGS)
        .await
        .expect(StatusCode::NOT_FOUND);
    shared
        .as_("ada")
        .org(ada.org)
        .get(EXPORT)
        .await
        .expect(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn diagnostics_search_filters_and_pages() {
    let (w, org) = install(seeded_ring()).await;
    let get = |q: &str| {
        let w = &w;
        let uri = format!("{LOGS}?{q}");
        async move { w.as_("ada").org(org).get(&uri).await }
    };

    let newest = get("limit=2").await.expect(StatusCode::OK);
    assert_eq!(bodies(&newest.body)[0], "pool checked");
    let cursor = newest.body["next"].as_str().unwrap().to_owned();
    let older = get(&format!("limit=2&cursor={cursor}"))
        .await
        .expect(StatusCode::OK);
    assert_eq!(
        bodies(&older.body),
        ["secret read failed", "server started"]
    );
    assert!(older.body["next"].is_null());

    let critical = get("level=critical").await.expect(StatusCode::OK);
    assert_eq!(bodies(&critical.body), ["secret read failed"]);
    let item = &critical.body["items"][0];
    assert_eq!(item["severity_text"], json!("CRITICAL"));
    assert_eq!(item["trace_id"], json!(TRACE));
    assert_eq!(item["service"], json!("locksmith-api"));

    for q in [
        format!("trace_id={TRACE}"),
        "flow=secret.read".to_owned(),
        "session_id=sess-1".to_owned(),
        "q=READ%20FAILED".to_owned(),
        "from=2026-12-01T10:04:00Z&to=2026-12-01T10:06:00Z".to_owned(),
    ] {
        let r = get(&q).await.expect(StatusCode::OK);
        assert_eq!(bodies(&r.body), ["secret read failed"], "{q}");
    }
    let none = get("service=locksmith-gateway")
        .await
        .expect(StatusCode::OK);
    assert!(none.body["items"].as_array().unwrap().is_empty());
    let two = get("level=info,debug").await.expect(StatusCode::OK);
    assert_eq!(bodies(&two.body), ["pool checked", "server started"]);

    // Reading is recorded once, not once per page or filter.
    let views: Vec<_> = w
        .ledger(org)
        .await
        .into_iter()
        .filter(|(kind, ..)| kind == "diagnostics.logs_viewed")
        .collect();
    assert_eq!(views.len(), 1, "one event for a run of searches");
    let attrs: Value = serde_json::from_str(&views[0].3).unwrap();
    assert_eq!(attrs["records"]["int"], json!(2), "the first page read");
    assert!(!views[0].1.is_empty(), "the reader is recorded");
    // Another admin's reading is recorded separately; a refused read is not a read.
    w.as_("cleo")
        .org(org)
        .get(LOGS)
        .await
        .expect(StatusCode::OK);
    w.as_("bob")
        .org(org)
        .get(LOGS)
        .await
        .expect(StatusCode::FORBIDDEN);
    let readers: Vec<String> = w
        .ledger(org)
        .await
        .into_iter()
        .filter(|(kind, ..)| kind == "diagnostics.logs_viewed")
        .map(|(_, actor, ..)| actor)
        .collect();
    assert_eq!(readers.len(), 2);
    assert_ne!(readers[0], readers[1]);

    for bad in [
        "level=loud",
        "from=yesterday",
        "from=2026-12-02T00:00:00Z&to=2026-12-01T00:00:00Z",
        "trace_id=xyz",
        "limit=0",
        "limit=501",
        "unknown=1",
    ] {
        get(bad).await.expect(StatusCode::BAD_REQUEST);
    }
}

#[tokio::test]
async fn diagnostics_exports_every_format_rescanned_and_audited() {
    let (w, org) = install(seeded_ring()).await;
    let secret = canary();
    assert!(
        Redactor::new().scrub(&secret).contains("[REDACTED]"),
        "the canary has a secret's shape"
    );

    let get = |q: &str| {
        let w = &w;
        let uri = format!("{EXPORT}?{q}");
        async move { w.as_("ada").org(org).get(&uri).await.expect(StatusCode::OK) }
    };

    let ndjson = get("").await;
    assert_eq!(ndjson.headers["content-type"], "application/x-ndjson");
    let disposition = ndjson.headers["content-disposition"].to_str().unwrap();
    assert!(disposition.starts_with("attachment; filename=\"locksmith-logs-"));
    assert!(disposition.ends_with(".ndjson\""));
    assert_eq!(ndjson.headers["cache-control"], "no-store");
    let lines: Vec<Value> = ndjson
        .text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 4);
    assert_eq!(lines[0]["body"], json!("server started"), "oldest first");

    let otlp = get("format=otlp-json&level=critical").await;
    assert_eq!(otlp.headers["content-type"], "application/json");
    let doc: Value = serde_json::from_str(&otlp.text).unwrap();
    let logs = &doc["resourceLogs"][0]["scopeLogs"][0]["logRecords"];
    assert_eq!(logs.as_array().unwrap().len(), 1);
    assert_eq!(logs[0]["traceId"], json!(TRACE));

    let csv = get("format=csv").await;
    assert_eq!(csv.headers["content-type"], "text/csv; charset=utf-8");
    assert!(csv.text.starts_with("timestamp,severity_text,"));
    assert!(
        !csv.text.contains(",=SUM") && !csv.text.contains(",\"=SUM"),
        "formulas are defused"
    );
    assert!(csv.text.contains("'=SUM"));

    for body in [&ndjson.text, &otlp.text, &csv.text] {
        assert!(!body.contains(&secret), "the canary never leaves");
    }
    assert!(ndjson.text.contains("[REDACTED]"));

    // Members cannot export, and their refusal is not an export.
    w.as_("bob")
        .org(org)
        .get(EXPORT)
        .await
        .expect(StatusCode::FORBIDDEN);
    w.as_("ada")
        .org(org)
        .get(&format!("{EXPORT}?format=xml"))
        .await
        .expect(StatusCode::BAD_REQUEST);

    let exports: Vec<_> = w
        .ledger(org)
        .await
        .into_iter()
        .filter(|(kind, ..)| kind == "diagnostics.logs_exported")
        .collect();
    assert_eq!(exports.len(), 3, "one event per export");
    let attrs: Vec<Value> = exports
        .iter()
        .map(|(.., attrs)| serde_json::from_str(attrs).unwrap())
        .collect();
    assert_eq!(attrs[0]["format"]["code"], json!("ndjson"));
    assert_eq!(attrs[0]["records"]["int"], json!(4));
    assert_eq!(
        attrs[0]["bytes"]["int"],
        json!(ndjson.text.len()),
        "the size is what was sent"
    );
    assert!(attrs[0]["redacted"]["int"].as_i64().unwrap() >= 2);
    assert_eq!(
        attrs[0]["from_time"]["int"],
        json!(at("2026-12-01T10:00:00Z").unix_timestamp())
    );
    assert_eq!(
        attrs[0]["to_time"]["int"],
        json!(at("2026-12-01T10:15:00Z").unix_timestamp())
    );
    assert_eq!(attrs[1]["format"]["code"], json!("otlp_json"));
    assert_eq!(attrs[2]["format"]["code"], json!("csv"));
    for (_, actor, ..) in &exports {
        assert!(!actor.is_empty());
    }
    let all = serde_json::to_string(&attrs).unwrap();
    assert!(!all.contains(&secret));
    assert!(
        !all.contains("server started"),
        "the ledger never holds a log line"
    );
}
