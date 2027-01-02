//! Helpers shared by the integration tests. Each test file declares `mod common;` and builds
//! its own binary (some install a global tracing subscriber), so not every binary uses every
//! helper.
#![allow(dead_code)]

pub mod entities;
pub mod http;
pub mod jwt;
pub mod mail;
pub mod mcp;
pub mod people;
pub mod seal;

use std::io;
use std::ops::Deref;
use std::sync::{Arc, Mutex, OnceLock};

use ls_control_plane::app::{self, AppState};
use ls_control_plane::db::{Database, PoolSettings, connect_options};
use ls_control_plane::migrate;
use ls_control_plane::readiness::ReadyFlag;
use tracing_subscriber::fmt::MakeWriter;

/// The shared throwaway `postgres:18` container (`ls-pg-test`), migrated here with the control
/// plane's own embedded migrator.
pub struct Pg(ls_pg_test::Pg);

impl Deref for Pg {
    type Target = ls_pg_test::Pg;
    fn deref(&self) -> &ls_pg_test::Pg {
        &self.0
    }
}

impl Pg {
    /// Start the container and wait until TCP logins work. Not migrated.
    pub async fn start() -> Self {
        Self(ls_pg_test::Pg::start().await)
    }

    /// Every row of every table as text, read as the superuser (bypasses RLS).
    pub async fn dump_text(&self) -> String {
        let mut c = self.admin().await;
        let tables: Vec<String> = ls_control_plane::db::sql::query_scalar(
            "SELECT tablename::text FROM pg_tables WHERE schemaname = 'public' ORDER BY 1",
        )
        .fetch_all(&mut c)
        .await
        .unwrap();
        let mut out = String::new();
        for table in tables {
            let rows: Vec<String> = ls_control_plane::db::sql::query_scalar(
                sqlx_core::sql_str::AssertSqlSafe(format!("SELECT t::text FROM {table} t")),
            )
            .fetch_all(&mut c)
            .await
            .unwrap();
            out.push_str(&rows.join("\n"));
            out.push('\n');
        }
        sqlx_core::connection::Connection::close(c).await.unwrap();
        out
    }

    /// Fresh database: migrate as the bootstrap superuser, as on a first `just up`.
    /// With a shared test server (`LS_PG_TEST_PORT`), a copy of a template migrated once.
    pub async fn migrated() -> Self {
        Self(
            ls_pg_test::Pg::from_template(async |pg: &ls_pg_test::Pg| {
                migrate::run(pg.bootstrap())
                    .await
                    .expect("migrations apply");
            })
            .await,
        )
    }

    /// The internal uuid of the row with public id `public` (any kind), read as the superuser. Tests use it where
    /// they need the uuid the API no longer shows: the dev org header, a superuser query.
    pub async fn internal_id(&self, public: &str) -> uuid::Uuid {
        use sqlx_core::sql_str::AssertSqlSafe;
        // With `test-uuid-responses` some routes answer with the uuid itself.
        if let Ok(id) = uuid::Uuid::parse_str(public) {
            return id;
        }
        let kind = ls_control_plane::public_id::Kind::of_public(public)
            .unwrap_or_else(|| panic!("not a public id: {public}"));
        let mut c = self.admin().await;
        // Test-only: the table name is one of the fixed names of `Kind::table`.
        sqlx_core::query_scalar::query_scalar(AssertSqlSafe(format!(
            "SELECT id FROM {} WHERE public_id = $1",
            kind.table()
        )))
        .bind(public)
        .fetch_one(&mut c)
        .await
        .unwrap_or_else(|e| panic!("{public}: {e}"))
    }

    /// The public id of the row `id` of `table`, read as the superuser.
    pub async fn public_id(&self, table: &str, id: uuid::Uuid) -> String {
        use sqlx_core::sql_str::AssertSqlSafe;
        let mut c = self.admin().await;
        // Test-only: `table` is a literal in the tests.
        sqlx_core::query_scalar::query_scalar(AssertSqlSafe(format!(
            "SELECT public_id FROM {table} WHERE id = $1"
        )))
        .bind(id)
        .fetch_one(&mut c)
        .await
        .unwrap_or_else(|e| panic!("{table} {id}: {e}"))
    }

    /// Lazy pool as the `locksmith_app` role.
    pub fn app_db(&self, pool: PoolSettings) -> Database {
        Database::connect_lazy(self.app(), pool)
    }
}

/// A lazy pool that never connects, for tests that touch no tenant data.
pub fn unreachable_db() -> Database {
    unreachable_db_with(PoolSettings::default())
}

pub fn unreachable_db_with(pool: PoolSettings) -> Database {
    let url = "postgres://nobody@127.0.0.1:1/none".to_owned().into();
    Database::connect_lazy(connect_options(&url).unwrap(), pool)
}

/// App with dev auth off and readiness on, backed by [`unreachable_db`].
pub fn unreachable_app() -> axum::Router {
    app::build(AppState::new(
        false,
        Arc::new(ReadyFlag::new(true)),
        unreachable_db(),
    ))
}

/// Console capture: a `MakeWriter` collecting everything the tracing subscriber prints.
#[derive(Clone, Default)]
pub struct Capture(pub Arc<Mutex<Vec<u8>>>);

pub struct CaptureWriter(Arc<Mutex<Vec<u8>>>);

impl Capture {
    pub fn contents(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

impl io::Write for CaptureWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Capture {
    type Writer = CaptureWriter;
    fn make_writer(&'a self) -> CaptureWriter {
        CaptureWriter(self.0.clone())
    }
}

/// Process-wide log capture for tests that assert on spans and log lines.
///
/// A thread-scoped `set_default` subscriber is unreliable under the parallel test runner: a
/// callsite first hit by a test with no subscriber caches `Interest::never` for the whole
/// process, so a span can silently go unrecorded. Instead one global subscriber (TRACE, span
/// open and close events with fields) is installed once per test binary, and each test
/// scopes its reads with a unique root span.
static GLOBAL_CAPTURE: OnceLock<Capture> = OnceLock::new();

fn global_capture() -> &'static Capture {
    GLOBAL_CAPTURE.get_or_init(|| {
        let capture = Capture::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(capture.clone())
            .with_max_level(tracing::Level::TRACE)
            .with_span_events(tracing_subscriber::fmt::format::FmtSpan::FULL)
            .with_ansi(false)
            .finish();
        tracing::subscriber::set_global_default(subscriber)
            .expect("no other global tracing subscriber in this test binary");
        capture
    })
}

/// One test's view of the process-wide capture. Keep it alive for the whole test (its root
/// span stays entered; tests run on the current-thread runtime).
pub struct TestCapture {
    marker: String,
    _span: tracing::span::EnteredSpan,
}

/// Install the global capture (first call only) and enter a root span with a unique id.
pub fn capture_logs() -> TestCapture {
    global_capture();
    let id = uuid::Uuid::new_v4().simple().to_string();
    let span = tracing::info_span!("test_capture", test_id = %id).entered();
    TestCapture {
        marker: format!("test_id={id}"),
        _span: span,
    }
}

impl TestCapture {
    /// Only the lines emitted inside this test's root span (use for "the span is there").
    pub fn contents(&self) -> String {
        global_capture()
            .contents()
            .lines()
            .filter(|l| l.contains(&self.marker))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Everything captured in the process so far, by any test or task. Absence checks (no
    /// token, canary or secret in any log) read this, so a leak from a concurrent task is
    /// still caught.
    pub fn all_contents(&self) -> String {
        global_capture().contents()
    }
}

pub fn sqlstate(e: &ls_control_plane::db::sql::Error) -> Option<String> {
    e.as_database_error()
        .and_then(|d| d.code())
        .map(|c| c.into_owned())
}

pub fn attr<'a>(
    span: &'a opentelemetry_sdk::trace::SpanData,
    key: &str,
) -> Option<&'a opentelemetry::Value> {
    span.attributes
        .iter()
        .find(|kv| kv.key.as_str() == key)
        .map(|kv| &kv.value)
}
