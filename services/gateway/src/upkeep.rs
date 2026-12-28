//! Request-driven upkeep, for hosts that freeze the process between requests (Lambda).
//!
//! A long-running gateway sends the live-session heartbeat every [`HEARTBEAT`] and purges
//! expired DEKs every few seconds on timers. A frozen process runs no timers: sessions would
//! never be reported between calls, and expired keys would stay in memory until the next timer
//! tick after a thaw. With `LOCKSMITH_GATEWAY_UPKEEP=request` both run from the request path
//! instead, through [`layer`]:
//!
//! - every request first purges expired DEKs (cheap: a scan of a small map), so a thawed
//!   process drops stale keys before it serves anything. Reads already refuse an expired entry;
//!   this only frees the memory sooner;
//! - after the handler, if [`HEARTBEAT`] has passed since the last report, the sessions seen
//!   (including this request's) are sent before the response is returned, so the report is
//!   not left to a frozen background task. That costs one control-plane call at most every
//!   [`HEARTBEAT`] per process.
//!
//! A failed report is logged by count only, as on the timer path.

use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::Response;

use crate::agent_access::{HEARTBEAT, SessionReporter, SessionSink};
use crate::decrypt::DekCache;

/// What request-driven upkeep needs. Cheap to clone.
#[derive(Clone)]
pub struct Upkeep {
    sessions: Arc<SessionReporter>,
    sink: Arc<dyn SessionSink>,
    cache: Arc<DekCache>,
    /// When the sessions were last reported (`None`: never).
    last_report: Arc<Mutex<Option<Instant>>>,
}

impl Upkeep {
    pub fn new(
        sessions: Arc<SessionReporter>,
        sink: Arc<dyn SessionSink>,
        cache: Arc<DekCache>,
    ) -> Self {
        Self {
            sessions,
            sink,
            cache,
            last_report: Arc::new(Mutex::new(None)),
        }
    }

    /// Whether a report is due at `now`; if so, marks it sent so concurrent requests in the same
    /// process do not send it twice.
    fn take_due(&self, now: Instant) -> bool {
        let mut last = self.last_report.lock().unwrap_or_else(|e| e.into_inner());
        let due = last.is_none_or(|t| now.duration_since(t) >= HEARTBEAT);
        if due {
            *last = Some(now);
        }
        due
    }

    /// Before the handler: drop expired DEKs.
    pub fn before(&self) {
        self.cache.purge_expired();
    }

    /// After the handler: report the sessions when a heartbeat is due.
    pub async fn after(&self) {
        if self.take_due(Instant::now()) {
            self.sessions.flush(self.sink.as_ref()).await;
        }
    }
}

/// Axum middleware: `middleware::from_fn_with_state(upkeep, layer)`.
pub async fn layer(State(upkeep): State<Upkeep>, request: Request, next: Next) -> Response {
    upkeep.before();
    let response = next.run(request).await;
    upkeep.after().await;
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_access::{AccessError, SeenSession};
    use crate::auth::AgentIdentity;
    use crate::decrypt::{BoxFuture, CacheSettings};
    use axum::Router;
    use axum::body::Body;
    use axum::http::StatusCode;
    use axum::routing::get;
    use ls_envelope::DataKey;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    use tower::ServiceExt;
    use uuid::Uuid;

    #[derive(Default)]
    struct CountingSink {
        reports: AtomicUsize,
        sessions: AtomicUsize,
    }

    impl SessionSink for CountingSink {
        fn report<'a>(
            &'a self,
            items: &'a [SeenSession],
        ) -> BoxFuture<'a, Result<(), AccessError>> {
            self.reports.fetch_add(1, Ordering::SeqCst);
            self.sessions.fetch_add(items.len(), Ordering::SeqCst);
            Box::pin(async { Ok(()) })
        }
    }

    fn agent() -> AgentIdentity {
        AgentIdentity {
            agent_id: Uuid::now_v7(),
            org_id: Uuid::now_v7(),
            session: crate::session::Session {
                jti: Some(Uuid::now_v7()),
                said: None,
            },
        }
    }

    fn setup(
        ttl: Duration,
    ) -> (
        Upkeep,
        Arc<SessionReporter>,
        Arc<CountingSink>,
        Arc<DekCache>,
    ) {
        let sessions = Arc::new(SessionReporter::default());
        let sink = Arc::new(CountingSink::default());
        let cache = Arc::new(DekCache::new(CacheSettings {
            ttl,
            max_entries: 10,
        }));
        let upkeep = Upkeep::new(sessions.clone(), sink.clone(), cache.clone());
        (upkeep, sessions, sink, cache)
    }

    #[tokio::test]
    async fn the_request_path_reports_sessions_once_per_heartbeat() {
        let (upkeep, sessions, sink, _) = setup(Duration::from_secs(60));
        let touched = sessions.clone();
        let app = Router::new()
            .route(
                "/",
                get(move || {
                    let touched = touched.clone();
                    async move {
                        touched.touch(&agent(), "http", "s");
                        StatusCode::OK
                    }
                }),
            )
            .layer(axum::middleware::from_fn_with_state(upkeep.clone(), layer));
        // The first request reports its own session before the response returns.
        let r = app
            .clone()
            .oneshot(Request::get("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(sink.reports.load(Ordering::SeqCst), 1);
        assert_eq!(sink.sessions.load(Ordering::SeqCst), 1);
        // A second request inside the same heartbeat is noted but not reported yet.
        app.clone()
            .oneshot(Request::get("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(sink.reports.load(Ordering::SeqCst), 1);
        // Once a heartbeat has passed, the next request sends what was noted.
        *upkeep.last_report.lock().unwrap() = Some(Instant::now() - HEARTBEAT);
        app.oneshot(Request::get("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(sink.reports.load(Ordering::SeqCst), 2);
        assert_eq!(sink.sessions.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn a_report_is_due_once_per_heartbeat() {
        let (upkeep, ..) = setup(Duration::from_secs(60));
        let t0 = Instant::now();
        assert!(upkeep.take_due(t0));
        assert!(!upkeep.take_due(t0 + HEARTBEAT / 2));
        assert!(upkeep.take_due(t0 + HEARTBEAT));
    }

    #[tokio::test]
    async fn every_request_first_purges_expired_keys() {
        let (upkeep, _, _, cache) = setup(Duration::from_millis(10));
        let weak = Arc::downgrade(&cache.insert(
            Uuid::now_v7(),
            1,
            DataKey::from_parts(
                ls_envelope::KeyId([7; 16]),
                ls_envelope::SecretKey32::from_bytes([7; 32]),
            ),
        ));
        tokio::time::sleep(Duration::from_millis(30)).await;
        // No sweeper is running: only the request path frees the key.
        upkeep.before();
        assert!(cache.is_empty());
        assert!(weak.upgrade().is_none());
    }
}
