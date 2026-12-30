//! What a flow run emits: one critical event on failure, nothing alarming on success, and the
//! error's `Debug` never.

use std::fmt;
use std::future::Future;
use std::sync::{Arc, Mutex};

use ls_flows::catalog::{AUDIT_CHECKPOINT, SECRET_READ, SECRET_WRITE};
use ls_flows::{CriticalFlow, Priority, Trigger};
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::layer::{Context, Layer, SubscriberExt};
use tracing_subscriber::registry::LookupSpan;

#[derive(Debug, Clone)]
struct Captured {
    level: Level,
    /// The name of the span the event was logged in.
    span: Option<&'static str>,
    fields: Vec<(String, String)>,
}

impl Captured {
    fn get(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<Captured>>>);

struct Fields(Vec<(String, String)>);

impl Visit for Fields {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.0.push((field.name().to_owned(), format!("{value:?}")));
    }
    fn record_str(&mut self, field: &Field, value: &str) {
        self.0.push((field.name().to_owned(), value.to_owned()));
    }
}

impl<S: Subscriber + for<'a> LookupSpan<'a>> Layer<S> for Capture {
    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        let mut fields = Fields(Vec::new());
        event.record(&mut fields);
        self.0.lock().unwrap().push(Captured {
            level: *event.metadata().level(),
            span: ctx.event_span(event).map(|s| s.name()),
            fields: fields.0,
        });
    }
}

fn capture(f: impl FnOnce()) -> Vec<Captured> {
    let cap = Capture::default();
    let subscriber = tracing_subscriber::registry().with(cap.clone());
    tracing::subscriber::with_default(subscriber, f);
    cap.0.lock().unwrap().clone()
}

fn errors(events: &[Captured]) -> Vec<&Captured> {
    events.iter().filter(|e| e.level == Level::ERROR).collect()
}

/// An error whose `Debug` holds a value that must never be logged.
struct Leaky {
    cause: Option<Box<Leaky>>,
    text: &'static str,
}

impl fmt::Debug for Leaky {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Leaky { token: \"canary-debug-value\" }")
    }
}

impl fmt::Display for Leaky {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.text)
    }
}

impl std::error::Error for Leaky {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.cause.as_deref().map(|c| c as _)
    }
}

#[test]
fn fail_emits_one_critical_event_and_returns_the_error() {
    let events = capture(|| {
        let flow = SECRET_READ.start();
        let err = Leaky {
            text: "material unavailable",
            cause: Some(Box::new(Leaky {
                text: "control plane timed out",
                cause: None,
            })),
        };
        let back = flow.fail(err);
        assert_eq!(back.text, "material unavailable");
        // A later end of the same run changes nothing.
        flow.fail_with("again", &"second failure");
        flow.ok();
    });
    let errs = errors(&events);
    assert_eq!(errs.len(), 1, "{events:?}");
    let e = errs[0];
    assert_eq!(e.get("critical"), Some("true"));
    assert_eq!(e.get("critical_flow"), Some("secret.read"));
    assert_eq!(e.get("flow.priority"), Some("P1"));
    assert_eq!(e.get("flow.runbook"), Some("docs/runbooks/secret.read.md"));
    assert_eq!(e.get("error.message"), Some("material unavailable"));
    assert_eq!(e.get("error.cause_chain"), Some("control plane timed out"));
    assert!(e.get("error.type").unwrap().ends_with("Leaky"), "{e:?}");
    assert!(
        e.get("exception.stacktrace").is_some_and(|s| !s.is_empty()),
        "{e:?}"
    );
    for (k, v) in &e.fields {
        assert!(
            !v.contains("canary-debug-value"),
            "{k} holds the Debug form"
        );
    }
}

#[test]
fn ok_and_refused_emit_no_error() {
    let events = capture(|| {
        SECRET_READ.start().ok();
        SECRET_WRITE.start().refused("not_found");
    });
    assert!(errors(&events).is_empty(), "{events:?}");
}

#[test]
fn a_cancelled_future_is_not_a_failure() {
    // A handler future dropped mid-await, as hyper does when the client goes away.
    let events = capture(|| {
        let mut fut = Box::pin(async {
            let _flow = SECRET_READ.start();
            std::future::pending::<()>().await;
        });
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(fut.as_mut().poll(&mut cx).is_pending());
        drop(fut);
    });
    assert!(errors(&events).is_empty(), "no critical event: {events:?}");
    assert!(
        events.iter().all(|e| e.get("critical").is_none()),
        "{events:?}"
    );
    assert!(
        events
            .iter()
            .any(|e| e.level == Level::DEBUG && e.get("critical_flow") == Some("secret.read")),
        "a debug event says it was dropped: {events:?}"
    );
}

#[test]
fn an_early_return_without_fail_is_counted_cancelled_not_alerted() {
    fn early_return() -> Result<(), ()> {
        let _flow = SECRET_WRITE.start();
        Err(())
    }
    let events = capture(|| {
        let _ = early_return();
    });
    assert!(errors(&events).is_empty(), "{events:?}");
}

#[test]
fn a_repeated_failure_warns_instead_of_a_second_critical_event() {
    let events = capture(|| {
        AUDIT_CHECKPOINT
            .start()
            .fail_with("sign_failed", &"1 of 1 orgs not signed");
        AUDIT_CHECKPOINT
            .start()
            .fail_repeated("sign_failed", &"1 of 1 orgs not signed");
        AUDIT_CHECKPOINT.start().skip();
    });
    assert_eq!(errors(&events).len(), 1, "{events:?}");
    assert!(
        events
            .iter()
            .any(|e| e.level == Level::WARN && e.get("critical_flow") == Some("audit.checkpoint")),
        "{events:?}"
    );
}

#[test]
fn a_panic_inside_a_flow_still_alerts() {
    let events = capture(|| {
        let r = std::panic::catch_unwind(|| {
            let _flow = SECRET_READ.start();
            panic!("boom");
        });
        assert!(r.is_err());
    });
    let errs = errors(&events);
    assert_eq!(errs.len(), 1, "{events:?}");
    assert_eq!(errs[0].get("error.type"), Some("panic"));
}

#[test]
fn map_err_question_mark_pattern_compiles_and_fails_once() {
    fn run() -> Result<u8, Leaky> {
        let flow = SECRET_READ.start();
        let v: u8 = Err(Leaky {
            text: "nope",
            cause: None,
        })
        .map_err(|e| flow.fail(e))?;
        flow.ok();
        Ok(v)
    }
    let events = capture(|| {
        assert!(run().is_err());
    });
    assert_eq!(errors(&events).len(), 1, "{events:?}");
}

#[test]
fn work_done_in_scope_is_logged_in_the_flows_span() {
    let events = capture(|| {
        let flow = SECRET_READ.start();
        assert_eq!(flow.flow().id, "secret.read");
        let value = flow.in_scope(|| {
            tracing::info!("inside");
            7
        });
        assert_eq!(value, 7, "the work's result comes back");
        tracing::info!("outside");
        flow.ok();
    });
    let span_of = |message| {
        let event = events.iter().find(|e| e.get("message") == Some(message));
        event.expect("the event").span
    };
    assert_eq!(span_of("inside"), Some("critical_flow"), "{events:?}");
    assert_eq!(span_of("outside"), None, "{events:?}");
}

/// Alerts are routed by this label, so each priority must say its own name.
#[test]
fn a_failure_names_the_priority_of_its_flow() {
    const fn flow(priority: Priority) -> CriticalFlow {
        CriticalFlow {
            id: "x.y",
            name: "X",
            priority,
            trigger: Trigger::EveryFailure,
            runbook: "docs/runbooks/x.y.md",
        }
    }
    static FLOWS: [CriticalFlow; 4] = [
        flow(Priority::P1),
        flow(Priority::P2),
        flow(Priority::P3),
        flow(Priority::P4),
    ];
    let events = capture(|| {
        for f in &FLOWS {
            f.start().fail_with("broken", &"it broke");
        }
    });
    let named: Vec<_> = errors(&events)
        .iter()
        .map(|e| e.get("flow.priority"))
        .collect();
    assert_eq!(named, [Some("P1"), Some("P2"), Some("P3"), Some("P4")]);
}
