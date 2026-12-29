//! Critical flows: the operations whose failure must reach a person.
//!
//! A flow is declared once, as a [`CriticalFlow`] static registered with [`register!`]. That one
//! declaration gives it:
//!
//! - a span (`critical_flow`, `flow.priority`) opened by [`CriticalFlow::start`], so every event
//!   and child span inside carries the flow;
//! - one failure event per failed run ([`FlowGuard::fail`]): an `ERROR` event with
//!   `critical = true`, the error's type, message and cause chain, and a backtrace captured where
//!   the failure was reported. The telemetry stage maps `critical = true` to the critical level
//!   (OTel `FATAL`, text `CRITICAL`); before it does, the event is a plain error with the field;
//! - the counter `locksmith_critical_flow_total{flow, outcome}` through the global meter (a no-op
//!   until a service installs a meter provider);
//! - its Grafana alert rule, written by `cargo run -p ls-flows --bin flow-rules` ([`rules`]).
//!
//! ```
//! # #[derive(Debug)] struct ReadError;
//! # impl std::fmt::Display for ReadError {
//! #     fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("read failed") }
//! # }
//! # impl std::error::Error for ReadError {}
//! # fn read() -> Result<u32, ReadError> { Ok(1) }
//! # fn handler() -> Result<u32, ReadError> {
//! let flow = ls_flows::catalog::SECRET_READ.start();
//! let value = flow.in_scope(read).map_err(|e| flow.fail(e))?;
//! flow.ok();
//! # Ok(value)
//! # }
//! # handler().unwrap();
//! ```
//!
//! In async code, instrument the future with [`FlowGuard::span`] instead of `in_scope`.
//!
//! The error is never `Debug`-formatted: a `Debug` derive can print a field that holds a secret.
//! Only `Display` of the error and of each cause is recorded, and the telemetry stage redacts
//! secret shapes from those too.
//!
//! A guard dropped while its thread panics counts as a failure with outcome `abandoned` and emits
//! the same event, so a panic still alerts. A guard dropped otherwise without
//! [`FlowGuard::ok`], [`FlowGuard::refused`] or [`FlowGuard::fail`] counts as `cancelled`: the
//! usual cause is a client that went away, so a cancelled run is neither a failure nor an alert,
//! and it logs a `DEBUG` event only. End every early return with `fail` (`.map_err(|e|
//! flow.fail(e))?`), since a forgotten one is counted as cancelled, not failed.
//!
//! A run that found nothing to do (a scheduled pass with no work due) ends with
//! [`FlowGuard::skip`]: it is not counted, so idle passes never hide failing ones.

use std::backtrace::Backtrace;
use std::error::Error;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};

use opentelemetry::KeyValue;

pub mod catalog;
pub mod rules;

#[doc(hidden)]
pub use inventory;

/// The counter every flow run adds one to, labelled `flow` and `outcome`.
pub const COUNTER: &str = "locksmith_critical_flow_total";

/// The meter the counter belongs to.
pub const METER: &str = "locksmith";

/// The span every flow run opens.
pub const SPAN: &str = "critical_flow";

/// How urgent a failure is, which decides how it is delivered (design: priorities and routing).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Priority {
    /// Customers can't reach their secrets, agents can't work, or data or audit integrity is at
    /// risk. Pages, around the clock.
    P1,
    /// An important flow is broken but secrets still work. Phone push and email.
    P2,
    /// Degraded or partial. Email and the hub, daily digest.
    P3,
    /// Worth knowing. The hub, weekly digest.
    P4,
}

impl Priority {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::P1 => "P1",
            Self::P2 => "P2",
            Self::P3 => "P3",
            Self::P4 => "P4",
        }
    }
}

/// When a flow's alert fires.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Trigger {
    /// On any single failure: a Loki rule on the critical failure event.
    EveryFailure,
    /// When the share of failed runs (`failure` and `abandoned`) over `window_secs` is above
    /// `above` (0 to 1), or when `or_at_least` failures were reported, whatever their share. Two
    /// rules: PromQL on [`COUNTER`] for the share, Loki on the failure events for the count.
    /// Refused and cancelled runs count as runs, not failures. The count leaves out failures whose
    /// `error.type` starts with `upstream_`: a target outside Locksmith that is down.
    ///
    /// The count is what catches a fault while there is little traffic. A counter that appears
    /// with its first failure has no earlier sample to increase from, so a short-lived process
    /// that fails and stops adds nothing to the share.
    Ratio {
        above: f64,
        window_secs: u64,
        or_at_least: Failures,
    },
    /// When no run succeeded within `window_secs` while the service reported any flow at all: a
    /// PromQL rule on [`COUNTER`]. For scheduled jobs and webhooks.
    Absent { window_secs: u64 },
    /// A browser flow: the console reports it to Sentry, which alerts on the issue. The
    /// generator writes no Grafana rule for it, only its entry in the TypeScript list.
    SentryIssue,
}

/// A number of failures within a window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Failures {
    pub count: u32,
    pub window_secs: u64,
}

/// A critical flow. Declare one as a `static` and register it with [`register!`].
#[derive(Debug)]
pub struct CriticalFlow {
    /// Stable dotted id (`secret.read`): the `critical_flow` field, the `flow` label, the rule.
    pub id: &'static str,
    /// What the flow does, for people (`Read a secret`).
    pub name: &'static str,
    pub priority: Priority,
    pub trigger: Trigger,
    /// Repository path of the runbook: `docs/runbooks/<id>.md`.
    pub runbook: &'static str,
}

/// A registration in the flow registry. Made by [`register!`]; read with [`all`].
#[doc(hidden)]
pub struct Registered(pub &'static CriticalFlow);

inventory::collect!(Registered);

/// Register a `static` [`CriticalFlow`] so [`all`], the rule generator and the TypeScript list
/// see it. Flows declared outside this crate join the registry of any binary that links them.
#[macro_export]
macro_rules! register {
    ($flow:path) => {
        $crate::inventory::submit! { $crate::Registered(&$flow) }
    };
}

/// Every registered flow, ordered by id.
pub fn all() -> impl Iterator<Item = &'static CriticalFlow> {
    let mut flows: Vec<&'static CriticalFlow> = inventory::iter::<Registered>
        .into_iter()
        .map(|r| r.0)
        .collect();
    flows.sort_by_key(|f| f.id);
    flows.into_iter()
}

/// The registered flow with this id.
pub fn by_id(id: &str) -> Option<&'static CriticalFlow> {
    all().find(|f| f.id == id)
}

/// Checks a set of flows: ids unique and dotted lower case, runbooks at `docs/runbooks/<id>.md`,
/// ratios between 0 and 1, windows above zero. Returns every problem found.
pub fn validate<'a>(flows: impl IntoIterator<Item = &'a CriticalFlow>) -> Result<(), Vec<String>> {
    let mut problems = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for f in flows {
        if !seen.insert(f.id) {
            problems.push(format!("flow id {} is declared twice", f.id));
        }
        let well_formed = f.id.split('.').count() >= 2
            && f.id.split('.').all(|part| {
                part.starts_with(|c: char| c.is_ascii_lowercase())
                    && part
                        .chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
            });
        if !well_formed {
            problems.push(format!(
                "flow id {} is not dotted lower case (area.action)",
                f.id
            ));
        }
        if f.name.trim().is_empty() {
            problems.push(format!("flow {} has no name", f.id));
        }
        let runbook = format!("docs/runbooks/{}.md", f.id);
        if f.runbook != runbook {
            problems.push(format!(
                "flow {} names runbook {}; expected {runbook}",
                f.id, f.runbook
            ));
        }
        match f.trigger {
            Trigger::Ratio {
                above,
                window_secs,
                or_at_least,
            } => {
                if !(above > 0.0 && above < 1.0) {
                    problems.push(format!(
                        "flow {}: ratio {above} is not between 0 and 1",
                        f.id
                    ));
                }
                if window_secs == 0 || or_at_least.window_secs == 0 {
                    problems.push(format!("flow {}: window is zero", f.id));
                }
                // One failure is `EveryFailure`.
                if or_at_least.count < 2 {
                    problems.push(format!(
                        "flow {}: a count of {} failures is less than 2",
                        f.id, or_at_least.count
                    ));
                }
            }
            Trigger::Absent { window_secs: 0 } => {
                problems.push(format!("flow {}: window is zero", f.id));
            }
            _ => {}
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems)
    }
}

/// How a run ended: the `outcome` label of [`COUNTER`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Ok,
    /// An expected refusal (bad input, no permission, not found): the flow worked.
    Refused,
    Failure,
    /// Dropped while its thread panicked: a failure.
    Abandoned,
    /// Dropped without an end and without a panic: a cancelled future (the client went away) or
    /// an early return. Not a failure.
    Cancelled,
}

impl Outcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Refused => "refused",
            Self::Failure => "failure",
            Self::Abandoned => "abandoned",
            Self::Cancelled => "cancelled",
        }
    }
}

impl CriticalFlow {
    /// Start a run: opens the flow's span (child of the current one). End it with
    /// [`FlowGuard::ok`], [`FlowGuard::refused`] or [`FlowGuard::fail`].
    pub fn start(&'static self) -> FlowGuard {
        let span = tracing::info_span!(
            "critical_flow",
            critical_flow = self.id,
            flow.priority = self.priority.as_str(),
            flow.outcome = tracing::field::Empty,
        );
        FlowGuard {
            flow: self,
            span,
            ended: AtomicBool::new(false),
        }
    }
}

/// One run of a flow. See the crate docs.
#[must_use = "a flow guard dropped at once counts as a cancelled run"]
pub struct FlowGuard {
    flow: &'static CriticalFlow,
    span: tracing::Span,
    ended: AtomicBool,
}

impl FlowGuard {
    /// The flow this run belongs to.
    pub fn flow(&self) -> &'static CriticalFlow {
        self.flow
    }

    /// The run's span: instrument async work with it (`.instrument(flow.span().clone())`).
    pub fn span(&self) -> &tracing::Span {
        &self.span
    }

    /// Run `f` inside the flow's span.
    pub fn in_scope<T>(&self, f: impl FnOnce() -> T) -> T {
        self.span.in_scope(f)
    }

    /// The run succeeded.
    pub fn ok(self) {
        self.end(Outcome::Ok);
    }

    /// The run ended in an expected refusal (bad input, not found, no permission). Counted, never
    /// alerted on. `reason` is a fixed slug, never caller input.
    pub fn refused(self, reason: &'static str) {
        if self.end(Outcome::Refused) {
            tracing::debug!(parent: &self.span, critical_flow = self.flow.id, reason, "critical flow refused");
        }
    }

    /// The run failed with `err`: emits the critical event and counts a failure, then hands the
    /// error back unchanged (`.map_err(|e| flow.fail(e))?`). Only the first end of a run counts.
    pub fn fail<E: Error>(&self, err: E) -> E {
        self.fail_ref(&err);
        err
    }

    /// The run found nothing to do (a scheduled pass with no work due): ends it without counting
    /// it, so idle runs never outnumber the ones that did work.
    pub fn skip(self) {
        if !self.ended.swap(true, Ordering::AcqRel) {
            self.span.record("flow.outcome", "skipped");
        }
    }

    /// The run failed the same way as a recent run whose failure event is already out (a
    /// scheduled job retrying every few seconds): counts the failure for the flow's rule, but
    /// logs a `WARN` event instead of another critical event with a backtrace. `error_type` and
    /// `message` follow [`FlowGuard::fail_with`]'s rules.
    pub fn fail_repeated(&self, error_type: &str, message: &dyn fmt::Display) {
        if self.end(Outcome::Failure) {
            tracing::warn!(
                parent: &self.span,
                critical_flow = self.flow.id,
                error.type = error_type,
                error.message = %message,
                "critical flow failed again"
            );
        }
    }

    /// [`FlowGuard::fail`] for an error you only hold by reference.
    pub fn fail_ref<E: Error + ?Sized>(&self, err: &E) {
        if self.end(Outcome::Failure) {
            let mut chain = String::new();
            let mut source = err.source();
            while let Some(cause) = source {
                if !chain.is_empty() {
                    chain.push_str(" | ");
                }
                chain.push_str(&cause.to_string());
                source = cause.source();
            }
            self.emit(std::any::type_name::<E>(), &err, &chain);
        }
    }

    /// The run failed with something that is not a [`std::error::Error`] (an HTTP status, a
    /// refusal slug): `error_type` names the kind, `message` says what happened. Neither may hold
    /// a secret or caller input.
    pub fn fail_with(&self, error_type: &str, message: &dyn fmt::Display) {
        if self.end(Outcome::Failure) {
            self.emit(error_type, message, "");
        }
    }

    /// Marks the run ended; true for the first end only. Counts it and records it on the span.
    fn end(&self, outcome: Outcome) -> bool {
        if self.ended.swap(true, Ordering::AcqRel) {
            return false;
        }
        self.span.record("flow.outcome", outcome.as_str());
        count(self.flow, outcome);
        true
    }

    fn emit(&self, error_type: &str, message: &dyn fmt::Display, chain: &str) {
        let backtrace = Backtrace::force_capture();
        tracing::error!(
            parent: &self.span,
            critical = true,
            critical_flow = self.flow.id,
            flow.priority = self.flow.priority.as_str(),
            flow.name = self.flow.name,
            flow.runbook = self.flow.runbook,
            event.name = "critical_flow.failed",
            error.type = error_type,
            error.message = %message,
            error.cause_chain = chain,
            exception.stacktrace = %backtrace,
            "critical flow failed"
        );
    }
}

impl Drop for FlowGuard {
    fn drop(&mut self) {
        if std::thread::panicking() {
            if self.end(Outcome::Abandoned) {
                self.emit("panic", &"the flow panicked before it ended", "");
            }
        } else if self.end(Outcome::Cancelled) {
            tracing::debug!(
                parent: &self.span,
                critical_flow = self.flow.id,
                "critical flow dropped without an end (cancelled or an early return)"
            );
        }
    }
}

fn count(flow: &CriticalFlow, outcome: Outcome) {
    // Looked up on each use, not cached: an instrument made before the service installs its
    // meter provider would stay a no-op for the life of the process.
    opentelemetry::global::meter(METER)
        .u64_counter(COUNTER)
        .with_description("Critical flow runs by flow and outcome")
        .build()
        .add(
            1,
            &[
                KeyValue::new("flow", flow.id),
                KeyValue::new("outcome", outcome.as_str()),
            ],
        );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registered_flows_are_valid_and_unique() {
        let flows: Vec<_> = all().collect();
        assert!(!flows.is_empty());
        if let Err(problems) = validate(flows.iter().copied()) {
            panic!("invalid flows:\n{}", problems.join("\n"));
        }
    }

    #[test]
    fn validate_reports_a_duplicate_id() {
        static A: CriticalFlow = CriticalFlow {
            id: "x.y",
            name: "X",
            priority: Priority::P1,
            trigger: Trigger::EveryFailure,
            runbook: "docs/runbooks/x.y.md",
        };
        let problems = validate([&A, &A]).unwrap_err();
        assert!(problems[0].contains("declared twice"), "{problems:?}");
    }

    #[test]
    fn validate_reports_bad_ids_ratios_and_runbooks() {
        static BAD: CriticalFlow = CriticalFlow {
            id: "Secret",
            name: "",
            priority: Priority::P2,
            trigger: Trigger::Ratio {
                above: 1.5,
                window_secs: 0,
                or_at_least: Failures {
                    count: 1,
                    window_secs: 60,
                },
            },
            runbook: "docs/runbooks/other.md",
        };
        let problems = validate([&BAD]).unwrap_err();
        assert_eq!(problems.len(), 6, "{problems:?}");
    }

    #[test]
    fn every_runbook_exists() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        for f in all() {
            assert!(
                root.join(f.runbook).is_file(),
                "{} names {}, which does not exist",
                f.id,
                f.runbook
            );
        }
    }

    #[test]
    fn by_id_finds_a_catalog_flow() {
        assert_eq!(by_id("secret.read").map(|f| f.name), Some("Read a secret"));
        assert!(by_id("no.such").is_none());
    }

    #[test]
    fn validate_reports_an_absence_with_no_window() {
        static NEVER: CriticalFlow = CriticalFlow {
            id: "x.y",
            name: "X",
            priority: Priority::P3,
            trigger: Trigger::Absent { window_secs: 0 },
            runbook: "docs/runbooks/x.y.md",
        };
        assert_eq!(
            validate([&NEVER]),
            Err(vec!["flow x.y: window is zero".into()])
        );
    }
}
