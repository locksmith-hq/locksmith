//! What every Locksmith Rust service shares and nothing more: telemetry (OTLP export of traces,
//! logs and metrics behind the redaction stage), readiness gates, bearer parsing and challenges, and
//! per-caller rate limits with the HSTS header. No database, no HTTP routes and no product logic, so a service that links it (the gateway)
//! carries none of the control plane's code (architecture change list, item 9).

pub mod auth;
pub mod rate_limit;
pub mod readiness;
pub mod shutdown;
pub mod telemetry;

/// Emit an event at the critical level: an `ERROR` event with `critical = true`, which the
/// telemetry exports with OTel severity `FATAL` and the text `CRITICAL` (and the console prints
/// as `CRITICAL`). Takes what `tracing::error!` takes, without a `target:`. Reserved for
/// critical-flow failures: only `ls-flows` should call it.
///
/// ```
/// let e = std::io::Error::other("disk full");
/// ls_service::critical!(critical_flow = "secret.read", error = %e, "critical flow failed");
/// ```
#[macro_export]
macro_rules! critical {
    ($($arg:tt)+) => {
        $crate::__private::tracing::error!(critical = true, $($arg)+)
    };
}

#[doc(hidden)]
pub mod __private {
    pub use tracing;
}
