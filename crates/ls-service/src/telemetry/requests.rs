//! The closing line of every request: one `request finished` event, the same in every service, that says on its own
//! what was asked (the span's method and route), how it ended, how long it took and, when it was refused or failed,
//! why and where in the code that was decided.
//!
//! The level follows the outcome: a success or a refusal is `info` (a refusal is the system working), `500` is
//! `error`, any other `5xx` is `warn`, and a health probe that answered is `debug`.

use std::panic::Location;
use std::time::Duration;

use axum::http::Response;

/// Why an error response was answered. A handler's error type puts it in the response's extensions
/// ([`Refusal::note`]) and [`request_finished`] logs it. It holds only text fixed at compile time, so nothing a caller
/// sent and no value can reach a log through it.
#[derive(Debug, Clone, Copy)]
pub struct Refusal {
    /// The stable class of the error (`validation`, `no_grant`), logged as `error.type`.
    pub error_type: &'static str,
    /// The sentence that explains it, when it is a literal; logged as `error.message`.
    pub message: Option<&'static str>,
    /// The line that made the error, logged as `error.source`.
    pub at: Option<&'static Location<'static>>,
}

impl Refusal {
    /// Attach this to `res` for its closing line.
    pub fn note<B>(self, res: &mut Response<B>) {
        res.extensions_mut().insert(self);
    }
}

/// `services/control-plane/src/api/projects.rs:120`: the location without the build machine's own path.
pub fn source_line(at: &Location<'_>) -> String {
    let file = at.file();
    let from = ["services/", "crates/"]
        .iter()
        .filter_map(|root| file.rfind(root))
        .min()
        .unwrap_or(0);
    format!("{}:{}", &file[from..], at.line())
}

/// The id of a request, when it is one of ours: a UUID. Callers may send their own `x-request-id`, which can be any
/// text, so anything else is never logged.
pub fn request_id(headers: &axum::http::HeaderMap) -> Option<String> {
    let raw = headers.get("x-request-id")?.to_str().ok()?.trim();
    uuid::Uuid::try_parse(raw).ok().map(|u| u.to_string())
}

/// Record the outcome on the request `span` and log the closing line inside it. `probe`: a health check, which a
/// container runtime asks for every few seconds.
pub fn request_finished<B>(
    span: &tracing::Span,
    res: &Response<B>,
    elapsed: Duration,
    probe: bool,
) {
    // As i64: tracing-opentelemetry exports u64 fields as strings, OTel wants an int.
    let status = i64::from(res.status().as_u16());
    span.record("http.response.status_code", status);
    let duration_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
    let refusal = res.extensions().get::<Refusal>();
    let error_type = refusal.map(|r| r.error_type);
    let error_message = refusal.and_then(|r| r.message);
    let error_source = refusal.and_then(|r| r.at).map(source_line);
    macro_rules! line {
        ($level:ident) => {
            tracing::$level!(
                parent: span,
                http.response.status_code = status,
                duration_ms,
                error.type = error_type,
                error.message = error_message,
                error.source = error_source,
                "request finished"
            )
        };
    }
    match status {
        _ if probe => line!(debug),
        500 => line!(error),
        501.. => line!(warn),
        _ => line!(info),
    }
}

/// Log a panic before the default hook prints it: as an `error` event inside the request's span (so it has the
/// request's trace, route and ids) and in every sink, not only on stderr. A panic text built at run time can hold any
/// value, so only a literal one is logged; the source line is always there.
pub(super) fn log_panics() {
    let before = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let text = info
            .payload()
            .downcast_ref::<&'static str>()
            .copied()
            .unwrap_or("(built at run time, not logged)");
        tracing::error!(
            error.type = "panic",
            error.message = text,
            error.source = info.location().map(source_line),
            "panicked"
        );
        before(info);
    }));
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderMap, HeaderValue};

    #[test]
    fn only_a_uuid_is_taken_as_a_request_id() {
        let with = |v: &'static str| {
            let mut h = HeaderMap::new();
            h.insert("x-request-id", HeaderValue::from_static(v));
            request_id(&h)
        };
        assert_eq!(
            with("0193a3c4-5b6d-7e8f-9a0b-1c2d3e4f5a6b").as_deref(),
            Some("0193a3c4-5b6d-7e8f-9a0b-1c2d3e4f5a6b")
        );
        assert_eq!(with("my-password"), None);
        assert_eq!(request_id(&HeaderMap::new()), None);
    }

    #[test]
    fn a_source_line_starts_inside_the_repository() {
        let at = source_line(Location::caller());
        assert!(
            at.starts_with("crates/ls-service/src/telemetry/requests.rs:"),
            "{at}"
        );
    }
}
