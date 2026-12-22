//! One line for a failed call to another service, written where the call is made: whom it was to, which call, and
//! whether nothing answered or an error status came back. Callers turn the failure into their own error, which says
//! only that the other side was unavailable.

/// `call` to `peer` got no usable answer. `error_type` is a fixed class (`ls_http::error_type`: `timeout`, `connect`),
/// never an error's text, which can hold the URL.
#[track_caller]
pub fn call_unanswered(peer: &'static str, call: &'static str, error_type: &'static str) {
    tracing::warn!(
        peer.service = peer,
        call,
        error.type = error_type,
        error.source = super::requests::source_line(std::panic::Location::caller()),
        "call to another service got no answer"
    );
}

/// `peer` answered `call` with an error status. Its body is never logged.
#[track_caller]
pub fn call_refused(peer: &'static str, call: &'static str, status: u16) {
    tracing::warn!(
        peer.service = peer,
        call,
        http.response.status_code = i64::from(status),
        error.source = super::requests::source_line(std::panic::Location::caller()),
        "call to another service was answered with an error"
    );
}
