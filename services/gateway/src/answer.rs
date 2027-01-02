//! How the gateway's own answers are marked.

use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::Response;

/// Nothing between the gateway and its caller may keep this answer.
pub(crate) fn no_store(mut r: Response, request_id: &str) -> Response {
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    with_request_id(r, request_id)
}

/// Names the request in the answer, so that a caller can quote it.
pub(crate) fn with_request_id(mut r: Response, request_id: &str) -> Response {
    if let Ok(v) = HeaderValue::from_str(request_id) {
        r.headers_mut().insert("x-request-id", v);
    }
    r
}

/// A page of a browser sign-in: not kept, and its address, which holds one-time codes, is told to no other site.
pub(crate) fn private_page(h: &mut HeaderMap) {
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
}
