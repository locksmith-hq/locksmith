//! Reading a relay request, and the headers it carries on.

use super::*;

/// Request headers the caller may not set: hop-by-hop, framing, encoding negotiation.
const DROPPED_REQUEST_HEADERS: &[&str] = &[
    "host",
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "content-length",
    "accept-encoding",
];

/// Response headers not passed back: hop-by-hop and framing (the body length changes when
/// redacted).
pub(super) const DROPPED_RESPONSE_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "content-length",
];

/// The caller's request. Header pairs are `[name, value]`; the body is text (`body`) or bytes
/// (`body_base64`), not both.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayRequest {
    pub secret_id: Uuid,
    pub version: u32,
    pub method: String,
    pub url: String,
    #[serde(default, deserialize_with = "header_pairs")]
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
    pub body_base64: Option<String>,
}

/// Header pairs as `[[name, value], ...]`, or, as many clients write them, `{name: value}`.
fn header_pairs<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<(String, String)>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Headers {
        Pairs(Vec<(String, String)>),
        Map(std::collections::BTreeMap<String, String>),
        Null(()),
    }
    Ok(match Headers::deserialize(d)? {
        Headers::Pairs(p) => p,
        Headers::Map(m) => m.into_iter().collect(),
        Headers::Null(()) => Vec::new(),
    })
}

/// A validated caller request.
pub(super) struct Parsed {
    pub(super) secret_id: Uuid,
    pub(super) version: u32,
    pub(super) method: reqwest::Method,
    pub(super) url: Url,
    pub(super) headers: reqwest::header::HeaderMap,
    pub(super) body: Vec<u8>,
}

/// The request, or the fixed slug of the check it failed (`bad_request`'s `reason`).
pub(super) fn parse(body: &[u8], max_body: usize) -> Result<Parsed, &'static str> {
    let value: serde_json::Value = serde_json::from_slice(body).map_err(|_| "invalid_json")?;
    // The first missing field, in the order the request is written.
    for (field, missing) in [
        ("secret_id", "secret_id_required"),
        ("version", "version_required"),
        ("method", "method_required"),
        ("url", "url_required"),
    ] {
        if value.get(field).is_none_or(serde_json::Value::is_null) {
            return Err(missing);
        }
    }
    let req: RelayRequest = serde_json::from_value(value).map_err(|_| "invalid_arguments")?;
    if req.version == 0 {
        return Err("invalid_version");
    }
    let method =
        reqwest::Method::from_bytes(req.method.as_bytes()).map_err(|_| "invalid_method")?;
    // TRACE answers with the request it got, the key included.
    if matches!(method, reqwest::Method::CONNECT | reqwest::Method::TRACE) {
        return Err("invalid_method");
    }
    let mut url = Url::parse(&req.url).map_err(|_| "invalid_url")?;
    if !matches!(url.scheme(), "http" | "https") || url.host().is_none() {
        return Err("invalid_url");
    }
    url.set_fragment(None);
    let mut headers = reqwest::header::HeaderMap::new();
    for (name, value) in &req.headers {
        let name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| "invalid_header")?;
        let value = HeaderValue::from_str(value).map_err(|_| "invalid_header")?;
        if DROPPED_REQUEST_HEADERS.contains(&name.as_str()) {
            continue;
        }
        headers.append(name, value);
    }
    let body = match (req.body, req.body_base64) {
        (Some(_), Some(_)) => return Err("body_and_body_base64"),
        (Some(t), None) => t.into_bytes(),
        (None, Some(b)) => B64.decode(b).map_err(|_| "invalid_body_base64")?,
        (None, None) => Vec::new(),
    };
    if body.len() > max_body {
        return Err("body_too_large");
    }
    Ok(Parsed {
        secret_id: req.secret_id,
        version: req.version,
        method,
        url,
        headers,
        body,
    })
}
