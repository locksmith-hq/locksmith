//! Deliveries: the gateway sends a body to a destination a workspace saved, adding that destination's credential, so
//! the process that builds the body never holds the credential.
//!
//! `POST /internal/v1/deliveries/{delivery_id}/send`, called with the gateway service token and the org header. The
//! request body is what to send. The gateway reads the destination back from the control plane
//! (`GET /internal/v1/deliveries/{delivery_id}/spec`): its URL and, when it has one, the secret version that signs in
//! and the header it goes in (`Authorization: Splunk <value>`, `DD-API-KEY: <value>`). The open build serves no such
//! spec, so every delivery is `not_found` there; a paid build serves one for each audit stream destination. Only the
//! request's `content-type` and its `locksmith-*` headers (a body signature) are passed on.
//!
//! The URL is `https://` and goes to a public address, or to one of the install's internal hosts when the spec says an
//! owner or admin set it (`LOCKSMITH_INTERNAL_HOSTS`, as for a saved relay binding); any other name that resolves to a
//! private, loopback, link-local or metadata address is refused at connect time (`egress_denied`). No redirects. The
//! answer is the destination's HTTP status, or a short code when none came: never the destination's response body,
//! never the credential.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::decrypt::{
    CacheSettings, ControlPlane, Decryptor, DekCache, Internal, ORG_HEADER, Unwrapper,
};
use crate::internal_hosts::InternalHosts;
use crate::sync_run::{client, config_hosts_allowed};

/// The route, relative to the gateway's root.
pub const PATH: &str = "/internal/v1/deliveries/{delivery_id}/send";
/// Largest body sent on (a batch of audit lines is at most 1 MB).
pub const MAX_BODY: usize = 2 * 1024 * 1024;
/// Largest spec read from the control plane.
const MAX_SPEC: usize = 16 * 1024;
/// Most `locksmith-*` headers passed on, and the longest of each (a hybrid signature is about 4.5 KB in base64).
const MAX_PASSED: usize = 8;
const MAX_PASSED_LEN: usize = 8 * 1024;
/// The longest a send may take, the spec and the credential included. The control plane waits a little longer.
const SEND_LIMIT: std::time::Duration = std::time::Duration::from_secs(15);

/// What the route needs. No `Debug`: the control-plane client holds the token.
#[derive(Clone)]
pub struct DeliveryState {
    pub control_plane: Arc<ControlPlane>,
    pub unwrapper: Arc<dyn Unwrapper>,
    /// A fixed-org gateway serves only its own org; the shared gateway serves every org.
    pub fixed_org: Option<Uuid>,
    pub internal_hosts: Arc<InternalHosts>,
    /// Tests only: plain `http` and loopback addresses for a local fake destination.
    pub local_test_destination: bool,
}

#[derive(Deserialize)]
struct SpecCredential {
    secret_id: Uuid,
    version: u32,
    /// The header the value goes in.
    header: String,
    /// Written before the value (`Splunk `, `Bearer `), or nothing.
    #[serde(default)]
    prefix: String,
}

#[derive(Deserialize)]
struct Spec {
    delivery_id: Uuid,
    url: String,
    #[serde(default)]
    credential: Option<SpecCredential>,
    /// An owner or admin set the URL: only then may it be one of the install's internal hosts.
    #[serde(default)]
    internal_allowed: bool,
    /// What the log names: the workspace and the destination by public id, never by uuid.
    #[serde(default)]
    org_public_id: Option<String>,
    #[serde(default)]
    delivery_public_id: Option<String>,
}

/// The answer: the destination's status, or why there is none.
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct Sent {
    pub delivery_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub fn router(state: DeliveryState) -> Router {
    Router::new()
        .route(PATH, post(send))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(state)
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

/// A header name a destination's credential may use: a token of at most 64 characters that is not one HTTP or this
/// route sets itself.
fn credential_header(name: &str) -> Option<HeaderName> {
    let lower = name.to_ascii_lowercase();
    let reserved = [
        "host",
        "content-length",
        "content-type",
        "transfer-encoding",
        "connection",
        "upgrade",
        "te",
        "trailer",
        "keep-alive",
        "proxy-authorization",
        "expect",
    ];
    if name.is_empty()
        || name.len() > 64
        || reserved.contains(&lower.as_str())
        || lower.starts_with("locksmith-")
    {
        return None;
    }
    HeaderName::from_bytes(lower.as_bytes()).ok()
}

/// The headers of the request that go on: `content-type` and up to [`MAX_PASSED`] `locksmith-*` headers.
fn passed_on(headers: &HeaderMap) -> Result<Vec<(HeaderName, HeaderValue)>, &'static str> {
    let mut out = Vec::new();
    for (name, value) in headers {
        let n = name.as_str();
        if n == "content-type" || n.starts_with("locksmith-") {
            if value.len() > MAX_PASSED_LEN {
                return Err("invalid");
            }
            out.push((name.clone(), value.clone()));
        }
    }
    if out.len() > MAX_PASSED + 1 {
        return Err("invalid");
    }
    Ok(out)
}

async fn send(
    State(state): State<DeliveryState>,
    Path(delivery_id): Path<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match bearer(&headers) {
        Some(t) if state.control_plane.is_service_token(t) => {}
        _ => return StatusCode::UNAUTHORIZED.into_response(),
    }
    let Some(org) = headers
        .get(ORG_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| Uuid::try_parse(v).ok())
    else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if state.fixed_org.is_some_and(|fixed| fixed != org) {
        return StatusCode::NOT_FOUND.into_response();
    }
    // The log names the workspace and the destination by public id once the spec is read; never by uuid.
    let ids = std::sync::Mutex::new((String::from("-"), String::from("-")));
    let outcome = tokio::time::timeout(
        SEND_LIMIT,
        carry_out(&state, org, delivery_id, &headers, body, &ids),
    )
    .await
    .unwrap_or(Err("timeout"));
    let sent = match outcome {
        Ok(status) => Sent {
            delivery_id,
            status: Some(status),
            error: None,
        },
        Err(code) => Sent {
            delivery_id,
            status: None,
            error: Some(code.to_owned()),
        },
    };
    let (org_ref, delivery_ref) = ids.lock().map(|g| g.clone()).unwrap_or_default();
    tracing::info!(
        org.id = %org_ref,
        delivery.id = %delivery_ref,
        status = sent.status.unwrap_or(0),
        error = sent.error.as_deref().unwrap_or("none"),
        "delivery sent"
    );
    Json(sent).into_response()
}

async fn carry_out(
    state: &DeliveryState,
    org: Uuid,
    delivery_id: Uuid,
    headers: &HeaderMap,
    body: Bytes,
    ids: &std::sync::Mutex<(String, String)>,
) -> Result<u16, &'static str> {
    let passed = passed_on(headers)?;
    let cp = Arc::new(state.control_plane.for_org(org));
    let spec = cp
        .internal_get(
            &format!("internal/v1/deliveries/{delivery_id}/spec"),
            MAX_SPEC,
        )
        .await
        .map_err(|e| match e {
            Internal::NotFound => "not_found",
            _ => "spec",
        })?;
    let spec: Spec = serde_json::from_slice(&spec).map_err(|_| "spec")?;
    if spec.delivery_id != delivery_id {
        return Err("spec");
    }
    if let Ok(mut g) = ids.lock() {
        let short = |v: &Option<String>| {
            v.as_deref()
                .filter(|s| {
                    s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                })
                .unwrap_or("-")
                .to_owned()
        };
        *g = (short(&spec.org_public_id), short(&spec.delivery_public_id));
    }
    let url = url::Url::parse(&spec.url).map_err(|_| "spec")?;
    let scheme_ok =
        url.scheme() == "https" || (state.local_test_destination && url.scheme() == "http");
    if !scheme_ok || url.host().is_none() || !url.username().is_empty() || url.password().is_some()
    {
        return Err("spec");
    }
    let internal = if spec.internal_allowed {
        state.internal_hosts.clone()
    } else {
        Arc::new(InternalHosts::default())
    };
    let literal = std::collections::BTreeMap::from([(String::new(), spec.url.clone())]);
    if !config_hosts_allowed(&literal, state.local_test_destination, &internal) {
        return Err("egress_denied");
    }
    let credential = match &spec.credential {
        None => None,
        Some(c) => {
            let name = credential_header(&c.header).ok_or("spec")?;
            if c.prefix.len() > 32 || c.prefix.bytes().any(|b| !(0x20..0x7f).contains(&b)) {
                return Err("spec");
            }
            let decryptor = Decryptor::new(
                org,
                cp.clone(),
                state.unwrapper.clone(),
                Arc::new(DekCache::new(CacheSettings::default())),
            );
            let value = decryptor
                .decrypt(c.secret_id, c.version)
                .await
                .map_err(|_| "decrypt")?;
            let text = std::str::from_utf8(value.expose()).map_err(|_| "decrypt")?;
            let full = Zeroizing::new(format!("{}{}", c.prefix, text.trim()));
            let mut v = HeaderValue::from_str(&full).map_err(|_| "decrypt")?;
            v.set_sensitive(true);
            Some((name, v))
        }
    };
    let refused = Arc::new(AtomicBool::new(false));
    let http = client(state.local_test_destination, internal, refused.clone())?;
    let mut call = http.post(url).body(body);
    for (k, v) in passed {
        call = call.header(k, v);
    }
    if let Some((k, v)) = credential {
        call = call.header(k, v);
    }
    match call.send().await {
        Ok(r) => Ok(r.status().as_u16()),
        Err(_) if refused.load(Ordering::Relaxed) => Err("egress_denied"),
        Err(e) if e.is_timeout() => Err("timeout"),
        Err(_) => Err("unreachable"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decrypt::testkit;
    use axum::body::Body;
    use axum::http::Request;
    use secrecy::SecretString;
    use tower::ServiceExt;
    use url::Url;
    use wiremock::matchers::{body_string, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const TOKEN: &str = "test-only-gateway-service-token-0123456789";
    const ORG: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000000a1);
    const SECRET: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000000b2);
    const DELIVERY: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000000e5);

    async fn app(server: &MockServer, spec: serde_json::Value, local: bool) -> Router {
        app_with(server, spec, local, None, InternalHosts::default()).await
    }

    async fn app_with(
        server: &MockServer,
        spec: serde_json::Value,
        local: bool,
        fixed_org: Option<Uuid>,
        internal_hosts: InternalHosts,
    ) -> Router {
        let sealed = testkit::seal(ORG, SECRET, 3, b"canary-siem-token\n");
        Mock::given(method("GET"))
            .and(path(format!("/internal/v1/deliveries/{DELIVERY}/spec")))
            .and(header("x-locksmith-org", ORG.to_string().as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(spec))
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/internal/v1/secrets/{SECRET}/versions/3/material"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(sealed.json(SECRET, 3)))
            .mount(server)
            .await;
        let cp = ControlPlane::new(
            Url::parse(&server.uri()).unwrap(),
            Uuid::nil(),
            SecretString::from(TOKEN),
        )
        .unwrap();
        router(DeliveryState {
            control_plane: Arc::new(cp),
            unwrapper: Arc::new(testkit::FakeKms {
                dek: Some(sealed.dek),
                calls: Default::default(),
            }),
            fixed_org,
            internal_hosts: Arc::new(internal_hosts),
            local_test_destination: local,
        })
    }

    fn spec(url: &str) -> serde_json::Value {
        serde_json::json!({
            "delivery_id": DELIVERY,
            "url": url,
            "credential": { "secret_id": SECRET, "version": 3, "header": "Authorization", "prefix": "Splunk " },
        })
    }

    async fn call(app: Router, token: &str, extra: &[(&str, &str)]) -> (StatusCode, String) {
        let mut b = Request::post(format!("/internal/v1/deliveries/{DELIVERY}/send"))
            .header("x-locksmith-org", ORG.to_string())
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/x-ndjson");
        for (k, v) in extra {
            b = b.header(*k, *v);
        }
        let resp = app
            .oneshot(b.body(Body::from("{\"seq\":1}\n")).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let text = String::from_utf8(body.to_vec()).unwrap();
        assert!(!text.contains("canary"), "the answer carries no credential");
        (status, text)
    }

    #[tokio::test]
    async fn sends_the_body_with_the_credential_and_the_signature_and_answers_the_status() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/services/collector/raw"))
            .and(header("authorization", "Splunk canary-siem-token"))
            .and(header("locksmith-signature", "c2ln"))
            .and(header("content-type", "application/x-ndjson"))
            .and(body_string("{\"seq\":1}\n"))
            .respond_with(ResponseTemplate::new(200).set_body_string("canary echo of the token"))
            .expect(1)
            .mount(&server)
            .await;
        let url = format!("{}/services/collector/raw", server.uri());
        let app = app(&server, spec(&url), true).await;
        let (status, text) = call(
            app,
            TOKEN,
            &[("locksmith-signature", "c2ln"), ("x-other", "dropped")],
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let sent: Sent = serde_json::from_str(&text).unwrap();
        assert_eq!(sent.status, Some(200));
        assert_eq!(sent.error, None);
        let got = &server.received_requests().await.unwrap();
        let post = got.iter().find(|r| r.method.as_str() == "POST").unwrap();
        assert!(
            post.headers.get("x-other").is_none(),
            "only locksmith-* headers go on"
        );
    }

    #[tokio::test]
    async fn a_refusal_is_reported_as_the_destinations_status() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/hook"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&server)
            .await;
        let app = app(&server, spec(&format!("{}/hook", server.uri())), true).await;
        let (_, text) = call(app, TOKEN, &[]).await;
        assert_eq!(
            serde_json::from_str::<Sent>(&text).unwrap().status,
            Some(401)
        );
    }

    #[tokio::test]
    async fn only_the_service_token_may_send() {
        let server = MockServer::start().await;
        let app = app(&server, spec("https://siem.example.com/x"), false).await;
        let (status, _) = call(app, "not-the-token", &[]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn a_private_address_plain_http_and_a_reserved_header_are_refused() {
        let server = MockServer::start().await;
        // The real gateway: loopback is refused at connect time even though the spec names it.
        let app1 = app(&server, spec("https://127.0.0.1:9/x"), false).await;
        let (_, text) = call(app1, TOKEN, &[]).await;
        assert_eq!(
            serde_json::from_str::<Sent>(&text)
                .unwrap()
                .error
                .as_deref(),
            Some("egress_denied")
        );

        let server = MockServer::start().await;
        let app2 = app(&server, spec("http://siem.example.com/x"), false).await;
        let (_, text) = call(app2, TOKEN, &[]).await;
        assert_eq!(
            serde_json::from_str::<Sent>(&text)
                .unwrap()
                .error
                .as_deref(),
            Some("spec")
        );

        let server = MockServer::start().await;
        let mut s = spec("https://siem.example.com/x");
        s["credential"]["header"] = "Host".into();
        let app3 = app(&server, s, false).await;
        let (_, text) = call(app3, TOKEN, &[]).await;
        assert_eq!(
            serde_json::from_str::<Sent>(&text)
                .unwrap()
                .error
                .as_deref(),
            Some("spec")
        );
    }

    #[tokio::test]
    async fn without_a_spec_there_is_nothing_to_send() {
        let server = MockServer::start().await;
        let cp = ControlPlane::new(
            Url::parse(&server.uri()).unwrap(),
            Uuid::nil(),
            SecretString::from(TOKEN),
        )
        .unwrap();
        let app = router(DeliveryState {
            control_plane: Arc::new(cp),
            unwrapper: Arc::new(testkit::FakeKms {
                dek: None,
                calls: Default::default(),
            }),
            fixed_org: None,
            internal_hosts: Arc::new(InternalHosts::default()),
            local_test_destination: false,
        });
        let (_, text) = call(app, TOKEN, &[]).await;
        assert_eq!(
            serde_json::from_str::<Sent>(&text)
                .unwrap()
                .error
                .as_deref(),
            Some("not_found")
        );
    }

    fn error(text: &str) -> Option<String> {
        serde_json::from_str::<Sent>(text).unwrap().error
    }

    #[tokio::test]
    async fn an_internal_host_is_reached_only_when_an_admin_allowed_it_and_the_install_lists_it() {
        // A closed loopback port: allowed, the connection is tried and refused ("unreachable"); not allowed, the
        // gateway never connects ("egress_denied").
        let listed = || InternalHosts::parse("127.0.0.0/8").unwrap();
        let url = "https://127.0.0.1:9/x";

        let server = MockServer::start().await;
        let mut s = spec(url);
        s["internal_allowed"] = true.into();
        let (_, text) = call(
            app_with(&server, s, false, None, listed()).await,
            TOKEN,
            &[],
        )
        .await;
        assert_eq!(error(&text).as_deref(), Some("unreachable"));

        let server = MockServer::start().await;
        let (_, text) = call(
            app_with(&server, spec(url), false, None, listed()).await,
            TOKEN,
            &[],
        )
        .await;
        assert_eq!(error(&text).as_deref(), Some("egress_denied"));

        let server = MockServer::start().await;
        let mut s = spec(url);
        s["internal_allowed"] = true.into();
        let (_, text) = call(
            app_with(&server, s, false, None, InternalHosts::default()).await,
            TOKEN,
            &[],
        )
        .await;
        assert_eq!(error(&text).as_deref(), Some("egress_denied"));
    }

    #[tokio::test]
    async fn a_fixed_org_gateway_sends_for_no_other_org() {
        let server = MockServer::start().await;
        let other = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000000ff);
        let app = app_with(
            &server,
            spec("https://siem.example.com/x"),
            false,
            Some(other),
            InternalHosts::default(),
        )
        .await;
        let (status, _) = call(app, TOKEN, &[]).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let got = server.received_requests().await.unwrap();
        assert!(got.is_empty(), "the spec is never asked for");
    }

    #[test]
    fn credential_headers() {
        assert!(credential_header("Authorization").is_some());
        assert!(credential_header("DD-API-KEY").is_some());
        for bad in [
            "",
            "Host",
            "content-length",
            "Locksmith-Signature",
            "bad header",
            &"x".repeat(65),
        ] {
            assert!(credential_header(bad).is_none(), "{bad}");
        }
    }
}
