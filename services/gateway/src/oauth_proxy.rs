//! The authorization server's front door (change c1-connect-agent).
//!
//! An MCP client signs its agent in with the control plane's OAuth 2.1 authorization server
//! (`/v1/oauth`, the Nest API). Where the control plane is not public (Locksmith Cloud serves it
//! behind an `AWS_IAM` function URL, which an MCP client cannot sign for), the gateway forwards
//! the few routes a client calls to it, signed like every other control-plane call:
//!
//! - `GET` the metadata (`/v1/oauth/.well-known/...`, `/.well-known/<kind>/v1/oauth`) and
//!   `/v1/oauth/jwks.json`;
//! - `POST /v1/oauth/register` (JSON) and `POST /v1/oauth/token` (a form, sent on as JSON).
//!
//! Nothing else is forwarded. The bodies are small and capped; the answers come back with their
//! status and are never logged (a token answer carries the agent's credentials). The person's own
//! approval (`POST /v1/oauth/authorize`) is not here: the console calls it on its own origin.

use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};

use crate::decrypt::{ControlPlane, Internal};

/// The issuer's path on the gateway, the same as on the control plane.
pub const ISSUER_PATH: &str = "/v1/oauth";
/// Largest request body forwarded.
const MAX_BODY: usize = 16 * 1024;
/// Largest answer read back.
const MAX_ANSWER: usize = 64 * 1024;

const METADATA_PATHS: [&str; 5] = [
    "/v1/oauth/.well-known/oauth-authorization-server",
    "/v1/oauth/.well-known/openid-configuration",
    "/.well-known/oauth-authorization-server/v1/oauth",
    "/.well-known/openid-configuration/v1/oauth",
    "/v1/oauth/jwks.json",
];

/// The forwarded routes, on the control plane `cp`.
pub fn router(cp: Arc<ControlPlane>) -> Router {
    let mut r = Router::new();
    for path in METADATA_PATHS {
        r = r.route(
            path,
            get(move |State(cp): State<Arc<ControlPlane>>| async move { fetch(&cp, path).await }),
        );
    }
    r.route("/v1/oauth/register", post(register))
        .route("/v1/oauth/token", post(token))
        .with_state(cp)
}

fn json(status: StatusCode, body: Vec<u8>, cache: &'static str) -> Response {
    let mut r = (status, body).into_response();
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    r
}

fn oauth_error(status: StatusCode, code: &'static str) -> Response {
    json(
        status,
        format!(r#"{{"error":"{code}"}}"#).into_bytes(),
        "no-store",
    )
}

async fn fetch(cp: &ControlPlane, path: &str) -> Response {
    match cp
        .internal_get(path.trim_start_matches('/'), MAX_ANSWER)
        .await
    {
        Ok(body) => json(StatusCode::OK, body, "public, max-age=300"),
        Err(Internal::NotFound) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

async fn forward(cp: &ControlPlane, path: &str, body: Vec<u8>) -> Response {
    match cp.internal_post_json(path, body, MAX_ANSWER).await {
        Ok((status, answer)) => json(
            StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY),
            answer,
            "no-store",
        ),
        Err(_) => oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable"),
    }
}

async fn register(State(cp): State<Arc<ControlPlane>>, body: Bytes) -> Response {
    if body.len() > MAX_BODY || serde_json::from_slice::<serde_json::Value>(&body).is_err() {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_client_metadata");
    }
    forward(&cp, "v1/oauth/register", body.to_vec()).await
}

/// RFC 6749 sends the token request as a form; the control plane takes the same fields as JSON.
async fn token(State(cp): State<Arc<ControlPlane>>, headers: HeaderMap, body: Bytes) -> Response {
    if body.len() > MAX_BODY {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
    }
    let is_json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim_start().starts_with("application/json"));
    let fields = if is_json {
        match serde_json::from_slice::<serde_json::Map<String, serde_json::Value>>(&body) {
            Ok(m) => m,
            Err(_) => return oauth_error(StatusCode::BAD_REQUEST, "invalid_request"),
        }
    } else {
        url::form_urlencoded::parse(&body)
            .map(|(k, v)| (k.into_owned(), serde_json::Value::String(v.into_owned())))
            .collect()
    };
    let Ok(out) = serde_json::to_vec(&fields) else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    forward(&cp, "v1/oauth/token", out).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;
    use uuid::Uuid;
    use wiremock::matchers::{body_json, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    async fn cp(server: &MockServer) -> Arc<ControlPlane> {
        Arc::new(
            ControlPlane::new(
                server.uri().parse().unwrap(),
                Uuid::nil(),
                "t".repeat(32).into(),
            )
            .unwrap(),
        )
    }

    #[tokio::test]
    async fn metadata_and_a_form_token_request_reach_the_control_plane() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/.well-known/oauth-authorization-server/v1/oauth"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"issuer": "x"})),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/oauth/token"))
            .and(body_json(
                serde_json::json!({"grant_type": "refresh_token", "refresh_token": "lse_a+b"}),
            ))
            .respond_with(
                ResponseTemplate::new(400)
                    .set_body_json(serde_json::json!({"error": "invalid_grant"})),
            )
            .mount(&server)
            .await;
        let app = router(cp(&server).await);

        let r = app
            .clone()
            .oneshot(
                Request::get("/.well-known/oauth-authorization-server/v1/oauth")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let body = axum::body::to_bytes(r.into_body(), 4096).await.unwrap();
        assert_eq!(&body[..], br#"{"issuer":"x"}"#);

        let r = app
            .clone()
            .oneshot(
                Request::post("/v1/oauth/token")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "grant_type=refresh_token&refresh_token=lse_a%2Bb",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        // The control plane's status and answer come back as they are, never cached.
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        assert_eq!(r.headers()[header::CACHE_CONTROL], "no-store");
        let body = axum::body::to_bytes(r.into_body(), 4096).await.unwrap();
        assert_eq!(&body[..], br#"{"error":"invalid_grant"}"#);

        // Only the listed routes are forwarded.
        let r = app
            .oneshot(
                Request::post("/v1/oauth/authorize")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn an_oversized_or_malformed_registration_is_refused_here() {
        let server = MockServer::start().await;
        let app = router(cp(&server).await);
        for body in [vec![b'{'; MAX_BODY + 1], b"not json".to_vec()] {
            let r = app
                .clone()
                .oneshot(
                    Request::post("/v1/oauth/register")
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        }
        assert!(server.received_requests().await.unwrap().is_empty());
    }
}
