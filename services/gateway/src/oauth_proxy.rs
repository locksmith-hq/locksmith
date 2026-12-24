//! The authorization server's front door (change c1-connect-agent).
//!
//! An MCP client signs its agent in with the control plane's OAuth 2.1 authorization server
//! (`/v1/oauth`, the Nest API). Where the control plane is not public (Locksmith Cloud serves it
//! behind an `AWS_IAM` function URL, which an MCP client cannot sign for), the gateway forwards
//! the few routes a client calls to it, signed like every other control-plane call:
//!
//! - `GET` the metadata (`/v1/oauth/.well-known/...`, `/.well-known/<kind>/v1/oauth`) and
//!   `/v1/oauth/jwks.json`;
//! - `POST /v1/oauth/register` (JSON) and `POST /v1/oauth/token` (a form, sent on as JSON). A
//!   client that authenticates with HTTP Basic has its id and secret moved into that JSON: the
//!   `Authorization` header of the forwarded call is the gateway's own.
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
use ls_service::auth::{BASIC_CHALLENGE, basic};
use secrecy::ExposeSecret;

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
        Ok((status, answer)) => {
            let status = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
            let mut r = json(status, answer, "no-store");
            if status == StatusCode::UNAUTHORIZED {
                r.headers_mut()
                    .insert(header::WWW_AUTHENTICATE, BASIC_CHALLENGE);
            }
            r
        }
        Err(_) => oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable"),
    }
}

async fn register(State(cp): State<Arc<ControlPlane>>, body: Bytes) -> Response {
    if body.len() > MAX_BODY || serde_json::from_slice::<serde_json::Value>(&body).is_err() {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_client_metadata");
    }
    forward(&cp, "v1/oauth/register", body.to_vec()).await
}

/// The refusal of client credentials this gateway cannot read.
fn invalid_client() -> Response {
    let mut r = oauth_error(StatusCode::UNAUTHORIZED, "invalid_client");
    r.headers_mut()
        .insert(header::WWW_AUTHENTICATE, BASIC_CHALLENGE);
    r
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
    let mut fields: serde_json::Map<String, serde_json::Value> = if is_json {
        match serde_json::from_slice::<serde_json::Map<String, serde_json::Value>>(&body) {
            Ok(m) => m,
            Err(_) => return oauth_error(StatusCode::BAD_REQUEST, "invalid_request"),
        }
    } else {
        url::form_urlencoded::parse(&body)
            .map(|(k, v)| (k.into_owned(), serde_json::Value::String(v.into_owned())))
            .collect()
    };
    let with_client =
        fields.get("grant_type").and_then(|g| g.as_str()) == Some("client_credentials");
    if let Some(value) = headers.get(header::AUTHORIZATION).filter(|_| with_client) {
        // One way to authenticate per request (RFC 6749 section 2.3).
        if fields.contains_key("client_secret") {
            return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
        }
        let Some((id, secret)) = basic(value.as_bytes()) else {
            return invalid_client();
        };
        fields.insert("client_id".into(), id.into());
        fields.insert("client_secret".into(), secret.expose_secret().into());
    }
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

    async fn token_request(app: &Router, basic: Option<&str>, form: &'static str) -> Response {
        let mut b = Request::post("/v1/oauth/token")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        if let Some(v) = basic {
            b = b.header(header::AUTHORIZATION, v);
        }
        app.clone()
            .oneshot(b.body(Body::from(form)).unwrap())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn a_basic_client_reaches_the_control_plane_in_the_body_and_a_401_keeps_its_challenge() {
        let server = MockServer::start().await;
        let sent = serde_json::json!({
            "grant_type": "client_credentials", "client_id": "agt_1", "client_secret": "lse_a-b",
        });
        Mock::given(method("POST"))
            .and(path("/v1/oauth/token"))
            .and(body_json(sent))
            .respond_with(
                ResponseTemplate::new(401)
                    .set_body_json(serde_json::json!({"error": "invalid_client"})),
            )
            .expect(1)
            .mount(&server)
            .await;
        // A client that signs a user in is not asked to authenticate: its header is not read.
        Mock::given(method("POST"))
            .and(path("/v1/oauth/token"))
            .and(body_json(
                serde_json::json!({"grant_type": "refresh_token", "refresh_token": "lse_x"}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .expect(1)
            .mount(&server)
            .await;
        let app = router(cp(&server).await);

        // "agt_1:lse_a%2Db"
        let basic = Some("Basic YWd0XzE6bHNlX2ElMkRi");
        let r = token_request(&app, basic, "grant_type=client_credentials").await;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(r.headers()[header::WWW_AUTHENTICATE], BASIC_CHALLENGE);
        assert_eq!(r.headers()[header::CACHE_CONTROL], "no-store");

        let r = token_request(&app, basic, "grant_type=refresh_token&refresh_token=lse_x").await;
        assert_eq!(r.status(), StatusCode::OK);

        // Refused here: a header that is not Basic, and a secret sent twice.
        let r = token_request(&app, Some("Bearer x"), "grant_type=client_credentials").await;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(r.headers()[header::WWW_AUTHENTICATE], BASIC_CHALLENGE);
        let twice = "grant_type=client_credentials&client_secret=lse_x";
        let r = token_request(&app, basic, twice).await;
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn the_control_plane_hears_the_clients_address_and_not_one_it_names_itself() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/oauth/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .mount(&server)
            .await;
        let app = router(cp(&server).await);
        let meta = crate::client_meta::ClientMeta {
            ip: Some("203.0.113.9".parse().unwrap()),
            user_agent: None,
        };
        let r = Request::post("/v1/oauth/token")
            .header(crate::decrypt::CLIENT_IP_HEADER, "10.0.0.1")
            .body(Body::from("grant_type=client_credentials"))
            .unwrap();
        let r = crate::client_meta::scope(meta, app.oneshot(r)).await;
        assert_eq!(r.unwrap().status(), StatusCode::OK);
        let sent = &server.received_requests().await.unwrap()[0];
        let named: Vec<_> = sent
            .headers
            .get_all(crate::decrypt::CLIENT_IP_HEADER)
            .iter()
            .collect();
        assert_eq!(named, ["203.0.113.9"]);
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
