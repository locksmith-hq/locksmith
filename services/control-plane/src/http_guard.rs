//! Per-caller rate limits ([`ls_service::rate_limit`]) and `Strict-Transport-Security` on every API answer. Off in
//! [`AppState::new`](crate::app::AppState::new); the server turns it on from its settings.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderValue, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use ls_service::rate_limit::{RateLimiter, RateLimits, client_ip_from};

use crate::app::AppState;
use crate::problem::{ApiError, Kind};

/// The routes that sign someone in or check a code, exactly: a stricter bucket per address. Discovery documents and
/// JWKS are not among them.
const SIGN_IN: &[&str] = &[
    "/v1/auth/login",
    "/v1/auth/callback",
    "/v1/auth/sign-in",
    "/v1/oauth/authorize",
    "/v1/oauth/authorize/extra",
    "/v1/oauth/token",
    "/v1/oauth/register",
    "/v1/password-reset",
    "/v1/password-reset/request",
    "/v1/invites/accept",
    "/v1/invites/preview",
    "/v1/me/sign-in-code/verify",
    "/v1/me/authenticator/confirm",
];

/// Service-to-service routes (the gateway and the core, with the service token): not limited, because one gateway
/// calls them for every agent of the install.
const INTERNAL: &str = "/internal/";

pub struct HttpGuard {
    limiter: RateLimiter,
    hsts: Option<HeaderValue>,
}

impl HttpGuard {
    pub fn new(limits: RateLimits, hsts: Option<HeaderValue>) -> Self {
        Self {
            limiter: RateLimiter::new(limits, SIGN_IN),
            hsts,
        }
    }

    /// The guard the server's settings ask for.
    pub fn from_config(config: &crate::config::Config) -> Self {
        Self::new(config.rate_limits, config.hsts.clone())
    }
}

/// Middleware: refuse a caller over its limit with `429` and `Retry-After`, and add HSTS when configured.
pub async fn guard(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let Some(g) = state.http_guard() else {
        return next.run(req).await;
    };
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(a)| a.ip());
    let ip = client_ip_from(peer, req.headers(), state.client_ip_header());
    let limited = if req.uri().path().starts_with(INTERNAL) {
        Ok(next.run(req).await)
    } else {
        g.limiter.run(ip, req, next).await
    };
    let mut res = match limited {
        Ok(res) => res,
        Err(wait) => {
            let mut res = ApiError::new(
                Kind::TooManyRequests,
                "Too many requests from this caller. Wait and try again.",
            )
            .into_response();
            res.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(wait));
            res
        }
    };
    if let Some(v) = &g.hsts {
        res.headers_mut()
            .insert(header::STRICT_TRANSPORT_SECURITY, v.clone());
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::body::Body;
    use axum::http::StatusCode;
    use axum::routing::get;
    use http_body_util::BodyExt as _;
    use std::sync::Arc;
    use tower::ServiceExt as _;

    async fn app(guard: Option<HttpGuard>) -> Router {
        let url: secrecy::SecretString = "postgres://nobody@127.0.0.1:1/none".to_owned().into();
        let db = crate::db::Database::connect_lazy(
            crate::db::connect_options(&url).unwrap(),
            crate::db::PoolSettings::default(),
        );
        let mut state = AppState::new(
            false,
            Arc::new(ls_service::readiness::ReadyFlag::new(true)),
            db,
        );
        if let Some(g) = guard {
            state = state.with_http_guard(g);
        }
        Router::new()
            .route("/v1/thing", get(|| async { "ok" }))
            .route("/internal/v1/material", get(|| async { "ok" }))
            .route("/v1/oauth/jwks.json", get(|| async { "ok" }))
            .route("/v1/oauth/token", get(|| async { "ok" }))
            .layer(axum::middleware::from_fn_with_state(
                state.clone(),
                self::guard,
            ))
            .with_state(state)
    }

    fn req() -> Request {
        Request::get("/v1/thing")
            .header("x-forwarded-for", "203.0.113.7")
            .body(Body::empty())
            .unwrap()
    }

    #[tokio::test]
    async fn over_the_limit_is_a_problem_with_retry_after_and_hsts_rides_along() {
        let limits = RateLimits {
            per_ip: 1,
            per_token: 0,
            sign_in: 0,
        };
        let hsts = HeaderValue::from_static("max-age=60");
        let app = app(Some(HttpGuard::new(limits, Some(hsts)))).await;
        let ok = app.clone().oneshot(req()).await.unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        assert_eq!(
            ok.headers()[header::STRICT_TRANSPORT_SECURITY],
            "max-age=60"
        );
        let res = app.oneshot(req()).await.unwrap();
        assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            res.headers()[header::CONTENT_TYPE],
            "application/problem+json"
        );
        assert!(res.headers().contains_key(header::RETRY_AFTER));
        assert!(
            res.headers()
                .contains_key(header::STRICT_TRANSPORT_SECURITY)
        );
        let body = res.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["type"], "urn:locksmith:problem:too-many-requests");
    }

    #[tokio::test]
    async fn off_by_default() {
        let app = app(None).await;
        for _ in 0..5 {
            let res = app.clone().oneshot(req()).await.unwrap();
            assert_eq!(res.status(), StatusCode::OK);
            assert!(
                !res.headers()
                    .contains_key(header::STRICT_TRANSPORT_SECURITY)
            );
        }
    }

    fn get_from(path: &str, peer: &str, auth: Option<&str>) -> Request {
        let mut req = Request::get(path);
        if let Some(a) = auth {
            req = req.header("authorization", a);
        }
        let mut req = req.body(Body::empty()).unwrap();
        req.extensions_mut()
            .insert(ConnectInfo::<SocketAddr>(peer.parse().unwrap()));
        req
    }

    #[tokio::test]
    async fn internal_routes_are_not_limited_and_discovery_is_not_sign_in() {
        let limits = RateLimits {
            per_ip: 2,
            per_token: 2,
            sign_in: 1,
        };
        let app = app(Some(HttpGuard::new(limits, None))).await;
        // The gateway's service token on many internal calls, from a public socket address.
        for _ in 0..20 {
            let req = get_from(
                "/internal/v1/material",
                "198.51.100.4:4000",
                Some("Bearer svc"),
            );
            assert_eq!(
                app.clone().oneshot(req).await.unwrap().status(),
                StatusCode::OK
            );
        }
        // JWKS uses the address bucket only; the token route uses the sign-in bucket too.
        for _ in 0..2 {
            let req = get_from("/v1/oauth/jwks.json", "203.0.113.9:5000", None);
            assert_eq!(
                app.clone().oneshot(req).await.unwrap().status(),
                StatusCode::OK
            );
        }
        let token = |n: u8| get_from("/v1/oauth/token", &format!("192.0.2.{n}:6000"), None);
        assert_eq!(
            app.clone().oneshot(token(1)).await.unwrap().status(),
            StatusCode::OK
        );
        let second = app.oneshot(token(1)).await.unwrap();
        assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn the_server_settings_reach_the_guard() {
        let env = [
            (crate::config::ENV_DATABASE_URL, "postgres://u:p@h/db"),
            (crate::config::ENV_DATABASE_OWNER_URL, "postgres://o:p@h/db"),
            (crate::config::ENV_CONSOLE_URL, "https://ls.example.com"),
            (crate::config::ENV_RATE_LIMIT_PER_IP, "1"),
        ];
        let lookup = |k: &str| {
            env.iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| (*v).to_owned())
        };
        let config = crate::config::Config::from_lookup(lookup).ok().unwrap();
        let app = app(Some(HttpGuard::from_config(&config))).await;
        let first = app
            .clone()
            .oneshot(get_from("/v1/thing", "203.0.113.1:1", None))
            .await
            .unwrap();
        assert_eq!(
            first.headers()[header::STRICT_TRANSPORT_SECURITY],
            "max-age=31536000"
        );
        let second = app
            .oneshot(get_from("/v1/thing", "203.0.113.1:2", None))
            .await
            .unwrap();
        assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
    }
}
