//! Per-caller rate limits ([`ls_service::rate_limit`]) and `Strict-Transport-Security` on every API answer. Off in
//! [`AppState::new`](crate::app::AppState::new); the server turns it on from its settings.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderValue, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use ls_service::rate_limit::{RateLimiter, RateLimits, client_ip};

use crate::app::AppState;
use crate::problem::{ApiError, Kind};

/// The routes that sign someone in or check a code: a stricter bucket per address.
const SIGN_IN: &[&str] = &[
    "/v1/auth/",
    "/v1/oauth/",
    "/oauth/token",
    "/v1/password-reset",
    "/v1/invites/",
    "/v1/me/sign-in-code/verify",
];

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
    let ip = client_ip(peer, req.headers());
    let mut res = match g.limiter.run(ip, req, next).await {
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
}
