//! Per-caller rate limits on every gateway route ([`ls_service::rate_limit`]), by the caller's address from
//! [`crate::client_meta`] and by its credential. No HSTS here: the gateway's callers are agents, not browsers.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use ls_service::rate_limit::{RateLimiter, RateLimits};

use crate::client_meta::ClientMeta;

/// The OAuth routes the gateway passes on to the control plane: a stricter bucket per address.
const SIGN_IN: &[&str] = &["/v1/oauth/register", "/v1/oauth/token"];

/// Put the limits in front of `router`. Needs [`crate::client_meta::capture`] outside it.
pub fn layer(router: axum::Router, limits: RateLimits) -> axum::Router {
    let limiter = Arc::new(RateLimiter::new(limits, SIGN_IN));
    router.layer(axum::middleware::from_fn_with_state(limiter, guard))
}

async fn guard(State(limiter): State<Arc<RateLimiter>>, req: Request, next: Next) -> Response {
    let ip = req.extensions().get::<ClientMeta>().and_then(|m| m.ip);
    match limiter.run(ip, req, next).await {
        Ok(res) => res,
        Err(wait) => {
            let mut res = (
                StatusCode::TOO_MANY_REQUESTS,
                Json(serde_json::json!({"error": "rate_limited", "retry_after": wait})),
            )
                .into_response();
            res.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(wait));
            res
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::routing::get;
    use tower::ServiceExt as _;

    #[tokio::test]
    async fn over_the_limit_is_429_with_retry_after() {
        let limits = RateLimits {
            per_ip: 0,
            per_token: 1,
            sign_in: 0,
        };
        let app = layer(
            axum::Router::new().route("/v1/grants", get(|| async { "ok" })),
            limits,
        )
        .layer(axum::middleware::from_fn(crate::client_meta::capture));
        let req = || {
            Request::get("/v1/grants")
                .header("authorization", "Bearer agent")
                .body(Body::empty())
                .unwrap()
        };
        assert_eq!(
            app.clone().oneshot(req()).await.unwrap().status(),
            StatusCode::OK
        );
        let res = app.oneshot(req()).await.unwrap();
        assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(res.headers().contains_key(header::RETRY_AFTER));
    }
}
