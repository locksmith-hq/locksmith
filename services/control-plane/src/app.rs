//! Router construction: health endpoints and the tower-http layer stack.

use std::time::Duration;

use axum::extract::{MatchedPath, Request, State};
use axum::http::{HeaderName, HeaderValue, Method, StatusCode};
use axum::response::Response;
use axum::routing::get;
use axum::{Json, Router};
use ls_service::telemetry::Refusal;
use tower::ServiceBuilder;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer};
use tower_http::trace::TraceLayer;
use utoipa::OpenApi;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::mcp_endpoint;
use crate::problem::ApiError;

mod agent_oauth;
mod openapi;
mod state;

pub use agent_oauth::AgentOAuth;
pub use openapi::openapi;
use openapi::{ApiDoc, public_ids_in_spec};
pub use state::AppState;

pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// What a request gets after the longest wait for the database, so one that woke it is still answered.
const AFTER_WAKING: Duration = Duration::from_secs(5);
/// A person running a sync waits for the gateway, which answers within 50 s (its `RUN_LIMIT`); the control plane's
/// own call to it gives up at 60 s ([`crate::sync_run`]).
pub const SYNC_RUN_TIMEOUT: Duration = Duration::from_secs(70);

/// How long a request may take: [`SYNC_RUN_TIMEOUT`] for `POST /v1/syncs/{id}/run`, else [`REQUEST_TIMEOUT`],
/// or longer when `db_wait`, the wait for a database that may be paused, needs it.
fn request_timeout(method: &Method, path: &str, db_wait: Duration) -> Duration {
    let mut parts = path.trim_end_matches('/').split('/');
    let sync_run = method == Method::POST
        && matches!(
            (parts.next(), parts.next(), parts.next(), parts.next(), parts.next(), parts.next()),
            (Some(""), Some("v1"), Some("syncs"), Some(id), Some("run"), None) if !id.is_empty()
        );
    if sync_run {
        SYNC_RUN_TIMEOUT
    } else {
        REQUEST_TIMEOUT.max(db_wait + AFTER_WAKING)
    }
}

/// `408` when the handler takes longer than [`request_timeout`] allows.
async fn timeout(
    State(db_wait): State<Duration>,
    req: Request,
    next: axum::middleware::Next,
) -> Response {
    let limit = request_timeout(req.method(), req.uri().path(), db_wait);
    match tokio::time::timeout(limit, next.run(req)).await {
        Ok(res) => res,
        Err(_) => {
            let mut res = Response::new(axum::body::Body::empty());
            *res.status_mut() = StatusCode::REQUEST_TIMEOUT;
            Refusal {
                error_type: "timeout",
                message: Some("the handler took longer than the request may"),
                at: None,
            }
            .note(&mut res);
            res
        }
    }
}
/// The largest request body. 100 KB, as the NestJS API had: a workspace icon is up to 64 KB of
/// image as a base64 data URL (90,000 characters), which a 64 KB limit would refuse.
pub const BODY_LIMIT_BYTES: usize = 100 * 1024;
pub const REQUEST_ID_HEADER: &str = "x-request-id";

/// The OpenAPI document and routes, declared once. Needs no state or database.
fn api_router() -> OpenApiRouter<AppState> {
    OpenApiRouter::with_openapi(ApiDoc::openapi())
        .routes(routes!(healthz))
        .routes(routes!(readyz))
        .merge(crate::api::router())
}

/// Routes without layers or state applied: the `/v1` API, health, and `/openapi.json`.
pub fn routes() -> Router<AppState> {
    let (router, api) = api_router().split_for_parts();
    let api = public_ids_in_spec(&api);
    let needs = crate::authz::routes::Table::of(&api);
    router
        .route("/openapi.json", get(move || async move { Json(api) }))
        // On the routes only: an unknown path stays a `404`.
        .route_layer(axum::middleware::from_fn(move |request, next| {
            crate::authz::routes::gate(needs.clone(), request, next)
        }))
        .fallback(fallback)
}

/// CORS for the desktop app's webview (Tauri origins) and the web console's configured origins
/// (`LOCKSMITH_WEB_ORIGINS`). Both call this API cross-origin with a bearer token or the dev
/// header, so the preflight must succeed; no other origin is allowed. No credentials mode: the
/// API reads no cookie.
fn cors(web: &[HeaderValue]) -> CorsLayer {
    let origins = [
        "tauri://localhost",
        "http://tauri.localhost",
        "https://tauri.localhost",
    ]
    .map(HeaderValue::from_static)
    .into_iter()
    .chain(web.iter().cloned());
    CorsLayer::new()
        .allow_origin(AllowOrigin::list(origins))
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([
            HeaderName::from_static("content-type"),
            HeaderName::from_static("authorization"),
            HeaderName::from_static("x-locksmith-dev-org"),
            HeaderName::from_static("x-locksmith-org"),
            // W3C trace context from the console, so a browser trace continues here
            // (`telemetry::continue_trace` keeps only the trace id and `ls.session_id`).
            HeaderName::from_static("traceparent"),
            HeaderName::from_static("tracestate"),
            HeaderName::from_static("baggage"),
            HeaderName::from_static("sentry-trace"),
        ])
}

/// Apply the standard layer stack and state to a router.
pub fn with_layers(router: Router<AppState>, state: AppState) -> Router {
    let id_header = HeaderName::from_static(REQUEST_ID_HEADER);
    let router = router.merge(mcp_endpoint::router(&state));
    let cors = cors(&state.web_origins);
    let edge = state.clone();
    // Under the time limit below, on the routes only.
    let router = router.route_layer(axum::middleware::from_fn_with_state(
        edge.clone(),
        crate::authz::refusals::record,
    ));
    let router = router.route_layer(axum::middleware::from_fn(crate::api_keys::remember));
    let inner = router.with_state(state).layer(
        ServiceBuilder::new()
            .layer(SetRequestIdLayer::new(id_header.clone(), MakeRequestUuid))
            .layer(
                TraceLayer::new_for_http()
                    .make_span_with(request_span)
                    .on_response(record_response)
                    // The closing line already carries a failure, at its own level.
                    .on_failure(()),
            )
            .layer(PropagateRequestIdLayer::new(id_header))
            .layer(axum::middleware::from_fn_with_state(
                edge.db().wait(),
                timeout,
            ))
            .layer(axum::middleware::from_fn_with_state(
                edge.clone(),
                crate::http_guard::guard,
            ))
            .layer(RequestBodyLimitLayer::new(BODY_LIMIT_BYTES))
            .layer(cors),
    );
    // Public ids are swapped before the inner router matches a route, so its path parameters are the uuids.
    let outer = Router::new()
        .fallback_service(inner)
        .layer(axum::middleware::from_fn_with_state(
            edge.clone(),
            crate::public_id_layer::translate,
        ))
        // A console session cookie becomes the request's bearer token before anything reads it.
        .layer(axum::middleware::from_fn_with_state(
            edge.clone(),
            crate::console_sessions::web::attach,
        ));
    #[cfg(feature = "test-uuid-responses")]
    let outer = outer.layer(axum::middleware::from_fn_with_state(
        edge,
        crate::public_id_layer::back_to_uuids,
    ));
    #[cfg(not(feature = "test-uuid-responses"))]
    drop(edge);
    // Outermost: on Lambda, push the request's metrics before the function is frozen (no-op elsewhere).
    outer.layer(axum::middleware::from_fn(
        ls_service::telemetry::flush_metrics_after,
    ))
}

/// The full application.
pub fn build(state: AppState) -> Router {
    with_layers(routes(), state)
}

async fn fallback() -> ApiError {
    ApiError::not_found()
}

/// Liveness: `200` whenever the process serves requests.
#[utoipa::path(get, path = "/healthz", operation_id = "get_healthz", tag = "health", summary = "Liveness probe",
    responses((status = 200, description = "The process is up")))]
async fn healthz() -> (axum::Extension<Probe>, StatusCode) {
    (axum::Extension(Probe), StatusCode::OK)
}

/// Readiness: `200` once migrations are applied and Postgres answers.
#[utoipa::path(get, path = "/readyz", operation_id = "get_readyz", tag = "health", summary = "Readiness probe",
    responses((status = 200, description = "Ready"), (status = 503, description = "Not ready")))]
async fn readyz(State(state): State<AppState>) -> (axum::Extension<Probe>, StatusCode) {
    let status = if state.readiness.is_ready() {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (axum::Extension(Probe), status)
}

/// Marks a health probe's response: its "request finished" line is logged at debug, since a
/// container runtime asks every few seconds.
#[derive(Clone, Copy)]
struct Probe;

/// Server span named by route template (`GET /v1/projects/{id}`), never by the raw path.
/// Records only method, route and the request id; the status and who asked are filled in later. No headers or bodies,
/// apart from a UUID `x-request-id` and the W3C `traceparent` and `baggage` it continues (a valid `ls.session_id`
/// becomes `session_id`).
fn request_span(req: &Request) -> tracing::Span {
    let method = req.method().as_str();
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map_or("unmatched", MatchedPath::as_str);
    let span = tracing::info_span!(
        "http.request",
        otel.name = %format_args!("{method} {route}"),
        otel.kind = "server",
        http.request.method = method,
        http.route = route,
        http.response.status_code = tracing::field::Empty,
        request_id = ls_service::telemetry::requests::request_id(req.headers()),
        org_id = tracing::field::Empty,
        user_id = tracing::field::Empty,
        session_id = tracing::field::Empty,
    );
    ls_service::telemetry::continue_trace(&span, req.headers());
    span
}

fn record_response<B>(res: &Response<B>, latency: Duration, span: &tracing::Span) {
    let probe = res.extensions().get::<Probe>().is_some();
    ls_service::telemetry::request_finished(span, res, latency, probe);
}

/// Whether `url`'s host is `localhost` or a loopback address.
pub fn is_loopback_url(url: &str) -> bool {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = if let Some(v6) = host.strip_prefix('[') {
        v6.split(']').next().unwrap_or("")
    } else {
        host.split(':').next().unwrap_or("")
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    host == "localhost"
        || host.ends_with(".localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified())
}

#[cfg(test)]
mod loopback_tests {
    #[test]
    fn localhost_addresses_are_loopback() {
        for u in [
            "http://localhost:8080",
            "http://LOCALHOST/",
            "http://127.0.0.1:8080/x",
            "http://[::1]:8080",
            "http://0.0.0.0:8080",
            "http://app.localhost",
        ] {
            assert!(super::is_loopback_url(u), "{u}");
        }
        for u in [
            "https://locksmith.corp.internal",
            "http://10.0.0.5:8080",
            "https://vault.acme.test/",
        ] {
            assert!(!super::is_loopback_url(u), "{u}");
        }
    }
}

#[cfg(test)]
mod timeout_tests {
    use super::*;
    use crate::db::PoolSettings;

    #[test]
    fn only_running_a_sync_waits_longer() {
        let usual = PoolSettings::default().acquire_timeout;
        let limit = |method: Method, path: &str| request_timeout(&method, path, usual);
        let id = "/v1/syncs/0190a0b0-0000-7000-8000-000000000000/run";
        assert_eq!(limit(Method::POST, id), SYNC_RUN_TIMEOUT);
        assert_eq!(limit(Method::GET, id), REQUEST_TIMEOUT);
        assert_eq!(limit(Method::POST, "/v1/syncs/x/run/more"), REQUEST_TIMEOUT);
        assert_eq!(limit(Method::POST, "/v1/syncs//run"), REQUEST_TIMEOUT);
        assert_eq!(limit(Method::POST, "/v1/syncs"), REQUEST_TIMEOUT);
    }

    #[test]
    fn a_request_outlasts_the_wait_for_a_paused_database() {
        let wait = PoolSettings::on_demand().acquire_timeout;
        let limit = request_timeout(&Method::GET, "/v1/projects", wait);
        assert!(limit > wait);
        // The gateway waits 50 s for this API and a CDN in front of it 60 s.
        assert!(limit < Duration::from_secs(50));
    }
}
