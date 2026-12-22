//! Who is calling, as far as the gateway can tell: the caller's address and `User-Agent`, for the
//! console's Agents and Sessions pages (shown to workspace admins only).
//!
//! [`capture`] runs first on every HTTP request. It reads the address and the `User-Agent` once,
//! puts them in the request's extensions (the MCP endpoint reads them from there on `initialize`)
//! and makes them [`current`] for the request's task, so a session noted anywhere on the request
//! path ([`crate::agent_access::SessionReporter::touch`]) carries them with no extra argument.
//!
//! The address is the socket peer, unless the peer is a loopback or private address: then a proxy
//! in front of the gateway (the Lambda Web Adapter behind a function URL, a load balancer) passed
//! the request on, and the right-most `X-Forwarded-For` entry, the one that proxy appended, is the
//! caller. A gateway reached directly on a private network therefore trusts that header; the value
//! is informational and never used to authorize anything.
//!
//! Nothing here carries a token or a request body.

use std::net::{IpAddr, SocketAddr};

use axum::extract::{ConnectInfo, Request};
use axum::http::{HeaderMap, header};
use axum::middleware::Next;
use axum::response::Response;

/// Longest `User-Agent` kept, in characters: a heartbeat of 100 sessions stays well under the
/// control plane's 64 KiB body limit.
pub const USER_AGENT_MAX: usize = 256;

/// The caller of one request.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct ClientMeta {
    pub ip: Option<IpAddr>,
    pub user_agent: Option<String>,
}

tokio::task_local! {
    static CURRENT: ClientMeta;
}

/// The caller of the request this task serves, when [`capture`] (or [`scope`]) set one.
pub fn current() -> Option<ClientMeta> {
    CURRENT.try_with(Clone::clone).ok()
}

/// Run `f` with `meta` as the [`current`] caller: for a listener that is not HTTP (Postgres).
pub async fn scope<F: std::future::Future>(meta: ClientMeta, f: F) -> F::Output {
    CURRENT.scope(meta, f).await
}

/// The caller's address: see the module docs. Shared with the rate limits.
pub use ls_service::rate_limit::client_ip;

/// The `User-Agent`, printable characters only, capped at [`USER_AGENT_MAX`].
pub fn user_agent(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::USER_AGENT)?.to_str().ok()?;
    let ua: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .take(USER_AGENT_MAX)
        .collect();
    let ua = ua.trim();
    (!ua.is_empty()).then(|| ua.to_owned())
}

/// Middleware: note the caller of every request (see the module docs).
pub async fn capture(mut req: Request, next: Next) -> Response {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip());
    let meta = ClientMeta {
        ip: client_ip(peer, req.headers()),
        user_agent: user_agent(req.headers()),
    };
    req.extensions_mut().insert(meta.clone());
    CURRENT.scope(meta, next.run(req)).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn xff(v: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", HeaderValue::from_str(v).unwrap());
        h
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn a_public_peer_is_the_caller_whatever_it_forwards() {
        let h = xff("198.51.100.9");
        assert_eq!(
            client_ip(Some(ip("203.0.113.7")), &h),
            Some(ip("203.0.113.7"))
        );
    }

    #[test]
    fn behind_a_local_proxy_the_last_forwarded_entry_is_the_caller() {
        // A client-supplied entry comes first; the proxy appends the real one.
        let h = xff("1.2.3.4, 203.0.113.7");
        assert_eq!(
            client_ip(Some(ip("127.0.0.1")), &h),
            Some(ip("203.0.113.7"))
        );
        assert_eq!(client_ip(Some(ip("10.0.3.4")), &h), Some(ip("203.0.113.7")));
        assert_eq!(client_ip(Some(ip("::1")), &h), Some(ip("203.0.113.7")));
        assert_eq!(client_ip(None, &h), Some(ip("203.0.113.7")));
        // Nothing forwarded: the proxy itself.
        assert_eq!(
            client_ip(Some(ip("127.0.0.1")), &HeaderMap::new()),
            Some(ip("127.0.0.1"))
        );
        assert_eq!(client_ip(None, &xff("not an address")), None);
    }

    #[test]
    fn the_user_agent_is_printable_and_capped() {
        let mut h = HeaderMap::new();
        h.insert(
            header::USER_AGENT,
            HeaderValue::from_static("claude-code/2.1.3 (cli)"),
        );
        assert_eq!(user_agent(&h).as_deref(), Some("claude-code/2.1.3 (cli)"));
        h.insert(
            header::USER_AGENT,
            HeaderValue::from_str(&"a".repeat(400)).unwrap(),
        );
        assert_eq!(user_agent(&h).unwrap().len(), USER_AGENT_MAX);
        h.insert(header::USER_AGENT, HeaderValue::from_static("  "));
        assert_eq!(user_agent(&h), None);
    }

    #[tokio::test]
    async fn the_current_caller_is_scoped_to_the_task() {
        assert_eq!(current(), None);
        let meta = ClientMeta {
            ip: Some(ip("203.0.113.7")),
            user_agent: Some("x".into()),
        };
        let seen = scope(meta.clone(), async { current() }).await;
        assert_eq!(seen, Some(meta));
    }
}
