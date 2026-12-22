//! The one way the gateway builds HTTP clients: rustls with the aws-lc-rs provider (post-quantum key exchange) and the OS trust
//! store (same stack as `ls-envelope`), no redirects, no proxy from the environment.

use std::net::SocketAddr;
use std::time::Duration;

/// The client could not be built (TLS setup). Carries nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientBuildError;

impl std::fmt::Display for ClientBuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("could not build the HTTP client")
    }
}

impl std::error::Error for ClientBuildError {}

/// A client that never follows redirects and ignores `HTTP(S)_PROXY`.
///
/// `pin`, when set, is `(host, addrs)`: the client connects only to those already-validated
/// addresses for `host` and never resolves it again (design decision 5, no DNS rebinding).
pub fn build(
    connect_timeout: Duration,
    timeout: Duration,
    pin: Option<(&str, &[SocketAddr])>,
) -> Result<reqwest::Client, ClientBuildError> {
    build_with_idle(connect_timeout, timeout, None, pin)
}

/// How long an unused connection to our own API is kept. Short enough that the API's side, or a load balancer between,
/// has not closed it first.
const API_IDLE: Duration = Duration::from_secs(15);

/// As [`build`], for the one client that calls our own API on every relay: it keeps its connections between calls, so
/// only the first one pays for the TCP and TLS handshakes. Never for a caller's target: those connections are pinned
/// to addresses checked for one call.
pub fn build_for_api(
    connect_timeout: Duration,
    timeout: Duration,
) -> Result<reqwest::Client, ClientBuildError> {
    ls_http::builder()
        .map_err(|_| ClientBuildError)?
        .connect_timeout(connect_timeout)
        .timeout(timeout)
        .pool_idle_timeout(API_IDLE)
        .build()
        .map_err(|_| ClientBuildError)
}

/// As [`build`], plus an idle (per-read) timeout for streamed bodies (Git, D1): `timeout` caps
/// the whole exchange, `idle` caps the wait for the next chunk.
pub fn build_with_idle(
    connect_timeout: Duration,
    timeout: Duration,
    idle: Option<Duration>,
    pin: Option<(&str, &[SocketAddr])>,
) -> Result<reqwest::Client, ClientBuildError> {
    let mut b = ls_http::builder()
        .map_err(|_| ClientBuildError)?
        .connect_timeout(connect_timeout)
        .timeout(timeout)
        .pool_max_idle_per_host(0);
    if let Some(idle) = idle {
        b = b.read_timeout(idle);
    }
    if let Some((host, addrs)) = pin {
        b = b.resolve_to_addrs(host, addrs);
    }
    b.build().map_err(|_| ClientBuildError)
}

/// A client for calls to hosts not known in advance (sync providers): every name is resolved
/// through `resolver`, which checks each address at connect time (no DNS rebinding gap).
/// Connections are pooled across the calls of one client.
pub fn build_with_resolver<R: reqwest::dns::Resolve + 'static>(
    connect_timeout: Duration,
    timeout: Duration,
    resolver: R,
) -> Result<reqwest::Client, ClientBuildError> {
    ls_http::builder()
        .map_err(|_| ClientBuildError)?
        .connect_timeout(connect_timeout)
        .timeout(timeout)
        .dns_resolver(resolver)
        .build()
        .map_err(|_| ClientBuildError)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A server that answers every request on a connection and counts the connections it accepts.
    async fn counting() -> (String, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let count = Arc::new(AtomicUsize::new(0));
        let seen = count.clone();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                seen.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while s.read(&mut buf).await.is_ok_and(|n| n > 0) {
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
                            .await;
                    }
                });
            }
        });
        (url, count)
    }

    async fn call_thrice(client: &reqwest::Client, url: &str) {
        for _ in 0..3 {
            let body = client.get(url).send().await.unwrap().text().await.unwrap();
            assert_eq!(body, "ok");
        }
    }

    #[tokio::test]
    async fn calls_to_our_api_share_a_connection_and_calls_to_a_target_do_not() {
        let (t, c) = (Duration::from_secs(5), Duration::from_secs(2));
        let (url, connections) = counting().await;
        call_thrice(&build_for_api(c, t).unwrap(), &url).await;
        assert_eq!(connections.load(Ordering::SeqCst), 1);

        let (url, connections) = counting().await;
        call_thrice(&build(c, t, None).unwrap(), &url).await;
        assert_eq!(connections.load(Ordering::SeqCst), 3);
    }
}
