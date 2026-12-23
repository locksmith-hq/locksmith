//! Per-caller rate limits for the HTTP services, and the HSTS header they send.
//!
//! Three GCRA limiters from [`governor`] (a token bucket refilled evenly over the minute), each turned off by a limit
//! of `0`:
//! - per client address: requests without an `Authorization` value, and requests whose credential was refused
//!   (`401`, counted after the answer and then answered `429`), so a made-up token cannot skip it;
//! - per credential (the `Authorization` value, kept only as a keyed 64-bit hash, never the token): every request
//!   that carries one;
//! - per client address on the sign-in routes (exact paths), stricter.
//!
//! The client address is the socket peer, unless the peer is loopback or private: then a proxy in front passed the
//! request on, and the right-most `X-Forwarded-For` entry (the one that proxy appended) names the caller. An address
//! that is still loopback or private (no proxy header, a local test, a health probe) is not limited by address, so a
//! proxy that sends no `X-Forwarded-For` never makes every user share one bucket. IPv6 addresses count per `/64`.
//!
//! shortcut: in memory per process, so each replica keeps its own counts; move to the `LOCKSMITH_REDIS_*` store when
//! a service runs more than one replica or on Lambda.

use std::hash::Hash;
use std::hash::{BuildHasher, RandomState};
use std::net::{IpAddr, Ipv6Addr};
use std::num::NonZeroU32;

use axum::extract::Request;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::Response;
use governor::clock::{Clock, DefaultClock};
use governor::{DefaultKeyedRateLimiter, Quota};

/// Keys kept before the limiters drop the ones that are full again.
const PRUNE_ABOVE: usize = 100_000;

/// Requests allowed per minute in each bucket. `0` turns that limit off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimits {
    pub per_ip: u32,
    pub per_token: u32,
    pub sign_in: u32,
}

impl RateLimits {
    /// Generous for people and agents: 20 requests a second without a credential from one address, or with one credential, and one sign-in
    /// request a second per address, each with a burst of a minute's worth.
    pub const DEFAULT: Self = Self {
        per_ip: 1200,
        per_token: 1200,
        sign_in: 60,
    };
    pub const OFF: Self = Self {
        per_ip: 0,
        per_token: 0,
        sign_in: 0,
    };

    /// Read the three limits from the variables `[per_ip, per_token, sign_in]`, each defaulting to [`Self::DEFAULT`].
    /// The error is the name of the variable that is not a whole number.
    pub fn from_lookup(
        get: impl Fn(&str) -> Option<String>,
        [per_ip, per_token, sign_in]: [&'static str; 3],
    ) -> Result<Self, &'static str> {
        let read = |var: &'static str, default: u32| match get(var).as_deref().map(str::trim) {
            None | Some("") => Ok(default),
            Some(v) => v.parse().map_err(|_| var),
        };
        Ok(Self {
            per_ip: read(per_ip, Self::DEFAULT.per_ip)?,
            per_token: read(per_token, Self::DEFAULT.per_token)?,
            sign_in: read(sign_in, Self::DEFAULT.sign_in)?,
        })
    }
}

type Keyed<K> = Option<DefaultKeyedRateLimiter<K>>;

fn keyed<K: Hash + Eq + Clone>(per_minute: u32) -> Keyed<K> {
    NonZeroU32::new(per_minute).map(|n| DefaultKeyedRateLimiter::keyed(Quota::per_minute(n)))
}

/// `Err` with the whole seconds until `key` may try again, at least one.
fn check<K: Hash + Eq + Clone>(limiter: &Keyed<K>, key: K) -> Result<(), u64> {
    let Some(l) = limiter else { return Ok(()) };
    if l.len() > PRUNE_ABOVE {
        l.retain_recent();
    }
    l.check_key(&key)
        .map_err(|until| {
            let wait = until.wait_time_from(DefaultClock::default().now());
            wait.as_secs() + u64::from(wait.subsec_nanos() > 0)
        })
        .map_err(|s| s.max(1))
}

/// The limiters of one service.
pub struct RateLimiter {
    per_ip: Keyed<IpAddr>,
    per_token: Keyed<u64>,
    sign_in: Keyed<IpAddr>,
    /// The paths counted by the sign-in limiter, exactly.
    sign_in_paths: &'static [&'static str],
    hasher: RandomState,
}

impl RateLimiter {
    pub fn new(limits: RateLimits, sign_in_paths: &'static [&'static str]) -> Self {
        Self {
            per_ip: keyed(limits.per_ip),
            per_token: keyed(limits.per_token),
            sign_in: keyed(limits.sign_in),
            sign_in_paths,
            hasher: RandomState::new(),
        }
    }

    /// Run `req` unless its caller is over a limit; then `Err` with the seconds to wait (for `Retry-After`). `ip` is
    /// the caller's address ([`client_ip`]).
    pub async fn run(&self, ip: Option<IpAddr>, req: Request, next: Next) -> Result<Response, u64> {
        let path = req.uri().path();
        if path == "/healthz" || path == "/readyz" {
            return Ok(next.run(req).await);
        }
        let ip = ip.filter(|a| !is_local(*a)).map(per_network);
        let token = req
            .headers()
            .get(header::AUTHORIZATION)
            .map(|v| self.hasher.hash_one(v.as_bytes()));
        if let Some(ip) = ip {
            if self.sign_in_paths.contains(&path) {
                check(&self.sign_in, ip)?;
            }
            if token.is_none() {
                check(&self.per_ip, ip)?;
            }
        }
        if let Some(t) = token {
            check(&self.per_token, t)?;
        }
        let res = next.run(req).await;
        // A refused credential counts against its address, so a made-up token cannot skip the address limit.
        if let Some(ip) = ip
            && token.is_some()
            && res.status() == StatusCode::UNAUTHORIZED
        {
            check(&self.per_ip, ip)?;
        }
        Ok(res)
    }
}

/// Whether `ip` is a proxy of ours (loopback, private, link-local, unique-local, or one mapped into IPv6), not a
/// caller on the internet.
pub fn is_local(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(a) => {
            a.is_loopback()
                || a.is_private()
                || a.is_link_local()
                || a.is_unspecified()
                || is_shared(ip)
        }
        IpAddr::V6(a) => {
            a.is_loopback()
                || a.is_unique_local()
                || a.is_unicast_link_local()
                || a.is_unspecified()
        }
    }
}

/// Whether `ip` is in 100.64.0.0/10 (RFC 6598): carrier-grade NAT, also used by cluster networks and overlay VPNs, so
/// it may be a proxy of ours or a caller.
pub fn is_shared(ip: IpAddr) -> bool {
    matches!(ip.to_canonical(), IpAddr::V4(a) if a.octets()[0] == 100 && a.octets()[1] & 0xc0 == 64)
}

/// The right-most `X-Forwarded-For` address, across every such header.
fn last_forwarded(headers: &HeaderMap) -> Option<IpAddr> {
    headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|s| s.trim().parse::<IpAddr>().ok())
        .next_back()
}

/// An address from a header value: `ip`, `ip:port` or `[v6]:port`.
fn address(raw: &str) -> Option<IpAddr> {
    let v = raw.trim();
    v.parse::<std::net::SocketAddr>()
        .map(|s| s.ip())
        .or_else(|_| v.trim_start_matches('[').trim_end_matches(']').parse())
        .ok()
        .map(|ip: IpAddr| ip.to_canonical())
}

/// [`client_ip`] where the proxy in front names the caller in a header of its own, `trusted`: one it sets itself on
/// every request, over anything the caller sent (`true-client-ip` set by a CloudFront function). Then only that header
/// counts behind a local proxy, never `X-Forwarded-For`, and a request without it has no known address. Without
/// `trusted` this is [`client_ip`].
pub fn client_ip_from(
    peer: Option<IpAddr>,
    headers: &HeaderMap,
    trusted: Option<&HeaderName>,
) -> Option<IpAddr> {
    let Some(name) = trusted else {
        return client_ip(peer, headers);
    };
    match peer {
        Some(p) if !is_local(p) => Some(p),
        _ => address(headers.get_all(name).iter().next_back()?.to_str().ok()?),
    }
}

/// The caller's address: the peer, or behind a local proxy the right-most `X-Forwarded-For` entry (see the module
/// docs). Other headers that name a client are not trusted.
pub fn client_ip(peer: Option<IpAddr>, headers: &HeaderMap) -> Option<IpAddr> {
    match peer {
        Some(p) if !is_local(p) => Some(p),
        Some(p) => last_forwarded(headers).or(Some(p)),
        // No socket address (a test router, or a runtime that gives none): the proxy's header.
        None => last_forwarded(headers),
    }
}

/// IPv4 as is; IPv6 by its `/64`, the block one subscriber usually holds.
fn per_network(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(a) => IpAddr::V6(Ipv6Addr::from(u128::from(a) & !u128::from(u64::MAX))),
        v4 => v4,
    }
}

/// The `Strict-Transport-Security` value for a service whose public address is `public_url`, when `on` and that
/// address is https: one year, the usual `max-age`. No `includeSubDomains` (it would reach every other host under the
/// install's domain, which this server cannot vouch for) and no `preload`.
pub fn hsts(public_url: Option<&str>, on: bool) -> Option<HeaderValue> {
    let https = public_url.is_some_and(|u| {
        u.trim()
            .get(..8)
            .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
    });
    (on && https).then(|| HeaderValue::from_static("max-age=31536000"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::body::Body;
    use axum::routing::get;
    use std::sync::Arc;
    use tower::ServiceExt as _;

    const SIGN_IN: &[&str] = &["/v1/auth/login"];

    fn app(limits: RateLimits) -> Router {
        let limiter = Arc::new(RateLimiter::new(limits, SIGN_IN));
        Router::new()
            .route("/v1/thing", get(|| async { "ok" }))
            .route("/v1/auth/login", get(|| async { "ok" }))
            .route("/v1/auth/me", get(|| async { "ok" }))
            .route("/v1/refused", get(|| async { StatusCode::UNAUTHORIZED }))
            .route("/healthz", get(|| async { "ok" }))
            .layer(axum::middleware::from_fn(
                move |req: Request, next: Next| {
                    let limiter = limiter.clone();
                    async move {
                        let peer = req
                            .headers()
                            .get("x-test-peer")
                            .and_then(|v| v.to_str().ok()?.parse().ok());
                        let ip = client_ip(peer, req.headers());
                        match limiter.run(ip, req, next).await {
                            Ok(r) => r,
                            Err(secs) => Response::builder()
                                .status(StatusCode::TOO_MANY_REQUESTS)
                                .header(header::RETRY_AFTER, secs)
                                .body(Body::empty())
                                .unwrap(),
                        }
                    }
                },
            ))
    }

    async fn status(app: &Router, path: &str, headers: &[(&str, &str)]) -> StatusCode {
        let mut req = Request::get(path);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let res = app
            .clone()
            .oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap();
        if res.status() == StatusCode::TOO_MANY_REQUESTS {
            let wait: u64 = res.headers()[header::RETRY_AFTER]
                .to_str()
                .unwrap()
                .parse()
                .unwrap();
            assert!((1..=60).contains(&wait));
        }
        res.status()
    }

    const PUBLIC: (&str, &str) = ("x-test-peer", "203.0.113.7");
    const LIMITS: RateLimits = RateLimits {
        per_ip: 3,
        per_token: 2,
        sign_in: 1,
    };

    #[tokio::test]
    async fn an_address_is_limited() {
        let app = app(LIMITS);
        for _ in 0..3 {
            assert_eq!(status(&app, "/v1/thing", &[PUBLIC]).await, StatusCode::OK);
        }
        assert_eq!(
            status(&app, "/v1/thing", &[PUBLIC]).await,
            StatusCode::TOO_MANY_REQUESTS
        );
        // Another address has its own bucket; probes are never limited.
        assert_eq!(
            status(&app, "/v1/thing", &[("x-test-peer", "198.51.100.1")]).await,
            StatusCode::OK
        );
        assert_eq!(status(&app, "/healthz", &[PUBLIC]).await, StatusCode::OK);
    }

    #[tokio::test]
    async fn a_forwarded_address_counts_only_behind_a_local_proxy() {
        let app = app(LIMITS);
        // A public peer cannot pick a new bucket by rotating X-Forwarded-For.
        for i in 0..4 {
            let xff = format!("192.0.2.{i}");
            let want = if i < 3 {
                StatusCode::OK
            } else {
                StatusCode::TOO_MANY_REQUESTS
            };
            assert_eq!(
                status(&app, "/v1/thing", &[PUBLIC, ("x-forwarded-for", &xff)]).await,
                want
            );
        }
        // Behind a local proxy the right-most entry is the caller; other client headers are ignored.
        let proxied = [
            ("x-test-peer", "10.0.0.2"),
            ("x-forwarded-for", "1.2.3.4, 198.51.100.9"),
            ("cloudfront-viewer-address", "192.0.2.200:443"),
        ];
        for _ in 0..3 {
            assert_eq!(status(&app, "/v1/thing", &proxied).await, StatusCode::OK);
        }
        assert_eq!(
            status(&app, "/v1/thing", &proxied).await,
            StatusCode::TOO_MANY_REQUESTS
        );
        // A local caller with no forwarded address is not limited by address.
        for _ in 0..10 {
            assert_eq!(
                status(&app, "/v1/thing", &[("x-test-peer", "127.0.0.1")]).await,
                StatusCode::OK
            );
        }
        assert_eq!(status(&app, "/v1/thing", &[]).await, StatusCode::OK);
    }

    #[test]
    fn a_trusted_header_replaces_the_forwarded_one() {
        let name = HeaderName::from_static("true-client-ip");
        let of = |peer: &str, pairs: &[(&'static str, &'static str)]| {
            let mut h = HeaderMap::new();
            for (k, v) in pairs {
                h.append(*k, HeaderValue::from_static(v));
            }
            client_ip_from(Some(peer.parse().unwrap()), &h, Some(&name)).map(|a| a.to_string())
        };
        let both = [
            ("true-client-ip", "198.51.100.9"),
            ("x-forwarded-for", "203.0.113.7"),
        ];
        assert_eq!(of("127.0.0.1", &both).as_deref(), Some("198.51.100.9"));
        // Not set by the proxy: no address, rather than one the caller could have written.
        assert_eq!(of("127.0.0.1", &both[1..]), None);
        // Reached directly: the socket decides, whatever the headers say.
        assert_eq!(of("192.0.2.4", &both).as_deref(), Some("192.0.2.4"));
        let ported = [("true-client-ip", "[2001:db8::1]:443")];
        assert_eq!(of("10.0.0.5", &ported).as_deref(), Some("2001:db8::1"));
        let ported = [("true-client-ip", "198.51.100.9:51234")];
        assert_eq!(of("10.0.0.5", &ported).as_deref(), Some("198.51.100.9"));
    }

    #[tokio::test]
    async fn each_credential_has_its_own_bucket() {
        let app = app(LIMITS);
        let a = [("authorization", "Bearer a")];
        let b = [("authorization", "Bearer b")];
        for _ in 0..2 {
            assert_eq!(status(&app, "/v1/thing", &a).await, StatusCode::OK);
            assert_eq!(status(&app, "/v1/thing", &b).await, StatusCode::OK);
        }
        assert_eq!(
            status(&app, "/v1/thing", &a).await,
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(
            status(&app, "/v1/thing", &[("authorization", "Bearer c")]).await,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn a_credential_skips_the_address_limit_unless_it_is_refused() {
        let app = app(RateLimits {
            per_ip: 3,
            per_token: 100,
            sign_in: 0,
        });
        // Signed-in callers behind one address do not share its bucket.
        for _ in 0..10 {
            let st = status(
                &app,
                "/v1/thing",
                &[PUBLIC, ("authorization", "Bearer real")],
            )
            .await;
            assert_eq!(st, StatusCode::OK);
        }
        // Made-up tokens are refused, and each refusal counts against the address.
        for i in 0..4 {
            let bogus = format!("Bearer bogus-{i}");
            let want = if i < 3 {
                StatusCode::UNAUTHORIZED
            } else {
                StatusCode::TOO_MANY_REQUESTS
            };
            assert_eq!(
                status(&app, "/v1/refused", &[PUBLIC, ("authorization", &bogus)]).await,
                want
            );
        }
        assert_eq!(
            status(&app, "/v1/thing", &[PUBLIC]).await,
            StatusCode::TOO_MANY_REQUESTS
        );
    }

    #[tokio::test]
    async fn sign_in_routes_trip_first_and_zero_turns_limits_off() {
        let app = app(LIMITS);
        assert_eq!(
            status(&app, "/v1/auth/login", &[PUBLIC]).await,
            StatusCode::OK
        );
        assert_eq!(
            status(&app, "/v1/auth/login", &[PUBLIC]).await,
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(status(&app, "/v1/thing", &[PUBLIC]).await, StatusCode::OK);
        // Only the listed paths, exactly: the sign-in bucket is spent, the address bucket is not.
        assert_eq!(status(&app, "/v1/auth/me", &[PUBLIC]).await, StatusCode::OK);

        let off = self::app(RateLimits::OFF);
        for _ in 0..50 {
            assert_eq!(
                status(
                    &off,
                    "/v1/auth/login",
                    &[PUBLIC, ("authorization", "Bearer a")]
                )
                .await,
                StatusCode::OK
            );
        }
    }

    #[test]
    fn limits_read_from_settings() {
        let names = ["IP", "TOKEN", "SIGN_IN"];
        let none = RateLimits::from_lookup(|_| None, names);
        assert_eq!(none, Ok(RateLimits::DEFAULT));
        let set = RateLimits::from_lookup(|k| (k == "TOKEN").then(|| " 0 ".to_owned()), names);
        assert_eq!(set.map(|l| l.per_token), Ok(0));
        let bad = RateLimits::from_lookup(|k| (k == "IP").then(|| "-1".to_owned()), names);
        assert_eq!(bad, Err("IP"));
    }

    #[test]
    fn ipv6_counts_per_64() {
        let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:bbbb::2".parse().unwrap();
        assert_eq!(per_network(a), per_network(b));
        assert!(is_local("::ffff:10.0.0.1".parse().unwrap()));
        assert!(is_local("100.64.0.1".parse().unwrap()));
        assert!(is_local("100.127.255.254".parse().unwrap()));
        assert!(!is_local("100.128.0.1".parse().unwrap()));
        assert!(!is_local("100.63.255.255".parse().unwrap()));
    }

    #[test]
    fn hsts_only_for_https() {
        assert_eq!(
            hsts(Some("https://ls.example.com"), true).unwrap(),
            "max-age=31536000"
        );
        assert!(hsts(Some("HTTPS://ls.example.com"), true).is_some());
        assert!(hsts(Some("http://localhost:8080"), true).is_none());
        assert!(hsts(Some("https://ls.example.com"), false).is_none());
        assert!(hsts(None, true).is_none());
    }
}
