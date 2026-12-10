//! Egress rules for relayed calls (S3 design decision 5), checked before any key is unwrapped:
//!
//! 1. The target's origin (`scheme://host:port`) must equal the binding's origin exactly.
//! 2. The host is resolved once. Every address must be public: loopback, RFC 1918, link-local,
//!    CGNAT, ULA, unspecified and multicast are refused unless the binding sets
//!    `allow_private_hosts` (the local mock upstream). Cloud metadata addresses are refused
//!    always. The address checks are `ls-proxy`'s network guard (`is_private`, `is_metadata`).
//!    On a self-hosted install the admin's internal hosts ([`InternalHosts`]) may also be
//!    reached; a target that needed them is marked [`EgressTarget::internal`] for the ledger.
//! 3. The upstream client is pinned to exactly those addresses ([`EgressTarget::client`]), so a
//!    second DNS answer (rebinding) cannot move the connection, and it follows no redirects.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use ls_proxy::forward::{is_metadata, is_private};
use url::{Host, Url};

use crate::config::Binding;
use crate::decrypt::BoxFuture;
use crate::http_client;
use crate::internal_hosts::InternalHosts;

/// Why a target was refused. Carries no URL text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressError {
    /// The target's origin is not the binding's origin.
    HostNotAllowed,
    /// The host resolves to an address the gateway does not call.
    AddressNotAllowed,
    /// The host did not resolve.
    Unresolvable,
}

impl std::fmt::Display for EgressError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::HostNotAllowed => "upstream host is not allowed for this secret",
            Self::AddressNotAllowed => {
                "upstream resolves to a private, loopback, link-local or metadata address"
            }
            Self::Unresolvable => "upstream host did not resolve",
        })
    }
}

impl std::error::Error for EgressError {}

/// Name resolution, injectable for tests (a rebinding stub).
pub trait Resolver: Send + Sync {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, io::Result<Vec<SocketAddr>>>;
}

/// The system resolver (`getaddrinfo` through tokio).
pub struct SystemResolver;

impl Resolver for SystemResolver {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, io::Result<Vec<SocketAddr>>> {
        Box::pin(async move { Ok(tokio::net::lookup_host((host, port)).await?.collect()) })
    }
}

/// Rule 1: the URL's origin equals the binding's, with no credentials in the URL.
pub fn check_origin(binding: &Binding, url: &Url) -> Result<(), EgressError> {
    let allowed = Url::parse(&binding.origin).map_err(|_| EgressError::HostNotAllowed)?;
    let ok = matches!(url.scheme(), "http" | "https")
        && url.username().is_empty()
        && url.password().is_none()
        && url.host().is_some()
        && url.origin() == allowed.origin();
    if ok {
        Ok(())
    } else {
        Err(EgressError::HostNotAllowed)
    }
}

/// Whether the relay may connect to `ip`.
pub fn address_allowed(ip: IpAddr, allow_private: bool) -> bool {
    let ip = ip.to_canonical();
    if is_metadata(ip) || ip.is_multicast() || ip.is_unspecified() {
        return false;
    }
    allow_private || !is_private(ip)
}

/// A checked target: the URL plus the validated addresses its host is pinned to.
pub struct EgressTarget {
    url: Url,
    /// `(domain, addrs)` for a name; `None` for an IP literal (no resolution happens).
    pin: Option<(String, Vec<SocketAddr>)>,
    /// An address was allowed only because the install lists it as internal.
    internal: bool,
}

impl EgressTarget {
    pub fn url(&self) -> &Url {
        &self.url
    }

    /// Whether the target is one of the install's internal hosts ([`InternalHosts`]): the
    /// call is recorded as such.
    pub fn internal(&self) -> bool {
        self.internal
    }

    /// A client that connects only to the validated addresses and follows no redirects.
    pub fn client(
        &self,
        connect_timeout: Duration,
        timeout: Duration,
    ) -> Result<reqwest::Client, http_client::ClientBuildError> {
        let pin = self.pin.as_ref().map(|(h, a)| (h.as_str(), a.as_slice()));
        http_client::build(connect_timeout, timeout, pin)
    }

    /// As [`Self::client`] for streamed bodies: `timeout` caps the whole exchange, `idle` the
    /// wait for the next chunk.
    pub fn streaming_client(
        &self,
        connect_timeout: Duration,
        timeout: Duration,
        idle: Duration,
    ) -> Result<reqwest::Client, http_client::ClientBuildError> {
        let pin = self.pin.as_ref().map(|(h, a)| (h.as_str(), a.as_slice()));
        http_client::build_with_idle(connect_timeout, timeout, Some(idle), pin)
    }
}

/// Rules 1 and 2: check the origin, resolve once and check every address.
pub async fn check(
    binding: &Binding,
    url: &Url,
    resolver: &dyn Resolver,
) -> Result<EgressTarget, EgressError> {
    check_with(binding, url, resolver, &InternalHosts::default()).await
}

/// [`check`], where an address that is not public may also be one of `internal`.
pub async fn check_with(
    binding: &Binding,
    url: &Url,
    resolver: &dyn Resolver,
    internal: &InternalHosts,
) -> Result<EgressTarget, EgressError> {
    check_origin(binding, url)?;
    let port = url
        .port_or_known_default()
        .ok_or(EgressError::HostNotAllowed)?;
    let reach = Reach {
        allow_private: binding.allow_private_hosts,
        internal,
    };
    let (pin, internal) = match url.host().ok_or(EgressError::HostNotAllowed)? {
        Host::Ipv4(ip) => (None, reach.literal(IpAddr::V4(ip))?),
        Host::Ipv6(ip) => (None, reach.literal(IpAddr::V6(ip))?),
        Host::Domain(name) => {
            let (addrs, internal) = reach.resolve_name(name, port, resolver).await?;
            (Some((name.to_owned(), addrs)), internal)
        }
    };
    Ok(EgressTarget {
        url: url.clone(),
        pin,
        internal,
    })
}

/// What a check may reach besides public addresses.
struct Reach<'a> {
    /// Every non-public address but metadata (the binding's `allow_private_hosts`).
    allow_private: bool,
    /// The install's internal hosts.
    internal: &'a InternalHosts,
}

impl Reach<'_> {
    /// Whether `ip` may be reached for a URL whose host is `name`: `Some(true)` only through the
    /// internal hosts, `None` not at all.
    fn address(&self, name: Option<&str>, ip: IpAddr) -> Option<bool> {
        if address_allowed(ip, self.allow_private) {
            Some(false)
        } else if self.internal.permits(name, ip) {
            Some(true)
        } else {
            None
        }
    }

    fn literal(&self, ip: IpAddr) -> Result<bool, EgressError> {
        self.address(None, ip).ok_or(EgressError::AddressNotAllowed)
    }

    /// Resolve `name` once; every answer must be reachable. Returns the addresses and whether
    /// any needed the internal hosts.
    async fn resolve_name(
        &self,
        name: &str,
        port: u16,
        resolver: &dyn Resolver,
    ) -> Result<(Vec<SocketAddr>, bool), EgressError> {
        let addrs = resolver
            .resolve(name, port)
            .await
            .map_err(|_| EgressError::Unresolvable)?;
        if addrs.is_empty() {
            return Err(EgressError::Unresolvable);
        }
        // Every answer must pass: a name that also points at an internal address is refused
        // outright rather than filtered.
        let mut internal = false;
        for a in &addrs {
            internal |= self
                .address(Some(name), a.ip())
                .ok_or(EgressError::AddressNotAllowed)?;
        }
        Ok((addrs, internal))
    }
}

/// Rule 2 for a fixed `host:port` from configuration (the Postgres relay, D3): an IP literal is
/// checked as is, a name is resolved once and every answer checked. Returns the addresses the
/// connection must be pinned to, and whether they needed the install's internal hosts.
pub async fn check_host(
    host: &str,
    port: u16,
    allow_private: bool,
    internal: &InternalHosts,
    resolver: &dyn Resolver,
) -> Result<(Vec<SocketAddr>, bool), EgressError> {
    let reach = Reach {
        allow_private,
        internal,
    };
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        let internal = reach.literal(ip)?;
        return Ok((vec![SocketAddr::new(ip, port)], internal));
    }
    if host.is_empty() {
        return Err(EgressError::HostNotAllowed);
    }
    reach.resolve_name(host, port, resolver).await
}

/// Test support: a resolver answering from a fixed table and counting lookups.
#[cfg(test)]
pub(crate) mod testkit {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    #[derive(Default)]
    pub struct StubResolver {
        pub answers: HashMap<String, Vec<IpAddr>>,
        pub lookups: Mutex<Vec<String>>,
        /// Answers that replace `answers` from now on (a record that changes: rebinding).
        pub changed: Mutex<HashMap<String, Vec<IpAddr>>>,
    }

    impl StubResolver {
        pub fn with(entries: &[(&str, IpAddr)]) -> Self {
            let mut answers: HashMap<String, Vec<IpAddr>> = HashMap::new();
            for (h, ip) in entries {
                answers.entry((*h).to_owned()).or_default().push(*ip);
            }
            Self {
                answers,
                ..Self::default()
            }
        }

        /// From now on `host` resolves to `ips`.
        pub fn change(&self, host: &str, ips: &[IpAddr]) {
            self.changed
                .lock()
                .unwrap()
                .insert(host.to_owned(), ips.to_vec());
        }
    }

    impl Resolver for StubResolver {
        fn resolve<'a>(
            &'a self,
            host: &'a str,
            port: u16,
        ) -> BoxFuture<'a, io::Result<Vec<SocketAddr>>> {
            self.lookups.lock().unwrap().push(host.to_owned());
            let changed = self.changed.lock().unwrap().get(host).cloned();
            let out = changed
                .as_ref()
                .or_else(|| self.answers.get(host))
                .map(|ips| ips.iter().map(|ip| SocketAddr::new(*ip, port)).collect())
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such host"));
            Box::pin(async move { out })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testkit::StubResolver;
    use super::*;
    use uuid::Uuid;
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn binding(origin: &str, allow_private: bool) -> Binding {
        Binding {
            secret_id: Uuid::nil(),
            origin: origin.to_owned(),
            header: "Authorization".to_owned(),
            template: "Bearer {secret}".to_owned(),
            allow_private_hosts: allow_private,
            ..Binding::default()
        }
    }

    fn url(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    #[test]
    fn origin_must_match_exactly() {
        let b = binding("https://api.example.com", false);
        for ok in [
            "https://api.example.com/v1/x?q=1",
            "https://API.example.com/",
            "https://api.example.com:443/x",
        ] {
            assert_eq!(check_origin(&b, &url(ok)), Ok(()), "{ok}");
        }
        for bad in [
            "http://api.example.com/",
            "https://api.example.com:8443/",
            "https://evil.example.com/",
            "https://api.example.com.evil.test/",
            "https://user:pw@api.example.com/",
            "https://user@api.example.com/",
            "ftp://api.example.com/",
        ] {
            assert_eq!(
                check_origin(&b, &url(bad)),
                Err(EgressError::HostNotAllowed),
                "{bad}"
            );
        }
    }

    #[test]
    fn address_classes() {
        for p in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.1.1",
            "100.64.0.1",
            "::1",
            "fe80::1",
            "fd00::1",
            "::ffff:127.0.0.1",
        ] {
            let ip: IpAddr = p.parse().unwrap();
            assert!(!address_allowed(ip, false), "{p} must be refused");
            assert!(address_allowed(ip, true), "{p} allowed with allow_private");
        }
        for never in ["169.254.169.254", "0.0.0.0", "::", "224.0.0.1", "ff02::1"] {
            let ip: IpAddr = never.parse().unwrap();
            assert!(!address_allowed(ip, true), "{never} must always be refused");
        }
        assert!(address_allowed("93.184.215.14".parse().unwrap(), false));
        assert!(address_allowed("2606:4700::1111".parse().unwrap(), false));
    }

    #[tokio::test]
    async fn private_resolution_refused_unless_allowed() {
        let r = StubResolver::with(&[
            ("internal.test", "10.0.0.5".parse().unwrap()),
            ("public.test", "93.184.215.14".parse().unwrap()),
            ("mixed.test", "93.184.215.14".parse().unwrap()),
            ("mixed.test", "127.0.0.1".parse().unwrap()),
        ]);
        for (h, want) in [
            ("internal.test", Some(EgressError::AddressNotAllowed)),
            ("mixed.test", Some(EgressError::AddressNotAllowed)),
            ("nowhere.test", Some(EgressError::Unresolvable)),
            ("public.test", None),
        ] {
            let got = check(
                &binding(&format!("https://{h}"), false),
                &url(&format!("https://{h}/")),
                &r,
            )
            .await
            .err();
            assert_eq!(got, want, "{h}");
        }
        let ok = check(
            &binding("https://internal.test", true),
            &url("https://internal.test/"),
            &r,
        )
        .await;
        assert!(ok.is_ok());
        // IP literals are checked without a lookup.
        let before = r.lookups.lock().unwrap().len();
        let lit = check(
            &binding("http://127.0.0.1:8080", false),
            &url("http://127.0.0.1:8080/"),
            &r,
        )
        .await;
        assert_eq!(lit.err(), Some(EgressError::AddressNotAllowed));
        assert_eq!(r.lookups.lock().unwrap().len(), before);
    }

    #[tokio::test]
    async fn internal_hosts_reach_listed_private_addresses_only() {
        let r = StubResolver::with(&[
            ("git.corp", "10.0.0.5".parse().unwrap()),
            ("api.corp", "10.9.0.1".parse().unwrap()),
            ("loop.corp", "127.0.0.1".parse().unwrap()),
            ("meta.corp", "169.254.169.254".parse().unwrap()),
            ("public.test", "93.184.215.14".parse().unwrap()),
            // Rebinding: a listed name whose answers mix the listed network and another.
            ("split.corp", "10.0.0.6".parse().unwrap()),
            ("split.corp", "192.168.0.1".parse().unwrap()),
        ]);
        let internal = InternalHosts::parse(
            "git.corp, loop.corp, meta.corp, split.corp, 10.0.0.0/24, 169.254.0.0/16",
        )
        .unwrap();
        let go = |h: &str| {
            let origin = format!("https://{h}");
            let r = &r;
            let internal = &internal;
            async move {
                check_with(
                    &binding(&origin, false),
                    &url(&format!("{origin}/")),
                    r,
                    internal,
                )
                .await
                .map(|t| t.internal())
            }
        };
        assert_eq!(go("git.corp").await, Ok(true));
        assert_eq!(go("public.test").await, Ok(false), "public needs no entry");
        assert_eq!(
            go("api.corp").await,
            Err(EgressError::AddressNotAllowed),
            "not listed"
        );
        assert_eq!(
            go("loop.corp").await,
            Err(EgressError::AddressNotAllowed),
            "a name never reaches loopback"
        );
        assert_eq!(
            go("meta.corp").await,
            Err(EgressError::AddressNotAllowed),
            "metadata never"
        );
        // 10.0.0.6 is in 10.0.0.0/24 and split.corp is listed by name, so both pass.
        assert_eq!(go("split.corp").await, Ok(true));
        // IP literals: the network entry, no lookup.
        let before = r.lookups.lock().unwrap().len();
        let lit = check_with(
            &binding("https://10.0.0.9", false),
            &url("https://10.0.0.9/"),
            &r,
            &internal,
        )
        .await
        .map(|t| t.internal());
        assert_eq!(lit, Ok(true));
        let lit = check_with(
            &binding("https://10.0.1.9", false),
            &url("https://10.0.1.9/"),
            &r,
            &internal,
        )
        .await
        .err();
        assert_eq!(lit, Some(EgressError::AddressNotAllowed));
        assert_eq!(r.lookups.lock().unwrap().len(), before);
        // A target that is reachable anyway is not marked internal.
        let own = check_with(
            &binding("https://git.corp", true),
            &url("https://git.corp/"),
            &r,
            &internal,
        )
        .await
        .map(|t| t.internal());
        assert_eq!(own, Ok(false));
    }

    #[tokio::test]
    async fn a_listed_name_that_rebinds_outside_the_list_is_refused() {
        let r = StubResolver::with(&[
            ("git.corp", "10.0.0.5".parse().unwrap()),
            ("git.corp", "127.0.0.1".parse().unwrap()),
        ]);
        let internal = InternalHosts::parse("git.corp").unwrap();
        let got = check_with(
            &binding("https://git.corp", false),
            &url("https://git.corp/"),
            &r,
            &internal,
        )
        .await
        .err();
        assert_eq!(got, Some(EgressError::AddressNotAllowed));
        let pg = check_host("git.corp", 5432, false, &internal, &r)
            .await
            .err();
        assert_eq!(pg, Some(EgressError::AddressNotAllowed));
        let ok = check_host("10.0.0.5", 5432, false, &internal, &r).await;
        assert_eq!(ok.err(), Some(EgressError::AddressNotAllowed), "names only");
        let net = InternalHosts::parse("10.0.0.0/8").unwrap();
        let ok = check_host("10.0.0.5", 5432, false, &net, &r).await;
        assert_eq!(ok.map(|(a, i)| (a.len(), i)), Ok((1, true)));
    }

    #[tokio::test]
    async fn host_check_happens_before_any_lookup() {
        let r = StubResolver::with(&[("evil.test", "93.184.215.14".parse().unwrap())]);
        let e = check(
            &binding("https://api.example.com", false),
            &url("https://evil.test/"),
            &r,
        )
        .await;
        assert_eq!(e.err(), Some(EgressError::HostNotAllowed));
        assert!(r.lookups.lock().unwrap().is_empty());
    }

    /// The client connects to the pinned address: `pinned.test` exists only in the stub, so
    /// reaching the mock proves the system resolver was never asked.
    #[tokio::test]
    async fn client_is_pinned_and_does_not_follow_redirects() {
        let elsewhere = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&elsewhere)
            .await;
        let up = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", format!("{}/stolen", elsewhere.uri())),
            )
            .expect(1)
            .mount(&up)
            .await;
        let port = up.address().port();
        let r = StubResolver::with(&[("pinned.test", "127.0.0.1".parse().unwrap())]);
        let origin = format!("http://pinned.test:{port}");
        let t = check(&binding(&origin, true), &url(&format!("{origin}/x")), &r)
            .await
            .expect("allowed");
        let client = t
            .client(Duration::from_secs(2), Duration::from_secs(5))
            .unwrap();
        let resp = client.get(t.url().clone()).send().await.unwrap();
        assert_eq!(
            resp.status().as_u16(),
            302,
            "redirect returned, not followed"
        );
    }
}
