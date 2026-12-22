//! Who sent a request, as far as the API can tell, for the agent profiles on the Agents page
//! (shown to workspace admins only). One use narrows access: an agent credential's IP allow-list
//! (`agent_credentials.allowed_cidrs`) is checked against this address at token mint. A forged
//! forwarding header counts only from a private peer, so it can get past an allow-list only from
//! inside the network the API runs in; it never widens anything.
//!
//! The address is the socket peer, unless the peer is a loopback or private address: then a
//! proxy in front of the API passed the request on (on Lambda: CloudFront, the function URL and
//! the adapter), and its headers name the caller. `CloudFront-Viewer-Address` (set by
//! CloudFront when its origin request policy forwards it) wins; otherwise the right-most
//! `X-Forwarded-For` entry, the one the nearest proxy appended. CloudFront's viewer city and
//! country, when forwarded, give a location.

use std::net::{IpAddr, SocketAddr};

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::HeaderMap;
use axum::http::request::Parts;

use crate::agent_profile::{USER_AGENT_MAX, clean};

/// What a request says about its sender, already cleaned.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Caller {
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub location: Option<String>,
}

impl<S: Send + Sync> FromRequestParts<S> for Caller {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        let peer = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ConnectInfo(a)| a.ip());
        Ok(Self::of(peer, &parts.headers))
    }
}

/// The last value of a header, as text.
fn header<'h>(headers: &'h HeaderMap, name: &str) -> Option<&'h str> {
    headers.get_all(name).iter().next_back()?.to_str().ok()
}

/// An IP address in canonical form (IPv4-mapped IPv6 as IPv4).
fn ip_of(raw: &str) -> Option<IpAddr> {
    raw.trim().parse::<IpAddr>().ok().map(|a| a.to_canonical())
}

/// Whether `ip` is a proxy of ours: loopback, private, link-local or unique-local.
fn is_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.is_loopback() || a.is_private() || a.is_link_local(),
        IpAddr::V6(a) => {
            a.is_loopback()
                || (a.segments()[0] & 0xfe00) == 0xfc00
                || (a.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// `ip:port` or `[v6]:port` (`CloudFront-Viewer-Address`) without the port.
fn without_port(raw: &str) -> Option<IpAddr> {
    let v = raw.trim();
    if let Ok(socket) = v.parse::<SocketAddr>() {
        return Some(socket.ip().to_canonical());
    }
    ip_of(v.trim_start_matches('[').trim_end_matches(']'))
}

fn caller_ip(peer: Option<IpAddr>, headers: &HeaderMap) -> Option<IpAddr> {
    let peer = peer.map(|a| a.to_canonical());
    if let Some(public) = peer.filter(|a| !is_local(*a)) {
        return Some(public);
    }
    if let Some(viewer) = header(headers, "cloudfront-viewer-address").and_then(without_port) {
        return Some(viewer);
    }
    header(headers, "x-forwarded-for")
        .and_then(|list| list.split(',').filter_map(ip_of).next_back())
        .or(peer)
}

/// Percent-decoded when every escape is well formed and the result is UTF-8, as sent otherwise.
fn decoded(v: &str) -> String {
    let hex = |b: u8| {
        char::from(b)
            .to_digit(16)
            .and_then(|d| u8::try_from(d).ok())
    };
    let mut out = Vec::with_capacity(v.len());
    let mut bytes = v.bytes();
    while let Some(b) = bytes.next() {
        if b != b'%' {
            out.push(b);
            continue;
        }
        match (bytes.next().and_then(hex), bytes.next().and_then(hex)) {
            (Some(high), Some(low)) => out.push(high << 4 | low),
            _ => return v.to_owned(),
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| v.to_owned())
}

fn location(headers: &HeaderMap) -> Option<String> {
    let parts: Vec<String> = [
        header(headers, "cloudfront-viewer-city").map(decoded),
        header(headers, "cloudfront-viewer-country-region-name").map(decoded),
        header(headers, "cloudfront-viewer-country").map(str::to_owned),
    ]
    .into_iter()
    .flatten()
    .filter_map(|p| clean(&p, 60))
    .collect();
    clean(&parts.join(", "), 128)
}

impl Caller {
    pub fn of(peer: Option<IpAddr>, headers: &HeaderMap) -> Self {
        Self {
            ip: caller_ip(peer, headers).map(|a| a.to_string()),
            user_agent: header(headers, "user-agent").and_then(|v| clean(v, USER_AGENT_MAX)),
            location: location(headers),
        }
    }
}

/// An IANA timezone this build knows (`Asia/Jerusalem`, `UTC`), in its canonical spelling.
pub fn timezone(raw: &str) -> Option<String> {
    let plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'-' | b'/');
    if raw.is_empty() || raw.len() > 64 || !raw.bytes().all(plain) {
        return None;
    }
    let zone = jiff::tz::TimeZone::get(raw).ok()?;
    zone.iana_name().map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (name, value) in pairs {
            h.append(*name, HeaderValue::from_static(value));
        }
        h
    }

    fn ip(peer: Option<&str>, pairs: &[(&'static str, &'static str)]) -> Option<String> {
        let peer = peer.map(|p| p.parse().unwrap());
        caller_ip(peer, &headers(pairs)).map(|a| a.to_string())
    }

    #[test]
    fn a_public_socket_peer_wins_over_any_header() {
        let got = ip(Some("203.0.113.7"), &[("x-forwarded-for", "1.2.3.4")]);
        assert_eq!(got.as_deref(), Some("203.0.113.7"));
    }

    #[test]
    fn behind_a_local_proxy_the_viewer_address_then_the_last_forwarded_entry() {
        let both = [
            ("cloudfront-viewer-address", "198.51.100.9:51234"),
            ("x-forwarded-for", "1.2.3.4, 203.0.113.7"),
        ];
        assert_eq!(
            ip(Some("127.0.0.1"), &both).as_deref(),
            Some("198.51.100.9")
        );
        let forwarded = [("x-forwarded-for", "1.2.3.4, 203.0.113.7")];
        assert_eq!(
            ip(Some("::ffff:127.0.0.1"), &forwarded).as_deref(),
            Some("203.0.113.7")
        );
        let v6 = [("cloudfront-viewer-address", "[2001:db8::1]:443")];
        assert_eq!(ip(Some("10.0.0.5"), &v6).as_deref(), Some("2001:db8::1"));
        assert_eq!(ip(Some("127.0.0.1"), &[]).as_deref(), Some("127.0.0.1"));
        assert_eq!(
            ip(Some("fd00::1"), &forwarded).as_deref(),
            Some("203.0.113.7")
        );
        assert_eq!(ip(None, &[("x-forwarded-for", "nope")]), None);
        assert_eq!(ip(None, &forwarded).as_deref(), Some("203.0.113.7"));
    }

    #[test]
    fn text_is_printable_and_a_location_is_joined() {
        let h = headers(&[
            ("user-agent", "Mozilla/5.0  (Mac)"),
            ("cloudfront-viewer-city", "Tel%20Aviv"),
            ("cloudfront-viewer-country", "IL"),
        ]);
        let c = Caller::of(None, &h);
        assert_eq!(c.user_agent.as_deref(), Some("Mozilla/5.0 (Mac)"));
        assert_eq!(c.location.as_deref(), Some("Tel Aviv, IL"));
        assert_eq!(c.ip, None);
        assert_eq!(Caller::of(None, &HeaderMap::new()), Caller::default());
        assert_eq!(decoded("S%C3%A3o Paulo & Rio"), "São Paulo & Rio");
        assert_eq!(decoded("100%"), "100%");
        assert_eq!(decoded("%ff"), "%ff");
    }

    #[test]
    fn timezones_are_real() {
        assert_eq!(
            timezone("Asia/Jerusalem").as_deref(),
            Some("Asia/Jerusalem")
        );
        assert_eq!(timezone("UTC").as_deref(), Some("UTC"));
        assert_eq!(timezone("Mars/Olympus"), None);
        assert_eq!(timezone("<script>"), None);
        assert_eq!(timezone(""), None);
    }
}
