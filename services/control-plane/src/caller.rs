//! Who sent a request, as far as the API can tell, for the agent profiles on the Agents page
//! (shown to workspace admins only). Two uses narrow access: an agent credential's IP allow-list
//! (`agent_credentials.allowed_cidrs`), checked at token mint, and a paid build's workspace IP
//! allowlist ([`crate::sign_in_policy::SignInPolicy::network_allowed`]), checked on every request
//! of a signed-in user.
//!
//! The address is the socket peer, unless the peer is a loopback or private address: then a
//! proxy in front of the API passed the request on, and names the caller
//! ([`ls_service::rate_limit::client_ip_from`]): in the header `LOCKSMITH_CLIENT_IP_HEADER` names,
//! when the install sets one, otherwise in the right-most `X-Forwarded-For` entry, the one the
//! nearest proxy appended. No other header is believed, because a proxy passes on what the caller
//! wrote in it. A forged header therefore counts only from inside the network the API runs in.
//! A peer in 100.64.0.0/10 is a proxy only when `LOCKSMITH_CLIENT_IP_HEADER` is set: users of an
//! overlay VPN come from there too, and could otherwise name their own address.
//! CloudFront's viewer city and country, when forwarded, give a location, for display only.

use std::net::{IpAddr, SocketAddr};

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::request::Parts;
use axum::http::{Extensions, HeaderMap, HeaderName};
use ls_service::rate_limit::{client_ip_from, is_shared};

use crate::agent_profile::{USER_AGENT_MAX, clean};
use crate::app::AppState;

/// What a request says about its sender, already cleaned.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Caller {
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub location: Option<String>,
}

impl FromRequestParts<AppState> for Caller {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let peer = peer(&parts.extensions);
        Ok(Self::of(peer, &parts.headers, state.client_ip_header()))
    }
}

fn peer(extensions: &Extensions) -> Option<IpAddr> {
    extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(a)| a.ip())
}

/// The address a request came from (see the module docs), or `None` when nothing names it.
pub fn address(state: &AppState, extensions: &Extensions, headers: &HeaderMap) -> Option<IpAddr> {
    resolve(peer(extensions), headers, state.client_ip_header())
}

fn resolve(
    peer: Option<IpAddr>,
    headers: &HeaderMap,
    trusted: Option<&HeaderName>,
) -> Option<IpAddr> {
    let ip = match peer {
        Some(p) if trusted.is_none() && is_shared(p) => Some(p),
        _ => client_ip_from(peer, headers, trusted),
    };
    ip.map(|a| a.to_canonical())
}

/// The last value of a header, as text.
fn header<'h>(headers: &'h HeaderMap, name: &str) -> Option<&'h str> {
    headers.get_all(name).iter().next_back()?.to_str().ok()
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

/// Where the gateway names the caller of a sign-in request it forwards. Believed only beside the gateway's service token.
pub const FORWARDED_IP_HEADER: &str = "x-locksmith-client-ip";

impl Caller {
    /// The same caller, or the one the gateway names when it is the gateway that sends this request: its own address
    /// says nothing about the agent. A gateway that names none leaves none, so an allow-list refuses.
    pub fn behind_gateway(mut self, state: &AppState, headers: &HeaderMap) -> Self {
        let from_gateway = state.service_token().is_some_and(|t| {
            headers
                .get(axum::http::header::AUTHORIZATION)
                .and_then(|v| crate::auth::bearer(v.as_bytes()))
                .is_some_and(|presented| t.matches(presented))
        });
        if from_gateway {
            self.ip = header(headers, FORWARDED_IP_HEADER)
                .and_then(|v| v.trim().parse::<IpAddr>().ok())
                .map(|a| a.to_canonical().to_string());
        }
        self
    }

    /// The sender of a request a middleware holds.
    pub fn of_request(state: &AppState, req: &axum::extract::Request) -> Self {
        Self::of(
            peer(req.extensions()),
            req.headers(),
            state.client_ip_header(),
        )
    }

    pub fn of(peer: Option<IpAddr>, headers: &HeaderMap, trusted: Option<&HeaderName>) -> Self {
        Self {
            ip: resolve(peer, headers, trusted).map(|a| a.to_string()),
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
        Caller::of(peer, &headers(pairs), None).ip
    }

    #[test]
    fn a_public_socket_peer_wins_over_any_header() {
        let got = ip(Some("203.0.113.7"), &[("x-forwarded-for", "1.2.3.4")]);
        assert_eq!(got.as_deref(), Some("203.0.113.7"));
    }

    #[test]
    fn a_shared_range_peer_is_a_proxy_only_when_the_install_names_its_header() {
        let own = [
            ("x-forwarded-for", "203.0.113.7"),
            ("x-real-ip", "203.0.113.7"),
        ];
        assert_eq!(ip(Some("100.64.0.9"), &own).as_deref(), Some("100.64.0.9"));
        let name = HeaderName::from_static("x-real-ip");
        let peer = "100.64.0.9".parse().ok();
        assert_eq!(
            Caller::of(peer, &headers(&own), Some(&name)).ip.as_deref(),
            Some("203.0.113.7")
        );
    }

    #[test]
    fn behind_a_local_proxy_only_the_last_forwarded_entry_counts() {
        let both = [
            ("cloudfront-viewer-address", "198.51.100.9:51234"),
            ("x-forwarded-for", "1.2.3.4, 203.0.113.7"),
        ];
        assert_eq!(
            ip(Some("127.0.0.1"), &both).as_deref(),
            Some("203.0.113.7"),
            "a header the caller can write must not name their address"
        );
        let forwarded = [("x-forwarded-for", "1.2.3.4, 203.0.113.7")];
        assert_eq!(
            ip(Some("::ffff:127.0.0.1"), &forwarded).as_deref(),
            Some("203.0.113.7")
        );
        let v6 = [("x-forwarded-for", "2001:db8::1")];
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
        let c = Caller::of(None, &h, None);
        assert_eq!(c.user_agent.as_deref(), Some("Mozilla/5.0 (Mac)"));
        assert_eq!(c.location.as_deref(), Some("Tel Aviv, IL"));
        assert_eq!(c.ip, None);
        assert_eq!(Caller::of(None, &HeaderMap::new(), None), Caller::default());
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
