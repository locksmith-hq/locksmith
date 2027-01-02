//! Internal hosts a self-hosted gateway may reach ([`ENV_INTERNAL_HOSTS`]).
//!
//! The gateway refuses every non-public address by default (`egress`). A self-hosted install
//! usually needs the opposite for a few services: the company's Git server, an internal API or
//! an internal MCP server on a private address. The install's admin lists them once, in one
//! setting, and every binding of the install may then reach them:
//!
//! - an address or a network (`10.20.0.0/16`, `192.168.1.5`, `fd00:1::/64`): any address in it;
//! - a host name (`git.corp.example`, or `*.corp.example` for every name under it): that name,
//!   whatever private address it resolves to.
//!
//! The rules that stay whatever the list says:
//! - cloud metadata addresses (`169.254.169.254`, `fd00:ec2::254`), IPv6 forms that hide an IPv4
//!   address, multicast,
//!   broadcast and the unspecified address are never reachable;
//! - loopback and link-local addresses are reachable only through an entry that is itself a
//!   loopback or link-local address or network (`127.0.0.1`), never through a host name;
//! - a network entry must lie inside a private range (RFC 1918, carrier-grade NAT, loopback,
//!   link-local, IPv6 ULA): public addresses need no entry, and a wide entry like `0.0.0.0/0`
//!   is refused rather than read as "everything".
//!
//! The name is resolved once and the connection pinned to the checked addresses, as for every
//! relay (`egress`), so a second DNS answer cannot move it. The shared (cloud) gateway never
//! reads this setting: it is accepted only on a single-workspace install (`LOCKSMITH_INSTALL=single`)
//! or a fixed-org gateway.

use std::net::IpAddr;
use std::str::FromStr;

use ipnet::IpNet;
use ls_proxy::forward::{destination, is_metadata, is_private, is_tunnel};

pub use crate::config::ENV_INTERNAL_HOSTS;

/// The private ranges a network entry must lie in, and whether the range is loopback or
/// link-local (reachable only through an entry inside it).
const RANGES: &[(&str, bool)] = &[
    ("10.0.0.0/8", false),
    ("172.16.0.0/12", false),
    ("192.168.0.0/16", false),
    ("100.64.0.0/10", false),
    ("fc00::/7", false),
    ("127.0.0.0/8", true),
    ("169.254.0.0/16", true),
    ("::1/128", true),
    ("fe80::/10", true),
];

/// Why the setting was refused: the 1-based position of the bad entry and the rule it breaks.
/// Never the entry's text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadEntry(pub usize, pub Reason);

/// The rule a refused entry breaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// A cloud metadata address, which is never reachable.
    Metadata,
    /// An address or network outside the private ranges (`0.0.0.0/0`, `8.8.8.0/24`): public
    /// addresses need no entry, and a wide one is not read as "everything".
    NotPrivate,
    /// Neither an address, a network nor a host name (a URL, a port, an empty label).
    NotAHost,
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Metadata => "a cloud metadata address is never reachable",
            Self::NotPrivate => {
                "an address or network must lie inside a private range (10/8, 172.16/12, 192.168/16, \
                 100.64/10, fc00::/7, loopback or link-local); public addresses need no entry"
            }
            Self::NotAHost => {
                "it is not an address, a network or a host name (write git.corp.example, \
                 *.corp.example or 10.20.0.0/16, with no scheme, port or path)"
            }
        }
    }
}

impl std::fmt::Display for BadEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "entry {} is refused: {}", self.0, self.1.as_str())
    }
}

/// A name entry.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Name {
    /// Exactly this name.
    Exact(String),
    /// Any name under this suffix (`*.corp.example` matches `git.corp.example`, not
    /// `corp.example`). Stored with its leading dot.
    Under(String),
}

/// The parsed [`ENV_INTERNAL_HOSTS`]. Empty: nothing internal is reachable.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InternalHosts {
    /// Networks, each with whether it is loopback or link-local.
    nets: Vec<(IpNet, bool)>,
    names: Vec<Name>,
}

impl InternalHosts {
    /// Nothing internal.
    pub const EMPTY: Self = Self {
        nets: Vec::new(),
        names: Vec::new(),
    };

    /// Parse the setting. Entries are separated by commas or white space.
    pub fn parse(text: &str) -> Result<Self, BadEntry> {
        let mut out = Self::default();
        let entries = text
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|e| !e.is_empty());
        for (i, entry) in entries.enumerate() {
            let bad = |reason| BadEntry(i + 1, reason);
            if let Some(net) = parse_net(entry) {
                let net = net.trunc();
                if is_metadata(net.addr()) {
                    return Err(bad(Reason::Metadata));
                }
                let sensitive = RANGES
                    .iter()
                    .find(|(r, _)| IpNet::from_str(r).is_ok_and(|r| r.contains(&net)))
                    .map(|(_, s)| *s)
                    .ok_or(bad(Reason::NotPrivate))?;
                out.nets.push((net, sensitive));
            } else {
                out.names
                    .push(parse_name(entry).ok_or(bad(Reason::NotAHost))?);
            }
        }
        Ok(out)
    }

    /// What the start-up log says: every entry as parsed, networks first. Host names and
    /// private networks only, never anything secret.
    pub fn describe(&self) -> String {
        let nets = self.nets.iter().map(|(n, _)| n.to_string());
        let names = self.names.iter().map(|n| match n {
            Name::Exact(e) => e.clone(),
            Name::Under(suffix) => format!("*{suffix}"),
        });
        nets.chain(names).collect::<Vec<_>>().join(", ")
    }

    /// Whether the setting lists nothing.
    pub fn is_empty(&self) -> bool {
        self.nets.is_empty() && self.names.is_empty()
    }

    /// Whether the gateway may connect to `ip`, a non-public address, for a URL whose host is
    /// `name` (`None` for an IP literal).
    pub fn permits(&self, name: Option<&str>, ip: IpAddr) -> bool {
        // On an IPv6-only network an internal IPv4 host answers with its NAT64 address.
        let ip = destination(ip);
        let never = is_metadata(ip)
            || is_tunnel(ip)
            || ip.is_multicast()
            || ip.is_unspecified()
            || matches!(ip, IpAddr::V4(v) if v.is_broadcast() || v.octets()[0] == 0);
        if never || !is_private(ip) {
            return false;
        }
        let sensitive = match ip {
            IpAddr::V4(v) => v.is_loopback() || v.is_link_local(),
            IpAddr::V6(v) => v.is_loopback() || v.is_unicast_link_local(),
        };
        if self
            .nets
            .iter()
            .any(|(net, s)| net.contains(&ip) && (*s || !sensitive))
        {
            return true;
        }
        if sensitive {
            return false;
        }
        let Some(name) = name.map(normalize) else {
            return false;
        };
        self.names.iter().any(|n| match n {
            Name::Exact(e) => *e == name,
            Name::Under(suffix) => name.len() > suffix.len() && name.ends_with(suffix.as_str()),
        })
    }
}

/// `a.b.c.d`, `a.b.c.d/n`, an IPv6 address (bare or in brackets) or an IPv6 network.
fn parse_net(entry: &str) -> Option<IpNet> {
    let bare = entry
        .strip_prefix('[')
        .and_then(|e| e.strip_suffix(']'))
        .unwrap_or(entry);
    if let Ok(ip) = IpAddr::from_str(bare) {
        return Some(IpNet::from(ip));
    }
    IpNet::from_str(entry).ok()
}

fn normalize(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

/// A DNS name (`git.corp.example`, `gitlab`) or `*.` and a DNS name.
fn parse_name(entry: &str) -> Option<Name> {
    let (wild, rest) = match entry.strip_prefix("*.") {
        Some(r) => (true, r),
        None => (false, entry),
    };
    let name = normalize(rest);
    let label_ok = |l: &str| {
        (1..=63).contains(&l.len())
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !l.starts_with('-')
            && !l.ends_with('-')
    };
    // A name that parses as a number-only label sequence is a malformed address, not a name.
    let all_numeric = name
        .split('.')
        .all(|l| l.bytes().all(|b| b.is_ascii_digit()));
    if name.is_empty() || name.len() > 253 || all_numeric || !name.split('.').all(label_ok) {
        return None;
    }
    Some(if wild {
        Name::Under(format!(".{name}"))
    } else {
        Name::Exact(name)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn hosts(s: &str) -> InternalHosts {
        InternalHosts::parse(s).unwrap()
    }

    #[test]
    fn empty_permits_nothing() {
        let h = hosts("");
        assert!(h.is_empty());
        assert!(!h.permits(Some("git.corp"), ip("10.0.0.5")));
        assert!(hosts(" , ,").is_empty());
    }

    #[test]
    fn networks_and_addresses() {
        let h = hosts("10.20.0.0/16, 192.168.1.5 fd00:1::/64,[fd00:2::7]");
        assert!(h.permits(None, ip("10.20.3.4")));
        assert!(h.permits(Some("anything"), ip("10.20.255.255")));
        assert!(!h.permits(None, ip("10.21.0.1")));
        assert!(h.permits(None, ip("192.168.1.5")));
        assert!(!h.permits(None, ip("192.168.1.6")));
        assert!(h.permits(None, ip("fd00:1::9")));
        assert!(h.permits(None, ip("fd00:2::7")));
        // IPv4-mapped IPv6 is judged as the IPv4 address.
        assert!(h.permits(None, ip("::ffff:10.20.0.1")));
        // Host bits are ignored, as `10.20.0.0/16`.
        assert!(hosts("10.20.9.9/16").permits(None, ip("10.20.0.1")));
    }

    #[test]
    fn names_reach_private_addresses_only() {
        let h = hosts("git.corp.example,*.svc.corp, gitlab");
        assert!(h.permits(Some("git.corp.example"), ip("10.0.0.5")));
        assert!(h.permits(Some("GIT.corp.example."), ip("172.16.1.1")));
        assert!(h.permits(Some("api.svc.corp"), ip("192.168.0.9")));
        assert!(h.permits(Some("a.b.svc.corp"), ip("100.64.0.1")));
        assert!(h.permits(Some("gitlab"), ip("fd12::1")));
        assert!(
            !h.permits(Some("svc.corp"), ip("10.0.0.5")),
            "apex not under *."
        );
        assert!(!h.permits(Some("evilsvc.corp"), ip("10.0.0.5")));
        assert!(!h.permits(Some("other.corp.example"), ip("10.0.0.5")));
        assert!(
            !h.permits(None, ip("10.0.0.5")),
            "an IP literal is not a name"
        );
        // A listed name that resolves to loopback or link-local is still refused.
        assert!(!h.permits(Some("git.corp.example"), ip("127.0.0.1")));
        assert!(!h.permits(Some("git.corp.example"), ip("169.254.10.1")));
        assert!(!h.permits(Some("git.corp.example"), ip("::1")));
        assert!(!h.permits(Some("git.corp.example"), ip("fe80::1")));
    }

    #[test]
    fn loopback_and_link_local_need_their_own_entry() {
        // A wide private network does not reach loopback.
        assert!(!hosts("10.0.0.0/8").permits(None, ip("127.0.0.1")));
        let h = hosts("127.0.0.1, 169.254.10.0/24, ::1");
        assert!(h.permits(None, ip("127.0.0.1")));
        assert!(!h.permits(None, ip("127.0.0.2")));
        assert!(h.permits(Some("localhost"), ip("::1")));
        assert!(h.permits(None, ip("169.254.10.20")));
    }

    #[test]
    fn metadata_and_specials_never() {
        let h = hosts("169.254.0.0/16, fd00::/8, 127.0.0.0/8");
        assert!(!h.permits(None, ip("169.254.169.254")));
        assert!(!h.permits(None, ip("fd00:ec2::254")));
        assert!(!h.permits(None, ip("0.0.0.0")));
        assert!(!h.permits(None, ip("255.255.255.255")));
        assert!(!h.permits(None, ip("::")));
        let named = hosts("git.corp");
        for never in [
            "64:ff9b::169.254.169.254",
            "64:ff9b::127.0.0.1",
            "2002:a00:5::1",
            "::10.0.0.5",
            "::ffff:0:10.0.0.5",
            "64:ff9b:1::10.0.0.5",
            "2001:0:a00:5::1",
        ] {
            assert!(!named.permits(Some("git.corp"), ip(never)), "{never}");
        }
        assert!(named.permits(Some("git.corp"), ip("64:ff9b::10.0.0.5")));
        // A reserved range is reached through a listed name.
        for reserved in ["198.18.0.5", "240.0.0.5"] {
            assert!(named.permits(Some("git.corp"), ip(reserved)), "{reserved}");
            assert!(
                !named.permits(Some("other.corp"), ip(reserved)),
                "{reserved}"
            );
        }
        assert!(hosts("10.0.0.0/8").permits(None, ip("64:ff9b::10.0.0.5")));
        // A public address is never "internal": it needs no entry and gets none.
        assert!(!hosts("*.example.com").permits(Some("api.example.com"), ip("93.184.216.34")));
    }

    #[test]
    fn refuses_public_wide_and_malformed_entries() {
        for (text, at, why) in [
            ("0.0.0.0/0", 1, Reason::NotPrivate),
            ("10.0.0.0/8, 8.8.8.0/24", 2, Reason::NotPrivate),
            ("10.0.0.0/7", 1, Reason::NotPrivate),
            ("::/0", 1, Reason::NotPrivate),
            ("2001:db8::/32", 1, Reason::NotPrivate),
            ("169.254.169.254", 1, Reason::Metadata),
            ("fd00:ec2::254", 1, Reason::Metadata),
            ("git.corp, http://x", 2, Reason::NotAHost),
            ("10.0.0.300", 1, Reason::NotAHost),
            ("*.", 1, Reason::NotAHost),
            ("*", 1, Reason::NotAHost),
            ("a..b", 1, Reason::NotAHost),
            ("-bad.corp", 1, Reason::NotAHost),
            ("10.0.0.0/33", 1, Reason::NotAHost),
            ("host:8080", 1, Reason::NotAHost),
        ] {
            assert_eq!(InternalHosts::parse(text), Err(BadEntry(at, why)), "{text}");
        }
        assert_eq!(
            BadEntry(2, Reason::Metadata).to_string(),
            "entry 2 is refused: a cloud metadata address is never reachable"
        );
        assert_eq!(
            hosts("git.corp.example 10.20.0.0/16, *.corp.example").describe(),
            "10.20.0.0/16, git.corp.example, *.corp.example"
        );
    }
}
