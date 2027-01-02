//! Which addresses an outgoing connection may reach.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The address a connection to `ip` ends at: the IPv4 address that an IPv4-mapped one
/// (`::ffff:a.b.c.d`) or a NAT64 one (`64:ff9b::a.b.c.d`, RFC 6052, which an IPv6-only network
/// uses for every IPv4 host) carries, and `ip` itself otherwise.
pub fn destination(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v) if v.segments()[..6] == [0x64, 0xff9b, 0, 0, 0, 0] => {
            let [.., a, b, c, d] = v.octets();
            Ipv4Addr::new(a, b, c, d).into()
        }
        other => other,
    }
}

/// An IPv6 form that hands the connection to an IPv4 address the rules cannot judge: the retired
/// tunnels (IPv4-compatible `::a.b.c.d`, 6to4 `2002::/16`, Teredo `2001::/32`), IPv4-translated
/// (`::ffff:0:a.b.c.d`), and a network's own NAT64 prefix (`64:ff9b:1::/48`, RFC 8215), where the
/// IPv4 address can sit at several places. Refused whatever is allowed.
pub fn is_tunnel(ip: IpAddr) -> bool {
    let IpAddr::V6(v) = ip.to_canonical() else {
        return false;
    };
    let s = v.segments();
    let compatible = s[..6] == [0; 6] && !v.is_loopback() && !v.is_unspecified();
    compatible
        || s[0] == 0x2002
        || s[..2] == [0x2001, 0]
        || s[..6] == [0, 0, 0, 0, 0xffff, 0]
        || s[..3] == [0x64, 0xff9b, 1]
}

/// Cloud instance metadata (AWS/GCP/Azure IPv4, AWS IPv6): never reachable, even if allowlisted.
pub fn is_metadata(ip: IpAddr) -> bool {
    const V4: Ipv4Addr = Ipv4Addr::new(169, 254, 169, 254);
    match destination(ip) {
        IpAddr::V4(v) => v == V4,
        IpAddr::V6(v) => v == Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254),
    }
}

/// The benchmarking range `198.18.0.0/15`. VPN and proxy apps on a person's computer answer every
/// name with a made-up address in it and carry the connection to the real host, so the relay on
/// that computer accepts it; a server never does.
pub fn is_benchmarking(ip: IpAddr) -> bool {
    matches!(destination(ip), IpAddr::V4(v) if v.octets()[0] == 198 && v.octets()[1] & 0xfe == 18)
}

/// Not a public internet address. IPv4: loopback, RFC 1918, link-local, carrier-grade NAT,
/// "this network", multicast, and the reserved, documentation and benchmarking ranges. IPv6: everything
/// outside global unicast (`2000::/3`), and the special ranges inside it. An IPv4-mapped or NAT64
/// address is judged as the IPv4 address it carries ([`destination`]).
pub fn is_private(ip: IpAddr) -> bool {
    match destination(ip) {
        IpAddr::V4(v) => {
            let [a, b, c, _] = v.octets();
            v.is_loopback()
                || v.is_private()
                || v.is_link_local()
                || v.is_documentation()
                || a == 0
                || a >= 224
                || (a == 100 && b & 0xc0 == 64)
                || (a == 192 && b == 0 && c == 0)
                || is_benchmarking(ip)
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            s[0] & 0xe000 != 0x2000
                || (s[0] == 0x2001 && s[1] < 0x200) // protocol assignments, Teredo
                || (s[0] == 0x2001 && s[1] == 0xdb8) // documentation
                || (s[0] == 0x3fff && s[1] < 0x1000) // documentation
                || s[0] == 0x2002 // 6to4
        }
    }
}

/// The one outbound-address rule (the gateway's egress, sync runs, the control plane's issuer
/// and MCP registry fetches): never cloud metadata, a tunnel, multicast or unspecified; a private
/// address only when `allow_private`.
pub fn address_allowed(ip: IpAddr, allow_private: bool) -> bool {
    let to = destination(ip);
    if is_metadata(ip) || is_tunnel(ip) || to.is_multicast() || to.is_unspecified() {
        return false;
    }
    allow_private || !is_private(ip)
}
