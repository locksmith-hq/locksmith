//! Where in a request a token may stand, and which hosts it may go to.

use super::*;

// ---- placements and allowlists (design D2) ----

/// Where the credential goes in the upstream request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Placement {
    /// The `Authorization` header; the token is replaced in place (`Bearer`, `Token`, bare).
    Bearer,
    /// Inside `Authorization: Basic base64(user:pass)`, as user or password.
    Basic,
    /// A named header (lowercase), the token replaced in place.
    Header(String),
    /// A query parameter.
    Query(String),
}

impl Placement {
    pub fn parse(s: &str) -> Result<Placement, String> {
        let s = s.trim();
        let bad =
            || format!("invalid placement {s:?} (bearer, basic, header:<Name> or query:<param>)");
        let lower = s.to_ascii_lowercase();
        match lower.as_str() {
            "bearer" => return Ok(Placement::Bearer),
            "basic" => return Ok(Placement::Basic),
            _ => {}
        }
        if let Some(n) = lower.strip_prefix("header:") {
            let ok = !n.is_empty()
                && n.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b));
            return match (ok, n) {
                (false, _) => Err(bad()),
                (true, "authorization") => Ok(Placement::Bearer),
                (true, n) if is_hop(n) || n == "cookie" => Err(format!(
                    "header {n} cannot carry a credential through the relay"
                )),
                (true, n) => Ok(Placement::Header(n.to_string())),
            };
        }
        if lower.starts_with("query:") {
            let p = &s["query:".len()..];
            let ok = !p.is_empty()
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b));
            return if ok {
                Ok(Placement::Query(p.to_string()))
            } else {
                Err(bad())
            };
        }
        Err(bad())
    }

    /// Comma-separated list, at least one.
    pub fn parse_list(s: &str) -> Result<Vec<Placement>, String> {
        let mut v: Vec<Placement> = Vec::new();
        for p in s.split(',').filter(|p| !p.trim().is_empty()) {
            let p = Placement::parse(p)?;
            if !v.contains(&p) {
                v.push(p);
            }
        }
        if v.is_empty() {
            return Err("empty placement".into());
        }
        Ok(v)
    }
}

impl std::fmt::Display for Placement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Placement::Bearer => f.write_str("bearer"),
            Placement::Basic => f.write_str("basic"),
            Placement::Header(n) => write!(f, "header:{n}"),
            Placement::Query(p) => write!(f, "query:{p}"),
        }
    }
}

pub fn placements_str(v: &[Placement]) -> String {
    v.iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

/// `name[:port]` with DNS characters only.
pub fn valid_host(h: &str) -> bool {
    let (name, port) = match h.rsplit_once(':') {
        Some((n, p)) => (n, Some(p)),
        None => (h, None),
    };
    !name.is_empty()
        && name.len() <= 253
        && !name.starts_with(['.', '-'])
        && !name.ends_with('.')
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-.".contains(&b))
        && port.is_none_or(|p| p.parse::<u16>().is_ok_and(|p| p > 0))
}

/// A host or `*.suffix` allowlist entry.
pub fn valid_host_pattern(h: &str) -> bool {
    match h.strip_prefix("*.") {
        Some(s) => valid_host(s) && s.contains('.') && !s.contains(':'),
        None => valid_host(h),
    }
}

/// `host` (as requested; `:443` is the default) against an allowlist of exact hosts and
/// `*.suffix` entries (subdomains only, not the apex).
pub fn host_allowed(allow: &[String], host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    let bare = host.strip_suffix(":443").unwrap_or(&host);
    allow.iter().any(|a| {
        let a = a.to_ascii_lowercase();
        match a.strip_prefix("*.") {
            Some(sfx) => bare
                .strip_suffix(sfx)
                .is_some_and(|pre| pre.len() > 1 && pre.ends_with('.')),
            None => a == bare,
        }
    })
}
