//! HTTP relay (M6 design D1–D4): host forwarding at `http://127.0.0.1:<port>/h/<host>/<path>`
//! and explicit-proxy mode (`CONNECT`, TLS terminated with a leaf from the local CA).
//!
//! Synchronous, one thread per connection, one request per connection (`Connection: close`), like
//! the Git forwarder. A request must carry exactly one opaque `lsk_` token. The daemon's
//! [`HttpAuthority`] checks it (peer process, lease, host allowlist, placement) and hands back
//! the real credential, which is written only into the token's configured placement of the
//! upstream request (never the body). Responses are decoded (gzip, deflate, br, zstd), redacted
//! with the real credential and re-sent chunked with identity encoding. Nothing here logs.

use crate::Deny;
use crate::forward::{Framer, Head, Io, connect_to, read_head, reason};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ls_redact::{Redactor, Secret};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use zeroize::Zeroizing;

mod messages;
mod placement;

use messages::*;
pub use placement::*;

const IO_TIMEOUT: Duration = Duration::from_secs(300);

// ---- opaque tokens (design D1) ----

pub const TOKEN_PREFIX: &str = "lsk_";
/// Base62 characters for 32 random bytes.
pub const TOKEN_CHARS: usize = 43;
/// Characters of a token shown by `smith token ls` (prefix plus 8).
pub const SHOWN: usize = 12;
const B62: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// Big-endian base62 of 32 bytes, left-padded to [`TOKEN_CHARS`].
pub fn base62(b: &[u8; 32]) -> String {
    let mut n = *b;
    let mut out = [b'0'; TOKEN_CHARS];
    for slot in out.iter_mut().rev() {
        let mut rem = 0u32;
        for byte in n.iter_mut() {
            let cur = rem * 256 + u32::from(*byte);
            *byte = (cur / 62) as u8;
            rem = cur % 62;
        }
        *slot = B62[rem as usize];
    }
    String::from_utf8(out.to_vec()).expect("ascii")
}

/// `lsk_` + 32 random bytes in base62.
pub fn new_token() -> String {
    use ring::rand::SecureRandom;
    let mut b = [0u8; 32];
    ring::rand::SystemRandom::new()
        .fill(&mut b)
        .expect("OS RNG");
    format!("{TOKEN_PREFIX}{}", base62(&b))
}

/// Every distinct well-formed opaque token in `s`, in order of appearance.
pub fn find_tokens(s: &[u8]) -> Vec<String> {
    let p = TOKEN_PREFIX.as_bytes();
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while i + p.len() + TOKEN_CHARS <= s.len() {
        let before_ok = i == 0 || !s[i - 1].is_ascii_alphanumeric();
        if before_ok && s[i..].starts_with(p) {
            let body = &s[i + p.len()..];
            let n = body
                .iter()
                .take_while(|b| b.is_ascii_alphanumeric())
                .count();
            if n == TOKEN_CHARS {
                let t = String::from_utf8_lossy(&s[i..i + p.len() + n]).into_owned();
                if !out.contains(&t) {
                    out.push(t);
                }
            }
            i += p.len() + n;
            continue;
        }
        i += 1;
    }
    out
}

/// What `smith token ls` may show of a token.
pub fn shown(token: &str) -> String {
    token.chars().take(SHOWN).collect()
}

/// The swap rules (design D2): the host must be allowlisted and the token must sit in one of its
/// placements. On refusal: `(audit rule, message)`.
pub fn check(
    hosts: &[String],
    placements: &[Placement],
    host: &str,
    found: &[Placement],
) -> Result<(), (&'static str, String)> {
    if !host_allowed(hosts, host) {
        return Err((
            "http_host_not_allowed",
            format!("{host} is not in this token's host allowlist; nothing was sent"),
        ));
    }
    if !found.iter().any(|f| placements.contains(f)) {
        return Err((
            "http_wrong_placement",
            format!(
                "this token must be sent as {}; nothing was sent",
                placements_str(placements)
            ),
        ));
    }
    Ok(())
}

// ---- the daemon's side ----

/// One relayed request as the authority sees it.
pub struct Attempt<'a> {
    pub token: &'a str,
    /// Where the token was found (header and query locations).
    pub found: &'a [Placement],
    /// Upstream host (lowercase, may carry `:port`).
    pub host: &'a str,
    pub client: SocketAddr,
    pub server: SocketAddr,
}

/// What the daemon allows for one request.
pub struct HttpGrant {
    /// The real credential. Never logged; written only into `placements`.
    pub secret: Zeroizing<Vec<u8>>,
    pub placements: Vec<Placement>,
    /// Redaction label (the vault key name).
    pub label: String,
}

/// Implemented by `locksmithd`. Both calls audit their own refusals.
pub trait HttpAuthority: Send + Sync {
    fn authorize(&self, a: &Attempt<'_>) -> Result<HttpGrant, Deny>;
    /// Explicit-proxy mode: the TLS server config (a CA-signed leaf) for `host`, or a refusal
    /// when the host is not enabled or the CA is not installed. Never a blind tunnel.
    fn intercept(
        &self,
        host: &str,
        client: SocketAddr,
        server: SocketAddr,
    ) -> Result<Arc<rustls::ServerConfig>, Deny>;
}

/// Where requests go. The default is TLS to `<host>` (port 443).
#[derive(Default, Clone)]
pub struct Upstream {
    /// Test-only: requests for these hosts go over plain TCP to the address.
    pub insecure_http: Vec<(String, SocketAddr)>,
}

impl Upstream {
    /// `host=addr[,host=addr…]` (the debug-build test switch format).
    pub fn parse(v: &str) -> Upstream {
        Upstream {
            insecure_http: v
                .split(',')
                .filter_map(|e| {
                    let (h, a) = e.split_once('=')?;
                    Some((h.trim().to_ascii_lowercase(), a.trim().parse().ok()?))
                })
                .collect(),
        }
    }

    pub(crate) fn plain(&self, host: &str) -> Option<SocketAddr> {
        self.insecure_http
            .iter()
            .find(|(h, _)| h.eq_ignore_ascii_case(host))
            .map(|(_, a)| *a)
    }
}

/// Accepts connections forever, one thread each.
pub fn serve(listener: TcpListener, auth: Arc<dyn HttpAuthority>, up: Arc<Upstream>) {
    for conn in listener.incoming() {
        let Ok(conn) = conn else { continue };
        let (auth, up) = (auth.clone(), up.clone());
        std::thread::spawn(move || {
            let _ = handle(conn, &*auth, &up);
        });
    }
}

/// `/h/<host>[/path][?query]` -> (host, `/path?query`).
pub fn parse_route(target: &str) -> Option<(String, String)> {
    let rest = target.strip_prefix("/h/")?;
    let (host, path) = match rest.find(['/', '?']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let host = host.to_ascii_lowercase();
    if !valid_host(&host) || path.bytes().any(|b| b <= b' ' || b >= 0x7f) {
        return None;
    }
    let path = match path.chars().next() {
        None => "/".to_string(),
        Some('?') => format!("/{path}"),
        Some(_) => path.to_string(),
    };
    Some((host, path))
}

/// One whole request, for a caller that passes it on itself.
pub struct Request {
    pub method: String,
    /// Path and query, as sent.
    pub target: String,
    pub headers: Vec<(String, Vec<u8>)>,
    pub body: Vec<u8>,
}

/// Reads one request with a body of at most `max` bytes. `Err(status)` means answer with that status.
pub fn read_request<S: Read + Write>(c: &mut S, max: usize) -> io::Result<Result<Request, u16>> {
    let (head, mut raw) = match read_head(c)? {
        Ok(h) => h,
        Err(status) => return Ok(Err(status)),
    };
    let chunked = head.count("transfer-encoding") > 0;
    let lengths = head.count("content-length");
    if chunked
        && (lengths > 0
            || head.count("transfer-encoding") > 1
            || !head
                .header("transfer-encoding")
                .is_some_and(|v| v.eq_ignore_ascii_case(b"chunked")))
        || lengths > 1
    {
        return Ok(Err(400));
    }
    let length = match head.header("content-length") {
        None => 0,
        Some(v) => match std::str::from_utf8(v).ok().and_then(|v| v.parse().ok()) {
            Some(n) => n,
            None => return Ok(Err(400)),
        },
    };
    if length > max as u64 {
        return Ok(Err(413));
    }
    let mut body = Framer::new(chunked, length, true);
    if !body.done()
        && raw.is_empty()
        && head
            .header("expect")
            .is_some_and(|v| v.eq_ignore_ascii_case(b"100-continue"))
    {
        c.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
    }
    let mut buf = [0u8; 8192];
    loop {
        if body.feed(&raw).is_err() {
            return Ok(Err(400));
        }
        if body.decoded.len() > max {
            return Ok(Err(413));
        }
        if body.done() {
            break;
        }
        let n = c.read(&mut buf)?;
        if n == 0 {
            return Ok(Err(400));
        }
        raw = buf[..n].to_vec();
    }
    Ok(Ok(Request {
        method: head.method,
        target: head.path,
        headers: head.headers,
        body: body.decoded,
    }))
}

fn reply(c: &mut dyn Io, status: u16, msg: &str) -> io::Result<()> {
    write!(
        c,
        "HTTP/1.1 {status} {}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}\n",
        reason(status),
        msg.len() + 1
    )?;
    c.flush()
}

fn handle(mut c: TcpStream, auth: &dyn HttpAuthority, up: &Upstream) -> io::Result<()> {
    c.set_read_timeout(Some(IO_TIMEOUT))?;
    c.set_write_timeout(Some(IO_TIMEOUT))?;
    let (client, server) = (c.peer_addr()?, c.local_addr()?);
    let (head, pending) = match read_head(&mut c)? {
        Ok(x) => x,
        Err(code) => return reply(&mut c, code, "bad request"),
    };
    if head.method == "CONNECT" {
        return connect(c, &head, client, server, auth, up);
    }
    let Some((host, path)) = parse_route(&head.path) else {
        return reply(
            &mut c,
            404,
            "Locksmith HTTP relay: use http://127.0.0.1:<port>/h/<host>/<path>, or HTTPS_PROXY with `smith http ca install`",
        );
    };
    let ctx = Ctx {
        auth,
        up,
        client,
        server,
    };
    relay(&mut c, head, pending, &host, &path, &ctx)
}

/// Explicit-proxy mode (design D4): only for enabled hosts, TLS terminated locally.
fn connect(
    mut c: TcpStream,
    head: &Head,
    client: SocketAddr,
    server: SocketAddr,
    auth: &dyn HttpAuthority,
    up: &Upstream,
) -> io::Result<()> {
    let target = head.path.to_ascii_lowercase();
    let (host, port) = match target.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().unwrap_or(0)),
        None => (target.clone(), 443),
    };
    if port == 0 || !valid_host(&host) {
        return reply(&mut c, 400, "bad CONNECT target");
    }
    let cfg = match auth.intercept(&host, client, server) {
        Ok(cfg) => cfg,
        Err(d) => return reply(&mut c, d.status, &d.message),
    };
    c.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
    c.flush()?;
    let conn = rustls::ServerConnection::new(cfg).map_err(io::Error::other)?;
    let mut tls = rustls::StreamOwned::new(conn, c);
    let (head, pending) = match read_head(&mut tls)? {
        Ok(x) => x,
        Err(code) => return reply(&mut tls, code, "bad request"),
    };
    let upstream_host = if port == 443 {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    // origin-form, or absolute-form for this same host
    let path = match head.path.split_once("://") {
        Some((_, rest)) => match rest.find(['/', '?']) {
            Some(i) if rest[..i].eq_ignore_ascii_case(&upstream_host) => rest[i..].to_string(),
            None if rest.eq_ignore_ascii_case(&upstream_host) => "/".into(),
            _ => return reply(&mut tls, 400, "request host differs from the CONNECT host"),
        },
        None if head.path.starts_with('/') => head.path.clone(),
        None => return reply(&mut tls, 400, "bad request target"),
    };
    let ctx = Ctx {
        auth,
        up,
        client,
        server,
    };
    let r = relay(&mut tls, head, pending, &upstream_host, &path, &ctx);
    tls.conn.send_close_notify();
    let _ = tls.flush();
    r
}

struct Ctx<'a> {
    auth: &'a dyn HttpAuthority,
    up: &'a Upstream,
    client: SocketAddr,
    server: SocketAddr,
}

pub(crate) fn is_hop(l: &str) -> bool {
    matches!(
        l,
        "connection" | "keep-alive" | "proxy-connection" | "te" | "trailer" | "upgrade"
    ) || l.starts_with("proxy-")
}

fn basic_decode(v: &[u8]) -> Option<Vec<u8>> {
    let v = std::str::from_utf8(v).ok()?.trim();
    let (scheme, b64) = v.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    STANDARD.decode(b64.trim()).ok()
}

/// Header names listed in `Connection` (hop-by-hop by declaration).
fn conn_named(headers: &[(String, Vec<u8>)]) -> Vec<String> {
    headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("connection"))
        .flat_map(|(_, v)| {
            String::from_utf8_lossy(v)
                .split(',')
                .map(|s| s.trim().to_ascii_lowercase())
                .collect::<Vec<_>>()
        })
        .collect()
}

fn relay(
    c: &mut dyn Io,
    head: Head,
    pending: Vec<u8>,
    host: &str,
    path: &str,
    ctx: &Ctx<'_>,
) -> io::Result<()> {
    let found = locate(&head, path);
    let mut tokens: Vec<&str> = Vec::new();
    for (t, _) in &found {
        if !tokens.contains(&t.as_str()) {
            tokens.push(t);
        }
    }
    let token = match tokens.as_slice() {
        [] => {
            return reply(
                c,
                401,
                "Locksmith HTTP relay: no opaque token (lsk_…) in the request; get one with `smith token issue <KEY>`",
            );
        }
        [t] => t.to_string(),
        _ => return reply(c, 400, "more than one Locksmith token in the request"),
    };
    let places: Vec<Placement> = found.iter().map(|(_, p)| p.clone()).collect();
    let grant = match ctx.auth.authorize(&Attempt {
        token: &token,
        found: &places,
        host,
        client: ctx.client,
        server: ctx.server,
    }) {
        Ok(g) => g,
        Err(d) => return reply(c, d.status, &d.message),
    };
    if grant.secret.iter().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
        return reply(
            c,
            502,
            "the stored credential cannot be sent in an HTTP request",
        );
    }

    let chunked = head.header("transfer-encoding").is_some_and(|v| {
        String::from_utf8_lossy(v)
            .to_ascii_lowercase()
            .contains("chunked")
    });
    let len = match head.header("content-length") {
        None => 0,
        Some(v) if head.count("content-length") == 1 => {
            match std::str::from_utf8(v)
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
            {
                Some(n) => n,
                None => return reply(c, 400, "bad request"),
            }
        }
        Some(_) => return reply(c, 400, "bad request"),
    };
    let mut framer = Framer::new(chunked, len, false);
    let Ok(used) = framer.feed(&pending) else {
        return reply(c, 400, "bad request body");
    };
    let mut upstream = match connect_to(host, ctx.up.plain(host)) {
        Ok(u) => u,
        // The network guard (M10e D3): its message names no secret, only the host.
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            return reply(c, 403, &e.to_string());
        }
        Err(_) => return reply(c, 502, "upstream unavailable"),
    };
    let out = upstream_head(
        &head,
        host,
        path,
        &token,
        &grant.secret,
        &grant.placements,
        chunked,
    );
    if upstream.write_all(&out).is_err() || upstream.write_all(&pending[..used]).is_err() {
        return reply(c, 502, "upstream unavailable");
    }
    drop(out);
    if head
        .header("expect")
        .is_some_and(|v| v.eq_ignore_ascii_case(b"100-continue"))
        && !framer.done()
    {
        c.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
        c.flush()?;
    }
    let mut tmp = [0u8; 16384];
    while !framer.done() {
        let n = c.read(&mut tmp)?;
        if n == 0 {
            return Ok(());
        }
        let Ok(used) = framer.feed(&tmp[..n]) else {
            return Ok(());
        };
        upstream.write_all(&tmp[..used])?;
    }
    upstream.flush()?;

    let redactor = Redactor::new(&[Secret::new(grant.label.clone(), &grant.secret)]);
    drop(grant);
    let Ok(Some((resp, rest))) = read_resp(&mut *upstream) else {
        return reply(c, 502, "upstream unavailable");
    };
    respond(c, &head.method, resp, rest, upstream, &redactor)
}

#[cfg(test)]
mod tests;
