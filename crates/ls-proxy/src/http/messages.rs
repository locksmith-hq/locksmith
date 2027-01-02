//! Reading a request and an answer, and putting the secret in and taking it out.

use super::*;

/// Every (token, placement) in the request's headers and query.
pub(super) fn locate(head: &Head, path: &str) -> Vec<(String, Placement)> {
    let mut out = Vec::new();
    for (n, v) in &head.headers {
        let l = n.to_ascii_lowercase();
        if is_hop(&l) || l == "host" {
            continue;
        }
        if l == "authorization" {
            if let Some(dec) = basic_decode(v) {
                out.extend(find_tokens(&dec).into_iter().map(|t| (t, Placement::Basic)));
            }
            out.extend(find_tokens(v).into_iter().map(|t| (t, Placement::Bearer)));
        } else {
            let p = Placement::Header(l);
            out.extend(find_tokens(v).into_iter().map(|t| (t, p.clone())));
        }
    }
    if let Some((_, q)) = path.split_once('?') {
        for kv in q.split('&') {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            let p = Placement::Query(k.to_string());
            out.extend(
                find_tokens(v.as_bytes())
                    .into_iter()
                    .map(|t| (t, p.clone())),
            );
        }
    }
    out
}

pub(super) fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn replace(hay: &[u8], needle: &[u8], with: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(hay.len() + with.len()));
    let mut i = 0;
    while i < hay.len() {
        if hay[i..].starts_with(needle) {
            out.extend_from_slice(with);
            i += needle.len();
        } else {
            out.push(hay[i]);
            i += 1;
        }
    }
    out
}

fn percent(v: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(v.len() * 3));
    for &b in v {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b);
        } else {
            out.extend_from_slice(format!("%{b:02X}").as_bytes());
        }
    }
    out
}

/// The header value with the token swapped, when this header is one of the placements.
fn swap_header(
    l: &str,
    v: &[u8],
    token: &[u8],
    secret: &[u8],
    places: &[Placement],
) -> Zeroizing<Vec<u8>> {
    if l == "authorization" {
        if places.contains(&Placement::Basic)
            && let Some(dec) = basic_decode(v).map(Zeroizing::new)
            && contains(&dec, token)
        {
            let swapped = replace(&dec, token, secret);
            let enc = Zeroizing::new(STANDARD.encode(&*swapped));
            let mut out = Zeroizing::new(b"Basic ".to_vec());
            out.extend_from_slice(enc.as_bytes());
            return out;
        }
        if places.contains(&Placement::Bearer) && contains(v, token) {
            return replace(v, token, secret);
        }
    } else if places.contains(&Placement::Header(l.to_string())) && contains(v, token) {
        return replace(v, token, secret);
    }
    Zeroizing::new(v.to_vec())
}

fn swap_query(path: &str, token: &[u8], secret: &[u8], places: &[Placement]) -> Zeroizing<Vec<u8>> {
    let Some((p, q)) = path.split_once('?') else {
        return Zeroizing::new(path.as_bytes().to_vec());
    };
    let mut out = Zeroizing::new(p.as_bytes().to_vec());
    out.push(b'?');
    for (i, kv) in q.split('&').enumerate() {
        if i > 0 {
            out.push(b'&');
        }
        match kv.split_once('=') {
            Some((k, v))
                if places.contains(&Placement::Query(k.to_string()))
                    && contains(v.as_bytes(), token) =>
            {
                out.extend_from_slice(k.as_bytes());
                out.push(b'=');
                out.extend_from_slice(&replace(v.as_bytes(), token, &percent(secret)));
            }
            _ => out.extend_from_slice(kv.as_bytes()),
        }
    }
    out
}

/// The upstream request head: credential swapped into its placements, hop-by-hop headers and
/// the client's `Host` dropped, our own `Accept-Encoding` (so the body can be cleansed).
pub(super) fn upstream_head(
    head: &Head,
    host: &str,
    path: &str,
    token: &str,
    secret: &[u8],
    places: &[Placement],
    chunked: bool,
) -> Zeroizing<Vec<u8>> {
    let tok = token.as_bytes();
    let mut out = Zeroizing::new(Vec::with_capacity(1024));
    out.extend_from_slice(head.method.as_bytes());
    out.push(b' ');
    out.extend_from_slice(&swap_query(path, tok, secret, places));
    out.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    out.extend_from_slice(host.as_bytes());
    out.extend_from_slice(b"\r\nConnection: close\r\nAccept-Encoding: gzip, deflate, br, zstd\r\n");
    let named = conn_named(&head.headers);
    for (n, v) in &head.headers {
        let l = n.to_ascii_lowercase();
        if is_hop(&l)
            || named.contains(&l)
            || matches!(l.as_str(), "host" | "expect" | "accept-encoding")
            || (chunked && l == "content-length")
        {
            continue;
        }
        out.extend_from_slice(n.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(&swap_header(&l, v, tok, secret, places));
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

pub(super) struct Resp {
    status: u16,
    reason: String,
    headers: Vec<(String, Vec<u8>)>,
}

impl Resp {
    fn header(&self, name: &str) -> Option<String> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| String::from_utf8_lossy(v).trim().to_ascii_lowercase())
    }

    /// Every coding named by all `name` headers, in order (`gzip, br` and two `gzip` lines alike).
    fn codings(&self, name: &str) -> Vec<String> {
        self.headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .flat_map(|(_, v)| {
                String::from_utf8_lossy(v)
                    .split(',')
                    .map(|c| c.trim().to_ascii_lowercase())
                    .filter(|c| !c.is_empty())
                    .collect::<Vec<_>>()
            })
            .collect()
    }
}

/// Reads the final (non-1xx) response head and any body bytes already read.
pub(super) fn read_resp(up: &mut dyn Io) -> io::Result<Option<(Resp, Vec<u8>)>> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    loop {
        let mut hs = [httparse::EMPTY_HEADER; 128];
        let mut r = httparse::Response::new(&mut hs);
        match r.parse(&buf) {
            Ok(httparse::Status::Complete(n)) => {
                let code = r.code.unwrap_or(502);
                if (100..200).contains(&code) {
                    if code == 101 {
                        return Ok(None);
                    }
                    buf.drain(..n);
                    continue;
                }
                let resp = Resp {
                    status: code,
                    reason: r.reason.unwrap_or("").to_string(),
                    headers: r
                        .headers
                        .iter()
                        .map(|h| (h.name.to_string(), h.value.to_vec()))
                        .collect(),
                };
                return Ok(Some((resp, buf[n..].to_vec())));
            }
            Ok(httparse::Status::Partial) => {}
            Err(_) => return Ok(None),
        }
        if buf.len() >= 64 * 1024 {
            return Ok(None);
        }
        let n = up.read(&mut tmp)?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

/// The upstream body without its framing: Content-Length, chunked, or until EOF.
struct Body {
    up: Box<dyn Io>,
    framer: Option<Framer>,
    raw: Vec<u8>,
    out: Vec<u8>,
    pos: usize,
}

impl Read for Body {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.pos < self.out.len() {
                let n = buf.len().min(self.out.len() - self.pos);
                buf[..n].copy_from_slice(&self.out[self.pos..self.pos + n]);
                self.pos += n;
                return Ok(n);
            }
            self.out.clear();
            self.pos = 0;
            let data = if self.raw.is_empty() {
                if self.framer.as_ref().is_some_and(Framer::done) {
                    return Ok(0);
                }
                let mut tmp = vec![0u8; 16384];
                let n = match self.up.read(&mut tmp) {
                    // A TLS close without close_notify ends an EOF-delimited body.
                    Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => 0,
                    r => r?,
                };
                if n == 0 {
                    return match self.framer {
                        None => Ok(0),
                        Some(_) => Err(io::ErrorKind::UnexpectedEof.into()),
                    };
                }
                tmp.truncate(n);
                tmp
            } else {
                std::mem::take(&mut self.raw)
            };
            match &mut self.framer {
                None => self.out = data,
                Some(f) => {
                    f.feed(&data)
                        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad framing"))?;
                    self.out = std::mem::take(&mut f.decoded);
                }
            }
        }
    }
}

/// Records whether the body ended with an error (then the client gets no final chunk).
struct Guard<R> {
    inner: R,
    failed: Arc<AtomicBool>,
}

impl<R: Read> Read for Guard<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf).inspect_err(|_| {
            self.failed.store(true, Ordering::SeqCst);
        })
    }
}

struct Chunked<'a>(&'a mut dyn Io);

impl Write for Chunked<'_> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if b.is_empty() {
            return Ok(0);
        }
        write!(self.0, "{:x}\r\n", b.len())?;
        self.0.write_all(b)?;
        self.0.write_all(b"\r\n")?;
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

/// Response cleansing (design D3): headers redacted, body decoded, redacted as a stream and
/// re-sent chunked with identity encoding, so streaming (SSE) responses still stream.
pub(super) fn respond(
    c: &mut dyn Io,
    method: &str,
    resp: Resp,
    rest: Vec<u8>,
    up: Box<dyn Io>,
    redactor: &Redactor,
) -> io::Result<()> {
    let no_body = method.eq_ignore_ascii_case("HEAD") || matches!(resp.status, 204 | 304);
    // Fail closed on anything but one known content-coding and plain chunked framing: a body
    // still encoded after our decoding (stacked or repeated codings, `Transfer-Encoding: gzip`)
    // would reach the client unredacted, and the client can decode it (gate A3b).
    let coding = match resp.codings("content-encoding").as_slice() {
        [] => String::new(),
        [one] => one.clone(),
        _ => return reply(c, 502, "upstream used stacked content-encodings"),
    };
    let chunked = match resp.codings("transfer-encoding").as_slice() {
        [] => false,
        [one] if one == "chunked" => true,
        _ => return reply(c, 502, "upstream used an unsupported transfer-encoding"),
    };
    let len = resp
        .header("content-length")
        .and_then(|v| v.parse::<u64>().ok());
    let empty = no_body || (!chunked && len == Some(0));
    let framer = match (chunked, len) {
        (true, _) => Some(Framer::new(true, 0, true)),
        (false, Some(n)) => Some(Framer::new(false, n, true)),
        (false, None) => None,
    };
    let body = Body {
        up,
        framer,
        raw: rest,
        out: Vec::new(),
        pos: 0,
    };
    let src: Box<dyn Read + Send> = match coding.as_str() {
        _ if empty => Box::new(io::empty()),
        "" | "identity" => Box::new(body),
        "gzip" | "x-gzip" => Box::new(flate2::read::MultiGzDecoder::new(body)),
        "deflate" => Box::new(flate2::read::ZlibDecoder::new(body)),
        "br" => Box::new(brotli_decompressor::Decompressor::new(body, 8192)),
        "zstd" => match ruzstd::decoding::StreamingDecoder::new(body) {
            Ok(d) => Box::new(d),
            Err(_) => return reply(c, 502, "upstream sent a bad zstd body"),
        },
        // Fail closed: a body we cannot decode cannot be cleansed.
        _ => return reply(c, 502, "upstream used an unsupported content-encoding"),
    };
    let named = conn_named(&resp.headers);
    let mut out = format!("HTTP/1.1 {} {}\r\n", resp.status, resp.reason).into_bytes();
    for (n, v) in &resp.headers {
        let l = n.to_ascii_lowercase();
        if is_hop(&l)
            || named.contains(&l)
            || matches!(
                l.as_str(),
                "transfer-encoding" | "content-length" | "content-encoding"
            )
        {
            continue;
        }
        out.extend_from_slice(n.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(&redactor.redact_all(v));
        out.extend_from_slice(b"\r\n");
    }
    if no_body {
        out.extend_from_slice(b"Connection: close\r\n\r\n");
        c.write_all(&out)?;
        return c.flush();
    }
    out.extend_from_slice(b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
    c.write_all(&out)?;
    c.flush()?;
    let failed = Arc::new(AtomicBool::new(false));
    let src = Guard {
        inner: src,
        failed: failed.clone(),
    };
    ls_redact::relay(src, Chunked(&mut *c), redactor);
    if failed.load(Ordering::SeqCst) {
        return Ok(()); // truncated: no final chunk, so the client sees an incomplete body
    }
    c.write_all(b"0\r\n\r\n")?;
    c.flush()
}
