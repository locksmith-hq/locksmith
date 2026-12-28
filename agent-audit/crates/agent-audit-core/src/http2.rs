//! HTTP/2 as text: most programs send their web requests in this binary form, with the headers compressed (RFC 9113 and
//! RFC 7541). A recording should say `POST /graphql` and to whom, and a secret in a header must be found before it is
//! written. One direction of one connection each; whatever cannot be followed is left out rather than guessed.
use std::collections::VecDeque;
use std::sync::LazyLock;

/// What a client says first.
pub const BEGIN: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
/// A frame that must be read whole, and the headers of one request: far longer than any honest one.
const MOST: usize = 256 * 1024;
/// Text of one block of headers. A few bytes can name a long header again and again.
const TEXT: usize = 64 * 1024;

type Header = (Vec<u8>, Vec<u8>);

#[derive(Default)]
struct Names {
    /// The newest first.
    own: VecDeque<Header>,
    size: usize,
    most: Option<usize>,
}

impl Names {
    fn get(&self, i: usize) -> Option<(&[u8], &[u8])> {
        let i = i.checked_sub(1)?;
        if let Some((k, v)) = KNOWN.get(i) {
            return Some((k.as_bytes(), v.as_bytes()));
        }
        let (k, v) = self.own.get(i - KNOWN.len())?;
        Some((k, v))
    }

    fn fit(&mut self) {
        while self.size > self.most.unwrap_or(4096) {
            let Some((k, v)) = self.own.pop_back() else {
                break;
            };
            self.size -= k.len() + v.len() + 32;
        }
    }

    fn add(&mut self, h: Header) {
        self.size += h.0.len() + h.1.len() + 32;
        self.own.push_front(h);
        self.fit();
    }

    /// `None`: this is no block of headers, and nothing that follows can be understood.
    fn read(&mut self, mut b: &[u8]) -> Option<Vec<Header>> {
        let (mut out, mut long) = (vec![], 0);
        while let Some(&first) = b.first() {
            let bits = match first {
                0x80.. => 7,
                0x40.. => 6,
                0x20.. => {
                    let most = number(&mut b, 5)?;
                    self.most = Some(most).filter(|m| *m <= MOST);
                    self.most?;
                    self.fit();
                    continue;
                }
                _ => 4,
            };
            let i = number(&mut b, bits)?;
            let mut tell = |k: &[u8], v: &[u8]| {
                long += k.len() + v.len() + 4;
                if long <= TEXT {
                    out.push((k.to_vec(), v.to_vec()));
                }
            };
            if bits == 7 {
                let (k, v) = self.get(i)?;
                tell(k, v);
                continue;
            }
            let k = match i {
                0 => string(&mut b)?,
                i => self.get(i)?.0.to_vec(),
            };
            let v = string(&mut b)?;
            tell(&k, &v);
            if bits == 6 {
                self.add((k, v));
            }
        }
        Some(out)
    }
}

fn number(b: &mut &[u8], bits: u32) -> Option<usize> {
    let mask = (1 << bits) - 1;
    let mut n = usize::from(*b.split_off_first()? & mask);
    if n < usize::from(mask) {
        return Some(n);
    }
    for shift in [0, 7, 14, 21] {
        let more = *b.split_off_first()?;
        n += usize::from(more & 0x7f) << shift;
        if more < 0x80 {
            return Some(n);
        }
    }
    None
}

fn string(b: &mut &[u8]) -> Option<Vec<u8>> {
    let packed = b.first()? & 0x80 != 0;
    let long = number(b, 7)?;
    let s = b.split_off(..long)?;
    if packed { unpack(s) } else { Some(s.to_vec()) }
}

/// The letters by the length of their code. Codes of one length follow each other, so the lengths say it all.
static LETTERS: LazyLock<Vec<Vec<u8>>> = LazyLock::new(|| {
    let mut by = vec![vec![]; 31];
    for (letter, long) in (0..=255).zip(LONG) {
        by[usize::from(long)].push(letter);
    }
    by
});

fn unpack(s: &[u8]) -> Option<Vec<u8>> {
    let mut out = vec![];
    // The code so far, how long it is, and the first code of that length.
    let (mut code, mut long, mut first) = (0_usize, 0, 0);
    for byte in s {
        for bit in (0..8).rev() {
            code = code << 1 | usize::from(byte >> bit & 1);
            long += 1;
            first <<= 1;
            let of = LETTERS.get(long)?;
            if let Some(letter) = code.checked_sub(first).and_then(|i| of.get(i)) {
                out.push(*letter);
                (code, long, first) = (0, 0, 0);
            } else {
                first += of.len();
            }
        }
    }
    // The last byte is filled up with ones.
    (long < 8 && code + 1 == 1 << long).then_some(out)
}

/// What belongs to one request, or to the answer to it: many share a connection. What could not be followed is only
/// counted, under no stream.
#[derive(Default)]
pub struct Part {
    pub stream: u32,
    /// With what was not seen.
    pub size: u64,
    pub text: Vec<u8>,
}

/// What the bytes that come next are.
enum At {
    /// The start of a frame, or one that is read whole.
    Frame,
    /// The content of a request or an answer: so many bytes of it, and then so many that only fill up.
    Data { left: usize, fill: usize },
    /// Not followed any more.
    Lost,
}

pub struct Http2 {
    names: Names,
    at: At,
    buf: Vec<u8>,
    /// A block of headers whose end has not come.
    block: Option<Vec<u8>>,
    /// Bytes of the last call that were not seen.
    missing: usize,
    /// Whose content or headers are read now.
    stream: u32,
}

impl Default for Http2 {
    fn default() -> Self {
        Self {
            names: Names::default(),
            at: At::Frame,
            buf: vec![],
            block: None,
            missing: 0,
            stream: 0,
        }
    }
}

impl Http2 {
    /// The next bytes as text. `size`: how many there were in the call, of which this may be only the beginning; 0 when
    /// they go on from the piece before.
    pub fn take(&mut self, data: &[u8], size: u64) -> Vec<Part> {
        if size > 0 {
            self.skip();
            self.missing = usize::try_from(size).unwrap_or(usize::MAX);
        }
        self.missing = self.missing.saturating_sub(data.len());
        let (mut b, mut out) = (data, vec![]);
        while !b.is_empty() {
            match &mut self.at {
                At::Lost => break,
                At::Data { left, fill } => {
                    let n = b.len().min(*left);
                    part(&mut out, self.stream).text.extend(&b[..n]);
                    *left -= n;
                    b = &b[n..];
                    let n = b.len().min(*fill);
                    *fill -= n;
                    b = &b[n..];
                    if (*left, *fill) == (0, 0) {
                        self.at = At::Frame;
                    }
                }
                At::Frame => {
                    // Its length first, then whole; of content only the beginning.
                    let need = self.need();
                    let n = b.len().min(need - self.buf.len());
                    self.buf.extend(&b[..n]);
                    b = &b[n..];
                    if self.buf.len() == self.need() && self.frame(&mut out).is_none() {
                        self.at = At::Lost;
                    }
                }
            }
        }
        if matches!(self.at, At::Lost) {
            part(&mut out, 0).size += size;
        }
        out
    }

    /// Goes over what was not seen, when it was only content.
    fn skip(&mut self) {
        let missing = std::mem::take(&mut self.missing);
        match &mut self.at {
            _ if missing == 0 => {}
            At::Data { left, fill } if missing <= *left + *fill => {
                let n = missing.min(*left);
                *left -= n;
                *fill -= missing - n;
                if (*left, *fill) == (0, 0) {
                    self.at = At::Frame;
                }
            }
            _ => self.at = At::Lost,
        }
    }

    fn long(&self) -> usize {
        self.buf[..3]
            .iter()
            .fold(0, |n, b| n << 8 | usize::from(*b))
    }

    fn need(&self) -> usize {
        if self.buf.len() < 9 {
            return 9;
        }
        match self.buf[3] {
            // Content, whose first byte can say how much only fills up.
            0 => 9 + usize::from(self.buf[4] & 8 != 0 && self.long() > 0),
            _ => 9 + self.long(),
        }
    }

    fn frame(&mut self, out: &mut Vec<Part>) -> Option<()> {
        let (kind, flags, long) = (self.buf[3], self.buf[4], self.long());
        if kind != 0 && long > MOST {
            return None;
        }
        // Only a block of headers can go on, and nothing comes between.
        if self.block.is_some() != (kind == 9) {
            return None;
        }
        let buf = std::mem::take(&mut self.buf);
        self.stream = u32::from_be_bytes([buf[5] & 0x7f, buf[6], buf[7], buf[8]]);
        let mut b = &buf[9..];
        let filled = matches!(kind, 0 | 1 | 5) && flags & 8 != 0;
        let fill = match filled {
            true => usize::from(*b.split_off_first()?),
            false => 0,
        };
        match kind {
            0 => {
                let left = (long - usize::from(filled)).checked_sub(fill)?;
                if long > usize::from(filled) {
                    self.at = At::Data { left, fill };
                    part(out, self.stream).size += left as u64;
                }
                return Some(());
            }
            1 if flags & 0x20 != 0 => b = b.get(5..)?,
            5 => b = b.get(4..)?,
            1 | 9 => {}
            _ => return Some(()),
        }
        let block = self.block.get_or_insert_default();
        block.extend(b.get(..b.len().checked_sub(fill)?)?);
        if block.len() > MOST {
            return None;
        }
        if flags & 4 != 0 {
            let headers = self.names.read(&self.block.take()?)?;
            let part = part(out, self.stream);
            part.size += long as u64;
            write(&headers, &mut part.text);
        }
        Some(())
    }
}

fn part(out: &mut Vec<Part>, stream: u32) -> &mut Part {
    let at = out.iter().position(|p| p.stream == stream);
    let at = at.unwrap_or_else(|| {
        out.push(Part {
            stream,
            ..Part::default()
        });
        out.len() - 1
    });
    &mut out[at]
}

/// As the older form of the protocol writes them.
fn write(headers: &[Header], out: &mut Vec<u8>) {
    let of = |name: &str| headers.iter().find(|h| h.0 == name.as_bytes());
    if let Some((_, method)) = of(":method") {
        let path = of(":path").or_else(|| of(":authority"));
        out.extend(method);
        out.push(b' ');
        out.extend(path.map_or(&b"/"[..], |p| &p.1));
        out.extend(b" HTTP/2\r\n");
        if let Some((_, host)) = of(":authority") {
            out.extend(b"host: ");
            out.extend(host);
            out.extend(b"\r\n");
        }
    } else if let Some((_, status)) = of(":status") {
        out.extend(b"HTTP/2 ");
        out.extend(status);
        out.extend(b"\r\n");
    }
    for (k, v) in headers.iter().filter(|h| !h.0.starts_with(b":")) {
        out.extend(k);
        out.extend(b": ");
        out.extend(v);
        out.extend(b"\r\n");
    }
    out.extend(b"\r\n");
}

/// Headers both sides know from the start (RFC 7541, appendix A).
const KNOWN: [(&str, &str); 61] = [
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
];

/// How many bits the code of each letter has (RFC 7541, appendix B).
#[rustfmt::skip]
const LONG: [u8; 256] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28,
    6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10,
    13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6,
    15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28,
    20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24,
    22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
    26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27,
    20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
];

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let s: Vec<u8> = s.bytes().filter(|b| *b != b' ').collect();
        let pair = |p: &[u8; 2]| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap();
        s.as_chunks::<2>().0.iter().map(pair).collect()
    }
    fn frame(kind: u8, flags: u8, body: &[u8]) -> Vec<u8> {
        let mut f = (body.len() as u32).to_be_bytes()[1..].to_vec();
        f.extend([kind, flags, 0, 0, 0, 1]);
        f.extend(body);
        f
    }
    fn text(h: &mut Http2, b: &[u8]) -> String {
        all(h.take(b, b.len() as u64))
    }
    fn all(parts: Vec<Part>) -> String {
        let text = parts.into_iter().flat_map(|p| p.text).collect();
        String::from_utf8(text).unwrap()
    }
    /// The three requests of RFC 7541, C.4: compressed, and each one leans on those before.
    const ASKS: [&str; 3] = [
        "8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff",
        "8286 84be 5886 a8eb 1064 9cbf",
        "8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf",
    ];

    #[test]
    fn requests_and_what_they_send_are_text() {
        let mut h = Http2::default();
        assert_eq!(text(&mut h, &frame(4, 0, &[0; 6])), "", "settings");
        assert_eq!(
            text(&mut h, &frame(1, 4, &hex(ASKS[0]))),
            "GET / HTTP/2\r\nhost: www.example.com\r\n\r\n"
        );
        assert_eq!(
            text(&mut h, &frame(1, 4, &hex(ASKS[1]))),
            "GET / HTTP/2\r\nhost: www.example.com\r\ncache-control: no-cache\r\n\r\n"
        );
        // In two frames, with a priority, and filled up.
        let whole = hex(ASKS[2]);
        let mut first = vec![2, 0, 0, 0, 0, 0];
        first.extend(&whole[..9]);
        first.extend([0, 0]);
        assert_eq!(text(&mut h, &frame(1, 0x28, &first)), "");
        assert_eq!(
            text(&mut h, &frame(9, 4, &whole[9..])),
            "GET /index.html HTTP/2\r\nhost: www.example.com\r\ncustom-key: custom-value\r\n\r\n"
        );
        assert_eq!(text(&mut h, &frame(0, 0, b"{\"a\":1}")), "{\"a\":1}");
        assert_eq!(text(&mut h, &frame(0, 8, b"\x02body\0\0")), "body");
        assert_eq!(text(&mut h, &frame(0, 1, b"")), "");
        assert_eq!(text(&mut h, &frame(0, 1, b"end")), "end");
    }

    #[test]
    fn answers_are_text_also_byte_by_byte() {
        // RFC 7541, C.6.1.
        let answer = "4882 6402 5885 aec3 771a 4b61 96d0 7abe 9410 54d4 44a8 2005 9504 0b81 66e0 82a6 2d1b ff6e
            919d 29ad 1718 63c7 8f0b 97c8 e9ae 82ae 43d3";
        let answer: String = answer.split_whitespace().collect();
        let mut bytes = frame(1, 4, &hex(&answer));
        bytes.extend(frame(0, 1, b"moved"));
        let mut h = Http2::default();
        let got: Vec<Part> = bytes.iter().flat_map(|b| h.take(&[*b], 1)).collect();
        assert_eq!(got.iter().map(|p| p.size).sum::<u64>(), 54 + 5);
        assert_eq!(
            all(got),
            "HTTP/2 302\r\ncache-control: private\r\ndate: Mon, 21 Oct 2013 20:13:21 GMT\r\n\
             location: https://www.example.com\r\n\r\nmoved"
        );
    }

    #[test]
    fn content_that_was_not_seen_whole_does_not_end_it() {
        let ask = frame(1, 4, &hex(ASKS[0]));
        let mut h = Http2::default();
        let body = frame(0, 0, &[b'x'; 100]);
        // 50 of 109 bytes, in two pieces.
        let got = h.take(&body[..30], 109);
        assert_eq!((got[0].text.len(), got[0].size), (21, 100));
        assert_eq!(h.take(&body[30..50], 0)[0].text.len(), 20);
        assert!(text(&mut h, &ask).contains("host: www.example.com"));
        // Of headers it does.
        let mut h = Http2::default();
        assert!(h.take(&ask[..12], ask.len() as u64).is_empty());
        assert_eq!(text(&mut h, &ask), "");
    }

    #[test]
    fn broken_or_hostile_bytes_are_no_text() {
        let cases: [&[u8]; 8] = [
            &frame(1, 4, &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
            &frame(1, 4, &[0xc0]),
            &frame(1, 4, &[0x3f, 0xff, 0xff, 0x7f]),
            &frame(1, 4, &[0, 0x81, 0]),
            &frame(9, 4, &[0x82]),
            &frame(0, 8, &[9, 1]),
            &frame(1, 0x24, &[1]),
            &[0xff, 0xff, 0xff, 1, 4, 0, 0, 0, 1],
        ];
        for c in cases {
            let mut h = Http2::default();
            let mut long = c.to_vec();
            long.extend(vec![7; 2 * MOST]);
            assert_eq!(text(&mut h, &long), "", "{:?}", &c[..9]);
            assert_eq!(text(&mut h, &frame(1, 4, &[0x82])), "", "it stays lost");
        }
        // One long header, named again with a single byte each time.
        let mut b = vec![0x40, 1, b'k', 0x7f, 0xe1, 0x16];
        b.extend([b'v'; 3040]);
        b.extend([0xbe; 60_000]);
        let mut h = Http2::default();
        assert!(text(&mut h, &frame(1, 4, &b)).len() < 2 * TEXT);
    }

    #[test]
    fn requests_that_share_a_connection_are_told_apart() {
        let of = |stream: u8, mut f: Vec<u8>| {
            f[8] = stream;
            f
        };
        let mut b = of(1, frame(1, 4, &hex(ASKS[0])));
        b.extend(of(3, frame(1, 4, &hex(ASKS[1]))));
        b.extend(of(1, frame(0, 0, b"one")));
        b.extend(of(3, frame(0, 0, b"three")));
        b.extend(of(1, frame(0, 1, b", the end")));
        let got = Http2::default().take(&b, b.len() as u64);
        assert_eq!((got.len(), got[0].stream, got[1].stream), (2, 1, 3));
        assert!(got[0].text.ends_with(b"\r\n\r\none, the end"));
        assert!(got[1].text.ends_with(b"no-cache\r\n\r\nthree"));
    }
}
