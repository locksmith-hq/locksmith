//! Streaming secret redactor (spec: output-redaction; design: m2-run-and-redact D1, D2).
//!
//! For every active secret we compile the plain value plus its common encodings into one
//! Aho-Corasick automaton and replace any match with `[REDACTED:<LABEL>]`. [`Stream`] does the
//! same over chunked output, so a secret split across writes is still caught.

pub mod binding;
pub mod doctor;
pub mod shapes;

use aho_corasick::{AhoCorasick, Input, MatchKind};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use data_encoding::{BASE32, BASE32_NOPAD, HEXLOWER, HEXUPPER};
use std::io::{Read, Write};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::time::Duration;
use zeroize::Zeroizing;

/// Values shorter than this only get plain-form matching (encoded forms would false-positive).
pub const MIN_ENCODED_LEN: usize = 8;

/// One secret to redact. `basic_auth_user` adds the `base64("user:" + value)` header form.
pub struct Secret {
    pub label: String,
    pub value: Zeroizing<Vec<u8>>,
    pub basic_auth_user: Option<String>,
}

impl Secret {
    pub fn new(label: impl Into<String>, value: &[u8]) -> Self {
        Self {
            label: label.into(),
            value: Zeroizing::new(value.to_vec()),
            basic_auth_user: None,
        }
    }
}

pub struct Redactor {
    // shortcut: aho-corasick keeps its own (non-zeroized) copy of the patterns; acceptable because
    // the redactor only lives inside the process that already holds the secrets.
    ac: Option<AhoCorasick>,
    patterns: Vec<Zeroizing<Vec<u8>>>,
    labels: Vec<Vec<u8>>, // replacement text per pattern
    names: Vec<String>,   // secret label per pattern (for `find`)
    max_len: usize,
}

/// The stable middle of `base64(zeros(k) ‖ v)`: only characters whose 6 bits come entirely from
/// `v`, so the pattern matches `v` at byte offset `k (mod 3)` inside any larger base64 stream.
fn base64_aligned(v: &[u8], k: usize, engine: &impl Engine) -> Option<Vec<u8>> {
    let mut buf = Zeroizing::new(vec![0u8; k]);
    buf.extend_from_slice(v);
    let enc = Zeroizing::new(engine.encode(&*buf).into_bytes());
    let start = (4 * k).div_ceil(3); // first char not touching the zero prefix
    let end = (8 * (k + v.len())) / 6; // chars fully inside the data
    (end > start).then(|| enc[start..end].to_vec())
}

fn percent(v: &[u8], upper: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(v.len() * 3);
    for &b in v {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b);
        } else if upper {
            out.extend_from_slice(format!("%{b:02X}").as_bytes());
        } else {
            out.extend_from_slice(format!("%{b:02x}").as_bytes());
        }
    }
    out
}

fn hex(v: &[u8], upper: bool) -> Vec<u8> {
    let enc = if upper { &HEXUPPER } else { &HEXLOWER };
    enc.encode(v).into_bytes()
}

/// RFC 4648 base32 (alphabet A-Z2-7) of the whole value; `pad` adds the `=` padding.
fn base32(v: &[u8], pad: bool, lower: bool) -> Vec<u8> {
    let enc = if pad { &BASE32 } else { &BASE32_NOPAD };
    let mut out = enc.encode(v).into_bytes();
    if lower {
        out.make_ascii_lowercase();
    }
    out
}

/// UTF-16 code units of the value: its characters when it is UTF-8, else its bytes as Latin-1.
fn utf16_units(v: &[u8]) -> Vec<u16> {
    match std::str::from_utf8(v) {
        Ok(t) => t.encode_utf16().collect(),
        Err(_) => v.iter().map(|&b| u16::from(b)).collect(),
    }
}

fn utf16(v: &[u8], big_endian: bool) -> Vec<u8> {
    utf16_units(v)
        .into_iter()
        .flat_map(|u| {
            if big_endian {
                u.to_be_bytes()
            } else {
                u.to_le_bytes()
            }
        })
        .collect()
}

/// `\uXXXX` for every UTF-16 unit (the form a JSON encoder emits with ASCII escaping forced).
fn json_u(v: &[u8], upper: bool) -> Vec<u8> {
    utf16_units(v)
        .into_iter()
        .flat_map(|u| {
            if upper {
                format!("\\u{u:04X}")
            } else {
                format!("\\u{u:04x}")
            }
            .into_bytes()
        })
        .collect()
}

/// `text` with each character that `table` names replaced.
fn escape(text: &str, table: &[(char, &str)]) -> Vec<u8> {
    let mut out = String::with_capacity(text.len() * 2);
    for c in text.chars() {
        match table.iter().find(|(from, _)| *from == c) {
            Some((_, to)) => out.push_str(to),
            None => out.push(c),
        }
    }
    out.into_bytes()
}

/// The value as HTML and XML writers escape it. They agree on `&` and `<` and differ on the rest, so each spelling
/// in use is a form: a page that shows the value back would else pass it on.
fn html_forms(text: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for gt in ["&gt;", ">"] {
        for quot in ["&quot;", "&#34;", "&#x22;", "\""] {
            for apos in ["&#39;", "&#x27;", "&#039;", "&apos;", "'"] {
                let mut table = vec![
                    ('&', "&amp;"),
                    ('<', "&lt;"),
                    ('>', gt),
                    ('"', quot),
                    ('\'', apos),
                ];
                out.push(escape(text, &table));
                // Some also escape what can end an attribute or start a tag, or a plus sign.
                table.extend([('/', "&#x2F;"), ('`', "&#x60;"), ('=', "&#x3D;")]);
                out.push(escape(text, &table));
                table.truncate(5);
                for plus in ["&#43;", "&#x2B;"] {
                    table.push(('+', plus));
                    out.push(escape(text, &table));
                    table.pop();
                }
            }
        }
    }
    // Every character as a number.
    let numbered = |f: fn(u32) -> String| {
        text.chars()
            .flat_map(|c| f(u32::from(c)).into_bytes())
            .collect::<Vec<u8>>()
    };
    out.push(numbered(|c| format!("&#{c};")));
    out.push(numbered(|c| format!("&#x{c:x};")));
    out.push(numbered(|c| format!("&#x{c:X};")));
    out
}

/// The inside of a JSON string from writers that make it safe inside HTML: they write some characters as `\\uXXXX`
/// and leave the others.
fn json_html_forms(json: &str) -> Vec<Vec<u8>> {
    const BASIC: &[char] = &['&', '<', '>'];
    const QUOTES: &[char] = &['&', '<', '>', '\''];
    const WIDE: &[char] = &['&', '<', '>', '\'', '+', '`'];
    let mut out = Vec::new();
    for set in [BASIC, QUOTES, WIDE] {
        for upper in [false, true] {
            let mut form = String::with_capacity(json.len() * 2);
            for c in json.chars() {
                match (set.contains(&c), upper) {
                    (true, true) => form.push_str(&format!("\\u{:04X}", u32::from(c))),
                    (true, false) => form.push_str(&format!("\\u{:04x}", u32::from(c))),
                    (false, _) => form.push(c),
                }
            }
            // The widest writers spell a quote as a number too.
            if set.len() == WIDE.len() {
                out.push(form.replace("\\\"", "\\u0022").into_bytes());
            }
            out.push(form.into_bytes());
        }
    }
    out
}

/// Every encoded form of one secret value (design D1).
fn forms(s: &Secret) -> Vec<Vec<u8>> {
    let v: &[u8] = &s.value;
    let mut out = vec![v.to_vec()];
    if v.len() < MIN_ENCODED_LEN {
        return out;
    }
    for k in 0..3 {
        out.extend(base64_aligned(v, k, &STANDARD_NO_PAD));
        out.extend(base64_aligned(v, k, &URL_SAFE_NO_PAD));
    }
    out.push(hex(v, false));
    out.push(hex(v, true));
    out.push(percent(v, true));
    out.push(percent(v, false));
    for (pad, lower) in [(true, false), (false, false), (true, true), (false, true)] {
        out.push(base32(v, pad, lower));
    }
    out.push(utf16(v, false));
    out.push(utf16(v, true));
    out.push(json_u(v, false));
    out.push(json_u(v, true));
    if let Ok(text) = std::str::from_utf8(v) {
        let json = serde_json::to_string(text).expect("string serializes");
        let inner = json.as_bytes()[1..json.len() - 1].to_vec();
        if inner.contains(&b'/') {
            out.push(
                String::from_utf8_lossy(&inner)
                    .replace('/', "\\/")
                    .into_bytes(),
            );
        }
        out.extend(json_html_forms(&json[1..json.len() - 1]));
        out.push(inner);
        out.extend(html_forms(text));
    }
    if let Some(user) = &s.basic_auth_user {
        let mut cred = Zeroizing::new(format!("{user}:").into_bytes());
        cred.extend_from_slice(v);
        out.push(STANDARD_NO_PAD.encode(&*cred).into_bytes());
    }
    out.sort();
    out.dedup();
    out.retain(|p| !p.is_empty());
    out
}

impl Redactor {
    pub fn new(secrets: &[Secret]) -> Self {
        let mut patterns = Vec::new();
        let mut labels = Vec::new();
        let mut names = Vec::new();
        for s in secrets {
            for p in forms(s) {
                patterns.push(Zeroizing::new(p));
                labels.push(format!("[REDACTED:{}]", s.label).into_bytes());
                names.push(s.label.clone());
            }
        }
        let max_len = patterns.iter().map(|p| p.len()).max().unwrap_or(0);
        let ac = (!patterns.is_empty()).then(|| {
            AhoCorasick::builder()
                .match_kind(MatchKind::LeftmostLongest)
                .build(patterns.iter().map(|p| p.as_slice()))
                .expect("patterns build")
        });
        Self {
            ac,
            patterns,
            labels,
            names,
            max_len,
        }
    }

    /// Every secret occurrence in `input` (any encoding the redactor knows): label and byte
    /// offset. Copies that overlap are each reported. Never returns the value.
    pub fn find(&self, input: &[u8]) -> Vec<(&str, usize)> {
        let mut hits = Vec::new();
        self.scan(input, input.len(), 0, |start, _, pattern| {
            hits.push((self.names[pattern].as_str(), start));
        });
        hits
    }

    /// Calls `hit(start, end, pattern)` for every match that starts before `cut` and reaches past
    /// the ones before it, in order of their start. The first `covered` bytes are already part of
    /// a match. A match may start inside the one before it: two copies can share bytes, so the
    /// search goes on from the next byte, not from the end of the match. Returns where the last
    /// match ends.
    fn scan(
        &self,
        buf: &[u8],
        cut: usize,
        covered: usize,
        mut hit: impl FnMut(usize, usize, usize),
    ) -> usize {
        let Some(ac) = &self.ac else { return covered };
        let mut end = covered;
        let mut from = 0;
        while from < cut {
            // Inside a match, look only as far as a pattern that starts there can reach.
            let inside = from < end;
            let limit = if inside {
                buf.len().min(end + self.max_len - 1)
            } else {
                buf.len()
            };
            match ac.find(Input::new(buf).range(from..limit)) {
                Some(m) if !inside || m.start() < end => {
                    if m.start() >= cut {
                        break;
                    }
                    if m.end() > end {
                        hit(m.start(), m.end(), m.pattern().as_usize());
                        end = m.end();
                    }
                    from = m.start() + 1;
                }
                _ if inside => from = end,
                _ => break,
            }
        }
        end
    }

    pub fn is_empty(&self) -> bool {
        self.ac.is_none()
    }

    /// Redact a complete buffer.
    pub fn redact_all(&self, input: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(input.len());
        self.emit(input, input.len(), &mut Open::default(), &mut out);
        out
    }

    /// Write `buf[..cut]` (redacted) into `out` and return how many bytes of `buf` are done with.
    /// A match that starts before `cut` is replaced whole; when it extends past `cut`, `open`
    /// keeps how far, and the bytes stay in the buffer because another copy may start in them.
    fn emit(&self, buf: &[u8], cut: usize, open: &mut Open, out: &mut Vec<u8>) -> usize {
        let mut pos = open.covered;
        let mut last = open.pattern;
        self.scan(buf, cut, open.covered, |start, end, pattern| {
            // A copy that overlaps the one before it joins its label, unless it is another secret.
            let joins = start < pos && last.is_some_and(|l| self.labels[l] == self.labels[pattern]);
            if start > pos {
                out.extend_from_slice(&buf[pos..start]);
            }
            if !joins {
                out.extend_from_slice(&self.labels[pattern]);
            }
            pos = end;
            last = Some(pattern);
        });
        open.pattern = last;
        if pos >= cut {
            open.covered = pos - cut;
            return cut;
        }
        open.covered = 0;
        let end = utf8_floor(buf, pos, cut);
        out.extend_from_slice(&buf[pos..end]);
        end
    }

    /// Length of the longest suffix of `held` that is a proper prefix of some pattern.
    fn pending_prefix_len(&self, held: &[u8]) -> usize {
        let top = held.len().min(self.max_len.saturating_sub(1));
        (1..=top)
            .rev()
            .find(|&k| {
                let suffix = &held[held.len() - k..];
                self.patterns
                    .iter()
                    .any(|p| p.len() > k && p.starts_with(suffix))
            })
            .unwrap_or(0)
    }

    pub fn stream(&self) -> Stream<'_> {
        Stream {
            r: self,
            held: Zeroizing::new(Vec::new()),
            open: Open::default(),
        }
    }
}

/// A match whose label is written while its last bytes are still held.
#[derive(Default)]
struct Open {
    /// How many of the first held bytes belong to it.
    covered: usize,
    pattern: Option<usize>,
}

const IDLE: Duration = Duration::from_millis(20);

/// Copies `src` to `dst` through one redaction stream; flushes held bytes after 20 ms of quiet.
pub fn relay(mut src: impl Read + Send, mut dst: impl Write, r: &Redactor) {
    let (tx, rx) = channel::<Vec<u8>>();
    std::thread::scope(|s| {
        s.spawn(move || {
            let mut buf = [0u8; 8192];
            loop {
                match src.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tx.send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                }
            }
        });
        let mut st = r.stream();
        let mut emit = |b: Vec<u8>| {
            if !b.is_empty() {
                let _ = dst.write_all(&b).and_then(|_| dst.flush());
            }
        };
        loop {
            match rx.recv_timeout(IDLE) {
                Ok(c) => emit(st.push(&c)),
                Err(RecvTimeoutError::Timeout) => emit(st.flush_idle()),
                Err(RecvTimeoutError::Disconnected) => {
                    emit(st.finish());
                    return;
                }
            }
        }
    });
}

/// Back `cut` up so it does not split a UTF-8 code point (never below `floor`).
fn utf8_floor(buf: &[u8], floor: usize, cut: usize) -> usize {
    let mut c = cut;
    while c > floor && c < buf.len() && (buf[c] & 0b1100_0000) == 0b1000_0000 && cut - c < 3 {
        c -= 1;
    }
    if c < buf.len() && (buf[c] & 0b1100_0000) == 0b1000_0000 {
        cut
    } else {
        c
    }
}

/// Incremental redaction over chunked output. Bytes that could still be the start of a secret are
/// held back until more data, [`Stream::flush_idle`], or [`Stream::finish`] resolves them.
pub struct Stream<'a> {
    r: &'a Redactor,
    held: Zeroizing<Vec<u8>>,
    open: Open,
}

impl Stream<'_> {
    /// Feed a chunk; returns what is safe to show now.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        self.held.extend_from_slice(chunk);
        let carry = self.r.max_len.saturating_sub(1);
        let cut = self.held.len().saturating_sub(carry);
        self.drain_to(cut)
    }

    /// Call when the source has been quiet (~20 ms): emit everything except a trailing partial
    /// match candidate, so prompts without a newline appear promptly.
    pub fn flush_idle(&mut self) -> Vec<u8> {
        let keep = self.r.pending_prefix_len(&self.held);
        let cut = self.held.len() - keep;
        self.drain_to(cut)
    }

    /// End of stream: emit everything (redacted).
    pub fn finish(mut self) -> Vec<u8> {
        self.drain_to(self.held.len())
    }

    fn drain_to(&mut self, cut: usize) -> Vec<u8> {
        let mut out = Vec::new();
        if cut == 0 {
            return out;
        }
        let used = self.r.emit(&self.held, cut, &mut self.open, &mut out);
        self.held.drain(..used);
        out
    }
}

#[cfg(test)]
mod tests;
