//! Messages of a WebSocket (RFC 6455), packed or not (RFC 7692). Codex speaks with its model in this way when it can: each
//! question is a message, and so is each piece of an answer. What it takes to follow one, and the test with packed
//! messages, is after `http_parser.rs` of AgentSight (MIT, see `THIRD_PARTY.md`).
use crate::http2::Part;
use miniz_oxide::inflate::stream::{InflateState, inflate};
use miniz_oxide::{DataFormat, MZFlush};

/// One message unpacks to no more than this. The rest is only gone over.
const MOST: usize = 4 << 20;

enum At {
    Head,
    /// So many bytes of the message, or of a frame that is none.
    Data {
        left: usize,
        control: bool,
    },
    Lost,
}

/// One direction.
struct Way {
    at: At,
    head: Vec<u8>,
    mask: Option<[u8; 4]>,
    /// Bytes of this frame so far, for the mask.
    n: usize,
    /// Whether this frame ends its message, and whether the message is packed.
    last: bool,
    packed: bool,
    /// Packed messages point back at the ones before, unless both sides agreed to begin anew each time.
    inflate: Box<InflateState>,
    anew: bool,
    /// Text of this message so far.
    long: usize,
    missing: usize,
}

/// A connection after both sides agreed on it.
pub struct WebSocket {
    ways: [Way; 2],
    /// Where it was opened, for a person to read.
    path: String,
    /// How many questions there were, and the last one with an answer.
    asked: u32,
    answered: u32,
}

fn line<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    let lines = head.split("\r\n").filter_map(|l| l.split_once(':'));
    lines
        .into_iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim())
}

impl WebSocket {
    /// The answer that begins one, and what it already carries after that. `question`: what it is the answer to.
    pub fn begin<'a>(question: &[u8], answer: &'a [u8]) -> Option<(Self, &'a [u8])> {
        let at = answer.windows(4).position(|w| w == b"\r\n\r\n")?;
        let head = std::str::from_utf8(&answer[..at]).ok()?;
        if !head.starts_with("HTTP/1.1 101")
            || !line(head, "upgrade")?.eq_ignore_ascii_case("websocket")
        {
            return None;
        }
        let agreed = line(head, "sec-websocket-extensions").unwrap_or("");
        let way = |anew: &str| Way {
            at: At::Head,
            head: vec![],
            mask: None,
            n: 0,
            last: true,
            packed: false,
            inflate: InflateState::new_boxed(DataFormat::Raw),
            anew: agreed.contains(anew),
            long: 0,
            missing: 0,
        };
        let first = question.split(|c| *c == b'\r').next();
        let first = String::from_utf8_lossy(first.unwrap_or(b""));
        let new = Self {
            ways: [
                way("client_no_context_takeover"),
                way("server_no_context_takeover"),
            ],
            path: first.split(' ').nth(1).unwrap_or("/").into(),
            asked: 0,
            answered: 0,
        };
        Some((new, &answer[at + 4..]))
    }

    /// The next bytes, as if each question and its answer were a request of the web. `size` as in [`crate::http2`].
    pub fn take(&mut self, received: bool, data: &[u8], size: u64) -> Vec<Part> {
        let way = &mut self.ways[usize::from(received)];
        if size > 0 {
            way.skip();
            way.missing = usize::try_from(size).unwrap_or(usize::MAX);
        }
        way.missing = way.missing.saturating_sub(data.len());
        let (mut b, mut out) = (data, Vec::<Part>::new());
        while !b.is_empty() {
            match way.at {
                At::Lost => break,
                At::Head => {
                    way.head.push(b[0]);
                    b = &b[1..];
                    let Some(begins) = way.frame() else { continue };
                    if begins && !received {
                        self.asked += 1;
                    }
                    let head = if !begins {
                        String::new()
                    } else if !received {
                        format!("WEBSOCKET {} HTTP/1.1\r\n\r\n", self.path)
                    } else if self.answered == self.asked && self.asked > 0 {
                        "data: ".into()
                    } else {
                        self.answered = self.asked;
                        "HTTP/1.1 101 WebSocket\r\ncontent-type: text/event-stream\r\n\r\ndata: "
                            .into()
                    };
                    if begins {
                        add(&mut out, self.asked, head.as_bytes(), 0);
                    }
                }
                At::Data { left, control } => {
                    let n = b.len().min(left);
                    if !control {
                        let text = way.text(&b[..n]);
                        let Some(mut text) = text else {
                            way.at = At::Lost;
                            break;
                        };
                        if received {
                            // One line for each, as in the answers that come over the web.
                            text.iter_mut()
                                .filter(|c| **c == b'\n')
                                .for_each(|c| *c = b' ');
                        }
                        add(&mut out, self.asked, &text, n as u64);
                    }
                    way.n += n;
                    b = &b[n..];
                    way.at = At::Data {
                        left: left - n,
                        control,
                    };
                }
            }
            if let At::Data { left: 0, control } = way.at {
                way.at = At::Head;
                if way.last && !control {
                    let Some(rest) = way.end() else {
                        way.at = At::Lost;
                        break;
                    };
                    let end: &[u8] = if received { b"\n\n" } else { b"" };
                    add(&mut out, self.asked, &[&rest, end].concat(), 0);
                }
            }
        }
        if matches!(way.at, At::Lost) {
            add(&mut out, 0, &[], size);
        }
        out
    }
}

fn add(out: &mut Vec<Part>, stream: u32, text: &[u8], size: u64) {
    if let Some(p) = out.iter_mut().find(|p| p.stream == stream) {
        p.text.extend(text);
        p.size += size;
    } else {
        out.push(Part {
            stream,
            size,
            text: text.to_vec(),
        });
    }
}

impl Way {
    /// Goes over what was not seen. A packed message cannot be read without it, nor can those that point back at it.
    fn skip(&mut self) {
        let missing = std::mem::take(&mut self.missing);
        match &mut self.at {
            _ if missing == 0 => {}
            At::Data { left, control } if missing < *left && (*control || !self.packed) => {
                *left -= missing;
                self.n += missing;
            }
            _ => self.at = At::Lost,
        }
    }

    /// Once the head of a frame is whole: whether a message begins with it.
    fn frame(&mut self) -> Option<bool> {
        let h = &self.head;
        let (first, second) = (*h.first()?, *h.get(1)?);
        let more = match second & 0x7f {
            126 => 2,
            127 => 8,
            _ => 0,
        };
        let masked = second & 0x80 != 0;
        if h.len() < 2 + more + if masked { 4 } else { 0 } {
            return None;
        }
        let long = match more {
            0 => u64::from(second & 0x7f),
            _ => h[2..2 + more].iter().fold(0, |n, b| n << 8 | u64::from(*b)),
        };
        self.mask = masked.then(|| [2, 3, 4, 5].map(|i| h[i + more]));
        self.n = 0;
        self.head.clear();
        let (kind, control) = (first & 0x0f, first & 0x08 != 0);
        let begins = matches!(kind, 1 | 2);
        // Bits nobody agreed on, a kind that does not exist, or a message inside another: these are no frames.
        let known = first & 0x30 == 0
            && matches!(kind, 0 | 1 | 2 | 8 | 9 | 10)
            && (control || begins == self.last);
        let Some(left) = usize::try_from(long).ok().filter(|_| known) else {
            self.at = At::Lost;
            return Some(false);
        };
        self.at = At::Data { left, control };
        if !control {
            self.last = first & 0x80 != 0;
        }
        if begins {
            self.packed = first & 0x40 != 0;
            self.long = 0;
            if self.packed && self.anew {
                self.inflate = InflateState::new_boxed(DataFormat::Raw);
            }
        }
        Some(begins)
    }

    fn text(&mut self, b: &[u8]) -> Option<Vec<u8>> {
        let mask = self.mask.unwrap_or_default();
        let plain: Vec<u8> = (self.n..).zip(b).map(|(i, c)| c ^ mask[i % 4]).collect();
        if self.packed {
            return self.unpack(&plain);
        }
        Some(self.room(plain))
    }

    fn end(&mut self) -> Option<Vec<u8>> {
        // These four end each packed message, and are left out on the way.
        if self.packed {
            self.unpack(&[0, 0, 0xff, 0xff])
        } else {
            Some(vec![])
        }
    }

    fn room(&mut self, mut text: Vec<u8>) -> Vec<u8> {
        text.truncate(MOST.saturating_sub(self.long));
        self.long += text.len();
        text
    }

    fn unpack(&mut self, mut b: &[u8]) -> Option<Vec<u8>> {
        let mut out = vec![];
        let mut room = [0; 16 * 1024];
        loop {
            let r = inflate(&mut self.inflate, b, &mut room, MZFlush::Sync);
            b = &b[r.bytes_consumed..];
            out.extend(self.room(room[..r.bytes_written].to_vec()));
            match r.status {
                Ok(_) if r.bytes_written == room.len() || !b.is_empty() && r.bytes_consumed > 0 => {
                }
                // Nothing more to give before the next bytes come.
                Ok(_) | Err(miniz_oxide::MZError::Buf) if b.is_empty() => return Some(out),
                _ => return None,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Calls, unfinished};
    use crate::row::Act;
    use crate::wire::{Piece, Wire};

    const ASK: &[u8] =
        b"GET /v1/responses HTTP/1.1\r\nHost: api.test\r\nUpgrade: websocket\r\n\r\n";

    fn agreed(more: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
             Sec-WebSocket-Extensions: permessage-deflate{more}\r\n\r\n"
        )
        .into_bytes()
    }

    fn frame(first: u8, mask: Option<[u8; 4]>, b: &[u8]) -> Vec<u8> {
        let mut out = vec![first];
        let bit = if mask.is_some() { 0x80 } else { 0 };
        match b.len() {
            n @ 0..126 => out.push(bit | n as u8),
            n @ 126..65536 => {
                out.push(bit | 126);
                out.extend((n as u16).to_be_bytes());
            }
            n => {
                out.push(bit | 127);
                out.extend((n as u64).to_be_bytes());
            }
        }
        out.extend(mask.into_iter().flatten());
        let mask = mask.unwrap_or_default();
        out.extend(b.iter().enumerate().map(|(i, c)| c ^ mask[i % 4]));
        out
    }

    const MASK: Option<[u8; 4]> = Some([0x12, 0x34, 0x56, 0x78]);

    /// Python's `zlib.compressobj(wbits=-15)` with a sync flush after each of two texts; the second points back at the
    /// first. The last four bytes are left out, as on the way.
    fn packed() -> [Vec<u8>; 2] {
        let hex = |s: &str| {
            let two = |i: usize| u8::from_str_radix(&s[i..i + 2], 16).unwrap();
            (0..s.len()).step_by(2).map(two).collect()
        };
        [hex(PACKED[0]), hex(PACKED[1])]
    }
    const PACKED: [&str; 2] = [
        "eccac10dc2301044d156ac3d0305a415c4218a4780646ccb5e10284aefe094c0f91fdf9f59cd3f55365953af25779d96a6d96587608f12956c0a76ad7e74751ff19eebd37ff1bc5a2b49638e7a2995aa36f6a564571e0febb7b92986bdbc3d4008218410420821841042082184f00fda76d9be00",
        "ecd8b10980301000c0557eb83c9846099f542eaf821b88dd95b7c29defe7c797d05fe5f211111111111111111111117fe0dc322a6fb5182b6bf6637f7aff02",
    ];

    fn texts(parts: Vec<Part>) -> Vec<(u32, String)> {
        let text = |p: Part| (p.stream, String::from_utf8(p.text).unwrap());
        parts.into_iter().map(text).collect()
    }

    #[test]
    fn packed_messages_point_back_at_the_ones_before() {
        let answer = agreed("");
        let (mut w, rest) = WebSocket::begin(ASK, &answer).unwrap();
        assert!(rest.is_empty());
        let [first, second] = packed().map(|p| frame(0xc1, MASK, &p));
        let got = texts(w.take(false, &first, first.len() as u64));
        assert!(
            got[0].1.starts_with(
                "WEBSOCKET /v1/responses HTTP/1.1\r\n\r\n{\"type\":\"response.create\""
            )
        );
        // In pieces of one byte.
        let mut all = String::new();
        for (i, b) in second.iter().enumerate() {
            let size = if i == 0 { second.len() as u64 } else { 0 };
            all.extend(texts(w.take(false, &[*b], size)).into_iter().map(|t| t.1));
        }
        assert!(
            all.contains("the second question") && all.ends_with('}'),
            "{all}"
        );
        // Without the first, the second is not guessed at.
        let (mut w, _) = WebSocket::begin(ASK, &answer).unwrap();
        w.take(false, &first[..20], first.len() as u64);
        let got = w.take(false, &second, second.len() as u64);
        assert_eq!((got[0].stream, got[0].size), (0, second.len() as u64));
        // Agreed to begin anew each time, the first can be read twice.
        let answer = agreed("; client_no_context_takeover");
        let (mut w, _) = WebSocket::begin(ASK, &answer).unwrap();
        let one = |w: &mut WebSocket| {
            texts(w.take(false, &first, first.len() as u64))[0]
                .1
                .clone()
        };
        assert_eq!(one(&mut w), one(&mut w));
    }

    #[test]
    fn a_message_in_parts_with_a_sign_of_life_between_is_one() {
        let answer = agreed("");
        let (mut w, _) = WebSocket::begin(ASK, &answer).unwrap();
        let sent = [
            frame(0x01, MASK, b"{\"a\":"),
            frame(0x89, MASK, b"ping"),
            frame(0x80, MASK, b"1}"),
        ]
        .concat();
        let got = texts(w.take(false, &sent, sent.len() as u64));
        assert_eq!(
            got,
            [(
                1,
                "WEBSOCKET /v1/responses HTTP/1.1\r\n\r\n{\"a\":1}".into()
            )]
        );
        // A frame that says a message goes on when none does is none.
        let got = w.take(false, &frame(0x80, MASK, b"x"), 7);
        assert_eq!(got[0].stream, 0);
        assert!(WebSocket::begin(ASK, b"HTTP/1.1 200 OK\r\nupgrade: websocket\r\n\r\n").is_none());
    }

    #[test]
    fn a_plain_message_goes_on_after_a_part_nobody_saw() {
        let answer = agreed("");
        let (mut w, _) = WebSocket::begin(ASK, &answer).unwrap();
        let long = frame(0x81, None, &[b'x'; 300]);
        w.take(true, &long[..100], 200);
        let got = texts(w.take(true, &long[200..], 104));
        assert_eq!(got, [(0, "x".repeat(104) + "\n\n")]);
        let got = texts(w.take(true, &frame(0x81, None, b"y"), 3));
        assert!(got[0].1.contains('y'));
    }

    #[test]
    fn the_tool_calls_of_a_conversation_over_one_connection_are_found() {
        let (mut wire, mut calls) = (Wire::default(), Calls::new("codex", 7, 0));
        let mut t = 1;
        let mut all = vec![];
        let mut go = |received, data: &[u8]| {
            t += 1;
            wire.take(Piece {
                t,
                pid: 7,
                conn: 3,
                received,
                opened: true,
                size: data.len() as u64,
                data: data.to_vec(),
                ..Piece::default()
            });
        };
        go(false, ASK);
        go(true, &agreed(""));
        let ask =
            br#"{"type":"response.create","model":"m","input":[{"role":"user","content":"hi"}]}"#;
        go(false, &frame(0x81, MASK, ask));
        let item = br#"{"type":"response.output_item.done","item":{"type":"function_call","call_id":"c1","name":"shell","arguments":"{\"cmd\":\"ls\"}"}}"#;
        go(true, &frame(0x81, None, item));
        go(
            true,
            &frame(
                0x81,
                None,
                br#"{"type":"response.completed","response":{}}"#,
            ),
        );
        // Only what is new is sent on such a connection.
        let more = br#"{"type":"response.create","model":"m","previous_response_id":"r","input":[{"type":"function_call_output","call_id":"c1","output":"Exit code: 0"}]}"#;
        go(false, &frame(0x81, MASK, more));
        for x in wire.told(9, Some(7)) {
            assert!(!x.received || !unfinished(&x.data));
            assert_eq!(x.host, "api.test");
            all.extend(calls.take(x.t, x.of, &x.data));
        }
        let names: Vec<_> = all
            .iter()
            .map(|(_, a)| match a {
                Act::Call { id, asks, .. } => format!("{id} {}", asks.join(" ")),
                Act::Answer { id, ok, .. } => format!("{id} {ok:?}"),
                a => panic!("{a:?}"),
            })
            .collect();
        assert_eq!(names, ["c1 ls", "c1 Some(true)"]);
    }
}
