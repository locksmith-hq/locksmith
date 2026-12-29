//! What goes over the network: puts the pieces of a connection together, and finds the real name of the other side. An
//! address alone says little when thousands of sites share it, so the name comes from what the program itself says: the
//! name it looked up, the name in the first message of a sealed connection, or the `Host` of a web request.
use std::collections::{HashMap, HashSet, hash_map::DefaultHasher};
use std::hash::{Hash, Hasher};
use std::net::IpAddr;

use crate::content::LOOK;
use crate::http2::{BEGIN, Http2, Part};
use crate::model::unfinished;
use crate::websocket::WebSocket;

/// One send or receive, as the platform saw it.
#[derive(Clone, Default, PartialEq)]
pub struct Piece {
    pub t: u64,
    pub root: u32,
    pub pid: u32,
    pub ppid: u32,
    pub tid: u32,
    /// Names the connection while it is open.
    pub conn: u64,
    pub received: bool,
    /// Read inside the program, before it was sealed. The address is not known there.
    pub opened: bool,
    /// The program gave this connection up. What comes later under the same `conn` is another one.
    pub over: bool,
    /// Read where each message is sealed or opened: `conn` names a key, which is of one direction only.
    pub half: bool,
    /// Only the first packet of a connection is seen on this platform, so its size says nothing.
    pub first: bool,
    pub to: String,
    /// All bytes of the call, also those not in `data`.
    pub size: u64,
    pub data: Vec<u8>,
}

/// The data may hold a secret, so it is never printed.
impl std::fmt::Debug for Piece {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} bytes of {} to {}", self.size, self.pid, self.to)
    }
}

/// One direction of a connection, once it was quiet for a while or its program ended.
pub struct Told {
    pub t: u64,
    pub root: u32,
    pub pid: u32,
    pub ppid: u32,
    /// The connection and which of the requests that share it: an answer has those of its question.
    pub of: (u64, u32),
    pub received: bool,
    pub name: String,
    pub size: u64,
    pub data: Vec<u8>,
    /// Encrypted, and the program could not be read from inside.
    pub sealed: bool,
    pub first: bool,
    /// The bare address and the name, for a row of the connection itself.
    pub to: String,
    pub host: String,
}

struct Flow {
    stream: u32,
    p: Piece,
    last: u64,
    sealed: bool,
}

/// A program and a connection of it.
type Conn = (u32, u64);

#[derive(Default)]
pub struct Wire {
    /// Program, connection, whether received, and which of the requests that share the connection.
    flows: HashMap<(u32, u64, bool, u32), Flow>,
    /// Address -> the name it was looked up by.
    names: HashMap<IpAddr, String>,
    /// The name a connection gave itself.
    hosts: HashMap<Conn, String>,
    /// Where a connection sent to last, for an answer that comes without an address.
    asked: HashMap<Conn, String>,
    /// The sealed connection a thread received from last. What it opens next came from there.
    used: HashMap<(u32, u32), (u64, String)>,
    /// What a thread is about to seal. The sealed message it sends next is that text. `None`: it could be two.
    sealing: HashMap<(u32, u32), Option<u64>>,
    /// The connection inside the program -> the sealed one that carries it.
    carried: HashMap<Conn, (u64, String)>,
    /// The sealed connection -> the key inside the program that seals what it sends (`half`).
    sends: HashMap<Conn, u64>,
    /// Sealed connections whose text was read inside the program.
    open: HashSet<(u32, u64, bool)>,
    /// Connections that speak HTTP/2: what is sent, and what is received.
    binary: HashMap<Conn, [Http2; 2]>,
    /// Connections that became a WebSocket.
    messages: HashMap<Conn, WebSocket>,
    /// Bytes in `flows`.
    kept: usize,
    /// Connections that ended because another one took their place.
    over: Vec<Told>,
}

/// A connection that was quiet this long is told.
const QUIET: u64 = 1_000_000_000;
/// A model may think this long in the middle of an answer.
const THINKS: u64 = 120_000_000_000;
/// How long the end of one message is waited for, before a later one is told.
const WAITS: u64 = 5 * QUIET;
/// How much of one question or answer is kept to be read. A question to a model holds all that was said before, which can
/// be a million words.
const OPENED: usize = 8 << 20;
/// All that is kept. An agent can open thousands of connections and leave each unfinished.
const ALL: usize = 128 << 20;

impl Flow {
    fn is_full(&self) -> bool {
        !self.sealed && self.p.data.len() >= self.room()
    }

    fn room(&self) -> usize {
        // A model on the computer itself is mostly asked without encryption.
        let web = [&b"POST "[..], b"HTTP/"];
        if self.p.opened || web.iter().any(|w| self.p.data.starts_with(w)) {
            OPENED
        } else {
            LOOK
        }
    }

    fn is_quiet(&self, now: u64) -> bool {
        let since = now.saturating_sub(self.last);
        since > QUIET && (since > THINKS || !self.p.received || !unfinished(&self.p.data))
    }
}

impl Wire {
    /// The name behind an address, when the program looked it up.
    pub fn host(&self, to: &str) -> Option<&str> {
        let ip = to.rsplit_once(':')?.0.trim_matches(['[', ']']);
        self.names.get(&ip.parse().ok()?).map(String::as_str)
    }

    pub fn learn(&mut self, name: &str, ip: IpAddr) {
        // An always-on recorder must not grow for ever.
        if self.names.len() > 50_000 {
            self.names.clear();
        }
        self.names.insert(ip, name.trim_end_matches('.').to_owned());
    }

    /// Takes a piece. A name the program asked for comes back.
    pub fn take(&mut self, mut p: Piece) -> Option<String> {
        // A socket without a fixed other side, as most programs use to look up names, does not say who answered.
        if !p.opened {
            let place = (p.pid, p.conn);
            if !p.received {
                if self.asked.get(&place) != Some(&p.to) {
                    self.asked.insert(place, p.to.clone());
                }
            } else if p.to.ends_with(":0")
                && let Some(to) = self.asked.get(&place)
            {
                p.to.clone_from(to);
            }
        }
        // Data that is no question to a name server is told like any other.
        if (p.to.ends_with(":53") || p.to.ends_with(":5353"))
            && let Some((name, answers)) = dns(&p.data)
        {
            // Only who was asked can answer: an agent could send itself an answer with a harmless name.
            for ip in answers.into_iter().filter(|_| p.received) {
                self.learn(&name, ip);
            }
            return (!p.received).then_some(name);
        }
        // The system gives the place of a closed connection to the next one, so the address is part of what names it.
        if !p.opened {
            let mut h = DefaultHasher::new();
            (p.conn, &p.to).hash(&mut h);
            p.conn = h.finish();
        }
        // The key that opens an answer is of the same connection as the one that sealed the question.
        if p.half
            && p.received
            && let Some(by) = self.used.get(&(p.pid, p.tid))
        {
            let (by, _) = self.carried.entry((p.pid, p.conn)).or_insert(by.clone());
            if let Some(sends) = self.sends.get(&(p.pid, *by)) {
                p.conn = *sends;
            }
        }
        let conn = (p.pid, p.conn);
        if p.over {
            self.finish(conn);
            self.hosts.remove(&conn);
            if let Some((by, _)) = self.carried.remove(&conn) {
                self.sends.remove(&(p.pid, by));
            }
            self.binary.remove(&conn);
            self.messages.remove(&conn);
            return None;
        }
        let key = (p.pid, p.conn, p.received, 0);
        let thread = (p.pid, p.tid);
        let sealed = !p.opened && is_sealed(&p.data);
        let size = p.size;
        let mut parts = vec![];
        if sealed {
        } else if !p.received && p.data.starts_with(BEGIN) {
            let mut ways = <[Http2; 2]>::default();
            let begin = BEGIN.len() as u64;
            parts = ways[0].take(&p.data[BEGIN.len()..], size.saturating_sub(begin));
            self.binary.insert(conn, ways);
        } else if let Some(ways) = self.binary.get_mut(&conn) {
            parts = ways[usize::from(p.received)].take(&p.data, size);
        } else if let Some(w) = self.messages.get_mut(&conn) {
            parts = w.take(p.received, &p.data, size);
        } else if p.received
            && p.data.starts_with(b"HTTP/1.1 101")
            && let Some(asked) = self.flows.get(&(p.pid, p.conn, false, 0))
            && let Some((mut w, rest)) = WebSocket::begin(&asked.p.data, &p.data)
        {
            let begin = p.data.len() - rest.len();
            if !rest.is_empty() {
                parts = w.take(true, rest, size.saturating_sub(begin as u64));
            }
            p.data.truncate(begin);
            parts.push(Part {
                stream: 0,
                size: begin as u64,
                text: std::mem::take(&mut p.data),
            });
            self.messages.insert(conn, w);
        }
        let many = self.binary.contains_key(&conn) || self.messages.contains_key(&conn);
        if parts.is_empty() && (sealed || !many) {
            parts.push(Part {
                stream: 0,
                size,
                text: std::mem::take(&mut p.data),
            });
        }
        if sealed {
            if let Some(h) = client_hello(&parts[0].text) {
                if self.hosts.get(&conn).is_some_and(|old| *old != h)
                    && self.flows.get(&key).is_some_and(|f| f.sealed)
                {
                    self.finish(conn);
                }
                self.open.retain(|k| (k.0, k.1) != conn);
                self.hosts.insert(conn, h);
            }
            if p.received {
                self.used.insert(thread, (p.conn, p.to.clone()));
            } else if parts[0].text[0] == 0x17
                && let Some(Some(inside)) = self.sealing.remove(&thread)
            {
                let by = (p.conn, p.to.clone());
                self.carried.insert((p.pid, inside), by);
                self.sends.insert(conn, inside);
            }
        } else if let Some(h) = parts
            .iter()
            .filter(|_| !p.received)
            .find_map(|x| http_host(&x.text))
        {
            // The next question on a connection that is kept: what was asked and answered before is complete.
            if !many && self.flows.contains_key(&(p.pid, p.conn, true, 0)) {
                self.finish(conn);
            }
            self.hosts.insert(conn, h);
        }
        if p.opened && p.received {
            if let Some(by) = self.used.get(&thread) {
                self.carried.entry(conn).or_insert_with(|| by.clone());
            }
        } else if p.opened {
            self.sealing
                .entry(thread)
                .and_modify(|c| *c = c.filter(|c| *c == p.conn))
                .or_insert(Some(p.conn));
        }
        for part in parts {
            let key = (p.pid, p.conn, p.received, part.stream);
            let f = self.flows.entry(key).or_insert_with(|| Flow {
                stream: part.stream,
                p: Piece {
                    size: 0,
                    data: vec![],
                    ..p.clone()
                },
                last: p.t,
                sealed,
            });
            f.last = f.last.max(p.t);
            f.sealed |= sealed;
            f.p.size += part.size;
            let room = f.room().saturating_sub(f.p.data.len());
            let part = &part.text[..part.text.len().min(room)];
            f.p.data.extend(part);
            self.kept += part.len();
        }
        None
    }

    /// As much of one direction as is looked at in one go has come.
    pub fn full(&self) -> bool {
        self.kept > ALL || self.flows.values().any(Flow::is_full)
    }

    /// The directions that are over: quiet, or of a program that ended. One that is full is told in parts.
    pub fn told(&mut self, now: u64, ended: Option<u32>) -> Vec<Told> {
        let over = |f: &Flow| match ended {
            Some(pid) => f.p.pid == pid,
            None => self.kept > ALL || f.is_quiet(now) || f.is_full(),
        };
        let keys: Vec<_> = self
            .flows
            .iter()
            .filter(|(_, f)| over(f))
            .map(|(k, _)| *k)
            .collect();
        let mut done: Vec<Flow> = keys.iter().filter_map(|k| self.flows.remove(k)).collect();
        // The connections whose text is known from inside the program come first.
        done.sort_by_key(|f| !f.p.opened);
        let mut out = std::mem::take(&mut self.over);
        for f in done {
            out.extend(self.tell(f));
        }
        out.sort_by_key(|x| x.t);
        // A later question to a model repeats what came before it, so it is not told first.
        let first = |x: &Told, f: &Flow| {
            f.p.pid == x.pid
                && f.p.t < x.t
                && !f.sealed
                && now.saturating_sub(f.p.t) < WAITS
                && !(f.p.received && unfinished(&f.p.data))
        };
        (self.over, out) = out
            .into_iter()
            .partition(|x| self.flows.values().any(|f| first(x, f)));
        if let Some(pid) = ended {
            self.hosts.retain(|k, _| k.0 != pid);
            self.asked.retain(|k, _| k.0 != pid);
            self.used.retain(|k, _| k.0 != pid);
            self.sealing.retain(|k, _| k.0 != pid);
            self.carried.retain(|k, _| k.0 != pid);
            self.sends.retain(|k, _| k.0 != pid);
            self.open.retain(|k| k.0 != pid);
            self.binary.retain(|k, _| k.0 != pid);
            self.messages.retain(|k, _| k.0 != pid);
        }
        out
    }

    /// Ends both directions of a connection, while its name is still known.
    fn finish(&mut self, (pid, conn): Conn) {
        let of = |k: &(u32, u64, bool, u32)| (k.0, k.1) == (pid, conn);
        let mut done: Vec<_> = self.flows.extract_if(|k, _| of(k)).collect();
        done.sort_by_key(|(k, _)| (k.2, k.3));
        for (_, f) in done {
            let told = self.tell(f);
            self.over.extend(told);
        }
    }

    fn tell(&mut self, mut f: Flow) -> Option<Told> {
        let pid = f.p.pid;
        self.kept -= f.p.data.len();
        let mut host = self.hosts.get(&(pid, f.p.conn));
        if f.p.opened {
            if let Some((conn, to)) = self.carried.get(&(pid, f.p.conn)) {
                self.open.insert((pid, *conn, f.p.received));
                f.p.to.clone_from(to);
                host = host.or_else(|| self.hosts.get(&(pid, *conn)));
            }
        } else if f.sealed && self.open.contains(&(pid, f.p.conn, f.p.received)) {
            return None;
        }
        let host = host.map(String::as_str).or_else(|| self.host(&f.p.to));
        Some(Told {
            name: name(&f.p.to, host),
            host: host.unwrap_or("").to_owned(),
            first: f.p.first,
            t: f.p.t,
            root: f.p.root,
            pid,
            ppid: f.p.ppid,
            of: (f.p.conn, f.stream),
            received: f.p.received,
            size: f.p.size,
            to: f.p.to,
            data: if f.sealed { vec![] } else { f.p.data },
            sealed: f.sealed,
        })
    }
}

/// `api.example.com:443 (1.2.3.4)`, or the address when there is no name.
fn name(to: &str, host: Option<&str>) -> String {
    let Some(host) = host else {
        return if to.is_empty() {
            "(address not known)".into()
        } else {
            to.into()
        };
    };
    let Some((ip, port)) = to.rsplit_once(':') else {
        return host.into();
    };
    let ip = ip.trim_matches(['[', ']']);
    if host == ip || host == to {
        to.into()
    } else if host.contains(':') {
        format!("{host} ({ip})")
    } else {
        format!("{host}:{port} ({ip})")
    }
}

fn is_sealed(b: &[u8]) -> bool {
    b.len() > 2 && (0x14..=0x17).contains(&b[0]) && b[1] == 3 && b[2] <= 4
}

fn two(b: &[u8], at: usize) -> Option<usize> {
    Some(usize::from(*b.get(at)?) << 8 | usize::from(*b.get(at + 1)?))
}

/// The name in the first message of a TLS connection, which is not encrypted.
pub fn client_hello(b: &[u8]) -> Option<String> {
    if *b.first()? != 0x16 || *b.get(5)? != 1 {
        return None;
    }
    let mut at = 43; // The record, the message, the version and the random number.
    at += 1 + usize::from(*b.get(at)?); // The session.
    at += 2 + two(b, at)?; // The ciphers.
    at += 1 + usize::from(*b.get(at)?); // Compression.
    let end = at + 2 + two(b, at)?;
    at += 2;
    while at + 4 <= end {
        let len = two(b, at + 2)?;
        if two(b, at)? == 0 {
            let n = two(b, at + 7)?;
            let s = std::str::from_utf8(b.get(at + 9..at + 9 + n)?).ok()?;
            return is_name(s).then(|| s.to_owned());
        }
        at += 4 + len;
    }
    None
}

fn is_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() < 256
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.:".contains(&c))
}

/// The site of a web request, also through a proxy.
pub fn http_host(b: &[u8]) -> Option<String> {
    let head = std::str::from_utf8(b.get(..b.len().min(4096))?)
        .or_else(|e| std::str::from_utf8(&b[..e.valid_up_to()]))
        .ok()?;
    let mut lines = head.split("\r\n");
    let first = lines.next()?;
    let (what, rest) = first.split_once(' ')?;
    if !first.contains(" HTTP/") || !what.bytes().all(|c| c.is_ascii_uppercase()) {
        return None;
    }
    if what == "CONNECT" {
        let to = rest.split(' ').next()?;
        return is_name(to).then(|| to.to_owned());
    }
    lines
        .take_while(|l| !l.is_empty())
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.trim().to_owned())
        .filter(|h| is_name(h))
}

/// A DNS message: the name asked for and the addresses in the answer.
pub fn dns(b: &[u8]) -> Option<(String, Vec<IpAddr>)> {
    fn skip(b: &[u8], mut at: usize) -> Option<usize> {
        loop {
            let n = usize::from(*b.get(at)?);
            if n == 0 {
                return Some(at + 1);
            }
            if n >= 0xc0 {
                return Some(at + 2);
            }
            at += 1 + n;
        }
    }
    if two(b, 4)? != 1 {
        return None;
    }
    let (mut at, mut name) = (12, String::new());
    loop {
        let n = usize::from(*b.get(at)?);
        if n == 0 {
            break;
        }
        if n > 63 {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(std::str::from_utf8(b.get(at + 1..at + 1 + n)?).ok()?);
        at += 1 + n;
    }
    if !is_name(&name) {
        return None;
    }
    at += 5;
    let mut ips = vec![];
    for _ in 0..two(b, 6)? {
        let Some(next) = skip(b, at) else { break };
        let (Some(kind), Some(len)) = (two(b, next), two(b, next + 8)) else {
            break;
        };
        let Some(v) = b.get(next + 10..next + 10 + len) else {
            break;
        };
        if kind == 1
            && let Ok(a) = <[u8; 4]>::try_from(v)
        {
            ips.push(IpAddr::from(a));
        } else if kind == 28
            && let Ok(a) = <[u8; 16]>::try_from(v)
        {
            ips.push(IpAddr::from(a));
        }
        at = next + 10 + len;
    }
    Some((name, ips))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(t: u64, conn: u64, to: &str, data: &[u8]) -> Piece {
        Piece {
            t,
            root: 1,
            pid: 5,
            ppid: 1,
            tid: 5,
            conn,
            to: to.into(),
            size: data.len() as u64,
            data: data.into(),
            ..Piece::default()
        }
    }
    fn question(name: &str) -> Vec<u8> {
        let mut b = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for part in name.split('.') {
            b.push(part.len() as u8);
            b.extend(part.as_bytes());
        }
        b.extend([0, 0, 1, 0, 1]);
        b
    }
    fn hello(name: &str) -> Vec<u8> {
        let n = name.len() as u8;
        let mut b = vec![0x16, 3, 1, 0, 0, 1, 0, 0, 0, 3, 3];
        b.extend([7; 32]);
        b.extend([0, 0, 2, 0x13, 1, 1, 0]);
        // Another extension comes first.
        b.extend([0, n + 9 + 5, 0, 23, 0, 1, 0]);
        b.extend([0, 0, 0, n + 5, 0, n + 3, 0, 0, n]);
        b.extend(name.as_bytes());
        b
    }

    #[test]
    fn a_name_that_was_looked_up_is_the_address_name() {
        let mut w = Wire::default();
        let q = question("api.example.com");
        assert_eq!(
            w.take(p(1, 1, "127.0.0.53:53", &q)),
            Some("api.example.com".into())
        );
        let mut a = q.clone();
        a[7] = 2;
        a.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 9, 0, 4, 9, 8, 7, 6]);
        a.extend([0xc0, 12, 0, 28, 0, 1, 0, 0, 0, 9, 0, 16]);
        a.extend([0; 15]);
        a.push(9);
        let r = Piece {
            received: true,
            ..p(2, 1, "127.0.0.53:53", &a)
        };
        assert_eq!(w.take(r), None);
        assert_eq!(w.host("9.8.7.6:443"), Some("api.example.com"));
        assert_eq!(w.host("[::9]:443"), Some("api.example.com"));
        assert_eq!(w.host("1.1.1.1:443"), None);
        assert!(w.told(u64::MAX, None).is_empty());
        w.take(p(3, 1, "9.9.9.9:53", b"not a question"));
        assert_eq!(w.told(u64::MAX, None)[0].data, b"not a question");
    }

    #[test]
    fn a_sealed_connection_has_a_name_and_no_text() {
        let mut w = Wire::default();
        w.take(p(1, 7, "9.8.7.6:443", &hello("real.example.com")));
        w.take(p(2, 7, "9.8.7.6:443", &[0x17, 3, 3, 0, 1, 9]));
        assert!(w.told(500, None).is_empty(), "still busy");
        let got = w.told(3_000_000_000, None);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].name, "real.example.com:443 (9.8.7.6)");
        assert!(got[0].sealed && got[0].data.is_empty());
    }

    #[test]
    fn text_read_inside_the_program_takes_the_place_of_the_sealed_one() {
        let mut w = Wire::default();
        w.take(p(1, 7, "9.8.7.6:443", &hello("real.example.com")));
        w.take(Piece {
            opened: true,
            ..p(2, 99, "", b"\x00\x00\x05{\"a\":1}")
        });
        let late = p(3_000_000_000, 7, "9.8.7.6:443", &[0x17, 3, 3, 0, 1, 9]);
        w.take(late);
        let got = w.told(3_000_000_001, None);
        assert_eq!(got.len(), 1);
        assert!(
            w.told(0, Some(5)).is_empty(),
            "the sealed one is not told too"
        );
        assert_eq!(got[0].name, "real.example.com:443 (9.8.7.6)");
        assert_eq!((got[0].size, got[0].sealed), (10, false));
    }

    #[test]
    fn a_connection_in_the_place_of_a_closed_one_keeps_names_and_data_apart() {
        let mut w = Wire::default();
        w.take(p(1, 7, "10.0.0.2:8444", &hello("model.test")));
        w.take(p(2, 7, "9.8.7.6:443", &hello("api.example.com")));
        // The same address: only the first message tells the two apart.
        w.take(p(3, 7, "9.8.7.6:443", &hello("other.example.com")));
        let got = w.told(3_000_000_000, None);
        let names: Vec<_> = got.iter().map(|g| g.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "model.test:8444 (10.0.0.2)",
                "api.example.com:443 (9.8.7.6)",
                "other.example.com:443 (9.8.7.6)"
            ]
        );
    }

    #[test]
    fn one_thread_with_two_sealed_connections_does_not_mix_them_up() {
        let mut w = Wire::default();
        let sealed = [0x17, 3, 3, 0, 1, 9];
        let inside = |t, conn, received, data: &[u8]| Piece {
            opened: true,
            received,
            ..p(t, conn, "", data)
        };
        w.take(p(1, 1, "9.0.0.1:443", &hello("one.test")));
        w.take(p(1, 2, "9.0.0.2:443", &hello("two.test")));
        w.take(inside(2, 91, false, b"to one"));
        w.take(p(3, 1, "9.0.0.1:443", &sealed));
        w.take(inside(4, 92, false, b"to two"));
        w.take(p(5, 2, "9.0.0.2:443", &sealed));
        let answer = Piece {
            received: true,
            ..p(6, 1, "9.0.0.1:443", &sealed)
        };
        w.take(answer);
        w.take(inside(7, 91, true, b"from one"));
        // The program gives the first one up, and the next takes its place.
        w.take(Piece {
            over: true,
            ..inside(8, 91, false, b"")
        });
        w.take(p(9, 3, "9.0.0.3:443", &hello("three.test")));
        w.take(inside(10, 91, false, b"to three"));
        w.take(p(11, 3, "9.0.0.3:443", &sealed));
        let got = w.told(0, Some(5));
        let all: Vec<_> = got
            .iter()
            .map(|g| (g.host.as_str(), std::str::from_utf8(&g.data).unwrap()))
            .collect();
        assert_eq!(
            all,
            [
                ("one.test", "to one"),
                ("two.test", "to two"),
                ("one.test", "from one"),
                ("three.test", "to three")
            ]
        );
    }

    #[test]
    fn a_key_for_each_direction_makes_one_connection() {
        let mut w = Wire::default();
        let sealed = [0x17, 3, 3, 0, 1, 9];
        let half = |t, conn, received, data: &[u8]| Piece {
            opened: true,
            half: true,
            received,
            ..p(t, conn, "", data)
        };
        let comes = |t, conn, to: &str| Piece {
            received: true,
            ..p(t, conn, to, &sealed)
        };
        let ask = |host: &str| {
            format!(
                "GET /ws HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n\r\n"
            )
        };
        let accepted = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
        // Two connections of one thread, whose answers come in the other order. An answer is only understood with its
        // question, so each must find its own.
        for (t, socket, key, host) in [(1, 1, 91, "one.test"), (3, 2, 92, "two.test")] {
            w.take(half(t, key, false, ask(host).as_bytes()));
            w.take(p(t + 1, socket, &format!("9.0.0.{socket}:443"), &sealed));
        }
        for (t, socket, key, word) in [(5, 2, 72, b"\x81\x03two"), (8, 1, 71, b"\x81\x03one")] {
            w.take(comes(t, socket, &format!("9.0.0.{socket}:443")));
            w.take(half(t + 1, key, true, accepted));
            w.take(half(t + 2, key, true, word));
        }
        let got = w.told(0, Some(5));
        let answer = |name: &str, word: &str| {
            let of = |g: &&Told| g.received && g.name == name;
            let text = got
                .iter()
                .filter(of)
                .map(|g| String::from_utf8_lossy(&g.data));
            text.collect::<String>()
                .ends_with(&format!("data: {word}\n\n"))
        };
        assert!(answer("one.test:443 (9.0.0.1)", "one"));
        assert!(answer("two.test:443 (9.0.0.2)", "two"));
        assert_eq!(got.len(), 4, "two questions and their answers");
        assert!(got.iter().all(|g| !g.sealed), "told once, as text");
        assert!(w.sends.is_empty() && w.carried.is_empty());
    }

    #[test]
    fn an_answer_without_an_address_belongs_to_the_question() {
        let mut w = Wire::default();
        let q = question("api.example.com");
        w.take(p(1, 1, "127.0.0.53:53", &q));
        let mut a = q;
        a[7] = 1;
        a.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 9, 0, 4, 9, 8, 7, 6]);
        w.take(Piece {
            received: true,
            ..p(2, 1, "0.0.0.0:0", &a)
        });
        assert_eq!(w.host("9.8.7.6:443"), Some("api.example.com"));
        assert!(w.told(u64::MAX, None).is_empty());
    }

    #[test]
    fn a_web_request_names_its_site_also_through_a_proxy() {
        let mut w = Wire::default();
        w.take(p(
            1,
            1,
            "127.0.0.1:80",
            b"POST /x HTTP/1.1\r\nHost: site.test\r\n\r\n",
        ));
        w.take(p(1, 1, "127.0.0.1:80", b"body"));
        w.take(p(
            2,
            2,
            "127.0.0.1:3128",
            b"CONNECT real.test:443 HTTP/1.1\r\n\r\n",
        ));
        w.take(p(3, 3, "127.0.0.1:9", b"just bytes"));
        let got = w.told(0, Some(5));
        let names: Vec<_> = got.iter().map(|g| g.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "site.test:80 (127.0.0.1)",
                "real.test:443 (127.0.0.1)",
                "127.0.0.1:9"
            ]
        );
        assert!(got[0].data.ends_with(b"\r\n\r\nbody"));
    }

    #[test]
    fn a_binary_web_request_is_text_with_the_name_of_its_site() {
        // `GET /` of `www.example.com`, as RFC 7541 packs it (C.4.1), after a frame of settings.
        let mut ask = BEGIN.to_vec();
        ask.extend(b"\0\0\0\x04\0\0\0\0\0");
        ask.extend(b"\0\0\x11\x01\x05\0\0\0\x01");
        ask.extend(b"\x82\x86\x84\x41\x8c\xf1\xe3\xc2\xe5\xf2\x3a\x6b\xa0\xab\x90\xf4\xff");
        let mut w = Wire::default();
        w.take(Piece {
            opened: true,
            ..p(1, 99, "", &ask)
        });
        w.take(Piece {
            opened: true,
            received: true,
            ..p(
                2,
                99,
                "",
                b"\0\0\x01\x01\x04\0\0\0\x01\x88\0\0\x02\0\x01\0\0\0\x01ok",
            )
        });
        let got = w.told(3_000_000_000, None);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].host, "www.example.com");
        assert_eq!((got[0].size, got[1].size), (17, 1 + 2));
        assert_eq!(
            got[0].data,
            b"GET / HTTP/2\r\nhost: www.example.com\r\n\r\n"
        );
        assert_eq!(got[1].data, b"HTTP/2 200\r\n\r\nok");
    }

    #[test]
    fn broken_messages_are_no_names() {
        let h = hello("real.example.com");
        for n in 0..h.len() - 1 {
            assert_eq!(client_hello(&h[..n]), None);
        }
        let q = question("a.b");
        for n in 0..q.len() - 5 {
            assert_eq!(dns(&q[..n]), None);
        }
        assert_eq!(client_hello(&hello("bad name\n")), None);
        assert_eq!(http_host(b"GET / HTTP/1.1\r\nHost: a b\r\n\r\n"), None);
        assert_eq!(http_host(b"hello there"), None);
    }

    #[test]
    fn a_long_connection_keeps_its_beginning_and_counts_all() {
        let mut w = Wire::default();
        assert!(!w.full());
        for _ in 0..20 {
            w.take(p(1, 1, "1.2.3.4:9", &[b'x'; 8192]));
        }
        assert!(w.full());
        let got = w.told(0, Some(5));
        assert_eq!((got[0].size, got[0].data.len()), (163_840, LOOK));
    }

    #[test]
    fn messages_are_told_in_the_order_they_began() {
        let mut w = Wire::default();
        w.take(p(1, 1, "1.2.3.4:9", b"POST /first"));
        w.take(p(QUIET / 2, 1, "1.2.3.4:9", b" and more"));
        w.take(p(2, 2, "1.2.3.4:9", b"POST /second"));
        // Another program waits for nobody.
        let mut other = p(3, 3, "1.2.3.4:9", b"POST /other");
        other.pid = 6;
        w.take(other);
        let names = |all: Vec<Told>| all.iter().map(|x| x.t).collect::<Vec<_>>();
        assert_eq!(names(w.told(QUIET + 10, None)), [3]);
        assert_eq!(names(w.told(2 * QUIET, None)), [1, 2]);
        // One that goes on for long holds nothing back.
        w.take(p(4, 4, "1.2.3.4:9", b"GET /long"));
        w.take(p(9 * QUIET, 4, "1.2.3.4:9", b"more"));
        w.take(p(8 * QUIET, 5, "1.2.3.4:9", b"POST /third"));
        assert_eq!(names(w.told(9 * QUIET + 10, None)), [8 * QUIET]);
    }

    #[test]
    fn an_answer_is_told_once_it_is_complete_and_never_kept_without_end() {
        let answer = b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n\r\n";
        let piece = |conn, data: &[u8]| Piece {
            pid: 1,
            conn,
            received: true,
            opened: true,
            size: data.len() as u64,
            data: data.to_vec(),
            ..Piece::default()
        };
        let mut w = Wire::default();
        w.take(piece(1, answer));
        assert_eq!(w.told(5 * QUIET, None).len(), 0);
        w.take(piece(1, b"0\r\n\r\n"));
        assert_eq!(w.told(5 * QUIET, None).len(), 1);
        assert_eq!(w.kept, 0);
        let long = [&answer[..], &vec![b'a'; OPENED - 200]].concat();
        let mut told = 0;
        for conn in 0..80 {
            w.take(piece(conn, &long));
            assert!(w.kept <= ALL + OPENED);
            if w.full() {
                told += w.told(0, None).len();
            }
        }
        assert!(told > 60);
    }
}
