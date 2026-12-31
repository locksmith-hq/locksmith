//! macOS, with administrator rights. Two tools that come with macOS report the whole computer: `eslogger` writes one
//! JSON object per program and file event (Endpoint Security), and `tcpdump` on `pktap` names the program behind each
//! packet. Both are read here; no Apple entitlement is needed.
//!
//! Apple does not promise that `eslogger`'s output stays the same, so a line this version cannot read is counted and
//! reported, never skipped in silence.
use crate::again::Told;
use crate::row::Act;
use crate::wire::Piece;
use serde::Deserialize;
use serde_json::Value;
use std::borrow::Cow;
use std::collections::HashMap;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// The events asked of `eslogger`.
/// Not `write`: macOS tells of each piece that is written, and drops events when they come too fast.
/// A file that is written is told when it is opened to write, and again with its size when it is closed.
/// Nor `mmap`: a file can be changed through memory only when it was opened to write, which was told, and nearly all of these
/// events are of libraries (7,282 of 7,297 while packages were installed).
pub const EVENTS: &[&str] = &[
    "exec",
    "fork",
    "exit",
    "open",
    "close",
    "create",
    "unlink",
    "rename",
    "link",
    "truncate",
    "setmode",
    "setowner",
    "setextattr",
    "deleteextattr",
    "clone",
    "copyfile",
    "exchangedata",
    "mknod",
    "uipc_connect",
    "uipc_bind",
    "signal",
];

/// One event, before it is known whose it is.
#[derive(Debug, Clone, PartialEq)]
pub struct Seen {
    pub t: u64,
    pub pid: u32,
    pub ppid: u32,
    pub act: Act,
}

/// Where a program was started and by whom, as the event of its start says. The program may be gone before anybody can ask.
#[derive(Debug, Clone, PartialEq)]
pub struct Began {
    pub t: u64,
    pub pid: u32,
    pub folder: Option<String>,
    /// The account and its group.
    pub ids: Option<(u32, u32)>,
    /// The hash of its code, when it is signed as the Locksmith app: see [`as_app`].
    pub app: Option<String>,
}

/// What the Locksmith app is signed as.
pub const APP: &str = "dev.locksmith.desktop";

/// The hash of this program's code, when it says it is the Locksmith app and runs as it was signed: the system checked it
/// as it started, takes no library or debugger into it, and ends it when its code changes. Anybody can sign a program with
/// this name, so who signed it is still to be looked at.
///
/// Where System Integrity Protection is off, the system does take a library into it, by a variable that starts with `DYLD_`.
/// The app is never started with one.
fn as_app(exec: &Value) -> Option<String> {
    let target = &exec["target"];
    // `kern/cs_blobs.h` of the system.
    const VALID: u64 = 0x1;
    const DEBUGGABLE: u64 = 0x4;
    const RUNTIME: u64 = 0x1_0000;
    const DEBUGGED: u64 = 0x1000_0000;
    let flags = target["codesigning_flags"].as_u64()?;
    let whole =
        flags & (VALID | RUNTIME) == VALID | RUNTIME && flags & (DEBUGGABLE | DEBUGGED) == 0;
    let mut env = exec["env"].as_array()?.iter();
    if env.any(|v| v.as_str().is_none_or(|v| v.starts_with("DYLD_"))) {
        return None;
    }
    let hash = target["cdhash"].as_str()?;
    let is_hash = hash.len() == 40 && hash.bytes().all(|b| b.is_ascii_hexdigit());
    (whole && is_hash && target["signing_id"] == APP).then(|| hash.to_owned())
}

#[derive(Default)]
pub struct Security {
    /// Of the programs that started since the reader took these.
    pub began: Vec<Began>,
    next: Option<u64>,
    /// Events macOS says it dropped (a hole in its numbers).
    pub lost: u64,
    /// Lines this version could not read.
    pub unread: u64,
    /// The time of the newest event, also of one that says nothing.
    pub upto: u64,
}

/// What macOS says of one thing that happened, whoever read it from the system. What comes after this does not know the source.
#[derive(Default)]
pub struct Event {
    seq: Option<u64>,
    t: Option<u64>,
    began: Option<Began>,
    /// `None` when this version could not read it.
    seen: Option<Vec<Seen>>,
}

/// The parts of a line that are read. Half of it is about the program that did it, over and over, and that is only skipped.
#[derive(Deserialize)]
struct Message<'a> {
    #[serde(borrow, default)]
    time: Cow<'a, str>,
    global_seq_num: Option<u64>,
    process: Option<Process>,
    #[serde(default)]
    event: Value,
}
#[derive(Deserialize)]
struct Process {
    ppid: u32,
    audit_token: Token,
}
#[derive(Deserialize)]
struct Token {
    pid: u32,
}

impl Event {
    /// From a line of `eslogger`. Needs none of the others, so several can be read at once.
    pub fn read(l: &str) -> Self {
        let Ok(m) = serde_json::from_str::<Message>(l) else {
            return Self::default();
        };
        let t = OffsetDateTime::parse(&m.time, &Rfc3339).ok();
        let t = t.map(|t| t.unix_timestamp_nanos() as u64);
        let mut began = None;
        let seen = t
            .zip(m.process)
            .and_then(|(t, by)| acts(t, by.audit_token.pid, by.ppid, &m.event, &mut began));
        Self {
            seq: m.global_seq_num,
            t,
            began,
            seen,
        }
    }
}

impl Security {
    /// One line of `eslogger`, in the order they came.
    pub fn line(&mut self, l: &str) -> Vec<Seen> {
        self.take(Event::read(l))
    }

    /// The same, for an event that was read already.
    pub fn take(&mut self, l: Event) -> Vec<Seen> {
        if let Some(n) = l.seq {
            if let Some(want) = self.next.filter(|w| n > *w) {
                self.lost += n - want;
            }
            self.next = Some(n + 1);
        }
        self.upto = self.upto.max(l.t.unwrap_or(0));
        self.began.extend(l.began);
        l.seen.unwrap_or_else(|| {
            self.unread += 1;
            vec![]
        })
    }
}

fn acts(
    t: u64,
    pid: u32,
    ppid: u32,
    event: &Value,
    began: &mut Option<Began>,
) -> Option<Vec<Seen>> {
    let (kind, e) = event.as_object()?.iter().next()?;
    let file = |f: &Value| f["path"].as_str().map(str::to_owned);
    // A new name is a folder and a name; a name that existed is a file.
    let place = |d: &Value| {
        file(&d["existing_file"]).or_else(|| {
            Some(join(
                d["new_path"]["dir"]["path"].as_str()?,
                d["new_path"]["filename"].as_str()?,
            ))
        })
    };
    let in_dir = |dir: &str, name: &str| Some(join(e[dir]["path"].as_str()?, e[name].as_str()?));
    let change = |what: &str| {
        Some(vec![Act::Change {
            path: file(&e["target"])?,
            what: vec![what.into()],
        }])
    };
    let acts = match kind.as_str() {
        "fork" => vec![Act::Start {
            child: pid_of(&e["child"])?,
        }],
        "exec" => {
            let path = file(&e["target"]["executable"])?;
            let args = e["args"]
                .as_array()?
                .iter()
                .filter_map(|a| a.as_str().map(str::to_owned))
                .collect();
            let id = |name: &str| Some(e["target"]["audit_token"][name].as_u64()? as u32);
            *began = Some(Began {
                t,
                pid,
                folder: file(&e["cwd"]),
                ids: id("euid").zip(id("egid")),
                app: as_app(e),
            });
            let said = e["env"].as_array().into_iter().flatten().filter_map(|v| {
                let (name, value) = v.as_str()?.split_once('=')?;
                crate::hooks::call_id(name, value)
            });
            [Act::Program { path }, Act::Args { args }]
                .into_iter()
                .chain(said)
                .collect()
        }
        "exit" => {
            let s = e["stat"].as_i64()?;
            vec![Act::End {
                code: s >> 8 & 255,
                signal: (s & 127) as u32,
            }]
        }
        "open" => {
            let (path, flags) = (file(&e["file"])?, e["fflag"].as_u64()?);
            let folder = e["file"]["stat"]["st_mode"]
                .as_u64()
                .is_some_and(|m| m & 0o170_000 == 0o040_000);
            // Listing a folder is no reading.
            if folder || terminal_or_null(&e["file"]) {
                vec![]
            } else if flags & 2 != 0 {
                vec![Act::OpenWrite { path }]
            } else {
                vec![Act::Read { path }]
            }
        }
        "close" if e["modified"].as_bool()? && !terminal_or_null(&e["target"]) => {
            let f = &e["target"];
            vec![Act::Saved {
                path: file(f)?,
                size: f["stat"]["st_size"].as_u64(),
            }]
        }
        "create" => {
            let (d, path) = (&e["destination"], place(&e["destination"])?);
            let mode = d["new_path"]["mode"]
                .as_u64()
                .or_else(|| d["existing_file"]["stat"]["st_mode"].as_u64())
                .unwrap_or(0);
            vec![if mode & 0o170_000 == 0o040_000 {
                Act::Mkdir { path }
            } else if mode & 0o170_000 == 0o120_000 {
                Act::Symlink { path }
            } else {
                Act::Create { path }
            }]
        }
        "mknod" => vec![Act::Mknod {
            path: place(&e["destination"]).or_else(|| in_dir("target_dir", "target_filename"))?,
        }],
        "unlink" => {
            let path = file(&e["target"])?;
            let folder = e["target"]["stat"]["st_mode"]
                .as_u64()
                .is_some_and(|m| m & 0o170_000 == 0o040_000);
            vec![if folder {
                Act::Rmdir { path }
            } else {
                Act::Delete { path }
            }]
        }
        "rename" => vec![Act::Rename {
            from: file(&e["source"])?,
            path: place(&e["destination"])?,
        }],
        "link" => vec![Act::Link {
            path: in_dir("target_dir", "target_filename")?,
        }],
        "clone" => vec![
            Act::Read {
                path: file(&e["source"])?,
            },
            Act::Create {
                path: in_dir("target_dir", "target_name")?,
            },
        ],
        "copyfile" => {
            let to = file(&e["target_file"]).or_else(|| in_dir("target_dir", "target_name"))?;
            vec![
                Act::Read {
                    path: file(&e["source"])?,
                },
                Act::Create { path: to },
            ]
        }
        "exchangedata" => vec![
            Act::OpenWrite {
                path: file(&e["file1"])?,
            },
            Act::OpenWrite {
                path: file(&e["file2"])?,
            },
        ],
        "truncate" => change("length")?,
        "setmode" => change(&format!("permissions {:o}", e["mode"].as_u64()? & 0o7777))?,
        "setowner" => change("owner")?,
        "setextattr" | "deleteextattr" => change(&format!("attribute {}", e["extattr"].as_str()?))?,
        "uipc_connect" => vec![Act::Connect {
            to: format!("unix:{}", file(&e["file"])?),
            proto: "unix".into(),
            host: String::new(),
        }],
        "uipc_bind" => vec![Act::Listen {
            to: format!("unix:{}", in_dir("dir", "filename")?),
            proto: "unix".into(),
        }],
        "signal" => vec![Act::Signal {
            target: pid_of(&e["target"])?,
            signal: e["sig"].as_u64()? as u32,
        }],
        _ => vec![],
    };
    Some(
        acts.into_iter()
            .map(|act| Seen { t, pid, ppid, act })
            .collect(),
    )
}

/// `/dev/null`, a terminal, `/dev/dtracehelper` that every program opens when it starts: a device that keeps nothing.
/// A raw disk is one too, by its kind, and what is on it is worth a line.
fn terminal_or_null(file: &Value) -> bool {
    file["stat"]["st_mode"]
        .as_u64()
        .is_some_and(|m| m & 0o170_000 == 0o020_000)
        && !file["path"]
            .as_str()
            .is_some_and(|p| p.starts_with("/dev/rdisk"))
}

fn pid_of(p: &Value) -> Option<u32> {
    Some(p["audit_token"]["pid"].as_u64()? as u32)
}

fn join(dir: &str, name: &str) -> String {
    format!("{}/{name}", dir.trim_end_matches('/'))
}

/// The events of ours this macOS has: `eslogger` refuses to start when one name is unknown to it. `list` is what it
/// answers to `--list-events`.
pub fn known(list: &str) -> Vec<&'static str> {
    EVENTS
        .iter()
        .filter(|e| list.split_whitespace().any(|k| k == **e))
        .copied()
        .collect()
}

/// The packets worth reading: the first of each TCP connection from the side that opens it, UDP, and the packets that name
/// the other side: the hello of a sealed connection, and the beginning of a web request. `tcp[]` is for IPv4 only.
pub fn packets() -> String {
    let four = (
        "tcp[((tcp[12] & 0xf0) >> 2)",
        "tcp[tcpflags] & (tcp-syn|tcp-ack) = tcp-syn",
        "tcp",
    );
    let six = (
        "ip6[(40 + ((ip6[52] & 0xf0) >> 2))",
        "ip6[53] & 0x12 = 2",
        "ip6[6] = 6",
    );
    let begins = |data: &str| {
        // A TLS record with a hello in it, or a word such as `POST`.
        let mut any = vec![format!("({data}] = 0x16 and {data} + 5] = 1)")];
        any.extend(
            [
                "GET ", "POST", "PUT ", "PATC", "DELE", "HEAD", "OPTI", "CONN",
            ]
            .map(|w| {
                let n = w.bytes().fold(0u32, |n, b| n << 8 | u32::from(b));
                format!("{data}:4] = {n:#x}")
            }),
        );
        any.join(" or ")
    };
    let of = |(data, opens, tcp): (&str, &str, &str)| {
        format!("({tcp} and ({opens} or {}))", begins(data))
    };
    format!("{} or {} or udp", of(four), of(six))
}
/// How `tcpdump` is asked: all interfaces, the program's name and id, seconds since 1970, no name lookups, and the bytes.
pub const TCPDUMP: &[&str] = &[
    "-i",
    "pktap,all",
    "-k",
    "NPD",
    "-tt",
    "-n",
    "-l",
    "--immediate-mode",
    "-q",
    "-x",
    "-s",
    "16384",
];

/// What a line said.
#[derive(Debug, PartialEq)]
pub enum Packet {
    Row(Seen),
    Data(Piece),
}

/// A packet whose bytes are on the lines after it.
struct Coming {
    piece: Piece,
    udp: bool,
    bytes: Vec<u8>,
}

#[derive(Default)]
pub struct Packets {
    said: HashMap<(u32, String), Told>,
    coming: Option<Coming>,
}

impl Packets {
    /// One line of `tcpdump`:
    /// `1735112345.123456 (en0, proc curl:812, eproc curl:812, out) IP 10.0.0.2.50100 > 1.2.3.4.443: tcp 0`
    /// Only what leaves is a row, once per program and address. The bytes come after it: `\t0x0010:  4500 0034 ...`.
    pub fn line(&mut self, l: &str) -> Option<Packet> {
        if let Some(hex) = l.trim_start().strip_prefix("0x") {
            return self.bytes(hex).map(Packet::Data);
        }
        self.coming = None;
        let (stamp, rest) = l
            .trim_start()
            .split_once(" (")
            .or_else(|| l.trim_start().split_once('('))?;
        let (sec, micro) = stamp.trim().split_once('.')?;
        let t = sec.parse::<u64>().ok()?.checked_mul(1_000_000_000)?
            + micro.parse::<u64>().ok()? * 1000;
        let (about, packet) = rest
            .split_once(") IP")
            .map(|(a, p)| (a, p.trim_start_matches('6').trim_start()))?;
        let out = about.split(", ").any(|p| p == "out");
        // `eproc` is the program a system service works for (a browser's network helper).
        let who = |label: &str| {
            let p = about.split(", ").find_map(|p| p.strip_prefix(label))?;
            p.rsplit_once(':')?.1.parse::<u32>().ok()
        };
        let pid = who("eproc ").or_else(|| who("proc "));
        let (from, to) = packet.split_once(" > ")?;
        let (to, tail) = to.split_once(": ")?;
        let (from, to) = (address(from)?, address(to)?);
        let udp = !tail.starts_with("tcp");
        let data = tail != "tcp 0";
        // The answer to a name lookup comes back to a service of macOS, and is good for every program.
        let answer = udp && !out && from.ends_with(":53");
        if answer || out && data && (!udp || to.ends_with(":53")) {
            let conn = from.rsplit(':').next()?.parse().ok()?;
            self.coming = Some(Coming {
                piece: Piece {
                    t,
                    pid: pid.unwrap_or(0),
                    conn,
                    received: answer,
                    first: true,
                    to: if answer { from } else { to.clone() },
                    ..Piece::default()
                },
                udp,
                bytes: vec![],
            });
        }
        let pid = pid.filter(|_| out)?;
        // A new connection is told again, because the program may have read something since. Not each of thousands, and not the
        // later packets of the same one.
        let who = (pid, to.clone());
        if !udp && data && self.said.contains_key(&who)
            || !self.said.entry(who).or_default().again(t)
        {
            return None;
        }
        let act = if udp {
            Act::Send {
                to,
                proto: "udp".into(),
                host: String::new(),
            }
        } else {
            Act::Connect {
                to,
                proto: "tcp".into(),
                host: String::new(),
            }
        };
        Some(Packet::Row(Seen {
            t,
            pid,
            ppid: 0,
            act,
        }))
    }

    /// Sixteen bytes. The packet says itself how long it is, so its last line is known.
    fn bytes(&mut self, hex: &str) -> Option<Piece> {
        let c = self.coming.as_mut()?;
        let digits: String = hex.split_once(':')?.1.split_whitespace().take(8).collect();
        for d in digits.as_bytes().as_chunks::<2>().0 {
            c.bytes
                .push(u8::from_str_radix(std::str::from_utf8(d).ok()?, 16).ok()?);
        }
        let b = &c.bytes;
        let two = |at: usize| Some(usize::from(*b.get(at)?) << 8 | usize::from(*b.get(at + 1)?));
        let (start, all) = match b.first()? >> 4 {
            4 => (usize::from(b[0] & 15) * 4, two(2)?),
            _ => (40, 40 + two(4)?),
        };
        if b.len() < all.min(16_000) {
            return None;
        }
        let start = start
            + if c.udp {
                8
            } else {
                usize::from(*b.get(start + 12)? >> 4) * 4
            };
        let mut c = self.coming.take()?;
        c.piece.data = c.bytes.get(start..all.min(c.bytes.len()))?.to_vec();
        c.piece.size = c.piece.data.len() as u64;
        (!c.piece.data.is_empty()).then_some(c.piece)
    }

    /// The process ended: its id may be used again.
    pub fn forget(&mut self, pid: u32) {
        self.said.retain(|s, _| s.0 != pid);
    }
}

/// `10.0.0.2.443` as `10.0.0.2:443`.
fn address(s: &str) -> Option<String> {
    let (host, port) = s.rsplit_once('.')?;
    let port: u16 = port.parse().ok()?;
    Some(if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn msg(seq: u64, event: Value) -> String {
        json!({"schema_version": 1, "version": 10, "time": "2026-12-25T08:00:00.000000005Z", "global_seq_num": seq,
            "process": {"audit_token": {"pid": 40, "ruid": 501}, "ppid": 1, "executable": {"path": "/bin/zsh"}}, "event": event}).to_string()
    }
    fn one(event: Value) -> Vec<Act> {
        let mut s = Security::default();
        let got = s.line(&msg(1, event)).into_iter().map(|x| x.act).collect();
        assert_eq!((s.unread, s.lost), (0, 0));
        got
    }
    fn file(p: &str, mode: u32) -> Value {
        json!({"path": p, "path_truncated": false, "stat": {"st_mode": mode, "st_size": 12}})
    }
    const REG: u32 = 0o100_644;

    #[test]
    fn only_a_program_that_runs_as_it_was_signed_can_be_the_app() {
        let hash = "0123456789ABCDEF0123456789abcdef01234567";
        let app = |id: &str, flags: u64, hash: &str, env: Value| {
            let mut s = Security::default();
            s.line(&msg(
                1,
                json!({"exec": {"args": [], "env": env, "target": {"executable": file("/l", REG), "audit_token": {"pid": 40},
                    "signing_id": id, "codesigning_flags": flags, "cdhash": hash}}}),
            ));
            s.began.remove(0).app
        };
        let usual = || json!(["HOME=/Users/dana", "NOT_DYLD_=1"]);
        assert_eq!(app(APP, 0x1_0001, hash, usual()).as_deref(), Some(hash));
        // A library of the agent's comes with it, or it cannot be told.
        for env in [
            json!(["A=1", "DYLD_INSERT_LIBRARIES=/x.dylib"]),
            json!([7]),
            Value::Null,
        ] {
            assert_eq!(app(APP, 0x1_0001, hash, env), None);
        }
        for (id, flags, hash) in [
            ("com.example.other", 0x1_0001, hash),
            // Its signature is broken, it takes any library, it can be debugged, and somebody does.
            (APP, 0x1_0000, hash),
            (APP, 0x1, hash),
            (APP, 0x1_0005, hash),
            (APP, 0x1001_0001, hash),
            (APP, 0x1_0001, "\" or anchor apple"),
        ] {
            assert_eq!(app(id, flags, hash, usual()), None, "{id} {flags:x}");
        }
    }

    #[test]
    fn a_program_and_its_arguments() {
        let got = one(
            json!({"exec": {"args": ["node", "/x/codex"], "env": ["KEY=never kept", "CODEX_TOOL_CALL_ID=call_1"], "cwd": file("/x", 0o40755),
            "target": {"executable": file("/usr/bin/node", REG), "audit_token": {"pid": 40}}}}),
        );
        assert_eq!(
            got,
            [
                Act::Program {
                    path: "/usr/bin/node".into()
                },
                Act::Args {
                    args: vec!["node".into(), "/x/codex".into()]
                },
                Act::ForCall {
                    id: "call_1".into()
                }
            ]
        );
    }

    #[test]
    fn a_start_says_in_which_folder_and_by_whom() {
        let mut s = Security::default();
        let start = |more: Value| {
            let mut e = json!({"args": [], "target": {"executable": file("/bin/x", REG), "audit_token": more}});
            e["cwd"] = file("/Users/me/shop", 0o40755);
            json!({"exec": e})
        };
        // `sudo` runs as root, whoever called it.
        s.line(&msg(
            1,
            start(json!({"pid": 40, "ruid": 501, "euid": 0, "egid": 20})),
        ));
        s.line(&msg(2, start(json!({"pid": 40}))));
        let got: Vec<_> = s
            .began
            .iter()
            .map(|b| (b.pid, b.folder.as_deref(), b.ids))
            .collect();
        assert_eq!(
            got,
            [
                (40, Some("/Users/me/shop"), Some((0, 20))),
                (40, Some("/Users/me/shop"), None)
            ]
        );
    }

    #[test]
    fn only_events_this_macos_has_are_asked_for() {
        assert_eq!(known("access\nexec\nfork\nxpc_connect\n"), ["exec", "fork"]);
        assert!(known("").is_empty());
    }

    #[test]
    fn who_and_when() {
        let s = &Security::default().line(&msg(
            1,
            json!({"fork": {"child": {"audit_token": {"pid": 41}}}}),
        ))[0];
        assert_eq!(
            (s.t, s.pid, s.ppid, &s.act),
            (1_798_185_600_000_000_005, 40, 1, &Act::Start { child: 41 })
        );
    }

    #[test]
    fn every_event_that_is_asked_for_is_read() {
        let new = |mode: u32| json!({"destination_type": 1, "destination": {"new_path": {"dir": file("/d", 0o40755), "filename": "n", "mode": mode}}});
        let old =
            json!({"destination_type": 0, "destination": {"existing_file": file("/d/n", REG)}});
        let t = |f: Value| json!({"target": f});
        let cases = [
            (
                "exec",
                json!({"args": [], "target": {"executable": file("/p", REG)}}),
                "program,args",
            ),
            (
                "fork",
                json!({"child": {"audit_token": {"pid": 2}}}),
                "start",
            ),
            ("exit", json!({"stat": 9472}), "end"),
            ("open", json!({"fflag": 1, "file": file("/f", REG)}), "read"),
            (
                "open",
                json!({"fflag": 3, "file": file("/f", REG)}),
                "open_write",
            ),
            ("open", json!({"fflag": 1, "file": file("/f", 0o40755)}), ""),
            (
                "open",
                json!({"fflag": 3, "file": file("/dev/null", 0o20666)}),
                "",
            ),
            (
                "open",
                json!({"fflag": 3, "file": file("/dev/ttys001", 0o20620)}),
                "",
            ),
            (
                "open",
                json!({"fflag": 3, "file": file("/dev/rdisk2", 0o20640)}),
                "open_write",
            ),
            (
                "close",
                json!({"modified": true, "target": file("/f", REG)}),
                "saved",
            ),
            (
                "close",
                json!({"modified": false, "target": file("/f", REG)}),
                "",
            ),
            ("create", new(REG), "create"),
            ("create", old.clone(), "create"),
            ("create", new(0o40755), "mkdir"),
            ("create", new(0o120_755), "symlink"),
            ("unlink", t(file("/f", REG)), "delete"),
            ("unlink", t(file("/f", 0o40755)), "rmdir"),
            (
                "rename",
                json!({"source": file("/f", REG), "destination": new(0)["destination"]}),
                "rename",
            ),
            (
                "link",
                json!({"source": file("/f", REG), "target_dir": file("/d", 0), "target_filename": "n"}),
                "link",
            ),
            ("truncate", t(file("/f", REG)), "change"),
            (
                "setmode",
                json!({"mode": 33261, "target": file("/f", REG)}),
                "change",
            ),
            (
                "setowner",
                json!({"uid": 0, "gid": 0, "target": file("/f", REG)}),
                "change",
            ),
            (
                "setextattr",
                json!({"extattr": "user.note", "target": file("/f", REG)}),
                "change",
            ),
            (
                "deleteextattr",
                json!({"extattr": "user.note", "target": file("/f", REG)}),
                "change",
            ),
            (
                "clone",
                json!({"source": file("/f", REG), "target_dir": file("/d", 0), "target_name": "n"}),
                "read,create",
            ),
            (
                "copyfile",
                json!({"source": file("/f", REG), "target_file": null, "target_dir": file("/d", 0), "target_name": "n"}),
                "read,create",
            ),
            (
                "exchangedata",
                json!({"file1": file("/f", REG), "file2": file("/g", REG)}),
                "open_write,open_write",
            ),
            (
                "mknod",
                json!({"destination": {"new_path": {"dir": file("/d", 0), "filename": "n"}}}),
                "mknod",
            ),
            (
                "uipc_connect",
                json!({"file": file("/s", 0), "domain": 1}),
                "connect",
            ),
            (
                "uipc_bind",
                json!({"dir": file("/d", 0), "filename": "s", "mode": 0}),
                "listen",
            ),
            (
                "signal",
                json!({"sig": 9, "target": {"audit_token": {"pid": 7}}}),
                "signal",
            ),
        ];
        for (k, e, want) in &cases {
            let got = one(json!({*k: e}));
            assert_eq!(
                got.iter().map(Act::name).collect::<Vec<_>>().join(","),
                *want,
                "{k} {e}"
            );
        }
        assert!(
            EVENTS.iter().all(|e| cases.iter().any(|c| c.0 == *e)),
            "an event is asked for and never tested"
        );
        assert_eq!(
            one(json!({"exit": {"stat": 9472}})),
            [Act::End {
                code: 37,
                signal: 0
            }]
        );
        assert_eq!(one(json!({"create": new(REG)}))[0].path(), Some("/d/n"));
    }

    #[test]
    fn dropped_events_and_lines_it_cannot_read_are_counted() {
        let mut s = Security::default();
        s.line(&msg(1, json!({"exit": {"stat": 0}})));
        s.line(&msg(5, json!({"exit": {"stat": 0}})));
        assert_eq!((s.lost, s.unread), (3, 0));
        s.line("half a li");
        s.line(&msg(6, json!({"open": {"changed": "by Apple"}})));
        assert_eq!(s.unread, 2);
    }

    #[test]
    fn a_connection_is_named_after_its_program_once() {
        let mut p = Packets::default();
        let l = "1798185600.000005 (en0, proc com.apple.WebKi:900, eproc curl:812, out) IP 10.0.0.2.50100 > 1.2.3.4.443: tcp 0";
        let row = |p: Option<Packet>| match p {
            Some(Packet::Row(s)) => s,
            p => panic!("{p:?}"),
        };
        let s = row(p.line(l));
        assert_eq!(
            (s.t, s.pid, s.act),
            (
                1_798_185_600_000_005_000,
                812,
                Act::Connect {
                    to: "1.2.3.4:443".into(),
                    proto: "tcp".into(),
                    host: String::new()
                }
            )
        );
        assert!(p.line(l).is_none(), "said already");
        let later = l.replace("5600.0", "5604.0");
        let hello = later.replace("tcp 0", "tcp 517");
        assert!(p.line(&hello).is_none(), "the same connection");
        assert!(p.line(&later).is_some(), "a new one");
        p.forget(812);
        assert!(p.line(l).is_some());
        let six =
            "1.000005 (en0, proc dig:9, out) IP6 fe80::1.5000 > 2001:db8::1.53: UDP, length 30";
        assert_eq!(
            row(p.line(six)).act,
            Act::Send {
                to: "[2001:db8::1]:53".into(),
                proto: "udp".into(),
                host: String::new()
            }
        );
    }

    #[test]
    fn a_packet_that_came_in_or_has_no_program_is_not_a_row() {
        let mut p = Packets::default();
        for l in [
            "1.000005 (en0, proc curl:812, in) IP 1.2.3.4.443 > 10.0.0.2.50100: tcp 0",
            "1.000005 (en0, out) IP 1.2.3.4.443 > 10.0.0.2.5: tcp 0",
            "1.000005 (en0, proc curl:, out) IP 1.2.3.4.443 > 10.0.0.2.5: tcp 0",
            "tcpdump: listening on pktap",
            "",
        ] {
            assert_eq!(p.line(l), None, "{l}");
        }
    }

    /// A packet as `tcpdump -x` prints it.
    fn dump(b: &[u8]) -> Vec<String> {
        b.chunks(16)
            .enumerate()
            .map(|(i, l)| {
                let w: Vec<String> = l
                    .chunks(2)
                    .map(|w| w.iter().map(|b| format!("{b:02x}")).collect())
                    .collect();
                format!("\t0x{:04x}:  {}", i * 16, w.join(" "))
            })
            .collect()
    }

    #[test]
    fn the_bytes_after_a_line_are_what_was_sent() {
        let mut p = Packets::default();
        let text = b"POST / HTTP/1.1\r\nHost: site.test\r\n\r\nhello";
        let mut b = vec![0x45, 0, 0, 40 + text.len() as u8];
        b.extend([0; 16]);
        b.extend([0; 12]);
        b.extend([0x50, 0x18, 0, 0, 0, 0, 0, 0]);
        b.extend(text);
        // Padding of a short packet is not a part of it.
        b.extend([0; 3]);
        let l = "1.000005 (en0, proc curl:812, out) IP 10.0.0.2.50100 > 1.2.3.4.80: tcp 41";
        assert!(matches!(p.line(l), Some(Packet::Row(_))));
        let got: Vec<_> = dump(&b).iter().filter_map(|l| p.line(l)).collect();
        let [Packet::Data(d)] = &got[..] else {
            panic!("{got:?}")
        };
        assert_eq!((d.data.as_slice(), d.pid, d.conn), (&text[..], 812, 50100));
        assert_eq!((d.to.as_str(), d.received), ("1.2.3.4:80", false));

        let mut b = vec![0x60, 0, 0, 0, 0, 12, 17, 64];
        b.extend([0; 32]);
        b.extend([0, 53, 0, 9, 0, 12, 0, 0, 1, 2, 3, 4]);
        let l = "1.000006 (en0, proc mDNSResponder:178, in) IP6 2001:db8::1.53 > fe80::1.5000: UDP, length 4";
        assert_eq!(p.line(l), None);
        let got: Vec<_> = dump(&b).iter().filter_map(|l| p.line(l)).collect();
        let [Packet::Data(d)] = &got[..] else {
            panic!("{got:?}")
        };
        assert_eq!((d.data.as_slice(), d.received), (&[1, 2, 3, 4][..], true));
        assert_eq!(p.line("\t0x0000:  4500"), None, "of no packet");
    }
}
