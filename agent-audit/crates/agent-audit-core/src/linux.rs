//! Reads what the Linux kernel part (`bpf/agent-audit.bpf.c`) sends and turns it into rows. No system calls here, so it
//! is tested with bytes.
use crate::again::Told;
use crate::row::{Act, Row};
use crate::wire::Piece;
use std::collections::{HashMap, HashSet};
use std::net::Ipv6Addr;

pub const HEADER: usize = 64;

/// The kinds of `enum kind` in the kernel part, in its order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum Kind {
    Fork = 1,
    Exec,
    Args,
    Exit,
    OpenWrite,
    Read,
    Closed,
    Unlink,
    Rmdir,
    Mkdir,
    Link,
    Symlink,
    From,
    To,
    Renamed,
    Attr,
    Connect,
    Send,
    Listen,
    Bind,
    Mknod,
    Picked,
    Begin,
    Signal,
    Data,
    /// The folder that the next [`Kind::Name`] of this thread starts in.
    Dir,
    /// What a system call did to a file it named: `a` is the kind, `b` what that kind says beside the path.
    Name,
    /// Something was done in a way that is not seen.
    Blind,
    /// A file that was not opened for reading, because the kernel refused.
    Refused,
    /// A variable of a program that may say for which tool call it was started: `NAME=value`.
    Id,
}
const KINDS: [Kind; 30] = {
    use Kind::*;
    [
        Fork, Exec, Args, Exit, OpenWrite, Read, Closed, Unlink, Rmdir, Mkdir, Link, Symlink, From,
        To, Renamed, Attr, Connect, Send, Listen, Bind, Mknod, Picked, Begin, Signal, Data, Dir,
        Name, Blind, Refused, Id,
    ]
};

/// One event as the kernel part wrote it.
#[derive(Debug, Clone)]
pub struct Event<'a> {
    pub t: u64,
    pub ino: u64,
    pub size: u64,
    pub kind: Kind,
    pub pid: u32,
    pub ppid: u32,
    pub tid: u32,
    pub root: u32,
    pub dev: u32,
    pub a: u32,
    pub b: u32,
    pub data: &'a [u8],
}

/// `None` for bytes this version does not know.
pub fn parse(b: &[u8]) -> Option<Event<'_>> {
    let q = |o: usize| Some(u64::from_ne_bytes(b.get(o..o + 8)?.try_into().ok()?));
    let d = |o: usize| Some(u32::from_ne_bytes(b.get(o..o + 4)?.try_into().ok()?));
    let kind = *KINDS.get((d(24)? as usize).checked_sub(1)?)?;
    let len = d(60)? as usize;
    let data = b.get(HEADER..)?;
    Some(Event {
        t: q(0)?,
        ino: q(8)?,
        size: q(16)?,
        kind,
        pid: d(28)?,
        ppid: d(32)?,
        tid: d(36)?,
        root: d(40)?,
        dev: d(44)?,
        a: d(48)?,
        b: d(52)?,
        data: &data[..len.min(data.len())],
    })
}

/// Mount points by device: (folder inside the file system, where it is mounted), longest first.
#[derive(Default)]
pub struct Mounts {
    by: HashMap<u32, Vec<(String, String)>>,
    layered: bool,
    hidden: HashSet<u32>,
    /// Only some processes see these.
    theirs: HashSet<u32>,
}

impl Mounts {
    /// From the text of `/proc/self/mountinfo`.
    pub fn read(text: &str) -> Self {
        let mut m = Self::default();
        m.add(text);
        m
    }

    /// The table of a process that sees mounts of its own (a container, a sandbox).
    pub fn seen_by(&mut self, text: &str, dev: u32) {
        let mut theirs = Self::read(text);
        match theirs.by.remove(&dev) {
            Some(v) => {
                self.by.insert(dev, v);
                self.theirs.insert(dev);
            }
            // The process itself has no such mount: it is the inside of a layered one.
            None if theirs.layered => _ = self.hidden.insert(dev),
            None => {}
        }
    }

    fn add(&mut self, text: &str) {
        let m = self;
        for l in text.lines() {
            let f: Vec<&str> = l.split(' ').collect();
            let (Some((a, b)), Some(root), Some(at)) =
                (f.get(2).and_then(|d| d.split_once(':')), f.get(3), f.get(4))
            else {
                continue;
            };
            let dev = (a.parse::<u32>().unwrap_or(0) << 20) | b.parse::<u32>().unwrap_or(0);
            m.layered |= l.contains(" - overlay ");
            m.by.entry(dev)
                .or_default()
                .push((unescape(root), unescape(at)));
        }
        for v in m.by.values_mut() {
            v.sort_by_key(|(r, _)| std::cmp::Reverse(r.len()));
        }
    }

    pub fn knows(&self, dev: u32) -> bool {
        self.by.contains_key(&dev) || self.hidden.contains(&dev)
    }

    /// Whether a path on this device is only good for the process that named it. The same name is another file here.
    pub fn elsewhere(&self, dev: u32) -> bool {
        dev != 0 && (self.theirs.contains(&dev) || !self.by.contains_key(&dev))
    }

    /// The path of a file. `raw` holds the names from the file up to the top of its file system, each ended by a zero.
    pub fn path(&self, dev: u32, raw: &[u8], cut: bool) -> String {
        let mut names: Vec<_> = raw
            .split(|&c| c == 0)
            .filter(|s| !s.is_empty())
            .map(String::from_utf8_lossy)
            .collect();
        names.reverse();
        let p = format!("{}/{}", if cut { "/…" } else { "" }, names.join("/"));
        for (root, at) in self.by.get(&dev).into_iter().flatten() {
            let at = at.trim_end_matches('/');
            if root == "/" {
                return format!("{at}{p}");
            }
            if let Some(rest) = p
                .strip_prefix(root.as_str())
                .filter(|r| r.is_empty() || r.starts_with('/'))
            {
                return format!("{at}{rest}");
            }
        }
        // A container's own mount: the path as the container sees it.
        p
    }
}

/// `\040` is a space in mountinfo.
fn unescape(s: &str) -> String {
    ["\\040", "\\011", "\\012", "\\134"]
        .iter()
        .zip([" ", "\t", "\n", "\\"])
        .fold(s.to_owned(), |s, (a, b)| s.replace(a, b))
}

fn address(b: &[u8]) -> Option<String> {
    let family = u16::from_ne_bytes(b.get(..2)?.try_into().ok()?);
    let port = || Some(u16::from_be_bytes(b.get(2..4)?.try_into().ok()?));
    match family {
        1 => {
            let p = &b[2..];
            let end = |p: &[u8]| {
                String::from_utf8_lossy(p.split(|&c| c == 0).next().unwrap_or(p)).into_owned()
            };
            Some(if p.first() == Some(&0) {
                format!("unix:@{}", end(&p[1..]))
            } else {
                format!("unix:{}", end(p))
            })
        }
        2 => {
            let a = b.get(4..8)?;
            Some(format!("{}.{}.{}.{}:{}", a[0], a[1], a[2], a[3], port()?))
        }
        10 => {
            let a: [u8; 16] = b.get(8..24)?.try_into().ok()?;
            let a = Ipv6Addr::from(a);
            Some(match a.to_ipv4_mapped() {
                Some(v4) => format!("{v4}:{}", port()?),
                None => format!("[{a}]:{}", port()?),
            })
        }
        16 => None, // Netlink: the program talks to its own kernel.
        f => Some(format!("address family {f}")),
    }
}

/// What was sent or received. `clock` is the wall clock minus the kernel's.
pub fn piece(e: &Event<'_>, clock: u64) -> Option<Piece> {
    const ADDRESS: usize = 28;
    let opened = e.a & 2 != 0;
    let to = address(e.data.get(..ADDRESS)?);
    if !opened && to.is_none() {
        return None;
    }
    Some(Piece {
        t: e.t.wrapping_add(clock),
        root: e.root,
        pid: e.pid,
        ppid: e.ppid,
        tid: e.tid,
        conn: e.ino,
        received: e.a & 1 != 0,
        opened,
        over: e.a & 4 != 0,
        half: e.a & 8 != 0,
        first: false,
        to: to.filter(|_| !opened).unwrap_or_default(),
        size: e.size,
        data: e.data[ADDRESS..].to_vec(),
    })
}

#[derive(Debug, PartialEq)]
pub enum Out {
    Begin { root: u32, name: String },
    Row(u32, Row),
}

/// Joins events that belong together: a program's arguments, the two names of a rename, an opened and closed file.
#[derive(Default)]
pub struct Decoder {
    pub mounts: Mounts,
    /// Wall clock minus the kernel's clock.
    pub clock: u64,
    linked: HashSet<u32>,
    args: HashMap<u32, (u64, u32, u32, Vec<u8>)>,
    renames: HashMap<u32, Vec<(String, String)>>,
    /// The files each process has open to write to, and who started it.
    written: HashMap<(u32, u32, u64), u32>,
    read: HashMap<(u32, u32, u64), Told>,
    /// By thread, for the name that follows.
    folders: HashMap<u32, String>,
    blind: HashSet<u32>,
    /// Follows the links in a folder's path, where the name of a file came from the program. The kernel's have none.
    pub real: Option<fn(&str) -> String>,
}

/// Longest argument list kept.
const ARGS_MAX: usize = 160 * 1024;

impl Decoder {
    /// Whether the file is on a device the mount table does not have, so it should be read again.
    pub fn stale(&self, e: &Event<'_>) -> bool {
        has_path(e.kind) && !self.mounts.knows(e.dev)
    }

    fn row(&self, e: &Event<'_>, act: Act) -> Out {
        Out::Row(
            e.root,
            Row {
                t: e.t.wrapping_add(self.clock),
                pid: e.pid,
                ppid: e.ppid,
                linked: self.linked.contains(&e.pid),
                act,
            },
        )
    }

    /// The path of a file from the name a program gave, in this folder.
    fn full(&self, folder: &str, name: &str) -> String {
        let text = if name.starts_with('/') {
            name.to_owned()
        } else {
            format!("{folder}/{name}")
        };
        let text = text.trim_end_matches('/');
        let (folder, last) = text.rsplit_once('/').unwrap_or(("", text));
        // `..` goes up from where a link leads, so links are followed first.
        let folder = match self.real {
            Some(real) if !folder.is_empty() => real(folder),
            _ => folder.to_owned(),
        };
        let mut parts: Vec<&str> = vec![];
        for p in folder.split('/').chain([last]) {
            match p {
                "" | "." => {}
                ".." => _ = parts.pop(),
                p => parts.push(p),
            }
        }
        format!("/{}", parts.join("/"))
    }

    pub fn see(&mut self, e: &Event<'_>) -> Vec<Out> {
        let mut out = Vec::new();
        if e.kind != Kind::Args
            && let Some((t, ppid, root, b)) = self.args.remove(&e.pid)
        {
            let text = b.strip_suffix(&[0]).unwrap_or(&b);
            let args = text
                .split(|&c| c == 0)
                .map(|s| String::from_utf8_lossy(s).into_owned())
                .collect();
            out.push(self.row(
                &Event {
                    t,
                    ppid,
                    root,
                    ..e.clone()
                },
                Act::Args { args },
            ));
        }
        // On a layered file system every action happens twice: on the layer, which nobody sees mounted, and on top.
        if has_path(e.kind) && self.mounts.hidden.contains(&e.dev) {
            return out;
        }
        // A name from a program, put together, stands for the event that has the path in it.
        let (mut given, mut whole) = (None, None);
        if e.kind == Kind::Dir {
            let folder = self.mounts.path(e.dev, e.data, e.b & 1 != 0);
            self.folders.insert(e.tid, folder);
            return out;
        } else if e.kind == Kind::Name {
            let Some(&kind) = (e.a as usize).checked_sub(1).and_then(|k| KINDS.get(k)) else {
                return out;
            };
            let folder = self.folders.remove(&e.tid).unwrap_or_default();
            given = Some(self.full(&folder, &String::from_utf8_lossy(e.data)));
            whole = Some(Event {
                kind,
                a: e.b,
                b: 0,
                ..e.clone()
            });
        }
        let e = whole.as_ref().unwrap_or(e);
        let path = || {
            let kernel = || self.mounts.path(e.dev, e.data, e.b & 1 != 0);
            given.clone().unwrap_or_else(kernel)
        };
        let file = (e.pid, e.dev, e.ino);
        let proto = || {
            match e.a {
                1 => "tcp",
                2 => "udp",
                _ => "raw",
            }
            .to_owned()
        };
        let act = match e.kind {
            Kind::Begin => {
                out.push(Out::Begin {
                    root: e.root,
                    name: String::from_utf8_lossy(e.data)
                        .trim_end_matches('\0')
                        .to_owned(),
                });
                return out;
            }
            Kind::Fork => {
                if self.linked.contains(&e.pid) {
                    self.linked.insert(e.a);
                }
                Act::Start { child: e.a }
            }
            Kind::Exec => {
                let path = path();
                self.read.retain(|k, _| k.0 != e.pid);
                Act::Program { path }
            }
            Kind::Args => {
                let a = self
                    .args
                    .entry(e.pid)
                    .or_insert((e.t, e.ppid, e.root, vec![]));
                if a.3.len() < ARGS_MAX {
                    a.3.extend(e.data);
                }
                return out;
            }
            Kind::Id => {
                let text = String::from_utf8_lossy(e.data.strip_suffix(&[0]).unwrap_or(e.data));
                match text
                    .split_once('=')
                    .and_then(|(k, v)| crate::hooks::call_id(k, v))
                {
                    Some(act) => act,
                    None => return out,
                }
            }
            Kind::Exit => {
                self.read.retain(|k, _| k.0 != e.pid);
                self.written.retain(|k, _| k.0 != e.pid);
                let r = self.row(
                    e,
                    Act::End {
                        code: i64::from(e.a >> 8 & 255),
                        signal: e.a & 127,
                    },
                );
                self.linked.remove(&e.pid);
                self.blind.remove(&e.pid);
                self.renames.remove(&e.tid);
                self.folders.remove(&e.tid);
                out.push(r);
                return out;
            }
            Kind::OpenWrite => {
                let path = path();
                if self.written.insert(file, e.ppid).is_some() {
                    return out;
                }
                // FMODE_CREATED: this open made the file.
                if e.a & 0x10_0000 != 0 {
                    Act::Create { path }
                } else {
                    Act::OpenWrite { path }
                }
            }
            Kind::Closed => {
                let path = path();
                // A program that is being started has the files of the one that starts it for a moment, and may be the last
                // to let go of one.
                let by = [e.pid, e.ppid].into_iter().find_map(|pid| {
                    let ppid = self.written.remove(&(pid, file.1, file.2))?;
                    Some((pid, ppid))
                });
                let Some((pid, ppid)) = by else {
                    return out;
                };
                let act = Act::Saved {
                    path,
                    size: Some(e.size),
                };
                let mut row = self.row(e, act);
                if let Out::Row(_, r) = &mut row {
                    (r.pid, r.ppid) = (pid, ppid);
                    r.linked = self.linked.contains(&pid);
                }
                out.push(row);
                return out;
            }
            Kind::Read => {
                let path = path();
                if !self.read.entry(file).or_default().again(e.t) {
                    return out;
                }
                Act::Read { path }
            }
            Kind::From => {
                let p = path();
                self.renames
                    .entry(e.tid)
                    .or_default()
                    .push((p, String::new()));
                return out;
            }
            Kind::To => {
                let p = path();
                if let Some(r) = self.renames.get_mut(&e.tid).and_then(|v| v.last_mut()) {
                    r.1 = p;
                }
                return out;
            }
            Kind::Renamed => match self.renames.get_mut(&e.tid).and_then(Vec::pop) {
                Some((from, path)) if e.a == 0 => Act::Rename { from, path },
                _ => return out,
            },
            Kind::Attr => {
                let mut what = Vec::new();
                if e.a & 1 != 0 {
                    what.push(format!("permissions {:o}", e.a >> 8 & 0o7777));
                }
                for (bit, w) in [(2, "owner"), (4, "group"), (8, "length")] {
                    if e.a & bit != 0 {
                        what.push(w.to_owned());
                    }
                }
                Act::Change { path: path(), what }
            }
            Kind::Unlink => Act::Delete { path: path() },
            Kind::Rmdir => Act::Rmdir { path: path() },
            Kind::Mkdir => Act::Mkdir { path: path() },
            Kind::Link => Act::Link { path: path() },
            Kind::Symlink => Act::Symlink { path: path() },
            Kind::Mknod => Act::Mknod { path: path() },
            Kind::Picked => {
                let followed = e.b & 2 != 0;
                let path = path();
                if followed {
                    self.linked.insert(e.pid);
                } else if !self.read.entry(file).or_default().again(e.t) {
                    return out;
                }
                let act = Act::PickedUp {
                    path,
                    written_by: e.a,
                    program: String::new(),
                    followed,
                };
                out.push(Out::Row(
                    e.root,
                    Row {
                        t: e.t.wrapping_add(self.clock),
                        pid: e.pid,
                        ppid: e.ppid,
                        linked: true,
                        act,
                    },
                ));
                return out;
            }
            // Of every file. The one who writes it down knows which ones have secrets.
            Kind::Refused => Act::SecretRead {
                path: path(),
                program: String::new(),
                refused: true,
                by: String::new(),
                session: String::new(),
                temporary: false,
            },
            // Read by `piece`, and above.
            Kind::Data | Kind::Dir | Kind::Name => return out,
            Kind::Blind => {
                // How much is missing is not known: once for each program.
                if !self.blind.insert(e.pid) {
                    return out;
                }
                Act::Gap { lost: 1 }
            }
            Kind::Signal => Act::Signal {
                target: e.a,
                signal: e.b,
            },
            Kind::Connect | Kind::Send | Kind::Listen | Kind::Bind => {
                let Some(to) = address(e.data) else {
                    return out;
                };
                let proto = if to.starts_with("unix:") {
                    "unix".to_owned()
                } else {
                    proto()
                };
                match e.kind {
                    Kind::Connect => Act::Connect {
                        to,
                        proto,
                        host: String::new(),
                    },
                    Kind::Send => Act::Send {
                        to,
                        proto,
                        host: String::new(),
                    },
                    Kind::Listen => Act::Listen { to, proto },
                    _ => Act::Bind { to, proto },
                }
            }
        };
        out.push(self.row(e, act));
        out
    }
}

fn has_path(k: Kind) -> bool {
    use Kind::*;
    matches!(
        k,
        Exec | OpenWrite
            | Read
            | Closed
            | Unlink
            | Rmdir
            | Mkdir
            | Link
            | Symlink
            | From
            | To
            | Attr
            | Mknod
            | Picked
            | Dir
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const TABLE: &str = "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n2 1 0:30 / /tmp rw - tmpfs t rw\n3 1 8:2 /@home /home rw - btrfs /dev/sda2 rw\n4 1 0:31 / /my\\040disk rw - ext4 x rw\n";
    const ROOT: u32 = 8 << 20 | 1;

    struct E(Vec<u8>);
    fn ev(kind: Kind, pid: u32, dev: u32, ino: u64, a: u32, b: u32, data: &[u8]) -> E {
        let mut v = Vec::new();
        [100u64, ino, 5]
            .iter()
            .for_each(|n| v.extend(n.to_ne_bytes()));
        [kind as u32, pid, 1, pid, 9, dev, a, b, 0, data.len() as u32]
            .iter()
            .for_each(|n| v.extend(n.to_ne_bytes()));
        v.extend(data);
        v.extend([7; 9]); // The kernel's slot is longer than what was written.
        E(v)
    }
    fn decoder() -> Decoder {
        Decoder {
            mounts: Mounts::read(TABLE),
            clock: 1000,
            ..Decoder::default()
        }
    }
    fn see(d: &mut Decoder, e: E) -> Vec<Act> {
        d.see(&parse(&e.0).unwrap())
            .into_iter()
            .filter_map(|o| {
                if let Out::Row(9, r) = o {
                    Some(r.act)
                } else {
                    None
                }
            })
            .collect()
    }
    fn names(p: &str) -> Vec<u8> {
        p.rsplit('/')
            .filter(|s| !s.is_empty())
            .flat_map(|s| [s.as_bytes(), &[0]].concat())
            .collect()
    }

    #[test]
    fn a_name_from_a_system_call_starts_in_its_folder() {
        let mut d = decoder();
        d.real = Some(|f| f.replace("/tmp/link", "/home/me/deep"));
        let mut one = |folder: &str, kind: Kind, v, name: &str| {
            assert!(see(&mut d, ev(Kind::Dir, 5, 30, 1, 0, 0, &names(folder))).is_empty());
            see(
                &mut d,
                ev(Kind::Name, 5, 0, 0, kind as u32, v, name.as_bytes()),
            )
        };
        let path = |p: &str| p.to_owned();
        for (folder, name, want) in [
            ("/a", "x", "/tmp/a/x"),
            ("/a", "./b/../x", "/tmp/a/x"),
            ("/a", "sub/", "/tmp/a/sub"),
            ("/link", "../x", "/home/me/x"),
            ("/a", "/etc/x", "/etc/x"),
        ] {
            let path = path(want);
            assert_eq!(one(folder, Kind::Unlink, 0, name), [Act::Delete { path }]);
        }
        let what = vec!["permissions 755".to_owned()];
        assert_eq!(
            one("/a", Kind::Attr, 1 | 0o755 << 8, "x"),
            [Act::Change {
                path: path("/tmp/a/x"),
                what
            }]
        );
        assert!(one("/a", Kind::From, 0, "old").is_empty());
        assert!(one("/b", Kind::To, 0, "new").is_empty());
        assert_eq!(
            see(&mut d, ev(Kind::Renamed, 5, 0, 0, 0, 0, b"")),
            [Act::Rename {
                from: path("/tmp/a/old"),
                path: path("/tmp/b/new")
            }]
        );
        // Not a kind at all.
        assert!(see(&mut d, ev(Kind::Name, 5, 0, 0, 99, 0, b"x")).is_empty());
    }

    #[test]
    fn what_is_not_seen_is_said_once_for_each_program() {
        let mut d = decoder();
        let mut blind = |pid| see(&mut d, ev(Kind::Blind, pid, 0, 0, 1, 0, b""));
        assert_eq!(blind(5), [Act::Gap { lost: 1 }]);
        assert!(blind(5).is_empty());
        assert_eq!(blind(6), [Act::Gap { lost: 1 }]);
    }

    #[test]
    fn a_path_is_the_one_a_person_would_type() {
        let m = Mounts::read(TABLE);
        for (dev, inside, want) in [
            (ROOT, "/etc/passwd", "/etc/passwd"),
            (30, "/a b", "/tmp/a b"),
            (8 << 20 | 2, "/@home/me/x", "/home/me/x"),
            (31, "/f", "/my disk/f"),
            (77, "/in/container", "/in/container"),
        ] {
            assert_eq!(m.path(dev, &names(inside), false), want);
        }
        assert_eq!(m.path(ROOT, &names("/deep/x"), true), "/…/deep/x");
    }

    #[test]
    fn arguments_in_pieces_become_one_row_before_the_next_event() {
        let mut d = decoder();
        assert!(see(&mut d, ev(Kind::Args, 5, 0, 0, 0, 0, b"sh\0-c\0ec")).is_empty());
        assert!(see(&mut d, ev(Kind::Args, 5, 0, 0, 1, 0, b"ho hi\0")).is_empty());
        let got = see(&mut d, ev(Kind::Unlink, 5, ROOT, 3, 0, 0, &names("/x")));
        assert_eq!(
            got,
            [
                Act::Args {
                    args: vec!["sh".into(), "-c".into(), "echo hi".into()]
                },
                Act::Delete { path: "/x".into() }
            ]
        );
    }

    #[test]
    fn a_rename_is_one_row_and_a_failed_one_is_none() {
        let mut d = decoder();
        for (result, rows) in [(0, 1), (2, 0)] {
            see(&mut d, ev(Kind::From, 5, ROOT, 3, 0, 0, &names("/a")));
            see(&mut d, ev(Kind::To, 5, ROOT, 0, 0, 0, &names("/b")));
            let got = see(&mut d, ev(Kind::Renamed, 5, 0, 0, result, 0, b""));
            assert_eq!(got.len(), rows);
            assert!(got.iter().all(|a| *a
                == Act::Rename {
                    from: "/a".into(),
                    path: "/b".into()
                }));
        }
    }

    #[test]
    fn a_file_is_created_once_and_saved_once() {
        let mut d = decoder();
        let n = names("/f");
        assert_eq!(
            see(&mut d, ev(Kind::OpenWrite, 5, ROOT, 3, 0x10_0000, 0, &n)),
            [Act::Create { path: "/f".into() }]
        );
        assert!(see(&mut d, ev(Kind::OpenWrite, 5, ROOT, 3, 0, 0, &n)).is_empty());
        assert_eq!(
            see(&mut d, ev(Kind::Closed, 5, ROOT, 3, 0, 0, &n)),
            [Act::Saved {
                path: "/f".into(),
                size: Some(5)
            }]
        );
        assert!(see(&mut d, ev(Kind::Closed, 5, ROOT, 3, 0, 0, &n)).is_empty());
        assert_eq!(
            see(&mut d, ev(Kind::OpenWrite, 5, ROOT, 3, 0, 0, &n)),
            [Act::OpenWrite { path: "/f".into() }]
        );
    }

    #[test]
    fn a_file_is_saved_by_who_wrote_it_when_a_program_it_starts_closes_it() {
        let mut d = decoder();
        let n = names("/f");
        see(&mut d, ev(Kind::OpenWrite, 1, ROOT, 3, 0, 0, &n));
        // Process 1 started process 5.
        let closed = ev(Kind::Closed, 5, ROOT, 3, 0, 0, &n);
        match &d.see(&parse(&closed.0).unwrap())[..] {
            [Out::Row(9, r)] => assert_eq!((r.pid, r.act.name().as_str()), (1, "saved")),
            other => panic!("{other:?}"),
        }
        // And what it writes next is told again.
        assert_eq!(
            see(&mut d, ev(Kind::OpenWrite, 1, ROOT, 3, 0, 0, &n)).len(),
            1
        );
    }

    #[test]
    fn a_file_read_again_is_told_again_but_less_and_less_often() {
        let mut d = decoder();
        let n = names("/f");
        // A tool call each second for a while, and a program that looks at the file ten times a second for an hour.
        let told = |d: &mut Decoder, every: u64, times: u64| {
            (0..times)
                .filter(|i| {
                    let mut e = ev(Kind::Read, 5, ROOT, 3, 0, 0, &n);
                    e.0[..8].copy_from_slice(&(i * every).to_ne_bytes());
                    !see(d, e).is_empty()
                })
                .count()
        };
        assert_eq!(told(&mut d, 1_000_000_000, 3), 3);
        assert!((60..80).contains(&told(&mut decoder(), 100_000_000, 36_000)));
    }

    #[test]
    fn addresses_are_written_the_usual_way() {
        let v4 = |f: u16| [&f.to_ne_bytes()[..], &443u16.to_be_bytes(), &[1, 2, 3, 4]].concat();
        let v6 = |a: Ipv6Addr| {
            [
                &10u16.to_ne_bytes()[..],
                &443u16.to_be_bytes(),
                &[0; 4],
                &a.octets(),
            ]
            .concat()
        };
        assert_eq!(address(&v4(2)).unwrap(), "1.2.3.4:443");
        assert_eq!(
            address(&v6("2001:db8::1".parse().unwrap())).unwrap(),
            "[2001:db8::1]:443"
        );
        assert_eq!(
            address(&v6("::ffff:1.2.3.4".parse().unwrap())).unwrap(),
            "1.2.3.4:443"
        );
        assert_eq!(
            address(&[&1u16.to_ne_bytes()[..], b"/run/x.sock\0junk"].concat()).unwrap(),
            "unix:/run/x.sock"
        );
        assert_eq!(
            address(&[&1u16.to_ne_bytes()[..], b"\0name\0"].concat()).unwrap(),
            "unix:@name"
        );
        assert_eq!(address(&v4(40)).unwrap(), "address family 40");
        assert_eq!((address(&v4(16)), address(&[1])), (None, None));
        let mut d = decoder();
        assert_eq!(
            see(&mut d, ev(Kind::Send, 5, 0, 0, 2, 0, &v4(2))),
            [Act::Send {
                to: "1.2.3.4:443".into(),
                proto: "udp".into(),
                host: String::new()
            }]
        );
    }

    #[test]
    fn a_layered_file_system_gives_each_action_once() {
        let mut d = decoder();
        let table = "1 0 0:50 / / rw - overlay overlay rw\n";
        d.mounts = Mounts::read(table);
        // Nobody asked the process yet: too much is better than a hole.
        assert_eq!(
            see(&mut d, ev(Kind::Unlink, 5, ROOT, 3, 0, 0, &names("/x"))).len(),
            1
        );
        d.mounts.seen_by(table, ROOT);
        assert!(see(&mut d, ev(Kind::Unlink, 5, ROOT, 3, 0, 0, &names("/x"))).is_empty());
        assert_eq!(
            see(&mut d, ev(Kind::Unlink, 5, 50, 3, 0, 0, &names("/x"))).len(),
            1
        );
    }

    #[test]
    fn a_containers_own_mount_has_the_path_the_container_sees() {
        let mut m = Mounts::default();
        assert!(!m.knows(51));
        m.seen_by(
            "1 0 0:50 / / rw - overlay overlay rw\n2 1 0:51 / /tmp rw - tmpfs t rw\n",
            51,
        );
        assert!(m.knows(51));
        assert_eq!(m.path(51, &names("/x"), false), "/tmp/x");
    }

    #[test]
    fn a_program_the_agent_did_not_start_is_marked_with_its_children() {
        let mut d = decoder();
        let got = d.see(&parse(&ev(Kind::Picked, 5, ROOT, 3, 4, 2, &names("/job")).0).unwrap());
        assert!(matches!(
            &got[0],
            Out::Row(
                9,
                Row {
                    linked: true,
                    act: Act::PickedUp {
                        written_by: 4,
                        followed: true,
                        ..
                    },
                    ..
                }
            )
        ));
        see(&mut d, ev(Kind::Fork, 5, 0, 0, 6, 0, b""));
        let got = d.see(&parse(&ev(Kind::Unlink, 6, ROOT, 3, 0, 0, &names("/y")).0).unwrap());
        assert!(matches!(&got[0], Out::Row(_, Row { linked: true, .. })));
    }

    #[test]
    fn the_other_kinds_say_what_they_are() {
        let mut d = decoder();
        let n = names("/x");
        for (k, a, b, want) in [
            (Kind::Exit, 37 << 8, 0, "end"),
            (Kind::Exec, 0, 0, "program"),
            (Kind::Read, 1, 0, "read"),
            (Kind::Rmdir, 0, 0, "rmdir"),
            (Kind::Mkdir, 0, 0, "mkdir"),
            (Kind::Link, 0, 0, "link"),
            (Kind::Symlink, 0, 0, "symlink"),
            (Kind::Mknod, 0, 0, "mknod"),
            (Kind::Signal, 8, 9, "signal"),
            (Kind::Attr, 15 | 0o600 << 8, 0, "change"),
        ] {
            let got = see(&mut d, ev(k, 5, ROOT, 3, a, b, &n));
            assert_eq!(got.iter().map(Act::name).collect::<Vec<_>>(), [want]);
        }
        let got = d.see(&parse(&ev(Kind::Begin, 5, 0, 0, 0, 0, b"codex\0").0).unwrap());
        assert_eq!(
            got,
            [Out::Begin {
                root: 9,
                name: "codex".into()
            }]
        );
    }

    #[test]
    fn bytes_that_are_not_an_event_are_dropped() {
        assert!(parse(&[]).is_none());
        assert!(parse(&[0; 200]).is_none());
        assert!(parse(&[255; 200]).is_none());
    }
}
