//! Windows, with administrator rights. Windows reports programs, files, the registry, the network and name lookups
//! through its own event tracing. This turns those events, already read into plain values, into [`Act`]s; the calls to
//! Windows are in the program itself.
use crate::row::Act;
use std::collections::HashMap;

/// One event of Windows, as the values this program reads from it.
#[derive(Debug, Clone, PartialEq)]
pub enum Raw {
    /// The kernel's process event. It has the command line, unlike the newer one.
    ProcessStart {
        pid: u32,
        ppid: u32,
        image: String,
        command: String,
    },
    ProcessEnd {
        pid: u32,
        code: u32,
    },
    /// A file was opened. `object` names it in the events that follow.
    Open {
        object: u64,
        path: String,
        options: u32,
    },
    New {
        object: u64,
        path: String,
        options: u32,
    },
    /// A second name for a file.
    Link {
        path: String,
    },
    Read {
        object: u64,
    },
    Write {
        object: u64,
    },
    /// The last handle was closed: the program is done with the file.
    Done {
        object: u64,
    },
    /// Windows let go of the file. It keeps what was written in memory, so this can come long after `Done`.
    Close {
        object: u64,
    },
    Delete {
        path: String,
    },
    Rename {
        object: u64,
        path: String,
    },
    Tcp {
        address: String,
    },
    Udp {
        address: String,
    },
    Lookup {
        name: String,
    },
    Registry {
        key: String,
        value: String,
        deleted: bool,
    },
}

/// `CreateOptions` bit of a folder.
const FOLDER: u32 = 1;

struct Open {
    path: String,
    pid: u32,
    read: bool,
    wrote: bool,
    saved: bool,
    /// Windows wrote to it before its program did anything with it that shows it was opened at all.
    later: bool,
}

#[derive(Default)]
pub struct Decoder {
    /// `\Device\HarddiskVolume3` and the drive letter it has.
    pub drives: Vec<(String, String)>,
    /// Files that are saved whenever a program is done with them. Windows writes what several programs added to a file
    /// at once, in the name of one of them.
    pub always: Option<fn(&str) -> bool>,
    open: HashMap<u64, Open>,
}

/// Who did it and what it was. `pid` differs from the event's for a new process, which is its own first row.
pub type Seen = (u32, u32, Act);

impl Decoder {
    pub fn new(drives: Vec<(String, String)>) -> Self {
        Self {
            drives,
            always: None,
            open: HashMap::new(),
        }
    }

    /// `\Device\HarddiskVolume3\Users\me` as `C:\Users\me`.
    pub fn path(&self, p: &str) -> String {
        for (device, drive) in &self.drives {
            if let Some(rest) = p
                .strip_prefix(device.as_str())
                .filter(|r| r.is_empty() || r.starts_with('\\'))
            {
                return format!("{drive}{rest}");
            }
        }
        p.strip_prefix(r"\??\").unwrap_or(p).to_owned()
    }

    pub fn see(&mut self, pid: u32, raw: Raw) -> Vec<Seen> {
        let one = |act| vec![(pid, 0, act)];
        match raw {
            Raw::ProcessStart {
                pid: child,
                ppid,
                image,
                command,
            } => {
                let args = split(&command);
                // The short name the event has is only used when the command line does not start with the full one.
                let program = args
                    .first()
                    .filter(|a| a.contains('\\'))
                    .cloned()
                    .unwrap_or(image);
                vec![
                    (ppid, 0, Act::Start { child }),
                    (
                        child,
                        ppid,
                        Act::Program {
                            path: self.path(&program),
                        },
                    ),
                    (child, ppid, Act::Args { args }),
                ]
            }
            Raw::ProcessEnd { pid, code } => {
                self.open.retain(|_, o| o.pid != pid);
                vec![(
                    pid,
                    0,
                    Act::End {
                        code: i64::from(code),
                        signal: 0,
                    },
                )]
            }
            Raw::Open {
                object,
                path,
                options,
            } => {
                // A file that could not be opened has no close, and its number is used again.
                self.open.remove(&object);
                // The low 24 bits are the options; a folder is opened to be listed.
                if options & FOLDER == 0 {
                    self.open.insert(
                        object,
                        Open {
                            path: self.path(&path),
                            pid,
                            read: false,
                            wrote: false,
                            saved: false,
                            later: false,
                        },
                    );
                }
                vec![]
            }
            Raw::New {
                object,
                path,
                options,
            } => {
                let path = self.path(&path);
                // A virus scanner can finish the work of the program that asked, in its own name or the system's.
                let asked = self.open.remove(&object).filter(|o| o.path == path);
                let pid = asked.map_or(pid, |o| o.pid);
                if options & FOLDER != 0 {
                    return vec![(pid, 0, Act::Mkdir { path })];
                }
                self.open.insert(
                    object,
                    Open {
                        path: path.clone(),
                        pid,
                        read: true,
                        wrote: true,
                        saved: false,
                        later: false,
                    },
                );
                vec![(pid, 0, Act::Create { path })]
            }
            Raw::Read { object } => match self.open.get_mut(&object) {
                Some(o) if !o.read => {
                    o.read = true;
                    vec![(
                        o.pid,
                        0,
                        Act::Read {
                            path: o.path.clone(),
                        },
                    )]
                }
                _ => vec![],
            },
            // Written later by the system's own process, from memory: the program that opened the file did it.
            // A file that could not be opened looks the same, and its number may be another file's by now: that one is
            // told only when its program closes it.
            Raw::Write { object } => match self.open.get_mut(&object) {
                Some(o) if pid != o.pid && !o.read && !o.wrote && !o.saved => {
                    o.later = true;
                    vec![]
                }
                Some(o) if !o.wrote => {
                    o.wrote = true;
                    vec![(
                        o.pid,
                        0,
                        Act::OpenWrite {
                            path: o.path.clone(),
                        },
                    )]
                }
                _ => vec![],
            },
            Raw::Done { object } => {
                let always = self.always;
                let Some(o) = self.open.get_mut(&object) else {
                    return vec![];
                };
                let path = o.path.clone();
                // From here on Windows is known to have opened it.
                o.read = true;
                let mut out = vec![];
                if o.later && !o.wrote {
                    o.wrote = true;
                    out.push((o.pid, 0, Act::OpenWrite { path: path.clone() }));
                }
                if !o.saved && (o.wrote || always.is_some_and(|a| a(&path))) {
                    o.saved = true;
                    out.push((o.pid, 0, Act::Saved { path, size: None }));
                }
                out
            }
            Raw::Close { object } => match self.open.remove(&object) {
                Some(o) if o.wrote && !o.saved => vec![(
                    o.pid,
                    0,
                    Act::Saved {
                        path: o.path,
                        size: None,
                    },
                )],
                _ => vec![],
            },
            Raw::Link { path } => one(Act::Link {
                path: self.path(&path),
            }),
            Raw::Delete { path } => {
                let path = self.path(&path);
                // The handle it was deleted through is closed later. That does not save it.
                self.open.retain(|_, o| o.path != path);
                one(Act::Delete { path })
            }
            Raw::Rename { object, path } => {
                let path = self.path(&path);
                let from = match self.open.get_mut(&object) {
                    Some(o) => std::mem::replace(&mut o.path, path.clone()),
                    None => String::new(),
                };
                one(Act::Rename { from, path })
            }
            Raw::Tcp { address } => one(Act::Connect {
                to: address,
                proto: "tcp".into(),
                host: String::new(),
            }),
            Raw::Udp { address } => one(Act::Send {
                to: address,
                proto: "udp".into(),
                host: String::new(),
            }),
            Raw::Lookup { name } => one(Act::Lookup { name }),
            Raw::Registry {
                key,
                value,
                deleted,
            } => {
                // Windows' own notes on which programs ran, made in the name of whoever started them.
                if value.starts_with(r"\Device\HarddiskVolume") {
                    return vec![];
                }
                let path = if value.is_empty() {
                    key
                } else {
                    format!("{key}\\{value}")
                };
                one(if deleted {
                    Act::Delete { path }
                } else {
                    Act::Change {
                        path,
                        what: vec!["registry".into()],
                    }
                })
            }
        }
    }
}

/// Programs and files come from two sessions of Windows, and each took the time once, when it began. Both tell of a
/// program that starts, which says how far apart they are: more than some programs live. The session with the files tells
/// it a little later, and on a busy computer much later, so the smallest differences are the right ones.
#[derive(Default)]
pub struct Clocks {
    /// When each program started, by the one session and by the other.
    starts: HashMap<u32, [Option<u64>; 2]>,
    apart: std::collections::VecDeque<i64>,
    last: u64,
}

impl Clocks {
    /// `programs` is the session with the command lines, whose times are corrected.
    pub fn started(&mut self, pid: u32, t: u64, programs: bool) {
        if self.starts.len() > 1000 {
            self.starts.clear();
        }
        let both = self.starts.entry(pid).or_default();
        both[usize::from(programs)] = Some(t);
        if let [Some(files), Some(programs)] = *both {
            // The same number much later is another program.
            if files.abs_diff(programs) < 1_000_000_000 {
                self.starts.remove(&pid);
                self.apart
                    .push_back(files.cast_signed() - programs.cast_signed());
                if self.apart.len() > 64 {
                    self.apart.pop_front();
                }
            }
        }
    }

    pub fn known(&self) -> bool {
        !self.apart.is_empty()
    }

    /// The time the session with the files would have given. What was told in order stays in order, also when more is
    /// known by now of how far apart they are: a program must not end before it starts.
    pub fn right(&mut self, t: u64) -> u64 {
        let mut all: Vec<_> = self.apart.iter().copied().collect();
        all.sort_unstable();
        // Not the very smallest: a number that two programs had within a second gives a wrong one.
        let apart = all.get(all.len() / 8).copied().unwrap_or(0);
        self.last = self.last.max(t.saturating_add_signed(apart));
        self.last
    }
}

/// The names of open registry keys: a change only says which open key it was made through.
#[derive(Default)]
pub struct Keys(HashMap<u64, String>);

impl Keys {
    pub fn open(&mut self, object: u64, base: u64, base_name: &str, relative: &str) {
        let over = if base_name.is_empty() {
            self.0.get(&base).cloned().unwrap_or_default()
        } else {
            base_name.to_owned()
        };
        let name = match (over.is_empty(), relative.is_empty()) {
            (false, false) => format!(
                "{}\\{}",
                over.trim_end_matches('\\'),
                relative.trim_start_matches('\\')
            ),
            (true, _) => relative.to_owned(),
            (_, true) => over,
        };
        self.0.insert(object, name);
    }

    pub fn close(&mut self, object: u64) {
        self.0.remove(&object);
    }

    /// `HKLM\...`, from the name the event has or the one the key was opened with.
    pub fn name(&self, object: u64, given: &str) -> String {
        let n = if given.is_empty() {
            self.0.get(&object).map_or("(unknown key)", String::as_str)
        } else {
            given
        };
        let short = |from: &str, to: &str| {
            n.get(..from.len())
                .filter(|h| h.eq_ignore_ascii_case(from))
                .map(|_| format!("{to}{}", &n[from.len()..]))
        };
        short(r"\REGISTRY\MACHINE", "HKLM")
            .or_else(|| short(r"\REGISTRY\USER", "HKU"))
            .unwrap_or_else(|| n.to_owned())
    }
}

/// An address and a port, from the numbers of an event: the address has network order, and so has the port.
pub fn address_v4(address: u32, port: u16) -> String {
    let a = address.to_le_bytes();
    format!("{}.{}.{}.{}:{}", a[0], a[1], a[2], a[3], port.swap_bytes())
}

pub fn address_v6(address: [u8; 16], port: u16) -> String {
    format!(
        "[{}]:{}",
        std::net::Ipv6Addr::from(address),
        port.swap_bytes()
    )
}

/// A command line in its arguments, by the rules of Microsoft's C runtime.
pub fn split(line: &str) -> Vec<String> {
    let (mut out, mut now, mut quoted, mut any) = (Vec::new(), String::new(), false, false);
    let c: Vec<char> = line.trim().chars().collect();
    let mut i = 0;
    while i < c.len() {
        match c[i] {
            '\\' => {
                let n = c[i..].iter().take_while(|x| **x == '\\').count();
                i += n;
                if c.get(i) == Some(&'"') {
                    now.extend(std::iter::repeat_n('\\', n / 2));
                    if n % 2 == 1 {
                        now.push('"');
                        i += 1;
                    }
                } else {
                    now.extend(std::iter::repeat_n('\\', n));
                }
                any = true;
                continue;
            }
            '"' if quoted && c.get(i + 1) == Some(&'"') => {
                now.push('"');
                i += 1;
            }
            '"' => {
                quoted = !quoted;
                any = true;
            }
            ' ' | '\t' if !quoted => {
                if any || !now.is_empty() {
                    out.push(std::mem::take(&mut now));
                }
                any = false;
            }
            x => now.push(x),
        }
        i += 1;
    }
    if any || !now.is_empty() {
        out.push(now);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const C: &str = r"\Device\HarddiskVolume3";
    fn decoder() -> Decoder {
        Decoder {
            drives: vec![(C.into(), "C:".into())],
            ..Decoder::default()
        }
    }
    fn acts(v: Vec<Seen>) -> Vec<String> {
        v.into_iter()
            .map(|(p, _, a)| format!("{p}:{}:{}", a.name(), a.path().unwrap_or("-")))
            .collect()
    }

    #[test]
    fn a_command_line_is_split_as_the_program_sees_it() {
        for (line, want) in [
            (
                r#""C:\Program Files\nodejs\node.exe" codex.js "a b""#,
                vec![r"C:\Program Files\nodejs\node.exe", "codex.js", "a b"],
            ),
            (
                r#"x "a\"b" c\\d "e\\""#,
                vec!["x", r#"a"b"#, r"c\\d", r"e\"],
            ),
            (r#"x "" "a""b""#, vec!["x", "", r#"a"b"#]),
            ("", vec![]),
        ] {
            assert_eq!(split(line), want, "{line}");
        }
    }

    #[test]
    fn a_new_process_is_its_parents_start_and_its_own_program() {
        let raw = Raw::ProcessStart {
            pid: 8,
            ppid: 4,
            image: "cmd.exe".into(),
            command: r#"C:\Windows\system32\cmd.exe /c "dir""#.into(),
        };
        let got = decoder().see(4, raw);
        assert_eq!(got[0], (4, 0, Act::Start { child: 8 }));
        assert_eq!(
            got[1],
            (
                8,
                4,
                Act::Program {
                    path: r"C:\Windows\system32\cmd.exe".into()
                }
            )
        );
        assert_eq!(
            got[2],
            (
                8,
                4,
                Act::Args {
                    args: vec![
                        r"C:\Windows\system32\cmd.exe".into(),
                        "/c".into(),
                        "dir".into()
                    ]
                }
            )
        );
        let short = Raw::ProcessStart {
            pid: 8,
            ppid: 4,
            image: "node.exe".into(),
            command: "node x".into(),
        };
        assert_eq!(decoder().see(4, short)[1].2.path(), Some("node.exe"));
    }

    #[test]
    fn a_folder_a_second_name_a_deleted_file_and_windows_own_notes() {
        let mut d = decoder();
        let f = format!(r"{C}\a");
        let new = |options| Raw::New {
            object: 1,
            path: f.clone(),
            options,
        };
        assert_eq!(acts(d.see(7, new(0x0200_0001))), [r"7:mkdir:C:\a"]);
        assert!(d.see(7, Raw::Close { object: 1 }).is_empty());
        assert_eq!(
            acts(d.see(7, Raw::Link { path: f.clone() })),
            [r"7:link:C:\a"]
        );
        d.see(7, new(0));
        assert_eq!(
            acts(d.see(7, Raw::Delete { path: f.clone() })),
            [r"7:delete:C:\a"]
        );
        assert!(d.see(7, Raw::Close { object: 1 }).is_empty());
        let note = Raw::Registry {
            key: "S-1-5-21".into(),
            value: format!(r"{C}\Windows\System32\cmd.exe"),
            deleted: false,
        };
        assert!(d.see(7, note).is_empty());
    }

    #[test]
    fn a_file_is_reported_by_who_opened_it() {
        let mut d = decoder();
        let f = format!(r"{C}\Users\me\a.txt");
        assert!(
            d.see(
                7,
                Raw::Open {
                    object: 1,
                    path: f.clone(),
                    options: 0
                }
            )
            .is_empty()
        );
        assert_eq!(
            acts(d.see(7, Raw::Read { object: 1 })),
            [r"7:read:C:\Users\me\a.txt"]
        );
        assert!(d.see(7, Raw::Read { object: 1 }).is_empty());
        assert_eq!(
            acts(d.see(4, Raw::Write { object: 1 })),
            [r"7:open_write:C:\Users\me\a.txt"],
            "the system writes it later"
        );
        assert_eq!(
            acts(d.see(
                7,
                Raw::Rename {
                    object: 1,
                    path: format!(r"{C}\b.txt")
                }
            )),
            [r"7:rename:C:\b.txt"]
        );
        assert_eq!(
            acts(d.see(7, Raw::Close { object: 1 })),
            [r"7:saved:C:\b.txt"]
        );
        assert_eq!(
            acts(d.see(
                7,
                Raw::New {
                    object: 2,
                    path: f.clone(),
                    options: 0
                }
            )),
            [r"7:create:C:\Users\me\a.txt"]
        );
        assert_eq!(
            acts(d.see(7, Raw::Delete { path: f })),
            [r"7:delete:C:\Users\me\a.txt"]
        );
    }

    #[test]
    fn a_file_is_saved_when_its_program_is_done_and_only_once() {
        let mut d = decoder();
        let path = format!(r"{C}\a.txt");
        for (object, late) in [(1, false), (2, true)] {
            d.see(
                7,
                Raw::Open {
                    object,
                    path: path.clone(),
                    options: 0,
                },
            );
            if !late {
                d.see(7, Raw::Write { object });
            }
            let done = acts(d.see(7, Raw::Done { object }));
            // What a program wrote through memory is only seen when Windows writes it down.
            d.see(4, Raw::Write { object });
            let close = acts(d.see(4, Raw::Close { object }));
            let (told, not) = if late { (close, done) } else { (done, close) };
            assert_eq!(told, [r"7:saved:C:\a.txt"]);
            assert!(not.is_empty());
        }
    }

    #[test]
    fn two_sessions_get_one_clock() {
        let mut c = Clocks::default();
        c.started(5, 1_000, true);
        assert_eq!((c.known(), c.right(7_000)), (false, 7_000));
        c.started(5, 1_300, false);
        assert_eq!((c.known(), c.right(7_000)), (true, 7_300));
        // One that was slow to be told changes nothing.
        for (pid, late) in [(6, 300), (7, 9_000), (8, 310)] {
            c.started(pid, 20_000 + late, false);
            c.started(pid, 20_000, true);
        }
        assert_eq!(c.right(8_000), 8_300);
        // The same number, another program.
        c.started(9, 1, true);
        c.started(9, 9_000_000_000, false);
        assert_eq!(c.right(9_000), 9_300);
        for pid in 10..40 {
            c.started(pid, 50_000, true);
            c.started(pid, 50_200, false);
        }
        // More is known now, and what comes later is still not told as earlier.
        assert_eq!((c.right(9_010), c.right(9_200)), (9_300, 9_400));
    }

    #[test]
    fn a_new_file_is_the_program_s_that_asked_for_it() {
        let mut d = decoder();
        let (path, options) = (format!(r"{C}\later.txt"), 0);
        d.see(
            7,
            Raw::Open {
                object: 1,
                path: path.clone(),
                options,
            },
        );
        let new = Raw::New {
            object: 1,
            path,
            options,
        };
        assert_eq!(acts(d.see(4, new)), [r"7:create:C:\later.txt"]);
        assert_eq!(
            acts(d.see(4, Raw::Done { object: 1 })),
            [r"7:saved:C:\later.txt"]
        );
    }

    #[test]
    fn a_file_that_was_never_opened_is_not_written() {
        let mut d = decoder();
        d.always = Some(|p| p.ends_with("calls.jsonl"));
        let open = |object, name: &str| Raw::Open {
            object,
            path: format!(r"{C}\{name}"),
            options: 0,
        };
        for object in [1, 2] {
            d.see(7, open(object, "a.txt"));
            // The number is another file's by now, or it is this one: only its program's end with it tells.
            assert!(d.see(4, Raw::Write { object }).is_empty());
        }
        assert_eq!(
            acts(d.see(7, Raw::Done { object: 2 })),
            [r"7:open_write:C:\a.txt", r"7:saved:C:\a.txt"]
        );
        d.see(7, open(3, "calls.jsonl"));
        assert_eq!(
            acts(d.see(7, Raw::Done { object: 3 })),
            [r"7:saved:C:\calls.jsonl"]
        );
    }

    #[test]
    fn a_number_used_again_is_not_the_file_that_could_not_be_opened() {
        let mut d = decoder();
        let open = |object, options| Raw::Open {
            object,
            path: "missing.dll".into(),
            options,
        };
        let folder = Raw::New {
            object: 2,
            path: "f".into(),
            options: 1,
        };
        for object in [1, 2] {
            d.see(7, open(object, 0));
        }
        d.see(7, open(1, 1));
        d.see(7, folder);
        for object in [1, 2] {
            assert!(d.see(7, Raw::Write { object }).is_empty());
        }
    }

    #[test]
    fn folders_unknown_files_and_ended_programs_give_nothing() {
        let mut d = decoder();
        d.see(
            7,
            Raw::Open {
                object: 1,
                path: "x".into(),
                options: 1,
            },
        );
        d.see(
            7,
            Raw::Open {
                object: 2,
                path: "x".into(),
                options: 0,
            },
        );
        assert!(
            d.see(7, Raw::Read { object: 1 }).is_empty()
                && d.see(7, Raw::Write { object: 99 }).is_empty()
        );
        assert_eq!(
            acts(d.see(1, Raw::ProcessEnd { pid: 7, code: 3 })),
            ["7:end:-"]
        );
        assert!(
            d.see(7, Raw::Read { object: 2 }).is_empty()
                && d.see(7, Raw::Close { object: 2 }).is_empty()
        );
    }

    #[test]
    fn the_network_the_registry_and_lookups() {
        let mut d = decoder();
        assert_eq!(
            address_v4(u32::from_le_bytes([1, 2, 3, 4]), 443u16.swap_bytes()),
            "1.2.3.4:443"
        );
        assert_eq!(
            address_v6(std::net::Ipv6Addr::LOCALHOST.octets(), 53u16.swap_bytes()),
            "[::1]:53"
        );
        for (raw, want) in [
            (
                Raw::Tcp {
                    address: "a:1".into(),
                },
                "connect",
            ),
            (
                Raw::Udp {
                    address: "a:1".into(),
                },
                "send",
            ),
            (Raw::Lookup { name: "x".into() }, "lookup"),
            (
                Raw::Registry {
                    key: "K".into(),
                    value: "V".into(),
                    deleted: false,
                },
                "change",
            ),
            (
                Raw::Registry {
                    key: "K".into(),
                    value: "".into(),
                    deleted: true,
                },
                "delete",
            ),
        ] {
            assert_eq!(d.see(7, raw)[0].2.name(), want);
        }
    }

    #[test]
    fn a_path_without_a_drive_letter_stays_as_windows_says_it() {
        let d = decoder();
        assert_eq!(
            d.path(r"\Device\HarddiskVolume30\x"),
            r"\Device\HarddiskVolume30\x"
        );
        assert_eq!(d.path(r"\??\C:\x"), r"C:\x");
        assert_eq!(
            d.path(r"\Device\Mup\server\share"),
            r"\Device\Mup\server\share"
        );
    }

    #[test]
    fn a_registry_key_has_the_name_it_was_opened_with() {
        let mut k = Keys::default();
        k.open(1, 0, "", r"\REGISTRY\MACHINE\Software");
        k.open(2, 1, "", r"Microsoft\Run");
        k.open(3, 9, r"\Registry\User\S-1", "");
        assert_eq!(k.name(2, ""), r"HKLM\Software\Microsoft\Run");
        assert_eq!(k.name(3, ""), r"HKU\S-1");
        assert_eq!(k.name(2, r"\REGISTRY\USER\x"), r"HKU\x");
        k.close(2);
        assert_eq!(k.name(2, ""), "(unknown key)");
    }
}
