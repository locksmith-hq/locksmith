//! Linux: loads the kernel part, tells it which agents to look for, and writes down what it sends.
use crate::Fail;
use crate::hook::now;
use crate::record::{Found, Sink, What};
use crate::safe;
#[path = "unix.rs"]
mod unix;
use agent_audit_core::Act;
use agent_audit_core::agents::{Agents, NAME_MAX};
use agent_audit_core::built_in;
use agent_audit_core::follow::Missing;
use agent_audit_core::linux::{Decoder, Kind, Mounts, Out, parse, piece};
use aya::maps::{Array, HashMap as KernelMap, MapData, RingBuf};
use aya::programs::uprobe::{UProbeAttachLocation, UProbeLinkId, UProbeScope};
use aya::programs::{BtfTracePoint, FEntry, FExit, UProbe};
use aya::{Btf, Ebpf};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};
pub use unix::name_of;
pub use unix::{
    asked_to_stop, held, leave_interrupts_to_the_agent, start_held, still_working, stop_now,
    stop_when_asked, tell_service, uid_of,
};

static KERNEL_PART: &[u8] =
    aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/agent-audit.bpf.o"));

const STARTS: &[(&str, &str)] = &[
    ("on_fork", "sched_process_fork"),
    ("on_exec", "sched_process_exec"),
    ("on_exit_", "sched_process_exit"),
];
const BEFORE: &[(&str, &str)] = &[
    ("on_close", "__fput"),
    ("on_rename", "vfs_rename"),
    ("on_connect", "security_socket_connect"),
    ("on_bind", "security_socket_bind"),
    ("on_send", "security_socket_sendmsg"),
    ("on_listen", "security_socket_listen"),
    ("on_signal", "security_task_kill"),
    ("on_sent", "security_socket_sendmsg"),
    ("on_receive", "security_socket_recvmsg"),
];
const AFTER: &[(&str, &str)] = &[
    ("on_open", "security_file_open"),
    ("on_unlink", "vfs_unlink"),
    ("on_rmdir", "vfs_rmdir"),
    ("on_mkdir", "vfs_mkdir"),
    ("on_link", "vfs_link"),
    ("on_symlink", "vfs_symlink"),
    ("on_mknod", "vfs_mknod"),
    ("on_renamed", "vfs_rename"),
    ("on_change", "notify_change"),
    ("on_received", "sock_recvmsg"),
];
/// Where every open ends, by its name before and from kernel 7.0 on. Without it only what was refused is not seen.
const REFUSED: &[&str] = &["do_filp_open", "do_file_open"];
/// Instead of [`BEFORE`] and [`AFTER`], where the kernel refuses those: many sandboxes of cloud agents do.
const CALLS: &[(&str, &str)] = &[
    ("on_call", "sys_enter"),
    ("on_called", "sys_exit"),
    ("on_called_net", "sys_exit"),
    ("on_moved", "sys_exit"),
    ("on_signalled", "signal_generate"),
];
/// Functions that take or give the text of an encrypted connection: OpenSSL and what is built like it, and GnuTLS.
const SEALING: &[(&str, &str)] = &[
    ("tls_write", "SSL_write"),
    ("tls_write", "SSL_write_ex"),
    ("tls_write", "gnutls_record_send"),
    ("tls_read", "SSL_read"),
    ("tls_read_done", "SSL_read"),
    ("tls_read_ex", "SSL_read_ex"),
    ("tls_read_done", "SSL_read_ex"),
    ("tls_read", "gnutls_record_recv"),
    ("tls_read_done", "gnutls_record_recv"),
    ("tls_over", "SSL_free"),
    ("tls_over", "gnutls_deinit"),
];
const INTERPRETERS: &[&str] = &[
    "node",
    "python",
    "python3",
    "python3.9",
    "python3.10",
    "python3.11",
    "python3.12",
    "python3.13",
    "python3.14",
    "python3.15",
    "bun",
    "deno",
    "ruby",
    "uv",
    "uvx",
    "npx",
    "tsx",
    "sh",
    "bash",
    "dash",
    "ksh",
    "fish",
    "perl",
    "php",
    "zsh",
    "env",
];

/// The kernel's clock, which its events carry.
fn kernel_clock() -> u64 {
    clock(libc::CLOCK_MONOTONIC)
}

fn clock(which: libc::clockid_t) -> u64 {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: fills a local structure.
    unsafe { libc::clock_gettime(which, &raw mut t) };
    t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
}

/// How the kernel part watches.
#[derive(Clone, Copy, PartialEq)]
enum By {
    Functions,
    Calls,
}

/// The kernel part, attached. By its system calls when this kernel does not let its functions be watched.
fn load() -> Result<(Ebpf, By), Fail> {
    let first = match std::env::var_os("LOCKSMITH_AGENT_AUDIT_BY_CALLS") {
        None => match load_by(By::Functions) {
            Ok(k) => return Ok((k, By::Functions)),
            Err(e) => Some(e),
        },
        Some(_) => None,
    };
    // The first reason says more: most kernels that refuse one refuse both.
    let k = load_by(By::Calls).map_err(|e| {
        eprintln!("{e}");
        first.unwrap_or(e)
    })?;
    eprintln!("This kernel does not let its functions be watched, so its system calls are.");
    Ok((k, By::Calls))
}

fn load_by(by: By) -> Result<Ebpf, Fail> {
    let why = |e: String| {
        Fail::from(format!(
            "this Linux does not let Agent Audit watch the kernel ({e}). It needs kernel 5.17 or newer with BTF, and a machine, \
             a virtual machine or a container that may (docker run --privileged --pid=host)"
        ))
    };
    let btf = Btf::from_sys_fs().map_err(|e| why(e.to_string()))?;
    let mut k = Ebpf::load(KERNEL_PART).map_err(|e| why(e.to_string()))?;
    let mut at_work = "";
    let mut all = || -> Result<(), Box<dyn std::error::Error>> {
        let (calls, after, before) = match by {
            By::Functions => (&[][..], AFTER, BEFORE),
            By::Calls => (CALLS, &[][..], &[][..]),
        };
        for (name, at) in STARTS.iter().chain(calls) {
            at_work = name;
            let p: &mut BtfTracePoint = k.program_mut(name).ok_or(*name)?.try_into()?;
            p.load(at, &btf)?;
            p.attach()?;
        }
        for (name, at) in after {
            at_work = name;
            let p: &mut FExit = k.program_mut(name).ok_or(*name)?.try_into()?;
            p.load(at, &btf)?;
            p.attach()?;
        }
        if by == By::Functions {
            at_work = "on_refused";
            let p: &mut FExit = k.program_mut(at_work).ok_or(at_work)?.try_into()?;
            let loaded = REFUSED.iter().any(|at| p.load(at, &btf).is_ok());
            if !loaded || p.attach().is_err() {
                eprintln!("Files that an agent was refused are not seen on this kernel.");
            }
        }
        for (name, at) in before {
            at_work = name;
            let p: &mut FEntry = k.program_mut(name).ok_or(*name)?.try_into()?;
            p.load(at, &btf)?;
            p.attach()?;
        }
        for name in [
            "tls_write",
            "tls_read",
            "tls_read_ex",
            "tls_read_done",
            "aead_seal",
            "aead_seal_scatter",
            "aead_open",
            "aead_open_done",
            "aead_open_gather",
            "aead_open_gather_done",
            "tls_over",
            "go_write",
            "go_read",
            "go_read_done",
            "go_over",
        ] {
            at_work = name;
            let p: &mut UProbe = k.program_mut(name).ok_or(name)?.try_into()?;
            p.load()?;
        }
        Ok(())
    };
    let done = all();
    done.map_err(|e| {
        let mut s = format!("{at_work}: {e}");
        let mut e = e.source();
        while let Some(x) = e {
            s = format!("{s}: {x}");
            e = x.source();
        }
        // The kernel's answer is long. What it refused stands at the end, before a line of numbers.
        let first = s.lines().next().unwrap_or("");
        let end = s
            .lines()
            .skip(1)
            .filter(|l| !l.starts_with("processed ") && !l.trim().is_empty());
        let end: Vec<_> = end.collect();
        let end = end[end.len().saturating_sub(3)..].join("; ");
        why(format!("{first} {end}"))
    })?;
    Ok(k)
}

fn name_key(n: &str) -> [u8; NAME_MAX] {
    let mut k = [0; NAME_MAX];
    k[..n.len()].copy_from_slice(n.as_bytes());
    k
}

/// A running process, from `/proc`.
struct Proc {
    parent: u32,
    program: String,
    args: Vec<String>,
}

fn processes() -> HashMap<u32, Proc> {
    let mut out = HashMap::new();
    for e in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse().ok()) else {
            continue;
        };
        let read = |f: &str| std::fs::read(e.path().join(f)).unwrap_or_default();
        let stat = String::from_utf8_lossy(&read("stat")).into_owned();
        // The name is in brackets and may hold anything, brackets included.
        let Some(parent) = stat
            .rsplit_once(") ")
            .and_then(|(_, r)| r.split(' ').nth(1)?.parse().ok())
        else {
            continue;
        };
        let line = read("cmdline");
        let args = line
            .strip_suffix(&[0])
            .unwrap_or(&line)
            .split(|&c| c == 0)
            .map(|a| String::from_utf8_lossy(a).into_owned())
            .collect();
        let program = std::fs::read_link(e.path().join("exe"))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        out.insert(
            pid,
            Proc {
                parent,
                program,
                args,
            },
        );
    }
    out
}

/// When a process started, in nanoseconds since 1970.
pub fn born(pid: u32) -> Option<u64> {
    let stat = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
    let stat = String::from_utf8_lossy(&stat);
    // Its 22nd field, counted since the computer started.
    let ticks: u64 = stat.rsplit_once(") ")?.1.split(' ').nth(19)?.parse().ok()?;
    // SAFETY: asks for a number.
    let second = u64::try_from(unsafe { libc::sysconf(libc::_SC_CLK_TCK) }).ok()?;
    Some(now().checked_sub(clock(libc::CLOCK_BOOTTIME))? + ticks * (1_000_000_000 / second))
}

/// The files that a program has open to write to.
pub fn writes_to(pid: u32) -> Vec<String> {
    let all = std::fs::read_dir(format!("/proc/{pid}/fd"));
    let one = |fd: std::fs::DirEntry| {
        let path = std::fs::read_link(fd.path()).ok()?;
        let path = path.to_str().filter(|p| p.starts_with('/'))?.to_owned();
        let n = fd.file_name();
        let about = format!("/proc/{pid}/fdinfo/{}", n.to_str()?);
        let about = std::fs::read_to_string(about).ok()?;
        let flags = about.lines().find_map(|l| l.strip_prefix("flags:"))?;
        // Written in octal digits: the last one says whether it reads (0), writes (1) or does both (2).
        let last = flags.trim().bytes().last()?;
        ((last - b'0') & 3 != 0).then_some(path)
    };
    all.into_iter()
        .flatten()
        .flatten()
        .filter_map(one)
        .collect()
}

/// Agents that already run: each with the processes under it.
fn already_running(agents: &Agents, all: &HashMap<u32, Proc>) -> Vec<(u32, String, Vec<u32>)> {
    let is = |p: u32| all.get(&p).and_then(|x| agents.of(&x.program, &x.args));
    let mut out = Vec::new();
    for &pid in all.keys() {
        let Some(label) = is(pid) else { continue };
        // The highest agent of a tree has the recording.
        let (mut up, mut under) = (all[&pid].parent, false);
        for _ in 0..64 {
            under |= is(up).is_some();
            up = all.get(&up).map_or(0, |x| x.parent);
        }
        if under {
            continue;
        }
        let mut tree = vec![pid];
        let mut i = 0;
        while let Some(&p) = tree.get(i) {
            tree.extend(all.iter().filter(|(_, x)| x.parent == p).map(|(k, _)| *k));
            i += 1;
        }
        out.push((pid, label.to_owned(), tree));
    }
    out
}

/// What a program that runs already is made of: its file, and the libraries it has open.
fn made_of(pid: u32) -> Vec<Act> {
    let path = std::fs::read_link(format!("/proc/{pid}/exe"));
    let path = path.map(|p| p.to_string_lossy().into_owned());
    let mut out: Vec<Act> = path.map(|path| Act::Program { path }).into_iter().collect();
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap_or_default();
    let mut libraries: Vec<&str> = maps
        .lines()
        .filter_map(|l| Some(&l[l.find('/')?..]))
        .filter(|p| p.contains(".so"))
        .collect();
    libraries.sort_unstable();
    libraries.dedup();
    out.extend(libraries.into_iter().map(|p| Act::Read { path: p.into() }));
    out
}

struct Trees {
    kernel: KernelMap<MapData, u32, u32>,
    /// Agent -> its processes, as the events tell.
    alive: HashMap<u32, HashSet<u32>>,
    missing: Missing,
}

impl Trees {
    fn follow(&mut self, root: u32, pid: u32) -> Result<(), Fail> {
        self.kernel.insert(pid, root, 0)?;
        self.alive.entry(root).or_default().insert(pid);
        Ok(())
    }

    /// Processes that ended without a word (their event was lost). Call it when nothing more waits in the kernel.
    fn tidy(&mut self) {
        let there = |p: &u32| Path::new(&format!("/proc/{p}")).exists();
        let all = self.alive.values().flatten().copied();
        let lost = self.missing.again(all.filter(|p| !there(p)).collect());
        for (root, pids) in &mut self.alive {
            for p in lost.iter().filter(|p| pids.remove(p)) {
                if self.kernel.get(p, 0).is_ok_and(|r| r == *root) {
                    let _ = self.kernel.remove(p);
                }
            }
        }
    }
}

/// So many files are watched at once, and so much of one is read to find its functions. An agent can make any number of
/// files that look like such a library, and of any size.
const WATCHED: usize = 200;
const READ: u64 = 128 << 20;
/// The code of a large agent, which is looked through once.
const READ_CODE: u64 = 1 << 30;

/// Programs and libraries that encrypt, each looked at once.
#[derive(Default)]
struct Sealing {
    /// One message is enough: an agent can make any number of files that fail.
    said: bool,
    seen: HashSet<(u64, u64, i64)>,
    /// What is attached, the oldest first.
    watched: VecDeque<Watched>,
}

struct Watched {
    file: (u64, u64, i64),
    /// Only an administrator can have put it there: the system's own.
    system: bool,
    links: Vec<(&'static str, UProbeLinkId)>,
}

/// Reads parts of a file, up to a limit for all of them.
fn reader(file: &File, size: u64, mut left: u64) -> impl FnMut(u64, u64) -> Option<Vec<u8>> {
    move |at, long| {
        left = left.checked_sub(long)?;
        at.checked_add(long).filter(|end| *end <= size)?;
        let mut b = vec![0; usize::try_from(long).ok()?];
        file.read_exact_at(&mut b, at).ok()?;
        Some(b)
    }
}

/// Where these functions are in a program's file, with only as much memory as is read. The names in the file itself
/// count: no other file it points to is opened. A file that is no such program, or lies about itself, has none.
fn places(file: &File, functions: &[&'static str]) -> HashMap<&'static str, u64> {
    fn number(b: &[u8], at: usize, bytes: usize) -> Option<u64> {
        let b = b.get(at..at + bytes)?;
        Some(b.iter().rev().fold(0, |n, x| n << 8 | u64::from(*x)))
    }
    let size = file.metadata().map_or(0, |m| m.len());
    let mut read = reader(file, size, READ);
    let mut out = HashMap::new();
    let mut look = || -> Option<()> {
        let head = read(0, 64)?;
        // 64 bits, the lowest byte first: all that the kernel part is built for.
        if !head.starts_with(b"\x7fELF\x02\x01") {
            return None;
        }
        let half = |at| number(&head, at, 2);
        if (half(54)?, half(58)?) != (56, 64) {
            return None;
        }
        let parts = read(number(&head, 32, 8)?, half(56)? * 56)?;
        let sections = read(number(&head, 40, 8)?, half(60)? * 64)?;
        let sections: Vec<&[u8]> = sections
            .as_chunks::<64>()
            .0
            .iter()
            .map(|s| &s[..])
            .collect();
        let place = |s: &[u8]| Some((number(s, 24, 8)?, number(s, 32, 8)?));
        // The names other programs use, then all of them.
        for kind in [11, 2] {
            for s in sections.iter().filter(|s| number(s, 4, 4) == Some(kind)) {
                let names = sections.get(number(s, 40, 4)? as usize)?;
                let ((at, long), (names_at, names_long)) = (place(s)?, place(names)?);
                let (symbols, names) = (read(at, long)?, read(names_at, names_long)?);
                for symbol in symbols.as_chunks::<24>().0 {
                    let name = names.get(number(symbol, 0, 4)? as usize..).unwrap_or(&[]);
                    let is = |f: &&&str| {
                        name.strip_prefix(f.as_bytes())
                            .is_some_and(|r| r.first() == Some(&0))
                    };
                    let address = number(symbol, 8, 8)?;
                    let Some(f) = functions.iter().find(is).filter(|_| address > 0) else {
                        continue;
                    };
                    let at = parts.as_chunks::<56>().0.iter().find_map(|p| {
                        let inside = address.checked_sub(number(p, 16, 8)?)?;
                        let loaded = number(p, 0, 4)? == 1 && inside < number(p, 32, 8)?;
                        loaded
                            .then(|| number(p, 8, 8)?.checked_add(inside))
                            .flatten()
                    });
                    if let Some(at) = at.filter(|a| *a < size) {
                        out.entry(*f).or_insert(at);
                    }
                }
            }
        }
        Some(())
    };
    look();
    out
}

impl Sealing {
    /// A program that starts, or a library that is opened. One that has none of the functions is left alone, and so is
    /// one that was built without their names, unless it is written in Go: what it sends stays encrypted.
    fn look(&mut self, k: &mut Ebpf, pid: u32, act: &Act) {
        use std::os::unix::fs::MetadataExt;
        let path = match act {
            Act::Program { path } => path,
            // Python, Node and others bring their own copies, with names of their own.
            Act::Read { path }
                if path.contains(".so")
                    && path
                        .rsplit('/')
                        .next()
                        .is_some_and(|n| n.contains("ssl") || n.contains("tls")) =>
            {
                path
            }
            _ => return,
        };
        // Nothing in it is written down, only where its functions are, so it is read as an administrator.
        let Ok(file) = safe::named_by(pid, Path::new(path), &safe::ADMIN, false) else {
            return;
        };
        let Ok(m) = file.metadata() else { return };
        if self.seen.len() > 100_000 {
            self.seen.clear();
        }
        let id = (m.dev(), m.ino(), m.mtime());
        if !self.seen.insert(id) {
            return;
        }
        let places = places(&file, &SEALING.iter().map(|s| s.1).collect::<Vec<_>>());
        let mut probes: Vec<(&str, u64)> = SEALING
            .iter()
            .filter_map(|(program, function)| Some((*program, *places.get(function)?)))
            .collect();
        if matches!(act, Act::Program { .. })
            && let Some(go) = agent_audit_core::go::places(&mut reader(&file, m.len(), READ))
        {
            probes.extend([("go_write", go.write), ("go_read", go.read)]);
            probes.extend(go.read_ends.iter().map(|at| ("go_read_done", *at)));
            probes.extend(go.close.map(|at| ("go_over", at)));
        }
        if matches!(act, Act::Program { .. }) && probes.is_empty() {
            match built_in::places(&mut reader(&file, m.len(), READ_CODE)) {
                Some(built_in::Places::Boring(f)) => {
                    probes.extend([
                        ("tls_write", f.write),
                        ("tls_read", f.read),
                        ("tls_read_done", f.read),
                    ]);
                    // Where one is freed cannot be found. The next one at the same place begins with this.
                    probes.extend(f.begin.map(|at| ("tls_over", at)));
                }
                Some(built_in::Places::Aead(f)) => {
                    let found = [
                        ("aead_seal", f.seal),
                        ("aead_seal_scatter", f.seal_scatter),
                        ("aead_open", f.open),
                        ("aead_open_done", f.open),
                        ("aead_open_gather", f.open_gather),
                        ("aead_open_gather_done", f.open_gather),
                    ];
                    probes.extend(found.into_iter().filter_map(|(p, at)| Some((p, at?))));
                }
                None => {}
            }
        }
        if probes.is_empty() {
            return;
        }
        // The ends first: a call that begins before its end is watched would leave what nobody takes away.
        probes.sort_by_key(|(program, _)| !program.ends_with("_done"));
        // The file that was looked at, whatever has its name now.
        let this = format!("/proc/self/fd/{}", file.as_raw_fd());
        let mut links = vec![];
        for (program, at) in probes {
            if let Some(p) = k.program_mut(program)
                && let Ok(p) = <&mut UProbe>::try_from(p)
            {
                match p.attach(
                    UProbeAttachLocation::AbsoluteOffset(at),
                    &this,
                    UProbeScope::AllProcesses,
                ) {
                    Ok(l) => links.push((program, l)),
                    Err(e) if !std::mem::replace(&mut self.said, true) => {
                        eprintln!("Encrypted requests of {path} cannot be read: {e}");
                    }
                    Err(_) => {}
                }
            }
        }
        self.watched.push_back(Watched {
            file: id,
            system: m.uid() == 0,
            links,
        });
        if self.watched.len() > WATCHED {
            // Not the system's: an agent could end the watching of those with many files of its own.
            let at = self.watched.iter().position(|w| !w.system).unwrap_or(0);
            let Some(old) = self.watched.remove(at) else {
                return;
            };
            self.seen.remove(&old.file);
            for (program, l) in old.links.into_iter().rev() {
                if let Some(p) = k.program_mut(program)
                    && let Ok(p) = <&mut UProbe>::try_from(p)
                {
                    let _ = p.detach(l);
                }
            }
        }
    }
}

/// Events that wait for the recorder outside the kernel, whose own room holds a few seconds of a busy computer. Finding
/// out where a large program encrypts takes that long, and nothing may be lost meanwhile.
struct Events {
    from: Receiver<Box<[u8]>>,
    waiting: Arc<AtomicUsize>,
}

/// The memory they may take. After that they stay in the kernel, which counts those it has no room for.
const WAITING_MOST: usize = 256 << 20;

impl Events {
    fn of(mut ring: RingBuf<MapData>) -> Self {
        let (to, from) = channel();
        let waiting = Arc::new(AtomicUsize::new(0));
        let held = waiting.clone();
        std::thread::spawn(move || {
            loop {
                while held.load(Ordering::Relaxed) < WAITING_MOST
                    && let Some(e) = ring.next()
                {
                    held.fetch_add(e.len(), Ordering::Relaxed);
                    if to.send(Box::from(&*e)).is_err() {
                        return;
                    }
                }
                let mut p = libc::pollfd {
                    fd: ring.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                // The kernel ends the wait when there is something, so a quiet computer is left alone. Full: what is in the
                // kernel would end it at once.
                let full = held.load(Ordering::Relaxed) >= WAITING_MOST;
                let most = if full { 20 } else { 1000 };
                // SAFETY: one valid entry, or none, for the time of the call.
                unsafe { libc::poll(&raw mut p, u64::from(!full), most) };
            }
        });
        Self { from, waiting }
    }

    fn next(&self, wait: Duration) -> Option<Box<[u8]>> {
        let e = self.from.recv_timeout(wait).ok()?;
        self.waiting.fetch_sub(e.len(), Ordering::Relaxed);
        Some(e)
    }

    /// Events there is no time for any more are said to be missing.
    fn uncounted(&self, sink: &mut Sink) {
        let mut n = 0;
        while n < 1_000_000 && self.next(Duration::ZERO).is_some() {
            n += 1;
        }
        if n > 0 {
            sink.gap(n);
        }
    }
}

/// How long the events that wait are still read when the recorder is to stop. The rest is only counted.
const DRAIN: Duration = Duration::from_secs(3);

/// How long `run` waits for programs the agent left behind before it closes the recording.
const LINGER: Duration = Duration::from_secs(2);

pub fn record(
    what: What,
    agents: &Agents,
    sink: &mut Sink,
    ready: &mut dyn FnMut(),
) -> Result<(), Fail> {
    let (mut k, by) = load()?;
    let missing = || Fail::from("the kernel part is not complete");
    let mut settings: Array<_, u32> = Array::try_from(k.take_map("settings").ok_or_else(missing)?)?;
    settings.set(0, std::process::id(), 0)?;
    settings.set(2, u32::from(by == By::Calls), 0)?;
    let mut names: KernelMap<_, [u8; NAME_MAX], u32> =
        KernelMap::try_from(k.take_map("names").ok_or_else(missing)?)?;
    for i in INTERPRETERS {
        names.insert(name_key(i), 2, 0)?;
    }
    for a in agents.names() {
        names.insert(name_key(a), 1, 0)?;
    }
    let lost: Array<_, u64> = Array::try_from(k.take_map("lost").ok_or_else(missing)?)?;
    let ring = RingBuf::try_from(k.take_map("events").ok_or_else(missing)?)?;
    let mut trees = Trees {
        kernel: KernelMap::try_from(k.take_map("tracked").ok_or_else(missing)?)?,
        alive: HashMap::new(),
        missing: Missing::default(),
    };

    let table =
        || Mounts::read(&std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default());
    let mut sealing = Sealing::default();
    for p in ["libssl.so.3", "libssl.so.1.1", "libgnutls.so.30"] {
        for f in [
            "/usr/lib/x86_64-linux-gnu",
            "/usr/lib/aarch64-linux-gnu",
            "/usr/lib64",
            "/usr/lib",
        ] {
            // The names of these are links to the file with the version.
            if let Ok(path) = std::fs::canonicalize(format!("{f}/{p}")) {
                let path = path.to_string_lossy().into_owned();
                sealing.look(&mut k, std::process::id(), &Act::Read { path });
            }
        }
    }
    let mut d = Decoder::default();
    d.mounts = table();
    d.real = Some(|folder| {
        let real = std::fs::canonicalize(folder);
        real.map_or_else(|_| folder.into(), |p| p.to_string_lossy().into_owned())
    });
    d.clock = now().wrapping_sub(kernel_clock());
    let one = match what {
        What::One { pid, agent } => {
            trees.follow(pid, pid)?;
            sink.begin(pid, &agent, now());
            sink.found(pid, pid, 0, Found::of(pid));
            Some(pid)
        }
        What::Every => {
            unix::stop_when_asked();
            settings.set(1, 1, 0)?;
            let all = processes();
            for (root, label, tree) in already_running(agents, &all) {
                sink.begin(root, &label, now());
                for p in tree {
                    // First, so what it opens meanwhile is seen.
                    trees.follow(root, p)?;
                    sink.found(root, p, all.get(&p).map_or(0, |x| x.parent), Found::of(p));
                }
            }
            None
        }
    };
    let events = Events::of(ring);
    // An agent that runs already does not start its program again, and can be waiting for its model right now.
    for pid in trees.alive.values().flatten() {
        for act in made_of(*pid) {
            sealing.look(&mut k, *pid, &act);
        }
    }
    ready();
    if one.is_none() {
        unix::tell_service("READY=1");
    }

    let mut stopping = None::<Instant>;
    let (mut said, mut last_tidy, mut last_table, mut flushed, mut ended) = (
        0,
        Instant::now(),
        Instant::now(),
        Instant::now(),
        None::<Instant>,
    );
    loop {
        let mut idle = true;
        // In batches, so a busy agent's rows still reach the disk.
        for _ in 0..4096 {
            // Nothing for this long: there is nothing in the kernel either.
            let wait = Duration::from_millis(if idle { 100 } else { 0 });
            let before = now();
            let Some(item) = events.next(wait) else {
                if idle {
                    sink.handled = before;
                }
                break;
            };
            idle = false;
            let Some(e) = parse(&item) else { continue };
            sink.handled = sink.handled.max(e.t.wrapping_add(d.clock));
            if e.kind == Kind::Data {
                if let Some(p) = piece(&e, d.clock) {
                    sink.piece(p);
                }
                continue;
            }
            if d.stale(&e) {
                if last_table.elapsed() > Duration::from_millis(100) {
                    d.mounts = table();
                    last_table = Instant::now();
                }
                // A program that is over already cannot be asked. The one that started it has mostly the same mounts.
                let ask = |p| std::fs::read_to_string(format!("/proc/{p}/mountinfo")).ok();
                if d.stale(&e)
                    && let Some(t) = [e.pid, e.ppid, e.root].into_iter().find_map(ask)
                {
                    d.mounts.seen_by(&t, e.dev);
                }
            }
            for o in d.see(&e) {
                match o {
                    Out::Begin { root, name } => {
                        let label = agents.of(&name, &[]).unwrap_or(&name).to_owned();
                        trees.alive.entry(root).or_default().insert(root);
                        sink.begin(root, &label, e.t.wrapping_add(d.clock));
                    }
                    Out::Row(root, mut r) => {
                        let (pid, mut over) = (r.pid, false);
                        sealing.look(&mut k, pid, &r.act);
                        match &mut r.act {
                            Act::Start { child } => {
                                trees.missing.started(*child);
                                trees.alive.entry(root).or_default().insert(*child);
                            }
                            Act::PickedUp {
                                program, followed, ..
                            } => {
                                *program = std::fs::read_to_string(format!("/proc/{pid}/comm"))
                                    .unwrap_or_default()
                                    .trim_end()
                                    .to_owned();
                                if *followed {
                                    trees.alive.entry(root).or_default().insert(pid);
                                }
                            }
                            Act::End { .. } => {
                                over = trees.alive.get_mut(&root).is_some_and(|a| {
                                    a.remove(&pid);
                                    a.is_empty()
                                });
                            }
                            _ => {}
                        }
                        sink.there = d.mounts.elsewhere(e.dev);
                        sink.row(root, r);
                        if over {
                            trees.alive.remove(&root);
                            sink.end(root, 0);
                        }
                    }
                }
            }
        }
        let n = lost.get(&0, 0)?;
        if n > said {
            sink.gap(n - said);
            said = n;
        }
        // Not after each of a busy agent's actions: that would cost more than the recording itself.
        if flushed.elapsed() >= Duration::from_millis(50) {
            sink.flush()?;
            unix::still_working();
            flushed = Instant::now();
        }
        // An agent that never pauses must not keep the recorder from being stopped, or from ending what is over.
        if !idle && last_tidy.elapsed() < Duration::from_secs(10) && !unix::asked_to_stop() {
            continue;
        }
        // What an agent did just before its end can still wait here. Its recording must not end before that is in it.
        if idle && last_tidy.elapsed() > Duration::from_secs(5) {
            // The wall clock is set now and then, and the kernel's clock stops while the computer sleeps.
            d.clock = now().wrapping_sub(kernel_clock());
            trees.tidy();
            for root in trees
                .alive
                .iter()
                .filter(|(_, a)| a.is_empty())
                .map(|(r, _)| *r)
                .collect::<Vec<_>>()
            {
                trees.alive.remove(&root);
                sink.end(root, 0);
            }
            last_tidy = Instant::now();
        }
        let of_an_agent = |pid| trees.alive.values().any(|a| a.contains(&pid));
        if one.is_none() && sink.quits(!trees.alive.is_empty(), of_an_agent) {
            unix::stop_now();
        }
        if let Some(root) = one {
            let left = trees.alive.get(&root).map_or(0, HashSet::len);
            if left == 0 {
                break;
            }
            // The agent itself ended and left programs running.
            if !trees.alive[&root].contains(&root)
                && ended.get_or_insert_with(Instant::now).elapsed() > LINGER
            {
                if !idle && stopping.get_or_insert_with(Instant::now).elapsed() < DRAIN {
                    continue;
                }
                events.uncounted(sink);
                println!(
                    "{left} programs the agent started are still running, and are no longer recorded. The always-on service follows them to their end."
                );
                sink.end(root, left as u64);
                break;
            }
        } else if unix::asked_to_stop() {
            if !idle && stopping.get_or_insert_with(Instant::now).elapsed() < DRAIN {
                continue;
            }
            events.uncounted(sink);
            for (root, a) in std::mem::take(&mut trees.alive) {
                sink.end(root, a.len() as u64);
            }
            break;
        }
    }
    sink.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn running_agents_are_found_with_what_they_started() {
        let p = |parent, program: &str, args: &[&str]| Proc {
            parent,
            program: program.into(),
            args: args.iter().map(|s| s.to_string()).collect(),
        };
        let all = HashMap::from([
            (1, p(0, "/sbin/init", &["init"])),
            (10, p(1, "/usr/bin/node", &["node", "/x/bin/codex"])),
            (11, p(10, "/bin/bash", &["bash", "-c", "x"])),
            (12, p(11, "/usr/bin/claude", &["claude"])),
            (20, p(1, "/usr/bin/vim", &["vim", "codex"])),
        ]);
        let mut got = already_running(&Agents::new(&[]), &all);
        got[0].2.sort_unstable();
        assert_eq!(got, [(10, "Codex".to_owned(), vec![10, 11, 12])]);
    }

    #[test]
    fn a_program_that_runs_already_says_what_it_is_made_of() {
        let all = made_of(std::process::id());
        let me = std::env::current_exe().unwrap();
        assert!(matches!(&all[0], Act::Program { path } if Path::new(path) == me));
        let libc = |a: &Act| matches!(a, Act::Read { path } if path.contains("libc.so"));
        assert_eq!(all.iter().filter(|a| libc(a)).count(), 1);
        assert!(made_of(u32::MAX).is_empty());
    }

    #[test]
    fn this_process_is_seen() {
        let me = &processes()[&std::process::id()];
        assert!(me.parent > 0 && me.program.contains("locksmith_agent_audit"));
    }

    #[test]
    fn every_program_of_the_kernel_part_is_attached_and_every_interpreter_known() {
        let c = include_str!("../bpf/agent-audit.bpf.c");
        assert_eq!(
            c.matches("BPF_PROG(on_").count(),
            // And `on_refused`, which may be missing.
            1 + STARTS.len() + BEFORE.len() + AFTER.len() + CALLS.len()
        );
        for (p, at) in STARTS.iter().chain(BEFORE).chain(AFTER).chain(CALLS) {
            assert!(
                c.contains(&format!("BPF_PROG({p},")) && c.contains(&format!("/{at}\")")),
                "{p}"
            );
        }
        assert!(
            INTERPRETERS
                .iter()
                .all(|i| agent_audit_core::agents::is_interpreter(i))
        );
    }

    #[test]
    fn functions_are_found_in_the_file_itself_and_a_file_that_lies_is_no_problem() {
        let d = tempfile::tempdir().unwrap();
        let of = |bytes: &[u8]| {
            let p = d.path().join("x.so");
            std::fs::write(&p, bytes).unwrap();
            places(&File::open(p).unwrap(), &["malloc", "nothing_like_it"])
        };
        let libc = std::fs::read_to_string("/proc/self/maps").unwrap();
        let Some(libc) = libc
            .lines()
            .find_map(|l| Some(&l[l.find('/').filter(|_| l.contains("libc.so"))?..]))
        else {
            return; // Built without a shared one.
        };
        let good = std::fs::read(libc).unwrap();
        let found = of(&good);
        assert_eq!(found.len(), 1);
        assert!(found["malloc"] > 0 && found["malloc"] < good.len() as u64);
        assert!(of(b"").is_empty() && of(&good[..200]).is_empty());
        assert!(of(&good[..good.len() / 2]).len() <= 1);
        // Any number of its head can be a lie, also one that says there is far more than there is.
        for at in 16..64 {
            for lie in [0, 1, 0x7f, 0xff] {
                let mut b = good.clone();
                b[at] = lie;
                of(&b);
            }
        }
        // Nor is a file of a terabyte with nothing in it read whole.
        let mut b = good[..64].to_vec();
        b[40..48].copy_from_slice(&0u64.to_le_bytes());
        of(&b);
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(d.path().join("x.so"))
            .unwrap();
        f.set_len(1 << 40).unwrap();
        places(&f, &["malloc"]);
    }
}
