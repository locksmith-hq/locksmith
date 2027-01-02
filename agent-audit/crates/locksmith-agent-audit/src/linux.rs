//! Linux: loads the kernel part, tells it which agents to look for, and writes down what it sends.
use crate::Fail;
use crate::hook::now;
use crate::record::{Found, Refusals, Sink, What};
#[path = "linux/reports.rs"]
mod reports;
#[path = "linux/sealing.rs"]
mod sealing;
#[path = "unix.rs"]
mod unix;
use agent_audit_core::Act;
use agent_audit_core::agents::{Agents, NAME_MAX};
use agent_audit_core::follow::Missing;
use agent_audit_core::linux::{Decoder, Kind, Mounts, Out, parse, piece};
use aya::maps::{Array, HashMap as KernelMap, MapData, RingBuf};
use aya::programs::{BtfTracePoint, FEntry, FExit, UProbe};
use aya::{Btf, Ebpf};
use sealing::Sealing;
use std::collections::{HashMap, HashSet};
use std::os::fd::AsRawFd;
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
    /// Without a kernel part of ours, see [`reports`].
    Reports,
}

/// The kernel part, attached. By its system calls when this kernel does not let its functions be watched, and none when it
/// lets nothing be watched.
fn load() -> (Option<Ebpf>, By) {
    let asked = std::env::var("LOCKSMITH_AGENT_AUDIT_BY").unwrap_or_default();
    let calls = std::env::var_os("LOCKSMITH_AGENT_AUDIT_BY_CALLS").is_some();
    if asked == "reports" {
        return (None, By::Reports);
    }
    if !calls {
        match load_by(By::Functions) {
            Ok(k) => return (Some(k), By::Functions),
            Err(e) => eprintln!("{e}"),
        }
    }
    match load_by(By::Calls) {
        Ok(k) => {
            eprintln!(
                "This kernel does not let its functions be watched, so its system calls are."
            );
            (Some(k), By::Calls)
        }
        // The first reason said more: most kernels that refuse one refuse both.
        Err(e) => {
            if calls {
                eprintln!("{e}");
            }
            (None, By::Reports)
        }
    }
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
            _ => (CALLS, &[][..], &[][..]),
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

/// Process -> agent, where whoever tells of their actions looks.
enum Tracked {
    Kernel(KernelMap<MapData, u32, u32>),
    Ours(reports::Table),
}

impl Tracked {
    fn insert(&mut self, pid: u32, root: u32) -> Result<(), Fail> {
        match self {
            Self::Kernel(k) => k.insert(pid, root, 0)?,
            Self::Ours(t) => {
                let mut t = t.lock().unwrap_or_else(|e| e.into_inner());
                t.insert(pid, root);
            }
        }
        Ok(())
    }

    /// Only when it is still of this agent: the number may be another process by now.
    fn remove(&mut self, pid: u32, root: u32) {
        match self {
            Self::Kernel(k) => {
                if k.get(&pid, 0).is_ok_and(|r| r == root) {
                    let _ = k.remove(&pid);
                }
            }
            Self::Ours(t) => {
                let mut t = t.lock().unwrap_or_else(|e| e.into_inner());
                if t.get(&pid) == Some(&root) {
                    t.remove(&pid);
                }
            }
        }
    }
}

struct Trees {
    tracked: Tracked,
    /// Agent -> its processes, as the events tell.
    alive: HashMap<u32, HashSet<u32>>,
    missing: Missing,
}

impl Trees {
    fn follow(&mut self, root: u32, pid: u32) -> Result<(), Fail> {
        self.tracked.insert(pid, root)?;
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
                self.tracked.remove(*p, *root);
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
    /// From the kernel's reports. What does not fit waits in the kernel.
    fn reported(r: reports::Reports) -> Self {
        let (to, from) = channel();
        let waiting = Arc::new(AtomicUsize::new(0));
        let held = waiting.clone();
        std::thread::spawn(move || {
            r.run(|e: Box<[u8]>| {
                while held.load(Ordering::Relaxed) >= WAITING_MOST {
                    std::thread::sleep(Duration::from_millis(20));
                }
                held.fetch_add(e.len(), Ordering::Relaxed);
                to.send(e).is_ok()
            });
        });
        Self { from, waiting }
    }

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

/// Where events come from, before the first one is read: what runs already is taken up in between.
enum From {
    Kernel(RingBuf<MapData>),
    Reports(Box<reports::Reports>),
}

impl From {
    fn start(self) -> Events {
        match self {
            Self::Kernel(ring) => Events::of(ring),
            Self::Reports(r) => Events::reported(*r),
        }
    }
}

/// How many events were lost until now.
type Lost = Box<dyn FnMut() -> Result<u64, Fail>>;

/// Sets the kernel part to work. `every`: it also finds agents that start from now on.
fn watch(
    k: &mut Ebpf,
    by: By,
    every: bool,
    agents: &Agents,
) -> Result<(Tracked, Lost, From), Fail> {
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
    let tracked = KernelMap::try_from(k.take_map("tracked").ok_or_else(missing)?)?;
    if every {
        settings.set(1, 1, 0)?;
    }
    Ok((
        Tracked::Kernel(tracked),
        Box::new(move || Ok(lost.get(&0, 0)?)),
        From::Kernel(ring),
    ))
}

/// The same without a kernel part.
fn report(every: bool, agents: &Agents, refusals: Refusals) -> Result<(Tracked, Lost, From), Fail> {
    let table = reports::Table::default();
    let r = reports::Reports::open(every.then(|| agents.clone()), table.clone(), refusals)?;
    eprintln!(
        "This kernel cannot be watched, so Agent Audit records what it reports: programs, files and connections, but not what is sent."
    );
    let lost = r.lost();
    Ok((
        Tracked::Ours(table),
        Box::new(move || Ok(lost.load(Ordering::Relaxed))),
        From::Reports(Box::new(r)),
    ))
}

pub fn record(
    what: What,
    agents: &Agents,
    sink: &mut Sink,
    ready: &mut dyn FnMut(),
) -> Result<(), Fail> {
    let (mut k, by) = load();
    let (tracked, mut lost, from) = match &mut k {
        Some(k) => watch(k, by, matches!(what, What::Every), agents)?,
        None => report(matches!(what, What::Every), agents, sink.refusals())?,
    };
    let mut trees = Trees {
        tracked,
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
                sealing.look(k.as_mut(), std::process::id(), &Act::Read { path });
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
    let events = from.start();
    // An agent that runs already does not start its program again, and can be waiting for its model right now.
    for pid in trees.alive.values().flatten() {
        for act in made_of(*pid) {
            sealing.look(k.as_mut(), *pid, &act);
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
                        sealing.look(k.as_mut(), pid, &r.act);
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
        let n = lost()?;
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
#[path = "linux/tests.rs"]
mod tests;
