//! Linux without tracing: what the kernel reports to any administrator. Sandboxes of cloud agents have kernels built
//! without what our kernel part needs. There the process connector tells of each program, and fanotify of each file. What
//! they tell is written as the events of the kernel part, so everything after this is the same.
//!
//! It sees less: nothing of what is sent or received, nobody who listens, no signals, no change of permissions, and no
//! file that a program only tried to open, except when the guard refused it and says so. A program that is over within a
//! fraction of a millisecond can be gone before its arguments are read; that is told as a gap.
use super::kernel_clock;
use crate::Fail;
use crate::hook::now;
use crate::record::Refusals;
use agent_audit_core::agents::Agents;
use agent_audit_core::linux::{HEADER, Kind};
use aya::Ebpf;
use aya::maps::{Array, MapData, RingBuf};
use aya::programs::{CgroupAttachMode, CgroupSockAddr};
use std::collections::{HashMap, HashSet};
use std::ffi::{CString, OsStr};
use std::fs::File;
use std::io::{Error, ErrorKind};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Process -> the agent it belongs to. The recorder adds to it and takes away from it too.
pub type Table = Arc<Mutex<HashMap<u32, u32>>>;

/// What is asked of each file system.
const FILES: u64 = libc::FAN_CREATE
    | libc::FAN_DELETE
    | libc::FAN_RENAME
    | libc::FAN_CLOSE_WRITE
    | libc::FAN_CLOSE_NOWRITE
    | libc::FAN_ONDIR;
/// File systems with files that somebody saved. The others are windows into the kernel, or belong to another computer.
const KINDS: &[&str] = &[
    "ext4", "ext3", "ext2", "xfs", "btrfs", "f2fs", "tmpfs", "overlay", "zfs",
];
/// Made by the open that this event is about, in the kernel's own flags.
const CREATED: u32 = 0x10_0000;
/// Events of files looked at together. The rest stays in the kernel until then.
const MOST: usize = 50_000;
/// Folders whose path is remembered.
const FOLDERS: usize = 10_000;

/// One thing a process did, as the connector tells it.
enum Process {
    Fork { parent: u32, child: u32 },
    Exec { pid: u32, made_of: Option<Program> },
    Exit { pid: u32, code: u32 },
}

/// What a program was started as, read while it runs.
struct Program {
    path: PathBuf,
    args: Vec<u8>,
    /// `NAME=value` of the variables that say for which tool call it runs. No other is kept.
    call: Vec<Vec<u8>>,
}

impl Program {
    fn of(pid: u32) -> Option<Self> {
        let path = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
        let args = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
        let all = zeroize::Zeroizing::new(
            std::fs::read(format!("/proc/{pid}/environ")).unwrap_or_default(),
        );
        let says = |v: &&[u8]| {
            let v = std::str::from_utf8(v).ok().and_then(|v| v.split_once('='));
            v.is_some_and(|(k, v)| agent_audit_core::hooks::call_id(k, v).is_some())
        };
        let call = all.split(|&c| c == 0).filter(says).map(<[u8]>::to_vec);
        Some(Self {
            path,
            args,
            call: call.collect(),
        })
    }
}

/// One event of a file, as the kernel wrote it.
struct Change {
    pid: u32,
    mask: u64,
    /// The folders and names in it.
    info: Vec<u8>,
}

/// The kernel passes each connection by a control group, and lets an administrator look. This is no tracing, so it is there
/// where that is not.
struct Connections {
    ring: RingBuf<MapData>,
    unseen: Array<MapData, u64>,
    /// How many of those were counted.
    said: u64,
    /// The programs are there as long as this is.
    _programs: Ebpf,
}

static CONNECTIONS: &[u8] =
    aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/connections.bpf.o"));

impl Connections {
    fn open() -> Result<Self, Fail> {
        let table = std::fs::read_to_string("/proc/self/mounts")?;
        let group = table.lines().find_map(|l| {
            let f: Vec<&str> = l.split(' ').collect();
            (f.get(2) == Some(&"cgroup2")).then(|| f[1].to_owned())
        });
        let group = File::open(group.ok_or("there are no control groups")?)?;
        let mut k = Ebpf::load(CONNECTIONS)?;
        for name in ["connect4", "connect6", "sendmsg4", "sendmsg6"] {
            let p: &mut CgroupSockAddr = k.program_mut(name).ok_or(name)?.try_into()?;
            p.load()?;
            // It stays beside what others attached: that is how the kernel links one.
            p.attach(&group, CgroupAttachMode::Single)?;
        }
        let missing = || Fail::from("the part for connections is not complete");
        Ok(Self {
            ring: RingBuf::try_from(k.take_map("connections").ok_or_else(missing)?)?,
            unseen: Array::try_from(k.take_map("unseen").ok_or_else(missing)?)?,
            said: 0,
            _programs: k,
        })
    }

    fn waiting(&mut self) -> Vec<Vec<u8>> {
        let mut out = vec![];
        while let Some(e) = self.ring.next() {
            out.push(e.to_vec());
        }
        out
    }

    fn lost(&mut self) -> u64 {
        let n = self.unseen.get(&0, 0).unwrap_or(self.said);
        n - std::mem::replace(&mut self.said, n)
    }
}

/// What the kernel reports, read by one thread.
pub struct Reports {
    processes: OwnedFd,
    files: OwnedFd,
    connections: Option<Connections>,
    agents: Option<Agents>,
    tracked: Table,
    parents: HashMap<u32, u32>,
    lost: Arc<AtomicU64>,
    /// An open folder of each file system, by its id, to ask for the folders in it.
    disks: HashMap<[u8; 8], File>,
    marked: HashSet<(u64, PathBuf)>,
    folders: HashMap<Vec<u8>, PathBuf>,
    /// Ends that were told before everything these processes did to files.
    ended: Vec<(u32, u32)>,
    /// What the guard refuses: a file that was not opened is never closed, so the kernel does not tell of it.
    refusals: Refusals,
    /// The agent and the parent of processes that ended lately. The guard tells of a refusal a moment after it.
    late: HashMap<u32, (u32, u32, Instant)>,
}

/// So long after its end a process is still known.
const LATE: Duration = Duration::from_secs(10);

fn answer(n: libc::c_int) -> std::io::Result<libc::c_int> {
    if n < 0 {
        Err(Error::last_os_error())
    } else {
        Ok(n)
    }
}

fn fd(n: libc::c_int) -> std::io::Result<OwnedFd> {
    // SAFETY: the call before made it, and nobody else has it.
    answer(n).map(|n| unsafe { OwnedFd::from_raw_fd(n) })
}

/// Asks the kernel to tell of each process from now on.
fn listen() -> std::io::Result<OwnedFd> {
    let kind = libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
    // SAFETY: makes a socket.
    let s = fd(unsafe { libc::socket(libc::AF_NETLINK, kind, libc::NETLINK_CONNECTOR) })?;
    // SAFETY: a struct of numbers, for which zero is a value.
    let mut at: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    at.nl_family = libc::AF_NETLINK as u16;
    at.nl_groups = libc::CN_IDX_PROC;
    let long = size_of::<libc::sockaddr_nl>() as u32;
    // SAFETY: `at` is as long as is said.
    answer(unsafe { libc::bind(s.as_raw_fd(), (&raw const at).cast(), long) })?;
    let room: libc::c_int = 16 << 20;
    // SAFETY: a number, as long as is said. With less room more is lost, which is told.
    unsafe {
        libc::setsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUFFORCE,
            (&raw const room).cast(),
            size_of::<libc::c_int>() as u32,
        )
    };
    // A netlink header (16 bytes), a connector header (20) and the word that says "listen".
    let mut ask = Vec::with_capacity(40);
    for n in [40, libc::NLMSG_DONE as u32, 0, std::process::id()] {
        ask.extend(n.to_ne_bytes());
    }
    for n in [libc::CN_IDX_PROC, libc::CN_VAL_PROC, 0, 0, 4, 1] {
        ask.extend(n.to_ne_bytes());
    }
    // SAFETY: as many bytes as the list has.
    let n = unsafe { libc::send(s.as_raw_fd(), ask.as_ptr().cast(), ask.len(), 0) };
    if n < 0 {
        return Err(Error::last_os_error());
    }
    Ok(s)
}

fn word(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// One message of the connector. Threads are left out: a process is one program.
fn process(b: &[u8]) -> Option<Process> {
    let e = b.get(36..)?;
    let d = |n: usize| word(e, 16 + n * 4);
    Some(match word(e, 0)? {
        1 if d(2)? == d(3)? => Process::Fork {
            parent: d(1)?,
            child: d(3)?,
        },
        2 => {
            let pid = d(1)?;
            Process::Exec {
                pid,
                made_of: Program::of(pid),
            }
        }
        0x8000_0000 if d(0)? == d(1)? => Process::Exit {
            pid: d(1)?,
            code: d(2)?,
        },
        _ => return None,
    })
}

/// An event as the kernel part writes it.
fn event(kind: Kind, pid: u32, ppid: u32, root: u32) -> Vec<u8> {
    let mut b = vec![0; HEADER];
    b[..8].copy_from_slice(&kernel_clock().to_ne_bytes());
    for (at, n) in [
        (24, kind as u32),
        (28, pid),
        (32, ppid),
        (36, pid),
        (40, root),
    ] {
        b[at..at + 4].copy_from_slice(&n.to_ne_bytes());
    }
    b
}

fn set(b: &mut [u8], at: usize, n: u32) {
    b[at..at + 4].copy_from_slice(&n.to_ne_bytes());
}

fn with(mut b: Vec<u8>, data: &[u8]) -> Box<[u8]> {
    set(&mut b, 60, data.len() as u32);
    b.extend(data);
    b.into()
}

type Send<'a> = &'a mut dyn FnMut(Box<[u8]>) -> bool;

impl Reports {
    /// `agents`: also take up agents that start from now on.
    pub fn open(agents: Option<Agents>, tracked: Table, refusals: Refusals) -> Result<Self, Fail> {
        let why = |what: &str, e: Error| Fail::from(format!("{what}: {e}"));
        let processes = listen().map_err(|e| why("the kernel does not tell of programs", e))?;
        let flags = libc::FAN_CLASS_NOTIF
            | libc::FAN_CLOEXEC
            | libc::FAN_NONBLOCK
            | libc::FAN_UNLIMITED_QUEUE
            | libc::FAN_UNLIMITED_MARKS
            | libc::FAN_REPORT_DFID_NAME;
        // SAFETY: makes a group, with flags only.
        let files = fd(unsafe { libc::fanotify_init(flags, libc::O_RDONLY as u32) })
            .map_err(|e| why("the kernel does not tell of files", e))?;
        let mut r = Self {
            processes,
            files,
            connections: Connections::open()
                .inspect_err(|e| eprintln!("Connections are not recorded on this kernel: {e}"))
                .ok(),
            agents,
            tracked,
            parents: HashMap::new(),
            lost: Arc::default(),
            disks: HashMap::new(),
            marked: HashSet::new(),
            folders: HashMap::new(),
            ended: vec![],
            refusals,
            late: HashMap::new(),
        };
        r.mark();
        if r.disks.is_empty() {
            return Err("the kernel tells of no file system".into());
        }
        // After the connector listens, so none is missed between the two.
        r.parents = super::processes()
            .into_iter()
            .map(|(pid, p)| (pid, p.parent))
            .collect();
        Ok(r)
    }

    /// How many events the kernel had no room for, or did not tell whole.
    pub fn lost(&self) -> Arc<AtomicU64> {
        self.lost.clone()
    }

    /// Asks for the files of each file system that is there now.
    fn mark(&mut self) {
        let table = std::fs::read_to_string("/proc/self/mounts").unwrap_or_default();
        for l in table.lines() {
            let f: Vec<&str> = l.split(' ').collect();
            let [_, at, kind, ..] = f[..] else { continue };
            if !KINDS.contains(&kind) {
                continue;
            }
            let at = PathBuf::from(at.replace("\\040", " "));
            let Ok(folder) = File::open(&at) else {
                continue;
            };
            let Some(m) = folder.metadata().ok().filter(|m| m.is_dir()) else {
                continue;
            };
            if !self.marked.insert((m.dev(), at.clone())) {
                continue;
            }
            let Ok(path) = CString::new(at.as_os_str().as_bytes()) else {
                continue;
            };
            let how = libc::FAN_MARK_ADD | libc::FAN_MARK_FILESYSTEM;
            // SAFETY: the path ends with a zero and lives for the call.
            let marked = unsafe {
                libc::fanotify_mark(
                    self.files.as_raw_fd(),
                    how,
                    FILES,
                    libc::AT_FDCWD,
                    path.as_ptr(),
                )
            };
            // SAFETY: a struct of numbers, for which zero is a value.
            let mut about: libc::statfs = unsafe { std::mem::zeroed() };
            // SAFETY: fills a local structure.
            if marked == 0 && unsafe { libc::fstatfs(folder.as_raw_fd(), &raw mut about) } == 0 {
                // SAFETY: two numbers, read as their eight bytes.
                let id: [u8; 8] = unsafe { std::mem::transmute(about.f_fsid) };
                self.disks.entry(id).or_insert(folder);
            }
        }
    }

    /// The path of a folder that the kernel names by a handle.
    fn folder(&mut self, disk: [u8; 8], handle: &[u8]) -> Option<PathBuf> {
        let key = [&disk[..], handle].concat();
        if let Some(p) = self.folders.get(&key) {
            return Some(p.clone());
        }
        // Numbers of four bytes stand first in it.
        let mut room = vec![0u32; handle.len().div_ceil(4)];
        // SAFETY: the room is at least as long as the handle.
        unsafe {
            std::ptr::copy_nonoverlapping(handle.as_ptr(), room.as_mut_ptr().cast(), handle.len());
        }
        let on = self.disks.get(&disk)?.as_raw_fd();
        // SAFETY: the handle is as the kernel wrote it, its length included.
        let f = fd(unsafe {
            libc::open_by_handle_at(on, room.as_mut_ptr().cast(), libc::O_PATH | libc::O_CLOEXEC)
        })
        .ok()?;
        let path = std::fs::read_link(format!("/proc/self/fd/{}", f.as_raw_fd())).ok()?;
        if self.folders.len() >= FOLDERS {
            self.folders.clear();
        }
        self.folders.insert(key, path.clone());
        Some(path)
    }

    /// The events of files that wait.
    fn changes(&self) -> Vec<Change> {
        let mut out = vec![];
        let mut b = vec![0u8; 64 << 10];
        while let Ok(n @ 1..) = self.read_files(&mut b) {
            let mut rest = &b[..n];
            while let Some(long) = word(rest, 0).map(|l| l as usize)
                && (24..=rest.len()).contains(&long)
            {
                let (one, more) = rest.split_at(long);
                rest = more;
                out.push(Change {
                    pid: word(one, 20).unwrap_or(0),
                    mask: u64::from_ne_bytes(one[8..16].try_into().expect("eight bytes")),
                    info: one[24..].to_vec(),
                });
            }
            if out.len() > MOST {
                break;
            }
        }
        out
    }

    fn read_files(&self, b: &mut [u8]) -> std::io::Result<usize> {
        // SAFETY: at most as many bytes as there is room for.
        let n = unsafe { libc::read(self.files.as_raw_fd(), b.as_mut_ptr().cast(), b.len()) };
        usize::try_from(n).map_err(|_| Error::last_os_error())
    }

    /// The names in an event: the one before, and the one it is about.
    fn names(&mut self, mut info: &[u8]) -> (Option<PathBuf>, Option<PathBuf>) {
        let (mut from, mut path) = (None, None);
        while info.len() >= 4 {
            let long = usize::from(u16::from_ne_bytes([info[2], info[3]]));
            if !(20..=info.len()).contains(&long) {
                break;
            }
            let (one, more) = info.split_at(long);
            info = more;
            let disk: [u8; 8] = one[4..12].try_into().expect("eight bytes");
            let Some(handle) = word(one, 12).and_then(|n| one.get(12..20 + n as usize)) else {
                continue;
            };
            let name = &one[12 + handle.len()..];
            let name = name.split(|&c| c == 0).next().unwrap_or_default();
            let Some(folder) = self.folder(disk, handle) else {
                continue;
            };
            let whole = match name {
                b"" | b"." => folder,
                n => folder.join(OsStr::from_bytes(n)),
            };
            match one[0] {
                libc::FAN_EVENT_INFO_TYPE_OLD_DFID_NAME => from = Some(whole),
                _ => path = Some(whole),
            }
        }
        (from, path)
    }

    /// What the connector has to tell now. Each program is looked at while it is read, because it can be over soon.
    fn told(&self) -> Vec<Process> {
        let mut out = vec![];
        let mut b = [0u8; 4096];
        loop {
            // SAFETY: at most as many bytes as there is room for.
            let n = unsafe {
                libc::recv(
                    self.processes.as_raw_fd(),
                    b.as_mut_ptr().cast(),
                    b.len(),
                    0,
                )
            };
            match usize::try_from(n) {
                Ok(n) => out.extend(process(&b[..n])),
                Err(_) => match Error::last_os_error() {
                    e if e.raw_os_error() == Some(libc::ENOBUFS) => {
                        self.lost.fetch_add(1, Ordering::Relaxed);
                    }
                    e if e.kind() == ErrorKind::Interrupted => {}
                    _ => return out,
                },
            }
        }
    }

    fn root(&self, pid: u32) -> Option<u32> {
        let t = self.tracked.lock().unwrap_or_else(|e| e.into_inner());
        t.get(&pid).copied()
    }

    fn track(&self, pid: u32, root: Option<u32>) {
        let mut t = self.tracked.lock().unwrap_or_else(|e| e.into_inner());
        match root {
            Some(r) => t.insert(pid, r),
            None => t.remove(&pid),
        };
    }

    fn parent(&self, pid: u32) -> u32 {
        self.parents.get(&pid).copied().unwrap_or(0)
    }

    /// Writes down what processes did, but their ends, which are given back.
    fn write_processes(&mut self, all: Vec<Process>, send: Send) -> Vec<(u32, u32)> {
        let mut ends = vec![];
        for p in all {
            match p {
                Process::Fork { parent, child } => {
                    self.parents.insert(child, parent);
                    if let Some(root) = self.root(parent) {
                        self.track(child, Some(root));
                        let mut e = event(Kind::Fork, parent, self.parent(parent), root);
                        set(&mut e, 48, child);
                        send(with(e, &[]));
                    }
                }
                Process::Exec { pid, made_of } => self.write_program(pid, made_of, send),
                Process::Exit { pid, code } => ends.push((pid, code)),
            }
        }
        ends
    }

    fn write_program(&mut self, pid: u32, made_of: Option<Program>, send: Send) {
        let ppid = self.parent(pid);
        if self.root(pid).is_none()
            && let (Some(agents), Some(p)) = (&self.agents, &made_of)
        {
            let args: Vec<String> = p
                .args
                .split(|&c| c == 0)
                .map(|a| String::from_utf8_lossy(a).into_owned())
                .collect();
            if let Some(name) = agents.of(&p.path.to_string_lossy(), &args) {
                self.track(pid, Some(pid));
                send(with(event(Kind::Begin, pid, ppid, pid), name.as_bytes()));
            }
        }
        let Some(root) = self.root(pid) else { return };
        let Some(p) = made_of else {
            // It is over, so nobody can say what it was.
            send(with(event(Kind::Blind, pid, ppid, root), &[]));
            return;
        };
        self.write_name(Kind::Exec, 0, 0, (pid, ppid, root), &p.path, send);
        for part in p.args.chunks(4096) {
            send(with(event(Kind::Args, pid, ppid, root), part));
        }
        for v in &p.call {
            send(with(event(Kind::Id, pid, ppid, root), v));
        }
    }

    /// An event about a file with its whole name.
    fn write_name(
        &self,
        kind: Kind,
        says: u32,
        size: u64,
        (pid, ppid, root): (u32, u32, u32),
        path: &Path,
        send: Send,
    ) {
        self.write_name_at(None, kind, (says, size), (pid, ppid, root), path, send);
    }

    /// The same for something that happened before, by the clock of the kernel.
    fn write_name_at(
        &self,
        at: Option<u64>,
        kind: Kind,
        (says, size): (u32, u64),
        (pid, ppid, root): (u32, u32, u32),
        path: &Path,
        send: Send,
    ) {
        use std::hash::{DefaultHasher, Hash, Hasher};
        let mut e = event(Kind::Name, pid, ppid, root);
        if let Some(at) = at {
            e[..8].copy_from_slice(&at.to_ne_bytes());
        }
        // The number of a file that is over cannot be asked. Its name stands for it.
        let mut h = DefaultHasher::new();
        path.hash(&mut h);
        e[8..16].copy_from_slice(&h.finish().to_ne_bytes());
        e[16..24].copy_from_slice(&size.to_ne_bytes());
        set(&mut e, 48, kind as u32);
        set(&mut e, 52, says);
        send(with(e, path.as_os_str().as_bytes()));
    }

    fn write_changes(&mut self, all: Vec<Change>, send: Send) {
        for c in all {
            if c.mask & libc::FAN_Q_OVERFLOW != 0 {
                self.lost.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            // The path of a folder that moved is another one from here on.
            if c.mask & libc::FAN_ONDIR != 0 && c.mask & (libc::FAN_RENAME | libc::FAN_DELETE) != 0
            {
                self.folders.clear();
            }
            let Some(root) = self.root(c.pid) else {
                continue;
            };
            let (from, Some(path)) = self.names(&c.info) else {
                self.lost.fetch_add(1, Ordering::Relaxed);
                continue;
            };
            let who = (c.pid, self.parent(c.pid), root);
            let folder = c.mask & libc::FAN_ONDIR != 0;
            let has = |bit| c.mask & bit != 0;
            // One event can tell of more than one thing, when nobody read it in between.
            let about = std::fs::symlink_metadata(&path).ok();
            let size = about.as_ref().map_or(0, MetadataExt::size);
            if has(libc::FAN_CREATE) {
                let kind = match &about {
                    _ if folder => Some(Kind::Mkdir),
                    Some(m) if m.file_type().is_symlink() => Some(Kind::Symlink),
                    Some(m) if !m.is_file() => Some(Kind::Mknod),
                    Some(m) if m.nlink() > 1 => Some(Kind::Link),
                    _ => None,
                };
                match kind {
                    Some(k) => self.write_name(k, 0, 0, who, &path, send),
                    None => self.write_name(Kind::OpenWrite, CREATED, 0, who, &path, send),
                }
            }
            if let Some(from) = from.as_ref().filter(|_| has(libc::FAN_RENAME)) {
                self.write_name(Kind::From, 0, 0, who, from, send);
                self.write_name(Kind::To, 0, 0, who, &path, send);
                send(with(event(Kind::Renamed, who.0, who.1, who.2), &[]));
            }
            if !folder && has(libc::FAN_CLOSE_WRITE) {
                self.write_name(Kind::OpenWrite, 0, 0, who, &path, send);
                self.write_name(Kind::Closed, 0, size, who, &path, send);
            }
            if !folder && has(libc::FAN_CLOSE_NOWRITE) {
                self.write_name(Kind::Read, 0, 0, who, &path, send);
            }
            if has(libc::FAN_DELETE) {
                let kind = if folder { Kind::Rmdir } else { Kind::Unlink };
                self.write_name(kind, 0, 0, who, &path, send);
            }
        }
    }

    /// One look at all reports. A process is told of before the files it touches, and its end after them. Files are read
    /// between two looks at processes: who touched one has begun before the second, and who ended before the first has
    /// nothing more in the files that come later. Ends in the second wait for the next look.
    fn look(&mut self, send: Send) {
        let first = self.told();
        let files = self.changes();
        let connections = self.connections.as_mut().map(Connections::waiting);
        let second = self.told();
        let mut ends = std::mem::take(&mut self.ended);
        ends.extend(self.write_processes(first, send));
        self.ended = self.write_processes(second, send);
        for mut e in connections.unwrap_or_default() {
            let pid = word(&e, 28).unwrap_or(0);
            if let Some(root) = self.root(pid) {
                set(&mut e, 32, self.parent(pid));
                set(&mut e, 40, root);
                send(e.into());
            }
        }
        if let Some(c) = &mut self.connections {
            self.lost.fetch_add(c.lost(), Ordering::Relaxed);
        }
        let all = files.len() > MOST;
        self.write_changes(files, send);
        if all {
            // More files wait, and they may be of these.
            self.ended.splice(0..0, ends);
            return;
        }
        for (pid, code) in ends {
            if let Some(root) = self.root(pid) {
                let mut e = event(Kind::Exit, pid, self.parent(pid), root);
                set(&mut e, 48, code);
                send(with(e, &[]));
                self.track(pid, None);
                let late = (root, self.parent(pid), Instant::now());
                self.late.insert(pid, late);
            }
            self.parents.remove(&pid);
        }
        self.write_refusals(send);
    }

    fn write_refusals(&mut self, send: Send) {
        self.late.retain(|_, l| l.2.elapsed() < LATE);
        for (t, pid, path) in self.refusals.new_ones() {
            let of = self.root(pid).map(|r| (r, self.parent(pid)));
            let Some((root, ppid)) = of.or_else(|| self.late.get(&pid).map(|l| (l.0, l.1))) else {
                continue;
            };
            let ago = now().saturating_sub(t);
            let at = Some(kernel_clock().saturating_sub(ago));
            let who = (pid, ppid, root);
            self.write_name_at(at, Kind::Refused, (0, 0), who, Path::new(&path), send);
        }
    }

    /// Reads all reports until nobody wants more.
    pub fn run(mut self, mut send: impl FnMut(Box<[u8]>) -> bool) {
        // Programs are looked at while they run, so this comes before them.
        // SAFETY: sets a number of this thread.
        unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, -20) };
        let mut marked = Instant::now();
        let mut go_on = true;
        while go_on {
            let wait = if self.ended.is_empty() { 1000 } else { 0 };
            let connections = self.connections.as_ref().map(|c| c.ring.as_raw_fd());
            // One that is less than zero is left out.
            let all = [
                self.processes.as_raw_fd(),
                self.files.as_raw_fd(),
                connections.unwrap_or(-1),
            ];
            let mut all = all.map(|fd| libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            });
            // SAFETY: as many valid entries as are said, for the time of the call.
            unsafe { libc::poll(all.as_mut_ptr(), all.len() as libc::nfds_t, wait) };
            self.look(&mut |e| {
                go_on &= send(e);
                go_on
            });
            if marked.elapsed().as_secs() >= 5 {
                self.mark();
                marked = Instant::now();
            }
        }
    }
}

#[cfg(test)]
#[path = "reports/tests.rs"]
mod tests;
