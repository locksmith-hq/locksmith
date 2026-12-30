//! macOS: two tools that come with it report the whole computer, `eslogger` (programs and files) and `tcpdump` on
//! `pktap` (which program sent what). Reading their output needs no permission from Apple, only administrator rights
//! and Full Disk Access.
use crate::Fail;
use crate::lines::in_order;
use crate::record::{Origin, Sink, What};
use crate::safe::Account;
use crate::whole::{News, Platform, Running, already_running};
#[path = "unix.rs"]
mod unix;
use agent_audit_core::Act;
use agent_audit_core::agents::Agents;
use agent_audit_core::macos::{
    Line, Packet, Packets, Security, TCPDUMP, known, packets as worth_reading,
};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;
pub use unix::name_of;
pub use unix::{held, leave_interrupts_to_the_agent, start_held};

/// A tool that is stopped when the recorder ends.
struct Tool(Child);

impl Drop for Tool {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// In a process group of its own: `eslogger` leaves out everything of its own group, and the agent may be in ours.
fn start(program: &str, args: &[&str]) -> Result<Tool, Fail> {
    let c = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn();
    c.map(Tool)
        .map_err(|e| format!("{program}: {e}. Recording needs macOS 13 or newer").into())
}

fn exists(pid: u32) -> bool {
    // SAFETY: signal 0 only asks whether the process is there.
    unsafe {
        libc::kill(pid as i32, 0) == 0
            || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
}

/// Every program that runs now.
fn running() -> Result<Vec<Running>, Fail> {
    let ps = |what: &str| -> Result<HashMap<u32, String>, Fail> {
        let out = Command::new("/bin/ps")
            .args(["-axww", "-o", "pid=", "-o", what])
            .output()?;
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        Ok(text
            .lines()
            .filter_map(|l| l.trim_start().split_once(' '))
            .filter_map(|(p, r)| Some((p.parse().ok()?, r.trim().to_owned())))
            .collect())
    };
    let (parents, mut programs, commands) = (ps("ppid=")?, ps("comm=")?, ps("args=")?);
    let one = |(pid, parent): (u32, String)| {
        Some(Running {
            pid,
            parent: parent.parse().ok()?,
            program: programs.remove(&pid)?,
            args: commands.get(&pid)?.split(' ').map(str::to_owned).collect(),
        })
    };
    Ok(parents.into_iter().filter_map(one).collect())
}

pub fn record(
    what: What,
    agents: &Agents,
    sink: &mut Sink,
    ready: &mut dyn FnMut(),
) -> Result<(), Fail> {
    let (tell, news) = channel();
    let packets = Arc::new(Mutex::new(Packets::default()));

    let mut args = TCPDUMP.to_vec();
    let which = worth_reading();
    args.push(&which);
    let mut net = start("/usr/sbin/tcpdump", &args)?;
    let mut said = BufReader::new(net.0.stderr.take().ok_or("no output")?);
    let mut line = String::new();
    loop {
        let from = line.len();
        if said.read_line(&mut line)? == 0 {
            return Err(format!(
                "macOS does not let Agent Audit watch the network: {}",
                line.trim()
            )
            .into());
        }
        if line[from..].contains("listening on") {
            break;
        }
    }
    // Read on, so the tool never waits for room in the pipe.
    std::thread::spawn(move || std::io::copy(&mut said, &mut std::io::sink()));
    let (to, p, out) = (
        tell.clone(),
        packets.clone(),
        net.0.stdout.take().ok_or("no output")?,
    );
    std::thread::spawn(move || {
        for l in BufReader::new(out).lines().map_while(Result::ok) {
            let seen = p.lock().ok().and_then(|mut p| p.line(&l));
            let news = match seen {
                Some(Packet::Row(s)) => News::Did(s.t, s.pid, s.ppid, s.act),
                Some(Packet::Data(p)) => News::Data(p),
                None => continue,
            };
            if to.send(news).is_err() {
                return;
            }
        }
        let _ = to.send(News::Broken("macOS stopped reporting the network".into()));
    });

    let list = Command::new("/usr/bin/eslogger")
        .arg("--list-events")
        .output()?;
    let mut files = start(
        "/usr/bin/eslogger",
        &known(&String::from_utf8_lossy(&list.stdout)),
    )?;
    let mut lines = BufReader::new(files.0.stdout.take().ok_or("no output")?);
    // It does not say when it is ready, so make something happen until it reports something.
    let (done, stopped) = channel::<()>();
    let poke = std::thread::spawn(move || {
        while stopped.recv_timeout(Duration::from_millis(200)) == Err(RecvTimeoutError::Timeout) {
            let _ = Command::new("/usr/bin/true").process_group(0).status();
        }
    });
    let mut first = String::new();
    let n = lines.read_line(&mut first)?;
    drop(done);
    let _ = poke.join();
    if n == 0 {
        let mut why = String::new();
        if let Some(mut e) = files.0.stderr.take() {
            e.read_to_string(&mut why)?;
        }
        return Err(format!(
            "macOS does not let Agent Audit watch programs and files. Allow it in System Settings, Privacy & Security, {}: your \
             terminal for `run`, Locksmith for the always-on service. ({})",
            crate::service::ACCESS,
            why.trim()
        )
        .into());
    }
    if let Some(mut e) = files.0.stderr.take() {
        std::thread::spawn(move || std::io::copy(&mut e, &mut std::io::sink()));
    }
    if matches!(what, What::Every) {
        unix::stop_when_asked();
        let t = crate::hook::now();
        already_running(t, running()?, agents, &tell)?;
    }
    std::thread::spawn(move || {
        let (mut s, mut holes, mut upto) = (Security::default(), 0, 0);
        in_order(first.into_bytes(), lines, Line::read, |l| {
            let seen = s.take(l);
            for b in std::mem::take(&mut s.began) {
                let from = Origin {
                    folder: b.folder.map(Into::into),
                    whose: b.ids.map(|(uid, gid)| Account::new(uid, gid)),
                    app: b.app,
                };
                // Before what the program did.
                if tell.send(News::Began(b.t, b.pid, from)).is_err() {
                    return false;
                }
            }
            for e in seen {
                if matches!(e.act, Act::End { .. })
                    && let Ok(mut p) = packets.lock()
                {
                    p.forget(e.pid);
                }
                if tell.send(News::Did(e.t, e.pid, e.ppid, e.act)).is_err() {
                    return false;
                }
            }
            // On a busy Mac this is minutes after the packets of the same moment.
            if s.upto > upto + 100_000_000 {
                upto = s.upto;
                if tell.send(News::Upto(upto)).is_err() {
                    return false;
                }
            }
            if s.lost + s.unread > holes {
                let _ = tell.send(News::Lost(s.lost + s.unread - holes));
                holes = s.lost + s.unread;
            }
            true
        });
        let _ = tell.send(News::Broken(
            "macOS stopped reporting programs and files".into(),
        ));
    });
    ready();
    // `tcpdump` holds packets for up to a second.
    let p = Platform {
        late: Duration::from_millis(1500),
        // Opening a file is told, whatever file it is.
        mark: Some(|| drop(std::fs::File::open("/usr/bin/true"))),
        exists,
        stop: Box::new(unix::asked_to_stop),
        program: Box::new(|_, _| None),
    };
    crate::whole::record(what, agents.clone(), sink, &news, &p)
}

/// The number of the account a process runs as, and the one of its group.
pub fn ids_of(pid: u32) -> Option<(u32, u32)> {
    info(pid).map(|i| (i.pbi_uid, i.pbi_gid))
}

/// When a process started, in nanoseconds since 1970.
pub fn born(pid: u32) -> Option<u64> {
    info(pid).map(|i| i.pbi_start_tvsec * 1_000_000_000 + i.pbi_start_tvusec * 1000)
}

fn info(pid: u32) -> Option<libc::proc_bsdinfo> {
    let size = i32::try_from(std::mem::size_of::<libc::proc_bsdinfo>()).ok()?;
    // SAFETY: a struct of numbers and characters, for which zero is a value.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    // SAFETY: the system writes at most `size` bytes, which `info` has.
    let got = unsafe {
        libc::proc_pidinfo(
            i32::try_from(pid).ok()?,
            libc::PROC_PIDTBSDINFO,
            0,
            (&raw mut info).cast(),
            size,
        )
    };
    (got == size).then_some(info)
}

/// The files that a program has open to write to.
pub fn writes_to(pid: u32) -> Vec<String> {
    /// `vnode_fdinfowithpath` of the system's `sys/proc_info.h`.
    #[repr(C)]
    struct File {
        flags: u32,
        status: u32,
        offset: i64,
        kind: i32,
        guard: u32,
        node: libc::vnode_info_path,
    }
    const PATH: i32 = 2;
    const WRITES: u32 = 2;
    let Ok(pid) = i32::try_from(pid) else {
        return vec![];
    };
    let one = std::mem::size_of::<libc::proc_fdinfo>();
    // SAFETY: without a place to write to, the system only says how much there is.
    let size =
        unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
    // It opens more meanwhile.
    let room = usize::try_from(size).unwrap_or(0) / one + 32;
    // SAFETY: a struct of numbers, for which zero is a value.
    let mut all: Vec<libc::proc_fdinfo> =
        (0..room).map(|_| unsafe { std::mem::zeroed() }).collect();
    let bytes = i32::try_from(room * one).unwrap_or(0);
    // SAFETY: the system writes at most `bytes` bytes, which `all` has.
    let got = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDLISTFDS,
            0,
            all.as_mut_ptr().cast(),
            bytes,
        )
    };
    all.truncate(usize::try_from(got).unwrap_or(0) / one);
    let path = |f: libc::proc_fdinfo| {
        // SAFETY: a struct of numbers and characters, for which zero is a value.
        let mut about: File = unsafe { std::mem::zeroed() };
        let size = i32::try_from(std::mem::size_of::<File>()).ok()?;
        // SAFETY: the system writes at most `size` bytes, which `about` has.
        let got =
            unsafe { libc::proc_pidfdinfo(pid, f.proc_fd, PATH, (&raw mut about).cast(), size) };
        (got == size && about.flags & WRITES != 0).then(|| path_of(&about.node))?
    };
    let files = |f: &libc::proc_fdinfo| f.proc_fdtype == libc::PROX_FDTYPE_VNODE as u32;
    all.into_iter()
        .filter(files)
        .filter_map(path)
        .map(|p| p.to_string_lossy().into_owned())
        .collect()
}

fn path_of(node: &libc::vnode_info_path) -> Option<std::path::PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let path: Vec<u8> = node
        .vip_path
        .as_flattened()
        .iter()
        .map(|c| c.cast_unsigned())
        .take_while(|c| *c != 0)
        .collect();
    (!path.is_empty()).then(|| std::ffi::OsStr::from_bytes(&path).into())
}

/// The folder a program works in now.
pub fn folder_of(pid: u32) -> Option<std::path::PathBuf> {
    let pid = i32::try_from(pid).ok()?;
    let size = std::mem::size_of::<libc::proc_vnodepathinfo>();
    // SAFETY: a struct of numbers and characters, for which zero is a value.
    let mut info: libc::proc_vnodepathinfo = unsafe { std::mem::zeroed() };
    // SAFETY: the system writes at most `size` bytes, which `info` has.
    let got = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDVNODEPATHINFO,
            0,
            (&raw mut info).cast(),
            i32::try_from(size).ok()?,
        )
    };
    if usize::try_from(got).ok()? != size {
        return None;
    }
    path_of(&info.pvi_cdir)
}
