//! macOS: two tools that come with it report the whole computer, `eslogger` (programs and files) and `tcpdump` on
//! `pktap` (which program sent what). Reading their output needs no permission from Apple, only administrator rights
//! and Full Disk Access.
use crate::Fail;
use crate::hook::now;
use crate::record::{Origin, Sink, What};
use crate::safe::Account;
use crate::whole::{News, Platform};
#[path = "unix.rs"]
mod unix;
use agent_audit_core::Act;
use agent_audit_core::agents::Agents;
use agent_audit_core::macos::{
    Packet, Packets, Security, TCPDUMP, known, packets as worth_reading,
};
use std::io::{BufRead, BufReader, Read};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{RecvTimeoutError, Sender, channel};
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

/// Agents that already run, as if they started now. `ps` lists a parent before its children only by chance, so this
/// goes from the top of the tree down.
fn already_running(tell: &Sender<News>) -> Result<(), Fail> {
    let ps = |what: &str| -> Result<Vec<(u32, String)>, Fail> {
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
    let (parents, programs, commands) = (ps("ppid=")?, ps("comm=")?, ps("args=")?);
    let find = |l: &[(u32, String)], p: u32| {
        l.iter()
            .find(|x| x.0 == p)
            .map(|x| x.1.clone())
            .unwrap_or_default()
    };
    let (t, mut at) = (now(), vec![0u32]);
    let mut i = 0;
    while let Some(&p) = at.get(i) {
        i += 1;
        for (child, _) in parents
            .iter()
            .filter(|(c, up)| *c != p && up.parse() == Ok(p))
        {
            at.push(*child);
            let args = find(&commands, *child)
                .split(' ')
                .map(str::to_owned)
                .collect();
            tell.send(News::Did(t, p, 0, Act::Start { child: *child }))?;
            tell.send(News::Did(
                t,
                *child,
                p,
                Act::Program {
                    path: find(&programs, *child),
                },
            ))?;
            tell.send(News::Did(t, *child, p, Act::Args { args }))?;
        }
    }
    Ok(())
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
        already_running(&tell)?;
    }
    std::thread::spawn(move || {
        let (mut s, mut holes) = (Security::default(), 0);
        for l in std::iter::once(first).chain(lines.lines().map_while(Result::ok)) {
            let seen = s.line(l.trim_end());
            for b in std::mem::take(&mut s.began) {
                let from = Origin {
                    folder: b.folder.map(Into::into),
                    whose: b.ids.map(|(uid, gid)| Account::new(uid, gid)),
                };
                // Before what the program did.
                if tell.send(News::Began(b.t, b.pid, from)).is_err() {
                    return;
                }
            }
            for e in seen {
                if matches!(e.act, Act::End { .. })
                    && let Ok(mut p) = packets.lock()
                {
                    p.forget(e.pid);
                }
                if tell.send(News::Did(e.t, e.pid, e.ppid, e.act)).is_err() {
                    return;
                }
            }
            if s.lost + s.unread > holes {
                let _ = tell.send(News::Lost(s.lost + s.unread - holes));
                holes = s.lost + s.unread;
            }
        }
        let _ = tell.send(News::Broken(
            "macOS stopped reporting programs and files".into(),
        ));
    });
    ready();
    // `tcpdump` holds packets for up to a second.
    let p = Platform {
        late: Duration::from_millis(1500),
        exists,
        stop: unix::asked_to_stop,
        program: Box::new(|_, _| None),
    };
    crate::whole::record(what, agents.clone(), sink, &news, &p)
}

/// The number of the account a process runs as, and the one of its group.
pub fn ids_of(pid: u32) -> Option<(u32, u32)> {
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
    (got == size).then_some((info.pbi_uid, info.pbi_gid))
}

/// The folder a program works in now.
pub fn folder_of(pid: u32) -> Option<std::path::PathBuf> {
    use std::os::unix::ffi::OsStrExt;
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
    let path: Vec<u8> = info
        .pvi_cdir
        .vip_path
        .as_flattened()
        .iter()
        .map(|c| c.cast_unsigned())
        .take_while(|c| *c != 0)
        .collect();
    (!path.is_empty()).then(|| std::ffi::OsStr::from_bytes(&path).into())
}
