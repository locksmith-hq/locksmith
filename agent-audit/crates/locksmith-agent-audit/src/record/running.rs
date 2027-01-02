//! The recorder while it runs: one that watches, and one that is attached.

use super::*;

/// What to record.
pub enum What {
    /// One process and what it starts.
    One { pid: u32, agent: String },
    /// Every agent on the computer.
    Every,
}

/// `run -- command`: the command waits, stopped, until it is being watched. It keeps the person's own rights and
/// environment; only the recorder gets administrator rights.
pub fn run(
    place: &Place,
    name: Option<String>,
    command: &[String],
    keep: Keep,
) -> Result<ExitCode, Fail> {
    let agent = name.unwrap_or_else(|| {
        let known = Agents::new(&[]).of(&command[0], command).map(str::to_owned);
        known.unwrap_or_else(|| {
            Path::new(&command[0])
                .file_name()
                .map_or("agent".into(), |n| n.to_string_lossy().into_owned())
        })
    });
    let mut held = platform::start_held(command)?;
    let me = std::env::current_exe()?;
    let mut recorder = if is_admin() {
        Command::new(&me)
    } else if cfg!(windows) {
        let _ = held.stop();
        return Err("recording needs administrator rights: start this from a terminal opened as administrator".into());
    } else {
        eprintln!("Recording needs administrator rights; {agent} itself runs as you.");
        let mut c = Command::new("sudo");
        c.arg("--").arg(&me);
        c
    };
    recorder.args(["attach", &held.pid().to_string(), &agent]);
    recorder.args(keep.options());
    if let Some(to) = place.given() {
        recorder.arg("--to").arg(to);
    }
    let mut recorder = recorder.stdout(Stdio::piped()).spawn()?;
    let mut said = String::new();
    let mut from = BufReader::new(recorder.stdout.take().ok_or("no output")?);
    from.read_line(&mut said)?;
    if said.trim() != "ready" {
        let _ = held.stop();
        recorder.wait()?;
        return Err(format!("{agent} was not started, because it could not be recorded").into());
    }
    platform::leave_interrupts_to_the_agent();
    let code = held.go()?;
    let mut end = String::new();
    while from.read_line(&mut end)? > 0 {}
    let good = recorder.wait()?.success();
    eprint!("{end}");
    if !good {
        return Err(
            "Agent Audit stopped before the agent did: the recording is not complete".into(),
        );
    }
    Ok(code)
}

/// The part with administrator rights of `run`.
pub fn attach(place: &Place, pid: u32, agent: &str, keep: Keep) -> Result<ExitCode, Fail> {
    let folder = place.prepare()?;
    let sending = send::start(folder.clone(), false);
    let mut sink = Sink::new(folder, keep);
    platform::leave_interrupts_to_the_agent();
    platform::record(
        What::One {
            pid,
            agent: agent.into(),
        },
        &Agents::new(&[]),
        &mut sink,
        &mut || {
            println!("ready");
            let _ = std::io::stdout().flush();
        },
    )?;
    sink.close()?;
    sending.finish();
    for (path, _) in &sink.done {
        println!("Recording: {}", path.display());
    }
    Ok(ExitCode::SUCCESS)
}

/// Two that record every agent would write and send everything twice. Held until the file is closed.
#[derive(Debug)]
pub(super) struct Only {
    file: std::fs::File,
    /// Since when it was to be on, when nobody turned it off before this one began: it was killed, or the computer was.
    pub(super) on_since: Option<u64>,
}

impl Only {
    pub(super) fn says(&self, on_since: &str) -> std::io::Result<()> {
        use std::io::{Seek, Write as _};
        self.file.set_len(0)?;
        (&self.file).seek(std::io::SeekFrom::Start(0))?;
        (&self.file).write_all(on_since.as_bytes())
    }
}

pub(super) fn only_one(folder: &Path) -> Result<Only, Fail> {
    // Not `append`: Windows refuses to lock a file that is open for appending only.
    let file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(folder.join("watch.lock"))?;
    match file.try_lock() {
        Ok(()) => {
            let mut was = String::new();
            // A file with something else in it says nothing.
            let _ = (&file).take(100).read_to_string(&mut was);
            let on_since = was.parse().ok();
            let only = Only { file, on_since };
            only.says(&on_since.unwrap_or_else(now).to_string())?;
            Ok(only)
        }
        Err(std::fs::TryLockError::WouldBlock) => {
            Err("every agent on this computer is recorded already".into())
        }
        Err(std::fs::TryLockError::Error(e)) => Err(e.into()),
    }
}

pub fn watch(place: &Place, agents: &[String], keep: Keep) -> Result<ExitCode, Fail> {
    if !is_admin() {
        return Err("watching every agent needs administrator rights".into());
    }
    let folder = place.prepare()?;
    let only = only_one(&folder)?;
    let own = std::env::current_exe().and_then(|p| p.canonicalize());
    if let Err(e) = own.and_then(|p| safe::named_by(std::process::id(), &p, &safe::ADMIN, false)) {
        eprintln!("What files and encrypted requests hold is not recorded: {e}");
    }
    #[cfg(unix)]
    crate::local::start(folder.clone());
    #[cfg(target_os = "macos")]
    crate::renew::start();
    #[cfg(unix)]
    if stays_paused(&folder) {
        only.says("")?;
        return Ok(ExitCode::from(crate::quit::ENDED));
    }
    let sending = send::start(folder.clone(), true);
    #[cfg(unix)]
    crate::index::start(folder.clone());
    #[cfg(target_os = "macos")]
    crate::leave::start();
    #[cfg(unix)]
    let paused_in = folder.clone();
    let mut sink = Sink::new(folder, keep);
    #[cfg(target_os = "macos")]
    {
        sink.packs = true;
    }
    sink.on_since = only.on_since;
    platform::record(What::Every, &Agents::new(agents), &mut sink, &mut || {
        #[cfg(unix)]
        if let Err(e) = crate::quit::resume(&paused_in) {
            eprintln!("Since when nothing was recorded is not written down: {e}");
        }
        crate::service::say(None);
        eprintln!("Recording every agent that starts.")
    })
    .inspect_err(|e| {
        crate::service::say(Some(&e.to_string()));
        #[cfg(target_os = "macos")]
        {
            crate::leave::cannot_record();
            crate::renew::once();
        }
    })?;
    sink.close()?;
    only.says("")?;
    sending.finish();
    #[cfg(unix)]
    if crate::quit::ends() {
        crate::quit::pause(&paused_in)?;
        crate::service::say_paused();
        eprintln!("The user quit Locksmith, so nothing is recorded until it opens.");
        return Ok(ExitCode::from(crate::quit::ENDED));
    }
    // launchd starts one again only when it did not end well, once the user chose that it may end at Quit.
    Ok(if cfg!(target_os = "macos") {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

/// The system started this recorder, and the user quit the app before: it ends again unless the app opens now.
#[cfg(unix)]
fn stays_paused(folder: &Path) -> bool {
    if !crate::quit::is_paused(folder) {
        return false;
    }
    // systemd must hear from it, or takes it for one that did not start.
    #[cfg(target_os = "linux")]
    platform::tell_service("READY=1");
    platform::stop_when_asked();
    crate::service::say_paused();
    let stays = crate::quit::stays_paused(folder);
    // The app can be removed while nothing is recorded, and that starts this too.
    #[cfg(target_os = "macos")]
    let stays = stays && (crate::leave::while_paused() || crate::quit::stays_paused(folder));
    stays
}

/// The agent and its process, which all the recordings of one that ran for long have in their names behind the time.
pub(super) fn agent_in(path: &Path) -> String {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    name.get("2026-12-25T100000-".len()..)
        .unwrap_or(&name)
        .to_owned()
}

/// The same secret is not told again when only its line is another one.
pub(super) fn unplaced(of: &Left) -> Left {
    Left {
        line: 0,
        ..of.clone()
    }
}
