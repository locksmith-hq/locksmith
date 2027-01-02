//! The state that is kept between two runs, and the thread that sends.

use super::*;

/// How the sending goes.
#[derive(Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct State {
    /// When the server last took something or said that it would, in seconds since 1970.
    pub sent: Option<u64>,
    /// Why the last try failed.
    pub problem: Option<String>,
}

impl State {
    pub fn read(folder: &Path) -> Self {
        std::fs::read(folder.join(STATE))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }
}

/// Keeps for `status` how a try went. Not being able to is no reason to stop sending.
pub(super) fn note(folder: &Path, problem: Option<&str>) {
    let sent = match problem {
        Some(_) => State::read(folder).sent,
        None => Some(crate::hook::now() / 1_000_000_000),
    };
    let state = State {
        sent,
        problem: problem.map(str::to_owned),
    };
    if let Ok(b) = serde_json::to_vec(&state) {
        let _ = std::fs::write(folder.join(STATE), b);
    }
}

/// Sends beside the recording, until [`Sending::finish`].
pub struct Sending {
    pub(super) stop: Arc<AtomicBool>,
    pub(super) thread: std::thread::JoinHandle<()>,
    /// How long a stop waits for the last lines.
    pub(super) most: Duration,
}

/// When this computer was started. Only known on Linux: elsewhere nobody is told that a recorder was stopped.
pub(super) fn booted() -> Option<SystemTime> {
    let stat = std::fs::read_to_string("/proc/stat").ok()?;
    let at = stat.lines().find_map(|l| l.strip_prefix("btime "))?;
    Some(SystemTime::UNIX_EPOCH + Duration::from_secs(at.trim().parse().ok()?))
}

/// Whether the computer itself is going down, which stops the recorder too.
fn going_down() -> bool {
    !cfg!(target_os = "linux")
        || Command::new("systemctl")
            .arg("is-system-running")
            // It is not the service, and systemd would say so in the log.
            .env_remove("NOTIFY_SOCKET")
            .stderr(Stdio::null())
            .output()
            .is_ok_and(|o| o.stdout.starts_with(b"stopping"))
}

/// Looks for the server every time, so `connect` and `disconnect` work while it records. `always`: it is the recorder
/// of the whole computer, which nobody stops while an agent works without a reason.
pub fn start(folder: PathBuf, always: bool) -> Sending {
    let stop = Arc::new(AtomicBool::new(false));
    let asked = stop.clone();
    let thread = std::thread::spawn(move || {
        // The agent's own work goes first. On Linux this counts for this thread and the programs it starts.
        #[cfg(target_os = "linux")]
        // SAFETY: takes numbers only.
        unsafe {
            libc::setpriority(libc::PRIO_PROCESS, 0, 5);
        }
        let (mut sender, mut to) = (Sender::new(folder.clone()), None);
        let (mut last, mut wait) = (None::<Instant>, EVERY);
        // At the start and once a day also when no agent works, so the server can tell a computer that is quiet from
        // one whose recorder is gone. By the wall clock: a laptop sleeps most of the day.
        let mut greeted = None::<SystemTime>;
        // How many recordings the log says are held up, to say it once.
        let mut told = 0;
        loop {
            // The last lines are written by now.
            let ends = asked.load(Ordering::Acquire);
            let server = Server::read(&folder);
            if server != to {
                (sender, wait, last) = (Sender::new(folder.clone()), EVERY, None);
                greeted = None;
                to.clone_from(&server);
                if let Some(s) = server.as_ref().filter(|_| always && !ends) {
                    sender.left(&s.since, booted());
                }
            }
            if let Some(s) = server.as_ref().filter(|_| always && ends)
                && !going_down()
            {
                sender.stopped(&s.since);
            }
            // Agents that start while much is waiting are not to wait for all of it.
            sender.most = (!ends).then_some(EVERY);
            sender.gather = (!ends).then_some(GATHER);
            let day = |g: SystemTime| g.elapsed().is_ok_and(|e| e < DAY);
            let hello = always && !ends && !greeted.is_some_and(day);
            if let Some(s) = &server
                && (ends || last.is_none_or(|l| l.elapsed() >= wait))
                && (hello || sender.news(&s.since))
            {
                sender.asked &= !hello;
                let (mut without_plan, mut answered) = (false, false);
                // A long recording takes many requests: `status` must not wait for the last one.
                let mut ask = |p: &str, b: Option<&[u8]>| {
                    // What was cut off by the stop goes first: begin again.
                    if !ends && asked.load(Ordering::Acquire) {
                        return Err("asked to stop".into());
                    }
                    let answer = s.ask(p, b);
                    if b.is_some() && matches!(answer, Ok((200, _))) {
                        note(&folder, None);
                    }
                    without_plan |= matches!(&answer, Ok((code, said)) if no_plan(*code, said));
                    answered |= matches!(answer, Ok((200, _)));
                    answer
                };
                match sender.round(&s.since, &mut ask) {
                    Ok(_) => {
                        wait = EVERY;
                        let many = sender.held();
                        // Most rounds only look through what stays here, and the server hears nothing of them.
                        if answered {
                            greeted = Some(SystemTime::now());
                            note(&folder, (many > 0).then(|| held(many)).as_deref());
                        }
                        if many != told {
                            told = many;
                            if many > 0 {
                                eprintln!("Not everything is sent to {}: {}", s.url, held(many));
                            }
                        }
                    }
                    Err(_) if !ends && asked.load(Ordering::Acquire) => {}
                    Err(e) => {
                        sender.more = false;
                        note(&folder, Some(&e.to_string()));
                        eprintln!("Not sent to {}: {e}", s.url);
                        wait = (wait * 2).min(MOST_WAIT);
                    }
                }
                if without_plan {
                    // From here on it only asks, without a line of a recording, until the plan takes them again.
                    sender = Sender::new(folder.clone());
                    match s.starting_now() {
                        Ok(new) => to = Some(new),
                        Err(e) => eprintln!("{e}"),
                    }
                }
                last = Some(Instant::now());
            }
            if ends {
                return;
            }
            if std::mem::take(&mut sender.more) {
                last = None;
                continue;
            }
            for _ in 0..10 {
                if !asked.load(Ordering::Acquire) {
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
    });
    Sending {
        stop,
        thread,
        most: if always { STOPPING } else { Duration::MAX },
    }
}

impl Sending {
    /// Sends the last lines. The part that records all the time does not hold up a computer that shuts down: what is left
    /// goes out when it starts again.
    pub fn finish(self) {
        self.stop.store(true, Ordering::Release);
        let asked = Instant::now();
        while !self.thread.is_finished() {
            if asked.elapsed() >= self.most {
                eprintln!("Not everything is sent yet. The rest follows at the next start");
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}
