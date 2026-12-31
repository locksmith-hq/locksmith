//! Whether the recorder goes on after the user quits the app. It does, unless the user chose otherwise, with an
//! administrator's password. Then it ends at Quit, and the system starts it again when the app opens (`service.rs`): nothing
//! of it runs meanwhile. A computer that sends its recordings to a server is always recorded, whatever was chosen.
//!
//! An agent runs as the user. It can end the app and ask what the app asks, and must not end its recording so:
//! - The app keeps a connection open and says `quit` on it when the user quits. One that is only cut off, because the app
//!   crashed or somebody killed it, ends nothing.
//! - `quit` counts from the app's own program only, and not when an agent started it.
//! - What agents did up to that moment must be handled, and none of them may be running still.
//!
//! An agent that makes another program click Quit for it is not told apart from the user.
//!
//! What was not recorded is written down here, from and to, where only an administrator can write.
use crate::local::MOST_APPS;
use crate::{Fail, hook::now, send::Server};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// In the folder of the recordings. This one is there while the recorder is to end at Quit.
const CHOICE: &str = "after-quit";
/// Since when nothing is recorded, while that is so.
const PAUSED: &str = "paused.json";
/// The times nothing was recorded, the oldest first.
const PAUSES: &str = "pauses.json";
const MOST_PAUSES: usize = 500;
/// How long a recorder that the system started waits for the app before it ends again.
const FOR_THE_APP: Duration = Duration::from_secs(10);
/// How long the app waits, as it quits, until it is known who started it. It waits a second longer (`open.rs`).
const TO_LOOK: Duration = Duration::from_secs(4);

/// What a recorder ends with when the user quit the app, so that the system does not start it again by itself.
pub const ENDED: u8 = if cfg!(target_os = "macos") {
    0
} else {
    crate::service::ENDED
};

/// What happens at Quit.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum After {
    /// It goes on.
    Keep,
    Stop,
    /// It goes on because a server gets the recordings, and nobody can choose here.
    Locked,
}

impl After {
    pub fn word(self) -> &'static str {
        match self {
            Self::Keep => "keep",
            Self::Stop => "stop",
            Self::Locked => "locked",
        }
    }
}

pub fn after(folder: &Path) -> After {
    if Server::read(folder).is_some() {
        After::Locked
    } else if folder.join(CHOICE).exists() {
        After::Stop
    } else {
        After::Keep
    }
}

/// Whether the service has to be one that can end. Also true while a server gets the recordings: that can end.
pub fn chosen(folder: &Path) -> bool {
    folder.join(CHOICE).exists()
}

/// To go on needs no password: whoever asks for it only gets recorded more.
pub fn keep(folder: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(folder.join(CHOICE)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Only for an administrator, who is the only one that can write there.
pub fn stop(folder: &Path) -> std::io::Result<()> {
    std::fs::write(folder.join(CHOICE), "")
}

/// The recorder is taken off this computer. The pauses stay, as the recordings do.
pub fn forget(folder: &Path) {
    let _ = keep(folder);
    let _ = std::fs::remove_file(folder.join(PAUSED));
}

/// A time in which nothing was recorded, in milliseconds since 1970.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Pause {
    pub from: u64,
    #[serde(default)]
    pub to: u64,
}

pub fn pauses(folder: &Path) -> Vec<Pause> {
    let text = std::fs::read(folder.join(PAUSES)).unwrap_or_default();
    serde_json::from_slice(&text).unwrap_or_default()
}

fn paused(folder: &Path) -> Option<Pause> {
    serde_json::from_slice(&std::fs::read(folder.join(PAUSED)).ok()?).ok()
}

/// Written beside it and moved over: a full disk or a crash leaves the one from before.
fn write(folder: &Path, name: &str, what: &impl Serialize) -> Result<(), Fail> {
    let new = folder.join(format!("{name}.new"));
    std::fs::write(&new, serde_json::to_vec(what)?)?;
    Ok(std::fs::rename(new, folder.join(name))?)
}

const MS: u64 = 1_000_000;

/// The recorder ends now, because the user quit the app.
pub fn pause(folder: &Path) -> Result<(), Fail> {
    let from = now() / MS;
    write(folder, PAUSED, &Pause { from, to: 0 })
}

/// The recorder records from now on. What was paused until now is written down.
pub fn resume(folder: &Path) -> Result<(), Fail> {
    let Some(p) = paused(folder) else {
        return Ok(());
    };
    let mut all = pauses(folder);
    all.push(Pause {
        to: (now() / MS).max(p.from),
        ..p
    });
    let old = all.len().saturating_sub(MOST_PAUSES);
    write(folder, PAUSES, &all.split_off(old))?;
    Ok(std::fs::remove_file(folder.join(PAUSED))?)
}

/// One open app, by the number of its connection.
#[derive(Debug)]
struct App {
    id: u64,
    pid: u32,
    /// Whether it is the app's own program.
    ours: bool,
    since: u64,
    /// Whether an agent started it. None until what happened before it opened is handled.
    by_agent: Option<bool>,
    quit: bool,
}

/// The open apps of everybody on this computer.
#[derive(Debug, Default)]
struct Apps {
    last: u64,
    open: Vec<App>,
    /// When the last of them was quit. None while one is open, and when one of them ended in another way.
    quit: Option<u64>,
    /// One ended without its user having quit it.
    lost: bool,
}

impl Apps {
    const fn new() -> Self {
        Self {
            last: 0,
            open: vec![],
            quit: None,
            lost: false,
        }
    }

    fn opened(&mut self, pid: u32, ours: bool, now: u64) -> Option<u64> {
        if self.open.len() >= MOST_APPS {
            return None;
        }
        self.last += 1;
        (self.quit, self.lost) = (None, false);
        self.open.push(App {
            id: self.last,
            pid,
            ours,
            since: now,
            by_agent: None,
            quit: false,
        });
        Some(self.last)
    }

    /// Whether it counts. The app waits for the answer, so that it is still there to be looked at.
    fn quits(&mut self, id: u64) -> bool {
        let app = self.open.iter_mut().find(|a| a.id == id);
        app.is_some_and(|a| {
            a.quit = a.ours && a.by_agent == Some(false);
            a.quit
        })
    }

    fn gone(&mut self, id: u64, now: u64) {
        let Some(at) = self.open.iter().position(|a| a.id == id) else {
            return;
        };
        self.lost |= !self.open.swap_remove(at).quit;
        self.quit = (self.open.is_empty() && !self.lost).then_some(now);
    }

    /// Finds out who started the apps, once everything from before `handled` was told.
    fn look(&mut self, handled: u64, of_an_agent: impl Fn(u32) -> bool) {
        for a in &mut self.open {
            if a.by_agent.is_none() && handled > a.since {
                a.by_agent = Some(of_an_agent(a.pid));
            }
        }
    }

    /// Whether the recorder may end: the user quit the app, and all that agents did until then is written down.
    fn over(&self, handled: u64, an_agent_runs: bool) -> bool {
        !an_agent_runs && self.open.is_empty() && self.quit.is_some_and(|t| handled > t)
    }
}

static APPS: Mutex<Apps> = Mutex::new(Apps::new());
/// This recorder ends because the user quit the app.
static ENDS: AtomicBool = AtomicBool::new(false);

fn apps() -> std::sync::MutexGuard<'static, Apps> {
    APPS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The app opened. None when too many are.
pub fn opened(pid: u32) -> Option<u64> {
    let ours = is_app(pid);
    apps().opened(pid, ours, now())
}

pub fn quits(id: u64) -> bool {
    let app = |a: &App| (a.id == id).then_some((a.pid, a.by_agent.is_some()));
    // An app that opened a moment ago: who started it is not told yet, on a busy Mac.
    let began = Instant::now();
    let pid = loop {
        match apps().open.iter().find_map(app) {
            Some((_, false)) if began.elapsed() < TO_LOOK => {}
            found => break found.map(|(pid, _)| pid),
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    // Once more: it may have been given other code since it opened.
    pid.is_some_and(is_app) && apps().quits(id)
}

pub fn gone(id: u64) {
    apps().gone(id, now());
}

/// Asked often while it records, with what is handled so far. True when it has to end now.
pub fn turn(
    folder: &Path,
    handled: u64,
    an_agent_runs: bool,
    of_an_agent: impl Fn(u32) -> bool,
) -> bool {
    let mut apps = apps();
    apps.look(handled, of_an_agent);
    let ends = apps.over(handled, an_agent_runs) && after(folder) == After::Stop;
    if ends {
        ENDS.store(true, Ordering::Release);
    }
    ends
}

pub fn ends() -> bool {
    ENDS.load(Ordering::Acquire)
}

/// Whether nothing is recorded now, because the user quit the app.
pub fn is_paused(folder: &Path) -> bool {
    after(folder) == After::Stop && paused(folder).is_some()
}

/// Before it records: true when the user quit the app, still wants nothing recorded, and does not open it now. The system
/// starts the recorder with the computer too, and when somebody asks it something.
pub fn stays_paused(folder: &Path) -> bool {
    stays(folder, FOR_THE_APP, || !apps().open.is_empty())
}

fn stays(folder: &Path, most: Duration, open: impl Fn() -> bool) -> bool {
    let began = Instant::now();
    loop {
        if open() || !is_paused(folder) {
            return false;
        }
        if began.elapsed() >= most || crate::platform::asked_to_stop() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The app's program, where the package puts it. Only root can write there, and a package that was updated leaves the open
/// one as `(deleted)`. An agent can start that program too, away from itself and with code of its own in it, so:
/// - it must see the computer's own files (an account can put another program in its place for itself),
/// - all code it has from files must be of files that belong to root,
/// - and no debugger may hold it.
#[cfg(target_os = "linux")]
fn is_app(pid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    let of = |name: &str| format!("/proc/{pid}/{name}");
    let named = std::fs::read_link(of("exe")).is_ok_and(|p| {
        let p = p.to_string_lossy();
        p.strip_suffix(" (deleted)").unwrap_or(&p) == "/usr/bin/locksmith-desktop"
    });
    let files = |p: String| std::fs::read_link(p).ok();
    let here = files(of("ns/mnt"));
    named
        && here.is_some()
        && here == files("/proc/1/ns/mnt".into())
        && std::fs::read_to_string(of("status"))
            .is_ok_and(|s| s.lines().any(|l| l == "TracerPid:\t0"))
        && std::fs::read_to_string(of("maps")).is_ok_and(|maps| {
            // The link leads to the file itself, also when it has no name any more.
            only_roots(&maps, |range| {
                let m = std::fs::metadata(of(&format!("map_files/{range}")));
                m.is_ok_and(|m| m.uid() == 0)
            })
        })
}

/// Whether all code in these mappings of a process is of files that `is_roots` says are root's.
#[cfg(target_os = "linux")]
fn only_roots(maps: &str, is_roots: impl Fn(&str) -> bool) -> bool {
    let mut some = false;
    for l in maps.lines() {
        let mut w = l.split_whitespace();
        let (Some(range), Some(may)) = (w.next(), w.next()) else {
            continue;
        };
        // Its offset, disk and inode, and the name. Memory without a file has none, or one like [vdso].
        if !may.contains('x') || w.nth(3).is_none_or(|name| !name.starts_with('/')) {
            continue;
        }
        some = true;
        if !is_roots(range) {
            return false;
        }
    }
    some
}

/// The program of the app this recorder came with. The user can write there, agents too, so it must also run code that is
/// signed as the app, where this recorder knows the certificate.
#[cfg(target_os = "macos")]
fn is_app(pid: u32) -> bool {
    let Some(app) = crate::leave::known_app() else {
        return false;
    };
    crate::platform::program_of(pid)
        .is_some_and(|p| p == app.join("Contents/MacOS/locksmith-desktop"))
        && crate::ours::SIGNED_WITH.is_none_or(|by| crate::ours::runs_signed(pid, by))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn quit_by_the_user(a: &mut Apps, pid: u32, t: u64) {
        let id = a.opened(pid, true, t).unwrap();
        a.look(t + 1, |_| false);
        assert!(a.quits(id));
        a.gone(id, t + 2);
    }

    #[test]
    fn it_ends_when_the_user_quits_and_no_agent_runs() {
        let mut a = Apps::default();
        assert!(!a.over(u64::MAX, false), "no app was open yet");
        quit_by_the_user(&mut a, 7, 10);
        assert!(!a.over(12, false), "what agents did until then is not told");
        assert!(!a.over(13, true), "an agent works");
        assert!(a.over(13, false));
        // Opened again.
        a.opened(8, true, 20).unwrap();
        assert!(!a.over(99, false));
    }

    #[test]
    fn an_app_that_was_killed_ends_nothing() {
        let mut a = Apps::default();
        let id = a.opened(7, true, 10).unwrap();
        a.look(11, |_| false);
        a.gone(id, 12);
        assert!(!a.over(99, false));
        // Another person's app that is quit later does not make up for it.
        let (one, other) = (
            a.opened(7, true, 20).unwrap(),
            a.opened(8, true, 20).unwrap(),
        );
        a.look(21, |_| false);
        a.gone(one, 22);
        assert!(a.quits(other));
        a.gone(other, 23);
        assert!(!a.over(99, false));
        // The next time the app is opened and quit counts.
        quit_by_the_user(&mut a, 9, 30);
        assert!(a.over(99, false));
    }

    #[test]
    fn it_waits_for_the_last_app() {
        let mut a = Apps::default();
        let other = a.opened(8, true, 9).unwrap();
        quit_by_the_user(&mut a, 7, 10);
        assert!(!a.over(99, false));
        assert!(a.quits(other));
        a.gone(other, 20);
        assert!(!a.over(20, false) && a.over(21, false));
    }

    #[test]
    fn an_agent_cannot_quit_in_the_place_of_the_user() {
        let mut a = Apps::default();
        // Another program than the app.
        let id = a.opened(7, false, 10).unwrap();
        a.look(11, |_| false);
        assert!(!a.quits(id));
        a.gone(id, 12);
        assert!(!a.over(99, false));
        // The app, started by an agent, perhaps with something of its own in it.
        let id = a.opened(7, true, 20).unwrap();
        a.look(21, |pid| pid == 7);
        assert!(!a.quits(id));
        a.gone(id, 22);
        assert!(!a.over(99, false));
        // It is over before anybody could look who started it.
        let id = a.opened(7, true, 30).unwrap();
        a.look(30, |_| false);
        assert!(!a.quits(id));
        a.gone(id, 31);
        assert!(!a.over(99, false));
        assert!(!a.quits(id), "it is gone");
        for pid in 0..MOST_APPS {
            assert!(a.opened(pid as u32, false, 40).is_some());
        }
        assert!(a.opened(1, true, 40).is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_app_with_code_that_is_not_roots_is_not_the_app() {
        let maps = "5500-5600 r-xp 00000000 fd:00 11 /usr/bin/locksmith-desktop\n\
                    7000-7100 rw-p 00000000 fd:00 13 /home/dana/data\n\
                    7100-7200 rwxp 00000000 00:00 0 \n\
                    7200-7300 r-xp 00000000 fd:00 12 /usr/lib/with a space.so (deleted)\n\
                    7ff0-7ff1 r-xp 00000000 00:00 0 [vdso]\n";
        assert!(only_roots(maps, |r| r == "5500-5600" || r == "7200-7300"));
        assert!(!only_roots(maps, |r| r == "5500-5600"));
        assert!(!only_roots("", |_| true), "it is gone");
        assert!(!is_app(std::process::id()));
    }

    #[test]
    fn a_pause_is_written_down_when_it_is_over() {
        let d = tempfile::tempdir().unwrap();
        let folder = d.path();
        resume(folder).unwrap();
        assert_eq!(pauses(folder), []);
        pause(folder).unwrap();
        assert_eq!(pauses(folder), [], "it is not over");
        let from = paused(folder).unwrap().from;
        resume(folder).unwrap();
        resume(folder).unwrap();
        let all = pauses(folder);
        assert_eq!((all.len(), all[0].from), (1, from));
        assert!(all[0].to >= from && paused(folder).is_none());
        // Only so many are kept.
        let many = vec![Pause { from: 1, to: 2 }; MOST_PAUSES];
        write(folder, PAUSES, &many).unwrap();
        pause(folder).unwrap();
        resume(folder).unwrap();
        let all = pauses(folder);
        assert_eq!(all.len(), MOST_PAUSES);
        assert!(all.last().unwrap().from >= from);
    }

    #[test]
    fn a_computer_that_sends_goes_on_whatever_was_chosen() {
        let d = tempfile::tempdir().unwrap();
        let folder = d.path();
        assert_eq!(after(folder).word(), "keep");
        stop(folder).unwrap();
        assert_eq!(after(folder).word(), "stop");
        std::fs::write(folder.join("server.conf"), "# https://a.test 2026\n").unwrap();
        assert_eq!(after(folder).word(), "locked");
        assert!(chosen(folder));
        std::fs::remove_file(folder.join("server.conf")).unwrap();
        assert_eq!(after(folder), After::Stop);
        keep(folder).unwrap();
        keep(folder).unwrap();
        assert_eq!(after(folder), After::Keep);
    }

    #[test]
    fn a_recorder_that_the_system_started_waits_for_the_app() {
        let d = tempfile::tempdir().unwrap();
        let folder = d.path();
        let ms = Duration::from_millis(1);
        assert!(!stays(folder, Duration::MAX, || false), "nobody chose it");
        stop(folder).unwrap();
        // The computer was turned off, or the app was killed, while it recorded.
        assert!(!stays(folder, Duration::MAX, || false));
        pause(folder).unwrap();
        assert!(stays(folder, ms, || false));
        assert!(!stays(folder, Duration::MAX, || true), "the app opened");
        keep(folder).unwrap();
        assert!(!stays(folder, Duration::MAX, || false));
    }
}
