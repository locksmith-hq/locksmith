//! macOS: the recorder leaves with the app it came with. An app that is dragged to the Trash runs nothing, so the recorder
//! is told by the system when that happens, waits a moment, as a new version takes the place of the old one, and then takes
//! itself off this computer. The recordings stay, as after `uninstall`.
//!
//! The app can be removed without a password, by agents too. So it leaves only when it recorded the whole time and no agent
//! of the recording took the app away: only an administrator turns it off otherwise. What it knows is in files, for the
//! recorder that starts after this one. One that may not record has nothing to lose, and leaves whoever it was.
//!
//! On Linux the package does this as it is removed. A recorder that no app brought never leaves by itself.
use agent_audit_core::Act;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The app a recorder came with: `X.app/Contents/Helpers/Locksmith.app/Contents/MacOS/program`, or beside the app's own
/// program. None on a disk image, which goes away by itself.
fn app_around(program: &Path) -> Option<&Path> {
    let app = program
        .ancestors()
        .filter(|p| p.extension().is_some_and(|e| e == "app"))
        .last()?;
    let helper = app.join("Contents/Helpers");
    let beside = app.join("Contents/MacOS/locksmith-desktop");
    let is_one = program.starts_with(helper) || beside.exists();
    (is_one
        && !app.starts_with("/Volumes")
        && !app.to_string_lossy().contains("/AppTranslocation/"))
    .then_some(app)
}

/// Whether this takes the app itself away, or a folder it is in.
fn takes(act: &Act, app: &Path) -> bool {
    match act {
        Act::Rename { from: path, .. } | Act::Rmdir { path } => app.starts_with(path),
        _ => false,
    }
}

/// Where the app is now, after the system said that it moved to `now`. None when it was removed.
fn still(was: &Path, now: Option<PathBuf>) -> Option<PathBuf> {
    if was.exists() {
        return Some(was.into());
    }
    let trash = |p: &Path| {
        p.components()
            .any(|c| [".Trash", ".Trashes"].iter().any(|t| c.as_os_str() == *t))
    };
    now.filter(|p| p.exists() && !trash(p))
}

/// What the recorder knows about its app, in a folder only an administrator can write in.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
struct Known(PathBuf);

#[derive(Debug, PartialEq)]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
enum Then {
    /// The app is there.
    Watch(PathBuf),
    /// It is gone, and no agent did that. The recorder leaves after this long.
    Leave(Duration),
    /// An agent took it away, or nobody knows who did.
    Stay,
}

/// A new version takes the place of the old one: the app is away for a moment then.
const WAIT: Duration = Duration::from_secs(120);

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
impl Known {
    const APP: &str = "app";
    /// Made when it was first known that the app is gone and that no agent did it.
    const MISSED: &str = "app-missed";
    const BY_AGENT: &str = "app-by-agent";

    fn app(&self) -> Option<PathBuf> {
        let app = std::fs::read_to_string(self.0.join(Self::APP)).ok()?;
        Some(app.into())
    }

    fn set(&self, app: Option<&Path>) -> std::io::Result<()> {
        self.forget();
        match app.and_then(Path::to_str) {
            Some(app) => std::fs::create_dir_all(&self.0)
                .and_then(|()| std::fs::write(self.0.join(Self::APP), app)),
            None => match std::fs::remove_file(self.0.join(Self::APP)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            },
        }
    }

    /// The app is there again, so who took it away does not matter any more.
    fn forget(&self) {
        for name in [Self::MISSED, Self::BY_AGENT] {
            let _ = std::fs::remove_file(self.0.join(name));
        }
    }

    fn mark(&self, name: &str) {
        let file = self.0.join(name);
        if !file.exists()
            && let Err(e) = std::fs::write(file, "")
        {
            eprintln!("The recorder will not leave with the app: {e}");
        }
    }

    fn by_agent(&self) -> bool {
        self.0.join(Self::BY_AGENT).exists()
    }

    /// What to do now. None when no app brought this recorder.
    fn then(&self) -> Option<Then> {
        let app = self.app()?;
        if app.exists() {
            self.forget();
            return Some(Then::Watch(app));
        }
        let missed = std::fs::metadata(self.0.join(Self::MISSED)).and_then(|m| m.modified());
        Some(match missed {
            Ok(since) if !self.by_agent() => {
                Then::Leave(WAIT.saturating_sub(since.elapsed().unwrap_or_default()))
            }
            _ => Then::Stay,
        })
    }
}

#[cfg(target_os = "macos")]
pub use mac::{
    agent_did, came_with, cannot_record, handled, known_app, shipped, start, while_paused,
};

#[cfg(target_os = "macos")]
mod mac {
    use super::*;
    use std::fs::File;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Mutex, PoisonError};
    use std::time::SystemTime;

    const FOLDER: &str = "/Library/Application Support/Locksmith";
    /// Where the app keeps its programs, in each person's home. `smith` takes out what the app set up there.
    const SMITH: &str = "Library/Application Support/dev.locksmith.desktop/bin/smith";

    static APP: Mutex<Option<PathBuf>> = Mutex::new(None);
    /// Everything that agents did before this moment was seen, in nanoseconds since 1970.
    static HANDLED: AtomicU64 = AtomicU64::new(0);

    fn known() -> Known {
        Known(FOLDER.into())
    }

    /// Remembers the app this recorder is installed from, or that there is none.
    pub fn came_with(program: &Path) {
        // By its real name, as the system tells what agents do.
        let program = program.canonicalize().unwrap_or_else(|_| program.into());
        if let Err(e) = known().set(app_around(&program)) {
            eprintln!("The recorder will not leave with the app: {e}");
        }
    }

    /// The app this recorder came with.
    pub fn known_app() -> Option<PathBuf> {
        known().app()
    }

    /// Nothing is recorded, because the user quit the app. When the app is gone too, the recorder leaves, after the same
    /// while: there is no recording that an agent could end so. True when it does.
    pub fn while_paused() -> bool {
        let known = known();
        if known.app().is_none_or(|app| app.exists()) {
            return false;
        }
        let _ = std::fs::remove_file(known.0.join(Known::BY_AGENT));
        known.mark(Known::MISSED);
        loop {
            match known.then() {
                Some(Then::Leave(wait)) if wait.is_zero() => {
                    go();
                    return true;
                }
                Some(Then::Leave(wait)) => std::thread::sleep(wait.min(Duration::from_secs(1))),
                _ => return false,
            }
        }
    }

    /// The recorder in the app this one came with, which may be of a newer version now.
    pub fn shipped() -> Option<PathBuf> {
        let app = known().app()?;
        let helper = "Contents/Helpers/Locksmith.app/Contents/MacOS/locksmith-agent-audit";
        Some(app.join(helper)).filter(|p| p.exists())
    }

    /// Everything the agents do comes by here.
    pub fn agent_did(act: &Act) {
        if !matches!(act, Act::Rename { .. } | Act::Rmdir { .. }) {
            return;
        }
        let app = APP.lock().unwrap_or_else(PoisonError::into_inner);
        if app.as_ref().is_some_and(|app| takes(act, app)) {
            known().mark(Known::BY_AGENT);
        }
    }

    pub fn handled(t: u64) {
        HANDLED.store(t, Ordering::Release);
    }

    fn watch(app: &Path) {
        *APP.lock().unwrap_or_else(PoisonError::into_inner) = Some(app.into());
    }

    pub fn start() {
        std::thread::spawn(|| {
            loop {
                match known().then() {
                    None => return,
                    Some(Then::Watch(app)) => {
                        if !follow(&app) {
                            return;
                        }
                    }
                    Some(Then::Leave(wait)) if wait.is_zero() => return go(),
                    Some(Then::Leave(wait)) => std::thread::sleep(wait),
                    Some(Then::Stay) => {
                        eprintln!(
                            "The Locksmith app is gone, and maybe an agent did it. This recorder stays."
                        );
                        return;
                    }
                }
            }
        });
    }

    /// The recorder may not record, so it starts again and again: an app that is missing was removed.
    pub fn cannot_record() {
        let known = known();
        if known.app().is_some_and(|app| !app.exists()) {
            let _ = std::fs::remove_file(known.0.join(Known::BY_AGENT));
            known.mark(Known::MISSED);
            if known.then() == Some(Then::Leave(Duration::ZERO)) {
                go();
            }
        }
    }

    /// Returns when the app was moved or removed and that is written down. False when it cannot be known.
    fn follow(app: &Path) -> bool {
        watch(app);
        let open = File::options()
            .read(true)
            .custom_flags(libc::O_EVTONLY)
            .open(app);
        let open = match open.and_then(|f| moved(&f).map(|()| f)) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("The recorder will not leave with the app: {e}");
                return false;
            }
        };
        // What the agents did comes later than this, on a busy Mac by minutes.
        let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
        let now = now.map_or(u64::MAX, |d| d.as_nanos() as u64);
        while HANDLED.load(Ordering::Acquire) <= now {
            std::thread::sleep(Duration::from_secs(1));
        }
        let known = known();
        match still(app, path_of(&open)) {
            // A new version is in its place.
            Some(there) if there == app => {}
            _ if known.by_agent() => {}
            Some(there) => {
                if let Err(e) = known.set(Some(&there)) {
                    eprintln!("The recorder will not leave with the app: {e}");
                    return false;
                }
            }
            None => known.mark(Known::MISSED),
        }
        true
    }

    /// Waits until the folder is renamed or deleted.
    fn moved(f: &File) -> std::io::Result<()> {
        // SAFETY: a new queue, closed below; `change` and `event` live through the calls that fill them.
        unsafe {
            let queue = libc::kqueue();
            if queue < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let mut change: libc::kevent = std::mem::zeroed();
            change.ident = f.as_raw_fd() as usize;
            change.filter = libc::EVFILT_VNODE;
            change.flags = libc::EV_ADD | libc::EV_CLEAR;
            change.fflags = libc::NOTE_DELETE | libc::NOTE_RENAME;
            let mut event: libc::kevent = std::mem::zeroed();
            let done = loop {
                let n = libc::kevent(queue, &change, 1, &mut event, 1, std::ptr::null());
                let e = std::io::Error::last_os_error();
                if n >= 0 {
                    break Ok(());
                }
                if e.kind() != std::io::ErrorKind::Interrupted {
                    break Err(e);
                }
            };
            libc::close(queue);
            done
        }
    }

    /// Where an open folder is now.
    fn path_of(f: &File) -> Option<PathBuf> {
        let mut to = [0u8; libc::PATH_MAX as usize];
        // SAFETY: the system writes at most PATH_MAX bytes, with the zero at the end.
        let done = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_GETPATH, to.as_mut_ptr()) };
        let text = std::ffi::CStr::from_bytes_until_nul(&to)
            .ok()?
            .to_str()
            .ok()?;
        (done == 0).then(|| text.into())
    }

    /// Takes out what the app set up for each person, as that person, and then this recorder, by a program of its own that
    /// goes on when the system stops this one.
    fn go() {
        eprintln!("The Locksmith app was removed, so its recorder leaves too.");
        for (uid, gid, home) in crate::hook::people() {
            let smith = home.join(SMITH);
            if smith.is_file() {
                let mut c = Command::new(smith);
                c.arg("app-removed").env_clear().env("HOME", &home);
                c.current_dir("/").uid(uid).gid(gid).stdin(Stdio::null());
                let _ = c.status();
            }
        }
        let _ = known().set(None);
        let gone = std::env::current_exe().and_then(|me| {
            let mut c = Command::new(me);
            c.args(["uninstall", "--disconnect"]).stdin(Stdio::null());
            // SAFETY: only starts a session, which is allowed between fork and exec.
            unsafe {
                c.pre_exec(|| {
                    libc::setsid();
                    Ok(())
                })
            };
            c.spawn()
        });
        if let Err(e) = gone {
            eprintln!("The recorder could not leave: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_app_is_the_one_around_the_recorders_own() {
        let within = "Contents/Helpers/Locksmith.app/Contents/MacOS/locksmith-agent-audit";
        let app = |p: &str| app_around(Path::new(p)).map(Path::to_owned);
        assert_eq!(
            app(&format!("/Applications/Locksmith.app/{within}")),
            Some("/Applications/Locksmith.app".into())
        );
        assert_eq!(
            app(&format!("/Volumes/Locksmith/Locksmith.app/{within}")),
            None
        );
        assert_eq!(app("/usr/local/bin/locksmith-agent-audit"), None);
        assert_eq!(
            app("/tmp/Locksmith.app/Contents/MacOS/locksmith-agent-audit"),
            None,
            "its own small app, by itself"
        );
    }

    #[test]
    fn an_agent_that_takes_the_app_away_is_known() {
        let app = Path::new("/Applications/Locksmith.app");
        let rename = |from: &str| Act::Rename {
            from: from.into(),
            path: "/tmp/x".into(),
        };
        assert!(takes(&rename("/Applications/Locksmith.app"), app));
        assert!(takes(&rename("/Applications"), app));
        assert!(!takes(
            &rename("/Applications/Locksmith.app/Contents/x"),
            app
        ));
        assert!(!takes(&rename("/Applications/Other.app"), app));
        let rmdir = |path: &str| Act::Rmdir { path: path.into() };
        assert!(takes(&rmdir("/Applications/Locksmith.app"), app));
    }

    #[test]
    fn an_app_in_the_trash_is_gone_and_one_that_moved_is_not() {
        let d = tempfile::tempdir().unwrap();
        let at = |name: &str| d.path().join(name);
        for p in ["there", "moved", ".Trash/app"] {
            std::fs::create_dir_all(at(p)).unwrap();
        }
        assert_eq!(
            still(&at("there"), Some(at("moved"))),
            Some(at("there")),
            "a new version"
        );
        assert_eq!(still(&at("was"), Some(at("moved"))), Some(at("moved")));
        assert_eq!(still(&at("was"), Some(at(".Trash/app"))), None);
        assert_eq!(still(&at("was"), Some(at("deleted"))), None);
        assert_eq!(still(&at("was"), None), None);
    }

    #[test]
    fn the_recorder_leaves_only_when_it_is_known_that_no_agent_took_the_app_away() {
        let d = tempfile::tempdir().unwrap();
        let known = Known(d.path().join("known"));
        assert_eq!(known.then(), None, "no app brought it");
        let app = d.path().join("Locksmith.app");
        std::fs::create_dir(&app).unwrap();
        known.set(Some(&app)).unwrap();
        assert_eq!(known.then(), Some(Then::Watch(app.clone())));

        std::fs::remove_dir(&app).unwrap();
        assert_eq!(
            known.then(),
            Some(Then::Stay),
            "gone while nothing recorded"
        );

        known.mark(Known::MISSED);
        let Some(Then::Leave(wait)) = known.then() else {
            panic!("it stays");
        };
        assert!(wait > WAIT / 2 && wait <= WAIT);
        // A recorder that starts again does not wait from the beginning.
        let since = std::time::SystemTime::now() - 2 * WAIT;
        let missed = std::fs::File::options()
            .write(true)
            .open(known.0.join(Known::MISSED));
        missed.unwrap().set_modified(since).unwrap();
        known.mark(Known::MISSED);
        assert_eq!(known.then(), Some(Then::Leave(Duration::ZERO)));

        known.mark(Known::BY_AGENT);
        assert_eq!(known.then(), Some(Then::Stay));

        std::fs::create_dir(&app).unwrap();
        assert_eq!(known.then(), Some(Then::Watch(app.clone())));
        std::fs::remove_dir(&app).unwrap();
        assert_eq!(
            known.then(),
            Some(Then::Stay),
            "the next time is judged anew"
        );
        known.set(None).unwrap();
        known.set(None).unwrap();
        assert_eq!(known.then(), None);
    }
}
