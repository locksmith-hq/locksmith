//! macOS: the recorder leaves with the app it came with. An app that is dragged to the Trash runs nothing, so the recorder
//! is told by the system when that happens, waits a moment, as a new version takes the place of the old one, and then takes
//! itself off this computer. The recordings stay, as after `uninstall`.
//!
//! The app can be removed without a password, by agents too. So it does not leave when an agent of the recording took the
//! app away: that is recorded like the rest, and only an administrator turns the recorder off then.
//!
//! On Linux the package does this as it is removed. A recorder that no app brought never leaves by itself.
use agent_audit_core::Act;
use std::path::{Path, PathBuf};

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

#[cfg(target_os = "macos")]
pub use mac::{agent_did, came_with, start};

#[cfg(target_os = "macos")]
mod mac {
    use super::*;
    use std::fs::File;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};
    use std::sync::{Mutex, PoisonError};
    use std::time::Duration;

    /// Where the app is. In a folder only an administrator can write in.
    const FILE: &str = "/Library/Application Support/Locksmith/app";
    /// Where the app keeps its programs, in each person's home. `smith` takes out what the app set up there.
    const SMITH: &str = "Library/Application Support/dev.locksmith.desktop/bin/smith";
    const WAIT: Duration = Duration::from_secs(120);

    /// The app, and whether an agent took it away.
    static APP: Mutex<Option<(PathBuf, bool)>> = Mutex::new(None);

    /// Remembers the app this recorder is installed from, or that there is none.
    pub fn came_with(program: &Path) {
        // By its real name, as the system tells what agents do.
        let program = program.canonicalize().unwrap_or_else(|_| program.into());
        let done = match app_around(&program).and_then(Path::to_str) {
            Some(app) => Path::new(FILE)
                .parent()
                .map_or(Ok(()), std::fs::create_dir_all)
                .and_then(|()| std::fs::write(FILE, app)),
            None => match std::fs::remove_file(FILE) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            },
        };
        if let Err(e) = done {
            eprintln!("The recorder will not leave with the app: {e}");
        }
    }

    /// Everything the agents do comes by here.
    pub fn agent_did(act: &Act) {
        if !matches!(act, Act::Rename { .. } | Act::Rmdir { .. }) {
            return;
        }
        if let Some((app, by_agent)) = &mut *APP.lock().unwrap_or_else(PoisonError::into_inner)
            && takes(act, app)
        {
            *by_agent = true;
        }
    }

    fn set(app: Option<&Path>) {
        *APP.lock().unwrap_or_else(PoisonError::into_inner) = app.map(|a| (a.into(), false));
    }

    pub fn start() {
        let Ok(app) = std::fs::read_to_string(FILE).map(PathBuf::from) else {
            return;
        };
        set(Some(&app));
        std::thread::spawn(move || {
            if follow(app) {
                go();
            }
        });
    }

    /// Returns when the app is gone: true when the recorder leaves too.
    fn follow(mut app: PathBuf) -> bool {
        loop {
            let open = File::options()
                .read(true)
                .custom_flags(libc::O_EVTONLY)
                .open(&app);
            let now = match &open {
                Ok(f) => {
                    if let Err(e) = moved(f) {
                        eprintln!("The recorder will not leave with the app: {e}");
                        return false;
                    }
                    true
                }
                Err(_) => false,
            };
            std::thread::sleep(WAIT);
            let now = open.as_ref().ok().filter(|_| now).and_then(path_of);
            if let Some(there) = still(&app, now) {
                if there != app {
                    let _ = std::fs::write(FILE, there.as_os_str().as_encoded_bytes());
                    app = there;
                }
                set(Some(&app));
                continue;
            }
            let by_agent = APP
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .as_ref()
                .is_some_and(|a| a.1);
            if by_agent {
                eprintln!("An agent removed the Locksmith app. This recorder stays.");
                let _ = std::fs::remove_file(FILE);
                set(None);
            }
            return !by_agent;
        }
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
        let _ = std::fs::remove_file(FILE);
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
}
