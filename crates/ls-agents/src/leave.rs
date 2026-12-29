//! What the app leaves behind when it is removed: the hooks and MCP servers in the agents' settings, the programs those
//! call, and the login item. An app that is dragged to the Trash is asked nothing, so the hook looks whether its app is
//! still there ([`gone`]) and takes all of it out when it is not ([`leave`]).
//!
//! The app says where it is in a file beside the programs it keeps ([`stays`]). Programs without that file, such as the
//! ones `install.sh` puts somewhere, have no app and never leave by themselves.

use crate::ALL;
use crate::computer::{self, Home, files, sandbox};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, Signal, System, UpdateKind};

/// Where the app is, beside the kept programs.
const APP: &str = "app";
/// Made when the app was first missed.
const MISSED: &str = "app-missed";
/// A new version takes the place of the old one: the app is away for a moment then.
const WAIT: Duration = Duration::from_secs(120);
const PROGRAMS: [&str; 2] = ["smith", "locksmith-mcp"];

/// Said by the app each time it starts: `bin` is its folder of kept programs, `exe` the program it runs from.
pub fn stays(bin: &Path, exe: &Path) -> std::io::Result<()> {
    let _ = std::fs::remove_file(bin.join(MISSED));
    let file = bin.join(APP);
    match place_of(exe) {
        Some(app) => std::fs::write(file, app),
        None => std::fs::remove_file(file),
    }
}

/// What is there as long as the app is: `Locksmith.app`, or its program. None at a place that goes away by itself, such as
/// a disk image or the read-only folder that macOS runs a downloaded app from.
fn place_of(exe: &Path) -> Option<&str> {
    let app = exe
        .ancestors()
        .find(|p| p.extension().is_some_and(|e| e == "app"))
        .unwrap_or(exe)
        .to_str()?;
    let passing = app.starts_with("/Volumes/")
        || ["/AppTranslocation/", "/.mount_"]
            .iter()
            .any(|p| app.contains(p));
    (!passing).then_some(app)
}

fn app(bin: &Path) -> Option<PathBuf> {
    let text = std::fs::read_to_string(bin.join(APP)).ok()?;
    Some(PathBuf::from(text)).filter(|p| p.is_absolute())
}

/// Whether the app that keeps its programs in `bin` was removed, and not only replaced a moment ago.
pub fn gone(bin: &Path) -> bool {
    gone_for(bin, WAIT)
}

fn gone_for(bin: &Path, wait: Duration) -> bool {
    let missed = bin.join(MISSED);
    // Only a clear "not there" counts: a folder that cannot be looked into says nothing.
    if !app(bin).is_some_and(|a| matches!(a.try_exists(), Ok(false))) {
        if missed.exists() {
            let _ = std::fs::remove_file(missed);
        }
        return false;
    }
    match std::fs::metadata(&missed).and_then(|m| m.modified()) {
        Ok(since) => SystemTime::now()
            .duration_since(since)
            .is_ok_and(|d| d >= wait),
        Err(_) => std::fs::write(missed, "").is_ok() && wait.is_zero(),
    }
}

/// Takes everything of the app out of this user's account and ends its programs. The user's own settings, the choices made
/// in the app and what others wrote stay. Does nothing in a folder that no app keeps its programs in.
pub fn leave(home: &Home, bin: &Path) {
    let Some(app) = app(bin) else {
        return;
    };
    end(bin, &app);
    for agent in ALL {
        computer::remove(home, agent);
    }
    if let Some(data) = bin.parent() {
        for agent in sandbox::agents() {
            sandbox::set(home, agent, None, &data.join("sandbox"));
        }
    }
    for file in [
        home.dir().join("Library/LaunchAgents/Locksmith.plist"),
        home.config().join("autostart/Locksmith.desktop"),
    ] {
        // Another program's file can have the name.
        let ours = |t: String| app.to_str().is_some_and(|a| t.contains(a));
        if files::read(&file).ok().flatten().is_some_and(ours) {
            let _ = files::delete(&file);
        }
    }
    for name in PROGRAMS.into_iter().chain([APP, MISSED]) {
        let _ = std::fs::remove_file(bin.join(name));
    }
    let _ = std::fs::remove_dir(bin);
}

/// Ends the app and the programs it kept, but not this one.
fn end(bin: &Path, app: &Path) {
    let Ok(mut system) = System::new() else {
        return;
    };
    let kind = ProcessRefreshKind::nothing()
        .with_exe(UpdateKind::Always)
        .with_user(UpdateKind::Always)
        .without_tasks();
    system.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);
    let me = sysinfo::Pid::from_u32(std::process::id());
    let user = system.process(me).and_then(|p| p.user_id());
    for (pid, p) in system.processes() {
        let ours = p
            .exe()
            .is_some_and(|e| e.starts_with(app) || PROGRAMS.iter().any(|n| e == bin.join(n)));
        if ours && *pid != me && p.user_id() == user {
            p.kill_with(Signal::Term);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Agent;
    use crate::computer::{Programs, has_hook, set_up};

    struct Folder(PathBuf);
    impl Folder {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("ls-leave-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("data/bin")).unwrap();
            std::fs::create_dir_all(dir.join("Locksmith.app/Contents/MacOS")).unwrap();
            for name in PROGRAMS {
                std::fs::write(dir.join("data/bin").join(name), "").unwrap();
            }
            Self(dir)
        }
        fn bin(&self) -> PathBuf {
            self.0.join("data/bin")
        }
        fn app(&self) -> PathBuf {
            self.0.join("Locksmith.app")
        }
        fn starts(&self) {
            stays(
                &self.bin(),
                &self.app().join("Contents/MacOS/locksmith-desktop"),
            )
            .unwrap();
        }
    }
    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn an_app_is_gone_only_after_it_was_away_for_a_while() {
        let f = Folder::new("gone");
        assert!(
            !gone_for(&f.bin(), Duration::ZERO),
            "programs without an app"
        );
        f.starts();
        assert!(!gone_for(&f.bin(), Duration::ZERO));
        std::fs::remove_dir_all(f.app()).unwrap();
        assert!(!gone(&f.bin()));
        assert!(!gone(&f.bin()), "a new version may be on its way");
        assert!(gone_for(&f.bin(), Duration::ZERO));
        std::fs::create_dir(f.app()).unwrap();
        assert!(!gone_for(&f.bin(), Duration::ZERO));
        assert!(
            !f.bin().join(MISSED).exists(),
            "the next time counts from its own start"
        );
    }

    #[test]
    fn a_place_that_goes_away_by_itself_is_not_waited_for() {
        for exe in [
            "/Volumes/Locksmith/Locksmith.app/Contents/MacOS/locksmith-desktop",
            "/private/var/folders/x/AppTranslocation/1/d/Locksmith.app/Contents/MacOS/locksmith-desktop",
            "/tmp/.mount_Lock/usr/bin/locksmith-desktop",
        ] {
            assert_eq!(place_of(Path::new(exe)), None, "{exe}");
        }
        assert_eq!(
            place_of(Path::new("/usr/bin/locksmith-desktop")),
            Some("/usr/bin/locksmith-desktop")
        );
    }

    #[test]
    fn it_takes_out_what_is_ours_and_nothing_else() {
        let f = Folder::new("leave");
        f.starts();
        let (home, bin) = (Home::at(&f.0), f.bin());
        let settings = f.0.join(".claude/settings.json");
        std::fs::create_dir_all(settings.parent().unwrap()).unwrap();
        std::fs::write(&settings, r#"{"model": "mine"}"#).unwrap();
        let programs = Programs::new(&bin.join("smith"), &bin.join("locksmith-mcp")).unwrap();
        for a in ALL {
            set_up(&home, a, &programs);
        }
        assert!(has_hook(&home, Agent::ClaudeCode));
        let login = f.0.join("Library/LaunchAgents/Locksmith.plist");
        let other = f.0.join(".config/autostart/Locksmith.desktop");
        for (file, text) in [
            (&login, f.app().display().to_string()),
            (&other, "Exec=/else".into()),
        ] {
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, text).unwrap();
        }

        leave(&home, &bin);

        assert!(ALL.into_iter().all(|a| !has_hook(&home, a)));
        assert!(
            std::fs::read_to_string(&settings)
                .unwrap()
                .contains(r#""model": "mine""#)
        );
        assert!(!login.exists(), "the login item");
        assert!(other.exists(), "of another program");
        assert!(!bin.exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_kept_program_that_still_runs_is_ended() {
        let f = Folder::new("ends");
        let mcp = f.bin().join("locksmith-mcp");
        std::fs::copy("/bin/sleep", &mcp).unwrap();
        leave(&Home::at(&f.0), &f.bin());
        assert!(mcp.exists(), "programs without an app stay");
        f.starts();
        let mut runs = std::process::Command::new(&mcp).arg("60").spawn().unwrap();
        leave(&Home::at(&f.0), &f.bin());
        assert!(!runs.wait().unwrap().success());
    }
}
