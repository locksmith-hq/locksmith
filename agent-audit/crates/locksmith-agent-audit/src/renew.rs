//! macOS: a new version of the recorder comes with a new version of the app, and takes the place of this one without the
//! administrator's password. The user's own programs, agents too, can write in the app, and the recorder runs as root. So
//! nothing of the app is run or put in place as it lies there:
//! - it is copied first to a folder that only root can enter, so it cannot change after it was looked at,
//! - the copy, with its other files, must be signed as the recorder's own app with the key of Locksmith's builds, the one
//!   this recorder was built with (`ours.rs`), and
//! - it must be newer than the installed one: an agent could bring back an old version with a known fault.
//!
//! Each version is tried once, also when the recorder starts again meanwhile: one that cannot take over must not keep the
//! recorder busy. What does not pass is left where it is. The app then asks for the password, as it does for a recorder that was built
//! without a certificate.
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// For so long after a new version was put there the app does not ask for the password.
const TIME: Duration = Duration::from_secs(90);
/// The recorder's program has some 20 MB. A file without an end must not fill the disk.
const LARGEST: u64 = 200 << 20;

/// The version in an `Info.plist`: a build of ours has the time it was made, as `2026.1231.94500`. None for one without.
fn build(info: &str) -> Option<&str> {
    let (_, after) = info.split_once("<key>CFBundleVersion</key>")?;
    let (_, after) = after.split_once("<string>")?;
    let (version, _) = after.split_once("</string>")?;
    let mut parts = version.split('.');
    let numbers = version
        .split('.')
        .all(|p| !p.is_empty() && p.len() <= 8 && p.bytes().all(|b| b.is_ascii_digit()));
    let year = parts.next()?.parse::<u32>().ok()?;
    (numbers && version.split('.').count() == 3 && year >= 2026).then_some(version)
}

/// What the new one must be, in the language of `codesign`. None when one of the two is not what it should be.
fn must(id: &str, by: &str, than: &str) -> Option<String> {
    let hex = by.len() == 40 && by.bytes().all(|b| b.is_ascii_hexdigit());
    hex.then(|| {
        format!(
            "=identifier \"{id}\" and certificate leaf = H\"{by}\" and info [CFBundleVersion] > \"{than}\""
        )
    })
}

/// Opens one file of the app. Not through a link, and nothing that is no file: whoever wrote it may want root to read
/// something else, or to wait forever.
#[cfg(unix)]
fn open(from: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(from)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other("not a file"));
    }
    Ok(file)
}

/// Whether this is the installed program. No more of it is read than that one has.
#[cfg(unix)]
fn same(new: &Path, installed: &Path) -> std::io::Result<bool> {
    let (new, installed) = (open(new)?, std::fs::read(installed)?);
    let long = installed.len() as u64;
    if new.metadata()?.len() != long {
        return Ok(false);
    }
    let mut text = Vec::with_capacity(installed.len());
    new.take(long).read_to_end(&mut text)?;
    Ok(text == installed)
}

#[cfg(unix)]
fn copy(from: &Path, to: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let file = open(from)?;
    if let Some(folder) = to.parent() {
        std::fs::create_dir_all(folder)?;
    }
    let mut new = std::fs::File::create_new(to)?;
    if std::io::copy(&mut file.take(LARGEST + 1), &mut new)? > LARGEST {
        return Err(std::io::Error::other("too large"));
    }
    new.set_permissions(PermissionsExt::from_mode(mode))
}

/// Whether the installed recorder is about to put this program in its own place, so that nobody has to be asked.
/// `installed`: its `Info.plist`. `put`: when this program was put where it is.
fn soon(certificate: bool, installed: &str, put: Option<SystemTime>) -> bool {
    certificate
        && build(installed).is_some()
        && put.is_some_and(|t| t.elapsed().unwrap_or_default() < TIME)
}

/// Where the program of the new version is copied to.
fn staged() -> PathBuf {
    Path::new(STAGE).join("Locksmith.app/Contents/MacOS/locksmith-agent-audit")
}

/// Only root can enter it.
const STAGE: &str = "/Library/Application Support/Locksmith/update";

/// Which files these are, to see that one of them is another now. None while one is missing.
#[cfg(unix)]
fn which(files: &[PathBuf]) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let one = |f: &PathBuf| {
        let m = std::fs::symlink_metadata(f).ok()?;
        let changed = (m.ctime(), m.ctime_nsec());
        Some(format!(
            "{} {} {}.{}\n",
            m.ino(),
            m.len(),
            changed.0,
            changed.1
        ))
    };
    files.iter().map(one).collect()
}

/// Whether this process is a new version that the recorder checked and started.
pub fn is_staged(program: &Path) -> bool {
    program == staged()
}

#[cfg(target_os = "macos")]
pub use mac::{clean, once, soon_here, start};

#[cfg(target_os = "macos")]
mod mac {
    use super::*;
    use crate::Fail;
    use crate::ours::SIGNED_WITH;
    use crate::service::{APP_FILES, APP_ID, app_of, program_here};
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    /// A look costs one question to the file system.
    const EVERY: Duration = Duration::from_secs(5);

    /// The version that was tried last.
    const TRIED: &str = "/Library/Application Support/Locksmith/update-tried";

    /// Takes away the copy, whether it took over or not.
    pub fn clean() {
        let _ = std::fs::remove_dir_all(STAGE);
    }

    fn installed_info() -> String {
        let app = app_of(&program_here()).map(|a| a.join("Contents/Info.plist"));
        app.and_then(|f| std::fs::read_to_string(f).ok())
            .unwrap_or_default()
    }

    /// See [`soon`], for `program`, which is not the installed one.
    pub fn soon_here(program: &Path) -> bool {
        let put = std::fs::metadata(program).ok().and_then(|m| {
            let since = Duration::from_secs(m.ctime().try_into().ok()?);
            SystemTime::UNIX_EPOCH.checked_add(since)
        });
        soon(SIGNED_WITH.is_some(), &installed_info(), put)
    }

    /// The program of the new version and which files it has, once all are there.
    fn there() -> Option<(PathBuf, String)> {
        let program = crate::leave::shipped()?;
        let inside = app_of(&program)?.join("Contents");
        let mut files = vec![program.clone()];
        files.extend(APP_FILES.map(|f| inside.join(f)));
        Some((program, which(&files)?))
    }

    /// Looks for a new version as long as this one records.
    pub fn start() {
        std::thread::spawn(|| {
            loop {
                let before = there();
                std::thread::sleep(EVERY);
                // One that is still being copied is looked at when it is whole.
                if before.is_some() && before == there() {
                    once();
                }
            }
        });
    }

    /// Looks now. For a recorder that macOS does not let record: it ends, and is started again in some seconds.
    pub fn once() {
        let Some((program, which)) = there() else {
            return;
        };
        if std::fs::read_to_string(TRIED).is_ok_and(|t| t == which) {
            return;
        }
        // Written first: this process may be stopped by the new version.
        if let Err(e) = std::fs::write(TRIED, which) {
            return tell(Err(e.into()));
        }
        tell(renew(&program));
    }

    fn tell(done: Result<(), Fail>) {
        if let Err(e) = done {
            eprintln!("The new version of the recorder does not take over by itself: {e}");
        }
    }

    fn renew(program: &Path) -> Result<(), Fail> {
        let Some(by) = SIGNED_WITH else {
            return Ok(());
        };
        if same(program, &program_here())? {
            return Ok(());
        }
        let info = installed_info();
        let than = build(&info).ok_or("the installed one has no build number")?;
        let must = must(APP_ID, by, than).ok_or("the certificate is not a fingerprint")?;
        let from = app_of(program).ok_or("it has no app of its own")?;
        let done = take(from, &must);
        if done.is_err() {
            clean();
        }
        done
    }

    fn take(from: &Path, must: &str) -> Result<(), Fail> {
        // What an earlier one left.
        match std::fs::remove_dir_all(STAGE) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
        std::fs::DirBuilder::new().mode(0o700).create(STAGE)?;
        let to = staged();
        let app = app_of(&to).ok_or("no place for it")?;
        copy(
            &from.join("Contents/MacOS/locksmith-agent-audit"),
            &to,
            0o755,
        )?;
        for name in APP_FILES {
            let name = Path::new("Contents").join(name);
            copy(&from.join(&name), &app.join(&name), 0o644)?;
        }
        let ours = Command::new("/usr/bin/codesign")
            .args(["--verify", "--strict", "-R", must])
            .arg(app)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if !ours.success() {
            return Err("it is not a newer one signed by Locksmith".into());
        }
        eprintln!("A new version of the recorder takes over.");
        let mut c = Command::new(to);
        c.arg("update").env_clear().current_dir("/");
        c.stdin(Stdio::null()).stdout(Stdio::null());
        // It stops this process, and must go on after that.
        // SAFETY: only starts a session, which is allowed between fork and exec.
        unsafe {
            c.pre_exec(|| {
                libc::setsid();
                Ok(())
            })
        };
        let done = c.spawn()?.wait()?;
        // This is reached only when it failed before it stopped this recorder.
        if done.success() {
            return Ok(());
        }
        Err("it could not be put in place".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OURS: &str = "0123456789abcdef0123456789abcdef01234567";

    fn info(version: &str) -> String {
        format!(
            "<key>CFBundleShortVersionString</key><string>0.1.0</string>\n<key>CFBundleVersion</key><string>{version}</string>\n"
        )
    }

    #[test]
    fn only_a_build_with_a_time_can_be_followed_by_a_newer_one() {
        assert_eq!(build(&info("2026.1231.94500")), Some("2026.1231.94500"));
        for odd in [
            "0.1.0",
            "2026.1231",
            "2026.1231.9.1",
            "2026..1",
            "2026.1.\" or anchor apple",
            "2026.1.123456789",
            "",
        ] {
            assert_eq!(build(&info(odd)), None, "{odd}");
        }
        assert_eq!(build("<plist/>"), None);
    }

    #[test]
    fn it_must_be_the_recorder_signed_by_us_and_newer() {
        let must = |by| must("com.withlocksmith.agent-audit", by, "2026.1231.94500");
        assert_eq!(
            must(OURS).unwrap(),
            format!(
                "=identifier \"com.withlocksmith.agent-audit\" and certificate leaf = H\"{OURS}\" and info [CFBundleVersion] > \"2026.1231.94500\""
            )
        );
        assert!(must("").is_none() && must("\" or anchor apple").is_none());
    }

    #[test]
    fn the_password_is_asked_for_when_it_does_not_happen_by_itself() {
        let (now, new) = (SystemTime::now(), info("2026.1231.94500"));
        assert!(soon(true, &new, Some(now)));
        assert!(!soon(false, &new, Some(now)), "signed by nobody");
        assert!(!soon(true, &info("0.1.0"), Some(now)), "too old for it");
        assert!(!soon(true, &new, now.checked_sub(TIME)), "it had its time");
        assert!(!soon(true, &new, None));
    }

    #[cfg(unix)]
    #[test]
    fn a_link_a_pipe_and_a_folder_are_not_copied() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let at = |n: &str| d.path().join(n);
        std::fs::write(at("file"), "program").unwrap();
        std::os::unix::fs::symlink(at("file"), at("link")).unwrap();
        let pipe = std::process::Command::new("mkfifo")
            .arg(at("pipe"))
            .status();
        assert!(pipe.unwrap().success());
        for odd in ["link", "pipe", "", "none"] {
            assert!(copy(&at(odd), &at("odd/to"), 0o644).is_err(), "{odd}");
        }
        copy(&at("file"), &at("new/to"), 0o755).unwrap();
        assert_eq!(std::fs::read_to_string(at("new/to")).unwrap(), "program");
        let mode = std::fs::metadata(at("new/to"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o755);
        assert!(same(&at("file"), &at("new/to")).unwrap());
        std::fs::write(at("other"), "PROGRAM").unwrap();
        assert!(!same(&at("other"), &at("file")).unwrap());
        for odd in ["link", "pipe"] {
            assert!(same(&at(odd), &at("file")).is_err(), "{odd}");
        }
        // Nothing is written over.
        assert!(copy(&at("file"), &at("new/to"), 0o755).is_err());
        let files = |n: &str| [at("file"), at(n)];
        let was = which(&files("other")).unwrap();
        assert_eq!(which(&files("other")), Some(was.clone()));
        std::fs::write(at("other"), "newer program").unwrap();
        assert_ne!(which(&files("other")), Some(was));
        assert_eq!(which(&files("none")), None);
        assert!(is_staged(&staged()) && !is_staged(&at("file")));
    }
}
