//! Who the recorder works for, and which recordings are kept.

use super::*;

/// Who asked for administrator rights through `sudo`.
#[cfg(unix)]
pub struct Person {
    pub home: PathBuf,
    pub uid: u32,
    pub gid: u32,
}

#[cfg(unix)]
pub fn asked_by() -> Option<Person> {
    // SAFETY: takes nothing and only returns a number.
    if unsafe { libc::geteuid() } != 0 {
        return None;
    }
    let number = |name: &str| std::env::var(name).ok()?.parse().ok();
    let (uid, gid) = (number("SUDO_UID")?, number("SUDO_GID")?);
    if cfg!(target_os = "macos") {
        // Accounts are not in a file there; `sudo` keeps the name.
        let home = Path::new("/Users").join(std::env::var("SUDO_USER").ok()?);
        return Some(Person { home, uid, gid });
    }
    let users = std::fs::read_to_string("/etc/passwd").ok()?;
    let home = users
        .lines()
        .map(|l| l.split(':').collect::<Vec<_>>())
        .find(|f| f.len() > 5 && f[2].parse() == Ok(uid))?[5]
        .into();
    Some(Person { home, uid, gid })
}

/// Gives the administrator rights of `sudo` back, for good. What is written in a person's own folders is written as
/// that person: an agent can put a link there, which would lead an administrator to any other file.
pub fn become_who_asked() -> Result<(), Fail> {
    #[cfg(unix)]
    if let Some(p) = asked_by().filter(|p| p.uid != 0) {
        // SAFETY: the list is one number that lives until the call is over; the others take numbers only.
        let bad = unsafe {
            libc::setgroups(1, &raw const p.gid) != 0
                || libc::setgid(p.gid) != 0
                || libc::setuid(p.uid) != 0
        };
        if bad {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: only one thread runs this early, and nothing else reads the environment now.
        unsafe { std::env::set_var("HOME", &p.home) };
    }
    Ok(())
}

pub fn is_admin() -> bool {
    #[cfg(unix)]
    // SAFETY: takes nothing and only returns a number.
    return unsafe { libc::geteuid() } == 0;
    #[cfg(windows)]
    platform::is_admin()
}

/// What is kept, and for how long.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Keep {
    /// Also what files and connections held, without secrets.
    pub contents: bool,
    pub days: u64,
    pub megabytes: u64,
}

impl Default for Keep {
    fn default() -> Self {
        Self {
            contents: true,
            days: 30,
            megabytes: 2048,
        }
    }
}

impl Keep {
    /// The same choice for a recorder this one starts.
    pub fn options(self) -> Vec<String> {
        let mut o = vec![
            "--days".into(),
            self.days.to_string(),
            "--megabytes".into(),
            self.megabytes.to_string(),
        ];
        if !self.contents {
            o.push("--names-only".into());
        }
        o
    }
}
