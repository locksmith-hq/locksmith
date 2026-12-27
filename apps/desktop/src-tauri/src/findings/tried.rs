//! The files agents tried to use and the hooks refused (`ls_hooks::refused`), as findings. A line of that log is only a hint:
//! any program of the user can write one, so a file is looked at here, and only one whose name says it holds secrets.

use super::scan::{self, File};
use ls_hooks::refused::Refused;
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The rule of a file in which no key is known, for `.locksmithignore`.
pub const FILE_RULE: &str = "secret-file";

/// The last time an agent tried to use a file, and how often it was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tried {
    pub path: PathBuf,
    /// In a folder the app does not look in, so nothing is known of it.
    pub unread: bool,
    /// As the log names it: more than one when there are links to it.
    pub names: Vec<String>,
    /// The agent's name, as its users know it.
    pub agent: &'static str,
    pub at: SystemTime,
    pub times: usize,
}

/// What the window shows of it.
#[derive(Serialize, Debug, PartialEq, Eq)]
pub struct Try {
    agent: &'static str,
    /// Milliseconds since 1970.
    at: u64,
    times: usize,
}

impl Tried {
    pub fn shown(&self) -> Try {
        Try {
            agent: self.agent,
            at: super::millis(self.at).unwrap_or(0),
            times: self.times,
        }
    }
}

/// The file a line of the log names, if it is one to believe, and whether it is in a folder the app does not look in.
fn file_of(
    line: &str,
    home: &Path,
    left_out: &[&str],
    followed: &[PathBuf],
) -> Option<(PathBuf, bool)> {
    let path = Path::new(line);
    let is_followed = |p: &Path| followed.iter().any(|f| f == p);
    // Looking at a file there would make the system ask the user, so only its name is judged.
    if is_left_out(path, home, left_out) && !is_followed(path) {
        return ls_secret_files::find(line).map(|_| (path.to_owned(), true));
    }
    let path = path
        .is_absolute()
        .then(|| path.canonicalize().ok())
        .flatten()?;
    // A link may lead there.
    if is_left_out(&path, home, left_out) {
        let secret = ls_secret_files::find(&path.to_string_lossy()).is_some();
        // The user may have taken the app's access back.
        let unread = !is_followed(&path) || std::fs::File::open(&path).is_err();
        return secret.then_some((path, unread));
    }
    let name = path.file_name()?.to_str()?;
    (path.is_file() && scan::is_kept_here(&path, name)).then_some((path, false))
}

fn is_left_out(path: &Path, home: &Path, left_out: &[&str]) -> bool {
    path.strip_prefix(home)
        .ok()
        .and_then(|p| p.components().next())
        .is_some_and(|first| left_out.iter().any(|l| first.as_os_str() == *l))
}

/// One entry for each file that was tried.
pub fn all(lines: &[Refused], home: &Path, left_out: &[&str], followed: &[PathBuf]) -> Vec<Tried> {
    let mut out: Vec<Tried> = Vec::new();
    for line in lines {
        let Some((path, unread)) = file_of(&line.path, home, left_out, followed) else {
            continue;
        };
        let agent = ls_agents::ALL.iter().find(|a| a.id() == line.agent);
        let agent = agent.map_or("An agent", |a| a.name());
        let at = UNIX_EPOCH + Duration::from_nanos(line.t);
        match out.iter_mut().find(|t| t.path == path) {
            Some(t) => {
                t.times += 1;
                if !t.names.contains(&line.path) {
                    t.names.push(line.path.clone());
                }
                if at >= t.at {
                    (t.at, t.agent) = (at, agent);
                }
            }
            None => out.push(Tried {
                path,
                unread,
                names: vec![line.path.clone()],
                agent,
                at,
                times: 1,
            }),
        }
    }
    out
}

/// The file with its repository, else the home folder.
pub fn file(path: &Path, home: &Path) -> File {
    let repository = path.ancestors().skip(1).find(|f| f.join(".git").exists());
    File {
        path: path.to_owned(),
        root: repository.unwrap_or(home).into(),
    }
}
