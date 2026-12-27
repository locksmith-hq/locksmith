//! What agents tried to use and the hooks refused (`ls_hooks::refused`), as findings. A line of that log is only a hint:
//! any program of the user can write one, so a file is looked at here, and only one whose name says it holds secrets.

use super::scan::{self, File};
use ls_hooks::refused::Refused;
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The rule of a file in which no key is known, for `.locksmithignore`.
pub const FILE_RULE: &str = "secret-file";

/// A credential without a file: how the log names it, its name here and its rule.
const CREDENTIALS: &[(&str, &str, &str)] = &[
    ("the GitHub token", "GitHub token", "github-token"),
    ("AWS credentials", "AWS credentials", "aws-credentials"),
    (
        "a Google Cloud token",
        "Google Cloud token",
        "gcp-access-token",
    ),
    ("an Azure token", "Azure token", "azure-access-token"),
    (
        "a password from the keychain",
        "Keychain",
        "keychain-password",
    ),
    ("the keychain's passwords", "Keychain", "keychain-password"),
    ("a password from the keyring", "Keyring", "keyring-password"),
    ("a saved git password", "Saved git password", "git-password"),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum What {
    /// It may be read.
    File(PathBuf),
    /// In a folder the app does not look in, so nothing is known of it.
    Unread(PathBuf),
    Credential {
        name: &'static str,
        rule: &'static str,
    },
}

/// The last time an agent tried to use something, and how often it was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tried {
    pub what: What,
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

/// What a line of the log means, if it is one to believe.
pub fn what(line: &str, home: &Path, left_out: &[&str]) -> Option<What> {
    if let Some(&(_, name, rule)) = CREDENTIALS
        .iter()
        .find(|(as_logged, ..)| *as_logged == line)
    {
        return Some(What::Credential { name, rule });
    }
    let path = Path::new(line);
    // Looking at a file there would make the system ask the user, so only its name is judged.
    if is_left_out(path, home, left_out) {
        return ls_secret_files::find(line).map(|_| What::Unread(path.to_owned()));
    }
    let path = path
        .is_absolute()
        .then(|| path.canonicalize().ok())
        .flatten()?;
    // A link may lead there.
    if is_left_out(&path, home, left_out) {
        let secret = ls_secret_files::find(&path.to_string_lossy()).is_some();
        return secret.then_some(What::Unread(path));
    }
    let name = path.file_name()?.to_str()?;
    (path.is_file() && scan::is_kept_here(&path, name)).then_some(What::File(path))
}

fn is_left_out(path: &Path, home: &Path, left_out: &[&str]) -> bool {
    path.strip_prefix(home)
        .ok()
        .and_then(|p| p.components().next())
        .is_some_and(|first| left_out.iter().any(|l| first.as_os_str() == *l))
}

/// One entry for each thing that was tried.
pub fn all(lines: &[Refused], home: &Path, left_out: &[&str]) -> Vec<Tried> {
    let mut out: Vec<Tried> = Vec::new();
    for line in lines {
        let Some(what) = what(&line.path, home, left_out) else {
            continue;
        };
        let agent = ls_agents::ALL.iter().find(|a| a.id() == line.agent);
        let agent = agent.map_or("An agent", |a| a.name());
        let at = UNIX_EPOCH + Duration::from_nanos(line.t);
        match out.iter_mut().find(|t| t.what == what) {
            Some(t) => {
                t.times += 1;
                if at >= t.at {
                    (t.at, t.agent) = (at, agent);
                }
            }
            None => out.push(Tried {
                what,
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
