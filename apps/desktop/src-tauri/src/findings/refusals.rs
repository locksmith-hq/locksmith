//! The files the hooks refused to agents (`ls_hooks::refused`). That an agent was refused one is no finding: it only says
//! where to look. A line of that log is a hint, since any program of the user can write one, so a file is looked at here,
//! and only one whose name says it holds secrets.

use super::scan::{self, File};
use ls_hooks::refused::Refused;
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The last time an agent was refused a file, and how often it was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub path: PathBuf,
    /// The agent's name, as its users know it.
    pub agent: &'static str,
    pub at: SystemTime,
    pub times: usize,
}

/// What the window shows of it.
#[derive(Serialize, Debug, PartialEq, Eq)]
pub struct LastBlock {
    agent: &'static str,
    /// Milliseconds since 1970.
    at: u64,
    times: usize,
}

impl Refusal {
    pub fn shown(&self) -> LastBlock {
        LastBlock {
            agent: self.agent,
            at: super::millis(self.at).unwrap_or(0),
            times: self.times,
        }
    }
}

/// One time the hooks kept something from an agent, as the log has it: nobody looked whether its file is there.
#[derive(Serialize, Debug, PartialEq, Eq)]
pub struct Kept {
    agent: &'static str,
    /// A path, or a credential by name.
    what: String,
    /// Milliseconds since 1970.
    at: u64,
}

pub fn kept(lines: &[Refused]) -> Vec<Kept> {
    let shown = |c: &char| !c.is_control();
    lines
        .iter()
        .map(|l| Kept {
            agent: name_of(&l.agent),
            what: l.what.chars().filter(shown).take(1000).collect(),
            at: l.t / 1_000_000,
        })
        .collect()
}

/// The name of the agent with this id.
pub fn name_of(id: &str) -> &'static str {
    let agent = ls_agents::ALL.iter().find(|a| a.id() == id);
    agent.map_or("An agent", |a| a.name())
}

/// The file a line of the log names, if it is one to believe.
pub fn file_of(line: &str, home: &Path, left_out: &[&str]) -> Option<PathBuf> {
    let path = Path::new(line);
    // Even looking for a file there would make the system ask the user.
    if !path.is_absolute() || is_left_out(path, home, left_out) {
        return None;
    }
    let path = path.canonicalize().ok()?;
    let name = path.file_name()?.to_str()?;
    // A link may lead there.
    (!is_left_out(&path, home, left_out) && path.is_file() && scan::is_kept_here(&path, name))
        .then_some(path)
}

pub fn is_left_out(path: &Path, home: &Path, left_out: &[&str]) -> bool {
    path.strip_prefix(home)
        .ok()
        .and_then(|p| p.components().next())
        .is_some_and(|first| left_out.iter().any(|l| first.as_os_str() == *l))
}

/// One entry for each file that was refused.
pub fn all(lines: &[Refused], home: &Path, left_out: &[&str]) -> Vec<Refusal> {
    let mut out: Vec<Refusal> = Vec::new();
    for line in lines {
        let Some(path) = file_of(&line.what, home, left_out) else {
            continue;
        };
        let agent = name_of(&line.agent);
        let at = UNIX_EPOCH + Duration::from_nanos(line.t);
        match out.iter_mut().find(|t| t.path == path) {
            Some(t) => {
                t.times += 1;
                if at >= t.at {
                    (t.at, t.agent) = (at, agent);
                }
            }
            None => out.push(Refusal {
                path,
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
