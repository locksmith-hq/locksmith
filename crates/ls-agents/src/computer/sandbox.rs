//! The agents' own sandbox: the system then refuses secret files to every command an agent runs, also to a script that
//! opens them itself, which a hook cannot see.
//!
//! It is off until the user turns it on, because commands that sign in (`git push` over SSH, `aws`) then stop and ask.
//! The rules of [`super`] for files of others hold here too, and one more: a sandbox the user set up is theirs. We never
//! loosen it, and never switch on one that the user switched off.

use super::files::{delete, edit, read};
use super::{Home, Note, Report};
use crate::{ALL, Agent};
use ls_secret_files::{At, PLACES, Sure};
use serde_json::Value;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// What an agent's settings are asked to do about its sandbox.
pub(crate) struct Sandbox {
    pub file: fn(&Home) -> PathBuf,
    /// The settings with our part brought up to date, or taken out for `None`. The list is what of the text is ours: it
    /// gets the old one, and leaves the new one there. An agent whose settings show what is ours leaves it empty.
    pub edit: fn(&Home, &str, Option<&Secrets>, &mut Vec<Value>) -> Edited,
    /// What it is made with on Linux. Without them Claude Code runs commands with no sandbox.
    pub tools: &'static [&'static str],
}

/// The new text and what the user may want to know, or why the settings cannot be changed.
pub(crate) type Edited = Result<(String, Option<Note>), String>;

/// The files the sandbox refuses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Secrets {
    /// Also the `.env` files of projects. Programs that read their settings from one then fail in the sandbox.
    pub env: bool,
}

/// A `.env` file that holds values, never an example. Patterns cannot say "all but the examples".
pub(crate) const ENV: [&str; 9] = [
    ".env",
    ".env.local",
    ".env.dev",
    ".env.development",
    ".env.test",
    ".env.staging",
    ".env.prod",
    ".env.production",
    ".env.*.local",
];

impl Secrets {
    /// Files and folders in the home folder, `~/.aws/credentials`. Only those made for secrets: `.npmrc` often has none,
    /// and `npm` stops without it.
    pub(crate) fn places(self) -> impl Iterator<Item = (String, bool)> {
        PLACES.iter().filter(|p| p.sure == Sure::Yes).map(|p| {
            let (path, folder) = match p.at {
                // The list is in small letters, and a sandbox compares them.
                At::File(".azure/accesstokens.json") => (".azure/accessTokens.json", false),
                At::File(f) => (f, false),
                At::Folder(f) => (f, true),
            };
            (format!("~/{path}"), folder)
        })
    }
}

/// The agents that have a sandbox we can set up.
pub fn agents() -> impl Iterator<Item = Agent> {
    ALL.into_iter().filter(|a| a.spec().user.sandbox.is_some())
}

/// Switch the agent's sandbox on for these files, or take out what we added for `None`. Safe to call again and again.
/// `ours` is a folder of the app, where it is kept which entries are not the user's.
pub fn set(home: &Home, a: Agent, secrets: Option<Secrets>, ours: &Path) -> Report {
    let mut report = Report::default();
    let Some(sandbox) = &a.spec().user.sandbox else {
        return report;
    };
    let file = (sandbox.file)(home);
    let kept = ours.join(format!("{}.json", a.id()));
    let mut note = None;
    let r = change(home, sandbox, &file, &kept, secrets, &mut note);
    report.add(&file, r);
    report.notes.extend(note);
    if secrets.is_some()
        && cfg!(target_os = "linux")
        && !has_tools(sandbox.tools, std::env::var_os("PATH"))
    {
        report.notes.push(Note::SandboxTools);
    }
    report
}

fn change(
    home: &Home,
    sandbox: &Sandbox,
    file: &Path,
    kept: &Path,
    secrets: Option<Secrets>,
    note: &mut Option<Note>,
) -> Result<bool, String> {
    let old: Vec<Value> = match read(kept)? {
        Some(t) => serde_json::from_str(&t).map_err(|_| "Locksmith's own record is damaged")?,
        None => vec![],
    };
    let mut new = old.clone();
    let text = read(file)?.unwrap_or_default();
    (sandbox.edit)(home, &text, secrets.as_ref(), &mut new)?;
    // Written down before it is done: an entry nobody knows to be ours would stay for ever.
    let mut both = old.clone();
    both.extend(new.iter().filter(|e| !old.contains(e)).cloned());
    keep(kept, &both)?;
    let changed = edit(file, 0o600, |text| {
        new = old.clone();
        let (text, said) = (sandbox.edit)(home, text, secrets.as_ref(), &mut new)?;
        *note = said;
        Ok(text)
    })?;
    keep(kept, &new)?;
    Ok(changed)
}

fn keep(path: &Path, entries: &[Value]) -> Result<(), String> {
    if entries.is_empty() {
        return if path.exists() {
            delete(path).map(|_| ())
        } else {
            Ok(())
        };
    }
    edit(path, 0o600, |_| Ok(Value::from(entries).to_string())).map(|_| ())
}

/// Whether every one is in `path` or a usual folder: an app started from the desktop gets a short `PATH`.
fn has_tools(tools: &[&str], path: Option<OsString>) -> bool {
    let path = path.unwrap_or_default();
    let mut dirs: Vec<PathBuf> = std::env::split_paths(&path).collect();
    dirs.extend(["/usr/bin", "/bin", "/usr/local/bin"].map(PathBuf::from));
    let found = |tool: &&str| dirs.iter().any(|dir| dir.join(tool).is_file());
    tools.iter().all(found)
}

#[cfg(test)]
mod tests;
