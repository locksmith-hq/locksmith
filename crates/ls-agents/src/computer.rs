//! Sets up Locksmith for every project on this computer: the hook and the `locksmith-mcp` server
//! in each agent's own settings, in the user's home folder.
//!
//! [`set_up`] is safe to call again and again: it writes only when something of ours is missing or
//! old, so calling it on a timer also puts back what was removed. Rules for a file that others
//! write to as well (the user, the agent, other tools):
//! - only entries that run our programs are added, changed or removed; every other entry, comment
//!   and key order stays as it was;
//! - our hook is a group of its own, never inside somebody else's;
//! - a file we cannot read as the agent would is left alone and reported;
//! - a file is replaced in one step, keeps its permissions, and a link to it stays a link.
//!
//! No token goes into any of these files, and no error repeats a line of one (they may hold keys).
//!
//! Unlike a repository's hooks (`smith init`), these let the agent go on when `smith` itself is
//! gone: someone who deletes the app must not be left with agents that can do nothing.

pub(crate) mod files;
pub(crate) mod jsonc;
pub mod sandbox;

use crate::agents::{HookFile, NAMES_CALLS};
use crate::servers::{SERVER, Servers, edit_toml};
use crate::{ALL, Agent};
use files::{Lock, delete, edit, read, real, with_suffix};
use jsonc::{input, object_in, parse};
use jsonc_parser::ParseOptions;
use jsonc_parser::cst::{
    CstArray, CstContainerNode, CstInputValue, CstNode, CstObject, CstRootNode,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

const MCP_PROGRAM: &str = "locksmith-mcp";
const HOOK_PROGRAM: &str = "smith";
/// The folders the agents keep their settings in.
#[derive(Clone, Debug)]
pub struct Home {
    dir: PathBuf,
    config: PathBuf,
    /// The agents' folders that a variable moves, by its name.
    moved: BTreeMap<&'static str, PathBuf>,
}

impl Home {
    /// The home folder of the user who runs this process, and the agents' folders where this
    /// process's environment moves them. An app started from the desktop often does not get the
    /// variables a user sets for the terminal.
    pub fn of_user() -> Option<Home> {
        let dir = std::env::home_dir().filter(|d| d.is_absolute())?;
        Some(Home::with(dir, |name| std::env::var_os(name)))
    }

    pub fn at(dir: impl Into<PathBuf>) -> Home {
        Home::with(dir.into(), |_| None)
    }

    fn with(dir: PathBuf, var: impl Fn(&str) -> Option<OsString>) -> Home {
        let moved = |name| var(name).map(PathBuf::from).filter(|p| p.is_absolute());
        Home {
            config: moved("XDG_CONFIG_HOME").unwrap_or_else(|| dir.join(".config")),
            moved: ALL
                .into_iter()
                .filter_map(|a| a.spec().user.moved_by)
                .filter_map(|name| Some((name, moved(name)?)))
                .collect(),
            dir,
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// `~/.config`, or where the user moved it.
    pub(crate) fn config(&self) -> &Path {
        &self.config
    }

    /// An agent's folder: where its variable says, else the usual one in the home folder.
    pub(crate) fn folder(&self, moved_by: &str, usual: &str) -> PathBuf {
        match self.moved.get(moved_by) {
            Some(p) => p.clone(),
            None => self.dir.join(usual),
        }
    }
}

/// The two programs the settings point at.
#[derive(Clone, Debug)]
pub struct Programs {
    smith: String,
    pub(crate) mcp: String,
}

impl Programs {
    /// Both paths go into settings that outlive this process, so they must be full paths to
    /// programs that stay where they are.
    pub fn new(smith: &Path, mcp: &Path) -> Result<Programs, String> {
        Ok(Programs {
            smith: lasting(smith, HOOK_PROGRAM)?,
            mcp: lasting(mcp, MCP_PROGRAM)?,
        })
    }

    /// The command of our hook. The folder is quoted and the program's name is not, so the text
    /// always holds `smith hook <agent> <event>`, which is how our entries are recognised.
    pub(crate) fn hook(&self, a: Agent, event: &str) -> String {
        let folder = self.smith.strip_suffix(HOOK_PROGRAM).unwrap_or(&self.smith);
        let smith = format!("'{}'{HOOK_PROGRAM}", folder.replace('\'', r"'\''"));
        let answer = match a.spec().user.go_on {
            Some(answer) => format!("echo '{answer}'; "),
            None => String::new(),
        };
        // Without `smith` the input is still read: an agent may take a closed pipe for a failure.
        format!(
            "[ -x {smith} ] || {{ cat >/dev/null; {answer}exit 0; }}; {smith} hook {} {event}",
            a.id()
        )
    }

    /// The arguments of `locksmith-mcp`: the agent it speaks for. A version that does not know
    /// `--agent` ignores it.
    pub(crate) fn args(a: Agent) -> [&'static str; 2] {
        ["--agent", a.id()]
    }
}

fn lasting(p: &Path, name: &str) -> Result<String, String> {
    let text = p
        .to_str()
        .filter(|t| !t.contains(['\n', '\r', '\0']))
        .ok_or_else(|| format!("the path of {name} is not plain text"))?;
    if !p.is_absolute() || p.file_name().is_none_or(|f| f != name) {
        return Err(format!("{text} is not the full path of {name}"));
    }
    if !p.is_file() {
        return Err(format!("{text} does not exist"));
    }
    // macOS runs an app that was never moved out of Downloads from a random read-only folder, and
    // an AppImage is mounted at a new one on every start.
    if text.contains("/AppTranslocation/") || text.contains("/.mount_") {
        return Err(format!("{text} is a temporary place"));
    }
    Ok(text.to_owned())
}

/// Something the user may want to know about an agent that is otherwise set up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Note {
    /// The agent's settings switch hooks off, ours included.
    HooksOff,
    /// Codex runs a new or changed hook only after the user approves it with `/hooks`.
    ReviewInAgent,
    /// The agent already has a server called `locksmith` that is not this one. It is kept.
    OtherServer,
    /// The user switched the agent's sandbox off. It stays off.
    SandboxOff,
    /// The user set the agent's sandbox up in a way that leaves no room for ours. It is kept.
    OtherSandbox,
    /// Linux lacks the programs a sandbox is made with (`bubblewrap` and `socat`).
    SandboxTools,
}

/// A file we could not bring up to date.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    pub path: PathBuf,
    /// Never holds text from the file.
    pub why: String,
}

/// What [`set_up`] or [`remove`] did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// Files written or deleted. Empty when everything was in place already.
    pub changed: Vec<PathBuf>,
    pub notes: Vec<Note>,
    pub failed: Vec<Failure>,
}

impl Report {
    fn add(&mut self, path: &Path, r: Result<bool, String>) {
        match r {
            Ok(true) => self.changed.push(path.to_owned()),
            Ok(false) => {}
            Err(why) => self.failed.push(Failure {
                path: path.to_owned(),
                why,
            }),
        }
    }
}

/// Put our hook and MCP server into the agent's settings, or bring them up to date.
pub fn set_up(home: &Home, a: Agent, programs: &Programs) -> Report {
    let mut report = Report::default();
    let user = &a.spec().user;
    let hooks = (user.hooks)(home);
    let r = match &user.file {
        HookFile::Ours(text) => edit(&hooks, 0o600, |old| {
            if old.trim().is_empty() || old.contains(&mark(a)) {
                Ok(text(&programs.hook(a, a.events()[0])))
            } else {
                Err("another tool's file has this name".into())
            }
        }),
        HookFile::Script { set_up, .. } => set_up(&hooks, programs),
        HookFile::Settings => edit(&hooks, 0o600, |old| edit_hooks(a, old, Some(programs))),
    };
    report.add(&hooks, r);
    for (path, shape) in (user.mcp)(home) {
        let mut other = false;
        let r = edit_mcp(a, &path, |old| {
            let (text, theirs) = edit_servers(a, shape, old, Some(programs))?;
            other = theirs;
            Ok(text)
        });
        report.add(&path, r);
        if other && !report.notes.contains(&Note::OtherServer) {
            report.notes.push(Note::OtherServer);
        }
    }
    report.notes.extend((user.note)(home));
    report
}

/// Take everything of ours out of the agent's settings, and nothing else.
pub fn remove(home: &Home, a: Agent) -> Report {
    let mut report = Report::default();
    let user = &a.spec().user;
    let hooks = (user.hooks)(home);
    let r = match &user.file {
        HookFile::Ours(_) => match read(&hooks) {
            Ok(Some(t)) if t.contains(&mark(a)) => delete(&hooks),
            Ok(_) => Ok(false),
            Err(e) => Err(e),
        },
        HookFile::Script { remove, .. } => remove(&hooks),
        HookFile::Settings => edit(&hooks, 0o600, |old| edit_hooks(a, old, None)),
    };
    report.add(&hooks, r);
    for (path, shape) in (user.mcp)(home) {
        let r = edit_mcp(a, &path, |old| {
            edit_servers(a, shape, old, None).map(|(text, _)| text)
        });
        report.add(&path, r);
    }
    report
}

// ---- hooks ----------------------------------------------------------------------------------

/// The text that is in every hook command of ours for this agent, in any version.
pub(crate) fn mark(a: Agent) -> String {
    format!("{HOOK_PROGRAM} hook {} ", a.id())
}

/// The JSON settings of `old` with our hooks brought up to date, or taken out.
fn edit_hooks(a: Agent, old: &str, programs: Option<&Programs>) -> Result<String, String> {
    if programs.is_none() && !old.contains(&mark(a)) {
        return Ok(old.to_owned());
    }
    let (root, top) = parse(old)?;
    if programs.is_some() && a.spec().hooks.versioned && top.get("version").is_none() {
        top.append("version", CstInputValue::from(1u32));
    }
    let under = a.spec().hooks.under;
    let hooks = object_in(&top, under)?;
    for event in a.events() {
        let command = programs.map(|p| (a.spec().hooks.entry)(event, &p.hook(a, event)));
        edit_hook(&hooks, event, &mark(a), command)?;
    }
    if let Some(names_calls) = a.spec().hooks.names_calls {
        let want = programs.map(|_| names_calls(SERVER));
        edit_hook(&hooks, "PreToolUse", NAMES_CALLS, want)?;
    }
    if hooks.properties().is_empty()
        && let Some(prop) = top.get(under)
    {
        prop.remove();
    }
    Ok(root.to_string())
}

/// Our handler with `mark` in it in an event's list as we want it, or no longer there.
fn edit_hook(
    hooks: &CstObject,
    event: &str,
    mark: &str,
    want: Option<Value>,
) -> Result<(), String> {
    let list = hooks
        .array_value_or_create(event)
        .ok_or_else(|| format!("`hooks.{event}` is not a list"))?;
    let Some(want) = want else {
        take_out(&list, mark);
        if list.elements().is_empty()
            && let Some(prop) = hooks.get(event)
        {
            prop.remove();
        }
        return Ok(());
    };
    let ours: Vec<CstNode> = list
        .elements()
        .into_iter()
        .filter(|e| e.to_string().contains(mark))
        .collect();
    if ours.len() == 1 && ours[0].to_serde_value().as_ref() == Some(&want) {
        return Ok(());
    }
    // In its place when it can be: Codex knows the user's approvals of the hooks after ours by their position.
    if let [CstNode::Container(CstContainerNode::Object(o))] = &ours[..]
        && alone(o)
    {
        o.clone().replace_with(input(&want));
        return Ok(());
    }
    take_out(&list, mark);
    list.append(input(&want));
    Ok(())
}

/// Whether an entry with our handler holds no other one.
fn alone(entry: &CstObject) -> bool {
    entry
        .array_value("hooks")
        .is_none_or(|h| h.elements().len() == 1)
}

/// Remove our handlers from an event's list. A group that also holds somebody else's stays.
fn take_out(list: &CstArray, mark: &str) {
    for entry in list.elements() {
        if !entry.to_string().contains(mark) {
            continue;
        }
        if let Some(handlers) = entry.as_object().and_then(|o| o.array_value("hooks")) {
            for h in handlers.elements() {
                if h.to_string().contains(mark) {
                    h.remove();
                }
            }
            if !handlers.elements().is_empty() {
                continue;
            }
        }
        entry.remove();
    }
}

/// Whether our hook is in the agent's settings now, in any version. [`set_up`] puts it back.
pub fn has_hook(home: &Home, a: Agent) -> bool {
    let user = &a.spec().user;
    let hook = (user.hooks)(home);
    read(&hook)
        .ok()
        .flatten()
        .is_some_and(|t| t.contains(&mark(a)))
        || matches!(user.file, HookFile::Script { behind, .. } if behind(&hook))
}

/// What a JSON file says, `null` when it cannot be read.
pub(crate) fn json_in(path: &Path) -> Value {
    read(path)
        .ok()
        .flatten()
        .and_then(|t| CstRootNode::parse(&t, &ParseOptions::default()).ok())
        .and_then(|r| r.to_serde_value())
        .unwrap_or(Value::Null)
}

// ---- MCP server -----------------------------------------------------------------------------

/// The text with our server brought up to date or taken out, and whether the name `locksmith`
/// belongs to somebody else's server (which is kept).
fn edit_servers(
    a: Agent,
    shape: Servers,
    old: &str,
    programs: Option<&Programs>,
) -> Result<(String, bool), String> {
    if programs.is_none() && !old.contains(MCP_PROGRAM) {
        return Ok((old.to_owned(), false));
    }
    if shape == Servers::Toml {
        return edit_toml(a, old, programs);
    }
    let (root, top) = parse(old)?;
    let (under, key) = shape.keys();
    let holder = match under {
        Some(under) => object_in(&top, under)?,
        None => top,
    };
    let servers = object_in(&holder, key)?;
    let entry = servers.get(SERVER);
    let now = entry
        .as_ref()
        .and_then(|e| e.value())
        .and_then(|v| v.to_serde_value());
    if let Some(now) = &now {
        let command = &now["command"];
        let program = command.as_str().or_else(|| command[0].as_str());
        if !program.is_some_and(is_ours) {
            return Ok((old.to_owned(), true));
        }
    }
    let Some(p) = programs else {
        if let Some(e) = entry {
            e.remove();
            if servers.properties().is_empty()
                && let Some(prop) = holder.get(key)
            {
                prop.remove();
            }
        }
        return Ok((root.to_string(), false));
    };
    let want = shape.entry(&p.mcp, &Programs::args(a));
    match (now, entry.and_then(|e| e.object_value())) {
        (Some(now), Some(object)) => {
            // What the user set on our entry (switched off, a timeout) stays.
            for key in ["command", "args"] {
                if want.get(key).is_none() || now.get(key) == want.get(key) {
                    continue;
                }
                let value = input(&want[key]);
                match object.get(key) {
                    Some(prop) => prop.set_value(value),
                    None => {
                        object.append(key, value);
                    }
                }
            }
        }
        _ => {
            servers.append(SERVER, input(&want));
        }
    }
    Ok((root.to_string(), false))
}

pub(crate) fn is_ours(program: &str) -> bool {
    Path::new(program)
        .file_name()
        .is_some_and(|n| n == MCP_PROGRAM)
}

/// An agent may write its file all the time, under a lock that is a folder beside it. Taking the
/// same lock keeps our change and its own from undoing each other.
fn edit_mcp(
    a: Agent,
    path: &Path,
    f: impl FnMut(&str) -> Result<String, String>,
) -> Result<bool, String> {
    if !a.spec().user.locks_mcp {
        return edit(path, 0o600, f);
    }
    let mut f = f;
    // Almost always nothing is to be done: find out without the lock.
    let old = read(path)?.unwrap_or_default();
    if f(&old)? == old {
        return Ok(false);
    }
    let _lock = Lock::take(with_suffix(&real(path)?, ".lock"))?;
    edit(path, 0o600, f)
}

#[cfg(test)]
mod tests;
