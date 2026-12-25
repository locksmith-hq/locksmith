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

use crate::{Agent, json_entry, kiro_file, opencode_plugin_with, versioned};
use jsonc_parser::ParseOptions;
use jsonc_parser::cst::{
    CstArray, CstContainerNode, CstInputValue, CstNode, CstObject, CstRootNode,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::ffi::OsString;
use std::fs;
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

const SERVER: &str = "locksmith";
const MCP_PROGRAM: &str = "locksmith-mcp";
const HOOK_PROGRAM: &str = "smith";
/// Where the Cline hook that was there before ours is kept.
const BEFORE: &str = ".before-locksmith";

/// The folders the agents keep their settings in.
#[derive(Clone, Debug)]
pub struct Home {
    dir: PathBuf,
    config: PathBuf,
    claude: PathBuf,
    /// Beside Claude Code's folder, or in it when the folder was moved.
    claude_json: PathBuf,
    codex: PathBuf,
    gemini: PathBuf,
    copilot: PathBuf,
    cline: PathBuf,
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
        let or = |name, usual: &str| moved(name).unwrap_or_else(|| dir.join(usual));
        Home {
            config: or("XDG_CONFIG_HOME", ".config"),
            claude: or("CLAUDE_CONFIG_DIR", ".claude"),
            claude_json: moved("CLAUDE_CONFIG_DIR")
                .unwrap_or_else(|| dir.clone())
                .join(".claude.json"),
            codex: or("CODEX_HOME", ".codex"),
            // This one names the folder that holds `.gemini`.
            gemini: or("GEMINI_CLI_HOME", "").join(".gemini"),
            copilot: or("COPILOT_HOME", ".copilot"),
            cline: or("CLINE_DIR", ".cline"),
            dir,
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// VS Code's folder for the user's settings.
    fn vscode(&self) -> PathBuf {
        if cfg!(target_os = "macos") {
            self.dir.join("Library/Application Support/Code/User")
        } else {
            self.config.join("Code/User")
        }
    }

    /// The file our hook goes into.
    fn hooks(&self, a: Agent) -> PathBuf {
        match a {
            Agent::ClaudeCode => self.claude.join("settings.json"),
            Agent::Cursor => self.dir.join(".cursor/hooks.json"),
            Agent::Codex => self.codex.join("hooks.json"),
            Agent::GeminiCli => self.gemini.join("settings.json"),
            Agent::Copilot => self.copilot.join("hooks/locksmith.json"),
            Agent::Windsurf => self.config.join("devin/config.json"),
            Agent::Cline => self.cline.join("hooks/PreToolUse"),
            Agent::OpenCode => self.config.join("opencode/plugins/locksmith.js"),
            Agent::Kiro => self.dir.join(".kiro/hooks/locksmith.json"),
        }
    }

    /// The files our MCP server goes into, with the shape each one has.
    fn mcp(&self, a: Agent) -> Vec<(PathBuf, Servers)> {
        let one = |p: PathBuf| vec![(p, Servers::Plain)];
        match a {
            Agent::ClaudeCode => vec![(self.claude_json.clone(), Servers::Typed)],
            Agent::Cursor => one(self.dir.join(".cursor/mcp.json")),
            Agent::Codex => vec![(self.codex.join("config.toml"), Servers::Toml)],
            Agent::GeminiCli => one(self.gemini.join("settings.json")),
            Agent::Copilot => {
                let mut files = vec![(self.copilot.join("mcp-config.json"), Servers::Copilot)];
                let code = self.vscode();
                if code.is_dir() {
                    files.push((code.join("mcp.json"), Servers::VsCode));
                }
                files
            }
            Agent::Windsurf => one(self.config.join("devin/mcp_config.json")),
            Agent::Cline => one(self.cline.join("data/settings/cline_mcp_settings.json")),
            Agent::OpenCode => {
                let dir = self.config.join("opencode");
                let jsonc = dir.join("opencode.jsonc");
                let json = dir.join("opencode.json");
                let file = if jsonc.is_file() && !json.is_file() {
                    jsonc
                } else {
                    json
                };
                vec![(file, Servers::OpenCode)]
            }
            Agent::Kiro => one(self.dir.join(".kiro/settings/mcp.json")),
        }
    }
}

/// How a file lists its MCP servers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Servers {
    /// `mcpServers.<name> = {command, args}`
    Plain,
    /// The same with `type: "stdio"`.
    Typed,
    /// The same with `type: "local"` and the list of tools to offer.
    Copilot,
    /// `servers.<name>`, with `type: "stdio"`.
    VsCode,
    /// `mcp.servers.<name> = {type: "local", command: [program, ...args]}`
    OpenCode,
    /// Codex's `[mcp_servers.<name>]`.
    Toml,
}

/// The two programs the settings point at.
#[derive(Clone, Debug)]
pub struct Programs {
    smith: String,
    mcp: String,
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
    fn hook(&self, a: Agent, event: &str) -> String {
        let folder = self.smith.strip_suffix(HOOK_PROGRAM).unwrap_or(&self.smith);
        let smith = format!("'{}'{HOOK_PROGRAM}", folder.replace('\'', r"'\''"));
        // Cursor and Cline read an answer from the output, and Cursor blocks on an unreadable one.
        let answer = match a {
            Agent::Cursor | Agent::Cline => "echo '{}'; ",
            _ => "",
        };
        // Without `smith` the input is still read: an agent may take a closed pipe for a failure.
        format!(
            "[ -x {smith} ] || {{ cat >/dev/null; {answer}exit 0; }}; {smith} hook {} {event}",
            a.id()
        )
    }

    /// The arguments of `locksmith-mcp`: the agent it speaks for. A version that does not know
    /// `--agent` ignores it.
    fn args(a: Agent) -> [&'static str; 2] {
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
    let hooks = home.hooks(a);
    let r = match a {
        Agent::Copilot | Agent::Kiro | Agent::OpenCode => {
            let want = own_file(a, programs);
            edit(&hooks, 0o600, |old| {
                if old.trim().is_empty() || old.contains(&mark(a)) {
                    Ok(want.clone())
                } else {
                    Err("another tool's file has this name".into())
                }
            })
        }
        Agent::Cline => set_up_cline(&hooks, programs),
        _ => edit(&hooks, 0o600, |old| edit_hooks(a, old, Some(programs))),
    };
    report.add(&hooks, r);
    for (path, shape) in home.mcp(a) {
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
    if hooks_off(home, a) {
        report.notes.push(Note::HooksOff);
    } else if a == Agent::Codex && !approved_in_codex(home) {
        report.notes.push(Note::ReviewInAgent);
    }
    report
}

/// Take everything of ours out of the agent's settings, and nothing else.
pub fn remove(home: &Home, a: Agent) -> Report {
    let mut report = Report::default();
    let hooks = home.hooks(a);
    let r = match a {
        Agent::Copilot | Agent::Kiro | Agent::OpenCode => match read(&hooks) {
            Ok(Some(t)) if t.contains(&mark(a)) => delete(&hooks),
            Ok(_) => Ok(false),
            Err(e) => Err(e),
        },
        Agent::Cline => remove_cline(&hooks),
        _ => edit(&hooks, 0o600, |old| edit_hooks(a, old, None)),
    };
    report.add(&hooks, r);
    for (path, shape) in home.mcp(a) {
        let r = edit_mcp(a, &path, |old| {
            edit_servers(a, shape, old, None).map(|(text, _)| text)
        });
        report.add(&path, r);
    }
    report
}

// ---- hooks ----------------------------------------------------------------------------------

/// The text that is in every hook command of ours for this agent, in any version.
fn mark(a: Agent) -> String {
    format!("{HOOK_PROGRAM} hook {} ", a.id())
}

/// The whole file, for agents that read every file of a folder.
fn own_file(a: Agent, p: &Programs) -> String {
    let event = a.events()[0];
    let command = p.hook(a, event);
    let entry = || json_entry(a, event, &command);
    let v = match a {
        Agent::OpenCode => return opencode_plugin_with(&command),
        Agent::Kiro => kiro_file(vec![entry()]),
        _ => json!({"version": 1, "hooks": {event: [entry()]}}),
    };
    format!("{v:#}\n")
}

/// The JSON settings of `old` with our hooks brought up to date, or taken out.
fn edit_hooks(a: Agent, old: &str, programs: Option<&Programs>) -> Result<String, String> {
    if programs.is_none() && !old.contains(&mark(a)) {
        return Ok(old.to_owned());
    }
    let (root, top) = parse(old)?;
    if programs.is_some() && versioned(a) && top.get("version").is_none() {
        top.append("version", CstInputValue::from(1u32));
    }
    let hooks = object_in(&top, "hooks")?;
    for event in a.events() {
        let list = hooks
            .array_value_or_create(event)
            .ok_or_else(|| format!("`hooks.{event}` is not a list"))?;
        let ours: Vec<CstNode> = list
            .elements()
            .into_iter()
            .filter(|e| e.to_string().contains(&mark(a)))
            .collect();
        match programs {
            Some(p) => {
                let want = json_entry(a, event, &p.hook(a, event));
                if ours.len() == 1 && ours[0].to_serde_value().as_ref() == Some(&want) {
                    continue;
                }
                // In its place when it can be: Codex knows the user's approvals of the hooks
                // after ours by their position.
                if let [CstNode::Container(CstContainerNode::Object(o))] = &ours[..]
                    && alone(o)
                {
                    o.clone().replace_with(input(&want));
                    continue;
                }
                take_out(&list, &mark(a));
                list.append(input(&want));
            }
            None => {
                take_out(&list, &mark(a));
                if list.elements().is_empty()
                    && let Some(prop) = hooks.get(event)
                {
                    prop.remove();
                }
            }
        }
    }
    if hooks.properties().is_empty()
        && let Some(prop) = top.get("hooks")
    {
        prop.remove();
    }
    Ok(root.to_string())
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

/// Cline runs one script per event. One that is there already is kept beside ours, which runs it
/// after a call it lets through and passes on its answer.
fn cline_script(p: &Programs) -> String {
    let command = p.hook(Agent::Cline, "PreToolUse");
    format!(
        r#"#!/bin/sh
# Added by Locksmith. The hook that was here before, if any, is in the file ending in {BEFORE}.
in=$(cat)
out=$(printf '%s' "$in" | sh -c {command})
case $out in
  '{{"cancel":false}}' | '{{}}') ;;
  *) printf '%s\n' "$out"; exit 0 ;;
esac
if [ -x "$0{BEFORE}" ]; then
  printf '%s' "$in" | "$0{BEFORE}"
else
  printf '%s\n' "$out"
fi
"#,
        command = quote(&command),
    )
}

fn set_up_cline(hook: &Path, p: &Programs) -> Result<bool, String> {
    let ours = mark(Agent::Cline);
    if let Some(old) = read(hook)?
        && !old.trim().is_empty()
        && !old.contains(&ours)
    {
        // Another tool may have put its script in front of ours, the same way. Then ours still
        // runs, and going in front again would never end.
        if behind(hook, &ours) {
            return Ok(false);
        }
        let kept = with_suffix(hook, BEFORE);
        if kept.symlink_metadata().is_ok() {
            return Err("two other hooks are in the way".into());
        }
        fs::rename(hook, &kept).map_err(|e| said("move the hook that was there", &e))?;
        let r = edit(hook, 0o700, |_| Ok(cline_script(p)));
        if r.is_err() {
            let _ = fs::rename(&kept, hook);
        }
        return r;
    }
    edit(hook, 0o700, |_| Ok(cline_script(p)))
}

fn remove_cline(hook: &Path) -> Result<bool, String> {
    if !read(hook)?.is_some_and(|t| t.contains(&mark(Agent::Cline))) {
        return Ok(false);
    }
    let kept = with_suffix(hook, BEFORE);
    if kept.symlink_metadata().is_ok() {
        fs::rename(&kept, hook).map_err(|e| said("put back the hook that was there", &e))?;
        return Ok(true);
    }
    delete(hook)
}

/// Whether a script another tool moved aside (`<event>.before-<tool>`) is ours.
fn behind(hook: &Path, mark: &str) -> bool {
    let (Some(dir), Some(name)) = (hook.parent(), hook.file_name().and_then(|n| n.to_str())) else {
        return false;
    };
    let start = format!("{name}.before-");
    fs::read_dir(dir).is_ok_and(|files| {
        files.flatten().any(|f| {
            f.file_name().to_string_lossy().starts_with(&start)
                && fs::read_to_string(f.path()).is_ok_and(|t| t.contains(mark))
        })
    })
}

/// Whether our hook is in the agent's settings now, in any version. [`set_up`] puts it back.
pub fn has_hook(home: &Home, a: Agent) -> bool {
    let hook = home.hooks(a);
    read(&hook)
        .ok()
        .flatten()
        .is_some_and(|t| t.contains(&mark(a)))
        || (a == Agent::Cline && behind(&hook, &mark(a)))
}

/// Whether the agent's settings switch every hook off.
fn hooks_off(home: &Home, a: Agent) -> bool {
    let json = |p: PathBuf| {
        read(&p)
            .ok()
            .flatten()
            .and_then(|t| CstRootNode::parse(&t, &ParseOptions::default()).ok())
            .and_then(|r| r.to_serde_value())
            .unwrap_or(Value::Null)
    };
    match a {
        Agent::ClaudeCode => json(home.hooks(a))["disableAllHooks"] == true,
        Agent::Copilot => json(home.copilot.join("settings.json"))["disableAllHooks"] == true,
        Agent::GeminiCli => {
            let v = json(home.hooks(a));
            v["hooksConfig"]["enabled"] == false
                || v["hooksConfig"]["disabled"]
                    .as_array()
                    .is_some_and(|d| d.iter().any(|n| n == "locksmith"))
        }
        Agent::Codex => codex_config(home)
            .and_then(|t| t.get("features")?.get("hooks")?.as_bool())
            .is_some_and(|on| !on),
        _ => false,
    }
}

fn codex_config(home: &Home) -> Option<toml::Table> {
    toml::from_str(&read(&home.codex.join("config.toml")).ok()??).ok()
}

/// Whether Codex has the user's approval of our hooks, as they are now, on record. Only the user
/// gives it, in Codex: we read the record and never write it.
fn approved_in_codex(home: &Home) -> bool {
    let a = Agent::Codex;
    let file = home.hooks(a);
    let hooks = read(&file)
        .ok()
        .flatten()
        .and_then(|t| CstRootNode::parse(&t, &ParseOptions::default()).ok())
        .and_then(|r| r.to_serde_value())
        .unwrap_or(Value::Null);
    let config = codex_config(home);
    let state = config
        .as_ref()
        .and_then(|t| t.get("hooks")?.get("state")?.as_table());
    a.events().iter().all(|event| {
        let groups = hooks["hooks"][event].as_array();
        let Some((at, group)) = groups.and_then(|g| {
            let mut all = g.iter().enumerate();
            all.find(|(_, x)| x.to_string().contains(&mark(a)))
        }) else {
            return false;
        };
        let snake = match *event {
            "PreToolUse" => "pre_tool_use",
            _ => "user_prompt_submit",
        };
        let key = format!("{}:{snake}:{at}:0", file.display());
        state
            .and_then(|s| s.get(&key)?.get("trusted_hash")?.as_str())
            .is_some_and(|h| h == codex_hash(snake, group))
    })
}

/// The hash Codex records with an approval (seen in Codex 0.180): the SHA-256 of the group as
/// JSON with sorted keys, with the event's name and `async` added. Should Codex change it, we ask
/// the user to look in Codex, which is only a note too many.
fn codex_hash(event: &str, group: &Value) -> String {
    use std::fmt::Write;
    let mut group = group.clone();
    group["event_name"] = event.into();
    for h in group["hooks"].as_array_mut().into_iter().flatten() {
        h["async"] = false.into();
    }
    // A `BTreeMap` sorts, whatever map serde_json was built with.
    fn sorted(v: &Value) -> String {
        match v {
            Value::Object(o) => {
                let o: std::collections::BTreeMap<_, _> = o.iter().collect();
                let all: Vec<String> = o
                    .iter()
                    .map(|(k, v)| format!("{}:{}", Value::from(k.as_str()), sorted(v)))
                    .collect();
                format!("{{{}}}", all.join(","))
            }
            Value::Array(a) => {
                format!("[{}]", a.iter().map(sorted).collect::<Vec<_>>().join(","))
            }
            v => v.to_string(),
        }
    }
    let mut out = "sha256:".to_owned();
    for b in Sha256::digest(sorted(&group)) {
        let _ = write!(out, "{b:02x}");
    }
    out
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
        return edit_toml_servers(a, old, programs);
    }
    let (root, top) = parse(old)?;
    let (holder, key) = match shape {
        Servers::OpenCode => (object_in(&top, "mcp")?, "servers"),
        Servers::VsCode => (top, "servers"),
        _ => (top, "mcpServers"),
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
    let args = Programs::args(a);
    let want = match shape {
        Servers::OpenCode => {
            json!({"type": "local", "command": [p.mcp, args[0], args[1]]})
        }
        Servers::Copilot => {
            json!({"type": "local", "command": p.mcp, "args": args, "tools": ["*"]})
        }
        Servers::Typed | Servers::VsCode => {
            json!({"type": "stdio", "command": p.mcp, "args": args})
        }
        _ => json!({"command": p.mcp, "args": args}),
    };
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

fn edit_toml_servers(
    a: Agent,
    old: &str,
    programs: Option<&Programs>,
) -> Result<(String, bool), String> {
    let mut doc: toml_edit::DocumentMut = old.parse().map_err(|_| "is not valid TOML")?;
    let not_a_table = "`mcp_servers` is not a table";
    let program = match doc.get("mcp_servers") {
        None => None,
        Some(s) => s
            .as_table_like()
            .ok_or(not_a_table)?
            .get(SERVER)
            .map(|e| e.get("command").and_then(|c| c.as_str()).unwrap_or("")),
    };
    if program.is_some_and(|p| !is_ours(p)) {
        return Ok((old.to_owned(), true));
    }
    let have = program.is_some();
    if !have && programs.is_none() {
        return Ok((old.to_owned(), false));
    }
    let servers = doc
        .entry("mcp_servers")
        .or_insert_with(|| {
            let mut t = toml_edit::Table::new();
            t.set_implicit(true);
            toml_edit::Item::Table(t)
        })
        .as_table_like_mut()
        .ok_or(not_a_table)?;
    let Some(p) = programs else {
        servers.remove(SERVER);
        if servers.is_empty() {
            doc.remove("mcp_servers");
        }
        return Ok((doc.to_string(), false));
    };
    if !have {
        servers.insert(SERVER, toml_edit::table());
    }
    let entry = servers
        .get_mut(SERVER)
        .and_then(|e| e.as_table_like_mut())
        .ok_or("the locksmith server is not a table")?;
    if entry.get("command").and_then(|c| c.as_str()) != Some(&p.mcp) {
        entry.insert("command", toml_edit::value(p.mcp.as_str()));
    }
    let args = Programs::args(a);
    let same = entry
        .get("args")
        .and_then(|v| v.as_array())
        .is_some_and(|v| v.iter().map(|x| x.as_str().unwrap_or("")).eq(args));
    if !same {
        entry.insert("args", toml_edit::value(toml_edit::Array::from_iter(args)));
    }
    Ok((doc.to_string(), false))
}

fn is_ours(program: &str) -> bool {
    Path::new(program)
        .file_name()
        .is_some_and(|n| n == MCP_PROGRAM)
}

/// Claude Code rewrites `~/.claude.json` all the time, under a lock that is a folder beside it.
/// Taking the same lock keeps our change and its own from undoing each other.
fn edit_mcp(
    a: Agent,
    path: &Path,
    f: impl FnMut(&str) -> Result<String, String>,
) -> Result<bool, String> {
    if a != Agent::ClaudeCode {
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

struct Lock(PathBuf);

impl Lock {
    /// A lock this old was left behind by a program that died (the agent's own limit).
    const STALE: Duration = Duration::from_secs(10);

    fn take(path: PathBuf) -> Result<Lock, String> {
        for _ in 0..20 {
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Lock(path)),
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
                Err(e) => return Err(said("lock the file", &e)),
            }
            let age = fs::metadata(&path)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok());
            if age.is_some_and(|a| a > Self::STALE) {
                let _ = fs::remove_dir(&path);
            } else {
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        Err("the agent is writing to it now".into())
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = fs::remove_dir(&self.0);
    }
}

// ---- files ----------------------------------------------------------------------------------

fn said(what: &str, e: &std::io::Error) -> String {
    format!("cannot {what}: {}", e.kind())
}

/// The file's text, `None` when there is no such file.
fn read(path: &Path) -> Result<Option<String>, String> {
    match fs::read_to_string(path) {
        Ok(t) => Ok(Some(t)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(said("read the file", &e)),
    }
}

fn delete(path: &Path) -> Result<bool, String> {
    fs::remove_file(path)
        .map(|()| true)
        .map_err(|e| said("delete the file", &e))
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(suffix);
    p.into()
}

/// Where the file really is: people keep their settings in another folder and link to them.
fn real(path: &Path) -> Result<PathBuf, String> {
    match path.symlink_metadata() {
        Ok(m) if m.is_symlink() => {
            fs::canonicalize(path).map_err(|_| "is a link to a file that does not exist".into())
        }
        _ => Ok(path.to_owned()),
    }
}

/// Replace the file's text with what `f` makes of it. `false` when that is the same text. `f` runs
/// again when somebody else wrote the file meanwhile.
fn edit(
    path: &Path,
    mode_if_new: u32,
    mut f: impl FnMut(&str) -> Result<String, String>,
) -> Result<bool, String> {
    for _ in 0..5 {
        let old = read(path)?;
        let new = f(old.as_deref().unwrap_or(""))?;
        if new == old.as_deref().unwrap_or("") {
            return Ok(false);
        }
        let target = real(path)?;
        let temp = write_beside(&target, &new, mode_if_new)?;
        if read(path)? != old {
            let _ = fs::remove_file(&temp);
            continue;
        }
        return fs::rename(&temp, &target).map(|()| true).map_err(|e| {
            let _ = fs::remove_file(&temp);
            said("replace the file", &e)
        });
    }
    Err("another program keeps writing to it".into())
}

/// The new text in a hidden file in the same folder, with the permissions of the one it replaces.
fn write_beside(target: &Path, text: &str, mode_if_new: u32) -> Result<PathBuf, String> {
    let dir = target.parent().ok_or("has no folder")?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| said("make its folder", &e))?;
    let mode = fs::metadata(target).map_or(mode_if_new, |m| m.permissions().mode() & 0o7777);
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let temp = dir.join(format!(".locksmith-{}-{nonce}.tmp", std::process::id()));
    let write = || {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        file.write_all(text.as_bytes())?;
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        file.sync_all()
    };
    write().map_err(|e| {
        let _ = fs::remove_file(&temp);
        said("write the file", &e)
    })?;
    Ok(temp)
}

fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

// ---- JSON with comments -----------------------------------------------------------------------

fn parse(text: &str) -> Result<(CstRootNode, CstObject), String> {
    // The parser's own message can quote the file, so it is not passed on.
    let root =
        CstRootNode::parse(text, &ParseOptions::default()).map_err(|_| "is not valid JSON")?;
    let top = root
        .object_value_or_create()
        .ok_or("is not a JSON object")?;
    Ok((root, top))
}

fn object_in(o: &CstObject, key: &str) -> Result<CstObject, String> {
    o.object_value_or_create(key)
        .ok_or_else(|| format!("`{key}` is not an object"))
}

fn input(v: &Value) -> CstInputValue {
    match v {
        Value::Null => CstInputValue::Null,
        Value::Bool(b) => CstInputValue::Bool(*b),
        Value::Number(n) => CstInputValue::Number(n.to_string()),
        Value::String(s) => CstInputValue::String(s.clone()),
        Value::Array(a) => CstInputValue::Array(a.iter().map(input).collect()),
        Value::Object(o) => {
            CstInputValue::Object(o.iter().map(|(k, v)| (k.clone(), input(v))).collect())
        }
    }
}

#[cfg(test)]
mod tests;
