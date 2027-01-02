//! What an agent calls before and after each of its tools. It writes down what was asked and never answers with
//! anything that could stop or change the agent's work; blocking is the job of the free `smith hook`.
use crate::Fail;
use crate::place::{Place, home_folder};
use agent_audit_core::{Act, Row, hooks, store};
use serde_json::{Map, Value, json};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

mod antigravity;

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64)
}

fn parent() -> u32 {
    #[cfg(unix)]
    return std::os::unix::process::parent_id();
    #[cfg(not(unix))]
    0
}

/// A tool call. Every problem is a line on standard error and success for the agent.
pub fn called(place: &Place, agent: &str, event: &str) {
    #[cfg(target_os = "linux")]
    crate::start::again(place);
    let mut input = String::new();
    let read = std::io::stdin().take(8 << 20).read_to_string(&mut input);
    if let Err(e) = read
        .map_err(Fail::from)
        .and_then(|_| write(place, agent, event, &input))
    {
        eprintln!("locksmith-agent-audit: this tool call was not recorded: {e}");
    }
    print!("{}", reply(agent, event));
}

/// "Go on" in the words of the agents that want an answer.
fn reply(agent: &str, event: &str) -> &'static str {
    match (agent, event) {
        ("cline", _) => r#"{"cancel":false}"#,
        ("cursor", "beforeSubmitPrompt") => r#"{"continue":true}"#,
        ("cursor" | "antigravity", _) => "{}",
        _ => "",
    }
}

fn write(place: &Place, agent: &str, event: &str, input: &str) -> Result<(), Fail> {
    let agent = hooks::AGENTS
        .iter()
        .find(|a| a.0 == agent)
        .ok_or("unknown agent")?
        .0;
    let acts = if agent == "antigravity" {
        hooks::read(
            agent,
            event,
            &antigravity::with_lines(event, input.to_owned()),
        )
    } else {
        hooks::read(agent, event, input)
    };
    let session = match acts.first() {
        Some(
            Act::Call { session, .. }
            | Act::Answer { session, .. }
            | Act::Prompt { session, .. }
            | Act::Reply { session, .. },
        ) => session.clone(),
        _ => return Ok(()),
    };
    let folder = place.calls(None).ok_or("no home folder")?;
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(&folder)?;
    let safe: String = session
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '_'
            }
        })
        .take(80)
        .collect();
    let file = folder.join(format!(
        "{agent}-{}.jsonl",
        if safe.is_empty() { "session" } else { &safe }
    ));
    let (t, pid, ppid) = (now(), std::process::id(), parent());
    store::append(
        &file,
        acts.into_iter()
            .map(|act| Row {
                t,
                pid,
                ppid,
                linked: false,
                act,
            })
            .collect(),
    )?;
    Ok(())
}

pub fn list() {
    for (a, _) in hooks::AGENTS {
        println!(
            "{a}{}",
            if user_file(a, Path::new("")).is_some() {
                ""
            } else {
                "   (needs --project FOLDER)"
            }
        );
    }
}

/// The agent's own settings for every project of this person.
fn user_file(agent: &str, home: &Path) -> Option<PathBuf> {
    Some(home.join(match agent {
        "claude-code" => ".claude/settings.json",
        "codex" => ".codex/hooks.json",
        "gemini-cli" => ".gemini/settings.json",
        "cursor" => ".cursor/hooks.json",
        "opencode" => ".config/opencode/plugins/locksmith-agent-audit.js",
        "cline" => ".cline/hooks",
        "antigravity" => ".gemini/config/hooks.json",
        _ => return None,
    }))
}

fn project_file(agent: &str, project: &Path) -> Option<PathBuf> {
    Some(project.join(match agent {
        "claude-code" => ".claude/settings.json",
        "codex" => ".codex/hooks.json",
        "gemini-cli" => ".gemini/settings.json",
        "cursor" => ".cursor/hooks.json",
        "copilot" => ".github/hooks/locksmith-agent-audit.json",
        "cline" => ".clinerules/hooks",
        "opencode" => ".opencode/plugins/locksmith-agent-audit.js",
        "kiro" => ".kiro/hooks/locksmith-agent-audit.json",
        "windsurf" => ".devin/hooks.v1.json",
        "antigravity" => ".agents/hooks.json",
        _ => return None,
    }))
}

/// Where an administrator sets an agent up for every person of the computer. `root` is `/`, or a test's folder.
#[cfg(target_os = "linux")]
fn everyones_file(agent: &str, root: &Path) -> Option<PathBuf> {
    Some(root.join(match agent {
        "claude-code" => "etc/claude-code/managed-settings.d/50-locksmith-agent-audit.json",
        "codex" => "etc/codex/hooks.json",
        "gemini-cli" => "etc/gemini-cli/settings.json",
        "copilot" => "etc/github-copilot/policy.d/50-locksmith-agent-audit.json",
        "cursor" => "etc/cursor/hooks.json",
        "opencode" => "etc/opencode/plugins/locksmith-agent-audit.js",
        _ => return None,
    }))
}
#[cfg(target_os = "macos")]
fn everyones_file(agent: &str, root: &Path) -> Option<PathBuf> {
    Some(root.join(match agent {
        "claude-code" => {
            "Library/Application Support/ClaudeCode/managed-settings.d/50-locksmith-agent-audit.json"
        }
        "codex" => "etc/codex/hooks.json",
        "gemini-cli" => "Library/Application Support/GeminiCli/settings.json",
        "copilot" => "etc/github-copilot/policy.d/50-locksmith-agent-audit.json",
        "cursor" => "Library/Application Support/Cursor/hooks.json",
        "opencode" => "Library/Application Support/opencode/plugins/locksmith-agent-audit.js",
        _ => return None,
    }))
}
/// The hook's command is written for a Unix shell.
#[cfg(windows)]
fn everyones_file(_: &str, _: &Path) -> Option<PathBuf> {
    None
}

/// With the always-on recorder: the agents that have settings for the whole computer tell every person's tool calls,
/// with nothing to set up or to accept for that person. A file that cannot be read or written is left as it is.
pub fn for_everyone(root: &Path) {
    let mut told = vec![];
    for (agent, events) in hooks::AGENTS {
        let Some(file) = everyones_file(agent, root) else {
            continue;
        };
        let done = write_to(agent, events, &file, &program()).and_then(|()| listed(&file, true));
        match done {
            Ok(()) => told.push(*agent),
            Err(e) => eprintln!("{agent}: tool calls are not recorded: {e}"),
        }
    }
    if !told.is_empty() {
        println!(
            "Tool calls of these agents are recorded too, from their next start: {}.",
            told.join(", ")
        );
    }
}

/// Agents that only read a person's own settings are set up for each person who uses them already. It is done as that
/// person: an administrator who writes in a folder of theirs could be led to any other file by a link.
#[cfg(unix)]
pub fn for_each_person(program: &Path) {
    use std::os::unix::process::CommandExt;
    for (uid, gid, home) in people() {
        for (agent, folders) in [
            ("cline", &[".cline"][..]),
            ("antigravity", &antigravity::FOLDERS[..]),
        ] {
            if !folders.iter().any(|f| home.join(f).is_dir()) {
                continue;
            }
            let mut c = std::process::Command::new(program);
            c.args(["hooks", "install", agent])
                .env("HOME", &home)
                .current_dir("/")
                .uid(uid)
                .gid(gid);
            if !c.status().is_ok_and(|s| s.success()) {
                eprintln!("{agent}: tool calls in {} are not recorded", home.display());
            }
        }
    }
}

#[cfg(target_os = "macos")]
pub fn people() -> Vec<(u32, u32, PathBuf)> {
    use std::os::unix::fs::MetadataExt;
    let homes = std::fs::read_dir("/Users").into_iter().flatten().flatten();
    homes
        .filter_map(|f| Some((f.metadata().ok()?, f.path())))
        .filter(|(m, _)| m.is_dir() && m.uid() > 500)
        .map(|(m, home)| (m.uid(), m.gid(), home))
        .collect()
}
#[cfg(all(unix, not(target_os = "macos")))]
fn people() -> Vec<(u32, u32, PathBuf)> {
    let all = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    all.lines().filter_map(person).collect()
}

/// A line of `/etc/passwd`: the account and home folder of a person, not of a service.
#[cfg(all(unix, not(target_os = "macos")))]
fn person(line: &str) -> Option<(u32, u32, PathBuf)> {
    let f: Vec<_> = line.split(':').collect();
    let (uid, gid) = (f.get(2)?.parse().ok()?, f.get(3)?.parse().ok()?);
    let home = PathBuf::from(f.get(5)?);
    ((1000..60_000).contains(&uid) && home.is_absolute()).then_some((uid, gid, home))
}

/// Takes out what [`for_everyone`] put in, and nothing else.
pub fn for_nobody(root: &Path) {
    for (agent, events) in hooks::AGENTS {
        let Some(file) = everyones_file(agent, root).filter(|f| f.exists()) else {
            continue;
        };
        if let Err(e) = listed(&file, false).and_then(|()| take_out(events, &file)) {
            eprintln!("{agent}: {} was left as it is: {e}", file.display());
        }
    }
}

/// OpenCode finds a person's plugins by itself, but the ones for the whole computer only when its settings there name
/// them. A person's own list stays: OpenCode joins the two. `file` of another agent needs nothing.
#[cfg_attr(windows, allow(dead_code))]
fn listed(file: &Path, yes: bool) -> Result<(), Fail> {
    if file.extension() != Some("js".as_ref()) {
        return Ok(());
    }
    let settings = file
        .ancestors()
        .nth(2)
        .ok_or("no folder")?
        .join("opencode.json");
    let mut all: Value = match std::fs::read_to_string(&settings) {
        Ok(t) => serde_json::from_str(&t).map_err(|e| format!("{}: {e}", settings.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => json!({}),
        Err(e) => return Err(e.into()),
    };
    let top = all.as_object_mut().ok_or("settings of another shape")?;
    let list = top.entry("plugin").or_insert(json!([]));
    let list = list.as_array_mut().ok_or("settings of another shape")?;
    let url = json!(format!(
        "file://{}",
        file.to_string_lossy().replace(' ', "%20")
    ));
    list.retain(|p| *p != url);
    if yes {
        list.push(url);
    } else if list.is_empty() {
        top.remove("plugin");
    }
    if all == json!({}) {
        let _ = std::fs::remove_file(settings);
        return Ok(());
    }
    Ok(save(&settings, format!("{all:#}\n"))?)
}

fn take_out(events: &[&str], file: &Path) -> Result<(), Fail> {
    if file.to_string_lossy().contains("locksmith-agent-audit") {
        return Ok(std::fs::remove_file(file)?);
    }
    let mut all: Value = serde_json::from_str(&std::fs::read_to_string(file)?)?;
    if let Some(h) = all.get_mut("hooks").and_then(Value::as_object_mut) {
        for e in events {
            if let Some(list) = h.get_mut(*e).and_then(Value::as_array_mut) {
                list.retain(|x| !ours(x));
            }
        }
        h.retain(|_, v| v != &json!([]));
    }
    if all == json!({"hooks": {}}) {
        return Ok(std::fs::remove_file(file)?);
    }
    Ok(save(file, format!("{all:#}\n"))?)
}

const NAME: &str = "locksmith-agent-audit";

/// The program with its folder, for settings of this computer. With only a name, an agent could put another program of
/// that name first in its path. Settings of a project go to other computers, so they have the name.
fn program() -> String {
    let installed = Some(crate::service::program_here()).filter(|p| p.exists());
    installed
        .or_else(|| std::env::current_exe().ok())
        .and_then(|p| safe(&p, cfg!(windows)))
        .unwrap_or_else(|| NAME.into())
}

/// The name as every shell reads it. Folders of Windows have spaces, so it is in quotes there, and its shells and Git's
/// all take the slash of the others.
fn safe(program: &Path, windows: bool) -> Option<String> {
    let s = program.to_string_lossy();
    let (s, name, more) = if windows {
        (s.replace('\\', "/"), format!("{NAME}.exe"), "/._-: ()~")
    } else {
        (s.into_owned(), NAME.into(), "/._-")
    };
    let whole = s.starts_with('/') || windows && s.get(1..3) == Some(":/");
    // Letters of every language are no signs of a shell.
    let plain = |c: char| {
        c.is_ascii_alphanumeric()
            || more.contains(c)
            || windows && !c.is_ascii() && c.is_alphabetic()
    };
    (whole && s.rsplit('/').next() == Some(name.as_str()) && s.chars().all(plain)).then_some(s)
}

/// If the recorder was removed, the agent goes on without it. On Windows each agent has another shell for its hooks and a
/// program that is not there is an error, which none of them stops for.
fn command(program: &str, agent: &str, event: &str, windows: bool) -> String {
    match (windows, agent) {
        (false, _) => {
            format!(
                "command -v {program} >/dev/null 2>&1 || exit 0; {program} hook {agent} {event}"
            )
        }
        // PowerShell runs a name in quotes only after `&`.
        (true, "gemini-cli" | "copilot") => format!("& \"{program}\" hook {agent} {event}"),
        // Codex takes PowerShell or `cmd`, whichever the computer has. This says the same in both. PowerShell leaves out
        // quotes it does not need, and `cmd` only knows the other slash then.
        (true, "codex") => {
            let program = program.replace('/', "\\");
            format!("cmd /d /c call \"{program}\" hook {agent} {event}")
        }
        // It hands this to `cmd` itself.
        (true, "antigravity") => {
            let program = program.replace('/', "\\");
            format!("call \"{program}\" hook {agent} {event}")
        }
        (true, _) => format!("\"{program}\" hook {agent} {event}"),
    }
}

/// The agent that someone means: what people type is the name of its command.
pub(crate) fn meant(agent: &str) -> &str {
    match agent {
        "claude" => "claude-code",
        "gemini" => "gemini-cli",
        "agy" => "antigravity",
        a => a,
    }
}

/// Adds the hook to the agent's settings and leaves everything else in them as it was.
pub fn install(agent: &str, project: Option<&str>) -> Result<(), Fail> {
    let agent = meant(agent);
    let (agent, events) = hooks::AGENTS
        .iter()
        .find(|a| a.0 == agent)
        .ok_or("unknown agent; see `locksmith-agent-audit hooks list`")?;
    let file = match project {
        Some(p) => project_file(agent, Path::new(p)),
        None => user_file(agent, &home_folder().ok_or("no home folder")?),
    }
    .ok_or("this agent has its hooks in a project: add --project FOLDER")?;
    let program = project.map_or_else(program, |_| NAME.into());
    write_to(agent, events, &file, &program)?;
    println!(
        "{agent}: tool calls are recorded from its next start ({})",
        file.display()
    );
    if *agent == "codex" {
        println!("Open Codex once and accept the new hook with /hooks: until then Codex skips it.");
    }
    Ok(())
}

fn write_to(agent: &str, events: &[&str], file: &Path, program: &str) -> Result<(), Fail> {
    match agent {
        "cline" => cline(file, events, program)?,
        "opencode" => save(file, OPENCODE.replace("COMMAND", program))?,
        _ => {
            let old = match std::fs::read_to_string(file) {
                Ok(t) => serde_json::from_str(&t).map_err(|e| {
                    format!(
                        "{} is not valid JSON, so it was left alone: {e}",
                        file.display()
                    )
                })?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => json!({}),
                Err(e) => return Err(e.into()),
            };
            save(
                file,
                format!("{:#}\n", merged(agent, events, old, program)?),
            )?;
        }
    }
    Ok(())
}

fn merged(agent: &str, events: &[&str], mut file: Value, program: &str) -> Result<Value, Fail> {
    let odd = || {
        Fail::from("the settings have a shape this version does not know, so they were left alone")
    };
    let top = file.as_object_mut().ok_or_else(odd)?;
    if agent == "antigravity" {
        antigravity::add(top, events, program, cfg!(windows));
        return Ok(file);
    }
    if agent == "kiro" {
        top.entry("version").or_insert(json!("v1"));
        let list = top
            .entry("hooks")
            .or_insert(json!([]))
            .as_array_mut()
            .ok_or_else(odd)?;
        list.retain(|h| !ours(h));
        list.extend(events.iter().map(|e| {
            json!({"name": format!("locksmith-agent-audit {e}"), "trigger": e, "matcher": "", "enabled": true, "timeout": 10,
                "action": {"type": "command", "command": command(program, agent, e, cfg!(windows))}})
        }));
        return Ok(file);
    }
    if matches!(agent, "cursor" | "copilot") {
        top.entry("version").or_insert(json!(1));
    }
    let all: &mut Map<String, Value> = if agent == "windsurf" {
        top
    } else {
        top.entry("hooks")
            .or_insert(json!({}))
            .as_object_mut()
            .ok_or_else(odd)?
    };
    for e in events {
        let c = command(program, agent, e, cfg!(windows));
        let entry = match agent {
            "cursor" => json!({"command": c, "timeout": 10}),
            "copilot" => {
                let shell = if cfg!(windows) { "powershell" } else { "bash" };
                json!({"type": "command", shell: c, "timeoutSec": 10})
            }
            // Gemini counts in milliseconds.
            "gemini-cli" => {
                json!({"hooks": [{"type": "command", "name": "locksmith-agent-audit", "command": c, "timeout": 10000}]})
            }
            _ => json!({"hooks": [{"type": "command", "command": c, "timeout": 10}]}),
        };
        let list = all
            .entry(*e)
            .or_insert(json!([]))
            .as_array_mut()
            .ok_or_else(odd)?;
        list.retain(|h| !ours(h));
        list.push(entry);
    }
    Ok(file)
}

fn ours(h: &Value) -> bool {
    let h = h.to_string().replace(".exe", "").replace("\\\"", "");
    h.contains("locksmith-agent-audit hook ")
}

/// Cline has no shell on Windows, but it has Node, which it finds by the first line.
const CLINE_ON_WINDOWS: &str = r#"#!/usr/bin/env node
// Runs `locksmith-agent-audit hook cline EVENT`, which writes the tool call down and never blocks it.
import("node:child_process").then(({ spawnSync }) => {
  spawnSync("PROGRAM", ["hook", "cline", "EVENT"], { stdio: ["inherit", "ignore", "ignore"], windowsHide: true });
  console.log('{"cancel":false}');
});
"#;

/// Cline runs one script file per event. One that is there already belongs to somebody: ours is called from its start.
fn cline(folder: &Path, events: &[&str], program: &str) -> Result<(), Fail> {
    for e in events {
        let file = folder.join(e);
        // It can be a program of any kind. One that cannot be read must not be lost.
        let old = match std::fs::read(&file) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => vec![],
            Err(e) => return Err(format!("{}: {e}", file.display()).into()),
        };
        // Another program may have put its own script in front of ours, which it still calls. Two that do so must not
        // wrap each other for ever.
        let before = format!("{e}.before-");
        let wrapped = std::fs::read_dir(folder).into_iter().flatten().flatten();
        let wrapped = wrapped
            .filter(|f| f.file_name().to_string_lossy().starts_with(&before))
            .filter_map(|f| std::fs::read(f.path()).ok());
        if std::iter::once(old.clone())
            .chain(wrapped)
            .any(|t| String::from_utf8_lossy(&t).contains("locksmith-agent-audit hook "))
        {
            continue;
        }
        if cfg!(windows) {
            if !old.is_empty() {
                return Err(
                    format!("{} is somebody's, so it was left alone", file.display()).into(),
                );
            }
            let text = CLINE_ON_WINDOWS.replace("EVENT", e);
            save(&file, text.replace("PROGRAM", program))?;
            continue;
        }
        // The input can only be read once: keep it, give it to the recorder, then to the script that was there.
        let ours = "#!/bin/sh\nINPUT=$(cat)\nif command -v PROGRAM >/dev/null 2>&1; then\n  printf '%s' \"$INPUT\" | PROGRAM hook cline EVENT >/dev/null\nfi\n".replace("EVENT", e).replace("PROGRAM", program);
        let text = if old.is_empty() {
            format!("{ours}printf '{{\"cancel\":false}}'\n")
        } else {
            // A script that was kept before is never written over.
            let name = (0..)
                .map(|n| match n {
                    0 => format!("{e}.before-locksmith-agent-audit"),
                    n => format!("{e}.before-locksmith-agent-audit-{n}"),
                })
                .find(|n| !folder.join(n).exists())
                .unwrap_or_default();
            let kept = folder.join(&name);
            save(&kept, &old)?;
            runnable(&kept)?;
            format!("{ours}printf '%s' \"$INPUT\" | \"$(dirname \"$0\")/{name}\"\n")
        };
        save(&file, &text)?;
        runnable(&file)?;
    }
    Ok(())
}

fn runnable(_file: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    std::fs::set_permissions(_file, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
    Ok(())
}

fn keep_owner(new: &Path, old: &std::fs::Metadata) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::os::unix::fs::chown(new, Some(old.uid()), Some(old.gid()))?;
    }
    std::fs::set_permissions(new, old.permissions())
}

/// A new file, never one that waits there or a link to another, and until it is done for its owner only.
fn whole(new: &Path, text: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    store::create_private(new)?.write_all(text)
}

/// Settings that were not there before are no secret, and those for everyone must be read by everyone.
fn readable(_file: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    std::fs::set_permissions(_file, std::os::unix::fs::PermissionsExt::from_mode(0o644))?;
    Ok(())
}

fn save(file: &Path, text: impl AsRef<[u8]>) -> std::io::Result<()> {
    if let Some(d) = file.parent() {
        std::fs::create_dir_all(d)?;
    }
    // Whole or not at all: half a settings file would stop the agent. A link into somebody's dotfiles stays one.
    let file = std::fs::canonicalize(file).unwrap_or_else(|_| file.into());
    let mut name = file.file_name().unwrap_or_default().to_owned();
    name.push(format!(".{}.tmp", std::process::id()));
    let new = file.with_file_name(name);
    let done = whole(&new, text.as_ref())
        .and_then(|()| match std::fs::metadata(&file) {
            Ok(m) => keep_owner(&new, &m),
            Err(_) => readable(&new),
        })
        .and_then(|()| std::fs::rename(&new, &file));
    if done.is_err() {
        let _ = std::fs::remove_file(&new);
    }
    done
}

const OPENCODE: &str = r#"// Written by locksmith-agent-audit. Records which tool was called; it never blocks.
import { spawn } from "node:child_process";

// Not `spawnSync`: it holds all of OpenCode while it waits, and once it never came back.
const tell = (event, about) =>
  new Promise((goOn) => {
    const late = setTimeout(goOn, 10000);
    const over = () => (clearTimeout(late), goOn());
    try {
      const hook = spawn("COMMAND", ["hook", "opencode", event], { stdio: ["pipe", "ignore", "ignore"], windowsHide: true });
      hook.on("error", over).on("exit", over);
      hook.stdin.on("error", () => {}).end(JSON.stringify(about));
    } catch {
      over();
    }
  });

export const LocksmithAgentAudit = async () => ({
  // The commands of a tool say which call they are for.
  "shell.env": async (input, output) => {
    if (input.callID) output.env.LOCKSMITH_TOOL_CALL_ID = input.callID;
  },
  "tool.execute.before": async (input, output) => tell("tool.execute.before", { ...input, args: output.args }),
  "tool.execute.after": async (input, output) =>
    tell("tool.execute.after", { tool: input.tool, sessionID: input.sessionID, callID: input.callID, output: output.output, metadata: output.metadata }),
});
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_call_and_its_answer_are_written_down() {
        let d = tempfile::tempdir().unwrap();
        let p = Place::new(d.path().to_str().map(String::from));
        write(&p, "codex", "PreToolUse", r#"{"session_id":"../a/b","tool_name":"Bash","tool_input":{"command":"make"},"tool_use_id":"1"}"#).unwrap();
        write(
            &p,
            "codex",
            "PostToolUse",
            r#"{"session_id":"../a/b","tool_name":"Bash","tool_response":{},"tool_use_id":"1"}"#,
        )
        .unwrap();
        let l = store::load(&d.path().join("calls/codex-___a_b.jsonl")).unwrap();
        assert_eq!((l.rows.len(), l.check), (2, store::Check::Open));
        assert!(write(&p, "nobody", "PreToolUse", "{}").is_err());
        write(&p, "codex", "SessionStart", "{}").unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_settings_file_keeps_its_mode_and_a_link_stays_a_link() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let (real, link) = (d.path().join("dots.json"), d.path().join("settings.json"));
        std::fs::write(&real, "{}").unwrap();
        std::fs::set_permissions(&real, PermissionsExt::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        save(&link, "{\"a\":1}").unwrap();
        assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
        assert_eq!(std::fs::read_to_string(&real).unwrap(), "{\"a\":1}");
        let mode = std::fs::metadata(&real).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 2);
    }

    #[test]
    fn a_hook_never_answers_with_a_block() {
        for (a, events) in hooks::AGENTS {
            for e in *events {
                let r = reply(a, e);
                assert!(
                    !["deny", "block", "true}\n"].iter().any(|w| r.contains(w))
                        && !r.contains(r#""cancel":true"#),
                    "{a} {e}: {r}"
                );
                assert!(command(NAME, a, e, false).contains("|| exit 0;"));
            }
        }
    }

    #[test]
    fn installing_twice_changes_nothing_and_keeps_what_was_there() {
        for (a, events) in hooks::AGENTS
            .iter()
            .filter(|a| !matches!(a.0, "cline" | "opencode"))
        {
            let d = tempfile::tempdir().unwrap();
            let p = d.path().to_str();
            let file = project_file(a, d.path()).unwrap();
            let theirs = match *a {
                "kiro" => json!({"hooks": [{"name": "mine"}], "version": "v1"}),
                "windsurf" => json!({"PreToolUse": [{"hooks": [{"command": "mine"}]}]}),
                _ => json!({"other": 1, "hooks": {events[0]: [{"command": "mine"}]}}),
            };
            save(&file, theirs.to_string()).unwrap();
            install(a, p).unwrap();
            let once = std::fs::read_to_string(&file).unwrap();
            install(a, p).unwrap();
            assert_eq!(std::fs::read_to_string(&file).unwrap(), once, "{a}");
            assert!(once.contains("mine"), "{a}");
            for e in *events {
                assert_eq!(
                    // On Windows the program's name is in quotes.
                    once.replace("\\\"", "")
                        .matches(&format!("locksmith-agent-audit hook {a} {e}\""))
                        .count(),
                    1,
                    "{a} {e}"
                );
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn everyone_is_set_up_at_once_and_taken_out_again() {
        let d = tempfile::tempdir().unwrap();
        let of = |a| everyones_file(a, d.path()).unwrap();
        let theirs = json!({"other": 1, "hooks": {"BeforeTool": [{"command": "mine"}]}});
        save(&of("gemini-cli"), theirs.to_string()).unwrap();
        save(&of("codex"), "not JSON").unwrap();
        let settings = of("opencode")
            .ancestors()
            .nth(2)
            .unwrap()
            .join("opencode.json");
        save(&settings, r#"{"share": "disabled", "plugin": ["mine"]}"#).unwrap();
        let named = || -> Value {
            serde_json::from_str(&std::fs::read_to_string(&settings).unwrap()).unwrap()
        };
        for_everyone(d.path());
        for_everyone(d.path());
        let text = |a| std::fs::read_to_string(of(a)).unwrap();
        for a in ["claude-code", "gemini-cli", "copilot"] {
            assert!(text(a).contains(&format!("locksmith-agent-audit hook {a} ")));
        }
        assert!(text("opencode").contains("locksmith-agent-audit"));
        let plugins = named()["plugin"].as_array().unwrap().clone();
        assert_eq!((plugins.len(), &plugins[0]), (2, &json!("mine")));
        let url = plugins[1].as_str().unwrap();
        assert!(url.starts_with("file:///") && !url.contains(' '), "{url}");
        assert_eq!(text("codex"), "not JSON");
        for_nobody(d.path());
        assert_eq!(named(), json!({"share": "disabled", "plugin": ["mine"]}));
        assert!(!of("claude-code").exists() && !of("opencode").exists());
        assert_eq!(
            serde_json::from_str::<Value>(&text("gemini-cli")).unwrap(),
            theirs
        );
        // A file with nothing else in it goes too.
        std::fs::remove_file(of("codex")).unwrap();
        std::fs::remove_file(&settings).unwrap();
        for_everyone(d.path());
        assert!(of("codex").exists() && settings.exists());
        for_nobody(d.path());
        assert!(!of("codex").exists() && !settings.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn people_are_told_from_services() {
        let dev = person("dev:x:1000:1001:Dev,,,:/home/dev:/bin/bash").unwrap();
        assert_eq!(dev, (1000, 1001, "/home/dev".into()));
        assert_eq!(person("root:x:0:0:root:/root:/bin/bash"), None);
        assert_eq!(
            person("nobody:x:65534:65534:nobody:/nonexistent:/bin/sh"),
            None
        );
        assert_eq!(person("broken:x:1000"), None);
    }

    #[test]
    fn settings_it_cannot_read_are_left_alone() {
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join(".codex/hooks.json");
        for bad in ["{ // a comment\n}", r#"{"hooks": 3}"#, "[]"] {
            save(&file, bad).unwrap();
            assert!(install("codex", d.path().to_str()).is_err());
            assert_eq!(std::fs::read_to_string(&file).unwrap(), bad);
        }
        assert!(install("nobody", None).is_err());
        assert!(user_file("kiro", Path::new("/")).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn a_cline_script_that_was_there_still_decides() {
        let d = tempfile::tempdir().unwrap();
        let folder = d.path().join(".clinerules/hooks");
        save(
            &folder.join("PreToolUse"),
            "#!/bin/sh\ncat; echo ' theirs'\n",
        )
        .unwrap();
        install("cline", d.path().to_str()).unwrap();
        install("cline", d.path().to_str()).unwrap();
        let run = |e: &str| {
            use std::io::Write;
            let mut c = std::process::Command::new(folder.join(e))
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            c.stdin.take().unwrap().write_all(b"{}").unwrap();
            String::from_utf8(c.wait_with_output().unwrap().stdout).unwrap()
        };
        assert_eq!(run("PreToolUse"), "{} theirs\n");
        assert_eq!(run("PostToolUse"), r#"{"cancel":false}"#);

        // Another program put itself in front, and still calls ours: leave it so.
        let file = folder.join("PreToolUse");
        std::fs::rename(&file, folder.join("PreToolUse.before-another")).unwrap();
        save(&file, "#!/bin/sh\nexit 0\n").unwrap();
        install("cline", d.path().to_str()).unwrap();
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            "#!/bin/sh\nexit 0\n"
        );
        // It is gone, and somebody wrote a new script: both old ones stay.
        std::fs::remove_file(folder.join("PreToolUse.before-another")).unwrap();
        install("cline", d.path().to_str()).unwrap();
        let kept = |n: &str| std::fs::read_to_string(folder.join(n)).unwrap();
        assert!(kept("PreToolUse.before-locksmith-agent-audit").contains("theirs"));
        assert!(kept("PreToolUse.before-locksmith-agent-audit-1").contains("exit 0"));
    }

    #[test]
    fn opencode_gets_a_plugin() {
        let d = tempfile::tempdir().unwrap();
        install("opencode", d.path().to_str()).unwrap();
        let t =
            std::fs::read_to_string(d.path().join(".opencode/plugins/locksmith-agent-audit.js"))
                .unwrap();
        assert!(t.contains(r#"spawn("locksmith-agent-audit""#));
    }

    #[cfg(unix)]
    #[test]
    fn a_cline_program_that_is_no_text_is_kept_whole() {
        let d = tempfile::tempdir().unwrap();
        let folder = d.path().join(".clinerules/hooks");
        let binary = b"\x7fELF\xff\xfe\0";
        save(&folder.join("PreToolUse"), binary).unwrap();
        install("cline", d.path().to_str()).unwrap();
        let kept = folder.join("PreToolUse.before-locksmith-agent-audit");
        assert_eq!(std::fs::read(kept).unwrap(), binary);
        // Nor is something else there written over.
        std::fs::remove_file(folder.join("PostToolUse")).unwrap();
        std::fs::create_dir(folder.join("PostToolUse")).unwrap();
        assert!(install("cline", d.path().to_str()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_file_that_waits_under_the_name_of_the_new_one_is_not_followed() {
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("hooks.json");
        let trap = d
            .path()
            .join(format!("hooks.json.{}.tmp", std::process::id()));
        std::os::unix::fs::symlink(d.path().join("target"), &trap).unwrap();
        assert!(save(&file, "{}").is_err());
        assert!(!d.path().join("target").exists() && !file.exists());
    }

    #[test]
    fn settings_of_this_computer_name_the_program_with_its_folder() {
        let c = command("/opt/a/locksmith-agent-audit", "codex", "Stop", false);
        assert!(c.ends_with("; /opt/a/locksmith-agent-audit hook codex Stop"));
        assert!(ours(&json!({"command": c})));
        // The test's own program has another name.
        assert!(program().trim_end_matches(".exe").ends_with(NAME));
    }

    #[test]
    fn on_windows_every_shell_an_agent_uses_can_run_the_hook() {
        let on = |p: &str, windows| safe(Path::new(p), windows);
        let installed = on(
            r"C:\Program Files\Locksmith\locksmith-agent-audit.exe",
            true,
        )
        .unwrap();
        assert_eq!(
            installed,
            "C:/Program Files/Locksmith/locksmith-agent-audit.exe"
        );
        for (agent, wanted) in [
            ("claude-code", format!("\"{installed}\" hook claude-code E")),
            ("gemini-cli", format!("& \"{installed}\" hook gemini-cli E")),
            (
                "codex",
                r#"cmd /d /c call "C:\Program Files\Locksmith\locksmith-agent-audit.exe" hook codex E"#
                    .into(),
            ),
            (
                "antigravity",
                r#"call "C:\Program Files\Locksmith\locksmith-agent-audit.exe" hook antigravity E"#
                    .into(),
            ),
        ] {
            let c = command(&installed, agent, "E", true);
            assert_eq!(c, wanted);
            assert!(ours(&json!({"command": c})));
        }
        assert!(on(r"C:\Users\José\locksmith-agent-audit.exe", true).is_some());
        for bad in [
            r"C:\a$(x)\locksmith-agent-audit.exe",
            r"C:\a%x%\locksmith-agent-audit.exe",
            r"C:\a\other.exe",
            "locksmith-agent-audit.exe",
        ] {
            assert_eq!(on(bad, true), None, "{bad}");
        }
        assert!(on("/opt/a/locksmith-agent-audit", false).is_some());
        assert_eq!(on("/opt/a b/locksmith-agent-audit", false), None);
    }
}
