//! Which coding agents this computer has, and which run now. Reads only what the user's own
//! account may read: its processes and the usual places programs are installed in.
//!
//! A process's arguments can hold a key, so they are looked at here and never returned.

use crate::{ALL, Agent};
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

/// An agent this computer has.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    pub agent: Agent,
    /// Where it is installed. `None` when it runs from a place we do not know.
    pub program: Option<PathBuf>,
    /// The agent's processes, oldest first. A process that an agent started for its own work does
    /// not count again.
    pub running: Vec<Running>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Running {
    pub pid: u32,
    /// The folder it works in.
    pub folder: Option<PathBuf>,
    /// Seconds since 1970.
    pub started_at: u64,
}

/// Every agent that is installed or runs now, in the order of [`ALL`].
pub fn agents(home: &Path) -> Vec<Found> {
    let mut running = running();
    let path = std::env::var_os("PATH").unwrap_or_default();
    let places = Places::of(home, &path);
    ALL.into_iter()
        .map(|agent| Found {
            agent,
            program: places.find(agent),
            running: running.remove(agent.id()).unwrap_or_default(),
        })
        .filter(|f| f.program.is_some() || !f.running.is_empty())
        .collect()
}

// ---- installed ------------------------------------------------------------------------------

/// The names of the agent's command, the macOS apps and the VS Code extension it comes as.
fn names(
    a: Agent,
) -> (
    &'static [&'static str],
    &'static [&'static str],
    Option<&'static str>,
) {
    match a {
        Agent::ClaudeCode => (&["claude"], &[], Some("anthropic.claude-code-")),
        Agent::Cursor => (&["cursor-agent", "cursor"], &["Cursor"], None),
        Agent::Codex => (&["codex"], &["Codex"], Some("openai.chatgpt-")),
        Agent::GeminiCli => (&["gemini"], &[], None),
        Agent::Copilot => (&["copilot"], &[], Some("github.copilot-chat-")),
        Agent::Windsurf => (&["devin", "windsurf"], &["Devin", "Windsurf"], None),
        Agent::Cline => (&["cline"], &[], Some("saoudrizwan.claude-dev-")),
        Agent::OpenCode => (&["opencode"], &["OpenCode"], None),
        Agent::Kiro => (&["kiro-cli", "kiro"], &["Kiro"], None),
    }
}

struct Places {
    programs: Vec<PathBuf>,
    apps: Vec<PathBuf>,
    extensions: Vec<PathBuf>,
}

impl Places {
    /// An app started from the desktop gets a short `PATH`, without the folders that a shell's
    /// start-up files add, so the usual ones are listed here too.
    fn of(home: &Path, path: &OsStr) -> Places {
        let mut programs: Vec<PathBuf> = std::env::split_paths(path)
            .filter(|p| p.is_absolute())
            .collect();
        programs.extend(
            [
                ".local/bin",
                ".claude/local",
                ".opencode/bin",
                ".npm-global/bin",
                ".bun/bin",
                ".volta/bin",
                ".cargo/bin",
                ".asdf/shims",
                ".local/share/mise/shims",
                ".local/share/pnpm",
                "Library/pnpm",
                "bin",
            ]
            .map(|d| home.join(d)),
        );
        // nvm and fnm keep a folder per Node version.
        for (dir, bin) in [
            (".nvm/versions/node", "bin"),
            (".local/share/fnm/node-versions", "installation/bin"),
            (
                "Library/Application Support/fnm/node-versions",
                "installation/bin",
            ),
        ] {
            programs.extend(children(&home.join(dir)).map(|v| v.join(bin)));
        }
        programs.extend(
            [
                "/opt/homebrew/bin",
                "/usr/local/bin",
                "/home/linuxbrew/.linuxbrew/bin",
                "/usr/bin",
                "/snap/bin",
            ]
            .map(PathBuf::from),
        );
        Places {
            programs,
            apps: vec!["/Applications".into(), home.join("Applications")],
            extensions: [".vscode", ".vscode-insiders", ".cursor", ".windsurf"]
                .map(|d| home.join(d).join("extensions"))
                .into(),
        }
    }

    fn find(&self, a: Agent) -> Option<PathBuf> {
        let (commands, apps, extension) = names(a);
        let app = || {
            let mut all = self
                .apps
                .iter()
                .flat_map(|d| apps.iter().map(move |n| d.join(format!("{n}.app"))));
            all.find(|p| p.is_dir())
        };
        let command = || {
            let mut all = self
                .programs
                .iter()
                .flat_map(|d| commands.iter().map(move |n| d.join(n)));
            all.find(|p| is_program(p))
        };
        let extension = || {
            let start = extension?;
            self.extensions.iter().find_map(|d| {
                children(d).find(|p| {
                    p.file_name()
                        .is_some_and(|n| n.to_string_lossy().starts_with(start))
                })
            })
        };
        app().or_else(command).or_else(extension)
    }
}

fn children(dir: &Path) -> impl Iterator<Item = PathBuf> {
    std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
}

fn is_program(p: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    {
        p.is_file()
    }
}

// ---- running --------------------------------------------------------------------------------

/// What is known of one process while looking.
struct Process {
    parent: Option<u32>,
    agent: Option<Agent>,
    running: Running,
}

fn running() -> HashMap<&'static str, Vec<Running>> {
    let Ok(mut system) = System::new() else {
        return HashMap::new();
    };
    let kind = ProcessRefreshKind::nothing()
        .with_exe(UpdateKind::Always)
        .with_cmd(UpdateKind::Always)
        .with_cwd(UpdateKind::Always)
        .with_user(UpdateKind::Always)
        .without_tasks();
    system.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);
    let me = system
        .process(Pid::from_u32(std::process::id()))
        .and_then(|p| p.user_id());
    let all = system
        .processes()
        .iter()
        .filter(|(_, p)| p.user_id() == me && p.thread_kind().is_none())
        .map(|(pid, p)| Process {
            parent: p.parent().map(Pid::as_u32),
            agent: p.exe().and_then(|exe| agent_of(exe, p.cmd())),
            running: Running {
                pid: pid.as_u32(),
                folder: p.cwd().map(Path::to_owned),
                started_at: p.start_time(),
            },
        });
    group(all)
}

/// The agents' first processes: one that has the same agent above it is part of that one.
fn group(all: impl Iterator<Item = Process>) -> HashMap<&'static str, Vec<Running>> {
    let all: HashMap<u32, Process> = all.map(|p| (p.running.pid, p)).collect();
    let under_itself = |p: &Process| {
        let mut above = p.parent;
        // A parent's id can be used again by a newer process, so the walk could turn in a circle.
        for _ in 0..64 {
            let Some(q) = above.and_then(|id| all.get(&id)) else {
                return false;
            };
            if q.agent == p.agent {
                return true;
            }
            above = q.parent;
        }
        false
    };
    let mut out: HashMap<&'static str, Vec<Running>> = HashMap::new();
    for p in all.values() {
        if let Some(a) = p.agent
            && !under_itself(p)
        {
            out.entry(a.id()).or_default().push(p.running.clone());
        }
    }
    for list in out.values_mut() {
        list.sort_by_key(|r| (r.started_at, r.pid));
    }
    out
}

/// The agent a process is, from its program and, for a script, the script that runs. Text that
/// only mentions an agent (`vim claude.md`) does not make it one.
fn agent_of(exe: &Path, args: &[OsString]) -> Option<Agent> {
    let text = exe.to_string_lossy();
    let name = exe.file_name()?.to_string_lossy();
    // The windows, helpers and background parts of an Electron app.
    if args
        .iter()
        .any(|a| a.to_string_lossy().starts_with("--type="))
        || text.contains(" Helper")
    {
        return None;
    }
    for (part, a) in [
        // The native Claude Code is a file named after its version.
        ("/claude/versions/", Agent::ClaudeCode),
        ("/cursor-agent/versions/", Agent::Cursor),
        ("/Cursor.app/Contents/MacOS/", Agent::Cursor),
        ("/Devin.app/Contents/MacOS/", Agent::Windsurf),
        ("/Windsurf.app/Contents/MacOS/", Agent::Windsurf),
        ("/Kiro.app/Contents/MacOS/", Agent::Kiro),
        ("/OpenCode.app/Contents/MacOS/", Agent::OpenCode),
        ("/Codex.app/Contents/MacOS/", Agent::Codex),
    ] {
        if text.contains(part) {
            return Some(a);
        }
    }
    if let Some(a) = by_command(&name) {
        return Some(a);
    }
    let runtime = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    if !matches!(runtime, "node" | "bun" | "deno") {
        return None;
    }
    // The script is the first argument that is not an option of the runtime.
    let script = args
        .iter()
        .skip(1)
        .map(|a| a.to_string_lossy())
        .find(|a| !a.starts_with('-') && a != "run")?;
    for (part, a) in [
        ("/@anthropic-ai/claude-code/", Agent::ClaudeCode),
        ("/@openai/codex/", Agent::Codex),
        ("/@google/gemini-cli/", Agent::GeminiCli),
        ("/@github/copilot/", Agent::Copilot),
        ("/opencode-ai/", Agent::OpenCode),
        ("/node_modules/cline/", Agent::Cline),
    ] {
        if script.contains(part) {
            return Some(a);
        }
    }
    // Started through its link in a `bin` folder.
    let script = Path::new(script.as_ref());
    if script.parent()?.file_name()? == "bin" || script.parent()?.file_name()? == ".bin" {
        return by_command(&script.file_name()?.to_string_lossy());
    }
    None
}

/// The agent whose program has this file name.
fn by_command(name: &str) -> Option<Agent> {
    Some(match name {
        "claude" => Agent::ClaudeCode,
        "cursor" | "cursor-agent" => Agent::Cursor,
        "codex" => Agent::Codex,
        "gemini" => Agent::GeminiCli,
        "copilot" => Agent::Copilot,
        "devin" | "devin-desktop" | "windsurf" => Agent::Windsurf,
        "cline" | ".cline" => Agent::Cline,
        "opencode" | ".opencode" | "opencode.exe" => Agent::OpenCode,
        "kiro" | "kiro-cli" | "kiro-cli-chat" => Agent::Kiro,
        _ => return None,
    })
}

#[cfg(all(test, unix))]
mod tests;
