//! What is particular to each agent, one file per agent. The rest of the crate asks the agent's
//! [`Spec`] and never names an agent itself.
//!
//! To add an agent: a file here with its `SPEC`, a value in [`Agent`] and [`crate::ALL`], and a line in [`Agent::spec`].
//! A field that is left out does not compile.

mod antigravity;
mod claude_code;
mod cline;
mod codex;
mod copilot;
mod cursor;
mod gemini_cli;
mod kiro;
mod opencode;
mod windsurf;

#[cfg(all(test, unix))]
pub(crate) use codex::user::hash as codex_hash;

#[cfg(unix)]
use crate::computer::{Home, Note, Programs, sandbox::Sandbox};
use crate::servers::Servers;
use crate::{Agent, Protection};
use serde_json::Value;
#[cfg(unix)]
use std::path::{Path, PathBuf};

pub(crate) struct Spec {
    /// As its users know it.
    pub name: &'static str,
    /// The `<agent>` argument of `smith hook`.
    pub id: &'static str,
    pub hooks: Hooks,
    pub repo: Repo,
    #[cfg(unix)]
    pub user: User,
    pub known_by: KnownBy,
    /// Whether it supports a remote Streamable HTTP MCP server with OAuth and a pre-registered
    /// client id (`docs/research/remote-mcp-auth.md` section 6).
    pub remote_mcp: bool,
}

/// How the agent calls our hook.
pub(crate) struct Hooks {
    pub events: &'static [&'static str],
    pub protection: Protection,
    /// Our handler for one event, in the agent's JSON shape, from the event and the command.
    pub entry: fn(&str, &str) -> Value,
    /// The answer that refuses an event when `smith` is missing. `None` where exit code 2 does.
    pub refusal: Option<fn(&str) -> Value>,
    /// Whether the hooks file carries a top-level `version` key.
    pub versioned: bool,
    /// Whether the hooks object is the whole file of a repository, with no key above it.
    pub bare: bool,
    /// The key that the hooks object is under.
    pub under: &'static str,
    /// Our entry as an older version wrote it, from the one of today. It is brought up to date; one the user changed is
    /// left alone.
    pub older: Option<fn(&Value) -> Value>,
    /// A second handler before a tool runs, for an agent whose calls to our MCP server do not say their conversation: it
    /// tells the server, whose name this gets.
    pub names_calls: Option<fn(&str) -> Value>,
}

/// The tool of our MCP servers that such a handler calls. No list of tools has it.
pub(crate) const NAMES_CALLS: &str = "locksmith_conversation";

/// Its files in a repository.
pub(crate) struct Repo {
    /// The folders and files that show the agent is used.
    pub folders: &'static [&'static str],
    pub files: &'static [&'static str],
    /// The file our hooks go into, and how they are added to its text.
    pub hooks: &'static str,
    pub merge: fn(Agent, Option<&str>) -> Result<String, String>,
    /// The files it reads MCP servers from: the first that exists is used, else the first. Empty when it reads only the
    /// user's own.
    pub mcp: &'static [&'static str],
    pub servers: Servers,
    /// The user's MCP file to edit by hand, for an agent that reads none in the repository.
    pub mcp_by_hand: Option<&'static str>,
    /// The user's own settings that apply too.
    pub also_read: Option<&'static str>,
}

/// Its files in the user's home folder.
#[cfg(unix)]
pub(crate) struct User {
    /// The environment variable that moves its folder.
    pub moved_by: Option<&'static str>,
    /// The file our hook goes into.
    pub hooks: fn(&Home) -> PathBuf,
    pub file: HookFile,
    /// What the hook prints when `smith` is gone, for an agent that reads an answer.
    pub go_on: Option<&'static str>,
    /// The files our MCP server goes into, with the shape each one has.
    pub mcp: fn(&Home) -> Vec<(PathBuf, Servers)>,
    /// Whether it writes its MCP file all the time, under a lock that is a folder beside it.
    pub locks_mcp: bool,
    /// Something in its settings that keeps our hook from running.
    pub note: fn(&Home) -> Option<Note>,
    /// Its own sandbox, for an agent that has one we can set up in a file.
    pub sandbox: Option<&'static Sandbox>,
}

/// What the file our hook goes into is.
#[cfg(unix)]
pub(crate) enum HookFile {
    /// Settings that others write to as well.
    Settings,
    /// A file of ours alone, from the hook's command.
    Ours(fn(&str) -> String),
    /// One script for all, so that ours has to go in front of another tool's.
    Script {
        set_up: fn(&Path, &Programs) -> Result<bool, String>,
        remove: fn(&Path) -> Result<bool, String>,
        /// Whether another tool went in front of ours.
        behind: fn(&Path) -> bool,
    },
}

/// How its program is found and recognised.
pub(crate) struct KnownBy {
    /// Its commands, in the order they are looked for.
    pub commands: &'static [&'static str],
    /// Names of its processes besides the commands.
    pub processes: &'static [&'static str],
    /// macOS apps, without `.app`.
    pub apps: &'static [&'static str],
    /// How the folder of its VS Code extension starts.
    pub extension: Option<&'static str>,
    /// A part of the path of a program that has no name of its own.
    pub folder: Option<&'static str>,
    /// A part of the path of its script, when Node, Bun or Deno runs it.
    pub script: Option<&'static str>,
}

impl Agent {
    pub(crate) fn spec(self) -> &'static Spec {
        match self {
            Agent::ClaudeCode => &claude_code::SPEC,
            Agent::Cursor => &cursor::SPEC,
            Agent::Codex => &codex::SPEC,
            Agent::GeminiCli => &gemini_cli::SPEC,
            Agent::Copilot => &copilot::SPEC,
            Agent::Windsurf => &windsurf::SPEC,
            Agent::Cline => &cline::SPEC,
            Agent::OpenCode => &opencode::SPEC,
            Agent::Kiro => &kiro::SPEC,
            Agent::Antigravity => &antigravity::SPEC,
        }
    }
}
