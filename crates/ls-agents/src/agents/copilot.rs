//! GitHub Copilot: its command and VS Code.

use super::*;
#[cfg(unix)]
use crate::computer::json_in;
use serde_json::json;

#[cfg(unix)]
const FOLDER: &str = "COPILOT_HOME";

pub(super) static SPEC: Spec = Spec {
    name: "GitHub Copilot",
    id: "copilot",
    hooks: Hooks {
        events: &["preToolUse"],
        protection: Protection::Prevention,
        entry,
        refusal: None,
        versioned: true,
        bare: false,
        under: "hooks",
        older: None,
        names_calls: None,
    },
    repo: Repo {
        folders: &[".github/hooks"],
        files: &[".github/copilot-instructions.md"],
        hooks: ".github/hooks/locksmith.json",
        merge: crate::repo::merge_settings,
        mcp: &[".vscode/mcp.json"],
        servers: Servers::VsCode,
        mcp_by_hand: None,
        also_read: None,
    },
    #[cfg(unix)]
    user: User {
        moved_by: Some(FOLDER),
        hooks: |home| folder(home).join("hooks/locksmith.json"),
        file: HookFile::Ours(|command| {
            let hooks = json!({"preToolUse": [entry("preToolUse", command)]});
            format!("{:#}\n", json!({"version": 1, "hooks": hooks}))
        }),
        go_on: None,
        mcp,
        locks_mcp: false,
        note: |home| {
            let settings = json_in(&folder(home).join("settings.json"));
            (settings["disableAllHooks"] == true).then_some(Note::HooksOff)
        },
        sandbox: None,
    },
    known_by: KnownBy {
        commands: &["copilot"],
        processes: &[],
        apps: &[],
        extension: Some("github.copilot-chat-"),
        folder: None,
        script: Some("/@github/copilot/"),
    },
    remote_mcp: false,
};

fn entry(_: &str, command: &str) -> Value {
    json!({"type": "command", "bash": command, "timeoutSec": 10})
}

#[cfg(unix)]
fn folder(home: &Home) -> PathBuf {
    home.folder(FOLDER, ".copilot")
}

#[cfg(unix)]
fn mcp(home: &Home) -> Vec<(PathBuf, Servers)> {
    let mut files = vec![(folder(home).join("mcp-config.json"), Servers::Copilot)];
    // VS Code's folder for the user's settings.
    let code = if cfg!(target_os = "macos") {
        home.dir().join("Library/Application Support/Code/User")
    } else {
        home.config().join("Code/User")
    };
    if code.is_dir() {
        files.push((code.join("mcp.json"), Servers::VsCode));
    }
    files
}
