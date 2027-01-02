//! Codex. In a repository its hooks are in a TOML file, in the user's folder in a JSON one.

#[cfg(unix)]
mod sandbox;
#[cfg(unix)]
pub(super) mod user;

use super::*;
use crate::{marker, wrapper};
use serde_json::json;

const MATCHER: &str = "^Bash$";
#[cfg(unix)]
const CONFIG: &str = "config.toml";
#[cfg(unix)]
const FOLDER: &str = "CODEX_HOME";

pub(super) static SPEC: Spec = Spec {
    name: "Codex",
    id: "codex",
    hooks: Hooks {
        events: &["PreToolUse", "UserPromptSubmit"],
        protection: Protection::Prevention,
        // A change here makes every user approve the hook in Codex again, and until then it does not run.
        entry: |event, command| {
            let hooks = json!([{"type": "command", "command": command, "timeout": 10}]);
            if event == "PreToolUse" {
                json!({"matcher": MATCHER, "hooks": hooks})
            } else {
                json!({"hooks": hooks})
            }
        },
        refusal: None,
        versioned: false,
        bare: false,
        under: "hooks",
        older: None,
        names_calls: None,
    },
    repo: Repo {
        folders: &[".codex"],
        files: &["AGENTS.md"],
        hooks: ".codex/config.toml",
        merge,
        mcp: &[".codex/config.toml"],
        servers: Servers::Toml,
        mcp_by_hand: None,
        also_read: None,
    },
    #[cfg(unix)]
    user: User {
        moved_by: Some(FOLDER),
        hooks: |home| folder(home).join("hooks.json"),
        file: HookFile::Settings,
        go_on: None,
        mcp: |home| vec![(folder(home).join(CONFIG), Servers::Toml)],
        locks_mcp: false,
        note: user::note,
        sandbox: Some(&sandbox::SANDBOX),
    },
    known_by: KnownBy {
        commands: &["codex"],
        processes: &[],
        apps: &["Codex"],
        extension: Some("openai.chatgpt-"),
        folder: None,
        script: Some("/@openai/codex/"),
    },
    remote_mcp: true,
};

#[cfg(unix)]
fn folder(home: &Home) -> PathBuf {
    home.folder(FOLDER, ".codex")
}

fn merge(a: Agent, existing: Option<&str>) -> Result<String, String> {
    let existing = existing.unwrap_or("");
    toml::from_str::<toml::Table>(existing)
        .map_err(|e| format!("existing config is not valid TOML: {e}"))?;
    let mut out = existing.to_string();
    for e in a.events() {
        if out.contains(&marker(a, e)) {
            continue;
        }
        let command = toml::Value::String(wrapper(a, e));
        if !out.is_empty() {
            if !out.ends_with('\n') {
                out.push('\n');
            }
            out.push('\n');
        }
        out.push_str(&format!("[[hooks.{e}]]\n"));
        if *e == "PreToolUse" {
            out.push_str(&format!(
                "matcher = \"{MATCHER}\"\n\n[[hooks.PreToolUse.hooks]]\n"
            ));
        } else {
            out.push_str("\n[[hooks.UserPromptSubmit.hooks]]\n");
        }
        out.push_str(&format!(
            "type = \"command\"\ncommand = {command}\ntimeout = 10\n"
        ));
    }
    toml::from_str::<toml::Table>(&out)
        .map_err(|e| format!("cannot add hooks to this config: {e}"))?;
    Ok(out)
}
