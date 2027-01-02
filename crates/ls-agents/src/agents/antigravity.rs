//! Google Antigravity: its app, its IDE and the `agy` command line, which all read the same files.

use super::*;
use crate::MISSING;
#[cfg(unix)]
use crate::computer::json_in;
use serde_json::json;

/// The name of our set of hooks. The file holds sets by name, and the events are inside one.
const SET: &str = "locksmith";

pub(super) static SPEC: Spec = Spec {
    name: "Antigravity",
    id: "antigravity",
    hooks: Hooks {
        // `PreInvocation` comes before each answer of the model and can stop a prompt.
        events: &["PreToolUse", "PreInvocation"],
        protection: Protection::Prevention,
        entry,
        // It lets the tool run after every exit code but 0, so the refusal is an answer.
        refusal: Some(refusal),
        versioned: false,
        bare: false,
        under: SET,
        older: None,
        names_calls: None,
    },
    repo: Repo {
        folders: &[".agent"],
        // Other agents read skills from `.agents` too, so the folder alone says nothing.
        files: &[
            ".agents/hooks.json",
            ".agents/mcp_config.json",
            ".agents/environment.json",
            "GEMINI.md",
        ],
        hooks: ".agents/hooks.json",
        merge: crate::repo::merge_settings,
        mcp: &[".agents/mcp_config.json"],
        servers: Servers::Plain,
        mcp_by_hand: None,
        also_read: Some("~/.gemini/config/hooks.json and ~/.gemini/config/mcp_config.json"),
    },
    #[cfg(unix)]
    user: User {
        moved_by: None,
        hooks,
        file: HookFile::Settings,
        go_on: Some("{}"),
        mcp: |home| {
            let file = home.dir().join(".gemini/config/mcp_config.json");
            vec![(file, Servers::Plain)]
        },
        locks_mcp: false,
        note,
        sandbox: None,
    },
    known_by: KnownBy {
        commands: &["agy"],
        processes: &["antigravity", "antigravity-ide"],
        apps: &["Antigravity", "Antigravity IDE"],
        extension: None,
        folder: None,
        script: None,
    },
    remote_mcp: false,
};

/// Timeouts are seconds. Only the hooks around a tool have a matcher, which is empty for every tool.
fn entry(event: &str, command: &str) -> Value {
    let hook = json!({"type": "command", "command": command, "timeout": 10});
    if event == "PreToolUse" {
        json!({"matcher": "", "hooks": [hook]})
    } else {
        hook
    }
}

fn refusal(event: &str) -> Value {
    if event == "PreToolUse" {
        json!({"decision": "deny", "reason": MISSING})
    } else {
        json!({"injectSteps": [{"errorMessage": {"userMessage": MISSING}}], "terminationBehavior": "terminate"})
    }
}

#[cfg(unix)]
fn hooks(home: &Home) -> PathBuf {
    home.dir().join(".gemini/config/hooks.json")
}

#[cfg(unix)]
fn note(home: &Home) -> Option<Note> {
    (json_in(&hooks(home))[SET]["enabled"] == false).then_some(Note::HooksOff)
}
