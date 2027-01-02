//! Cursor.

use super::*;
use crate::MISSING;
use serde_json::json;

pub(super) static SPEC: Spec = Spec {
    name: "Cursor",
    id: "cursor",
    hooks: Hooks {
        events: &[
            "beforeShellExecution",
            "beforeReadFile",
            "beforeSubmitPrompt",
            "preToolUse",
        ],
        protection: Protection::Prevention,
        entry,
        refusal: Some(refusal),
        versioned: true,
        bare: false,
        under: "hooks",
        older: None,
        names_calls: None,
    },
    repo: Repo {
        folders: &[".cursor"],
        files: &[],
        hooks: ".cursor/hooks.json",
        merge: crate::repo::merge_settings,
        mcp: &[".cursor/mcp.json"],
        servers: Servers::Plain,
        mcp_by_hand: None,
        also_read: None,
    },
    #[cfg(unix)]
    user: User {
        moved_by: None,
        hooks: |home| home.dir().join(".cursor/hooks.json"),
        file: HookFile::Settings,
        // It blocks on an answer it cannot read.
        go_on: Some("{}"),
        mcp: |home| vec![(home.dir().join(".cursor/mcp.json"), Servers::Plain)],
        locks_mcp: false,
        note: |_| None,
        sandbox: None,
    },
    known_by: KnownBy {
        commands: &["cursor-agent", "cursor"],
        processes: &[],
        apps: &["Cursor"],
        extension: None,
        folder: Some("/cursor-agent/versions/"),
        script: None,
    },
    // Not verified.
    remote_mcp: false,
};

fn entry(event: &str, command: &str) -> Value {
    let mut entry = json!({"command": command, "failClosed": true, "timeout": 10});
    if event == "preToolUse" {
        // Only for Grep: shell and reads have their own events.
        entry["matcher"] = "Grep".into();
    }
    entry
}

fn refusal(event: &str) -> Value {
    match event {
        "beforeSubmitPrompt" => json!({"continue": false, "user_message": MISSING}),
        "beforeReadFile" => json!({"permission": "deny", "user_message": MISSING}),
        _ => json!({"permission": "deny", "user_message": MISSING, "agent_message": MISSING}),
    }
}
