//! Devin Desktop, formerly Windsurf.

use super::*;
use serde_json::json;

pub(super) static SPEC: Spec = Spec {
    name: "Devin Desktop",
    id: "windsurf",
    hooks: Hooks {
        events: &["PreToolUse", "UserPromptSubmit"],
        protection: Protection::Unknown,
        // Seconds. No matcher, so the hook sees every tool call.
        entry: |_, command| json!({"hooks": [{"type": "command", "command": command, "timeout": 10}]}),
        refusal: None,
        versioned: false,
        bare: true,
        under: "hooks",
        older: None,
        names_calls: None,
    },
    repo: Repo {
        folders: &[".windsurf", ".devin"],
        files: &[".windsurfrules"],
        hooks: ".devin/hooks.v1.json",
        merge: crate::repo::merge_settings,
        mcp: &[".devin/mcp_config.json"],
        servers: Servers::Plain,
        mcp_by_hand: None,
        also_read: Some("~/.config/devin/mcp_config.json and ~/.config/devin/config.json"),
    },
    #[cfg(unix)]
    user: User {
        moved_by: None,
        hooks: |home| home.config().join("devin/config.json"),
        file: HookFile::Settings,
        go_on: None,
        mcp: |home| vec![(home.config().join("devin/mcp_config.json"), Servers::Plain)],
        locks_mcp: false,
        note: |_| None,
        sandbox: None,
    },
    known_by: KnownBy {
        commands: &["devin", "windsurf"],
        processes: &["devin-desktop"],
        apps: &["Devin", "Windsurf"],
        extension: None,
        folder: None,
        script: None,
    },
    remote_mcp: false,
};
