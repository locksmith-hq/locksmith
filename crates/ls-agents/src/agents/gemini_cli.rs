//! Gemini CLI.

use super::*;
#[cfg(unix)]
use crate::computer::json_in;
use serde_json::json;

/// Names the folder that holds `.gemini`.
#[cfg(unix)]
const FOLDER: &str = "GEMINI_CLI_HOME";

pub(super) static SPEC: Spec = Spec {
    name: "Gemini CLI",
    id: "gemini-cli",
    hooks: Hooks {
        events: &["BeforeTool", "BeforeAgent"],
        protection: Protection::Prevention,
        // Timeouts are milliseconds. No matcher: the hook sees every tool call.
        entry: |_, command| json!({"hooks": [{"name": "locksmith", "type": "command", "command": command, "timeout": 10000}]}),
        refusal: None,
        versioned: false,
        bare: false,
        under: "hooks",
        older: None,
        names_calls: None,
    },
    repo: Repo {
        folders: &[".gemini"],
        files: &["GEMINI.md"],
        hooks: ".gemini/settings.json",
        merge: crate::repo::merge_settings,
        mcp: &[".gemini/settings.json"],
        servers: Servers::Plain,
        mcp_by_hand: None,
        also_read: None,
    },
    #[cfg(unix)]
    user: User {
        moved_by: Some(FOLDER),
        hooks: settings,
        file: HookFile::Settings,
        go_on: None,
        mcp: |home| vec![(settings(home), Servers::Plain)],
        locks_mcp: false,
        note,
        sandbox: None,
    },
    known_by: KnownBy {
        commands: &["gemini"],
        processes: &[],
        apps: &[],
        extension: None,
        folder: None,
        script: Some("/@google/gemini-cli/"),
    },
    remote_mcp: false,
};

#[cfg(unix)]
fn settings(home: &Home) -> PathBuf {
    home.folder(FOLDER, "").join(".gemini/settings.json")
}

#[cfg(unix)]
fn note(home: &Home) -> Option<Note> {
    let hooks = &json_in(&settings(home))["hooksConfig"];
    let ours_off = || {
        hooks["disabled"]
            .as_array()?
            .iter()
            .find(|n| *n == "locksmith")
    };
    (hooks["enabled"] == false || ours_off().is_some()).then_some(Note::HooksOff)
}
