//! Cline. A hook is an executable script named after the event, not an entry in a settings file.

#[cfg(unix)]
mod user;

use super::*;
use crate::{MISSING, marker, wrapper};
use serde_json::json;

const EVENT: &str = "PreToolUse";
#[cfg(unix)]
const FOLDER: &str = "CLINE_DIR";

pub(super) static SPEC: Spec = Spec {
    name: "Cline",
    id: "cline",
    hooks: Hooks {
        events: &[EVENT],
        protection: Protection::Prevention,
        entry: |_, command| json!({"command": command}),
        refusal: Some(|_| json!({"cancel": true, "errorMessage": MISSING})),
        versioned: false,
        bare: false,
        under: "hooks",
        older: None,
        names_calls: None,
    },
    repo: Repo {
        folders: &[".clinerules", ".cline"],
        files: &[],
        hooks: ".clinerules/hooks/PreToolUse",
        merge,
        // Only the user's own file (`docs/research/agent-plugin-formats.md`).
        mcp: &[],
        servers: Servers::Plain,
        mcp_by_hand: Some("cline_mcp_settings.json (Cline MCP Servers panel)"),
        also_read: None,
    },
    #[cfg(unix)]
    user: User {
        moved_by: Some(FOLDER),
        hooks: |home| folder(home).join("hooks/PreToolUse"),
        file: HookFile::Script {
            set_up: user::set_up,
            remove: user::remove,
            behind: user::behind,
        },
        go_on: Some("{}"),
        mcp: |home| {
            let file = folder(home).join("data/settings/cline_mcp_settings.json");
            vec![(file, Servers::Plain)]
        },
        locks_mcp: false,
        note: |_| None,
        sandbox: None,
    },
    known_by: KnownBy {
        commands: &["cline"],
        processes: &[".cline"],
        apps: &[],
        extension: Some("saoudrizwan.claude-dev-"),
        folder: None,
        script: Some("/node_modules/cline/"),
    },
    remote_mcp: false,
};

#[cfg(unix)]
fn folder(home: &Home) -> PathBuf {
    home.folder(FOLDER, ".cline")
}

/// A script someone else wrote is never overwritten: the user adds our call by hand.
fn merge(a: Agent, existing: Option<&str>) -> Result<String, String> {
    let ours = marker(a, EVENT);
    match existing.filter(|t| !t.trim().is_empty()) {
        None => Ok(format!("#!/bin/sh\n{}\n", wrapper(a, EVENT))),
        Some(t) if t.contains(&ours) => Ok(t.to_owned()),
        Some(_) => Err(format!(
            "a {EVENT} hook already exists; add `{ours}` to it by hand"
        )),
    }
}
