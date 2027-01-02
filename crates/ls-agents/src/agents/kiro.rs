//! Kiro.

use super::*;
use crate::{marker, pretty, wrapper};
use serde_json::json;

const EVENT: &str = "PreToolUse";

pub(super) static SPEC: Spec = Spec {
    name: "Kiro",
    id: "kiro",
    hooks: Hooks {
        events: &[EVENT],
        protection: Protection::Unknown,
        entry,
        refusal: None,
        versioned: false,
        bare: false,
        under: "hooks",
        older: None,
        names_calls: None,
    },
    repo: Repo {
        folders: &[".kiro"],
        files: &[],
        hooks: ".kiro/hooks/locksmith.json",
        merge,
        mcp: &[".kiro/settings/mcp.json"],
        servers: Servers::Plain,
        mcp_by_hand: None,
        also_read: Some("~/.kiro/settings/mcp.json and ~/.kiro/hooks/"),
    },
    #[cfg(unix)]
    user: User {
        moved_by: None,
        hooks: |home| home.dir().join(".kiro/hooks/locksmith.json"),
        file: HookFile::Ours(|command| format!("{:#}\n", file(vec![entry(EVENT, command)]))),
        go_on: None,
        mcp: |home| vec![(home.dir().join(".kiro/settings/mcp.json"), Servers::Plain)],
        locks_mcp: false,
        note: |_| None,
        sandbox: None,
    },
    known_by: KnownBy {
        commands: &["kiro-cli", "kiro"],
        processes: &["kiro-cli-chat"],
        apps: &["Kiro"],
        extension: None,
        folder: None,
        script: None,
    },
    remote_mcp: false,
};

/// The hooks are a list, unlike the other agents'.
fn file(hooks: Vec<Value>) -> Value {
    json!({"version": "v1", "hooks": hooks})
}

/// Timeout in seconds (https://kiro.dev/docs/hooks/actions/, default 60).
fn entry(event: &str, command: &str) -> Value {
    json!({"name": "locksmith", "trigger": event, "matcher": "",
        "action": {"type": "command", "command": command}, "timeout": 10, "enabled": true})
}

/// Adds our hook to `hooks`, keeping every other one.
fn merge(a: Agent, existing: Option<&str>) -> Result<String, String> {
    let mut root = match existing.filter(|t| !t.trim().is_empty()) {
        None => file(vec![]),
        text => crate::parse_json(text)?,
    };
    let obj = root
        .as_object_mut()
        .ok_or("existing config is not a JSON object")?;
    obj.entry("version").or_insert(json!("v1"));
    let list = obj
        .entry("hooks")
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .ok_or("`hooks` is not an array")?;
    let ours = marker(a, EVENT);
    if let Some(t) = existing
        && list.iter().any(|x| x.to_string().contains(&ours))
    {
        return Ok(t.to_owned());
    }
    list.push(entry(EVENT, &wrapper(a, EVENT)));
    pretty(&root)
}
