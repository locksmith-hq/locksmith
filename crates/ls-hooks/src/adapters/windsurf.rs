//! Windsurf, now Devin Desktop (Devin Local): Claude-style hooks in `.devin/hooks.v1.json`
//! (https://docs.devin.ai/cli/extensibility/hooks/overview.md, lifecycle-hooks.md). `PreToolUse`
//! gets `{"hook_event_name", "tool_name", "tool_input", "session_id"}`; `UserPromptSubmit` gets
//! `prompt`. Only exit 2 blocks: any other exit, a timeout or unreadable output is logged and the
//! tool runs, so every denial (and malformed input) exits 2. Built-in tool names are documented
//! (`exec`, `read`, `write`, `edit`, `apply_patch`, `grep`, `glob`) but only `exec`'s `command`
//! argument is, so each known tool's input is judged key by key: every string as a path or glob,
//! and in `exec` also as a command. Any other tool name passes as unknown; a payload that does not
//! fit the shape denies.
use super::{Call, MALFORMED, Out, cwd_of, field, input_object};
use crate::{Decision, Event};
use serde_json::{Value, json};
use std::path::PathBuf;

pub(crate) const KNOWN_TOOLS: &[&str] = &[
    "exec",
    "read",
    "write",
    "edit",
    "apply_patch",
    "grep",
    "glob",
];

pub(crate) fn call(event: &str, v: &Value) -> Call {
    if event != "PreToolUse" {
        return Call::NotTool;
    }
    let other_naming = ["toolName", "toolInput", "tool", "args", "toolArgs"]
        .iter()
        .any(|k| v.get(k).is_some());
    match (field(v, "tool_name"), input_object(v.get("tool_input"))) {
        (Some(name), Some(input)) if !other_naming => Call::Tool {
            name: name.to_string(),
            input,
            cwd: cwd_of(v),
        },
        _ => Call::Unrecognised,
    }
}

/// Naming a key makes `input_events` judge every string of `exec`'s input as a command too.
pub(crate) fn shell_keys(name: &str) -> &'static [&'static str] {
    if name == "exec" { &["command"] } else { &[] }
}

pub(crate) fn content_keys(_name: &str) -> &'static [&'static str] {
    &[]
}

/// `exec` needs its documented `command`; the other tools' keys are undocumented, so
/// `input_events` judges every string of their input.
pub(crate) fn primary(name: &str, t: &Value, cwd: PathBuf) -> Option<Vec<Event>> {
    Some(match name {
        "exec" => vec![Event::Shell {
            command: field(t, "command")?.to_string(),
            cwd,
        }],
        _ => Vec::new(),
    })
}

pub fn parse(event: &str, v: &Value) -> Option<Event> {
    match event {
        "UserPromptSubmit" => Some(Event::Prompt {
            text: field(v, "prompt")?.to_string(),
        }),
        _ => None,
    }
}

fn block(msg: &str) -> Out {
    Out {
        stdout: json!({"decision": "block", "reason": msg}).to_string(),
        stderr: format!("{msg}\n"),
        code: 2,
    }
}

/// Allow is silent (exit 0); any other decision blocks with exit 2 (Devin has no "ask").
pub fn render(_event: &str, d: &Decision) -> Out {
    match d {
        Decision::Allow => Out::silent(),
        d => block(&d.message()),
    }
}

pub fn malformed(_event: &str) -> Out {
    block(MALFORMED)
}
