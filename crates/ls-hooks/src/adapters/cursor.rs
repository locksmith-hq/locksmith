//! Cursor hooks (https://cursor.com/docs/agent/hooks, now served at
//! docs.grok.com/build/agents-window/hooks): `beforeShellExecution`, `beforeReadFile`,
//! `beforeSubmitPrompt`, and `preToolUse` for the `Grep` tool, which `beforeReadFile` does not
//! cover. Output keys are snake_case per the current docs.
use super::{Call, MALFORMED, Out, cwd_of, field, input_object};
use crate::{Decision, Event};
use serde_json::{Value, json};
use std::path::PathBuf;

pub fn parse(event: &str, v: &Value) -> Option<Event> {
    let cwd = || {
        let c = cwd_of(v);
        if c.as_os_str() != "." {
            return c;
        }
        v.get("workspace_roots")
            .and_then(|r| r.get(0))
            .and_then(Value::as_str)
            .map_or(c, Into::into)
    };
    match event {
        "beforeShellExecution" => Some(Event::Shell {
            command: field(v, "command")?.to_string(),
            cwd: cwd(),
        }),
        "beforeReadFile" => Some(Event::Read {
            path: field(v, "file_path")?.into(),
            cwd: cwd(),
        }),
        "beforeSubmitPrompt" => Some(Event::Prompt {
            text: field(v, "prompt")?.to_string(),
        }),
        _ => None,
    }
}

/// Tools checked under `preToolUse` (the hook file's matcher sends only these).
pub(crate) const KNOWN_TOOLS: &[&str] = &["Grep"];

pub(crate) fn call(event: &str, v: &Value) -> Call {
    if event != "preToolUse" {
        return Call::NotTool;
    }
    match (field(v, "tool_name"), input_object(v.get("tool_input"))) {
        (Some(name), Some(input)) => Call::Tool {
            name: name.to_string(),
            input,
            cwd: PathBuf::from(field(v, "cwd").unwrap_or(".")),
        },
        _ => Call::Unrecognised,
    }
}

/// `Grep`'s argument names are undocumented: every string of its input is judged as a path or
/// glob, except a `pattern`, which is the text searched for.
pub(crate) fn primary(_name: &str, _t: &Value, _cwd: PathBuf) -> Option<Vec<Event>> {
    Some(Vec::new())
}

pub(crate) fn shell_keys(_name: &str) -> &'static [&'static str] {
    &[]
}

pub(crate) fn content_keys(_name: &str) -> &'static [&'static str] {
    &["pattern"]
}

fn deny_json(event: &str, msg: &str, ask: bool) -> Out {
    match event {
        // `ask` is not enforced for preToolUse: it goes out as a deny.
        "preToolUse" => Out::json(json!({"permission": "deny", "user_message": msg,
            "agent_message": msg})),
        "beforeSubmitPrompt" => Out::json(json!({"continue": false, "user_message": msg})),
        // beforeReadFile has no "ask": the ask reason goes out as a deny.
        "beforeReadFile" => Out::json(json!({"permission": "deny", "user_message": msg})),
        _ => Out::json(json!({
            "permission": if ask { "ask" } else { "deny" },
            "user_message": msg,
            "agent_message": msg,
        })),
    }
}

pub fn render(event: &str, d: &Decision) -> Out {
    match d {
        Decision::Allow => match event {
            "beforeSubmitPrompt" => Out::json(json!({"continue": true})),
            _ => Out::json(json!({"permission": "allow"})),
        },
        d => deny_json(event, &d.message(), matches!(d, Decision::Ask { .. })),
    }
}

/// Exit 0 with an explicit deny: for permission hooks invalid output blocks anyway.
pub fn malformed(event: &str) -> Out {
    deny_json(event, MALFORMED, false)
}
