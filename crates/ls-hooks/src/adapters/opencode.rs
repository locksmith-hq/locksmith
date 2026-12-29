//! OpenCode: the generated plugin's `tool.execute.before` hook pipes `{"tool", "sessionID", "args"}` (V1 API,
//! https://opencode.ai/v1/docs/plugins/) to `smith hook opencode tool.execute.before` and throws
//! on a non-zero exit. `bash` (`command`), `read`, `edit` and `write` (`filePath`), `grep`
//! (`pattern`, `path`, `include`) and `apply_patch` (`patchText`, offered to GPT models) are
//! recorded from OpenCode 1.19.6 (tests/fixtures/opencode/SOURCE.md); any other tool name passes as
//! unknown (`glob` lists names only). Exit 2 with the reason on stderr
//! denies; malformed input exits 2 too.
use super::{Call, MALFORMED, Out, field, input_object, search_args};
use crate::{Decision, Event};
use serde_json::Value;
use std::path::PathBuf;

pub(crate) const KNOWN_TOOLS: &[&str] = &["bash", "read", "edit", "write", "grep", "apply_patch"];

/// The plugin sends `tool` and an `args` object. A Claude-style or camelCase naming, a missing
/// tool name or missing args is unrecognised and denies. The plugin runs in the project, so the
/// cwd is the hook process's own.
pub(crate) fn call(event: &str, v: &Value) -> Call {
    if event != "tool.execute.before" {
        return Call::NotTool;
    }
    let other_naming = ["tool_name", "tool_input", "toolName", "toolInput", "input"]
        .iter()
        .any(|k| v.get(k).is_some());
    match (field(v, "tool"), input_object(v.get("args"))) {
        (Some(name), Some(input)) if !other_naming => Call::Tool {
            name: name.to_string(),
            input,
            cwd: PathBuf::from("."),
        },
        _ => Call::Unrecognised,
    }
}

pub(crate) fn shell_keys(name: &str) -> &'static [&'static str] {
    match name {
        "bash" => &["command"],
        _ => &[],
    }
}

pub(crate) fn content_keys(name: &str) -> &'static [&'static str] {
    match name {
        "bash" => &["description"],
        "edit" => &["oldString", "newString"],
        "write" => &["content"],
        "grep" => &["pattern"],
        "apply_patch" => &["patchText"],
        _ => &[],
    }
}

pub(crate) fn primary(name: &str, t: &Value, cwd: PathBuf) -> Option<Vec<Event>> {
    if name == "apply_patch" {
        return patch_files(field(t, "patchText")?, cwd);
    }
    let ev = match name {
        "bash" => Event::Shell {
            command: field(t, "command")?.to_string(),
            cwd,
        },
        "read" => Event::Read {
            path: field(t, "filePath").map(PathBuf::from)?,
            cwd,
        },
        "edit" | "write" => Event::Edit {
            path: field(t, "filePath").map(PathBuf::from)?,
            cwd,
        },
        // `path` is optional and defaults to the cwd, so a pattern-only call searches the cwd. A
        // guessed key name denies rather than search with the wrong key dropped.
        "grep" => {
            let (path, glob) = match search_args(t, "path", "include", &["pattern"]) {
                Some(found) => found,
                None if pattern_only(t) => (None, None),
                None => return None,
            };
            Event::Search { path, glob, cwd }
        }
        _ => return None,
    };
    Some(vec![ev])
}

/// Every file an `apply_patch` patch adds, updates, deletes or moves to, as one edit each. GPT
/// models get `apply_patch` instead of `edit` and `write`. A patch that names no file denies.
fn patch_files(patch: &str, cwd: PathBuf) -> Option<Vec<Event>> {
    const HEADS: [&str; 4] = [
        "*** Add File: ",
        "*** Update File: ",
        "*** Delete File: ",
        "*** Move to: ",
    ];
    let events: Vec<Event> = patch
        .lines()
        .filter_map(|l| HEADS.iter().find_map(|h| l.strip_prefix(h)))
        .map(|p| Event::Edit {
            path: PathBuf::from(p.trim()),
            cwd: cwd.clone(),
        })
        .collect();
    (!events.is_empty()).then_some(events)
}

/// A `grep` call that names only its pattern (plus option flags), with no path or file filter.
fn pattern_only(t: &Value) -> bool {
    field(t, "pattern").is_some()
        && t.as_object().is_some_and(|o| {
            o.iter()
                .all(|(k, v)| k == "pattern" || v.is_boolean() || v.is_number() || v.is_null())
        })
}

/// OpenCode has no prompt hook: nothing but tool events reach the adapter.
pub fn parse(_event: &str, _v: &Value) -> Option<Event> {
    None
}

/// Allow is silent; any other decision blocks (the plugin throws the stderr text).
pub fn render(_event: &str, d: &Decision) -> Out {
    match d {
        Decision::Allow => Out::silent(),
        d => Out::block_stderr(&d.message()),
    }
}

pub fn malformed(_event: &str) -> Out {
    Out::block_stderr(MALFORMED)
}
