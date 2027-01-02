//! Google Antigravity (its app, its IDE and the `agy` command line): `PreToolUse` and `PreInvocation` in
//! `.agents/hooks.json` (<https://antigravity.google/docs/hooks>, tried with `agy` 1.6.7). `PreToolUse` gets
//! `toolCall {id, name, args}`, `PreInvocation` the prompt as `lastUserInput`. Only an answer on stdout with exit code 0
//! refuses: after any other exit code, a timeout or an answer it cannot read, the tool runs. So every refusal, and every
//! input we cannot read, is such an answer.
use super::{Call, MALFORMED, Out, cwd_of, field, input_object};
use crate::{Decision, Event};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

/// What to do after a prompt was stopped, see [`earlier_prompts`].
const AGAIN: &str =
    "Then start a new conversation: Antigravity would send this prompt again with your next one";

/// The tools of today, and the names they had before: the app and the IDE change theirs later than `agy` does.
pub(crate) const KNOWN_TOOLS: &[&str] = &[
    "run_command",
    "read_file",
    "write_file",
    "edit_file",
    "manage_task",
    "run_workflow",
    "generate_image",
    "read_resource",
    "view_file",
    "write_to_file",
    "replace_file_content",
    "multi_replace_file_content",
    "list_dir",
    "grep_search",
    "find_by_name",
    "send_command_input",
    "view_file_outline",
    "view_code_item",
];

fn is_mcp(name: &str) -> bool {
    name == "call_mcp_tool" || name.starts_with("mcp_")
}

pub(crate) fn call(event: &str, v: &Value) -> Call {
    if event != "PreToolUse" {
        return Call::NotTool;
    }
    let other_naming = ["tool_name", "toolName", "tool_input", "toolInput"]
        .iter()
        .any(|k| v.get(k).is_some());
    let tool = v.get("toolCall").unwrap_or(&Value::Null);
    match (field(tool, "name"), input_object(tool.get("args"))) {
        (Some(name), Some(_)) if !other_naming && is_mcp(name) => match mcp(event, v) {
            Some(_) => Call::NotTool,
            None => Call::Unrecognised,
        },
        (Some(name), Some(input)) if !other_naming => Call::Tool {
            // A command may name the folder it runs in.
            cwd: match field(&input, "Cwd") {
                Some(own) => cwd_of(v).join(own),
                None => cwd_of(v),
            },
            name: name.to_string(),
            input,
        },
        _ => Call::Unrecognised,
    }
}

/// The name and the input of an MCP tool. A server whose tools are all told to the model has them under
/// `mcp_<server>_<tool>`, where nothing says at which `_` the tool's own name starts.
pub(crate) fn mcp(event: &str, v: &Value) -> Option<(String, Value)> {
    if event != "PreToolUse" {
        return None;
    }
    let tool = v.get("toolCall")?;
    let name = field(tool, "name").filter(|n| is_mcp(n))?;
    let args = input_object(tool.get("args"))?;
    if name != "call_mcp_tool" {
        return Some((name.to_owned(), args));
    }
    let own = match args.get("Arguments") {
        None | Some(Value::Null) => json!({}),
        given => input_object(given)?,
    };
    Some((field(&args, "ToolName")?.to_owned(), own))
}

/// Keys that hold a shell command, or what is typed into one that runs.
pub(crate) fn shell_keys(name: &str) -> &'static [&'static str] {
    match name {
        "run_command" => &["CommandLine"],
        "manage_task" | "send_command_input" => &["Input"],
        _ => &[],
    }
}

/// Keys that hold text, a search pattern or words for the user, not a file name.
pub(crate) fn content_keys(name: &str) -> &'static [&'static str] {
    match name {
        "run_command" => &["Cwd", "toolSummary", "toolAction"],
        "manage_task" => &["Action", "TaskId"],
        "send_command_input" => &["CommandId"],
        "view_code_item" => &["NodePath", "NodePaths"],
        "write_file" | "write_to_file" => &["Content", "CodeContent", "Summary", "Description"],
        "edit_file" | "replace_file_content" | "multi_replace_file_content" => &[
            "Target",
            "Replacement",
            "TargetContent",
            "ReplacementContent",
            "Instruction",
            "Summary",
            "Description",
        ],
        "run_workflow" => &["Script", "Cwd", "Description"],
        "generate_image" => &["Prompt", "ImageName"],
        "grep_search" => &["Query"],
        _ => &[],
    }
}

/// The primary arguments of a known tool, or `None` (deny) when they do not parse.
pub(crate) fn primary(name: &str, t: &Value, cwd: PathBuf) -> Option<Vec<Event>> {
    let path = |key: &str| field(t, key).map(PathBuf::from);
    let ev = match name {
        "run_command" => Event::Shell {
            command: field(t, "CommandLine")?.to_string(),
            cwd,
        },
        "read_file" => Event::Read {
            path: path("Path")?,
            cwd,
        },
        "view_file" => Event::Read {
            path: path("AbsolutePath")?,
            cwd,
        },
        "write_file" | "edit_file" => Event::Edit {
            path: path("Path")?,
            cwd,
        },
        "write_to_file" | "replace_file_content" | "multi_replace_file_content" => Event::Edit {
            path: path("TargetFile")?,
            cwd,
        },
        "grep_search" => Event::Search {
            path: Some(path("SearchPath")?),
            glob: None,
            cwd,
        },
        // A workflow is a program in Python, which opens files by itself.
        "run_workflow" => match field(t, "Script") {
            Some(script) => Event::Shell {
                command: format!("python3 -c '{}'", script.replace('\'', r"'\''")),
                cwd,
            },
            None => return Some(Vec::new()),
        },
        // A resource of a server that serves files is a file.
        "read_resource" => match field(t, "Uri")?.strip_prefix("file://") {
            Some(file) => Event::Read {
                path: file.into(),
                cwd,
            },
            None => return Some(Vec::new()),
        },
        // The others have no argument that they must have: every string of theirs is judged.
        _ => return Some(Vec::new()),
    };
    Some(vec![ev])
}

/// Prompt events; tool events go through `call` and `primary`.
pub fn parse(event: &str, v: &Value) -> Option<Event> {
    match event {
        // It comes before each answer of the model, with the last prompt each time.
        "PreInvocation" => {
            let mut text = earlier_prompts(v);
            text.push_str(field(v, "lastUserInput").unwrap_or_default());
            (!text.is_empty()).then_some(Event::Prompt { text })
        }
        _ => None,
    }
}

/// What the user wrote before in this conversation. Antigravity keeps a prompt that was stopped and sends it to the
/// model with the next one, so the whole conversation is stopped while such a prompt is in it.
fn earlier_prompts(v: &Value) -> String {
    let Some(short) = field(v, "transcriptPath").map(Path::new) else {
        return String::new();
    };
    // The one it names cuts long texts. The one beside it has them in full.
    let all = std::fs::read(short.with_file_name("transcript_full.jsonl"))
        .or_else(|_| std::fs::read(short))
        .unwrap_or_default();
    let mut text = String::new();
    for line in String::from_utf8_lossy(&all).lines() {
        if line.contains("USER_INPUT")
            && let Ok(row) = serde_json::from_str::<Value>(line)
            && row["type"] == "USER_INPUT"
            && let Some(said) = row["content"].as_str()
        {
            text.push_str(said);
            text.push('\n');
        }
    }
    text
}

/// The answer that refuses: a tool, or the prompt before the model gets it.
pub fn refusal(event: &str, msg: &str) -> Value {
    if event == "PreInvocation" {
        json!({"injectSteps": [{"errorMessage": {"userMessage": msg}}], "terminationBehavior": "terminate"})
    } else {
        json!({"decision": "deny", "reason": msg})
    }
}

/// An empty object lets the agent go on with its own questions. It could ask the user itself (`ask`), but without one, as
/// in `agy -p`, or with every permission given, that is no refusal: so Ask becomes one.
pub fn render(event: &str, d: &Decision) -> Out {
    Out::json(match d {
        Decision::Allow => json!({}),
        d if event == "PreInvocation" => refusal(event, &format!("{}. {AGAIN}", d.message())),
        d => refusal(event, &d.message()),
    })
}

pub fn malformed(event: &str) -> Out {
    Out::json(refusal(event, MALFORMED))
}
