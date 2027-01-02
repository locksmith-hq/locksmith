//! Antigravity: its app, its editor and its command line, `agy`. What it says to its hooks, and what it writes down of
//! each conversation, in the words that the others share. Both count the steps of a conversation in the same way, so a call
//! has the same id in both.
use crate::logs::{Found, What, is_id, moment};
use crate::sub;
use serde_json::{Value, json};

/// As it is known to its hooks and in the rows.
pub(crate) const NAME: &str = "antigravity";

/// Where the program that the hook calls puts the last lines of the conversation's file: a hook is not told what the agent
/// answered, or whether a person asked.
pub const LINES: &str = "lastLines";

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

/// A call as the others make it: the tool, and its input.
fn call(tool: &str, args: &Value) -> (String, Value) {
    if tool == "call_mcp_tool" {
        let (server, its) = (text(args, "ServerName"), text(args, "ToolName"));
        if !server.is_empty() && !its.is_empty() {
            return (format!("mcp__{server}__{its}"), args["Arguments"].clone());
        }
    }
    let mut input = args.clone();
    if tool == "invoke_subagent" && input.is_object() {
        // "self" is one like the agent itself. Then only its role says which one it is.
        let one = args.pointer("/Subagents/0").unwrap_or(args);
        let named = match text(one, "TypeName") {
            "" | "self" => text(one, "Role"),
            name => name,
        };
        input["agent_type"] = named.into();
    }
    (tool.to_owned(), input)
}

/// The id of a call, from its place in the conversation.
fn id(conversation: &str, step: u64) -> String {
    format!("{conversation}:{step}")
}

/// What a hook is told, in the words of the others with the name of their event. Nothing when there is nothing to record.
pub(crate) fn hook(event: &str, v: &Value) -> Option<(&'static str, Value)> {
    let own = text(v, "conversationId");
    let root = match text(v, "rootConversationId") {
        "" => own,
        root => root,
    };
    let sub = own != root;
    let mut out = json!({"session_id": root});
    match event {
        "PreToolUse" | "PostToolUse" => {
            let c = &v["toolCall"];
            let (tool, input) = call(text(c, "name"), &c["args"]);
            out["tool_name"] = tool.into();
            out["tool_input"] = input;
            out["tool_use_id"] = match v["stepIdx"].as_u64() {
                Some(n) => id(own, n).into(),
                None => c["id"].clone(),
            };
            if sub {
                out["agent_id"] = own.into();
            }
            if event == "PreToolUse" {
                return Some(("PreToolUse", out));
            }
            let (error, result) = (text(v, "error"), text(v, "result"));
            out["tool_response"] = if result.is_empty() { error } else { result }.into();
            out["success"] = (error.is_empty() && exit(c, result).unwrap_or(0) == 0).into();
            Some(("PostToolUse", out))
        }
        // It comes before each request to the model. The first of a turn is for what the person asked, or for a helper or a
        // command that is done and woke the agent.
        "PreInvocation" => {
            let asked = text(v, "lastUserInput");
            let first = v["invocationNum"].as_u64().unwrap_or(0) == 0;
            if sub || !first || asked.is_empty() || woken(text(v, LINES)) {
                return None;
            }
            out["prompt"] = asked.into();
            Some(("UserPromptSubmit", out))
        }
        "Stop" if !sub => {
            out["last_assistant_message"] = answer(text(v, LINES))?.into();
            Some(("Stop", out))
        }
        _ => None,
    }
}

/// How the program of a command ended. The output of another tool can begin with the same words.
fn exit(call: &Value, result: &str) -> Option<i64> {
    if text(call, "name") != "run_command" {
        return None;
    }
    let rest = result.strip_prefix("Command exited with code ")?;
    rest.split_once('.')?.0.parse().ok()
}

/// The steps in these lines, the last first. The first line can be cut off.
fn back(lines: &str) -> impl Iterator<Item = Value> {
    lines
        .lines()
        .rev()
        .filter_map(|l| serde_json::from_str(l).ok())
}

/// Whether the agent said something after the person last did, so it goes on by itself.
fn woken(lines: &str) -> bool {
    back(lines)
        .find_map(|v| match text(&v, "type") {
            "USER_INPUT" => Some(false),
            "PLANNER_RESPONSE" => Some(true),
            _ => None,
        })
        .unwrap_or(false)
}

fn answer(lines: &str) -> Option<String> {
    // One from before the person's last words is no answer to them.
    let last =
        back(lines).find(|v| matches!(text(v, "type"), "PLANNER_RESPONSE" | "USER_INPUT"))?;
    let said = text(&last, "type") == "PLANNER_RESPONSE";
    Some(text(&last, "content").to_owned()).filter(|s| said && !s.is_empty())
}

/// The conversation that this file is of: `…/brain/<id>/.system_generated/logs/transcript_full.jsonl`, and a shorter one
/// beside it.
pub fn conversation(path: &str) -> Option<&str> {
    let mut parts = path.rsplit(['/', '\\']);
    let name = parts.next()?;
    let inside = name.starts_with("transcript")
        && parts.next() == Some("logs")
        && parts.next() == Some(".system_generated");
    let id = parts.next().filter(|id| inside && is_id(id))?;
    (parts.next() == Some("brain")).then_some(id)
}

const SECOND: u64 = 1_000_000_000;

/// The input of a call as the tool got it. The shorter file has each value of it as text that holds JSON.
fn whole(args: &Value, short: bool) -> Value {
    let one = |v: &Value| {
        let inside = v.as_str().filter(|_| short);
        inside
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or_else(|| v.clone())
    };
    match args {
        Value::Object(o) => o.iter().map(|(k, v)| (k.clone(), one(v))).collect(),
        v => v.clone(),
    }
}

/// Whether this is the shorter one of a conversation's two files.
pub(crate) fn is_short(path: &str) -> bool {
    path.ends_with("transcript.jsonl")
}

/// The longer file beside a shorter one. It says the same, and the shorter one cuts what is long.
pub fn in_full(path: &str) -> Option<String> {
    let folder = path.strip_suffix("transcript.jsonl")?;
    conversation(path).map(|_| format!("{folder}transcript_full.jsonl"))
}

/// The calls and answers in one line of such a file. Its times are in whole seconds: a call is at the beginning of its
/// second and an answer at the end, so that what the tool did is between the two.
pub(crate) fn step(own: &str, short: bool, v: &Value, now: u64) -> Vec<Found> {
    let at = v.get("created_at").and_then(moment);
    let Some(step) = v["step_index"].as_u64() else {
        return vec![];
    };
    if text(v, "type") == "PLANNER_RESPONSE" {
        let calls = v["tool_calls"].as_array();
        return (step + 1..)
            .zip(calls.into_iter().flatten())
            .map(|(n, c)| {
                let (tool, input) = call(text(c, "name"), &whole(&c["args"], short));
                Found {
                    t: at,
                    id: id(own, n),
                    what: What::Call {
                        asks: crate::hooks::asks(&input),
                        starts: sub::starts(&tool, Some(&input)),
                        tool,
                    },
                }
            })
            .collect();
    }
    let ok = match text(v, "status") {
        "DONE" => v.get("exit_code").and_then(Value::as_i64).unwrap_or(0) == 0,
        "ERROR" => false,
        // A command that the agent does not wait for. Nothing more is written of it here.
        _ => return vec![],
    };
    if text(v, "source") != "MODEL" {
        return vec![];
    }
    let said = text(v, "content");
    let ended = said
        .lines()
        .take(2)
        .find_map(|l| moment(&l.strip_prefix("Completed At: ")?.into()));
    vec![Found {
        t: ended.or(at).map(|t| (t + SECOND - 1).min(now.max(t))),
        id: id(own, step),
        what: What::Answer {
            ok: Some(ok),
            bytes: said.len() as u64,
        },
    }]
}

/// The conversation that started the one of this line, which is then a helper's.
pub(crate) fn started_by(v: &Value) -> Option<&str> {
    if v["step_index"] != 0 || text(v, "source") != "SYSTEM" {
        return None;
    }
    let (_, rest) = text(v, "content").split_once(" sender=")?;
    rest.split_whitespace().next().filter(|s| is_id(s))
}

#[cfg(test)]
mod tests;
