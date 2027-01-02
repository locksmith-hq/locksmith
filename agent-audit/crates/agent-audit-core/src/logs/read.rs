//! Reading one line that an agent wrote of its session.

use super::*;

/// What an agent calls a conversation that has no name yet.
pub(super) fn is_no_name(title: &str) -> bool {
    // `New session - 2026-12-30T12:43:48.299Z`, of OpenCode.
    ["New session - ", "Child session - "].iter().any(|b| {
        title
            .strip_prefix(b)
            .is_some_and(|t| t.starts_with("20") && t.ends_with('Z'))
    })
}

/// So many conversations are known by name at once, and so much of a name is looked at.
pub(super) const MOST_NAMES: usize = 5000;

pub(super) const LONGEST_NAME: usize = 4000;

/// The newest ones of a database: it is looked at each time that something in it changed.
pub(super) const NEWEST: usize = 200;

/// What agents call the id of a conversation.
pub const NAMES: [&str; 3] = ["sessionId", "session_id", "sessionID"];

/// The conversation that this is of, in the agent's own words.
pub fn named(v: &Value) -> Option<&str> {
    let ids = NAMES.iter().filter_map(|n| v.get(*n)?.as_str());
    ids.map(str::trim).find(|s| is_id(s))
}

/// Anything can be in a file or in a request.
pub fn is_id(s: &str) -> bool {
    (1..=200).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

pub(super) const MINUTE: u64 = 60_000_000_000;

/// `Friday, Aug 7, 2026, 10:12 PM (UTC-5)`, which Cursor writes before each question of the person.
pub(super) fn clock(v: &Value) -> Option<u64> {
    let all = v.get("message")?.get("content")?.as_array()?;
    let said = all.iter().find_map(|p| {
        let (_, after) = p.get("text")?.as_str()?.split_once("<timestamp>")?;
        Some(after.split_once("</timestamp>")?.0.trim())
    })?;
    let (at, zone) = said.split_once(" (UTC").unwrap_or((said, ""));
    // An hour is written with one digit or two.
    let form = "[weekday], [month repr:short] [day padding:none], [year], [hour repr:12 padding:none]:[minute] [period]";
    let form = time::format_description::parse_borrowed::<2>(form).ok()?;
    let at = time::PrimitiveDateTime::parse(at, &form).ok()?.assume_utc();
    let (hours, minutes) = zone
        .trim_end_matches(')')
        .split_once(':')
        .unwrap_or((zone.trim_end_matches(')'), "0"));
    let hours: i64 = if hours.is_empty() {
        0
    } else {
        hours.parse().ok()?
    };
    let minutes: i64 = minutes.parse().ok()?;
    let zone = hours * 60 + if hours < 0 { -minutes } else { minutes };
    u64::try_from((at - time::Duration::minutes(zone)).unix_timestamp_nanos()).ok()
}

/// Deeper than any of these files goes.
const DEPTH: usize = 24;

pub(super) fn text<'a>(v: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|k| v.get(k)?.as_str())
        .filter(|s| !s.is_empty())
}

/// A moment: a date as text, or milliseconds since 1970.
pub(super) fn moment(v: &Value) -> Option<u64> {
    match v {
        Value::String(s) => {
            let t = time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339);
            u64::try_from(t.ok()?.unix_timestamp_nanos()).ok()
        }
        Value::Number(n) => {
            let n = n.as_u64().filter(|n| *n > 1_000_000_000_000)?;
            n.checked_mul(1_000_000)
        }
        _ => None,
    }
}

/// The input of a tool. `OpenAI` sends it as text that holds JSON.
pub(crate) fn input(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::String(s)) => match serde_json::from_str(s) {
            Ok(v @ Value::Object(_)) => asks(&v),
            _ if s.contains("tools.") => script(s),
            _ => asks(&Value::String(s.clone())),
        },
        Some(v) => asks(v),
        None => vec![],
    }
}

/// Codex can have its model write a small program that calls the tools. What is asked for is in its texts.
fn script(s: &str) -> Vec<String> {
    let texts = |marks: &[&str]| -> Vec<String> {
        let ends = marks
            .iter()
            .flat_map(|m| s.match_indices(m).map(|(i, m)| i + m.len()));
        let mut at: Vec<usize> = ends.collect();
        at.sort_unstable();
        at.dedup();
        let one = |i: usize| {
            let mut all = serde_json::Deserializer::from_str(&s[i..]).into_iter::<String>();
            all.next()?.ok()
        };
        at.into_iter().filter_map(one).collect()
    };
    let mut out = texts(&["\"cmd\":", "\"command\":", "cmd:", "command:"]);
    for patch in texts(&["apply_patch("]) {
        out.extend(asks(&Value::String(patch)));
    }
    if out.is_empty() {
        out = asks(&Value::String(s.into()));
    }
    out
}

/// What an answer says of how it went. Nothing, when only its words do: how a program ended is in the recording.
pub(super) fn went(v: &Value) -> Option<bool> {
    let words = |s: &str| {
        let after = |m: &str| {
            let rest = &s[s.find(m)? + m.len()..];
            let end = rest.find(|c: char| !c.is_ascii_digit() && c != '-');
            rest[..end.unwrap_or(rest.len())].parse::<i64>().ok()
        };
        let marks = [
            "Process exited with code ",
            "\"exit_code\":",
            "Exit code: ",
            "Exit Code: ",
        ];
        // Several commands of one call, each with its own. What they wrote comes after that, and may say anything.
        let head = s.split("\nOutput:").next().unwrap_or(s);
        let codes = head.lines().filter_map(|l| l.strip_prefix("Exit code: "));
        if codes.clone().count() > 1 {
            return Some(codes.into_iter().all(|n| n.trim() == "0"));
        }
        marks.iter().find_map(|m| after(m)).map(|n| n == 0)
    };
    match v {
        Value::String(s) => words(s),
        Value::Array(a) => {
            if a.iter()
                .any(|x| x.get("success") == Some(&Value::Bool(false)))
            {
                return Some(false);
            }
            let each = || a.iter().filter_map(|x| went(x.get("text")?));
            if each().any(|ok| !ok) {
                return Some(false);
            }
            each().next().or_else(|| {
                // The program that Codex had written ran to its end.
                let done = |x: &Value| {
                    text(x, &["text"])?
                        .strip_prefix("Script completed")
                        .map(|_| ())
                };
                a.iter().any(|x| done(x).is_some()).then_some(true)
            })
        }
        Value::Object(o) => o.get("output").and_then(went),
        _ => None,
    }
}

pub(super) fn long(v: Option<&Value>) -> u64 {
    match v {
        Some(Value::String(s)) => s.len() as u64,
        Some(v) if !v.is_null() => v.to_string().len() as u64,
        _ => 0,
    }
}

/// Every call and answer in a text of JSON, by the shapes of the three APIs that models have, and what agents made of them.
pub fn find(v: &Value, t: Option<u64>, depth: usize, out: &mut Vec<Found>) {
    if depth > DEPTH {
        return;
    }
    let o = match v {
        Value::Array(a) => return a.iter().for_each(|x| find(x, t, depth + 1, out)),
        Value::Object(o) => o,
        _ => return,
    };
    let own = ["timestamp", "ts"].iter().find_map(|k| moment(o.get(*k)?));
    let now = own.or(t);
    let mut add = |t, id: &str, what| {
        out.push(Found {
            t,
            id: id.into(),
            what,
        });
    };
    let call = |tool: Option<&str>, body: Option<&Value>| {
        let tool = tool.unwrap_or("unknown");
        What::Call {
            tool: tool.into(),
            asks: input(body),
            starts: sub::starts(tool, body),
        }
    };
    let kind = o.get("type").and_then(Value::as_str).unwrap_or("");
    match kind {
        "tool_use" | "server_tool_use" => {
            if let Some(tool) = text(v, &["name"]) {
                // Cursor writes none.
                let id = text(v, &["id"]).unwrap_or("");
                add(now, id, call(Some(tool), o.get("input")));
                return;
            }
        }
        "tool_result" => {
            if let Some(id) = text(v, &["tool_use_id"]) {
                let body = o.get("content");
                let ok = match o.get("is_error").and_then(Value::as_bool) {
                    Some(true) => Some(false),
                    // An error is always said.
                    _ => body.and_then(went).or(Some(true)),
                };
                let bytes = long(body);
                add(now, id, What::Answer { ok, bytes });
                return;
            }
        }
        "function_call" | "custom_tool_call" | "local_shell_call" => {
            if let Some(id) = text(v, &["call_id"]) {
                let body = ["arguments", "input", "action"]
                    .iter()
                    .find_map(|k| o.get(*k));
                add(now, id, call(text(v, &["name"]).or(Some("shell")), body));
                return;
            }
        }
        "function_call_output" | "custom_tool_call_output" | "local_shell_call_output" => {
            if let Some(id) = text(v, &["call_id"]) {
                let body = o.get("output");
                let (ok, bytes) = (body.and_then(went), long(body));
                add(now, id, What::Answer { ok, bytes });
                return;
            }
        }
        // OpenCode.
        "tool" => {
            if let (Some(id), Some(state)) = (text(v, &["callID"]), o.get("state")) {
                let at = |k| state.get("time").and_then(|t| moment(t.get(k)?));
                let status = text(state, &["status"]).unwrap_or("");
                if status != "pending" {
                    let c = call(text(v, &["tool"]), state.get("input"));
                    add(at("start").or(now), id, c);
                }
                if matches!(status, "completed" | "error") {
                    let exit = state.get("metadata").and_then(|m| m.get("exit")?.as_i64());
                    let ok = Some(status == "completed" && exit.is_none_or(|n| n == 0));
                    let bytes = long(state.get("output"));
                    add(at("end").or(now), id, What::Answer { ok, bytes });
                }
                return;
            }
        }
        _ => {}
    }
    // The other shape of OpenAI's API.
    if o.get("role").and_then(Value::as_str) == Some("tool")
        && let Some(id) = text(v, &["tool_call_id"])
    {
        let body = o.get("content");
        let (ok, bytes) = (body.and_then(went), long(body));
        add(now, id, What::Answer { ok, bytes });
        return;
    }
    for c in o
        .get("tool_calls")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let (Some(id), Some(f)) = (text(c, &["id"]), c.get("function")) {
            add(now, id, call(text(f, &["name"]), f.get("arguments")));
        }
    }
    // Gemini CLI: the calls of an answer, written again when they are over.
    for c in o
        .get("toolCalls")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(id) = text(c, &["id"]) else { continue };
        add(now, id, call(text(c, &["name"]), c.get("args")));
        let ended = c.get("timestamp").and_then(moment).or(now);
        let result = c.get("result");
        let mut ok = match text(c, &["status"]) {
            Some("success") => Some(true),
            Some("error" | "cancelled") => Some(false),
            _ => continue,
        };
        // Its answer to a command that failed is that the tool worked.
        if ok == Some(true)
            && result.is_some_and(|r| {
                r.to_string()
                    .split("Exit Code: ")
                    .nth(1)
                    .is_some_and(|n| !n.starts_with('0'))
            })
        {
            ok = Some(false);
        }
        let bytes = long(result);
        add(ended, id, What::Answer { ok, bytes });
    }
    for (key, x) in o {
        if !matches!(key.as_str(), "tool_calls" | "toolCalls") {
            find(x, now, depth + 1, out);
        }
    }
}

/// A command that the agent does not wait for can be a server that never ends: after this long it is no work of the agent.
pub(super) const LONGEST_BEHIND: u64 = 30 * 60 * 1_000_000_000;

/// In the words of Claude Code: what it goes on without, which is a command or a helper, or what of that is over.
pub(super) enum Behind {
    Command(String),
    Helper(String),
    Over(String),
}

pub(super) fn behind(v: &Value) -> Option<Behind> {
    if v.get("isSidechain") == Some(&Value::Bool(true)) {
        return None;
    }
    if let Some(answer) = v.get("toolUseResult") {
        let id = |k: &str| answer.get(k).and_then(Value::as_str).map(str::to_owned);
        if let Some(id) = id("backgroundTaskId") {
            return Some(Behind::Command(id));
        }
        if id("status").as_deref() == Some("async_launched") {
            return id("agentId").map(Behind::Helper);
        }
        // One that the agent stopped itself is told in no other way.
        return id("task_id").map(Behind::Over);
    }
    if v["type"] != "queue-operation" || v["operation"] != "enqueue" {
        return None;
    }
    let said = v.get("content")?.as_str()?;
    let of = |tag: &str| {
        let (_, rest) = said.split_once(&format!("<{tag}>"))?;
        Some(rest.split_once('<')?.0.trim())
    };
    let over = said.starts_with("<task-notification>") && of("status")? != "running";
    over.then(|| of("task-id").map(|id| Behind::Over(id.into())))?
}

/// Whether the agent works from this line on, or waits for the person, in the words of Codex and of Claude Code.
pub(super) fn turn(v: &Value) -> Option<bool> {
    if let Some(said) = v.get("payload") {
        return match text(said, &["type"])? {
            "task_started" => Some(true),
            "task_complete" | "turn_aborted" => Some(false),
            _ => None,
        };
    }
    // What a helper of the agent does is a part of the agent's own turn.
    if v.get("isSidechain") == Some(&Value::Bool(true)) {
        return None;
    }
    let message = v.get("message")?;
    match text(v, &["type"])? {
        "assistant" => match text(message, &["stop_reason"]) {
            None | Some("tool_use" | "pause_turn") => Some(true),
            Some(_) => Some(false),
        },
        "user" => {
            let content = message.get("content")?;
            let first = content.as_array().and_then(|a| a.first()?.get("text"));
            let said = content.as_str().or_else(|| first?.as_str())?;
            if said.starts_with("[Request interrupted") {
                return Some(false);
            }
            // Its own notes, and commands that it carries out without the model, begin with a tag.
            let noted = v.get("isMeta") == Some(&Value::Bool(true)) || said.starts_with('<');
            (!noted).then_some(true)
        }
        _ => None,
    }
}

/// `Claude Code` is `claude-code` for its hook, which has to be the same agent: see `Story`.
pub(super) fn hook_name(agent: &str) -> String {
    let low = agent.to_lowercase().replace(' ', "-");
    let known = AGENTS.iter().find(|a| low.contains(a.0));
    known.map_or(low.clone(), |a| a.0.into())
}
