//! Tool calls from what an agent keeps of its session. Agents write down every call with its id and its answer, for
//! themselves: nobody has to set anything up. Which agent it is, or in which folder it does that, does not matter here: a
//! call is known by the shape that the model's API gives it, which agents keep.
use crate::hooks::{AGENTS, asks};
use crate::row::{Act, Source};
use crate::sqlite;
use serde::Deserialize;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek};
use zeroize::Zeroizing;

/// How a file is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shape {
    /// A line for each thing, and new ones at the end.
    Lines,
    /// One text that is written again each time.
    Whole,
    /// A file of `SQLite`.
    Database,
    /// Nothing of the session, only what one or more conversations are called. It is written again each time.
    Names,
}

/// Where in a home folder the Claude app keeps a file for each conversation, two folders down. It gives conversations names
/// that Claude Code does not always write in its own session file.
pub const APP: &str = "Library/Application Support/Claude/claude-code-sessions";

/// Whether this is such a file.
pub fn is_apps(path: &str) -> bool {
    let mut parts = path.rsplit('/');
    let name = parts.next().unwrap_or("");
    name.starts_with("local_")
        && name.ends_with(".json")
        && parts.nth(2) == Some("claude-code-sessions")
}

/// What is read of it. The rest, such as the settings of connectors, is skipped and never kept in memory.
#[derive(Deserialize)]
struct InApp {
    #[serde(rename = "cliSessionId")]
    session: String,
    title: Option<String>,
}

/// Whether an agent may keep its session in a file with this name.
pub fn shape(path: &str) -> Option<Shape> {
    let low = path.replace('\\', "/").to_ascii_lowercase();
    let mut parts = low.rsplit('/');
    let name = parts.next()?;
    let (folder, above) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    // Codex has one list for all its conversations, Copilot and Cline a file in the folder of each.
    if is_apps(path)
        || name == "session_index.jsonl"
        || name == "workspace.yaml" && above == "session-state"
        || above == "sessions" && name.strip_suffix(".json") == Some(folder)
    {
        return Some(Shape::Names);
    }
    let about = ["message", "session", "chat", "history", "conversation"];
    if name.ends_with(".jsonl") {
        Some(Shape::Lines)
    } else if name.ends_with(".json") && about.iter().any(|w| name.contains(w)) {
        Some(Shape::Whole)
    } else if name.ends_with(".db") || name.ends_with(".sqlite") {
        Some(Shape::Database)
    } else {
        None
    }
}

/// The file that an agent keeps its session in, when it writes this one. What is new in a database is first written to a file
/// next to it, and often for as long as the agent runs.
pub fn kept_in(path: &str) -> &str {
    let next_to = ["-wal", "-journal"]
        .iter()
        .find_map(|w| path.strip_suffix(w));
    next_to
        .filter(|db| shape(db) == Some(Shape::Database))
        .unwrap_or(path)
}

/// One thing that was found: the time next to it, if there is one, and what it says.
#[derive(Debug, PartialEq)]
pub struct Found {
    pub t: Option<u64>,
    pub id: String,
    pub what: What,
}

#[derive(Debug, PartialEq)]
pub enum What {
    Call { tool: String, asks: Vec<String> },
    Answer { ok: Option<bool>, bytes: u64 },
}

/// The calls that one file told of. That Cursor gives a call no id and no time, that a session of Codex can begin with a
/// copy of another one, and the tests of both are after `parser.rs` of AgentSight (MIT, see `THIRD_PARTY.md`).
pub struct Log {
    agent: String,
    /// The agent's own id of the conversation, or until that is known a name that only tells this file from others.
    session: String,
    known: bool,
    /// The conversations that others were begun from, for a helper of the agent.
    parents: HashMap<String, String>,
    /// What is older was in another recording.
    since: u64,
    source: Source,
    /// Each call and each answer once: many agents write a call again with its answer.
    said: HashSet<(String, bool)>,
    /// The tool and the conversation of a call, for its answer.
    tools: Vec<(String, String, String)>,
    /// How many calls without an id there were in this file so far: the place of one names it.
    nth: usize,
    /// What is read now may have been there before the recording.
    before: bool,
    /// When the last question of the person was, where only those have a time. To the minute.
    clock: Option<u64>,
    /// A copy of another session is being read, up to the first turn after this moment.
    copied: Option<u64>,
    /// This session is of a helper of the agent, whose turns are not those of the conversation.
    helper: bool,
    /// Whether the agent works on what the person asked, as was last told.
    turn: Option<bool>,
    /// The same by its answers alone. With the last one given, something that it started can still be at work.
    answers: Option<bool>,
    /// What the agent started and did not wait for, by its id. A command has the time it began, a helper none.
    behind: HashMap<String, Option<u64>>,
    /// When the program started, if that was before `since`.
    up: Option<u64>,
    /// The same from its lines between those two, until it is told.
    earlier: Option<bool>,
    /// What each conversation is called here, by its id, and whether the user chose that. As it is in the file: secrets
    /// are taken out where it is told, and it is kept in memory only.
    names: HashMap<String, (Zeroizing<String>, bool)>,
}

/// What an agent calls a conversation that has no name yet.
fn is_no_name(title: &str) -> bool {
    // `New session - 2026-12-30T12:43:48.299Z`, of OpenCode.
    ["New session - ", "Child session - "].iter().any(|b| {
        title
            .strip_prefix(b)
            .is_some_and(|t| t.starts_with("20") && t.ends_with('Z'))
    })
}

/// So many conversations are known by name at once, and so much of a name is looked at.
const MOST_NAMES: usize = 5000;
const LONGEST_NAME: usize = 4000;
/// The newest ones of a database: it is looked at each time that something in it changed.
const NEWEST: usize = 200;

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

const MINUTE: u64 = 60_000_000_000;

/// `Friday, Aug 7, 2026, 10:12 PM (UTC-5)`, which Cursor writes before each question of the person.
fn clock(v: &Value) -> Option<u64> {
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

fn text<'a>(v: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|k| v.get(k)?.as_str())
        .filter(|s| !s.is_empty())
}

/// A moment: a date as text, or milliseconds since 1970.
fn moment(v: &Value) -> Option<u64> {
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
fn went(v: &Value) -> Option<bool> {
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

fn long(v: Option<&Value>) -> u64 {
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
    let call = |tool: Option<&str>, asks| What::Call {
        tool: tool.unwrap_or("unknown").into(),
        asks,
    };
    let kind = o.get("type").and_then(Value::as_str).unwrap_or("");
    match kind {
        "tool_use" | "server_tool_use" => {
            if let Some(tool) = text(v, &["name"]) {
                // Cursor writes none.
                let id = text(v, &["id"]).unwrap_or("");
                add(now, id, call(Some(tool), input(o.get("input"))));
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
                add(
                    now,
                    id,
                    call(text(v, &["name"]).or(Some("shell")), input(body)),
                );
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
                    let c = call(text(v, &["tool"]), input(state.get("input")));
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
            add(now, id, call(text(f, &["name"]), input(f.get("arguments"))));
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
        add(now, id, call(text(c, &["name"]), input(c.get("args"))));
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
const LONGEST_BEHIND: u64 = 30 * 60 * 1_000_000_000;

/// In the words of Claude Code: what it goes on without, which is a command or a helper, or what of that is over.
enum Behind {
    Command(String),
    Helper(String),
    Over(String),
}

fn behind(v: &Value) -> Option<Behind> {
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
fn turn(v: &Value) -> Option<bool> {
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
fn hook_name(agent: &str) -> String {
    let low = agent.to_lowercase().replace(' ', "-");
    let known = AGENTS.iter().find(|a| low.contains(a.0));
    known.map_or(low.clone(), |a| a.0.into())
}

/// A value of YAML on one line, without its quotes.
fn plain(value: &str) -> String {
    let v = value.trim();
    if v.starts_with('"') {
        return serde_json::from_str(v).unwrap_or_default();
    }
    match v.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')) {
        Some(v) => v.replace("''", "'"),
        // The text is on the lines below.
        None if v.starts_with(['|', '>']) => String::new(),
        None => v.to_owned(),
    }
}

impl Log {
    pub fn new(agent: &str, session: &str, since: u64, source: Source) -> Self {
        Self {
            // As its hook would call it.
            agent: hook_name(agent),
            session: session.into(),
            known: false,
            parents: HashMap::new(),
            since,
            source,
            said: HashSet::new(),
            tools: vec![],
            nth: 0,
            before: false,
            clock: None,
            copied: None,
            helper: false,
            turn: None,
            answers: None,
            behind: HashMap::new(),
            up: None,
            earlier: None,
            names: HashMap::new(),
        }
    }

    /// The program ran before the recorder did, from this moment on: what it was in the middle of is told too.
    pub fn up_since(&mut self, t: u64) {
        self.up = Some(t);
    }

    /// What is told from here on is of this conversation.
    pub fn is_of(&mut self, session: &str) {
        self.known = true;
        if self.session != session {
            session.clone_into(&mut self.session);
        }
    }

    /// What is told from here on is of a conversation without a known id.
    pub fn is_of_nobody(&mut self, name: String) {
        (self.known, self.session) = (false, name);
    }

    /// The conversation, by the agent's own id.
    pub fn session(&self) -> Option<&str> {
        self.known.then_some(self.session.as_str())
    }

    /// That of the user, when `session` is of a helper that was begun from it.
    pub fn main<'a>(&'a self, session: &'a str) -> &'a str {
        let mut at = session;
        // A loop in the file ends.
        for _ in 0..10 {
            let Some(up) = self.parents.get(at).filter(|p| !p.is_empty()) else {
                break;
            };
            at = up;
        }
        at
    }

    /// What the conversations in this file are called.
    pub fn names(&self) -> impl Iterator<Item = (&str, &str)> {
        self.names
            .iter()
            .map(|(id, (title, _))| (id.as_str(), title.as_str()))
    }

    /// The agent's name for it, as its hook has it.
    pub fn agent(&self) -> &str {
        &self.agent
    }

    fn called(&mut self, session: &str, title: &str, by_user: bool) {
        let had = self.names.get(session);
        if title.trim().is_empty()
            || is_no_name(title)
            || !is_id(session)
            // The agent goes on finding names of its own after the user chose one.
            || had.is_some_and(|h| h.1 && !by_user)
            || had.is_none() && self.names.len() >= MOST_NAMES
        {
            return;
        }
        let title: String = title.chars().take(LONGEST_NAME).collect();
        self.names
            .insert(session.to_owned(), (Zeroizing::new(title), by_user));
    }

    /// A line with which the agent writes down what a conversation is called.
    fn name_in(&mut self, v: &Value) {
        let id = |k: &str| v.get(k).and_then(Value::as_str);
        // Claude Code: its own name for it, and the one of `/rename`.
        let said = match id("type") {
            Some("ai-title") => text(v, &["aiTitle"]).map(|t| (t, false)),
            Some("custom-title") => text(v, &["customTitle"]).map(|t| (t, true)),
            _ => None,
        };
        if let (Some((title, by_user)), Some(of)) = (said, named(v)) {
            return self.called(of, title, by_user);
        }
        // Codex. The last line of a conversation counts.
        if let (Some(of), Some(title)) = (id("id"), text(v, &["thread_name"])) {
            return self.called(of, title, true);
        }
        // Cline.
        if let (Some(of), Some(m)) = (id("session_id"), v.get("metadata"))
            && let Some(title) = text(m, &["title"])
        {
            return self.called(of, title, true);
        }
        // Gemini CLI finds a name when it is started the next time, and writes it into the file of the session before.
        let head = v.get("projectHash").map(|_| v);
        if let Some(title) = v.get("$set").or(head).and_then(|x| text(x, &["summary"]))
            && let Some(of) = self.session().map(str::to_owned)
        {
            self.called(&of, title, true);
        }
    }

    /// A file that only says what conversations are called.
    pub fn list(&mut self, all: &str) {
        if let Ok(InApp { session, title }) = serde_json::from_str(all) {
            return self.called(&session, &title.unwrap_or_default(), false);
        }
        let mut each = serde_json::from_str::<Value>(all).into_iter().peekable();
        if each.peek().is_some() {
            each.for_each(|v| self.name_in(&v));
            return;
        }
        let (mut id, mut title) = (None, None);
        for l in all.lines() {
            if let Ok(v @ Value::Object(_)) = serde_json::from_str(l) {
                self.name_in(&v);
            } else if let Some((key, value)) = l.split_once(": ") {
                // Copilot: YAML, of which these two are always one line.
                match key {
                    "id" => id = Some(plain(value)),
                    "name" => title = Some(plain(value)),
                    _ => {}
                }
            }
        }
        if let (Some(id), Some(title)) = (id, title) {
            self.called(&id, &title, true);
        }
    }

    /// The row that says which conversation the agent works on.
    pub fn says(&self) -> Option<Act> {
        Some(Act::Session {
            agent: self.agent.clone(),
            session: self.session()?.into(),
        })
    }

    /// The file was there already, so what the first look at it finds without a time may be of before.
    pub fn was_there(&mut self) {
        self.before = true;
    }

    /// Whether what is read now may be of before.
    pub fn is_old(&self) -> bool {
        self.before
    }

    /// The first look is over.
    pub fn looked(&mut self) {
        self.before = false;
    }

    /// The file is read from its beginning again.
    pub fn again(&mut self) {
        self.nth = 0;
        self.copied = None;
    }

    /// Whether this line is of another session that this one was made from: its calls were made there.
    fn copy(&mut self, v: &Value) -> bool {
        let of = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_owned();
        let Some(said) = v.get("payload") else {
            return false;
        };
        if of(v, "type") == "session_meta" {
            // Those of the copied sessions come after its own. A helper has the `session_id` of who began it.
            if !self.known
                && let Some(id) = named(said).or_else(|| said.get("id")?.as_str())
            {
                self.is_of(id);
            }
            if self.copied.is_none() {
                let spawned = said.pointer("/source/subagent/thread_spawn");
                let from = ["parent_thread_id", "forked_from_id"].iter().any(|k| {
                    !of(said, k).is_empty() || spawned.is_some_and(|s| !of(s, k).is_empty())
                });
                let began = ["payload/timestamp", "timestamp"]
                    .iter()
                    .find_map(|k| moment(v.pointer(&format!("/{k}"))?));
                self.copied = from.then(|| began.unwrap_or(0));
                self.helper |= spawned.is_some() || !of(said, "parent_thread_id").is_empty();
            }
            return true;
        }
        let Some(began) = self.copied else {
            return false;
        };
        if of(said, "type") == "task_started" {
            // In seconds, as is what it is compared with.
            let at = said
                .get("started_at")
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            if at as u64 >= began / 1_000_000_000 {
                self.copied = None;
            }
        }
        true
    }

    /// What is new in these: each with its time. `now` is for what has none.
    pub fn tell(&mut self, found: Vec<Found>, now: u64) -> Vec<(u64, Act)> {
        let mut out = vec![];
        for mut f in found {
            if f.id.is_empty() {
                self.nth += 1;
                f.id = format!("{}:{}", self.session, self.nth);
            }
            let answer = matches!(f.what, What::Answer { .. });
            if !self.said.insert((f.id.clone(), answer)) {
                continue;
            }
            let t = match f.t {
                Some(t) => t,
                None if !self.before => now,
                // Not known to be new is left out.
                None => match self.clock {
                    Some(c) if c + MINUTE > self.since => now,
                    _ => continue,
                },
            };
            if t < self.since {
                continue;
            }
            let (agent, session, id) = (self.agent.clone(), self.session.clone(), f.id);
            let source = self.source;
            out.push((
                t,
                match f.what {
                    What::Call { tool, asks } => {
                        self.tools.push((id.clone(), tool.clone(), session.clone()));
                        Act::Call {
                            agent,
                            session,
                            id,
                            tool,
                            asks,
                            source,
                        }
                    }
                    What::Answer { ok, bytes } => {
                        // Without its call it says nothing.
                        let Some(i) = self.tools.iter().position(|x| x.0 == id) else {
                            continue;
                        };
                        let (_, tool, session) = self.tools.swap_remove(i);
                        Act::Answer {
                            agent,
                            session,
                            id,
                            tool,
                            ok,
                            bytes,
                            source,
                        }
                    }
                },
            ));
        }
        out
    }

    /// Whole lines, each of them JSON, or one text of JSON.
    pub fn json(&mut self, text: &str, now: u64) -> Vec<(u64, Act)> {
        let mut out = vec![];
        let whole = serde_json::from_str::<Value>(text).ok();
        let lines = if whole.is_none() { text } else { "" }.lines();
        // Most lines hold no call: those are not taken apart.
        let marks = [
            "all",
            "tool",
            "<timestamp>",
            "\"session_meta\"",
            "\"task_started\"",
            "\"task_complete\"",
            "\"turn_aborted\"",
            "\"stop_reason\"",
            "<task-id>",
            "\"type\":\"user\"",
            "-title\"",
            "\"$set\"",
            "\"projectHash\"",
        ];
        let mut whole = whole;
        for l in lines.map(Some).chain([None]) {
            let v = match l {
                Some(l) => {
                    let id = !self.known && NAMES.iter().any(|n| l.contains(n));
                    if !id && !marks.iter().any(|m| l.contains(m)) {
                        continue;
                    }
                    serde_json::from_str::<Value>(l).ok()
                }
                None => whole.take(),
            };
            let Some(v) = v else { continue };
            if self.copy(&v) {
                continue;
            }
            // Copilot has it inside, when a session begins or goes on.
            let begins = matches!(v["type"].as_str(), Some("session.start" | "session.resume"));
            let inside = v.get("data").filter(|_| begins).and_then(named);
            if let Some(id) = named(&v).or(inside) {
                self.is_of(id);
            }
            if !self.helper {
                self.name_in(&v);
            }
            self.clock = clock(&v).or(self.clock);
            let mut found = vec![];
            find(&v, None, 0, &mut found);
            out.extend(self.tell(found, now));
            out.extend(self.goes_behind(&v));
            out.extend(self.turned(&v));
        }
        out.extend(self.caught_up());
        out
    }

    /// Whether the agent works on a message or waits for one, for a recording that goes on from here.
    pub fn now(&self) -> Option<Act> {
        self.turn.map(|open| Act::Turn {
            agent: self.agent.clone(),
            session: self.session.clone(),
            open,
        })
    }

    /// The row for a line with which the agent begins to work, or is done, when that was not told yet.
    fn turned(&mut self, v: &Value) -> Vec<(u64, Act)> {
        let open = turn(v).filter(|_| !self.helper);
        // Without a time nobody knows what came first.
        let (Some(open), Some(t)) = (open, v.get("timestamp").and_then(moment)) else {
            return vec![];
        };
        if t < self.since {
            if self.up.is_some_and(|up| t >= up) {
                self.earlier = Some(open);
            }
            return vec![];
        }
        let mut out = Vec::from_iter(self.caught_up());
        out.extend(self.goes_to(t, open));
        out
    }

    /// The row for a line with which the last thing ends that the agent did not wait for.
    fn goes_behind(&mut self, v: &Value) -> Option<(u64, Act)> {
        let what = behind(v).filter(|_| !self.helper)?;
        let t = v.get("timestamp").and_then(moment)?;
        // What an earlier run of the agent started ended with it.
        if t < self.up.unwrap_or(self.since) {
            return None;
        }
        match what {
            Behind::Command(id) => self.behind.insert(id, Some(t)),
            Behind::Helper(id) => self.behind.insert(id, None),
            Behind::Over(id) => self.behind.remove(&id),
        };
        // What is before the recording is told with the first line after it.
        let open = self.answers.filter(|_| t >= self.since)?;
        self.goes_to(t, open)
    }

    /// The row for when it is `now` too long ago that the agent started what is still at work.
    pub fn waited(&mut self, now: u64) -> Option<(u64, Act)> {
        let had = self.behind.len();
        self.behind
            .retain(|_, began| began.is_none_or(|t| now.saturating_sub(t) < LONGEST_BEHIND));
        let open = self.answers.filter(|_| self.behind.len() < had)?;
        self.goes_to(now, open)
    }

    /// The last of what came before the recorder did.
    fn caught_up(&mut self) -> Option<(u64, Act)> {
        let open = self.earlier.take()?;
        self.goes_to(self.since, open)
    }

    fn goes_to(&mut self, t: u64, open: bool) -> Option<(u64, Act)> {
        self.answers = Some(open);
        let open = open || !self.behind.is_empty();
        let new = self.turn.replace(open) != Some(open);
        new.then(|| self.now().map(|act| (t, act))).flatten()
    }

    /// The newest rows of the table where `OpenCode` keeps the parts of a session.
    pub fn database<D: Read + Seek, W: Read + Seek>(
        &mut self,
        mut db: D,
        mut wal: Option<W>,
        now: u64,
    ) -> Vec<(u64, Act)> {
        let mut found: Vec<(Option<String>, Vec<Found>)> = vec![];
        let since = i64::try_from(self.since / 1_000_000).unwrap_or(i64::MAX);
        let read = sqlite::newest(&mut db, wal.as_mut(), "part", |row| {
            let made = row.iter().find_map(|v| match v {
                sqlite::Value::Int(n) if *n > 1_000_000_000_000 => Some(*n),
                _ => None,
            });
            if made.is_some_and(|m| m < since) {
                return false;
            }
            for v in row {
                if let sqlite::Value::Text(s) = v
                    && s.contains("callID")
                    && let Ok(v) = serde_json::from_str::<Value>(s)
                {
                    let mut one = vec![];
                    find(&v, None, 0, &mut one);
                    // OpenCode says that a tool starts when it gets to it, and the tool can be at work by then. The row is
                    // made when it reads that the model asks for the tool, which is before that, but not always before the
                    // tool is at work: `Story` allows for the rest.
                    let made = made.and_then(|m| u64::try_from(m).ok()?.checked_mul(1_000_000));
                    for f in &mut one {
                        if let (What::Call { .. }, Some(m)) = (&f.what, made) {
                            f.t = Some(f.t.map_or(m, |t| t.min(m)));
                        }
                    }
                    let session = row.iter().find_map(|v| match v {
                        sqlite::Value::Text(s) if s.starts_with("ses") => Some(s.clone()),
                        _ => None,
                    });
                    found.push((session, one));
                }
            }
            true
        });
        if read.is_none() {
            return vec![];
        }
        if let Some(columns) = sqlite::columns(&mut db, wal.as_mut(), "session") {
            let at = |name| columns.iter().position(|c| c == name);
            if let (Some(id), Some(title)) = (at("id"), at("title")) {
                let mut left = NEWEST;
                sqlite::newest(&mut db, wal.as_mut(), "session", |row| {
                    if let (Some(sqlite::Value::Text(id)), Some(sqlite::Value::Text(title))) =
                        (row.get(id), row.get(title))
                    {
                        self.called(id, title, true);
                    }
                    left -= 1;
                    left > 0
                });
            }
        }
        let new = |s: &&String| !self.parents.contains_key(*s);
        if found.iter().filter_map(|f| f.0.as_ref()).any(|s| new(&s)) {
            // It says no by itself what a row's columns are: its id comes first, and that of its parent is of the same kind.
            sqlite::newest(db, wal, "session", |row| {
                let mut ids = row.iter().filter_map(|v| match v {
                    sqlite::Value::Text(s) if s.starts_with("ses_") => Some(s.clone()),
                    _ => None,
                });
                if let Some(id) = ids.next() {
                    self.parents.insert(id, ids.next().unwrap_or_default());
                }
                true
            });
        }
        let mut out = vec![];
        // They came from the newest back.
        for (session, one) in found.into_iter().rev() {
            if let Some(session) = session {
                self.is_of(&session);
            }
            out.append(&mut self.tell(one, now));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    const T: u64 = 1_798_449_741_000_000_000;

    fn told(lines: &str) -> Vec<(u64, Act)> {
        let mut all = Log::new("x", "s", T, Source::Log).json(lines, T + 9_000_000_000);
        all.retain(|x| !matches!(x.1, Act::Turn { .. }));
        all
    }

    fn turns(lines: &[&str]) -> Vec<(u64, bool)> {
        let lines = lines.join("\n") + "\n";
        let all = Log::new("x", "s", T, Source::Log).json(&lines, T);
        let turn = |(t, act)| match act {
            Act::Turn { open, .. } => Some(((t - T) / 1_000_000_000, open)),
            _ => None,
        };
        all.into_iter().filter_map(turn).collect()
    }

    #[test]
    fn an_agent_works_while_something_that_it_did_not_wait_for_does() {
        let at = |s: u64, rest: &str| {
            format!(r#"{{"timestamp":"2026-12-28T09:22:{}Z",{rest}}}"#, 21 + s)
        };
        let done = |s| {
            at(
                s,
                r#""type":"assistant","message":{"content":[],"stop_reason":"end_turn"}"#,
            )
        };
        let tool = |s, result: &str| {
            let said =
                r#""type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"1"}]}"#;
            at(s, &format!(r#"{said},"toolUseResult":{result}"#))
        };
        let news = |s, id: &str, status: &str| {
            let said = format!(
                "<task-notification>\\n<task-id>{id}</task-id>\\n<status>{status}</status>"
            );
            at(
                s,
                &format!(r#""type":"queue-operation","operation":"enqueue","content":"{said}""#),
            )
        };
        let of = |lines: Vec<String>| turns(&lines.iter().map(String::as_str).collect::<Vec<_>>());
        let ask = || at(0, r#""type":"user","message":{"content":"build it"}"#);
        let build = || tool(1, r#"{"backgroundTaskId":"b1"}"#);
        let helper = || tool(2, r#"{"status":"async_launched","agentId":"a1"}"#);
        // Both must be over, and the first news of one can be that it runs.
        let all = vec![
            ask(),
            build(),
            helper(),
            done(3),
            news(4, "a1", "running"),
            news(5, "b1", "failed"),
            news(6, "a1", "completed"),
        ];
        assert_eq!(of(all), [(0, true), (6, false)]);
        // One that was stopped by the agent, before its last answer.
        let stopped = vec![ask(), build(), tool(2, r#"{"task_id":"b1"}"#), done(3)];
        assert_eq!(of(stopped), [(0, true), (3, false)]);
        // What was over before the last answer changes nothing, and what the user writes is no news.
        let quoted = at(
            4,
            r#""type":"user","message":{"content":"see <task-id>b1</task-id>"}"#,
        );
        assert_eq!(
            of(vec![ask(), build(), done(3), quoted]).last(),
            Some(&(0, true))
        );

        // A server never ends, a helper does.
        let mut log = Log::new("x", "s", T, Source::Log);
        log.json(&([ask(), build(), done(3)].join("\n") + "\n"), T);
        let minute = 60_000_000_000;
        assert_eq!(log.waited(T + 29 * minute), None);
        let over = log.waited(T + 31 * minute);
        assert!(
            matches!(over, Some((_, Act::Turn { open: false, .. }))),
            "{over:?}"
        );
        assert_eq!(log.waited(T + 32 * minute), None);
        let mut log = Log::new("x", "s", T, Source::Log);
        log.json(&([ask(), helper(), done(3)].join("\n") + "\n"), T);
        assert_eq!(log.waited(T + 90 * minute), None);
    }

    #[test]
    fn an_agent_works_until_its_last_answer_and_then_waits_for_the_person() {
        // T is 09:22:21.
        let says = |s: u64, kind: &str, message: &str| {
            format!(
                r#"{{"type":"{kind}","message":{message},"timestamp":"2026-12-28T09:22:{}Z"}}"#,
                21 + s
            )
        };
        let user = |s, text: &str| says(s, "user", &format!(r#"{{"content":"{text}"}}"#));
        let model = |s, why: &str| {
            says(
                s,
                "assistant",
                &format!(r#"{{"content":[],"stop_reason":{why}}}"#),
            )
        };
        let helper = |l: String| l.replacen('{', r#"{"isSidechain":true,"#, 1);
        let claude = [
            user(0, "fix it"),
            model(1, "null"),
            model(2, r#""tool_use""#),
            helper(model(3, r#""end_turn""#)),
            says(
                4,
                "user",
                r#"{"content":[{"type":"tool_result","tool_use_id":"1","content":"x"}]}"#,
            ),
            model(5, r#""end_turn""#),
            // A command that the agent itself carries out.
            user(6, "<command-name>/model</command-name>"),
            user(7, "go on"),
            says(
                8,
                "user",
                r#"{"content":[{"type":"text","text":"[Request interrupted by user]"}]}"#,
            ),
        ];
        let claude: Vec<_> = claude.iter().map(String::as_str).collect();
        assert_eq!(
            turns(&claude),
            [(0, true), (5, false), (7, true), (8, false)]
        );

        let event = |s: u64, kind: &str| {
            format!(
                r#"{{"timestamp":"2026-12-28T09:22:{}Z","type":"event_msg","payload":{{"type":"{kind}"}}}}"#,
                21 + s
            )
        };
        let codex = [
            event(0, "task_started"),
            event(1, "agent_message"),
            event(2, "task_complete"),
            event(3, "task_started"),
            event(4, "turn_aborted"),
        ];
        let mut codex: Vec<_> = codex.iter().map(String::as_str).collect();
        assert_eq!(
            turns(&codex),
            [(0, true), (2, false), (3, true), (4, false)]
        );
        // The turns of a helper say nothing of the conversation.
        let meta = r#"{"timestamp":"2026-12-28T09:22:21Z","type":"session_meta","payload":{"type":"session_meta","session_id":"a","parent_thread_id":"a"}}"#;
        codex.insert(0, meta);
        assert_eq!(turns(&codex), []);
    }

    fn names(log: &Log) -> Vec<(&str, &str)> {
        let mut all: Vec<_> = log.names().collect();
        all.sort_unstable();
        all
    }

    #[test]
    fn a_conversation_has_the_name_that_the_agent_gives_it_or_the_one_of_the_user() {
        // As the programs of 2026-12-30 wrote it.
        let mut claude = Log::new("Claude Code", "f", T, Source::Log);
        claude.json(
            concat!(
                r#"{"type":"user","message":{"content":"a"},"sessionId":"a"}"#,
                "\n",
                r#"{"type":"ai-title","aiTitle":"Shop login","sessionId":"a"}"#,
                "\n"
            ),
            T,
        );
        assert_eq!(names(&claude), [("a", "Shop login")]);
        claude.json(
            concat!(
                r#"{"type":"custom-title","customTitle":"My login","sessionId":"a"}"#,
                "\n",
                r#"{"type":"ai-title","aiTitle":"Another one","sessionId":"a"}"#,
                "\n"
            ),
            T,
        );
        assert_eq!(names(&claude), [("a", "My login")]);

        let mut gemini = Log::new("Gemini CLI", "f", T, Source::Log);
        gemini.json(
            concat!(
                r#"{"sessionId":"g","projectHash":"0","kind":"main"}"#,
                "\n",
                r#"{"$set":{"lastUpdated":"2026-12-30T12:43:49.221Z"}}"#,
                "\n"
            ),
            T,
        );
        assert_eq!(names(&gemini), []);
        gemini.json("{\"$set\":{\"summary\":\"Fix the login\"}}\n", T);
        assert_eq!(names(&gemini), [("g", "Fix the login")]);
    }

    #[test]
    fn copilot_says_inside_which_session_it_is() {
        let mut log = Log::new("Copilot", "events", T, Source::Log);
        let start = r#"{"type":"session.start","data":{"sessionId":"b7","version":1},"id":"5a"}"#;
        log.json(&format!("{start}\n"), T);
        assert_eq!(log.session(), Some("b7"));
        // Any other thing with an id in it is none.
        let mut log = Log::new("x", "f", T, Source::Log);
        log.json("{\"type\":\"note\",\"data\":{\"sessionId\":\"b8\"}}\n", T);
        assert_eq!(log.session(), None);
    }

    #[test]
    fn a_list_of_names_is_no_session() {
        let list = |text: &str| {
            let mut log = Log::new("x", "f", T, Source::Log);
            log.list(text);
            assert!(log.session().is_none());
            let all = names(&log);
            all.iter()
                .map(|(id, t)| format!("{id}: {t}"))
                .collect::<Vec<_>>()
        };
        // Codex writes a line for each change.
        let codex = concat!(
            r#"{"id":"1","thread_name":"Fix it","updated_at":"2026-12-30T12:43:48Z"}"#,
            "\n",
            r#"{"id":"2","thread_name":"Other"}"#,
            "\n",
            r#"{"id":"1","thread_name":"Shop login"}"#,
            "\n",
            r#"{"id":"3","thread_na"#
        );
        assert_eq!(list(codex), ["1: Shop login", "2: Other"]);
        let cline = "{\n  \"session_id\": \"c_1\",\n  \"prompt\": \"p\",\n  \"metadata\": {\n    \"title\": \"Fix it\"\n  }\n}\n";
        assert_eq!(list(cline), ["c_1: Fix it"]);
        let copilot = |name: &str| {
            list(&format!(
                "id: b7\ncwd: /w/shop\nname: {name}\nuser_named: false\n"
            ))
        };
        assert_eq!(copilot("Fix the login"), ["b7: Fix the login"]);
        assert_eq!(copilot("'It''s: here'"), ["b7: It's: here"]);
        assert_eq!(copilot(r#""a \"b\"""#), [r#"b7: a "b""#]);
        assert!(copilot("|-").is_empty() && list("name: x\n").is_empty());
        let app =
            r#"{"sessionId":"local_1","cliSessionId":"a","title":"Test it","titleSource":"auto"}"#;
        assert_eq!(list(app), ["a: Test it"]);
        assert!(list(r#"{"sessionId":"local_1","cliSessionId":"a"}"#).is_empty());
        for (path, is) in [
            ("/h/.codex/session_index.jsonl", true),
            ("/h/.copilot/session-state/b7/workspace.yaml", true),
            ("/h/.cline/data/sessions/1_a/1_a.json", true),
            ("/h/Claude/claude-code-sessions/a/b/local_1.json", true),
            ("/h/Claude/claude-code-sessions/local_1.json", false),
            ("/w/workspace.yaml", false),
            ("/h/.cline/data/sessions/1_a/1_a.messages.json", false),
            ("/h/.claude/sessions/30269.json", false),
        ] {
            assert_eq!(shape(path) == Some(Shape::Names), is, "{path}");
        }
    }

    #[test]
    fn opencode_names_its_sessions_in_their_table_and_new_ones_have_none() {
        let mut log = Log::new("OpenCode", "f", T, Source::Log);
        let db = include_bytes!("../tests/sqlite/opencode.db");
        log.database(Cursor::new(&db[..]), None::<Cursor<&[u8]>>, T);
        assert_eq!(names(&log), [("ses_1", "Shop login")]);
    }

    fn call(id: &str, tool: &str, asks: &[&str]) -> Act {
        Act::Call {
            agent: "x".into(),
            session: "s".into(),
            id: id.into(),
            tool: tool.into(),
            asks: asks.iter().map(|a| (*a).into()).collect(),
            source: Source::Log,
        }
    }

    fn answer(id: &str, tool: &str, ok: Option<bool>, bytes: u64) -> Act {
        Act::Answer {
            agent: "x".into(),
            session: "s".into(),
            id: id.into(),
            tool: tool.into(),
            ok,
            bytes,
            source: Source::Log,
        }
    }

    fn of(id: &str, mut act: Act) -> Act {
        if let Act::Call { session, .. } | Act::Answer { session, .. } = &mut act {
            *session = id.into();
        }
        act
    }

    const MS: u64 = 1_000_000;

    #[test]
    fn a_call_and_its_answer_in_the_words_of_claude_code() {
        let all = told(concat!(
            r#"{"type":"user","message":{"content":"tool"},"timestamp":"2026-12-28T09:22:21.000Z"}"#,
            "\n",
            r#"{"message":{"content":[{"type":"text","text":"x"},{"type":"tool_use","id":"1","name":"Bash","input":{"command":"ls","description":"why"}}]},"timestamp":"2026-12-28T09:22:21.100Z"}"#,
            "\n",
            r#"{"message":{"content":[{"type":"tool_use","id":"2","name":"Write","input":{"file_path":"/a","content":"k=v"}}]},"timestamp":"2026-12-28T09:22:21.150Z"}"#,
            "\n",
            r#"{"message":{"content":[{"type":"tool_result","tool_use_id":"1","content":"no","is_error":true}]},"timestamp":"2026-12-28T09:22:21.200Z"}"#,
            "\n",
            r#"{"message":{"content":[{"type":"tool_result","tool_use_id":"2","content":[{"type":"text","text":"k"}]}]},"timestamp":"2026-12-28T09:22:21.300Z"}"#,
            "\n",
            // What is left of a line that is still being written, and an answer whose call is not here.
            r#"{"message":{"content":[{"type":"tool_result","tool_use_id":"3","content":"no"}]},"timestamp":"2026-12-28T09:22:21.300Z"}"#,
            "\n",
            r#"{"message":{"content":[{"type":"tool_use","#,
        ));
        assert_eq!(
            all,
            [
                (T + 100 * MS, call("1", "Bash", &["ls", "(description)"])),
                (T + 150 * MS, call("2", "Write", &["(content)", "/a"])),
                (T + 200 * MS, answer("1", "Bash", Some(false), 2)),
                (T + 300 * MS, answer("2", "Write", Some(true), 28)),
            ]
        );
    }

    #[test]
    fn codex_calls_tools_one_by_one_or_in_a_program() {
        let line = |ms: u64, kind: &str, more: &str| {
            format!(
                r#"{{"timestamp":"2026-12-28T09:22:21.{ms}Z","payload":{{"type":"{kind}",{more}}}}}"#
            ) + "\n"
        };
        let lines = [
            line(
                100,
                "function_call",
                r#""call_id":"1","name":"exec_command","arguments":"{\"cmd\":\"npm test\"}""#,
            ),
            line(
                110,
                "function_call_output",
                r#""call_id":"1","output":"Wall time: 1\nProcess exited with code 3\nOutput:\n""#,
            ),
            line(
                120,
                "custom_tool_call",
                r#""call_id":"2","name":"exec","input":"const r = await tools.exec_command({\"cmd\": \"git status\"});\nawait tools.apply_patch(\"*** Begin Patch\\n*** Add File: a.js\\n+x\\n*** End Patch\");""#,
            ),
            line(
                130,
                "custom_tool_call_output",
                r#""call_id":"2","output":[{"type":"input_text","text":"Script completed\n"},{"type":"input_text","text":"{\"exit_code\":0}"}]"#,
            ),
            line(
                140,
                "custom_tool_call",
                r#""call_id":"3","name":"apply_patch","input":"*** Begin Patch\n*** Update File: b.js\n@@\n-x\n*** End Patch""#,
            ),
            line(
                150,
                "custom_tool_call_output",
                r#""call_id":"3","output":"what""#,
            ),
        ];
        let all: Vec<_> = told(&lines.concat()).into_iter().map(|x| x.1).collect();
        assert_eq!(
            all,
            [
                call("1", "exec_command", &["npm test"]),
                answer("1", "exec_command", Some(false), 48),
                call("2", "exec", &["git status", "Add File: a.js"]),
                answer("2", "exec", Some(true), 100),
                call("3", "apply_patch", &["Update File: b.js"]),
                answer("3", "apply_patch", None, 4),
            ]
        );
    }

    #[test]
    fn gemini_writes_a_call_twice_and_cline_all_of_them_each_time() {
        let gemini = |status: &str, ms: u64, result: &str| {
            format!(
                r#"{{"timestamp":"2026-12-28T09:22:21.100Z","type":"gemini","toolCalls":[{{"id":"1","name":"run_shell_command","args":{{"command":"ls"}},"status":"{status}","timestamp":"2026-12-28T09:22:21.{ms}Z"{result}}}]}}"#
            ) + "\n"
        };
        let output = r#","result":[{"functionResponse":{"response":{"output":"Output: x\nExit Code: 1\n"}}}]"#;
        let all = told(&(gemini("scheduled", 101, "") + &gemini("success", 400, output)));
        assert_eq!(
            all[0],
            (T + 100 * MS, call("1", "run_shell_command", &["ls"]))
        );
        assert_eq!(
            all[1],
            (
                T + 400 * MS,
                answer("1", "run_shell_command", Some(false), 74)
            )
        );
        assert_eq!(all.len(), 2);

        let mut log = Log::new("x", "s", T, Source::Log);
        let ask = r#"{"content":[{"type":"tool_use","id":"1","name":"run_commands","input":{"commands":["ls","pwd"]}}],"ts":1798449741100}"#;
        let done = r#"{"content":[{"type":"tool_result","tool_use_id":"1","content":[{"query":"ls","success":true},{"query":"pwd","success":false}]}],"ts":1798449741200}"#;
        let first = log.json(&format!(r#"{{"messages":[{ask}]}}"#), 0);
        assert_eq!(
            first,
            [(T + 100 * MS, call("1", "run_commands", &["ls", "pwd"]))]
        );
        let more = log.json(&format!(r#"{{"messages":[{ask},{done}]}}"#), 0);
        assert_eq!(
            more,
            [(T + 200 * MS, answer("1", "run_commands", Some(false), 63))]
        );
    }

    #[test]
    fn the_api_that_most_models_have_and_an_open_code_part() {
        let all = told(concat!(
            r#"{"role":"assistant","tool_calls":[{"id":"1","type":"function","function":{"name":"sh","arguments":"{\"command\":\"ls\"}"}}]}"#,
            "\n",
            r#"{"role":"tool","tool_call_id":"1","content":"a"}"#,
            "\n",
            r#"{"type":"tool","callID":"2","tool":"bash","state":{"status":"pending","input":{}}}"#,
            "\n",
            r#"{"type":"tool","callID":"2","tool":"bash","state":{"status":"completed","input":{"command":"pwd"},"output":"/","metadata":{"exit":1},"time":{"start":1798449741100,"end":1798449741200}}}"#,
        ));
        assert_eq!(
            all,
            [
                // It has no time: when it was seen.
                (T + 9000 * MS, call("1", "sh", &["ls"])),
                (T + 9000 * MS, answer("1", "sh", None, 1)),
                (T + 100 * MS, call("2", "bash", &["pwd"])),
                (T + 200 * MS, answer("2", "bash", Some(false), 1)),
            ]
        );
    }

    #[test]
    fn a_tool_of_open_code_can_be_at_work_before_it_is_said_to_start() {
        let db = include_bytes!("../tests/sqlite/opencode.db");
        let mut log = Log::new("x", "s", T, Source::Log);
        let all = log.database(Cursor::new(db), None::<Cursor<&[u8]>>, T + 9000 * MS);
        let mut call = call("1", "read", &["/a/README.md"]);
        let mut answer = answer("1", "read", Some(true), 1);
        for a in [&mut call, &mut answer] {
            if let Act::Call { session, .. } | Act::Answer { session, .. } = a {
                *session = "ses_1".into();
            }
        }
        assert_eq!(all, [(T + 80 * MS, call), (T + 120 * MS, answer)]);
    }

    #[test]
    fn what_was_before_this_recording_is_left_out_and_only_some_files_are_sessions() {
        let old = r#"{"content":[{"type":"tool_use","id":"1","name":"B","input":{}},{"type":"tool_result","tool_use_id":"1"}],"ts":1798449740000}"#;
        assert_eq!(told(old), []);
        for (path, is) in [
            ("/h/.claude/projects/a/b.jsonl", Some(Shape::Lines)),
            ("C:\\x\\1.messages.json", Some(Shape::Whole)),
            ("/any/where/opencode.db", Some(Shape::Database)),
            ("/h/package.json", None),
            ("/h/a.txt", None),
        ] {
            assert_eq!(shape(path), is, "{path}");
        }
        assert_eq!(kept_in("/h/opencode.db-wal"), "/h/opencode.db");
        assert_eq!(kept_in("/h/notes.txt-wal"), "/h/notes.txt-wal");
    }

    /// The next four are after the tests of `parser.rs` of AgentSight, which says what Cursor, CodeBuddy and Codex write.
    #[test]
    fn a_call_of_cursor_has_no_id_and_no_time() {
        let mut log = Log::new("x", "s", T, Source::Log);
        let ask = |tool: &str, input: &str| {
            format!(
                r#"{{"role":"assistant","message":{{"content":[{{"type":"tool_use","name":"{tool}","input":{input}}}]}}}}"#
            ) + "\n"
        };
        let lines = [
            r#"{"role":"user","message":{"content":[{"type":"text","text":"do work"}]}}"#
                .to_owned()
                + "\n",
            ask("Shell", r#"{"command":"cargo test","description":"run"}"#),
            ask(
                "StrReplace",
                r#"{"path":"/repo/a.rs","old_string":"x","new_string":"y"}"#,
            ),
            ask("NeverSeen", r#"{"whatever":1}"#),
            r#"{"type":"turn_ended","status":"error","error":"aborted"}"#.to_owned() + "\n",
        ];
        let got = log.json(&lines.concat(), T + 5);
        let calls = [
            call("s:1", "Shell", &["cargo test", "(description)"]),
            call(
                "s:2",
                "StrReplace",
                &["(new_string)", "(old_string)", "/repo/a.rs"],
            ),
            call("s:3", "NeverSeen", &["(whatever)"]),
        ];
        assert_eq!(got, calls.clone().map(|c| (T + 5, c)));
        // The next line goes on counting, and the same file from its beginning has nothing new.
        let more = log.json(&ask("Shell", r#"{"command":"ls"}"#), T + 6);
        assert_eq!(more, [(T + 6, call("s:4", "Shell", &["ls"]))]);
        log.again();
        assert_eq!(log.json(&lines.concat(), T + 7), []);
    }

    #[test]
    fn an_agent_that_ran_before_the_recorder_did_is_in_the_middle_of_its_turn() {
        // Of an agent of before, that was killed; what this one was asked twice; its last answer.
        let at = |s: u64, kind: &str| {
            format!(
                r#"{{"type":"event_msg","payload":{{"type":"{kind}"}},"timestamp":"2026-12-28T09:22:{}Z"}}"#,
                21 + s
            )
        };
        let old = [at(0, "task_started")].join("\n");
        let asked = [
            at(2, "task_started"),
            at(3, "task_complete"),
            at(4, "task_started"),
        ];
        let done = at(9, "task_complete");
        let all = |lines: &[&str]| {
            let mut log = Log::new("Codex", "s", T + 5_000_000_000, Source::Log);
            log.up_since(T + 1_000_000_000);
            let of = |(t, act)| match act {
                Act::Turn { open, .. } => Some(((t - T) / 1_000_000_000, open)),
                _ => None,
            };
            let told = lines.iter().flat_map(|l| log.json(&format!("{l}\n"), T));
            told.filter_map(of).collect::<Vec<_>>()
        };
        let asked = asked.join("\n");
        let whole = format!("{old}\n{asked}\n{done}");
        assert_eq!(all(&[&whole]), [(5, true), (9, false)]);
        assert_eq!(all(&[&old, &asked, &done]), [(5, true), (9, false)]);
        assert_eq!(all(&[&old]), []);
    }

    #[test]
    fn a_session_that_goes_on_has_only_the_calls_since_then() {
        // 10:12 PM five hours behind is 3:12 of the next day.
        let at = |when: &str| {
            format!(
                r#"{{"role":"user","message":{{"content":[{{"type":"text","text":"<timestamp>{when}</timestamp>\n<user_query>go</user_query>"}}]}}}}"#
            ) + "\n"
        };
        let of = |when: &str| clock(&serde_json::from_str(&at(when)).unwrap());
        let then = 1_786_158_720_000 * MS;
        assert_eq!(of("Friday, Aug 7, 2026, 10:12 PM (UTC-5)"), Some(then));
        assert_eq!(of("Saturday, Aug 8, 2026, 3:12 AM"), Some(then));
        assert_eq!(of("Saturday, Aug 8, 2026, 8:42 AM (UTC+5:30)"), Some(then));
        assert_eq!(of("soon"), None);

        let ask = |c: &str| {
            format!(
                r#"{{"role":"assistant","message":{{"content":[{{"type":"tool_use","name":"Shell","input":{{"command":"{c}"}}}}]}}}}"#
            ) + "\n"
        };
        let new = || {
            let mut log = Log::new("x", "s", then + 30_000 * MS, Source::Log);
            log.was_there();
            log
        };
        let all = ask("older")
            + &at("Friday, Aug 7, 2026, 9:01 PM (UTC-5)")
            + &ask("old")
            + &at("Friday, Aug 7, 2026, 10:12 PM (UTC-5)")
            + &ask("new");
        let now = then + 31_000 * MS;
        assert_eq!(
            new().json(&all, now),
            [(now, call("s:3", "Shell", &["new"]))]
        );
        // Nothing says when: it is not told as if it were now, and what comes after the first look is.
        let mut log = new();
        assert_eq!(log.json(&ask("when"), now), []);
        log.looked();
        assert_eq!(
            log.json(&ask("now"), now),
            [(now, call("s:2", "Shell", &["now"]))]
        );
    }

    #[test]
    fn a_session_of_codex_made_from_another_has_only_its_own_calls() {
        let item = |id: &str| {
            format!(
                r#"{{"type":"response_item","payload":{{"type":"function_call","name":"sh","call_id":"{id}","arguments":"{{}}"}}}}"#
            )
        };
        let began = |at: &str| {
            format!(
                r#"{{"type":"event_msg","payload":{{"type":"task_started","started_at":{at}}}}}"#
            )
        };
        let meta = |more: &str| {
            format!(
                r#"{{"type":"session_meta","payload":{{"id":"child","timestamp":"2026-12-28T09:22:21Z"{more}}}}}"#
            )
        };
        let ids = |lines: &[String]| -> Vec<String> {
            let of = |(_, a)| match a {
                Act::Call { id, .. } => id,
                a => panic!("{a:?}"),
            };
            told(&lines.join("\n")).into_iter().map(of).collect()
        };
        for parent in [
            r#","forked_from_id":"p""#,
            r#","parent_thread_id":"p""#,
            r#","source":{"subagent":{"thread_spawn":{"parent_thread_id":"p"}}}"#,
        ] {
            let lines = [
                meta(parent),
                meta(""),
                began("1798449000.5"),
                item("copied"),
                began("1798449741"),
                item("own"),
            ];
            assert_eq!(ids(&lines), ["own"], "{parent}");
        }
        assert_eq!(ids(&[meta(""), item("own")]), ["own"]);
    }

    #[test]
    fn code_buddy_writes_like_others_and_one_of_several_commands_can_fail() {
        let line = r#"{"id":"a1","timestamp":1798449741380,"type":"message","role":"assistant","content":[{"type":"output_text","text":"hi"},{"type":"tool_use","id":"tool-1","name":"Read","input":{"path":"/w/README.md"}}],"sessionId":"cb","cwd":"/w"}"#;
        assert_eq!(
            told(line),
            [(
                T + 380 * MS,
                of("cb", call("tool-1", "Read", &["/w/README.md"]))
            )]
        );

        let ok = |s: &str| went(&Value::String(s.into()));
        assert_eq!(
            ok("Script completed\nExit code: 0\nExit code: 7"),
            Some(false)
        );
        assert_eq!(
            ok("Exit code: 0\nExit code: 0\nOutput:\nExit code: 7"),
            Some(true)
        );
        assert_eq!(ok("Exit code: 0\nOutput:\nExit code: 7"), Some(true));
        let each = serde_json::json!([{"text": "Exit code: 0"}, {"text": "Exit code: 2"}]);
        assert_eq!(went(&each), Some(false));
    }

    #[test]
    fn an_agent_has_the_name_that_its_hook_gives_it() {
        for (agent, name) in [
            ("Claude Code", "claude-code"),
            ("Gemini CLI", "gemini-cli"),
            ("GitHub Copilot CLI", "copilot"),
            ("My Own", "my-own"),
        ] {
            assert_eq!(hook_name(agent), name);
        }
    }

    #[test]
    fn a_text_that_goes_very_deep_does_no_harm() {
        let deep = "[".repeat(100) + "1" + &"]".repeat(100);
        assert_eq!(told(&deep), []);
    }

    #[test]
    fn a_file_says_which_conversation_it_is_of() {
        let meta = |more: &str| {
            format!(
                r#"{{"type":"session_meta","payload":{{"timestamp":"2026-12-28T09:22:21Z",{more}}}}}"#
            )
        };
        for (lines, id) in [
            // Claude Code, on a line that holds no call, and Gemini CLI.
            (
                r#"{"type":"user","sessionId":"a","message":{}}"#.into(),
                Some("a"),
            ),
            // Cline.
            (
                "{\n \"sessionId\": \"b_1\",\n \"messages\": []\n}".into(),
                Some("b_1"),
            ),
            // Codex: before it had conversations of several threads, a helper, and one made from a copy.
            (meta(r#""id":"c""#), Some("c")),
            (
                meta(r#""session_id":"c","id":"d","parent_thread_id":"c""#),
                Some("c"),
            ),
            (
                meta(r#""id":"d","forked_from_id":"c""#) + "\n" + &meta(r#""id":"c""#),
                Some("d"),
            ),
            // Nothing that is no id.
            (r#"{"sessionId":"two words"}"#.into(), None),
            (r#"{"sessionId":""}"#.into(), None),
            (r#"{"role":"user","content":"\"sessionId\""}"#.into(), None),
        ] {
            let mut log = Log::new("x", "name", T, Source::Log);
            log.json(&lines, T);
            assert_eq!(log.session(), id, "{lines}");
        }
    }

    #[test]
    fn the_answer_to_a_call_is_of_the_conversation_of_the_call() {
        let mut log = Log::new("x", "name", T, Source::Model);
        let found = |id: &str, what| Found {
            t: None,
            id: id.into(),
            what,
        };
        let ask = || What::Call {
            tool: "B".into(),
            asks: vec![],
        };
        log.is_of("a");
        log.tell(vec![found("1", ask())], T);
        log.is_of("b");
        let end = What::Answer { ok: None, bytes: 0 };
        let all = log.tell(vec![found("1", end), found("2", ask())], T);
        assert_eq!(
            all.into_iter().map(|a| a.1).collect::<Vec<_>>(),
            [
                Act::Answer {
                    agent: "x".into(),
                    session: "a".into(),
                    id: "1".into(),
                    tool: "B".into(),
                    ok: None,
                    bytes: 0,
                    source: Source::Model
                },
                Act::Call {
                    agent: "x".into(),
                    session: "b".into(),
                    id: "2".into(),
                    tool: "B".into(),
                    asks: vec![],
                    source: Source::Model
                },
            ]
        );
    }

    #[test]
    fn a_helper_works_on_the_conversation_it_was_begun_from() {
        let mut log = Log::new("x", "name", T, Source::Log);
        for (id, up) in [("c", "b"), ("b", "a"), ("a", ""), ("l", "m"), ("m", "l")] {
            log.parents.insert(id.into(), up.into());
        }
        assert_eq!(
            [log.main("c"), log.main("a"), log.main("z")],
            ["a", "a", "z"]
        );
        log.main("l");
    }
}
