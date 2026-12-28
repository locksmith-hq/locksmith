//! Tool calls from what an agent keeps of its session. Agents write down every call with its id and its answer, for
//! themselves: nobody has to set anything up. Which agent it is, or in which folder it does that, does not matter here: a
//! call is known by the shape that the model's API gives it, which agents keep.
use crate::hooks::{AGENTS, asks};
use crate::row::{Act, Source};
use crate::sqlite;
use serde_json::Value;
use std::collections::HashSet;
use std::io::{Read, Seek};

/// How a file is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shape {
    /// A line for each thing, and new ones at the end.
    Lines,
    /// One text that is written again each time.
    Whole,
    /// A file of `SQLite`.
    Database,
}

/// Whether an agent may keep its session in a file with this name.
pub fn shape(path: &str) -> Option<Shape> {
    let low = path.replace('\\', "/").to_ascii_lowercase();
    let name = low.rsplit('/').next()?;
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

/// The calls that one file told of.
pub struct Log {
    agent: String,
    session: String,
    /// What is older was in another recording.
    since: u64,
    source: Source,
    /// Each call and each answer once: many agents write a call again with its answer.
    said: HashSet<(String, bool)>,
    /// The tool of a call, for its answer.
    tools: Vec<(String, String)>,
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
            a.iter().find_map(|x| went(x.get("text")?)).or_else(|| {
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
            if let Some(id) = text(v, &["id"]) {
                add(now, id, call(text(v, &["name"]), input(o.get("input"))));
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

/// `Claude Code` is `claude-code` for its hook, which has to be the same agent: see `Story`.
fn hook_name(agent: &str) -> String {
    let low = agent.to_lowercase().replace(' ', "-");
    let known = AGENTS.iter().find(|a| low.contains(a.0));
    known.map_or(low.clone(), |a| a.0.into())
}

impl Log {
    pub fn new(agent: &str, session: &str, since: u64, source: Source) -> Self {
        Self {
            // As its hook would call it.
            agent: hook_name(agent),
            session: session.into(),
            since,
            source,
            said: HashSet::new(),
            tools: vec![],
        }
    }

    /// What is new in these: each with its time. `now` is for what has none.
    pub fn tell(&mut self, found: Vec<Found>, now: u64) -> Vec<(u64, Act)> {
        let mut out = vec![];
        for f in found {
            let answer = matches!(f.what, What::Answer { .. });
            if !self.said.insert((f.id.clone(), answer)) {
                continue;
            }
            let t = f.t.unwrap_or(now);
            if t < self.since {
                continue;
            }
            let (agent, session, id) = (self.agent.clone(), self.session.clone(), f.id);
            let source = self.source;
            out.push((
                t,
                match f.what {
                    What::Call { tool, asks } => {
                        self.tools.push((id.clone(), tool.clone()));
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
                        Act::Answer {
                            agent,
                            session,
                            id,
                            tool: self.tools.swap_remove(i).1,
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
        let mut found = vec![];
        let whole = serde_json::from_str::<Value>(text).ok();
        let lines = if whole.is_none() { text } else { "" }.lines();
        // Most lines hold no call: those are not taken apart.
        let marks = ["all", "tool"];
        let lines = lines.filter(|l| marks.iter().any(|m| l.contains(m)));
        let lines = lines.filter_map(|l| serde_json::from_str::<Value>(l).ok());
        for v in whole.into_iter().chain(lines) {
            find(&v, None, 0, &mut found);
        }
        self.tell(found, now)
    }

    /// The newest rows of the table where `OpenCode` keeps the parts of a session.
    pub fn database<D: Read + Seek, W: Read + Seek>(
        &mut self,
        db: D,
        wal: Option<W>,
        now: u64,
    ) -> Vec<(u64, Act)> {
        let mut found = vec![];
        let since = i64::try_from(self.since / 1_000_000).unwrap_or(i64::MAX);
        let read = sqlite::newest(db, wal, "part", |row| {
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
                    // The rows come from the newest back, and a call before its answer.
                    one.reverse();
                    found.append(&mut one);
                }
            }
            true
        });
        if read.is_none() {
            return vec![];
        }
        found.reverse();
        self.tell(found, now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: u64 = 1_798_449_741_000_000_000;

    fn told(lines: &str) -> Vec<(u64, Act)> {
        Log::new("x", "s", T, Source::Log).json(lines, T + 9_000_000_000)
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
}
