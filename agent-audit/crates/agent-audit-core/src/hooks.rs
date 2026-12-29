//! What an agent says about its own tool calls, through its hooks. Every agent names things its own way; the
//! names are looked for in all the ways the nine supported agents use, so an agent that changes from one to another
//! keeps working. Only what a call asks for is kept (commands, paths, addresses), never file contents or output.
use crate::row::Act;
use serde_json::Value;

/// The agents with a hook, and the events the recorder registers for: before a tool, after it, and a prompt.
pub const AGENTS: &[(&str, &[&str])] = &[
    (
        "claude-code",
        &[
            "PreToolUse",
            "PostToolUse",
            "PostToolUseFailure",
            "UserPromptSubmit",
        ],
    ),
    ("codex", &["PreToolUse", "PostToolUse", "UserPromptSubmit"]),
    ("gemini-cli", &["BeforeTool", "AfterTool", "BeforeAgent"]),
    (
        "cursor",
        &[
            "preToolUse",
            "postToolUse",
            "postToolUseFailure",
            "beforeSubmitPrompt",
        ],
    ),
    (
        "copilot",
        &["preToolUse", "postToolUse", "userPromptSubmitted"],
    ),
    ("cline", &["PreToolUse", "PostToolUse", "UserPromptSubmit"]),
    ("opencode", &["tool.execute.before", "tool.execute.after"]),
    ("kiro", &["PreToolUse", "PostToolUse", "UserPromptSubmit"]),
    (
        "windsurf",
        &["PreToolUse", "PostToolUse", "UserPromptSubmit"],
    ),
];

/// Keys of a tool's input that say what it will act on.
const ASKS: &[&str] = &[
    "command",
    "cmd",
    "commands",
    "script",
    "command_line",
    "file_path",
    "filePath",
    "absolute_path",
    "notebook_path",
    "path",
    "paths",
    "files",
    "dir_path",
    "cwd",
    "url",
    "urls",
    "query",
    "pattern",
    "glob",
    "file_pattern",
    "include",
];
const MOST: usize = 4000;

/// The first of these keys that holds something, looked for at the top and one level down.
fn find<'a>(v: &'a Value, keys: &[&str]) -> Option<&'a Value> {
    const INSIDE: &[&str] = &[
        "tool_call",
        "toolCall",
        "preToolUse",
        "postToolUse",
        "userPromptSubmit",
        "tool_info",
        "data",
    ];
    std::iter::once(v)
        .chain(INSIDE.iter().filter_map(|k| v.get(k)))
        .find_map(|o| keys.iter().find_map(|k| o.get(k)))
        .filter(|v| !v.is_null())
}

fn text(v: &Value, keys: &[&str]) -> String {
    match find(v, keys) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

enum When {
    Before,
    After,
    Prompt,
}

fn when(event: &str) -> Option<When> {
    let e = event.to_ascii_lowercase();
    if e.contains("prompt") || e == "beforeagent" {
        Some(When::Prompt)
    } else if e.starts_with("pre") || e.contains("before") {
        Some(When::Before)
    } else if e.starts_with("post") || e.contains("after") {
        Some(When::After)
    } else {
        None
    }
}

/// What agents call the id of a conversation when they call a hook.
const SESSION: [&str; 6] = [
    "session_id",
    "sessionId",
    "sessionID",
    "conversation_id",
    "taskId",
    "trajectory_id",
];

/// The rows of one hook call. Input that is not understood gives a row that says so, never an error: a recorder must
/// not stop an agent.
pub fn read(agent: &str, event: &str, input: &str) -> Vec<Act> {
    let Some(when) = when(event) else {
        return vec![];
    };
    let v: Value = serde_json::from_str(input).unwrap_or(Value::Null);
    // Cline gives each agent of a conversation an id of its own (`taskId`), and beside it that of the conversation, which
    // its session file has too.
    let root = text(&v["sessionContext"], &["rootSessionId"]);
    let session = if root.is_empty() {
        text(&v, &SESSION)
    } else {
        root
    };
    let (agent, id) = (
        agent.to_owned(),
        text(
            &v,
            &[
                "tool_use_id",
                "toolUseId",
                "toolCallId",
                "tool_call_id",
                "callID",
                "call_id",
                "id",
            ],
        ),
    );
    if let When::Prompt = when {
        let chars = text(&v, &["prompt", "userPrompt", "user_prompt", "message"])
            .chars()
            .count() as u64;
        return vec![Act::Prompt {
            agent,
            session,
            chars,
        }];
    }
    let mut tool = text(&v, &["tool_name", "toolName", "tool", "name"]);
    if tool.is_empty() {
        tool = "unknown".into();
    }
    let body = find(
        &v,
        &[
            "tool_input",
            "toolInput",
            "toolArgs",
            "args",
            "parameters",
            "input",
        ],
    );
    let body = match body {
        // Some agents send the input as text that holds JSON.
        Some(Value::String(s)) => {
            serde_json::from_str(s).unwrap_or_else(|_| Value::String(s.clone()))
        }
        Some(b) => b.clone(),
        None => Value::Null,
    };
    if let When::Before = when {
        return vec![Act::Call {
            agent,
            session,
            id,
            tool,
            asks: asks(&body),
            source: crate::Source::Hook,
        }];
    }
    let answer = find(
        &v,
        &[
            "tool_response",
            "tool_output",
            "toolResult",
            "tool_result",
            "result",
            "output",
        ],
    );
    let ok = if event.to_ascii_lowercase().contains("failure") {
        Some(false)
    } else {
        // The first two have an event of its own for a tool that failed. The others say an error, or nothing at all, but
        // take a command that failed for one that worked: how its program ended is in the recording (`Story`).
        let says_errors = match agent.as_str() {
            "claude-code" | "cursor" => true,
            "gemini-cli" => tool != "run_shell_command",
            "opencode" => tool != "bash",
            _ => false,
        };
        let otherwise = says_errors.then_some(true);
        success(&v, answer).or(otherwise)
    };
    let bytes = match answer {
        Some(Value::String(s)) => s.len() as u64,
        Some(a) => a.to_string().len() as u64,
        None => 0,
    };
    vec![Act::Answer {
        agent,
        session,
        id,
        tool,
        ok,
        bytes,
        source: crate::Source::Hook,
    }]
}

fn success(v: &Value, answer: Option<&Value>) -> Option<bool> {
    // Cline says that the tool worked when one of its commands did not. What each did is inside.
    let each = answer
        .and_then(|a| a.get("output"))
        .and_then(Value::as_array);
    if each.is_some_and(|a| {
        a.iter()
            .any(|o| o.get("success") == Some(&Value::Bool(false)))
    }) {
        return Some(false);
    }
    // Codex puts it in the first line of a patch's answer.
    if let Some(code) = answer
        .and_then(Value::as_str)
        .and_then(|s| s.strip_prefix("Exit code: "))
    {
        return code
            .lines()
            .next()?
            .trim()
            .parse()
            .ok()
            .map(|n: i64| n == 0);
    }
    for o in answer.into_iter().chain([v]).chain(v.get("postToolUse")) {
        if let Some(b) = ["success", "ok"].iter().find_map(|k| o.get(k)?.as_bool()) {
            return Some(b);
        }
        if let Some(b) = ["is_error", "isError"]
            .iter()
            .find_map(|k| o.get(k)?.as_bool())
        {
            return Some(!b);
        }
        if let Some(n) = ["exit_code", "exitCode", "exit"]
            .iter()
            .find_map(|k| o.get(k).or_else(|| o.get("metadata")?.get(k))?.as_i64())
        {
            return Some(n == 0);
        }
        if let Some(s) = o.get("resultType").and_then(Value::as_str) {
            return Some(s == "success");
        }
        if o.get("error").is_some_and(|e| !e.is_null()) {
            return Some(false);
        }
    }
    None
}

/// What a tool's input acts on. A key that is not in the list gives its name only, so a value that could be content or a
/// secret under an unknown name is never kept.
pub(crate) fn asks(input: &Value) -> Vec<String> {
    let mut out = Vec::new();
    match input {
        Value::Object(o) => {
            for (k, v) in o {
                if ASKS.contains(&k.as_str()) {
                    values(v, &mut out);
                } else {
                    out.push(format!("({k})"));
                }
            }
        }
        Value::String(_) => values(input, &mut out),
        _ => {}
    }
    out
}

fn values(v: &Value, out: &mut Vec<String>) {
    match v {
        // A patch names its files and then holds their contents: keep the names.
        Value::String(s) if s.contains("*** Begin Patch") => out.extend(
            s.lines()
                .filter(|l| {
                    [
                        "*** Add File: ",
                        "*** Update File: ",
                        "*** Delete File: ",
                        "*** Move to: ",
                    ]
                    .iter()
                    .any(|p| l.starts_with(p))
                })
                .map(|l| l.trim_start_matches("*** ").to_owned()),
        ),
        Value::String(s) if !s.is_empty() => out.push(cut(s)),
        // A command as a list of words is one command; a list of commands is several.
        Value::Array(a)
            if a.first()
                .and_then(Value::as_str)
                .is_some_and(|s| matches!(s, "bash" | "sh" | "/bin/bash" | "/bin/sh" | "zsh")) =>
        {
            out.push(cut(&a
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(" ")));
        }
        Value::Array(a) => a.iter().for_each(|v| values(v, out)),
        Value::Object(o) => ASKS
            .iter()
            .filter_map(|k| o.get(*k))
            .for_each(|v| values(v, out)),
        _ => {}
    }
}

fn cut(s: &str) -> String {
    match s.char_indices().nth(MOST) {
        Some((at, _)) => format!("{}… ({} more bytes)", &s[..at], s.len() - at),
        None => s.to_owned(),
    }
}

/// What a variable that an agent gives to the programs of its tools says about the call they are for. Codex names the call.
/// Our plugin does that for `OpenCode`.
pub fn call_id(name: &str, value: &str) -> Option<Act> {
    let ours = matches!(name, "CODEX_TOOL_CALL_ID" | "LOCKSMITH_TOOL_CALL_ID");
    let plain = |c: char| c.is_ascii_alphanumeric() || "_-.:".contains(c);
    (ours && !value.is_empty() && value.len() <= 200 && value.chars().all(plain))
        .then(|| Act::ForCall { id: value.into() })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(agent: &str, event: &str, input: &str) -> (String, String, String, Vec<String>) {
        match read(agent, event, input).remove(0) {
            Act::Call {
                session,
                id,
                tool,
                asks,
                ..
            } => (session, id, tool, asks),
            other => panic!("{other:?}"),
        }
    }
    fn answer(agent: &str, event: &str, input: &str) -> (String, Option<bool>) {
        match read(agent, event, input).remove(0) {
            Act::Answer { tool, ok, .. } => (tool, ok),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn the_length_of_a_request_to_cline_is_known() {
        let input = r#"{"taskId":"c","userPromptSubmit":{"prompt":"private","attachments":[]}}"#;
        let rows = read("cline", "UserPromptSubmit", input);
        assert!(matches!(&rows[..], [Act::Prompt { chars: 7, .. }]));
    }

    #[test]
    fn every_agents_way_of_asking_is_understood() {
        for (agent, event, input, session) in [
            (
                "claude-code",
                "PreToolUse",
                r#"{"session_id":"s","tool_name":"Bash","tool_input":{"command":"make"},"tool_use_id":"1"}"#,
                "s",
            ),
            (
                "codex",
                "PreToolUse",
                r#"{"session_id":"s","tool_name":"Bash","tool_input":{"command":"make"},"tool_use_id":"1"}"#,
                "s",
            ),
            (
                "gemini-cli",
                "BeforeTool",
                r#"{"session_id":"s","tool_name":"run_shell_command","tool_input":{"command":"make"}}"#,
                "s",
            ),
            (
                "cursor",
                "preToolUse",
                r#"{"conversation_id":"s","tool_name":"Shell","tool_input":{"command":"make"},"tool_use_id":"1"}"#,
                "s",
            ),
            (
                "copilot",
                "preToolUse",
                r#"{"sessionId":"s","toolName":"bash","toolArgs":"{\"command\":\"make\"}"}"#,
                "s",
            ),
            (
                "cline",
                "PreToolUse",
                r#"{"taskId":"s","preToolUse":{"toolName":"execute_command","parameters":{"command":"make"}}}"#,
                "s",
            ),
            (
                "cline",
                "PreToolUse",
                r#"{"taskId":"conv_1","sessionContext":{"rootSessionId":"s"},"tool_call":{"id":"1","name":"run_commands","input":{"commands":["make"]}}}"#,
                "s",
            ),
            (
                "opencode",
                "tool.execute.before",
                r#"{"tool":"bash","sessionID":"s","callID":"1","args":{"command":"make"}}"#,
                "s",
            ),
            (
                "kiro",
                "PreToolUse",
                r#"{"session_id":"s","tool_name":"execute_bash","tool_input":{"command":"make"}}"#,
                "s",
            ),
            (
                "windsurf",
                "PreToolUse",
                r#"{"session_id":"s","tool_name":"exec","tool_input":{"command":"make"}}"#,
                "s",
            ),
        ] {
            let (s, _, tool, asks) = call(agent, event, input);
            assert_eq!(
                (s.as_str(), asks),
                (session, vec!["make".to_string()]),
                "{agent}"
            );
            assert_ne!(tool, "unknown", "{agent}");
        }
    }

    #[test]
    fn file_contents_never_reach_a_row() {
        let (_, _, _, asks) = call(
            "claude-code",
            "PreToolUse",
            r#"{"tool_name":"Write","tool_input":{"file_path":"/a.rs","content":"private words"}}"#,
        );
        assert_eq!(asks, ["(content)", "/a.rs"]);
        let patch = r#"{"tool_name":"apply_patch","tool_input":{"command":"*** Begin Patch\n*** Update File: a.rs\n+private words\n*** Add File: b.rs\n+more\n*** End Patch"}}"#;
        assert_eq!(
            call("codex", "PreToolUse", patch).3,
            ["Update File: a.rs", "Add File: b.rs"]
        );
        let out = read(
            "claude-code",
            "PostToolUse",
            r#"{"tool_name":"Read","tool_response":{"content":"private words"}}"#,
        );
        assert!(!serde_json::to_string(&out).unwrap().contains("private"));
        let prompt = read(
            "claude-code",
            "UserPromptSubmit",
            r#"{"session_id":"s","prompt":"private"}"#,
        );
        assert_eq!(
            prompt,
            [Act::Prompt {
                agent: "claude-code".into(),
                session: "s".into(),
                chars: 7
            }]
        );
    }

    #[test]
    fn an_answer_says_if_it_worked() {
        for (agent, event, input, ok) in [
            (
                "claude-code",
                "PostToolUse",
                r#"{"tool_name":"Bash","tool_response":{"stdout":"x"}}"#,
                Some(true),
            ),
            (
                "claude-code",
                "PostToolUseFailure",
                r#"{"tool_name":"Bash","error":"no"}"#,
                Some(false),
            ),
            (
                "codex",
                "PostToolUse",
                r#"{"tool_name":"Bash","tool_response":{"exit_code":2}}"#,
                Some(false),
            ),
            (
                "copilot",
                "postToolUse",
                r#"{"toolName":"bash","toolResult":{"resultType":"success"}}"#,
                Some(true),
            ),
            (
                "cline",
                "PostToolUse",
                r#"{"postToolUse":{"toolName":"x","success":false,"result":"r"}}"#,
                Some(false),
            ),
            (
                "opencode",
                "tool.execute.after",
                r#"{"tool":"bash","output":{"metadata":{"exit":1}}}"#,
                Some(false),
            ),
            (
                "opencode",
                "tool.execute.after",
                r#"{"tool":"bash","output":"x"}"#,
                None,
            ),
            (
                "opencode",
                "tool.execute.after",
                r#"{"tool":"edit","output":"x"}"#,
                Some(true),
            ),
            (
                "gemini-cli",
                "AfterTool",
                r#"{"tool_name":"run_shell_command","tool_response":{"llmContent":"Exit Code: 3"}}"#,
                None,
            ),
            (
                "codex",
                "PostToolUse",
                r#"{"tool_name":"apply_patch","tool_response":"Exit code: 1\nOutput: no"}"#,
                Some(false),
            ),
            (
                "codex",
                "PostToolUse",
                r#"{"tool_name":"Bash","tool_response":"2 problems"}"#,
                None,
            ),
            (
                "cline",
                "PostToolUse",
                r#"{"tool_result":{"output":[{"success":false}]},"postToolUse":{"toolName":"x","success":true}}"#,
                Some(false),
            ),
            (
                "gemini-cli",
                "AfterTool",
                r#"{"tool_name":"x","tool_response":{"error":{"message":"no"}}}"#,
                Some(false),
            ),
            (
                "kiro",
                "PostToolUse",
                r#"{"tool_name":"x","tool_response":{"success":true}}"#,
                Some(true),
            ),
            (
                "cursor",
                "postToolUse",
                r#"{"tool_name":"x","tool_output":"{}"}"#,
                Some(true),
            ),
            (
                "claude-code",
                "PostToolUse",
                r#"{"tool_name":"x","tool_response":{"is_error":true}}"#,
                Some(false),
            ),
        ] {
            assert_eq!(answer(agent, event, input).1, ok, "{agent} {input}");
        }
    }

    #[test]
    fn input_nobody_expected_is_noted_and_never_stops_the_agent() {
        assert_eq!(call("codex", "PreToolUse", "not json").2, "unknown");
        assert_eq!(
            call(
                "codex",
                "PreToolUse",
                r#"{"tool_name":"x","tool_input":[1]}"#
            )
            .3,
            Vec::<String>::new()
        );
        assert!(read("codex", "SessionStart", "{}").is_empty());
        let long = format!(
            r#"{{"tool_name":"x","tool_input":{{"command":"{}"}}}}"#,
            "é".repeat(5000)
        );
        assert!(call("codex", "PreToolUse", &long).3[0].ends_with("… (2000 more bytes)"));
    }

    #[test]
    fn every_registered_event_gives_a_row() {
        for (agent, events) in AGENTS {
            for e in *events {
                assert_eq!(read(agent, e, "{}").len(), 1, "{agent} {e}");
            }
        }
    }

    #[test]
    fn only_the_id_of_a_call_is_taken_from_an_environment() {
        let id = |k: &str, v: &str| call_id(k, v);
        let one = Some(Act::ForCall {
            id: "call_1".into(),
        });
        assert_eq!(id("CODEX_TOOL_CALL_ID", "call_1"), one);
        assert_eq!(id("LOCKSMITH_TOOL_CALL_ID", "call_1"), one);
        for (k, v) in [
            ("LOCKSMITH_TOKEN", "call_1"),
            ("CODEX_TOOL_CALL_ID", ""),
            ("CODEX_TOOL_CALL_ID", "a b"),
            ("CODEX_TOOL_CALL_ID", &"a".repeat(201)),
        ] {
            assert_eq!(id(k, v), None, "{k}");
        }
    }
}
