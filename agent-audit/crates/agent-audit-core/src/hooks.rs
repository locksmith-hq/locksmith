//! What an agent says about its own tool calls, through its hooks. Every agent names things its own way; the
//! names are looked for in all the ways the supported agents use, so an agent that changes from one to another
//! keeps working. Only what a call asks for is kept (commands, paths, addresses), never file contents or output.
//! Of the conversation: how each prompt begins and what the agent answers at the end, without secrets.
use crate::antigravity;
use crate::clean::Cleaner;
use crate::row::{Act, Sub};
use crate::sub;
use serde_json::Value;

/// The agents with a hook, and the events the recorder registers for: before a tool, after it, a prompt, and
/// where the agent tells it, the answer at the end.
pub const AGENTS: &[(&str, &[&str])] = &[
    (
        "claude-code",
        &[
            "PreToolUse",
            "PostToolUse",
            "PostToolUseFailure",
            "UserPromptSubmit",
            "Stop",
        ],
    ),
    (
        "codex",
        &["PreToolUse", "PostToolUse", "UserPromptSubmit", "Stop"],
    ),
    (
        "gemini-cli",
        &["BeforeTool", "AfterTool", "BeforeAgent", "AfterAgent"],
    ),
    (
        "cursor",
        &[
            "preToolUse",
            "postToolUse",
            "postToolUseFailure",
            "beforeSubmitPrompt",
            "afterAgentResponse",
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
    (
        antigravity::NAME,
        &["PreToolUse", "PostToolUse", "PreInvocation", "Stop"],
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
    // Antigravity.
    "CommandLine",
    "Path",
    "AbsolutePath",
    "TargetFile",
    "DirectoryPath",
    "SearchPath",
    "SearchDirectory",
    "ScriptPath",
    "ImagePaths",
    "Cwd",
    "Uri",
    "Url",
    "Query",
    "Pattern",
];
const MOST: usize = 4000;
/// How much of a prompt is kept, and of an answer.
const BEGINS: usize = 300;
const ANSWER: usize = 2000;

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
    Reply,
}

fn when(event: &str) -> Option<When> {
    let e = event.to_ascii_lowercase();
    if matches!(e.as_str(), "stop" | "afteragent" | "afteragentresponse") {
        Some(When::Reply)
    } else if e.contains("prompt") || e == "beforeagent" {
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
    let v: Value = serde_json::from_str(input).unwrap_or(Value::Null);
    let (event, v) = if agent == antigravity::NAME {
        match antigravity::hook(event, &v) {
            Some(said) => said,
            None => return vec![],
        }
    } else {
        (event, v)
    };
    let Some(when) = when(event) else {
        return vec![];
    };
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
        let whole = text(&v, &["prompt", "userPrompt", "user_prompt", "message"]);
        let asked = of_person(&whole);
        let automatic = asked.is_none();
        let asked = asked.unwrap_or(whole);
        return vec![Act::Prompt {
            agent,
            session,
            chars: asked.chars().count() as u64,
            automatic,
            text: words(&asked, BEGINS),
        }];
    }
    if let When::Reply = when {
        let said = text(&v, &["last_assistant_message", "prompt_response", "text"]);
        let text = words(&said, ANSWER);
        if text.is_empty() {
            return vec![];
        }
        return vec![Act::Reply {
            agent,
            session,
            text,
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
            asks: asks(&body),
            source: crate::Source::Hook,
            sub: Sub {
                starts: sub::starts(&tool, Some(&body)),
                ..sub::of_hook(&v)
            },
            tool,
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
    } else if agent == antigravity::NAME {
        v["success"].as_bool()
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

/// How a text of the conversation begins. Secrets go first: half of one would not be known for what it is.
fn words(s: &str, most: usize) -> String {
    let clean = Cleaner::new().text(s.trim());
    match clean.char_indices().nth(most) {
        // The last word goes whole: the recorder knows secrets that this does not. Some languages write no spaces, so a letter
        // beyond ASCII ends a word too. `Contents::row` looks after a secret that has such an end inside it.
        Some((at, _)) => {
            let whole = ends(&clean[..at]).next_back().unwrap_or(0);
            format!("{}…", clean[..whole].trim_end())
        }
        None => clean,
    }
}

/// Where a text can be cut, in bytes.
pub(crate) fn ends(s: &str) -> impl DoubleEndedIterator<Item = usize> {
    s.char_indices().filter_map(|(i, c)| match c {
        c if c.is_whitespace() => Some(i),
        c => (!c.is_ascii()).then(|| i + c.len_utf8()),
    })
}

/// What the person wrote of a prompt. None when the agent's own program wrote it: Claude Code sends one in tags when
/// something in the background is done. A message from a Claude project comes in tags too, with the person's words inside.
fn of_person(prompt: &str) -> Option<String> {
    let is = |tags: &[&str]| tags.iter().any(|t| prompt.trim_start().starts_with(t));
    let said = if is(&["<wake "]) {
        inside(prompt, "message", &["trigger=\"true\"", "from=\"human\""])
    } else if is(&["<relay ", "<coordinator-relay>", "<project_claude_message "]) {
        inside(prompt, "cited", &["author=\"user\""])
    } else if is(&["<task-notification>", "<system-reminder>"]) {
        vec![]
    } else {
        return Some(prompt.to_owned());
    };
    (!said.is_empty()).then(|| said.join("\n\n"))
}

/// The texts in the tags of this name that have all of these attributes, each line without the indent of the tags.
fn inside(s: &str, tag: &str, has: &[&str]) -> Vec<String> {
    let (open, close) = (format!("<{tag} "), format!("</{tag}>"));
    s.split(&open)
        .skip(1)
        .filter_map(|rest| {
            let (attributes, rest) = rest.split_once('>')?;
            let (text, _) = rest.split_once(&close)?;
            let lines: Vec<_> = text
                .trim()
                .lines()
                .map(|l| l.strip_prefix("      ").unwrap_or(l))
                .collect();
            (has.iter().all(|a| attributes.contains(a)) && !lines.is_empty())
                .then(|| lines.join("\n"))
        })
        .collect()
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
    fn a_call_names_the_sub_agent_and_never_what_it_was_told_to_do() {
        let of = |agent, event, input| match read(agent, event, input).remove(0) {
            Act::Call { session, sub, .. } => {
                (session, serde_json::to_string(&sub).unwrap_or_default())
            }
            a => panic!("{a:?}"),
        };
        let start = r#"{"session_id":"s","tool_name":"Agent","tool_input":{"subagent_type":"Explore","description":"Find the key","prompt":"Look for it"}}"#;
        let work = r#"{"session_id":"s","agent_id":"a1","agent_type":"Explore","tool_name":"Bash","tool_input":{"command":"ls"}}"#;
        let cline = r#"{"taskId":"t","sessionContext":{"rootSessionId":"s"},"agent_id":"b","parent_agent_id":"a","tool_call":{"id":"1","name":"run_commands","input":{"commands":["ls"]}}}"#;
        for (agent, event, input, sub) in [
            (
                "claude-code",
                "PreToolUse",
                start,
                r#"{"starts":"Explore"}"#,
            ),
            (
                "codex",
                "PreToolUse",
                work,
                r#"{"id":"a1","kind":"Explore"}"#,
            ),
            ("cline", "PreToolUse", cline, r#"{"id":"b"}"#),
        ] {
            assert_eq!(of(agent, event, input), ("s".into(), sub.into()));
            let row = serde_json::to_string(&read(agent, event, input)).unwrap();
            assert!(!row.contains("Find") && !row.contains("Look"), "{row}");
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
                chars: 7,
                text: "private".into(),
                automatic: false,
            }]
        );
    }

    #[test]
    fn the_last_answer_is_kept_in_every_agents_words() {
        for (agent, event, input) in [
            (
                "claude-code",
                "Stop",
                r#"{"session_id":"s","stop_hook_active":false,"last_assistant_message":"Done."}"#,
            ),
            (
                "codex",
                "Stop",
                r#"{"session_id":"s","last_assistant_message":"Done."}"#,
            ),
            (
                "gemini-cli",
                "AfterAgent",
                r#"{"session_id":"s","prompt":"private","prompt_response":"Done."}"#,
            ),
            (
                "cursor",
                "afterAgentResponse",
                r#"{"conversation_id":"s","text":"Done."}"#,
            ),
        ] {
            assert_eq!(
                read(agent, event, input),
                [Act::Reply {
                    agent: agent.into(),
                    session: "s".into(),
                    text: "Done.".into()
                }],
                "{agent}"
            );
            let all = AGENTS.iter().find(|a| a.0 == agent).unwrap().1;
            assert!(all.contains(&event), "{agent}");
        }
        // Codex says `null` when the model wrote nothing.
        let none = r#"{"session_id":"s","last_assistant_message":null}"#;
        assert!(read("codex", "Stop", none).is_empty());
    }

    #[test]
    fn no_secret_is_left_in_the_words_nor_half_of_one_where_they_are_cut() {
        let key = format!("ghp_{}", "a1B2".repeat(9));
        for (event, name, most) in [
            ("UserPromptSubmit", "prompt", BEGINS),
            ("Stop", "last_assistant_message", ANSWER),
        ] {
            for before in [0, most - 10] {
                let said = format!("{} {key} {}", "é".repeat(before), "z ".repeat(most));
                let input = serde_json::json!({ "session_id": "s", name: said }).to_string();
                let rows = read("claude-code", event, &input);
                let words = rows[0].words().unwrap();
                assert!(!words.contains("ghp_") && words.ends_with('…'), "{words}");
                assert!(words.chars().count() <= most + 1);
            }
        }
    }

    #[test]
    fn a_word_is_kept_whole_or_not_at_all() {
        let input =
            serde_json::json!({ "prompt": format!("{} {}", "a".repeat(200), "b".repeat(200)) });
        let rows = read("codex", "UserPromptSubmit", &input.to_string());
        assert_eq!(rows[0].words().unwrap(), format!("{}…", "a".repeat(200)));
    }

    #[test]
    fn a_long_text_without_spaces_is_not_lost() {
        for (said, kept) in [
            ("修复登录页面".repeat(100), BEGINS),
            (format!("直して\n{}", "修".repeat(400)), BEGINS),
        ] {
            let input = serde_json::json!({ "prompt": said }).to_string();
            let rows = read("codex", "UserPromptSubmit", &input);
            let words = rows[0].words().unwrap();
            assert_eq!(words.chars().count(), kept + 1, "{words}");
        }
    }

    #[test]
    fn a_prompt_of_the_agents_own_program_is_told_from_the_persons() {
        for (prompt, own) in [
            ("<task-notification>\\n<task-id>a</task-id>", true),
            ("What does <task-notification> mean?", false),
        ] {
            let input = format!(r#"{{"session_id":"s","prompt":"{prompt}"}}"#);
            let rows = read("claude-code", "UserPromptSubmit", &input);
            assert!(matches!(&rows[..], [Act::Prompt { automatic, .. }] if *automatic == own));
        }
    }

    #[test]
    fn of_a_message_from_a_project_only_the_persons_words_are_kept() {
        let wake = |from: &str| {
            format!(
                r#"<wake reason="mention" current-time="T">
  <project id="c" type="project">
    <thread ts="m">
      <message from="human" trust="peer" id="a">Before</message>
      <message trigger="true" {from} trust="principal" id="b">Fix ci</message>
    </thread>
  </project>
  <system-note>Answer.</system-note>
</wake>"#
            )
        };
        let relay = |more: &str| {
            format!(
                r#"<relay from="coordinator" session="s" current-time="T">
  User messages are copied verbatim by the server.
  <cited id="a" author="coordinator" at="T">
      I sent it.
  </cited>{more}
  <note>
      Fix it.
  </note>
</relay>"#
            )
        };
        let cited = |text: &str| {
            format!("\n  <cited id=\"b\" author=\"user\" name=\"Dana\">\n      {text}\n  </cited>")
        };
        for (prompt, kept) in [
            (wake(r#"from="human""#), Some("Fix ci")),
            (wake(r#"from="bot""#), None),
            (
                relay(&cited("add an icon\n      and a test")),
                Some("add an icon\nand a test"),
            ),
            (relay(&(cited("one") + &cited("two"))), Some("one\n\ntwo")),
            (relay(""), None),
            (
                format!(
                    "<project_claude_message session=\"s\">\n{}\n</project_claude_message>",
                    relay("")
                ),
                None,
            ),
            (
                "What is <relay from=\"a\"> for?".into(),
                Some("What is <relay from=\"a\"> for?"),
            ),
        ] {
            let input = serde_json::json!({ "session_id": "s", "prompt": prompt }).to_string();
            let rows = read("claude-code", "UserPromptSubmit", &input);
            let [
                Act::Prompt {
                    automatic,
                    text,
                    chars,
                    ..
                },
            ] = &rows[..]
            else {
                panic!("{rows:?}");
            };
            assert_eq!(*automatic, kept.is_none(), "{prompt}");
            if let Some(kept) = kept {
                assert_eq!((text.as_str(), *chars), (kept, kept.chars().count() as u64));
            }
        }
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
                let said = r#"{"last_assistant_message":"a","prompt_response":"a","text":"a","lastUserInput":"a"}"#;
                let said = said.replace(
                    '}',
                    r#","lastLines":"{\"type\":\"PLANNER_RESPONSE\",\"content\":\"a\"}"}"#,
                );
                // One of Antigravity's looks at what came last for the other.
                let said = if *e == "PreInvocation" {
                    said.replace("PLANNER_RESPONSE", "USER_INPUT")
                } else {
                    said
                };
                assert_eq!(read(agent, e, &said).len(), 1, "{agent} {e}");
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
