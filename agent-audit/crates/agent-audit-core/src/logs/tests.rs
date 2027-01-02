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
    let at =
        |s: u64, rest: &str| format!(r#"{{"timestamp":"2026-12-28T09:22:{}Z",{rest}}}"#, 21 + s);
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
        let said =
            format!("<task-notification>\\n<task-id>{id}</task-id>\\n<status>{status}</status>");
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
    let db = include_bytes!("../../tests/sqlite/opencode.db");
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
        sub: Default::default(),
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
    let output =
        r#","result":[{"functionResponse":{"response":{"output":"Output: x\nExit Code: 1\n"}}}]"#;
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
    let db = include_bytes!("../../tests/sqlite/opencode.db");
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
        r#"{"role":"user","message":{"content":[{"type":"text","text":"do work"}]}}"#.to_owned()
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
        format!(r#"{{"type":"event_msg","payload":{{"type":"task_started","started_at":{at}}}}}"#)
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
        starts: String::new(),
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
                source: Source::Model,
                sub: Default::default(),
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

/// Of each call: its conversation, its id, the sub-agent that made it and the one that it starts.
fn by(rows: Vec<(u64, Act)>) -> Vec<[String; 5]> {
    let of = |(_, a)| match a {
        Act::Call {
            session, id, sub, ..
        } => Some([session, id, sub.id, sub.kind, sub.starts]),
        _ => None,
    };
    rows.into_iter().filter_map(of).collect()
}

#[test]
fn a_call_says_which_sub_agent_made_it_and_which_one_it_starts() {
    let used = |id: &str, name: &str, input: &str| {
        format!(
            r#""message":{{"content":[{{"type":"tool_use","id":"{id}","name":"{name}","input":{input}}}]}}"#
        )
    };
    let at = r#""timestamp":"2026-12-28T09:22:22Z""#;
    // Claude Code: a file for each sub-agent, and in older versions all of them in that of the conversation.
    let start = used(
        "1",
        "Agent",
        r#"{"subagent_type":"Explore","prompt":"Count"}"#,
    );
    let claude = [
        format!(r#"{{"sessionId":"s","isSidechain":false,{at},{start}}}"#),
        format!(
            r#"{{"sessionId":"s","isSidechain":true,"agentId":"a1",{at},{}}}"#,
            used("2", "Bash", "{}")
        ),
        format!(
            r#"{{"sessionId":"s","isSidechain":false,{at},{}}}"#,
            used("3", "Bash", "{}")
        ),
    ];
    assert_eq!(
        by(told(&claude.join("\n"))),
        [
            ["s", "1", "", "", "Explore"],
            ["s", "2", "a1", "", ""],
            ["s", "3", "", "", ""]
        ]
    );

    // Codex: what it copies from the conversation comes after its own first line.
    let codex = [
        r#"{"type":"session_meta","payload":{"session_id":"s","id":"sub","parent_thread_id":"s","timestamp":"2026-12-28T09:22:21Z","source":{"subagent":{"thread_spawn":{"parent_thread_id":"s","agent_path":"/root/count_products","agent_nickname":"Arendt","agent_role":null}}}}}"#,
        r#"{"type":"session_meta","payload":{"session_id":"s","id":"s","timestamp":"2026-12-28T09:22:20Z","source":"exec"}}"#,
        r#"{"type":"event_msg","payload":{"type":"task_started","started_at":1798449742}}"#,
        r#"{"type":"response_item","payload":{"type":"function_call","name":"sh","call_id":"1","arguments":"{}"}}"#,
        r#"{"type":"response_item","payload":{"type":"function_call","name":"spawn_agent","call_id":"2","arguments":"{\"task_name\":\"look\"}"}}"#,
    ];
    assert_eq!(
        by(told(&codex.join("\n"))),
        [
            ["s", "1", "sub", "count_products", ""],
            ["s", "2", "sub", "count_products", "look"]
        ]
    );

    // Cline: the file has an id of its own, which begins with that of the conversation.
    let cline = r#"{"agent":"subagent","sessionId":"17_a__agent_1","origin":{"mode":"subagent","subagent":"agent_1"},"messages":[{"content":[{"type":"tool_use","id":"1","name":"run_commands","input":{"commands":["ls"]}}],"ts":1798449742000}]}"#;
    assert_eq!(by(told(cline)), [["17_a", "1", "agent_1", "", ""]]);
}

#[test]
fn a_sub_agent_of_gemini_works_on_the_conversation_that_its_folder_is_called_after() {
    let lines = r#"{"sessionId":"own","projectHash":"x","kind":"subagent"}
{"id":"m","timestamp":"2026-12-28T09:22:22Z","type":"gemini","toolCalls":[{"id":"1","name":"run_shell_command","args":{"command":"ls"}}]}
{"$set":{"summary":"Count the products"}}"#;
    for (folder, session) in [("main", "main"), ("no id", "own"), ("chats", "own")] {
        let mut log = Log::new("gemini-cli", "f", T, Source::Log);
        log.is_in(folder);
        assert_eq!(by(log.json(lines, T)), [[session, "1", "own", "", ""]]);
        assert_eq!(names(&log).is_empty(), folder == "main");
    }
}

#[test]
fn a_sub_agent_of_opencode_has_a_session_of_its_own() {
    let mut log = Log::new("OpenCode", "f", T, Source::Log);
    let db = include_bytes!("../../tests/sqlite/opencode-sub.db");
    let rows = log.database(Cursor::new(&db[..]), None::<Cursor<&[u8]>>, T);
    assert_eq!(
        by(rows),
        [
            ["ses_1", "1", "", "", "general"],
            ["ses_2", "2", "ses_2", "general", ""]
        ]
    );
    assert_eq!(log.main("ses_2"), "ses_1");
}
