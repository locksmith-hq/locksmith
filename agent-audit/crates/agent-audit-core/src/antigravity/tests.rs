//! The texts are what `agy` 1.6.7 gave its hooks and wrote in its files, with other names.
use super::*;
use crate::logs::Log;
use crate::row::{Act, Source, Sub};

/// 2027-01-02T11:54:13Z.
const T: u64 = 1_798_890_853 * SECOND;

fn read(event: &str, more: &Value) -> Vec<Act> {
    let mut v = json!({"conversationId": "c1", "rootConversationId": "c1", "hookEventName": event, "stepIdx": 2,
        "lastUserInput": "Look at the files", "modelName": "m"});
    for (k, x) in more.as_object().unwrap() {
        v[k] = x.clone();
    }
    crate::hooks::read(NAME, event, &v.to_string())
}

fn tool(name: &str, args: &Value) -> Value {
    json!({"toolCall": {"id": "call_0", "name": name, "args": args}})
}

fn asked(name: &str, args: &Value) -> (String, Vec<String>) {
    match read("PreToolUse", &tool(name, args)).remove(0) {
        Act::Call { tool, asks, .. } => (tool, asks),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_call_says_what_it_acts_on_and_never_what_it_writes() {
    for (name, args, tool, asks) in [
        (
            "run_command",
            json!({"CommandLine": "make", "WaitMsBeforeAsync": 500}),
            "run_command",
            vec!["(WaitMsBeforeAsync)", "make"],
        ),
        (
            "write_file",
            json!({"Path": "/a", "Content": "private"}),
            "write_file",
            vec!["(Content)", "/a"],
        ),
        (
            "view_file",
            json!({"AbsolutePath": "/a"}),
            "view_file",
            vec!["/a"],
        ),
        (
            "call_mcp_tool",
            json!({"ServerName": "db", "ToolName": "ask", "Arguments": {"query": "q", "x": "private"}}),
            "mcp__db__ask",
            vec!["(x)", "q"],
        ),
    ] {
        let mut got = asked(name, &args);
        got.1.sort();
        assert_eq!(
            got,
            (tool.into(), asks.iter().map(ToString::to_string).collect())
        );
    }
}

#[test]
fn a_helper_is_of_the_conversation_that_started_it() {
    let mut v = tool("run_command", &json!({"CommandLine": "ls"}));
    v["conversationId"] = "c2".into();
    let Act::Call {
        session, id, sub, ..
    } = read("PreToolUse", &v).remove(0)
    else {
        panic!()
    };
    assert_eq!(
        (session.as_str(), id.as_str(), sub.id.as_str()),
        ("c1", "c2:2", "c2")
    );
    // Its words are not those of the person.
    assert!(read("PreInvocation", &json!({"conversationId": "c2"})).is_empty());
    assert!(read("Stop", &json!({"conversationId": "c2"})).is_empty());
    for (args, name) in [
        (
            json!({"TypeName": "self", "Role": "Counter", "Prompt": "x"}),
            "Counter",
        ),
        (json!({"TypeName": "self", "Role": "Counts all files"}), ""),
        (
            json!({"Subagents": [{"TypeName": "browser", "Role": "x"}]}),
            "browser",
        ),
    ] {
        let Act::Call { sub, .. } = read("PreToolUse", &tool("invoke_subagent", &args)).remove(0)
        else {
            panic!()
        };
        assert_eq!(sub.starts, name);
    }
}

#[test]
fn an_answer_says_whether_it_worked() {
    for (name, result, error, ok) in [
        (
            "run_command",
            "Command exited with code 0.\n\nCommand output:\nx",
            "",
            true,
        ),
        (
            "run_command",
            "Command exited with code 3.\n\nCommand output:\nx",
            "",
            false,
        ),
        ("read_file", "Command exited with code 3.", "", true),
        ("edit_file", "", "a.txt does not exist", false),
    ] {
        let mut v = tool(name, &json!({}));
        (v["result"], v["error"]) = (result.into(), error.into());
        let Act::Answer { id, ok: got, .. } = read("PostToolUse", &v).remove(0) else {
            panic!()
        };
        assert_eq!((id.as_str(), got), ("c1:2", Some(ok)), "{name} {result}");
    }
}

const USER: &str = r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"x"}"#;
const SAID: &str = r#"{"step_index":3,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"Two files."}"#;
const WOKE: &str = r#"{"step_index":4,"source":"SYSTEM","type":"SYSTEM_MESSAGE","status":"DONE","content":"done"}"#;

#[test]
fn a_prompt_is_what_a_person_asked_and_nothing_that_woke_the_agent() {
    let asks = |n: u64, lines: &[&str]| {
        let v = json!({"invocationNum": n, LINES: lines.join("\n")});
        !read("PreInvocation", &v).is_empty()
    };
    assert!(asks(0, &["cut off\"}", USER]));
    assert!(asks(0, &[USER, SAID, USER, WOKE]));
    // No file to look into.
    assert!(asks(0, &[]));
    assert!(!asks(1, &[USER]));
    assert!(!asks(0, &[USER, SAID, WOKE]));
    assert!(read("PreInvocation", &json!({"lastUserInput": ""})).is_empty());
    let Act::Prompt { session, text, .. } = read("PreInvocation", &json!({})).remove(0) else {
        panic!()
    };
    assert_eq!(
        (session.as_str(), text.as_str()),
        ("c1", "Look at the files")
    );
}

#[test]
fn the_last_answer_is_kept() {
    let lines = |l: &[&str]| json!({LINES: l.join("\n")});
    let Act::Reply { text, .. } = read("Stop", &lines(&[USER, SAID, WOKE])).remove(0) else {
        panic!()
    };
    assert_eq!(text, "Two files.");
    assert!(read("Stop", &lines(&[USER])).is_empty());
    assert!(read("Stop", &lines(&[USER, SAID, USER])).is_empty());
    assert!(read("SessionStart", &json!({})).is_empty());
}

#[test]
fn only_its_own_files_are_of_a_conversation() {
    let at = |p: &str| conversation(p).map(str::to_owned);
    let home = "/home/u/.gemini/antigravity-cli";
    for name in ["transcript", "transcript_full"] {
        let path = format!("{home}/brain/c1/.system_generated/logs/{name}.jsonl");
        assert_eq!(at(&path).as_deref(), Some("c1"));
    }
    for bad in [
        "brain/c1/logs/transcript.jsonl",
        "brain/c1/.system_generated/logs/other.jsonl",
        "x/c1/.system_generated/logs/transcript.jsonl",
        "brain/a b/.system_generated/logs/transcript.jsonl",
        "transcript.jsonl",
    ] {
        assert_eq!(at(&format!("{home}/{bad}")), None, "{bad}");
    }
}

/// Two commands and a file at once, then a command that goes on without the agent.
const STEPS: &str = r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","created_at":"2027-01-02T11:54:13Z","content":"x"}
{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","created_at":"2027-01-02T11:54:13Z","content":"Next.","tool_calls":[{"name":"run_command","args":{"CommandLine":"sleep 1"}},{"name":"run_command","args":{"CommandLine":"exit 3"}},{"name":"read_file","args":{"Path":"/none"}}]}
{"step_index":2,"source":"MODEL","type":"GENERIC","status":"DONE","exit_code":0,"created_at":"2027-01-02T11:54:13Z","content":"Created At: 2027-01-02T11:54:13Z\nCompleted At: 2027-01-02T11:54:15Z\nCommand exited with code 0."}
{"step_index":3,"source":"MODEL","type":"GENERIC","status":"DONE","exit_code":3,"created_at":"2027-01-02T11:54:13Z","content":"Created At: 2027-01-02T11:54:13Z\nCompleted At: 2027-01-02T11:54:13Z\nCommand exited with code 3."}
{"step_index":4,"source":"MODEL","type":"GENERIC","status":"ERROR","error":"none","created_at":"2027-01-02T11:54:13Z","content":"none"}
{"step_index":5,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","created_at":"2027-01-02T11:54:16Z","content":"Next.","tool_calls":[{"name":"run_command","args":{"CommandLine":"serve"}}]}
{"step_index":6,"source":"MODEL","type":"GENERIC","status":"RUNNING","created_at":"2027-01-02T11:54:16Z","content":"Tool is running as a background task"}
"#;

fn log(lines: &str, own: &str, since: u64) -> Vec<(u64, Act)> {
    let mut log = Log::new("Antigravity", "transcript_full", since, Source::Log);
    log.is_at(&format!(
        "/h/brain/{own}/.system_generated/logs/transcript_full.jsonl"
    ));
    log.json(lines, T + 60 * SECOND)
}

#[test]
fn without_hooks_its_file_tells_the_same_calls() {
    // The recording began within that same second.
    let all = log(STEPS, "c1", T + 400_000_000);
    let brief: Vec<_> = all
        .iter()
        .map(|(t, act)| match act {
            Act::Call { id, session, .. } => (t - T, id.as_str(), session.as_str(), None),
            Act::Answer {
                id, session, ok, ..
            } => (t - T, id.as_str(), session.as_str(), *ok),
            other => panic!("{other:?}"),
        })
        .collect();
    let end = SECOND - 1;
    assert_eq!(
        brief,
        [
            (400_000_000, "c1:2", "c1", None),
            (400_000_000, "c1:3", "c1", None),
            (400_000_000, "c1:4", "c1", None),
            (2 * SECOND + end, "c1:2", "c1", Some(true)),
            (end, "c1:3", "c1", Some(false)),
            (end, "c1:4", "c1", Some(false)),
            (3 * SECOND, "c1:6", "c1", None),
        ]
    );
    // What is older was in another recording.
    assert_eq!(log(STEPS, "c1", T + 2 * SECOND).len(), 1);
}

#[test]
fn the_file_of_a_helper_says_who_started_it() {
    let first = r#"{"step_index":0,"source":"SYSTEM","type":"SYSTEM_MESSAGE","status":"DONE","created_at":"2027-01-02T11:54:13Z","content":"[Message] timestamp=x sender=c1 priority=HIGH content=Count sender=c9"}"#;
    let rest = STEPS.split_once('\n').unwrap().1;
    let all = log(&format!("{first}\n{rest}"), "c2", T);
    let Act::Call {
        session, id, sub, ..
    } = &all[0].1
    else {
        panic!()
    };
    assert_eq!((session.as_str(), id.as_str()), ("c1", "c2:2"));
    assert_eq!(
        *sub,
        Sub {
            id: "c2".into(),
            ..Sub::default()
        }
    );
    // A person can write the same words.
    let said = first.replace("SYSTEM\"", "USER_EXPLICIT\"");
    let Act::Call { session, .. } = &log(&format!("{said}\n{rest}"), "c2", T)[0].1 else {
        panic!()
    };
    assert_eq!(session, "c2");
}

#[test]
fn what_its_conversations_are_called_is_in_one_file() {
    use std::io::Cursor;
    let db = include_bytes!("../../tests/sqlite/antigravity.db");
    let mut log = Log::new("Antigravity", "conversation_summaries", T, Source::Log);
    let rows = log.database(Cursor::new(&db[..]), None::<Cursor<&[u8]>>, T);
    assert!(rows.is_empty());
    assert_eq!(log.names().collect::<Vec<_>>(), [("c1", "Count the files")]);
}

#[test]
fn both_files_of_a_conversation_tell_the_same_calls() {
    let short = STEPS
        .replace(r#":"sleep 1""#, r#":"\"sleep 1\"""#)
        .replace(r#":"exit 3""#, r#":"\"exit 3\"""#)
        .replace(r#":"/none""#, r#":"\"/none\"""#)
        .replace(r#":"serve""#, r#":"\"serve\"""#);
    assert_ne!(short, STEPS);
    let mut log = Log::new("Antigravity", "transcript", T, Source::Log);
    log.is_at("/h/brain/c1/.system_generated/logs/transcript.jsonl");
    assert_eq!(log.json(&short, T + 60 * SECOND), self::log(STEPS, "c1", T));
}
