//! Conversations, their names, and the calls that the hooks wrote down.

use super::*;

#[test]
fn tool_calls_are_read_from_the_file_where_the_agent_keeps_its_session() {
    let d = folder();
    let real = std::fs::canonicalize(d.path()).unwrap();
    let to = folder();
    let mut s = Sink::new(to.path().into(), Keep::default());
    let t = now() - 1_000_000;
    s.begin(5, "x", t);
    let ask = |id: &str| {
        let call = format!(
            r#"{{"type":"tool_use","id":"{id}","name":"Bash","input":{{"command":"ls {id}"}}}}"#
        );
        format!(r#"{{"content":[{call}],"ts":{}}}"#, now() / 1_000_000 + 1)
    };
    let lines = real.join("any/where.jsonl");
    std::fs::create_dir(real.join("any")).unwrap();
    let write = |f: &Path, text: &str| std::fs::write(f, text).unwrap();
    write(&lines, &format!("{}\n{}", ask("1"), &ask("2")[..20]));
    let whole = real.join("a.messages.json");
    write(&whole, &format!("[{}]", ask("3")));
    for f in [&lines, &whole] {
        let path = f.to_string_lossy().into_owned();
        s.row(5, did(t + 1, 6, Act::Create { path }));
    }
    s.flush().unwrap();
    // The line that was not whole is now, and the other file is written again with one more.
    write(&lines, &format!("{}\n{}\n", ask("1"), ask("2")));
    write(&whole, &format!("[{},{}]", ask("3"), ask("4")));
    s.end(5, 0);
    let mut got: Vec<_> = load(&s.done[0].0).unwrap().rows;
    got.retain(|r| matches!(r.act, Act::Call { .. }));
    let mut ids: Vec<_> = got
        .iter()
        .map(|r| match &r.act {
            Act::Call {
                id,
                asks,
                source: Source::Log,
                ..
            } => (r.pid, id.as_str(), asks[0].as_str()),
            _ => panic!("{r:?}"),
        })
        .collect();
    ids.sort_unstable();
    assert_eq!(
        ids,
        [
            (6, "1", "ls 1"),
            (6, "2", "ls 2"),
            (6, "3", "ls 3"),
            (6, "4", "ls 4")
        ]
    );
}

#[test]
fn a_conversation_has_the_name_that_the_agent_wrote_down_without_secrets() {
    let (d, to) = (folder(), folder());
    let real = std::fs::canonicalize(d.path()).unwrap();
    let mut s = Sink::new(to.path().into(), Keep::default());
    let t = now() - 1_000_000;
    s.begin(5, "Codex", t);
    let write = |name: &str, text: &str| {
        let f = real.join(name);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(&f, text).unwrap();
        f.to_string_lossy().into_owned()
    };
    let env = write(".env", "DB_PASSWORD=purple-monkey-dishwasher/9\n");
    let session = write(
        "s/rollout.jsonl",
        "{\"type\":\"session_meta\",\"payload\":{\"id\":\"a\"}}\n",
    );
    let line = |id: &str, name: &str| format!("{{\"id\":\"{id}\",\"thread_name\":\"{name}\"}}\n");
    // It has the names of all conversations, and only this one's are of this recording.
    let mut list = line("other", "Nobody's business") + &line("a", "Fix the login");
    let index = write("session_index.jsonl", &list);
    s.row(5, did(t + 1, 5, Act::Create { path: session }));
    // Put there under another name first.
    let from = format!("{index}.tmp");
    s.row(5, did(t + 2, 5, Act::Rename { from, path: index }));
    s.flush().unwrap();
    s.row(5, did(t + 3, 5, Act::Read { path: env }));
    list += &line("a", "Why is purple-monkey-dishwasher/9 refused");
    write("session_index.jsonl", &list);
    s.end(5, 0);
    let rows = load(&s.done[0].0).unwrap().rows;
    let told: Vec<_> = rows
        .iter()
        .filter_map(|r| match &r.act {
            Act::Title { session, title, .. } => Some((session.as_str(), title.as_str())),
            _ => None,
        })
        .collect();
    assert_eq!(
        told,
        [("a", "Fix the login"), ("a", "Why is [REDACTED] refused")]
    );
    // The list itself does not begin a conversation.
    let works = rows.iter().filter(|r| matches!(r.act, Act::Session { .. }));
    assert_eq!(works.count(), 1);
    let text = std::fs::read_to_string(&s.done[0].0).unwrap();
    assert!(!text.contains("monkey") && !text.contains("Nobody"));
}

#[test]
#[cfg(unix)]
fn a_conversation_without_a_name_has_the_one_that_the_claude_app_keeps() {
    let (d, to) = (folder(), folder());
    let real = std::fs::canonicalize(d.path()).unwrap();
    let mut s = Sink::new(to.path().into(), Keep::default());
    let t = now() - 1_000_000;
    s.begin(5, "Claude Code", t);
    let mut at = std::time::SystemTime::now();
    let mut write = |file: &str, text: &str| {
        let path = real.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, text).unwrap();
        // Each is a second after the one before.
        at += std::time::Duration::from_secs(1);
        let f = std::fs::File::options().write(true).open(&path).unwrap();
        f.set_modified(at).unwrap();
        path.to_string_lossy().into_owned()
    };
    let mut app = |file: &str, id: &str, title: &str| {
        let text = format!(
            "{{\"sessionId\":\"{file}\",\"cliSessionId\":\"{id}\"{title},\"token\":\"nobody's business\"}}"
        );
        write(&format!("{}/x/y/local_{file}.json", logs::APP), &text)
    };
    app("2", "other", ",\"title\":\"Another one\"");
    // It has no name yet when it is found.
    app("1", "a", "");
    let line = "{\"type\":\"user\",\"message\":{\"content\":\"x\"},\"sessionId\":\"a\"}\n";
    let own = ".claude/projects/p/a.jsonl";
    let path = write(own, line);
    s.row(5, did(t + 1, 5, Act::Create { path }));
    s.sessions(5, false);
    for title in ["First", "Second"] {
        write(
            &format!("{}/x/y/local_1.json", logs::APP),
            &format!("{{\"cliSessionId\":\"a\",\"title\":\"{title}\"}}"),
        );
        s.sessions(5, false);
    }
    // The user's own name wins, also when the app writes another one after it.
    let rename = "{\"type\":\"custom-title\",\"customTitle\":\"Mine\",\"sessionId\":\"a\"}\n";
    write(own, &format!("{line}{rename}"));
    s.sessions(5, false);
    write(
        &format!("{}/x/y/local_1.json", logs::APP),
        "{\"cliSessionId\":\"a\",\"title\":\"Third\"}",
    );
    s.end(5, 0);
    let rows = load(&s.done[0].0).unwrap().rows;
    let told = rows.iter().filter_map(|r| match &r.act {
        Act::Title { title, .. } => Some(title.as_str()),
        _ => None,
    });
    assert_eq!(told.collect::<Vec<_>>(), ["First", "Second", "Mine"]);
    let text = std::fs::read_to_string(&s.done[0].0).unwrap();
    assert!(!text.contains("Another one") && !text.contains("business"));
}

#[test]
fn two_files_with_different_names_for_one_conversation_are_told_once_each() {
    let (d, to) = (folder(), folder());
    let real = std::fs::canonicalize(d.path()).unwrap();
    let mut s = Sink::new(to.path().into(), Keep::default());
    let t = now() - 1_000_000;
    s.begin(5, "Claude Code", t);
    // Each write is a second after the one before: the clock of Windows gives writes this close the same time.
    let mut at = std::time::SystemTime::now();
    let mut write = |file: &str, name: &str| {
        use std::io::Write;
        let path = real.join(file);
        let text = format!(
            "{{\"type\":\"custom-title\",\"customTitle\":\"{name}\",\"sessionId\":\"a\"}}\n"
        );
        let mut f = std::fs::File::options()
            .create(true)
            .append(true)
            .open(&path)
            .unwrap();
        f.write_all(text.as_bytes()).unwrap();
        at += std::time::Duration::from_secs(1);
        f.set_modified(at).unwrap();
        path.to_string_lossy().into_owned()
    };
    for (n, (file, name)) in [("one.jsonl", "One"), ("two.jsonl", "Two")]
        .into_iter()
        .enumerate()
    {
        let path = write(file, name);
        s.row(5, did(t + n as u64, 5, Act::Create { path }));
        s.flush().unwrap();
    }
    for _ in 0..3 {
        s.flush().unwrap();
    }
    // The one that is written now has the last word.
    write("one.jsonl", "Three");
    s.end(5, 0);
    let rows = load(&s.done[0].0).unwrap().rows;
    let told = rows.iter().filter_map(|r| match &r.act {
        Act::Title { title, .. } => Some(title.as_str()),
        _ => None,
    });
    assert_eq!(told.collect::<Vec<_>>(), ["One", "Two", "Three"]);
}

/// A busy Mac hands its events over minutes later: the next agent worked and ended before the end of the last one is told.
#[test]
fn an_agents_calls_are_its_own_when_the_end_of_the_one_before_is_told_late() {
    // Its only call was made 80 ms after this moment.
    let t = 1_798_449_741_000_000_000;
    let s = 1_000_000_000;
    let d = folder();
    let file = d.path().join("opencode.db");
    let db = include_bytes!("../../../../agent-audit-core/tests/sqlite/opencode.db");
    std::fs::write(&file, db).unwrap();
    let path = || Act::OpenWrite {
        path: file.to_string_lossy().into_owned(),
    };
    let ids = |f: &Path| {
        let rows = load(f).unwrap().rows.into_iter();
        let id = |r: Row| match r.act {
            Act::Call { id, .. } => Some(id),
            _ => None,
        };
        rows.filter_map(id).collect::<Vec<_>>()
    };
    // What the first one left behind may run on for long after it.
    for behind in [0, 9 * s] {
        let to = folder();
        let mut sink = Sink::new(to.path().into(), Keep::default());
        sink.begin(5, "OpenCode", t - 3 * s);
        sink.row(5, did(t - 3 * s, 5, path()));
        let end = Act::End { code: 0, signal: 0 };
        sink.row(5, did(t - 2 * s, 5, end));
        sink.begin(6, "OpenCode", t - s);
        sink.row(6, did(t - s, 6, path()));
        sink.handled = t - s + behind;
        sink.end(5, 0);
        sink.handled = t + 9 * s;
        sink.end(6, 0);
        assert_eq!(ids(&sink.done[0].0), [""; 0], "{behind}");
        assert_eq!(ids(&sink.done[1].0), ["1"], "{behind}");
    }
}

#[test]
fn a_call_of_the_agent_that_just_ended_is_not_told_as_one_of_the_next() {
    let d = folder();
    let file = std::fs::canonicalize(d.path()).unwrap().join("s.jsonl");
    let to = folder();
    let mut s = Sink::new(to.path().into(), Keep::default());
    let t = now() - 1_000_000_000;
    let ask = |id: &str, t: u64| {
        format!(
            r#"{{"content":[{{"type":"tool_use","id":"{id}","name":"Bash","input":{{"command":"ls"}}}}],"ts":{}}}"#,
            t / 1_000_000
        ) + "\n"
    };
    // The second is in the same millisecond as the start of this agent.
    let lines = ask("before", t - 200_000_000) + &ask("first", t);
    std::fs::write(&file, lines).unwrap();
    s.begin(5, "x", t);
    let path = file.to_string_lossy().into_owned();
    s.row(5, did(t + 1, 5, Act::OpenWrite { path }));
    s.end(5, 0);
    let l = load(&s.done[0].0).unwrap();
    let ids = l.rows.iter().filter_map(|r| match &r.act {
        Act::Call { id, .. } => Some(id.as_str()),
        _ => None,
    });
    assert_eq!(ids.collect::<Vec<_>>(), ["first"]);
}

#[test]
fn a_tool_call_goes_in_the_recording_of_the_agent_whose_hook_wrote_it() {
    let d = folder();
    let folder = d.path().join("locksmith/calls");
    std::fs::create_dir_all(&folder).unwrap();
    let file = folder.join("codex-s.jsonl");
    let said = |t, pid, what: &str| {
        did(
            t,
            pid,
            Act::Call {
                agent: "codex".into(),
                session: "s".into(),
                id: "1".into(),
                tool: "shell".into(),
                asks: vec![what.into()],
                source: agent_audit_core::Source::Hook,
                sub: Default::default(),
            },
        )
    };
    let forged = did(9, 7, Act::Gap { lost: 5 });
    agent_audit_core::store::append(&file, vec![said(8, 6, "other"), said(9, 7, "ls"), forged])
        .unwrap();
    let mut s = Sink::new(d.path().into(), Keep::default());
    s.begin(5, "Codex", 1);
    let path = file.to_string_lossy().into_owned();
    s.row(5, did(10, 7, Act::Saved { path, size: None }));
    s.end(5, 0);
    let l = load(&s.done[0].0).unwrap();
    let calls: Vec<_> = l
        .rows
        .iter()
        .filter(|r| matches!(r.act, Act::Call { .. } | Act::Gap { .. }))
        .collect();
    assert_eq!(calls, [&said(if cfg!(windows) { 10 } else { 9 }, 7, "ls")]);
    // The same number again, a moment later: each hook tells its own call.
    let later = 1_000_000_000;
    std::fs::write(
        &file,
        [said(9, 7, "ls"), said(later, 7, "pwd")]
            .map(|r| serde_json::to_string(&r).unwrap() + "\n")
            .concat(),
    )
    .unwrap();
    for (t, ask) in [(10, "ls"), (later + 5, "pwd")] {
        let got = super::super::calls(std::fs::File::open(&file).unwrap(), 7, t);
        assert_eq!(got, [said(if ask == "ls" { 9 } else { later }, 7, ask)]);
    }
}

#[test]
fn a_recorder_that_was_killed_has_the_calls_that_it_lost_when_it_runs_again() {
    let d = folder();
    std::fs::create_dir_all(d.path().join("locksmith/calls")).unwrap();
    let file = d.path().join("locksmith/calls/codex-s.jsonl");
    let me = std::process::id();
    let of = |t, pid, id: &str, source| {
        let act = Act::Call {
            agent: "codex".into(),
            session: "s".into(),
            id: id.into(),
            tool: "shell".into(),
            asks: vec!["ls".into()],
            source,
            sub: Default::default(),
        };
        did(t, pid, act)
    };
    let t = now();
    let hook = |ms: u64, pid| of(t + ms * 1_000_000, pid, "", Source::Hook);
    let own = std::fs::canonicalize(d.path()).unwrap().join("own.jsonl");
    let session = |ids: &[u64]| {
        let line = |ms: &u64| {
            format!(
                r#"{{"content":[{{"type":"tool_use","id":"at {ms}","name":"Bash","input":{{"command":"ls"}}}},{{"type":"tool_result","tool_use_id":"at {ms}"}}],"ts":{}}}"#,
                t / 1_000_000 + ms
            ) + "\n"
        };
        std::fs::write(&own, ids.iter().map(line).collect::<String>()).unwrap();
    };
    let told = |s: &mut Sink, ms: u64, pid| {
        let path = file.to_string_lossy().into_owned();
        s.row(
            me,
            did(t + ms * 1_000_000, pid, Act::Saved { path, size: None }),
        );
        let path = own.to_string_lossy().into_owned();
        s.row(me, did(t + ms * 1_000_000, me, Act::OpenWrite { path }));
    };
    let store = |r| agent_audit_core::store::append(&file, vec![r]).unwrap();

    let mut s = Sink::new(d.path().into(), Keep::default());
    s.begin(me, "Codex", t);
    // A hook tells of this one, and the session does so only when the recorder is gone.
    store(of(t + 5_000_000, 7, "at 500", Source::Hook));
    let over = Act::Answer {
        agent: "codex".into(),
        session: "s".into(),
        id: "at 500".into(),
        tool: "shell".into(),
        ok: None,
        bytes: 0,
        source: Source::Hook,
    };
    store(did(t + 6_000_000, 17, over));
    // This one runs when the recorder is killed.
    store(of(t + 7_000_000, 18, "runs", Source::Hook));
    session(&[5]);
    for pid in [7, 17, 18] {
        told(&mut s, 8, pid);
    }
    s.flush().unwrap();
    // It is killed: nothing says that the recording is over.
    drop(s);
    store(hook(500, 8));
    store(hook(1500, 9));
    session(&[5, 500, 1500]);

    let mut s = Sink::new(d.path().into(), Keep::default());
    s.begin(me, "Codex", t + 1_000_000_000);
    s.found(me, me, 0, Found::of(me));
    told(&mut s, 1501, 9);
    s.end(me, 0);
    let l = load(&s.done[0].0).unwrap();
    let calls = |of: Source| {
        let all = l.rows.iter().filter_map(move |r| match &r.act {
            Act::Call { source, .. } if *source == of => Some((r.t - t) / 1_000_000),
            _ => None,
        });
        all.collect::<Vec<_>>()
    };
    let last = 1501 - u64::from(!cfg!(windows));
    assert_eq!(calls(Source::Hook), [7, 500, last]);
    assert_eq!(calls(Source::Log).len(), 2, "{:?}", calls(Source::Log));

    // That one ended as it should, and of another process with this number nothing is known.
    let first = |s: &Sink| s.open[&me].broken.is_some();
    let mut s = Sink::new(d.path().into(), Keep::default());
    s.begin(me, "Codex", t + 2_000_000_000);
    s.found(me, me, 0, Found::of(me));
    assert!(!first(&s));
    // Even its start was not told before the recorder was killed.
    let (none, on) = (folder(), t - 9_000_000_000);
    let mut s = Sink::new(none.path().into(), Keep::default());
    s.on_since = Some(on);
    s.begin(me, "Codex", t + 1_000_000_000);
    s.found(me, me, 0, Found::of(me));
    assert!(first(&s) && s.open[&me].since >= on / 1_000_000 * 1_000_000);
    assert!(s.open[&me].since < t);
    // Or its recording was only just made, with nothing in it yet.
    let (empty, on) = (folder(), t - 9_000_000_000);
    let mut s = Sink::new(empty.path().into(), Keep::default());
    s.begin(me, "Codex", t);
    let made = s.open[&me].path.clone();
    assert_eq!(
        load(&made).unwrap().rows.len(),
        1,
        "it says at once that it began"
    );
    drop(s);
    std::fs::write(&made, "").unwrap();
    let mut s = Sink::new(empty.path().into(), Keep::default());
    s.on_since = Some(on);
    s.begin(me, "Codex", t + 1_000_000_000);
    s.found(me, me, 0, Found::of(me));
    assert!(first(&s) && s.open[&me].since < t);
    let old = folder();
    let mut s = Sink::new(old.path().into(), Keep::default());
    s.begin(me, "Codex", 1);
    s.flush().unwrap();
    drop(s);
    let mut s = Sink::new(old.path().into(), Keep::default());
    s.begin(me, "Codex", t);
    s.found(me, me, 0, Found::of(me));
    assert!(!first(&s), "that recording began before this process did");
}

#[test]
fn what_the_hook_refused_is_told_once_and_never_as_a_second_try() {
    let d = folder();
    let folder = d.path().join("locksmith/calls");
    std::fs::create_dir_all(&folder).unwrap();
    let env = d.path().join(".env");
    std::fs::write(&env, "A=1\n").unwrap();
    let env = env.to_string_lossy().into_owned();
    let file = folder.join("blocked.jsonl");
    let block = |t, pid, path: &str| json!({ "t": t, "pid": pid, "ppid": 5, "do": "secret_read", "path": path, "refused": true, "by": "x" });
    // The same try in another conversation is another one.
    let of = |id: &str, mut line: serde_json::Value| {
        line["session"] = json!(id);
        line
    };
    let t = now();
    let mut s = Sink::new(d.path().into(), Keep::default());
    s.begin(5, "claude", 1);
    let call = Act::Call {
        agent: "claude".into(),
        session: "s".into(),
        id: "1".into(),
        tool: "Read".into(),
        asks: vec![env.clone()],
        source: agent_audit_core::Source::Hook,
        sub: Default::default(),
    };
    s.asks(5, &did(t, 8, call));
    let mut read = block(t + 3, 7, "/etc/shadow");
    read["refused"] = json!(false);
    // Of another program, and one that says a read worked.
    let lines = [
        block(t, 7, &env),
        block(t + 1, 7, &env),
        block(t + 2, 7, "the GitHub token"),
        read,
        block(t, 9, "/other/.env"),
        of("b", block(t + 3, 7, &env)),
        of("b", block(t + 3, 7, &env)),
    ];
    std::fs::write(&file, lines.map(|l| format!("{l}\n")).concat()).unwrap();
    let path = file.to_string_lossy().into_owned();
    s.row(5, did(t + 4, 7, Act::Saved { path, size: None }));
    s.row(5, did(t + 5, 5, Act::End { code: 0, signal: 0 }));
    s.overdue(t + 2 * ANSWERED);
    s.end(5, 0);
    assert_eq!(
        told(&s, 0),
        [
            (".env".into(), String::new(), true),
            ("the GitHub token".into(), String::new(), true),
            (".env".into(), String::new(), true)
        ]
    );
    let rows = load(&s.done[0].0).unwrap().rows;
    let of_b = |r: &&Row| matches!(&r.act, Act::SecretRead { session, .. } if session == "b");
    assert_eq!(rows.iter().filter(of_b).count(), 1);
    let by = |r: &&Row| matches!(&r.act, Act::SecretRead { by, .. } if by == "Locksmith");
    assert!(rows.iter().filter(by).all(|r| r.pid == 5));
    assert_eq!(rows.iter().filter(by).count(), 3);
}

#[test]
fn a_helper_of_a_helper_is_of_the_conversation_that_a_person_began() {
    let (d, to) = (folder(), folder());
    let real = std::fs::canonicalize(d.path()).unwrap();
    let mut s = Sink::new(to.path().into(), Keep::default());
    s.begin(5, "Antigravity", now() - 1_000_000);
    let at = (OffsetDateTime::now_utc() + time::Duration::SECOND)
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    // The one in the middle comes last.
    for (own, by) in [("a3", "a2"), ("a1", ""), ("a2", "a1")] {
        let logs = real.join(format!(
            ".gemini/antigravity-cli/brain/{own}/.system_generated/logs"
        ));
        std::fs::create_dir_all(&logs).unwrap();
        let began = if by.is_empty() {
            r#""source":"USER_EXPLICIT","type":"USER_INPUT","content":"x""#.into()
        } else {
            format!(
                r#""source":"SYSTEM","type":"SYSTEM_MESSAGE","content":"[Message] sender={by} x""#
            )
        };
        let call = format!(
            r#""source":"MODEL","type":"PLANNER_RESPONSE","tool_calls":[{{"name":"run_command","args":{{"CommandLine":"ls {own}"}}}}]"#
        );
        let line = |n: u32, rest: &str| {
            format!("{{\"step_index\":{n},\"status\":\"DONE\",\"created_at\":\"{at}\",{rest}}}\n")
        };
        // The shorter one is beside it, and cuts what is long.
        let short = call.replace(&format!("\"ls {own}\""), r#""\"ls""#);
        for (name, call) in [
            ("transcript.jsonl", &short),
            ("transcript_full.jsonl", &call),
        ] {
            let file = logs.join(name);
            std::fs::write(&file, line(0, &began) + &line(1, call)).unwrap();
            let path = file.to_string_lossy().into_owned();
            s.row(5, did(now(), 5, Act::Create { path }));
        }
    }
    s.end(5, 0);
    let rows = load(&s.done[0].0).unwrap().rows;
    let mut got: Vec<_> = rows
        .iter()
        .filter_map(|r| match &r.act {
            Act::Call {
                session, sub, asks, ..
            } => Some((asks[0].as_str(), session.as_str(), sub.id.as_str())),
            _ => None,
        })
        .collect();
    got.sort_unstable();
    assert_eq!(
        got,
        [
            ("ls a1", "a1", ""),
            ("ls a2", "a1", "a2"),
            ("ls a3", "a1", "a3")
        ]
    );
    let of = |r: &Row| matches!(&r.act, Act::Session { session, .. } if session != "a1");
    assert!(!rows.iter().any(of));
}
