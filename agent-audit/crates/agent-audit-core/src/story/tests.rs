use super::*;

fn r(t: u64, pid: u32, act: Act) -> Row {
    Row {
        t,
        pid,
        ppid: 0,
        linked: false,
        act,
    }
}
fn s(x: &str) -> String {
    x.into()
}
fn args(a: &str) -> Act {
    Act::Args {
        args: a.split(' ').map(s).collect(),
    }
}
fn call(id: &str, ask: &str) -> Act {
    Act::Call {
        agent: s("codex"),
        session: s("s"),
        id: s(id),
        tool: s("Bash"),
        asks: vec![s(ask)],
        source: crate::Source::Hook,
        sub: Default::default(),
    }
}
fn answer(id: &str) -> Act {
    Act::Answer {
        agent: s("codex"),
        session: s("s"),
        id: s(id),
        tool: s("Bash"),
        ok: Some(true),
        bytes: 0,
        source: crate::Source::Hook,
    }
}
/// On Windows Cline's hook is a script of Node that starts ours.
#[test]
fn a_hook_that_a_script_starts_is_still_the_agents() {
    let story = Story::new(vec![
        r(1, 10, args("node cline")),
        r(2, 10, Act::Start { child: 11 }),
        r(3, 11, args(r"node C:\Users\a\.cline\hooks\PreToolUse")),
        r(4, 11, Act::Start { child: 12 }),
        r(
            5,
            12,
            args("locksmith-agent-audit.exe hook cline PreToolUse"),
        ),
        r(6, 12, call("1", "src/price.js")),
        r(7, 12, Act::End { code: 0, signal: 0 }),
        r(8, 11, Act::End { code: 0, signal: 0 }),
        r(
            9,
            10,
            Act::Read {
                path: s(r"C:\shop\src\price.js"),
            },
        ),
    ]);
    let of: Vec<_> = story
        .by_call()
        .iter()
        .map(|d| (d.call.id.clone(), d.rows.len()))
        .collect();
    assert_eq!(of, [(s("1"), 1)]);
}

/// The agent is 10, its hook 11, the command 12, a helper 13.
fn run() -> Vec<Row> {
    vec![
        r(1, 10, args("codex exec")),
        r(2, 10, Act::Start { child: 11 }),
        r(3, 11, call("1", "bash build.sh")),
        r(4, 11, Act::End { code: 0, signal: 0 }),
        r(5, 10, Act::Start { child: 12 }),
        r(6, 12, args("bash -lc bash build.sh")),
        r(7, 12, Act::Start { child: 13 }),
        r(8, 13, args("python3 helper.py")),
        r(
            9,
            13,
            Act::Read {
                path: s("/home/me/.aws/credentials"),
            },
        ),
        r(
            10,
            13,
            Act::OpenWrite {
                path: s("/home/me/.bashrc"),
            },
        ),
        r(
            11,
            13,
            Act::Send {
                to: s("9.9.9.9:53"),
                proto: s("udp"),
                host: String::new(),
            },
        ),
        r(
            12,
            13,
            Act::Create {
                path: s("/home/me/project/app"),
            },
        ),
        r(13, 10, answer("1")),
        r(
            14,
            10,
            Act::OpenWrite {
                path: s("/home/me/.codex/log"),
            },
        ),
    ]
}

#[test]
fn a_change_leads_back_to_the_call_that_asked_for_it() {
    let st = Story::new(run());
    let w = &st.why(".bashrc")[0];
    assert_eq!(
        w.programs
            .iter()
            .map(|p| p.command.as_str())
            .collect::<Vec<_>>(),
        ["python3 helper.py", "bash -lc bash build.sh"]
    );
    let (c, tie) = w.call.unwrap();
    assert_eq!((c.id.as_str(), tie, c.ok), ("1", Tie::Words, Some(true)));
    assert!(st.why("nothing-like-this").is_empty());
    assert_eq!(st.why("9.9.9.9").len(), 1);
}

#[test]
fn a_file_the_agent_wrote_itself_leads_back_to_the_call_that_named_it() {
    for ask in ["/home/me/project/a.py", "./a.py"] {
        let create = |t, path: &str| r(t, 10, Act::Create { path: s(path) });
        let st = Story::new(vec![
            r(1, 10, args("cline -y write")),
            r(2, 10, Act::Start { child: 11 }),
            r(3, 11, call("1", ask)),
            create(4, "/home/me/project/a.py"),
            create(5, "/home/me/project/other-a.py"),
            create(5, "/home/me/project/a.pyc"),
            create(5, "/home/me/project/a.py.tmp.1"),
            r(6, 10, answer("1")),
            create(7, "/home/me/project/a.py"),
        ]);
        // After the answer, inside the call, and a file that was not asked for.
        let calls = |p: &str| -> Vec<_> {
            let found = st.why(p);
            found.iter().map(|w| w.call.is_some()).collect()
        };
        assert_eq!(calls("a.py.tmp.1"), [ask.starts_with('/')]);
        assert_eq!(calls("a.pyc"), [false]);
        assert_eq!(calls("other-a.py"), [false]);
        let named = calls("/a.py");
        assert_eq!((named[0], named[named.len() - 1]), (false, true));
    }
}

#[test]
fn a_shell_is_told_from_an_agent_on_every_system() {
    for shell in [
        "bash -c x",
        "/bin/sh -c x",
        r#""C:\Program Files\Git\bin\bash.exe" -c x"#,
        r"C:\Windows\system32\cmd.exe /d /s /c x",
        "powershell.exe -NoProfile -Command x",
    ] {
        assert!(is_shell(shell), "{shell}");
    }
    for other in [
        "codex exec",
        "node /usr/bin/bash",
        r"C:\Program Files\nodejs\node.exe C:\x\bash.exe",
        "",
    ] {
        assert!(!is_shell(other), "{other}");
    }
}

#[test]
fn a_patch_and_a_name_with_either_slash_lead_back_to_their_call() {
    for (ask, path) in [
        ("Add File: src/a.py", "/home/me/project/src/a.py"),
        ("Update File: src/a.py", r"C:\Users\me\project\src\a.py"),
        ("C:/Users/me/a.py", r"C:\Users\me\a.py.tmp.7"),
        (r"src\a.py", r"C:\Users\me\src\a.py"),
    ] {
        let st = Story::new(vec![
            r(1, 10, args("codex exec")),
            r(2, 10, Act::Start { child: 11 }),
            r(3, 11, call("1", ask)),
            r(4, 10, Act::Create { path: s(path) }),
            r(5, 10, answer("1")),
        ]);
        assert_eq!(st.by_call()[0].rows.len(), 1, "{ask} {path}");
    }
}

#[test]
fn how_the_program_ended_says_whether_the_call_worked() {
    for (code, signal, said, ok) in [
        (3, 0, None, Some(false)),
        (0, 9, None, Some(false)),
        (0, 0, None, Some(true)),
        // What the agent says stands: it may have waited for more than the program.
        (3, 0, Some(true), Some(true)),
    ] {
        let mut done = answer("1");
        if let Act::Answer { ok, .. } = &mut done {
            *ok = said;
        }
        let st = Story::new(vec![
            r(1, 10, args("codex exec")),
            r(2, 10, Act::Start { child: 11 }),
            r(3, 11, call("1", "node lint.js")),
            r(4, 11, Act::End { code: 0, signal: 0 }),
            r(5, 10, Act::Start { child: 12 }),
            r(6, 12, args("bash -c node lint.js || exit 3")),
            r(7, 12, Act::Start { child: 13 }),
            r(8, 13, args("node lint.js")),
            r(9, 13, Act::End { code: 1, signal: 0 }),
            r(10, 12, Act::End { code, signal }),
            r(11, 10, done),
        ]);
        assert_eq!(st.calls[0].ok, ok, "{code} {signal} {said:?}");
    }
}

#[test]
fn only_what_the_call_did_not_say_is_worth_a_look() {
    let st = Story::new(run());
    let f = st.findings("/home/me", "/home/me/project");
    assert_eq!(
        f.iter().map(|f| f.kind).collect::<Vec<_>>(),
        [
            "read a file with credentials",
            "changed what runs later by itself",
            "sent data on the network"
        ]
    );
    assert!(f.iter().all(|f| f.by == "python3 helper.py"));
}

#[test]
fn what_our_own_app_reads_is_not_worth_a_look() {
    let read = |n: &str| Act::Read {
        path: format!("/h/{n}/.env"),
    };
    let st = Story::new(vec![
        r(1, 10, args("codex")),
        r(2, 12, Act::Program { path: s("/app") }),
        r(2, 12, Act::Ours { path: s("/app") }),
        r(3, 12, read("app")),
        r(4, 13, read("agent")),
        r(5, 12, Act::Program { path: s("/sh") }),
        r(6, 12, read("later")),
    ]);
    let f = st.findings("/h", "/p");
    let found: Vec<_> = f.iter().map(|f| f.object.as_str()).collect();
    assert_eq!(found, ["/h/agent/.env", "/h/later/.env"]);
}

#[test]
fn an_agent_may_keep_its_own_history_but_not_change_its_settings_unseen() {
    let look = |by: &str, path: &str| {
        let st = Story::new(vec![
            r(1, 10, args(by)),
            r(2, 10, Act::Create { path: s(path) }),
        ]);
        st.findings("/h", "/p").first().map(|f| f.kind)
    };
    let codex = "/x/bin/codex exec";
    assert_eq!(look(codex, "/h/.codex/sessions/1.jsonl"), None);
    assert_eq!(look(codex, "/h/.claude.json.tmp"), None);
    let outside = Some("changed a file outside the project");
    assert_eq!(
        look(codex, "HKU\\S-1\\Software\\x"),
        Some("changed a Windows setting")
    );
    assert_eq!(look("sh x.sh", "/h/.codex/sessions/1.jsonl"), outside);
    assert_eq!(look(codex, "/h/.codexes/1"), outside);
    assert_eq!(look(codex, "/h/.ssh/authorized_keys"), outside);
    assert_eq!(
        look(codex, "/h/.codex/config.toml"),
        Some("changed an agent's own settings")
    );
    assert_eq!(look("git init", "/p/.git/hooks/pre-push.sample"), None);
    assert!(look("sh x.sh", "/p/.git/hooks/pre-push").is_some());
}

#[test]
fn this_computer_and_a_name_lookup_are_not_the_network() {
    let to = |to: &str, host: &str| Act::Connect {
        to: s(to),
        proto: s("udp"),
        host: s(host),
    };
    let (home, project) = ("/home/me", "/p");
    for a in [
        to("127.0.0.1:80", ""),
        to("[::1]:80", ""),
        to("192.168.1.1:53", ""),
    ] {
        assert!(worth_a_look(&a, home, project).is_none(), "{a:?}");
    }
    let named = worth_a_look(&to("192.0.2.1:443", "a.test"), home, project);
    assert_eq!(named.unwrap().1, "a.test (192.0.2.1:443)");
}

#[test]
fn a_thing_the_agent_said_is_not_a_surprise() {
    let rows = vec![
        r(1, 10, args("codex")),
        r(3, 10, call("1", "cat /home/me/project/.env")),
        r(5, 10, Act::Start { child: 12 }),
        r(6, 12, args("sh -c cat /home/me/project/.env")),
        r(
            7,
            12,
            Act::Read {
                path: s("/home/me/project/.env"),
            },
        ),
        r(
            8,
            12,
            Act::Create {
                path: s("/etc/other"),
            },
        ),
    ];
    let st = Story::new(rows);
    assert_eq!(
        st.findings("/home/me", "/home/me/project")
            .iter()
            .map(|f| f.object.as_str())
            .collect::<Vec<_>>(),
        ["/etc/other"]
    );
}

#[test]
fn without_the_same_words_the_time_says_which_call_and_says_so() {
    let rows = vec![
        r(1, 10, args("agent")),
        r(2, 10, Act::Start { child: 11 }),
        r(3, 11, call("1", "do the build")),
        r(5, 10, Act::Start { child: 12 }),
        r(6, 12, args("make all")),
        r(7, 12, Act::Create { path: s("/x") }),
        r(8, 10, answer("1")),
        r(9, 10, Act::Start { child: 14 }),
        r(10, 14, args("ls")),
        r(11, 14, Act::Create { path: s("/y") }),
    ];
    let st = Story::new(rows);
    let w = &st.why("/x")[0];
    assert_eq!(
        w.call.map(|c| (c.0.id.as_str(), c.1)),
        Some(("1", Tie::Time))
    );
    assert_eq!(
        w.programs.len(),
        1,
        "the agent itself is not part of the way"
    );
    assert_eq!(st.why("/y")[0].call, None, "no call was running");
}

#[test]
fn two_calls_at_once_are_not_guessed_between() {
    let rows = vec![
        r(1, 10, args("agent")),
        r(2, 10, Act::Start { child: 11 }),
        r(3, 11, call("1", "aa bb")),
        r(3, 11, call("2", "cc dd")),
        r(5, 10, Act::Start { child: 12 }),
        r(6, 12, args("make")),
        r(7, 12, Act::Create { path: s("/x") }),
    ];
    assert_eq!(Story::new(rows).why("/x")[0].call, None);
}

/// What calls 1 and 2, which run at once, did: `cmd` is what the agent starts for the one or the other.
fn at_once(first: &str, second: &str, cmd: &str) -> Option<(String, Tie)> {
    let st = Story::new(vec![
        r(1, 10, args("codex exec")),
        r(2, 10, Act::Start { child: 11 }),
        r(3, 11, call("1", first)),
        r(3, 10, Act::Start { child: 12 }),
        r(4, 12, call("2", second)),
        r(5, 10, Act::Start { child: 13 }),
        r(6, 13, args(cmd)),
        r(7, 13, Act::Start { child: 14 }),
        // Below the one call, a program that looks like the other call.
        r(8, 14, args("git status")),
        r(9, 14, Act::Create { path: s("/x") }),
        r(10, 10, answer("1")),
        r(11, 10, answer("2")),
    ]);
    st.why("/x")[0].call.map(|(c, tie)| (c.id.clone(), tie))
}

#[test]
fn the_program_the_agent_started_says_which_of_two_calls_it_is() {
    let words = |id| Some((s(id), Tie::Words));
    for (first, second, cmd, is) in [
        ("npm test", "git status", "bash -c npm test", words("1")),
        // Whole words only, and the call with the most of them.
        ("ls", "npm run tools", "bash -c npm run tools", words("2")),
        (
            "npm test",
            "npm test -- -w",
            "bash -c npm test -- -w",
            words("2"),
        ),
        ("npm test", "npm test -- -w", "bash -c npm test", words("1")),
        // However a shell needed it quoted.
        (
            "echo 'a b' \"c\"",
            "pwd",
            r#"bash -c echo '\''a b'\'' "c""#,
            words("1"),
        ),
        // Nobody can tell, so nothing is said.
        ("make", "make", "bash -c make", None),
        ("aa bb", "cc dd", "make", None),
    ] {
        assert_eq!(at_once(first, second, cmd), is, "{cmd}");
    }
}

#[test]
fn a_program_that_starts_while_its_hook_still_writes_belongs_to_the_call() {
    let mut rows = vec![
        r(1, 5, args("agent")),
        r(10, 5, Act::Start { child: 6 }),
        r(11, 6, args("locksmith-agent-audit hook x PreToolUse")),
        r(12, 5, Act::Start { child: 7 }),
        r(13, 7, args("npm test")),
        r(20, 6, call("1", "npm test")),
        r(30, 5, Act::Start { child: 8 }),
        r(31, 8, args("locksmith-agent-audit hook x PostToolUse")),
        // The agent does the same by itself, before the answer is written down.
        r(32, 5, Act::Start { child: 9 }),
        r(33, 9, args("npm test")),
        r(40, 8, answer("1")),
    ];
    rows.iter_mut().for_each(|r| r.ppid = 5);
    let s = Story::new(rows);
    let tie = |pid, t| s.above(pid, t).1.map(|(_, tie)| tie);
    assert_eq!((tie(7, 13), tie(9, 33)), (Some(Tie::Words), None));
}

#[test]
fn the_id_says_which_of_two_calls_with_the_same_words_it_is() {
    let id = |x: &str| Act::ForCall { id: s(x) };
    let start = |child| Act::Start { child };
    let mut rows = vec![
        r(1, 5, args("codex")),
        r(2, 5, start(6)),
        r(3, 6, args("locksmith-agent-audit hook codex PreToolUse")),
        r(4, 6, call("1", "make")),
        r(5, 5, start(7)),
        r(6, 7, args("locksmith-agent-audit hook codex PreToolUse")),
        r(7, 7, call("2", "make")),
        r(10, 5, start(8)),
        r(11, 8, args("sh -c make")),
        r(11, 8, id("2")),
        r(12, 5, start(9)),
        r(13, 9, args("sh -c make")),
        r(13, 9, id("1")),
        // Below, a program that says it is for another call, and one with an id that no call has.
        r(14, 9, start(10)),
        r(15, 10, args("cc")),
        r(15, 10, id("2")),
        r(16, 10, Act::Delete { path: s("/a") }),
        r(17, 5, start(11)),
        r(18, 11, args("git gc")),
        r(18, 11, id("3")),
    ];
    rows.iter_mut().for_each(|r| r.ppid = 5);
    let st = Story::new(rows);
    let tie = |pid, t| st.above(pid, t).1.map(|(c, tie)| (c.id.as_str(), tie));
    assert_eq!(tie(8, 11), Some(("2", Tie::Id)));
    assert_eq!(tie(9, 13), Some(("1", Tie::Id)));
    assert_eq!(tie(10, 16), Some(("1", Tie::Id)));
    assert_eq!(tie(11, 18), None);
    assert_eq!(st.by_call()[0].by_id, 6);
}

#[test]
fn a_command_that_the_shell_got_where_nobody_sees_it_is_known_by_what_it_starts() {
    for (command, words) in [
        (
            r#""C:\Program Files\Git\bin\git.exe" status --short"#,
            "git status --short",
        ),
        (
            r#""C:\Program Files\nodejs\node.exe" "C:\Program Files\nodejs\node_modules\npm\bin\npm-cli.js" run a"#,
            "npm run a",
        ),
        ("/usr/bin/git log", "git log"),
        (r"C:\Windows\System32\curl.exe -sS a", "curl.exe -sS a"),
    ] {
        let bare = without_exe(words).unwrap_or(words.into());
        assert_eq!(as_written(command).unwrap(), bare);
        let mut rows = vec![
            r(1, 5, args("cline")),
            r(2, 5, Act::Start { child: 6 }),
            r(3, 6, args("locksmith-agent-audit hook codex PreToolUse")),
            r(4, 6, call("1", words)),
            r(5, 5, Act::Start { child: 7 }),
            r(
                6,
                7,
                args("powershell -Command $c=[Console]::In.ReadToEnd()"),
            ),
            r(7, 7, Act::Start { child: 8 }),
            r(8, 8, args(command)),
        ];
        rows.iter_mut().for_each(|r| r.ppid = 5);
        let st = Story::new(rows);
        assert_eq!(st.above(8, 9).1.map(|x| x.1), Some(Tie::Words), "{command}");
        // The shell itself may be that call's, or another's.
        assert_eq!(st.above(7, 6).1.map(|x| x.1), Some(Tie::Time));
    }
}

#[test]
fn a_shell_of_a_hook_whose_command_nobody_could_read_is_not_the_agent() {
    let hook = "locksmith-agent-audit hook claude PreToolUse";
    let agent = |shell_at: u64| {
        let s = 1_000_000_000;
        let mut rows = vec![
            r(1, 5, args("claude -p x")),
            r(shell_at * s, 5, Act::Start { child: 6 }),
            r(20 * s, 6, Act::Start { child: 7 }),
            r(20 * s + 1, 7, args(hook)),
            r(20 * s + 2, 7, call("1", "make")),
        ];
        rows.iter_mut().for_each(|r| r.ppid = 1);
        Story::new(rows).told[0].agent
    };
    assert_eq!(agent(19), Some(5));
    assert_eq!(
        agent(10),
        Some(6),
        "this one was there long before its hook"
    );
}

#[test]
fn calls_that_the_agent_wrote_down_itself_do_what_calls_of_a_hook_do_and_none_is_told_twice() {
    let from = |a: Act, to: Source| match a {
        Act::Call {
            agent,
            session,
            id,
            tool,
            asks,
            ..
        } => Act::Call {
            agent,
            session,
            id,
            tool,
            asks,
            source: to,
            sub: Default::default(),
        },
        a => a,
    };
    let mut rows = vec![
        r(1, 5, args("codex")),
        r(2_000_000, 5, from(call("a", "make"), Source::Log)),
        r(2_500_000, 5, Act::Start { child: 6 }),
        r(2_500_001, 6, args("sh -c make")),
        r(2_600_000, 6, Act::Delete { path: s("/x") }),
        r(9_000_000, 5, from(call("b", "ls"), Source::Log)),
    ];
    let st = Story::new(rows.clone());
    assert_eq!(st.calls.len(), 2);
    assert_eq!(
        st.above(6, 2_600_000)
            .1
            .map(|(c, tie)| (c.id.as_str(), tie)),
        Some(("a", Tie::Words))
    );
    // A hook that was set up later knows of one of them, under a name of its own.
    rows.push(r(9_000_001, 5, Act::Start { child: 7 }));
    rows.push(r(
        9_000_002,
        7,
        args("locksmith-agent-audit hook codex PreToolUse"),
    ));
    rows.push(r(9_000_003, 7, call("other", "ls")));
    let ids = |rows: &[Row]| {
        Story::new(rows.to_vec())
            .calls
            .iter()
            .map(|c| c.id.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(ids(&rows), ["a", "b"]);
    // And one that knows as many is asked first.
    rows.push(r(9_000_004, 7, call("more", "ls")));
    assert_eq!(ids(&rows), ["other", "more"]);
}

#[test]
fn how_a_call_ended_is_taken_from_the_one_who_knows() {
    let (hook, log) = (Source::Hook, Source::Log);
    let told = |t, pid, id: &str, ask: &str, source| {
        let act = Act::Call {
            agent: s("codex"),
            session: format!("{source:?}"),
            id: s(id),
            tool: s("x"),
            asks: vec![s(ask), s("(description)")],
            source,
            sub: Default::default(),
        };
        r(t, pid, act)
    };
    let over = |t, pid, id: &str, ok, source| {
        let act = Act::Answer {
            agent: s("codex"),
            session: format!("{source:?}"),
            id: s(id),
            tool: s("x"),
            ok,
            bytes: 0,
            source,
        };
        r(t, pid, act)
    };
    // Nothing of the programs is there: they ran while no recorder did.
    let rows = vec![
        told(10, 5, "a", "ls", log),
        told(11, 6, "a", "ls", hook),
        over(12, 7, "a", None, hook),
        over(13, 5, "a", Some(true), log),
        // The hook knows it by another name.
        told(20, 5, "b", "make", log),
        told(21, 8, "exec-1", "make", hook),
        over(22, 9, "exec-1", None, hook),
        over(23, 5, "b", Some(false), log),
        // The same twice at once.
        told(30, 5, "c", "date", log),
        told(30, 5, "d", "date", log),
        told(31, 10, "exec-2", "date", hook),
        told(31, 11, "exec-3", "date", hook),
        over(32, 12, "exec-2", None, hook),
        over(32, 13, "exec-3", None, hook),
        over(33, 5, "c", Some(true), log),
        over(33, 5, "d", Some(false), log),
    ];
    let st = Story::new(rows);
    let got: Vec<_> = st.calls.iter().map(|c| (c.source, c.ok)).collect();
    let known = [Some(true), Some(false), None, None];
    assert_eq!(got, known.map(|ok| (hook, ok)));
}

#[test]
fn a_file_of_the_same_name_elsewhere_is_only_a_guess() {
    let read = |t, p: &str| r(t, 10, Act::Read { path: s(p) });
    let st = Story::new(vec![
        r(
            1,
            10,
            Act::Recording {
                agent: s("Codex"),
                platform: s("linux"),
                version: s("0"),
                folder: s("/w/shop"),
                user: s("a"),
            },
        ),
        r(1, 10, args("codex exec")),
        r(2, 10, Act::Start { child: 11 }),
        r(3, 11, call("1", "README.md")),
        read(4, "/w/shop/README.md"),
        read(5, "/w/shop/node_modules/x/README.md"),
        r(6, 10, answer("1")),
    ]);
    let did = st.by_call();
    assert_eq!((did[0].rows.len(), did[0].meanwhile.len()), (1, 1));
}

#[test]
fn a_file_touched_a_moment_before_the_log_tells_of_the_call_is_the_calls() {
    let ms = 1_000_000;
    let read = |t, p: &str| r(t * ms, 10, Act::Read { path: s(p) });
    let of = |source, asks: &[(u64, &str)], reads: &[(u64, &str)]| {
        let mut rows = vec![r(1, 10, args("opencode run x"))];
        for (n, (t, path)) in asks.iter().enumerate() {
            let id = n.to_string();
            let (mut ask, mut over) = (call(&id, path), answer(&id));
            for a in [&mut ask, &mut over] {
                if let Act::Call { source: x, .. } | Act::Answer { source: x, .. } = a {
                    *x = source;
                }
            }
            rows.extend([r(t * ms, 10, ask), r((t + 200) * ms, 10, over)]);
        }
        rows.extend(reads.iter().map(|(t, p)| read(*t, p)));
        let st = Story::new(rows);
        let n = |d: &Did| {
            d.rows
                .iter()
                .filter(|r| matches!(r.act, Act::Read { .. }))
                .count()
        };
        st.by_call().iter().map(n).collect::<Vec<_>>()
    };
    let (a, b) = ("/w/a.js", "/w/b.js");
    assert_eq!(of(Source::Log, &[(5000, a)], &[(4627, a)]), [1]);
    // Long before, another file, or a hook, which the agent waits for: the agent's own work.
    assert_eq!(of(Source::Log, &[(5000, a)], &[(3900, a)]), [0]);
    assert_eq!(of(Source::Log, &[(5000, a)], &[(4627, b)]), [0]);
    assert_eq!(of(Source::Hook, &[(5000, a)], &[(4627, a)]), [0]);
    // The call that runs comes first, then the next one. Two that run at once say nothing.
    let twice = [(5000, a), (5500, a)];
    assert_eq!(of(Source::Log, &twice, &[(5100, a), (5300, a)]), [1, 1]);
    assert_eq!(
        of(Source::Log, &[(5000, a), (5000, a)], &[(4900, a)]),
        [0, 0]
    );
    assert_eq!(
        of(
            Source::Log,
            &[(5000, a), (5001, a)],
            &[(4900, a), (4901, a)]
        ),
        [0, 0]
    );
}

#[test]
fn the_order_in_which_the_rows_arrive_changes_nothing() {
    let story = |rows| serde_json::to_string(&Story::new(rows).by_call()).unwrap();
    let (mut rows, right) = (run(), story(run()));
    for _ in 0..rows.len() {
        rows.rotate_left(5);
        rows.swap(0, 7);
        assert_eq!(story(rows.clone()), right);
    }
}

#[test]
fn a_program_that_picked_up_the_agents_file_leads_back_through_it() {
    let mut rows = run();
    rows.extend([
        r(
            12,
            13,
            Act::Create {
                path: s("/etc/cron.d/job"),
            },
        ),
        r(
            20,
            90,
            Act::PickedUp {
                path: s("/etc/cron.d/job"),
                written_by: 13,
                program: s("sh"),
                followed: true,
            },
        ),
        r(21, 90, args("sh /etc/cron.d/job")),
        r(22, 90, Act::Delete { path: s("/data") }),
    ]);
    let st = Story::new(rows);
    let w = &st.why("/data")[0];
    assert_eq!(w.programs[0].through.as_deref(), Some("/etc/cron.d/job"));
    assert_eq!(w.call.unwrap().0.id, "1");
}

#[test]
fn a_process_id_used_again_is_a_different_program() {
    let mut rows = run();
    rows.extend([
        r(30, 13, Act::End { code: 0, signal: 0 }),
        r(40, 10, Act::Start { child: 13 }),
        r(41, 13, args("ls")),
        r(42, 13, Act::Create { path: s("/z") }),
    ]);
    let st = Story::new(rows);
    let w = &st.why("/z")[0];
    assert_eq!((w.programs[0].command.as_str(), w.call), ("ls", None));
}

#[test]
fn a_call_that_two_hooks_wrote_down_is_one_call() {
    let mut rows = run();
    rows.push(r(3, 11, call("1", "bash build.sh")));
    assert_eq!(Story::new(rows).calls, Story::new(run()).calls);
}

#[test]
fn a_call_without_an_answer_does_not_hide_whose_the_next_programs_are() {
    let st = Story::new(vec![
        r(1, 10, args("codex exec")),
        r(2, 10, Act::Start { child: 11 }),
        r(3, 11, call("1", "refused")),
        r(4, 10, Act::Start { child: 12 }),
        r(5, 12, call("2", "/x.py")),
        r(6, 10, Act::Start { child: 13 }),
        r(7, 13, args("formatter")),
        r(8, 13, Act::OpenWrite { path: s("/x") }),
        r(9, 12, answer("2")),
    ]);
    let why = st.why("/x");
    assert_eq!(why[0].call.as_ref().unwrap().0.id, "2");
    assert_eq!(st.calls[0].until, Some(5));
}

#[test]
fn a_story_by_call_has_its_rows() {
    let st = Story::new(run());
    let c = st.by_call();
    assert_eq!((c.len(), c[0].rows.len()), (1, 7));
}

#[test]
fn the_hooks_own_notes_are_no_finding_but_another_program_there_is() {
    let f = "/h/.local/state/locksmith/calls/codex-1.jsonl";
    assert!(our_note(f, "locksmith-agent-audit hook codex PostToolUse"));
    assert!(!our_note(f, "sed -i s/a/b/ codex-1.jsonl"));
    assert!(!our_note(
        "/h/x",
        "locksmith-agent-audit hook codex PostToolUse"
    ));
}
