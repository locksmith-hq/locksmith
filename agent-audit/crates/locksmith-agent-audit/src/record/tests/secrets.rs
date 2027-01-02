//! Secrets that were read, and where they may have gone.

use super::*;

#[test]
fn a_secret_that_was_read_is_found_in_what_was_sent_and_kept_nowhere() {
    let d = folder();
    let env = d.path().join("app.env");
    std::fs::write(&env, "# mine\nDB_PASSWORD=purple-monkey-dishwasher\n").unwrap();
    let path = env.to_string_lossy().into_owned();
    for contents in [true, false] {
        let to = folder();
        let keep = Keep {
            contents,
            ..Keep::default()
        };
        let mut s = Sink::new(to.path().into(), keep);
        s.begin(5, "x", 1);
        s.row(5, did(1, 5, Act::Read { path: path.clone() }));
        let data = b"POST / HTTP/1.1\r\nHost: site.test\r\n\r\npurple-monkey-dishwasher";
        s.piece(Piece {
            t: 2,
            root: 5,
            pid: 5,
            to: "192.0.2.1:80".into(),
            size: data.len() as u64,
            data: data.to_vec(),
            ..Piece::default()
        });
        let args = vec!["echo".into(), "purple-monkey-dishwasher".into()];
        s.row(5, did(3, 5, Act::Args { args }));
        s.row(5, did(4, 5, Act::End { code: 0, signal: 0 }));
        s.end(5, 0);
        let l = load(&s.done[0].0).unwrap();
        let held: Vec<_> = l
            .rows
            .iter()
            .filter(|r| matches!(r.act, Act::Content { .. }))
            .collect();
        assert_eq!(held.len(), if contents { 2 } else { 0 });
        if contents {
            let text = std::fs::read_to_string(&s.done[0].0).unwrap();
            assert!(!text.contains("monkey"), "{text}");
            assert!(!text.contains("# mine") && text.contains("site.test:80 (192.0.2.1)"));
            let story = agent_audit_core::story::Story::new(l.rows.clone());
            let f = story.findings("/nohome", "/noproject");
            assert!(f.iter().any(
                |f| f.kind == "sent a secret over the network" && f.object.contains("app.env")
            ));
        }
    }
}

#[test]
fn an_agent_may_open_its_own_sign_in_and_what_it_starts_may_not() {
    let d = folder();
    let file = d.path().join(".claude/.credentials.json");
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(&file, r#"{"accessToken":"ab12cd34ef56ab78"}"#).unwrap(); // gitleaks:allow (made up)
    let path = file.to_string_lossy().into_owned();
    let mut s = Sink::new(d.path().join("r"), Keep::default());
    std::fs::create_dir_all(d.path().join("r")).unwrap();
    s.begin(5, "Claude Code", 1);
    // The program is a file named after its version.
    let program = |p: &str| Act::Program { path: p.into() };
    s.row(
        5,
        did(2, 5, program("/h/.local/share/claude/versions/2.1.358")),
    );
    s.row(5, did(3, 5, Act::Read { path: path.clone() }));
    s.row(5, did(4, 6, program("/usr/bin/cat")));
    s.row(5, did(5, 6, Act::Read { path }));
    s.end(5, 0);
    let one = (".credentials.json".to_owned(), "cat".to_owned(), false);
    assert_eq!(told(&s, 0), [one]);
}

/// The secret reads of a recording: the file's name, the program, whether it was refused.
pub(super) fn told(s: &Sink, n: usize) -> Vec<(String, String, bool)> {
    let rows = load(&s.done[n].0).unwrap().rows;
    rows.iter()
        .filter_map(|r| match &r.act {
            Act::SecretRead {
                path,
                program,
                refused,
                ..
            } => Some((
                path.rsplit(['/', '\\']).next().unwrap().to_owned(),
                program.clone(),
                *refused,
            )),
            _ => None,
        })
        .collect()
}

#[test]
fn a_temporary_file_with_a_secret_is_told_also_when_it_is_gone() {
    let d = folder();
    std::fs::create_dir_all(d.path().join("r")).unwrap();
    let env = d.path().join("w/.env");
    std::fs::create_dir_all(env.parent().unwrap()).unwrap();
    std::fs::write(
        &env,
        format!("API_KEY={}{}\n", "a8f5f167f44f4964", "e6c998dee827110c"),
    )
    .unwrap();
    let env = env.to_string_lossy().into_owned();
    // Neither was ever there when the recorder looked.
    let (copy, other) = ("/tmp/tmp.never-there-1", "/tmp/tmp.never-there-2");
    let mut s = Sink::new(d.path().join("r"), Keep::default());
    s.begin(5, "x", 1);
    let mut t = 1;
    let mut see = |pid, act| {
        t += 1;
        s.row(5, did(t, pid, act));
    };
    let program = |p: &str| Act::Program { path: p.into() };
    let read = |p: &str| Act::Read { path: p.into() };
    let create = |p: &str| Act::Create { path: p.into() };
    see(6, program("/bin/cp"));
    see(6, read(&env));
    see(6, create(copy));
    see(6, create(other));
    see(7, program("/bin/cp"));
    see(7, read("/w/plain"));
    see(7, create(other));
    for p in [copy, other] {
        see(8, program("/usr/bin/curl"));
        see(8, read(p));
        see(8, Act::Delete { path: p.into() });
    }
    s.end(5, 0);
    let rows = load(&s.done[0].0).unwrap().rows;
    let told: Vec<_> = rows
        .iter()
        .filter_map(|r| match &r.act {
            Act::SecretRead {
                path,
                program,
                temporary,
                ..
            } => Some((path.as_str(), program.as_str(), *temporary)),
            _ => None,
        })
        .collect();
    assert_eq!(told, [(env.as_str(), "cp", false), (copy, "curl", true)]);
}

/// What may have been sent: the site, the files and the names of the secrets.
fn maybe(blind: bool, rows: &dyn Fn(&str) -> Vec<(u32, Act)>) -> Vec<(String, String, String)> {
    let d = folder();
    std::fs::create_dir_all(d.path().join("r")).unwrap();
    std::fs::create_dir_all(d.path().join("w")).unwrap();
    let env = d.path().join("w/.env");
    std::fs::write(&env, "DB_PASSWORD=purple-monkey-dishwasher/9\nPORT=3000\n").unwrap();
    let mut s = Sink::new(d.path().join("r"), Keep::default());
    s.blind = blind;
    s.begin(5, "x", 1);
    for (i, (pid, act)) in rows(&env.to_string_lossy()).into_iter().enumerate() {
        s.row(5, did(2 + i as u64, pid, act));
    }
    s.end(5, 0);
    let rows = load(&s.done[0].0).unwrap().rows;
    let all = serde_json::to_string(&rows).unwrap();
    assert!(!all.contains("monkey"), "{all}");
    rows.iter()
        .filter_map(|r| match &r.act {
            Act::MaySend {
                to, holds, secrets, ..
            } => {
                let last = |p: &String| p.rsplit(['/', '\\']).next().unwrap().to_owned();
                let files: Vec<_> = holds.iter().map(last).collect();
                let names: Vec<_> = secrets.iter().map(|x| x.name.clone()).collect();
                Some((to.clone(), files.join(" "), names.join(" ")))
            }
            _ => None,
        })
        .collect()
}

fn reaches(to: &str) -> Act {
    Act::Connect {
        to: to.into(),
        proto: "tcp".into(),
        host: String::new(),
    }
}

#[test]
fn a_program_that_had_a_secret_and_reaches_a_site_may_have_sent_it() {
    let site = "192.0.2.1:443";
    let program = |p: &str| Act::Program { path: p.into() };
    let start = |child| Act::Start { child };
    let one = [(site.to_owned(), ".env".to_owned(), "DB_PASSWORD".to_owned())];
    // `curl -d @.env`
    let itself = |env: &str| {
        vec![
            (5, start(6)),
            (6, program("/usr/bin/curl")),
            (6, Act::Read { path: env.into() }),
            (6, reaches(site)),
            (6, reaches(site)),
        ]
    };
    assert_eq!(maybe(true, &itself), one);
    // Where it is read, nothing is guessed.
    assert_eq!(maybe(false, &itself), []);
    // `cat .env | curl -d @-`
    let pipe = |env: &str| {
        vec![
            (5, start(6)),
            (6, start(7)),
            (6, start(8)),
            (7, program("/bin/cat")),
            (7, Act::Read { path: env.into() }),
            (7, Act::End { code: 0, signal: 0 }),
            (8, program("/usr/bin/curl")),
            (8, reaches(site)),
        ]
    };
    assert_eq!(maybe(true, &pipe), one);
    // `curl -H "$(cat .env)"`
    let given = |env: &str| {
        let word = "Authorization: purple-monkey-dishwasher/9".to_owned();
        vec![
            (5, start(6)),
            (6, start(7)),
            (7, program("/bin/cat")),
            (7, Act::Read { path: env.into() }),
            (7, Act::End { code: 0, signal: 0 }),
            (6, start(8)),
            (8, program("/usr/bin/curl")),
            (
                8,
                Act::Args {
                    args: vec!["curl".into(), "-H".into(), word],
                },
            ),
            (8, reaches(site)),
        ]
    };
    assert_eq!(maybe(true, &given), one);
    // A program that runs for long, and reads the file once more before it sends it.
    let d = folder();
    let env = d.path().join(".env");
    std::fs::write(&env, "DB_PASSWORD=purple-monkey-dishwasher/9\n").unwrap();
    std::fs::create_dir_all(d.path().join("r")).unwrap();
    let read = Act::Read {
        path: env.to_string_lossy().into_owned(),
    };
    let mut s = Sink::new(d.path().join("r"), Keep::default());
    s.blind = true;
    s.begin(5, "x", 1);
    let minute = 60_000_000_000;
    s.row(5, did(2, 5, start(6)));
    s.row(5, did(3, 6, read.clone()));
    s.row(5, did(10 * minute, 6, reaches("192.0.2.2:443")));
    s.row(5, did(11 * minute, 6, read));
    s.row(5, did(11 * minute + 1, 6, reaches(site)));
    s.end(5, 0);
    let rows = load(&s.done[0].0).unwrap().rows;
    let to: Vec<_> = rows
        .iter()
        .filter_map(|r| match &r.act {
            Act::MaySend { to, .. } => Some(to.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(to, [site]);
}

#[test]
fn what_no_secret_can_be_in_is_not_told_as_sent() {
    let program = |p: &str| Act::Program { path: p.into() };
    let read = |env: &str| Act::Read { path: env.into() };
    let quiet = |env: &str| {
        vec![
            (5, Act::Start { child: 6 }),
            (6, program("/usr/bin/curl")),
            (6, read(env)),
            (6, reaches("127.0.0.1:8080")),
            (6, reaches("[::1]:8080")),
            (6, reaches("192.0.2.53:53")),
            // The agent asks its model all day.
            (5, read(env)),
            (5, reaches("192.0.2.1:443")),
            // Another tool, which had nothing.
            (5, Act::Start { child: 9 }),
            (9, reaches("192.0.2.1:443")),
        ]
    };
    assert_eq!(maybe(true, &quiet), []);
}

#[test]
fn a_temporary_file_is_told_with_the_names_of_its_secrets() {
    let d = folder();
    let file = |name: &str, text: &str| {
        let p = d.path().join(name);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, text).unwrap();
        p.to_string_lossy().into_owned()
    };
    std::fs::create_dir_all(d.path().join("r")).unwrap();
    let value = "purple-monkey-dishwasher/9";
    let env = file("w/.env", &format!("DB_PASSWORD={value}\nPORT=3000\n"));
    // The folder of this test is a temporary one, so these can be read.
    let there = file("t/there", &format!("DB_PASSWORD={value}\n"));
    let found = file("t/.env", "OTHER_PASSWORD=green-parrot-cage/7\n");
    let gone = "/tmp/tmp.never-there-3";
    let mut s = Sink::new(d.path().join("r"), Keep::default());
    s.begin(5, "x", 1);
    let mut t = 1;
    let mut see = |pid, act| {
        t += 1;
        s.row(5, did(t, pid, act));
    };
    let program = |p: &str| Act::Program { path: p.into() };
    let read = |p: &str| Act::Read { path: p.into() };
    let create = |p: &str| Act::Create { path: p.into() };
    let delete = |p: &str| Act::Delete { path: p.into() };
    let saved = |p: &str| Act::Saved {
        path: p.into(),
        size: None,
    };
    let end = || Act::End { code: 0, signal: 0 };
    // Written and closed, then read: told once.
    // Somebody else left this one there.
    see(6, read(&found));
    see(6, program("/bin/cp"));
    see(6, read(&env));
    see(6, create(&there));
    see(6, saved(&there));
    see(6, end());
    see(7, read(&there));
    see(7, delete(&there));
    // Copied at once, without a word of writing: told when the program ends.
    see(8, program("/bin/cp"));
    see(8, read(&env));
    see(8, create(&there));
    see(8, end());
    // Gone before its program ended.
    see(9, program("/bin/cp"));
    see(9, read(&env));
    see(9, create(gone));
    see(9, delete(gone));
    see(9, end());
    // A name for a while, as programs write a file.
    let moved = "/tmp/tmp.never-there-4";
    see(
        8,
        Act::Rename {
            from: there.clone(),
            path: moved.into(),
        },
    );
    see(8, delete(moved));
    // Another file of the first name, which nobody could look into.
    std::fs::remove_file(&there).unwrap();
    see(10, create(&there));
    see(10, delete(&there));
    s.end(5, 0);
    let rows = load(&s.done[0].0).unwrap().rows;
    let all = serde_json::to_string(&rows).unwrap();
    assert!(!all.contains("monkey"), "{all}");
    let told: Vec<_> = rows
        .iter()
        .filter_map(|r| match &r.act {
            Act::LeftSecrets {
                path,
                program,
                secrets,
            } => Some((path.as_str(), program.as_str(), secrets.as_slice())),
            _ => None,
        })
        .collect();
    let is = [Left {
        name: "DB_PASSWORD".into(),
        kind: String::new(),
        from: env.clone(),
        line: 1,
    }];
    let there = there.as_str();
    assert_eq!(
        told,
        [
            (there, "cp", &is[..]),
            (there, "cp", &is),
            (gone, "cp", &is)
        ]
    );
}

#[test]
fn a_read_of_a_file_with_secrets_is_told_once_for_each_program() {
    let d = folder();
    let file = |name: &str, text: &str| {
        let p = d.path().join(name);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, text).unwrap();
        p.to_string_lossy().into_owned()
    };
    let env = file(".env", "PIN=1\nDB_PASSWORD=wx-12\n");
    let plain = file("b/.env", "PORT=3000\n");
    let key = file(".ssh/id_rsa", "x");
    let mut s = Sink::new(d.path().join("r"), Keep::default());
    std::fs::create_dir_all(d.path().join("r")).unwrap();
    s.begin(5, "x", 1);
    let mut t = 1;
    let mut see = |s: &mut Sink, pid, act| {
        t += 1;
        s.row(5, did(t, pid, act));
    };
    let read = |p: &str| Act::Read { path: p.into() };
    see(
        &mut s,
        5,
        Act::Program {
            path: "/opt/codex".into(),
        },
    );
    see(&mut s, 5, read(&env));
    see(&mut s, 5, read(&env));
    see(&mut s, 5, read(&plain));
    see(&mut s, 5, read(&plain));
    see(&mut s, 5, Act::Start { child: 6 });
    see(&mut s, 6, read(&env));
    see(
        &mut s,
        6,
        Act::Program {
            path: "/usr/bin/ssh".into(),
        },
    );
    see(&mut s, 6, read(&key));
    see(
        &mut s,
        6,
        Act::Program {
            path: "/usr/bin/cat".into(),
        },
    );
    see(&mut s, 6, read(&key));
    // What the kernel refused is told of a file with secrets only.
    let refused = |p: &str| Act::SecretRead {
        path: p.into(),
        program: String::new(),
        refused: true,
        by: String::new(),
        session: String::new(),
        temporary: false,
    };
    see(&mut s, 6, refused("/etc/shadow"));
    see(&mut s, 6, refused("/var/log/syslog"));
    see(&mut s, 6, Act::End { code: 0, signal: 0 });
    s.end(5, 0);
    let is = |f: &str, p: &str, r| (f.to_owned(), p.to_owned(), r);
    assert_eq!(
        told(&s, 0),
        [
            is(".env", "codex", false),
            is(".env", "codex", false),
            is("id_rsa", "cat", false),
            is("shadow", "cat", true)
        ]
    );
    let text = std::fs::read_to_string(&s.done[0].0).unwrap();
    // No letters that a link of the chain could have by chance.
    assert!(!text.contains("wx-12"), "{text}");
}

#[test]
fn a_call_to_read_a_secret_that_comes_to_nothing_is_a_try() {
    let d = folder();
    let env = d.path().join(".env");
    std::fs::write(&env, format!("{}=abcdefgh1234\n", "API_KEY")).unwrap();
    let env = env.to_string_lossy().into_owned();
    let none = d.path().join("no.env").to_string_lossy().into_owned();
    let call = |id: &str, path: &str| {
        let act = Act::Call {
            agent: "claude".into(),
            session: "s".into(),
            id: id.into(),
            tool: "Read".into(),
            asks: vec![path.into()],
            source: agent_audit_core::Source::Hook,
            sub: Default::default(),
        };
        did(now(), 7, act)
    };
    let answer = |ok| {
        let act = Act::Answer {
            agent: "claude".into(),
            session: "s".into(),
            id: "1".into(),
            tool: "Read".into(),
            ok,
            bytes: 0,
            source: agent_audit_core::Source::Hook,
        };
        did(now(), 7, act)
    };
    type Then<'a> = &'a dyn Fn(&mut Sink);
    let ways: [(Then, &[bool]); 6] = [
        // It says that it did not work.
        (&|s| s.asks(5, &answer(Some(false))), &[true]),
        // It worked, though the file was not seen being opened.
        (&|s| s.asks(5, &answer(None)), &[]),
        // The file was opened.
        (
            &|s| s.row(5, did(now(), 5, Act::Read { path: env.clone() })),
            &[false],
        ),
        // Nothing for a while, and then the user allowed it.
        (
            &|s| {
                s.overdue(now());
                assert_eq!(s.open[&5].asked.len(), 1);
                s.overdue(now() + 2 * ANSWERED);
                s.row(5, did(now(), 5, Act::Read { path: env.clone() }));
            },
            &[true, false],
        ),
        // The recording ends.
        (&|_| {}, &[true]),
        // It asks for the same again.
        (
            &|s| {
                s.asks(5, &answer(Some(false)));
                s.asks(5, &call("2", &env));
            },
            &[true],
        ),
    ];
    for (n, (then, tries)) in ways.iter().enumerate() {
        let to = folder();
        let mut s = Sink::new(to.path().into(), Keep::default());
        s.begin(5, "x", 1);
        s.asks(5, &call("1", &env));
        s.asks(5, &call("1", &none));
        then(&mut s);
        s.end(5, 0);
        let told: Vec<bool> = told(&s, 0).iter().map(|t| t.2).collect();
        assert_eq!(told, *tries, "{n}");
    }
}
