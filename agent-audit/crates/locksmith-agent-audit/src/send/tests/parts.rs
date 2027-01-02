//! Recordings that stay here, and servers that take parts.

use super::*;

#[test]
fn only_a_line_with_which_a_secret_left_or_may_have_left_sends_a_recording() {
    let line = |v: serde_json::Value| left_in(&v.to_string());
    let sent = |name: &str| serde_json::json!({ "do": "content", "of": "sent", "name": name, "holds": ["/p/.env"] });
    assert!(left_in(MAY) && left_in(SENT_IT) && line(sent("a.test:443")));
    assert!(!left_in(READ) && !left_in(END));
    // It has not left this computer, and what came in did not leave it.
    assert!(!line(sent("127.0.0.1:4566")));
    let mut came = sent("a.test:443");
    came["of"] = "received".into();
    assert!(!line(came));
    // Locksmith kept it from the agent, or the agent only talks about it.
    for other in [
        serde_json::json!({ "do": "secret_read", "path": "/p/.env", "refused": true, "by": "locksmith" }),
        serde_json::json!({ "do": "connect", "to": "192.0.2.1:443" }),
        serde_json::json!({ "do": "content", "of": "sent", "name": "a.test:443", "text": MAY }),
        serde_json::json!({ "do": "content", "of": "sent", "name": "a.test:443", "text": SENT_IT }),
    ] {
        assert!(!line(other.clone()), "{other}");
    }
    assert!(!left_in("\"may_send\" \"holds\":[") && !left_in(""));
    // As the recorder itself writes them.
    let d = tempfile::tempdir().unwrap();
    for (act, goes) in [
        (
            Act::MaySend {
                to: "192.0.2.1:443".into(),
                host: "a.test".into(),
                holds: vec!["/p/.env".into()],
                secrets: vec![],
            },
            true,
        ),
        (
            Act::Content {
                of: "sent".into(),
                name: "a.test:443".into(),
                bytes: 1,
                text: "x".into(),
                holds: vec!["/p/.env".into()],
                secrets: vec![],
                later: false,
            },
            true,
        ),
        (row(1).act, false),
    ] {
        let path = d.path().join(act.name());
        let mut w = Writer::create(&path).unwrap();
        w.put(Row { act, ..row(1) }).unwrap();
        w.flush().unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().any(left_in), goes, "{text}");
    }
}

#[test]
fn a_recording_stays_here_until_a_secret_leaves_and_then_all_of_it_goes() {
    let d = tempfile::tempdir().unwrap();
    let (path, other) = (d.path().join(NAME), "2026-12-25T100001-x-1.jsonl");
    let before = format!("{READ}{}", noise(20));
    std::fs::write(&path, &before).unwrap();
    std::fs::write(d.path().join(other), READ).unwrap();
    let (mut s, mut f) = (Sender::new(d.path().into()), Fake::default());
    assert!(s.news("2026-12-25"));
    assert_eq!(round(&mut s, &mut f).unwrap(), 0);
    // The server was only asked what it has.
    assert!(f.kept.is_empty() && f.calls == 1);
    assert!(!s.news("2026-12-25"));
    // It goes on, with half a line at its end, and the server hears nothing.
    let more = format!("{before}{READ}");
    std::fs::write(&path, format!("{more}{}", &MAY[..20])).unwrap();
    assert!(s.news("2026-12-25"));
    round(&mut s, &mut f).unwrap();
    assert!(f.calls == 1 && !s.news("2026-12-25"));
    // The secret leaves late.
    let all = format!("{more}{MAY}{READ}");
    std::fs::write(&path, &all).unwrap();
    assert!(s.news("2026-12-25"));
    assert_eq!(round(&mut s, &mut f).unwrap(), all.lines().count() as u64);
    assert_eq!(f.kept.keys().collect::<Vec<_>>(), [NAME]);
    assert_eq!(f.kept[NAME], all);
    // And what comes after, also when another recorder goes on.
    let all = format!("{all}{READ}{END}");
    std::fs::write(&path, &all).unwrap();
    let mut again = Sender::new(d.path().into());
    assert_eq!(round(&mut again, &mut f).unwrap(), 2);
    assert!(f.kept.len() == 1 && f.kept[NAME] == all);
    assert!(!again.news("2026-12-25"));
}

#[test]
fn a_recording_that_the_server_has_a_part_of_goes_on_to_its_end() {
    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join(NAME), format!("{READ}{END}")).unwrap();
    let (mut s, mut f) = (Sender::new(d.path().into()), Fake::default());
    f.kept.insert(NAME.into(), READ.into());
    assert_eq!(round(&mut s, &mut f).unwrap(), 1);
    assert_eq!(f.kept[NAME], format!("{READ}{END}"));
}

#[test]
fn no_line_leaves_after_the_plan_ended() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join(NAME);
    std::fs::write(&path, MAY).unwrap();
    let (mut s, mut f) = (Sender::new(d.path().into()), Fake::default());
    assert_eq!(round(&mut s, &mut f).unwrap(), 1);
    // The workspace goes to Free while the agent works, and nobody told the recorder.
    std::fs::write(&path, format!("{MAY}{READ}")).unwrap();
    (f.refuse, f.said) = (Some(403), "plan-feature".into());
    let mut bodies = 0;
    let e = s.round("2026-12-25", &mut |p, b| {
        bodies += usize::from(b.is_some());
        f.ask(p, b)
    });
    assert!(e.unwrap_err().to_string().contains("plan"));
    assert_eq!(bodies, 0);
    // The same for the word that one was cut off or changed.
    s.cut.insert(NAME.into());
    replaced(&path);
    let e = s.round("2026-12-25", &mut |p, b| {
        bodies += usize::from(b.is_some());
        f.ask(p, b)
    });
    assert!(e.is_err() && bodies == 0);
    names(&REPLACED).retain(|p| *p != path);
}

#[test]
fn of_a_recording_that_stays_here_only_what_was_done_to_it_is_told() {
    let d = tempfile::tempdir().unwrap();
    let at = |n: u8| format!("2026-12-25T10000{n}-stays-1.jsonl");
    let (cut, gone, over, forged) = (at(1), at(2), at(3), at(4));
    for name in [&cut, &gone, &forged] {
        std::fs::write(d.path().join(name), READ).unwrap();
    }
    std::fs::write(d.path().join(&over), format!("{READ}{END}")).unwrap();
    let (mut s, mut f) = (Sender::new(d.path().into()), Fake::default());
    s.cut.insert(cut.clone());
    round(&mut s, &mut f).unwrap();
    assert_eq!(f.cut, [cut.as_str()]);
    assert!(f.kept.is_empty() && !s.news("2026-12-25"));
    // One that is over may be deleted. One that an agent still works in may not, and none may be changed.
    for name in [&gone, &over] {
        std::fs::remove_file(d.path().join(name)).unwrap();
    }
    replaced(&d.path().join(&forged));
    assert!(s.news("2026-12-25"));
    round(&mut s, &mut f).unwrap();
    let told: Vec<_> = f
        .kept
        .iter()
        .map(|(n, l)| (n.as_str(), l.as_str()))
        .collect();
    assert_eq!(told, [(gone.as_str(), ""), (forged.as_str(), "")]);
    assert!(!s.news("2026-12-25"));
}

#[test]
fn one_that_stays_here_and_is_cut_short_is_told_and_its_file_is_not_the_first_to_go() {
    let d = tempfile::tempdir().unwrap();
    let name = "2026-12-25T100001-stays-1.jsonl";
    let path = d.path().join(name);
    std::fs::write(&path, format!("{READ}{READ}{END}")).unwrap();
    let (mut s, mut f) = (Sender::new(d.path().into()), Fake::default());
    round(&mut s, &mut f).unwrap();
    assert!(f.kept.is_empty());
    std::fs::write(&path, format!("{READ}{END}")).unwrap();
    assert!(s.news("2026-12-25"));
    round(&mut s, &mut f).unwrap();
    // Its name, and no line.
    let told: Vec<_> = f.kept.iter().collect();
    assert_eq!(told, [(&name.to_owned(), &String::new())]);
    assert!(!s.news("2026-12-25"));
    // This computer has the only copy.
    let server = Server {
        url: String::new(),
        since: "2026-12-25".into(),
        file: d.path().join(FILE),
    };
    let size = std::fs::metadata(&path).unwrap().len();
    assert_eq!(copy(Some(&server), &path, size), Copy::None);
}

#[test]
fn looking_through_what_stays_here_is_no_word_from_the_server() {
    let d = tempfile::tempdir().unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    Server::write(d.path(), &url, "lsrec_abc").unwrap();
    let path = d.path().join("9999-x.jsonl");
    std::fs::write(&path, READ).unwrap();
    let sending = start(d.path().into(), false);
    assert!(!one(&listener, &mut Fake::default()));
    let sent = || State::read(d.path()).sent;
    let until = Instant::now() + Duration::from_secs(10);
    while sent().is_none() {
        assert!(Instant::now() < until, "the answer is not noted");
        std::thread::sleep(Duration::from_millis(10));
    }
    // From here on nobody answers, and nobody is asked.
    drop(listener);
    std::fs::remove_file(d.path().join(STATE)).unwrap();
    std::fs::write(&path, format!("{READ}{READ}")).unwrap();
    sending.finish();
    assert_eq!(State::read(d.path()), State::default());
}

/// A recording with these rows, one second after each other, and its text.
fn recorded(path: &Path, rows: &[(u32, Act)], end: bool) -> (Writer<impl Write + use<>>, String) {
    let mut w = Writer::create(path).unwrap();
    for (t, (pid, act)) in rows.iter().enumerate() {
        let (t, pid, act) = (
            1_798_700_000_000_000_000 + t as u64 * 1_000_000_000,
            *pid,
            act.clone(),
        );
        w.put(Row {
            t,
            pid,
            ppid: 0,
            linked: false,
            act,
        })
        .unwrap();
    }
    w.flush().unwrap();
    if end {
        w.finish(0).unwrap();
    }
    (w, std::fs::read_to_string(path).unwrap())
}

fn acts(rows: serde_json::Value) -> Vec<(u32, Act)> {
    let all = rows.as_array().unwrap().iter();
    all.map(|r| {
        (
            u32::try_from(r["pid"].as_u64().unwrap()).unwrap(),
            serde_json::from_value(r.clone()).unwrap(),
        )
    })
    .collect()
}

/// An agent (pid 1) that reads a secret with `cat` (pid 3) between much other work.
fn work() -> Vec<(u32, Act)> {
    let mut all = acts(serde_json::json!([
        { "pid": 1, "do": "recording", "agent": "codex", "platform": "linux", "version": "1" },
        { "pid": 1, "do": "args", "args": ["codex"] },
    ]));
    let other = |n: usize| {
        (
            1,
            Act::Read {
                path: format!("/p/src/{n}.rs"),
            },
        )
    };
    all.extend((0..50).map(other));
    all.extend(acts(serde_json::json!([
        { "pid": 1, "do": "start", "child": 3 },
        { "pid": 3, "do": "args", "args": ["cat", ".env"] },
        { "pid": 3, "do": "read", "path": "/p/.env" },
        { "pid": 3, "do": "secret_read", "path": "/p/.env", "program": "cat" },
        { "pid": 3, "do": "end", "code": 0 },
    ])));
    all.extend((50..100).map(other));
    all
}

fn takes_parts() -> Fake {
    Fake {
        parts: true,
        ..Fake::default()
    }
}

#[test]
fn a_server_that_takes_parts_gets_what_is_about_the_secret_and_how_much_stays() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join(NAME);
    let (mut w, text) = recorded(&path, &work(), false);
    let (mut s, mut f) = (Sender::new(d.path().into()), takes_parts());
    assert!(s.news("2026-12-25"));
    // The recording, the agent, the program, its command, the read and its end.
    assert_eq!(round(&mut s, &mut f).unwrap(), 6);
    let kept = f.kept[NAME].clone();
    assert!(!kept.contains("/p/src/"), "{kept}");
    assert_eq!(counted(&kept), 57);
    // All but the lines that stand for others are the ones of the file.
    let of_file = kept.lines().filter(|l| !l.starts_with(STAYS));
    assert!(of_file.clone().all(|l| text.contains(l)) && of_file.count() == 6);
    // What does not matter is no news for the server.
    let calls = f.calls;
    w.put(row(1_798_700_999_000_000_000)).unwrap();
    w.flush().unwrap();
    assert!(s.news("2026-12-25"));
    assert_eq!(round(&mut s, &mut f).unwrap(), 0);
    assert!(!s.news("2026-12-25") && f.calls == calls);
    // A recorder that starts again sends nothing twice, and the last line goes with the number of all.
    w.finish(0).unwrap();
    let mut again = Sender::new(d.path().into());
    assert_eq!(round(&mut again, &mut f).unwrap(), 1);
    let text = std::fs::read_to_string(&path).unwrap();
    assert_eq!(counted(&f.kept[NAME]), text.lines().count() as u64);
    assert!(f.kept[NAME].starts_with(&kept));
    assert_eq!(round(&mut s, &mut f).unwrap(), 0);
    // The whole recording is only here, so it does not go before the others when there is no more room.
    assert_eq!(names(&ARRIVED)[d.path()][NAME].1, Copy::None);
}

#[test]
fn what_was_written_to_the_agent_reaches_no_server_old_or_new() {
    let talk = |kind: &str| serde_json::json!({ "pid": 2, "do": kind, "agent": "codex", "session": "a", "chars": 9, "text": "our words" });
    let mut rows = acts(serde_json::json!([
        { "pid": 1, "do": "recording", "agent": "codex", "platform": "linux", "version": "1" },
        { "pid": 1, "do": "prompt", "agent": "codex", "session": "a", "chars": 9 },
        { "pid": 1, "do": "secret_read", "path": "/p/.env", "program": "cat" },
        talk("prompt"),
        talk("reply"),
    ]));
    rows.extend(work().into_iter().skip(1));
    for (parts, kept) in [(false, 3), (true, 2)] {
        let d = tempfile::tempdir().unwrap();
        let (_, text) = recorded(&d.path().join(NAME), &rows, true);
        let (mut s, mut f) = (all(d.path().into()), Fake::default());
        f.parts = parts;
        assert!(round(&mut s, &mut f).unwrap() >= kept);
        assert!(text.contains("our words") && !f.kept[NAME].contains("our words"));
        // Once the server takes parts, what came after the words goes too.
        (f.parts, s.asked) = (true, false);
        f.kept.clear();
        round(&mut s, &mut f).unwrap();
        let all = &f.kept[NAME];
        assert!(all.contains("cat") && all.contains("\"summary\"") && !all.contains("our words"));
    }
}

#[test]
fn a_recording_without_a_secret_stays_and_one_that_the_server_lost_is_sent_again() {
    let d = tempfile::tempdir().unwrap();
    let other = "2026-12-25T100001-x-1.jsonl";
    recorded(&d.path().join(NAME), &work(), true);
    recorded(&d.path().join(other), &work()[..40], true);
    let (mut s, mut f) = (Sender::new(d.path().into()), takes_parts());
    round(&mut s, &mut f).unwrap();
    assert_eq!(f.kept.keys().collect::<Vec<_>>(), [NAME]);
    let was = f.kept.clone();
    // It was emptied there. The daily question tells.
    f.kept.clear();
    s.asked = false;
    round(&mut s, &mut f).unwrap();
    assert_eq!(f.kept, was);
}

#[test]
fn a_server_that_learns_to_take_parts_and_was_emptied_gets_only_those() {
    let d = tempfile::tempdir().unwrap();
    let mut rows = work();
    rows.extend(acts(serde_json::json!([
        { "pid": 1, "do": "may_send", "to": "192.0.2.1:443", "holds": ["/p/.env"] },
    ])));
    let (_w, text) = recorded(&d.path().join(NAME), &rows, false);
    let (mut s, mut f) = (Sender::new(d.path().into()), Fake::default());
    round(&mut s, &mut f).unwrap();
    assert_eq!(f.kept[NAME], text);
    (f.parts, s.asked) = (true, false);
    f.kept.clear();
    round(&mut s, &mut f).unwrap();
    assert!(!f.kept[NAME].contains("/p/src/") && f.kept[NAME].contains("may_send"));
    // And one that still has all of it gets nothing more until something matters.
    f.kept.insert(NAME.into(), text.clone());
    s.asked = false;
    round(&mut s, &mut f).unwrap();
    assert_eq!(f.kept[NAME], text);
}

/// 2027-01-01: the server was emptied while the one before it still answered, and whole recordings went to the new one.
#[test]
fn a_server_replaced_after_it_was_asked_gets_only_parts_from_the_next_line_on() {
    let d = tempfile::tempdir().unwrap();
    let sent = serde_json::json!([{ "pid": 1, "do": "may_send", "to": "192.0.2.1:443", "holds": ["/p/.env"] }]);
    let mut rows = work();
    rows.extend(acts(sent.clone()));
    let (mut w, text) = recorded(&d.path().join(NAME), &rows, false);
    let (mut s, mut f) = (Sender::new(d.path().into()), Fake::default());
    round(&mut s, &mut f).unwrap();
    assert_eq!(f.kept[NAME], text);
    // Emptied, and the old one answers once more: it gets all of it again.
    f.kept.clear();
    let mut t = 1_798_700_900_000_000_000;
    let mut put = || {
        for (pid, act) in acts(sent.clone()) {
            t += 1_000_000_000;
            let (ppid, linked) = (0, false);
            w.put(Row {
                t,
                pid,
                ppid,
                linked,
                act,
            })
            .unwrap();
        }
        w.flush().unwrap();
    };
    put();
    round(&mut s, &mut f).unwrap();
    assert!(!s.parts && f.kept[NAME].contains("/p/src/"));
    // The new one takes over and has that. Nobody tells the recorder, which asks before its next line.
    f.parts = true;
    put();
    round(&mut s, &mut f).unwrap();
    assert!(s.parts && s.asked);
    // Once it is emptied again, only the parts come.
    f.kept.clear();
    put();
    round(&mut s, &mut f).unwrap();
    let kept = &f.kept[NAME];
    assert!(
        !kept.contains("/p/src/") && kept.contains("may_send"),
        "{kept}"
    );
}

#[test]
fn nothing_goes_while_it_is_not_known_whether_the_server_takes_parts_now() {
    let d = tempfile::tempdir().unwrap();
    let (mut w, _) = recorded(&d.path().join(NAME), &work(), false);
    let (mut s, mut f) = (all(d.path().into()), Fake::default());
    round(&mut s, &mut f).unwrap();
    let was = f.kept.clone();
    w.put(row(1_798_700_999_000_000_000)).unwrap();
    w.flush().unwrap();
    for code in [429, 502, 503] {
        let said = s.round("2026-12-25", &mut |p, b| {
            assert!(b.is_none(), "{p}");
            if p.ends_with("&parts=true") {
                return Ok((code, String::new()));
            }
            f.ask(p, b)
        });
        assert!(said.is_err());
    }
    assert_eq!(f.kept, was);
    // The one from before answers again, and gets what is left.
    assert_eq!(round(&mut s, &mut f).unwrap(), 1);
}

#[test]
fn a_server_replaced_before_it_hears_of_an_interruption_hears_of_it_in_that_round() {
    let d = tempfile::tempdir().unwrap();
    recorded(&d.path().join(NAME), &work(), false);
    let (mut s, mut f) = (all(d.path().into()), Fake::default());
    round(&mut s, &mut f).unwrap();
    f.parts = true;
    // The recorder is being stopped, so this round is the last.
    s.cut.insert(NAME.into());
    round(&mut s, &mut f).unwrap();
    assert!(s.cut.is_empty() && f.cut == [NAME]);
}

#[test]
fn what_was_changed_is_told_to_a_server_that_takes_parts() {
    for how in ["changed", "cut", "gone", "changed before a restart"] {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join(NAME);
        let (_w, text) = recorded(&path, &work(), false);
        let (mut s, mut f) = (Sender::new(d.path().into()), takes_parts());
        round(&mut s, &mut f).unwrap();
        let was = f.kept[NAME].clone();
        let lines: Vec<&str> = text.lines().collect();
        match how {
            "gone" => std::fs::remove_file(&path).unwrap(),
            "cut" => std::fs::write(&path, lines[..30].join("\n") + "\n").unwrap(),
            // With every hash right, and nothing in it that the server is still to get.
            "changed before a restart" => {
                let mut rows = work();
                rows.remove(7);
                std::fs::remove_file(&path).unwrap();
                recorded(&path, &rows, false);
            }
            _ => {
                std::fs::write(&path, text.replace("/p/src/7.rs", "/p/src/8.rs") + "{}\n").unwrap()
            }
        }
        if how.ends_with("restart") {
            s = Sender::new(d.path().into());
        }
        assert!(s.news("2026-12-25"), "{how}");
        round(&mut s, &mut f).unwrap();
        assert!(s.far[NAME].over, "{how}");
        assert_eq!(f.kept[NAME], was);
        assert!(!s.news("2026-12-25"), "{how}");
    }
    // Nobody has anything of one that the power cut while it was written: no alarm, and the others go on.
    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join(NAME), "\0\0\n").unwrap();
    let other = "2026-12-25T100001-x-1.jsonl";
    recorded(&d.path().join(other), &work(), true);
    let (mut s, mut f) = (Sender::new(d.path().into()), takes_parts());
    round(&mut s, &mut f).unwrap();
    assert_eq!(f.kept.keys().collect::<Vec<_>>(), [other]);
}
