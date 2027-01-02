use super::*;
use agent_audit_core::keep::NAMED;
use agent_audit_core::store::{Check, load};
use serde_json::json;

mod many;
mod secrets;
mod talk;

use secrets::*;

/// By its real name, as the systems tell it: on macOS the usual one leads through a link.
fn folder() -> tempfile::TempDir {
    let usual = std::env::temp_dir();
    let real = if cfg!(unix) {
        usual.canonicalize().unwrap()
    } else {
        usual
    };
    tempfile::tempdir_in(real).unwrap()
}

fn did(t: u64, pid: u32, act: Act) -> Row {
    Row {
        t,
        pid,
        ppid: 1,
        linked: false,
        act,
    }
}

#[cfg(unix)]
#[test]
fn who_follows_hears_the_end_that_waited_for_room() {
    let d = folder();
    let mut heard = crate::local::hears("only-waited");
    let mut s = Sink::new(d.path().into(), Keep::default());
    let path = d.path().join("2026-12-25T100000-x-1.jsonl");
    let mut out = Writer::create(&path).unwrap();
    let last = out.finish(0).unwrap();
    s.ending.push((path, last, out, "only-waited".into()));
    s.flush().unwrap();
    assert_eq!(heard(), crate::local::WRITTEN);
    s.flush().unwrap();
    assert_eq!(heard(), "");
}

#[test]
fn who_writes_next_to_a_database_has_it_open() {
    let d = folder();
    let mut s = Sink::new(d.path().into(), Keep::default());
    let t = now();
    s.begin(5, "OpenCode", t);
    // Windows tells only of writing, and for hours no agent writes to the database itself.
    for next_to in ["/h/.x/opencode.db-wal", "/h/.x/opencode.db-journal"] {
        let path = next_to.into();
        s.row(5, did(t, 5, Act::Create { path }));
    }
    let logs: Vec<_> = s.open[&5].logs.keys().collect();
    assert_eq!(logs, ["/h/.x/opencode.db"]);
}

#[test]
fn only_one_records_every_agent() {
    let d = folder();
    let first = only_one(d.path()).unwrap();
    let e = only_one(d.path()).unwrap_err().to_string();
    assert!(e.contains("already"), "{e}");
    assert_eq!(first.on_since, None);
    drop(first);
    // It was not turned off, twice.
    let since = only_one(d.path()).unwrap().on_since;
    let again = only_one(d.path()).unwrap();
    assert!(since.is_some() && again.on_since == since);
    again.says("").unwrap();
    drop(again);
    assert_eq!(only_one(d.path()).unwrap().on_since, None);
}

#[test]
#[cfg(target_os = "linux")]
fn a_refused_file_says_who_refused_it() {
    let d = folder();
    let guard = d.path().join("guard");
    std::fs::create_dir(&guard).unwrap();
    std::fs::write(guard.join("rules.json"), "{}").unwrap();
    let mut s = Sink::new(d.path().into(), Keep::default());
    let t = now();
    s.begin(5, "Codex", t);
    let refused = |path: &str, by: &str| Act::SecretRead {
        path: path.into(),
        program: String::new(),
        refused: true,
        by: by.into(),
        session: String::new(),
        temporary: false,
    };
    for (pid, path) in [
        (7, "/h/.netrc"),
        (7, "/h/.ssh/id_rsa"),
        (8, "/h/link"),
        (10, "/h/notes"),
    ] {
        s.row(5, did(t, pid, refused(path, "")));
    }
    s.end(5, 0);
    s.flush().unwrap();
    assert!(s.done.is_empty(), "the guard may still tell");
    let told = |pid, path| {
        let row = did(t + 1000, pid, refused(path, "Locksmith"));
        serde_json::to_string(&row).unwrap() + "\n"
    };
    let all = told(7, "/h/.ssh/id_rsa") + &told(8, "/h/.aws/credentials");
    let file = d.path().join(REFUSED);
    std::fs::write(&file, told(9, "/h/another")).unwrap();
    s.flush().unwrap();
    // The guard starts its file anew when it is long.
    std::fs::write(&file, "").unwrap();
    s.flush().unwrap();
    // Half a line is not read yet.
    std::fs::write(&file, &all[..all.len() - 9]).unwrap();
    s.flush().unwrap();
    std::fs::write(&file, &all).unwrap();
    s.close().unwrap();
    let l = load(&s.done[0].0).unwrap();
    let mut got: Vec<_> = l
        .rows
        .iter()
        .filter_map(|r| match &r.act {
            Act::SecretRead { path, by, .. } => Some((r.pid, path.as_str(), by.as_str())),
            _ => None,
        })
        .collect();
    got.sort_unstable();
    // Of the last file nobody said that it is a secret.
    let want = [
        (7, "/h/.netrc", ""),
        (7, "/h/.ssh/id_rsa", "Locksmith"),
        (8, "/h/.aws/credentials", "Locksmith"),
    ];
    assert_eq!(got, want);
}

#[test]
#[cfg(target_os = "linux")]
fn an_agent_with_the_number_of_one_that_just_ended_has_a_recording_of_its_own() {
    let d = folder();
    let guard = d.path().join("guard");
    std::fs::create_dir(&guard).unwrap();
    std::fs::write(guard.join("rules.json"), "{}").unwrap();
    let mut s = Sink::new(d.path().into(), Keep::default());
    let t = now();
    for path in ["/h/.netrc", "/h/.ssh/id_rsa"] {
        s.begin(5, "Codex", t);
        let act = Act::SecretRead {
            path: path.into(),
            program: String::new(),
            refused: true,
            by: String::new(),
            session: String::new(),
            temporary: false,
        };
        s.row(5, did(t, 5, act));
        s.end(5, 0);
    }
    s.close().unwrap();
    assert_eq!(s.done.len(), 2);
    for ((file, _), path) in s.done.iter().zip(["/h/.netrc", "/h/.ssh/id_rsa"]) {
        let rows = load(file).unwrap().rows;
        let is = |r: &Row| matches!(&r.act, Act::SecretRead { path: p, .. } if p == path);
        assert_eq!(rows.iter().filter(|r| is(r)).count(), 1);
    }
}

#[test]
fn a_recording_that_somebody_touched_goes_on_in_a_new_one() {
    type Touch = fn(&Path);
    let how: [Touch; 3] = [
        |p| std::fs::remove_file(p).unwrap(),
        |p| std::fs::write(p, "x\n").unwrap(),
        |p| {
            let same = std::fs::read(p).unwrap();
            std::fs::remove_file(p).unwrap();
            std::fs::write(p, same).unwrap();
        },
    ];
    // Windows does not let a file that is open be replaced.
    for touch in &how[..if cfg!(unix) { 3 } else { 0 }] {
        let d = folder();
        let mut s = Sink::new(d.path().into(), Keep::default());
        let t = now();
        s.begin(5, "Codex", t);
        s.row(5, did(t, 5, Act::Read { path: "/a".into() }));
        s.flush().unwrap();
        assert!(s.done.is_empty());
        touch(&s.open[&5].path);
        s.flush().unwrap();
        assert_eq!(s.done.len(), 1);
        s.row(5, did(t, 5, Act::Delete { path: "/b".into() }));
        s.end(5, 0);
        assert_ne!(s.done[0].0, s.done[1].0);
        let l = load(&s.done[1].0).unwrap();
        assert_eq!((l.check, l.rows.len()), (Check::Whole, 3));
        assert_eq!(l.rows[1].act, Act::Delete { path: "/b".into() });
    }
}

#[test]
fn a_new_recording_says_that_the_agent_is_at_work() {
    let d = folder();
    let mut s = Sink::new(d.path().into(), Keep::default());
    s.begin(5, "Claude Code", now());
    let mut log = Log::new("Claude Code", "s", 0, Source::Log);
    let asked = r#"{"type":"user","message":{"role":"user","content":"x"},"timestamp":"2026-12-28T09:22:21Z"}"#;
    assert_eq!(log.json(&format!("{asked}\n"), now()).len(), 1);
    let kept = Kept {
        pid: 5,
        ppid: 1,
        shape: Shape::Lines,
        log,
        read: 0,
        was: (0, None),
    };
    s.open.get_mut(&5).unwrap().logs.insert("/s".into(), kept);
    std::fs::remove_file(&s.open[&5].path).unwrap();
    s.flush().unwrap();
    s.end(5, 0);
    let rows = load(&s.done[1].0).unwrap().rows;
    let works = |r: &&Row| matches!(r.act, Act::Turn { open: true, .. });
    assert_eq!(rows.iter().filter(works).count(), 1);
}

#[test]
fn a_file_that_was_renamed_right_after_saving_still_has_its_text() {
    let d = folder();
    let path = d.path().join("a.py");
    std::fs::write(&path, "print(1)").unwrap();
    let path = path.to_string_lossy().into_owned();
    let mut s = Sink::new(d.path().into(), Keep::default());
    s.begin(5, "x", 1);
    let from = format!("{path}.tmp");
    let saved = Act::Saved {
        path: from.clone(),
        size: None,
    };
    s.row(5, did(2, 5, saved));
    for t in [3, 4] {
        let (from, path) = (from.clone(), path.clone());
        s.row(5, did(t, 5, Act::Rename { from, path }));
    }
    s.end(5, 0);
    let l = load(&s.done[0].0).unwrap();
    let held: Vec<_> = l
        .rows
        .iter()
        .filter_map(|r| match &r.act {
            Act::Content { name, text, .. } => Some((name.as_str(), text.as_str())),
            _ => None,
        })
        .collect();
    assert_eq!(held, [(path.as_str(), "print(1)")]);
}

#[test]
fn a_text_from_after_a_later_change_is_told_as_such() {
    let d = folder();
    let path = d.path().join("a.js");
    std::fs::write(&path, "after").unwrap();
    let changed = path.metadata().unwrap().modified().unwrap();
    let changed = changed.duration_since(std::time::UNIX_EPOCH).unwrap();
    let changed = u64::try_from(changed.as_nanos()).unwrap();
    let path = path.to_string_lossy().into_owned();
    for (t, after) in [
        (changed - 5_000_000_000, true),
        (changed + 1, true),
        (changed + 20_000_000, false),
    ] {
        let to = folder();
        let mut s = Sink::new(to.path().into(), Keep::default());
        s.begin(5, "x", 1);
        s.row(5, did(t, 5, Act::Read { path: path.clone() }));
        s.end(5, 0);
        let l = load(&s.done[0].0).unwrap();
        let held = l.rows.iter().find_map(|r| match &r.act {
            Act::Content { text, later, .. } => Some((text.clone(), *later)),
            _ => None,
        });
        assert_eq!(held, Some(("after".into(), after)));
    }
}

#[test]
fn an_empty_file_is_not_told_as_what_was_read() {
    let d = folder();
    let path = d.path().join("a.js");
    std::fs::write(&path, "").unwrap();
    let path = path.to_string_lossy().into_owned();
    let to = folder();
    let mut s = Sink::new(to.path().into(), Keep::default());
    s.begin(5, "x", 1);
    let t = crate::hook::now() + 20_000_000;
    s.row(5, did(t, 5, Act::Read { path: path.clone() }));
    s.row(
        5,
        did(
            t,
            5,
            Act::Saved {
                path,
                size: Some(0),
            },
        ),
    );
    s.end(5, 0);
    let l = load(&s.done[0].0).unwrap();
    let held = l.rows.iter().filter_map(|r| match &r.act {
        Act::Content { of, .. } => Some(of.as_str()),
        _ => None,
    });
    assert_eq!(held.collect::<Vec<_>>(), ["saved"]);
}

#[test]
fn a_file_of_the_project_is_no_session_of_the_agent() {
    let of = |path, folder: &str| of_the_project(path, Path::new(folder));
    assert!(of("/home/me/shop/messages.json", "/home/me/shop"));
    // Started in the home folder, or with its sessions in the project.
    assert!(!of("/home/me/.agent/s/1.jsonl", "/home/me"));
    assert!(!of(
        "/home/me/Library/Application Support/a/1.jsonl",
        "/home/me"
    ));
    assert!(!of("/home/me/shop/.agent/1.jsonl", "/home/me/shop"));
    assert!(!of("/home/me/.agent/1.jsonl", "/home/me/shop"));
    assert!(
        !of("/home/me/.agent/1.jsonl", ""),
        "its folder is not known"
    );
}

#[test]
fn a_file_of_a_clone_is_no_session_of_the_agent() {
    let d = folder();
    std::fs::create_dir_all(d.path().join("repo/.git")).unwrap();
    std::fs::create_dir_all(d.path().join("r")).unwrap();
    let mut s = Sink::new(d.path().join("r"), Keep::default());
    s.begin(5, "x", 1);
    for (i, name) in [
        "repo/a/session.json",
        "session.json",
        "repo/.agent/session.json",
    ]
    .iter()
    .enumerate()
    {
        let path = d.path().join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let id = format!(r#"{{"sessionId":"s{i}"}}"#);
        std::fs::write(&path, id).unwrap();
        let path = path.to_string_lossy().into_owned();
        s.row(5, did(2 + i as u64, 6, Act::Create { path }));
    }
    s.end(5, 0);
    let rows = load(&s.done[0].0).unwrap().rows;
    let mut said: Vec<_> = rows
        .iter()
        .filter_map(|r| match &r.act {
            Act::Session { session, .. } => Some(session.as_str()),
            _ => None,
        })
        .collect();
    said.sort_unstable();
    assert_eq!(said, ["s1", "s2"]);
}

#[test]
fn made_up_secrets_of_a_clone_or_of_a_program_itself_are_not_told_as_read() {
    let d = folder();
    let file = |name: &str, text: &str| {
        let p = d.path().join(name);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, text).unwrap();
        p.to_string_lossy().into_owned()
    };
    std::fs::create_dir_all(d.path().join("r")).unwrap();
    std::fs::create_dir_all(d.path().join("repo/.git")).unwrap();
    let value = format!("{}{}", "a8f5f167f44f4964", "e6c998dee827110c");
    let key = format!("id = {}{}\n", "AKIA", "Q3EGRZ7TLMXV2BNA");
    let env = file("home/.env", &format!("API_KEY={value}\n"));
    let code = file("repo/src/a.rs", &key);
    // The same outside of a clone, and the user's own secret in one.
    let loose = file("loose.rs", &key);
    let copied = file("repo/src/b.rs", &format!("x {value}\n"));
    let own = file("t/.env", "OTHER_PASSWORD=green-parrot-cage/7\n");
    let twice = file("t/b/.env", "OTHER_PASSWORD=green-parrot-cage/8\n");
    let taken = file("t/c/.env", &format!("API_KEY={value}\n"));
    let moved = file("t/d/.env", "OTHER_PASSWORD=green-parrot-cage/9\n");
    let new = file("w/settings.new", "OTHER_PASSWORD=blue-parrot-cage/1\n");
    let mut s = Sink::new(d.path().join("r"), Keep::default());
    s.begin(5, "x", 1);
    let mut t = 1;
    let mut see = |pid, act| {
        t += 1;
        s.row(5, did(t, pid, act));
    };
    let read = |p: &str| Act::Read { path: p.into() };
    let create = |p: &str| Act::Create { path: p.into() };
    let saved = |p: &str| Act::Saved {
        path: p.into(),
        size: None,
    };
    see(6, read(&env));
    for p in [&code, &loose, &copied] {
        see(7, create(p));
        see(7, saved(p));
        see(8, read(p));
    }
    for p in [&own, &twice, &taken] {
        see(9, create(p));
        see(9, saved(p));
    }
    // Another program writes to it too.
    see(
        10,
        Act::OpenWrite {
            path: twice.clone(),
        },
    );
    for p in [&own, &twice, &taken] {
        see(9, read(p));
    }
    // A file from elsewhere takes the place of one that it wrote.
    see(9, create(&moved));
    see(9, saved(&moved));
    std::fs::rename(&new, &moved).unwrap();
    let (from, path) = (new.clone(), moved.clone());
    see(10, Act::Rename { from, path });
    see(9, read(&moved));
    // Somebody else reads what was made up, which nobody knows.
    see(11, read(&own));
    // The clone is gone before its files are.
    std::fs::remove_dir(d.path().join("repo/.git")).unwrap();
    see(8, Act::Delete { path: code.clone() });
    s.end(5, 0);
    let rows = load(&s.done[0].0).unwrap().rows;
    let (mut told, mut left) = (vec![], vec![]);
    for r in &rows {
        match &r.act {
            Act::SecretRead { path, .. } => told.push((r.pid, path.as_str())),
            Act::LeftSecrets { path, .. } => left.push(path.as_str()),
            _ => {}
        }
    }
    let is = [
        (6, &env),
        (8, &loose),
        (8, &copied),
        (9, &twice),
        (9, &taken),
        (9, &moved),
        (11, &own),
    ];
    assert_eq!(told, is.map(|(pid, p)| (pid, p.as_str())));
    assert!(!left.contains(&code.as_str()), "{left:?}");
    for p in [&loose, &copied, &own, &taken] {
        assert!(left.contains(&p.as_str()), "{p} in {left:?}");
    }
}

#[test]
fn each_agent_has_its_own_file() {
    let d = folder();
    let mut s = Sink::new(d.path().into(), Keep::default());
    s.begin(5, "Claude Code", 1_798_185_600_000_000_000);
    s.begin(6, "../../etc/x", 1_798_185_600_000_000_000);
    s.row(
        5,
        Row {
            t: 1,
            pid: 5,
            ppid: 0,
            linked: false,
            act: Act::Delete { path: "/x".into() },
        },
    );
    s.row(
        7,
        Row {
            t: 1,
            pid: 7,
            ppid: 0,
            linked: false,
            act: Act::Delete {
                path: "/nobody".into(),
            },
        },
    );
    s.gap(3);
    s.end(5, 0);
    s.end(6, 1);
    s.flush().unwrap();
    assert_eq!(
        s.done[0].0,
        d.path().join("2026-12-25T080000-claude-code-5.jsonl")
    );
    assert_eq!(s.done[1].0.parent(), Some(d.path()));
    let l = load(&s.done[0].0).unwrap();
    assert_eq!((l.check, l.rows.len(), l.lost), (Check::Whole, 4, 3));
}

#[test]
fn a_recording_that_cannot_be_written_is_an_error() {
    let mut s = Sink::new("/nowhere/at/all".into(), Keep::default());
    s.begin(5, "x", 0);
    assert!(s.flush().is_err());
}

#[test]
fn a_long_recording_goes_on_in_a_new_one_that_still_knows_the_secrets() {
    let d = folder();
    let real = std::fs::canonicalize(d.path()).unwrap();
    let env = real.join(".env").to_string_lossy().into_owned();
    // gitleaks:allow (made up)
    std::fs::write(&env, "PASSWORD=correct-horse-battery").unwrap();
    let other = real.join("b/.env").to_string_lossy().into_owned();
    std::fs::create_dir(real.join("b")).unwrap();
    // gitleaks:allow (made up)
    std::fs::write(&other, "PASSWORD=purple-monkey-dishwasher").unwrap();
    let mut s = Sink::new(
        real,
        Keep {
            megabytes: 1,
            ..Keep::default()
        },
    );
    s.begin(5, "x", 1);
    s.row(5, did(2, 5, Act::Read { path: env }));
    // Our own app is still it, and what only it read is known too.
    s.app = Box::new(|_, _| true);
    let from = Origin {
        app: Some("ours".into()),
        ..Origin::default()
    };
    s.began(2, 40, from);
    let path = "/Locksmith.app/locksmith-desktop".into();
    s.row(5, did(2, 40, Act::Program { path }));
    s.row(5, did(2, 40, Act::Read { path: other }));
    // A program that the agent installed, one that it started, and one that is gone.
    for pid in [20, 30] {
        let act = Act::PickedUp {
            path: "/Shop.app/shop".into(),
            written_by: 5,
            program: "/Shop.app/shop".into(),
            followed: true,
        };
        s.row(5, did(3, pid, act));
    }
    s.row(5, did(3, 20, Act::Start { child: 21 }));
    s.row(5, did(3, 30, Act::End { code: 0, signal: 0 }));
    for i in 0..3000 {
        let path = format!("/{i}/{}", "a".repeat(100));
        s.row(5, did(3, 5, Act::Create { path }));
    }
    // The system is behind: what happened since is still to come.
    s.handled = 4;
    s.flush().unwrap();
    assert_eq!(s.done.len(), 1);
    let args = ["x", "correct-horse-battery", "purple-monkey-dishwasher"];
    let args = args.map(Into::into).to_vec();
    s.row(5, did(4, 5, Act::Args { args }));
    s.end(5, 0);
    s.close().unwrap();
    let text = std::fs::read_to_string(&s.done[1].0).unwrap();
    assert!(
        text.contains("[REDACTED]") && !text.contains("horse") && !text.contains("monkey"),
        "{text}"
    );
    let rows = load(&s.done[1].0).unwrap().rows;
    let picked_up = rows
        .iter()
        .filter(|r| r.linked && matches!(r.act, Act::PickedUp { .. }));
    assert_eq!(
        picked_up.map(|r| (r.t, r.pid)).collect::<Vec<_>>(),
        [(4, 20), (4, 21)]
    );
    let ours = |r: &&Row| matches!(r.act, Act::Ours { .. });
    let ours = rows.iter().filter(ours).map(|r| (r.t, r.pid, r.linked));
    assert_eq!(ours.collect::<Vec<_>>(), [(4, 40, false)]);
    // Its own read is not told.
    let first = std::fs::read_to_string(&s.done[0].0).unwrap();
    assert_eq!(first.matches("\"content\"").count(), 1, "the agent's");
    assert_eq!(load(&s.done[0].0).unwrap().check, Check::Whole);
}

#[cfg(unix)]
#[test]
fn only_recordings_that_nobody_writes_are_deleted() {
    let d = folder();
    let at = |n: &str| d.path().join(n);
    // Another recorder, `run` beside the service.
    let theirs = Writer::create(&at("2020-01-01T000000-x-1.jsonl")).unwrap();
    for n in ["2020-01-01T000000-x-2.jsonl", "notes.jsonl"] {
        std::fs::write(at(n), "x").unwrap();
    }
    let mut s = Sink::new(d.path().into(), Keep::default());
    s.tidy(now() + 40 * 86_400_000_000_000).unwrap();
    assert!(at("2020-01-01T000000-x-1.jsonl").exists() && at("notes.jsonl").exists());
    assert!(!at("2020-01-01T000000-x-2.jsonl").exists());
    drop(theirs);
}

#[test]
fn what_our_own_app_reads_is_no_secret_that_the_agent_read() {
    let d = folder();
    let mut s = Sink::new(d.path().into(), Keep::default());
    s.app = Box::new(|_, code| code == "ours");
    let t = now();
    s.begin(5, "x", t);
    let env = |n: &str| format!("/w/{n}/.env");
    // The app, a program that says it is, one that the app starts, and a program with the number of the app.
    for (after, pid, code) in [(10, 7, Some("ours")), (20, 8, Some("fake")), (30, 9, None)] {
        let from = Origin {
            app: code.map(Into::into),
            ..Origin::default()
        };
        s.began(t + after, pid, from);
        let path = "/Applications/Locksmith.app/Contents/MacOS/locksmith-desktop".into();
        s.row(5, did(t + after, pid, Act::Program { path }));
        let path = env(&pid.to_string());
        s.row(5, did(t + after + 1, pid, Act::Read { path }));
    }
    // One that the user opened.
    let from = Origin {
        app: Some("ours".into()),
        ..Origin::default()
    };
    s.began(t + 35, 10, from);
    let opened = Act::PickedUp {
        path: "/Applications/Locksmith.app/Contents/MacOS/locksmith-desktop".into(),
        written_by: 5,
        program: "/Applications/Locksmith.app/Contents/MacOS/locksmith-desktop".into(),
        followed: true,
    };
    s.row(5, did(t + 35, 10, opened));
    s.row(5, did(t + 36, 10, Act::Read { path: env("10") }));
    s.row(5, did(t + 40, 7, Act::Start { child: 11 }));
    s.row(5, did(t + 41, 11, Act::Read { path: env("child") }));
    let path = "/bin/cat".into();
    s.row(5, did(t + 50, 7, Act::Program { path }));
    s.row(5, did(t + 51, 7, Act::Read { path: env("cat") }));
    s.finish(5, 0);
    s.flush().unwrap();
    let rows = load(&s.done[0].0).unwrap().rows;
    let read: Vec<_> = rows
        .iter()
        .filter(|r| matches!(r.act, Act::SecretRead { .. }))
        .filter_map(|r| r.act.path())
        .collect();
    assert_eq!(read, [env("8"), env("9"), env("child"), env("cat")]);
    let ours = rows.iter().filter(|r| matches!(r.act, Act::Ours { .. }));
    assert_eq!(ours.map(|r| r.pid).collect::<Vec<_>>(), [7, 10]);
}

#[test]
fn a_recording_says_which_conversation_the_agent_works_on() {
    let d = folder();
    let real = std::fs::canonicalize(d.path()).unwrap();
    let to = folder();
    let mut s = Sink::new(to.path().into(), Keep::default());
    let t = now() - 1_000_000;
    s.begin(5, "x", t);
    let says = |id: &str| Act::Session {
        agent: "x".into(),
        session: id.into(),
    };
    let prompt = |id: &str| Act::Prompt {
        agent: "x".into(),
        session: id.into(),
        chars: 1,
        text: String::new(),
        automatic: false,
    };
    // Its file, without any call.
    let file = real.join("s.jsonl");
    std::fs::write(&file, "{\"sessionId\":\"a\"}\n").unwrap();
    let path = file.to_string_lossy().into_owned();
    s.row(5, did(t + 1, 5, Act::Create { path }));
    s.sessions(5, false);
    // Its model and its hook say the same, and then the user begins another one.
    let t = now() + 1_000_000_000;
    s.put(5, did(t, 5, says("a")));
    s.put(5, did(t + 1, 9, prompt("a")));
    s.put(5, did(t + 2, 9, prompt("b")));
    s.put(5, did(t + 3, 5, says("b")));
    // This was told late, and is of before.
    s.put(5, did(t + 1, 5, says("a")));
    // A helper program on the same one, and an agent that this one started.
    s.put(5, did(t + 4, 6, says("b")));
    s.put(5, did(t + 5, 7, says("other")));
    s.put(5, did(t + 6, 5, says("a")));
    s.end(5, 0);
    let rows = load(&s.done[0].0).unwrap().rows;
    let got = rows.iter().filter_map(|r| match &r.act {
        Act::Session { session, .. } => Some((r.pid, session.as_str())),
        _ => None,
    });
    assert_eq!(
        got.collect::<Vec<_>>(),
        [(5, "a"), (5, "b"), (7, "other"), (5, "a")]
    );
}
