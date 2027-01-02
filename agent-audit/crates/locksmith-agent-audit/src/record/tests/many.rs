//! Old recordings that go, and programs with very many files.

use super::*;

#[test]
fn old_and_too_many_recordings_go_and_open_ones_stay() {
    let d = folder();
    let day = std::time::Duration::from_secs(86_400);
    for (name, age, size) in [
        ("2020-01-0a", 40, 9),
        ("2020-01-0b", 3, 1 << 20),
        ("2020-01-0c", 2, 9),
        ("notes", 50, 9),
    ] {
        let p = d
            .path()
            .join(name)
            .with_extension(if name == "notes" { "txt" } else { "jsonl" });
        std::fs::write(&p, vec![b'x'; size]).unwrap();
        let f = std::fs::File::options().write(true).open(&p).unwrap();
        f.set_modified(std::time::SystemTime::now() - day * age)
            .unwrap();
    }
    let keep = Keep {
        megabytes: 1,
        ..Keep::default()
    };
    let mut s = Sink::new(d.path().into(), keep);
    s.begin(5, "x", 1);
    s.flush().unwrap();
    let mut left: Vec<_> = std::fs::read_dir(d.path())
        .unwrap()
        .map(|f| f.unwrap().file_name().into_string().unwrap())
        .collect();
    left.sort();
    assert_eq!(
        left,
        [
            "1970-01-01T000000-x-5.jsonl",
            "2020-01-0c.jsonl",
            "notes.txt"
        ]
    );
}

#[test]
fn an_agent_that_wrote_a_lot_makes_room_before_older_recordings_of_others_go() {
    let d = folder();
    for (name, age, kib) in [
        ("2020-01-01T000000-x-1", 9, 200),
        ("2020-01-02T000000-y-2", 8, 200),
        ("2020-01-03T000000-big-3", 3, 300),
        ("2020-01-04T000000-big-3", 2, 300),
        ("2020-01-05T000000-big-3", 1, 200),
    ] {
        let p = d.path().join(name).with_extension("jsonl");
        std::fs::write(&p, vec![b'x'; kib << 10]).unwrap();
        let f = std::fs::File::options().write(true).open(&p).unwrap();
        let age = std::time::Duration::from_secs(age * 86_400);
        f.set_modified(std::time::SystemTime::now() - age).unwrap();
    }
    let left = |megabytes| {
        let keep = Keep {
            megabytes,
            ..Keep::default()
        };
        Sink::new(d.path().into(), keep).tidy(now()).unwrap();
        let mut left: Vec<_> = std::fs::read_dir(d.path())
            .unwrap()
            .map(|f| f.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        left
    };
    let all = left(2);
    assert_eq!(all.len(), 5);
    assert_eq!(left(1), [&all[..2], &all[3..]].concat());
    assert_eq!(left(0).len(), 0);
}

#[test]
fn room_is_made_once_it_is_known_what_the_server_has() {
    let d = folder();
    let conf = "# https://a.test 2020-01-01\n";
    std::fs::write(d.path().join("server.conf"), conf).unwrap();
    // The oldest is still to be sent, the server has the newest, and the one between them stays here.
    let at = |n: &str| d.path().join(n);
    let (waits, stays, has) = (
        at("2020-01-02T000000-x-1.jsonl"),
        at("2020-01-03T000000-x-1.jsonl"),
        at("2020-01-04T000000-x-1.jsonl"),
    );
    for (p, days) in [(&waits, 3), (&stays, 2), (&has, 1)] {
        std::fs::write(p, vec![b'x'; 700 << 10]).unwrap();
        let f = std::fs::File::options().write(true).open(p).unwrap();
        let age = std::time::Duration::from_secs(days * 86_400);
        f.set_modified(std::time::SystemTime::now() - age).unwrap();
    }
    let keep = Keep {
        megabytes: 1,
        ..Keep::default()
    };
    let mut s = Sink::new(d.path().into(), keep);
    let t = now();
    s.tidy(t).unwrap();
    assert!(
        waits.exists() && stays.exists() && has.exists(),
        "nobody asked the server yet"
    );
    send::knows_of(&has, 700 << 10, send::Copy::There);
    send::knows_of(&stays, 700 << 10, send::Copy::None);
    s.tidy(t + 61_000_000_000).unwrap();
    assert!(waits.exists() && !stays.exists() && !has.exists());
    // With room for two, only the one that can be read at the server goes.
    std::fs::write(&stays, vec![b'x'; 200 << 10]).unwrap();
    std::fs::write(&has, vec![b'x'; 200 << 10]).unwrap();
    send::knows_of(&has, 200 << 10, send::Copy::There);
    send::knows_of(&stays, 200 << 10, send::Copy::None);
    s.tidied = 0;
    s.tidy(now()).unwrap();
    assert!(waits.exists() && stays.exists() && !has.exists());
}

#[test]
fn room_is_made_also_when_the_server_never_answers() {
    let d = folder();
    let conf = "# https://a.test 2020-01-02\n";
    std::fs::write(d.path().join("server.conf"), conf).unwrap();
    // The first is older and waits for the server. The second is from before this computer was connected.
    let (waits, before) = ("2020-01-02T000000-x-1.jsonl", "2020-01-01T000000-x-1.jsonl");
    for (name, days) in [(waits, 3), (before, 2)] {
        let p = d.path().join(name);
        std::fs::write(&p, vec![b'x'; 700 << 10]).unwrap();
        let f = std::fs::File::options().write(true).open(&p).unwrap();
        let age = std::time::Duration::from_secs(days * 86_400);
        f.set_modified(std::time::SystemTime::now() - age).unwrap();
    }
    let keep = Keep {
        megabytes: 1,
        ..Keep::default()
    };
    let mut s = Sink::new(d.path().into(), keep);
    s.started -= 601_000_000_000;
    s.tidy(now()).unwrap();
    assert!(d.path().join(waits).exists() && !d.path().join(before).exists());
    let noted = || std::fs::read_to_string(d.path().join("server.deleted")).unwrap();
    assert!(noted().contains(before) && !noted().contains(waits));
    // It does not wait for ever.
    s.tidied = 0;
    s.tidy(now() + 40 * 86_400_000_000_000).unwrap();
    assert!(!d.path().join(waits).exists() && noted().contains(waits));
}

#[test]
fn a_recorder_that_is_started_gets_the_same_choice() {
    assert!(!Keep::default().options().contains(&"--names-only".into()));
    let k = Keep {
        contents: false,
        days: 7,
        megabytes: 9,
    };
    assert_eq!(k.options().join(" "), "--days 7 --megabytes 9 --names-only");
}

#[test]
fn a_name_without_contents_and_a_lookup_and_a_hello() {
    let d = folder();
    let keep = Keep {
        contents: false,
        ..Keep::default()
    };
    let mut s = Sink::new(d.path().into(), keep);
    s.begin(5, "x", 1);
    let piece = |conn, to: &str, data: &[u8]| Piece {
        t: 2,
        root: 5,
        pid: 5,
        conn,
        first: true,
        to: to.into(),
        data: data.into(),
        ..Piece::default()
    };
    s.piece(piece(
        1,
        "192.0.2.9:53",
        b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x01a\x04test\0\0\x01\0\x01",
    ));
    let mut hello = vec![0x16, 3, 1, 0, 0, 1, 0, 0, 0, 3, 3];
    hello.extend([7; 32]);
    hello.extend([0, 0, 2, 0x13, 1, 1, 0, 0, 15]);
    hello.extend(b"\0\0\0\x0b\0\x09\0\0\x06b.test");
    s.piece(piece(2, "192.0.2.1:443", &hello));
    s.row(5, did(4, 5, Act::End { code: 0, signal: 0 }));
    s.end(5, 0);
    let rows = load(&s.done[0].0).unwrap().rows;
    assert!(rows.iter().any(|r| r.act
        == Act::Lookup {
            name: "a.test".into()
        }));
    let tls = Act::Connect {
        to: "192.0.2.1:443".into(),
        proto: "tls".into(),
        host: "b.test".into(),
    };
    assert!(rows.iter().any(|r| r.act == tls), "{rows:?}");
}

#[cfg(unix)]
#[test]
fn a_recording_says_which_folder_the_agent_was_started_in() {
    let d = folder();
    let project = d.path().canonicalize().unwrap();
    let mut c = std::process::Command::new("sleep");
    let mut agent = c.arg("60").current_dir(&project).spawn().unwrap();
    assert_eq!(folder_of(agent.id()), project.to_string_lossy());
    let user = |pid| user_of(safe::Account::of(pid).as_ref());
    assert_eq!(user(agent.id()), user(std::process::id()));
    assert!(!user(agent.id()).is_empty() && user(u32::MAX).is_empty());
    agent.kill().unwrap();
    agent.wait().unwrap();
    // One that is gone, and one in no folder of its own.
    assert_eq!(folder_of(agent.id()), "");
    let mut agent = c.current_dir("/").spawn().unwrap();
    assert_eq!(folder_of(agent.id()), "");
    agent.kill().unwrap();
    agent.wait().unwrap();
}

/// What was counted: the process, the folder, and how many files were written, deleted, otherwise changed and read.
fn counted(rows: &[Row]) -> Vec<(u32, &str, [u64; 4])> {
    let of = |r: &'_ Row| match r.act {
        Act::ManyFiles {
            files,
            deleted,
            other,
            read,
            ..
        } => Some([files, deleted, other, read]),
        _ => None,
    };
    rows.iter()
        .filter_map(|r| Some((r.pid, r.act.path()?, of(r)?)))
        .collect()
}

#[test]
fn a_program_with_very_many_files_has_the_first_by_name_and_the_rest_as_numbers() {
    let d = folder();
    let mut s = Sink::new(d.path().into(), Keep::default());
    let t = 1_798_185_600_000_000_000;
    s.begin(5, "Claude Code", t);
    s.open.get_mut(&5).unwrap().folder = "/p".into();
    let mut at = t;
    let mut row = |s: &mut Sink, pid, act| {
        at += 1;
        s.row(5, did(at, pid, act));
    };
    for i in 0..1_000 {
        let (from, path) = (format!("/p/out/x/{i}.tmp"), format!("/p/out/x/{i}"));
        row(&mut s, 6, Act::Create { path: from.clone() });
        row(&mut s, 6, Act::Rename { from, path });
        row(
            &mut s,
            6,
            Act::Read {
                path: format!("/home/dana/a/b/c/{i}"),
            },
        );
        row(
            &mut s,
            6,
            Act::Read {
                path: format!("/usr/lib/{i}"),
            },
        );
    }
    row(
        &mut s,
        6,
        Act::Delete {
            path: "/p/out/x/999".into(),
        },
    );
    row(
        &mut s,
        6,
        Act::Delete {
            path: "/p/out/x/1".into(),
        },
    );
    row(
        &mut s,
        6,
        Act::Create {
            path: "/h/Library/pnpm/store/1".into(),
        },
    );
    // A name that tells of a secret, and another program.
    row(
        &mut s,
        6,
        Act::Read {
            path: "/p/node_modules/x/server.key".into(),
        },
    );
    row(
        &mut s,
        7,
        Act::OpenWrite {
            path: "/p/node_modules/x/index.js".into(),
        },
    );
    row(&mut s, 6, Act::End { code: 0, signal: 0 });
    // A minute later it has names again.
    at += 2 * TOLD_TOGETHER;
    s.row(
        5,
        did(
            at,
            7,
            Act::OpenWrite {
                path: "/p/z".into(),
            },
        ),
    );
    s.end(5, 0);
    s.flush().unwrap();
    let rows = load(&s.done[0].0).unwrap().rows;
    assert_eq!(
        counted(&rows)
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>(),
        [
            (6, "/home/dana/a/b", [0, 0, 0, 900]),
            (6, "/p/out", [950, 1, 950, 0]),
            (6, "/usr", [0, 0, 0, 1_000]),
        ]
        .into()
    );
    // And every one of those has its name in the lists.
    let lists: String = rows
        .iter()
        .filter_map(|r| match &r.act {
            Act::ManyFiles { names, .. } => Some(listed::text(names).unwrap() + "\n"),
            _ => None,
        })
        .collect();
    let lists: HashSet<&str> = lists.lines().collect();
    for i in 100..1_000 {
        for name in [
            format!("w/p/out/x/{i}.tmp"),
            format!("f/p/out/x/{i}.tmp"),
            format!("c/p/out/x/{i}"),
            format!("r/home/dana/a/b/c/{i}"),
            format!("r/usr/lib/{i}"),
        ] {
            assert!(lists.contains(name.as_str()), "{name}");
        }
    }
    let named = |path: &str| rows.iter().filter(|r| r.act.path() == Some(path)).count();
    assert_eq!((named("/p/out/x/1"), named("/p/out/x/999")), (2, 0));
    assert_eq!(named("/h/Library/pnpm/store/1"), 1);
    for path in [
        "/p/node_modules/x/server.key",
        "/p/node_modules/x/index.js",
        "/p/z",
    ] {
        assert_eq!(named(path), 1, "{path}");
    }
    // Before the end of the program that did it.
    let end = rows.iter().position(|r| matches!(r.act, Act::End { .. }));
    assert!(matches!(rows[end.unwrap() - 1].act, Act::ManyFiles { .. }));
}

/// An agent unpacks what it came with, and right after that writes the file that it was asked for.
#[test]
fn a_file_of_the_project_is_told_by_name_after_very_many_elsewhere() {
    let d = folder();
    let mut s = Sink::new(d.path().into(), Keep::default());
    let mut t = 1_798_185_600_000_000_000;
    s.begin(5, "Codex", t);
    s.open.get_mut(&5).unwrap().folder = "/home/d/p".into();
    let mut write = |s: &mut Sink, path: String| {
        t += 1;
        s.row(5, did(t, 5, Act::OpenWrite { path }));
    };
    for i in 0..2 * NAMED {
        write(&mut s, format!("/home/d/.agent/plugins/{i}.md"));
        write(&mut s, format!("/home/d/p/node_modules/a/{i}.js"));
    }
    write(&mut s, "/home/d/p/src/discount.js".into());
    s.end(5, 0);
    s.flush().unwrap();
    let rows = load(&s.done[0].0).unwrap().rows;
    let named = |of: &str| {
        let is = |r: &&Row| matches!(&r.act, Act::OpenWrite { path } if path.contains(of));
        rows.iter().filter(is).count()
    };
    assert_eq!(named("/src/discount.js"), 1);
    assert_eq!(named("/plugins/") + named("/node_modules/"), NAMED);
}

#[test]
fn a_file_with_a_secret_is_told_by_name_and_with_its_text_among_very_many() {
    // Not in a temporary folder: there each file is looked into anyway.
    let d = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let real = d.path().canonicalize().unwrap();
    let file = |name: String, text: &str| {
        let path = real.join(name);
        std::fs::write(&path, text).unwrap();
        path.to_string_lossy().into_owned()
    };
    let value = "hV7qLw2ZrT9xKd4NbYc8"; // gitleaks:allow (made up)
    let settings = file("settings.py".into(), &format!("API_KEY = \"{value}\"\n"));
    let plain = file("plain.py".into(), "x = 1\n");
    let mut s = Sink::new(real.clone(), Keep::default());
    s.begin(5, "x", 1);
    let read = |path: &str| Act::Read { path: path.into() };
    for i in 0..NAMED {
        s.row(5, did(2, 6, read(&format!("{}/{i}", real.display()))));
    }
    s.row(5, did(3, 6, read(&plain)));
    s.row(5, did(3, 6, read(&settings)));
    // It is taken out of what comes later, and where the file went is told too.
    let args = vec!["deploy".into(), value.into()];
    s.row(5, did(4, 7, Act::Args { args }));
    for i in 0..NAMED {
        let path = format!("{}/{i}", real.display());
        s.row(5, did(4, 6, Act::Delete { path }));
    }
    let delete = Act::Delete {
        path: settings.clone(),
    };
    s.row(5, did(4, 6, delete.clone()));
    // By name for another program, and only then with its text.
    s.row(5, did(5, 8, read(&plain)));
    s.end(5, 0);
    let rows = load(&s.done[0].0).unwrap().rows;
    let all = serde_json::to_string(&rows).unwrap();
    assert!(!all.contains(value), "{all}");
    assert_eq!(counted(&rows).len(), 1, "only the plain one");
    assert!(rows.iter().any(|r| r.act == delete));
    let texts = |path: &str| -> Vec<u32> {
        let of = |r: &&Row| matches!(&r.act, Act::Content { name, .. } if name == path);
        rows.iter().filter(of).map(|r| r.pid).collect()
    };
    assert_eq!((texts(&settings), texts(&plain)), (vec![6], vec![8]));
}

#[test]
fn where_a_temporary_file_with_secrets_went_is_told_by_name_among_very_many() {
    let d = folder();
    let env = d.path().join(".env");
    std::fs::write(&env, "DB_PASSWORD=purple-monkey-dishwasher/9\n").unwrap();
    let env = env.to_string_lossy().into_owned();
    let mut s = Sink::new(d.path().into(), Keep::default());
    s.begin(5, "x", 1);
    let (a, b, moved) = ("/tmp/x.never-there-1", "/tmp/x.never-there-2", "/tmp/y");
    for path in [a, b] {
        let program = Act::Program {
            path: "/bin/cp".into(),
        };
        s.row(5, did(2, 6, program));
        s.row(5, did(2, 6, Act::Read { path: env.clone() }));
        s.row(5, did(2, 6, Act::Create { path: path.into() }));
        s.row(5, did(2, 6, Act::End { code: 0, signal: 0 }));
    }
    let delete = |path: &str| Act::Delete { path: path.into() };
    for i in 0..2 * NAMED {
        s.row(5, did(3, 7, delete(&format!("/tmp/other/{i}"))));
    }
    let rename = Act::Rename {
        from: a.into(),
        path: moved.into(),
    };
    s.row(5, did(4, 7, rename.clone()));
    s.row(5, did(5, 7, delete(moved)));
    s.row(5, did(6, 7, delete(b)));
    s.end(5, 0);
    let rows = load(&s.done[0].0).unwrap().rows;
    for act in [rename, delete(moved), delete(b)] {
        assert_eq!(rows.iter().filter(|r| r.act == act).count(), 1, "{act:?}");
    }
    assert_eq!(counted(&rows)[0].2, [0, NAMED as u64, 0, 0]);
}

#[test]
fn what_is_counted_for_long_is_told_meanwhile() {
    let d = folder();
    let mut s = Sink::new(d.path().into(), Keep::default());
    s.begin(5, "Claude Code", now());
    let read = || Act::Read {
        path: "/usr/lib/a".into(),
    };
    s.row(5, did(now(), 5, read()));
    s.flush().unwrap();
    s.row(5, did(now(), 5, read()));
    let told = |s: &mut Sink| {
        s.flush().unwrap();
        let rows = load(&s.open[&5].path).unwrap().rows;
        counted(&rows).iter().map(|c| c.2[3]).collect::<Vec<_>>()
    };
    assert!(told(&mut s).is_empty());
    for of in s.open.get_mut(&5).unwrap().many.values_mut() {
        of.since -= 2 * TOLD_TOGETHER;
    }
    assert_eq!(told(&mut s), [2]);
    assert_eq!(told(&mut s), [2], "once");
}

#[test]
fn a_file_that_every_program_reads_is_listed_once_and_what_each_changes_every_time() {
    let d = folder();
    let mut s = Sink::new(d.path().into(), Keep::default());
    let t = 1_798_185_600_000_000_000;
    s.begin(5, "Claude Code", t);
    s.open.get_mut(&5).unwrap().folder = "/p".into();
    for pid in 6..9 {
        for i in 0..=keep::NAMED {
            let path = format!("/p/gen/{i:03}");
            s.row(5, did(t + 1, pid, Act::Create { path }));
        }
        let path = "/usr/lib/libc.so".into();
        s.row(5, did(t + 1, pid, Act::Read { path }));
    }
    s.end(5, 0);
    s.flush().unwrap();
    let mut lists = vec![];
    for r in load(&s.done[0].0).unwrap().rows {
        if let Act::ManyFiles { names, .. } = &r.act
            && !names.is_empty()
        {
            lists.push((r.pid, listed::text(names).unwrap()));
        }
    }
    lists.sort();
    let last = |pid| (pid, "w/p/gen/100".to_owned());
    let libc = (6, "r/usr/lib/libc.so".to_owned());
    assert_eq!(lists, [libc, last(6), last(7), last(8)]);
}

#[test]
fn files_are_counted_in_few_folders() {
    let of = |path| counted_in(path, Path::new("/home/d/p"));
    for (path, folder) in [
        ("/home/d/p/src/a/b.rs", "/home/d/p/src"),
        ("/home/d/p/a.rs", "/home/d/p"),
        ("/home/d/p2/a/b/c.rs", "/home/d/p2/a"),
        ("/tmp/a", "/tmp"),
        ("/a", ""),
        ("/home/d/p/x/node_modules/a/b", "/home/d/p/x/node_modules"),
        ("/usr/lib/a", "/usr"),
        (r"C:\Users\d\a\b\c.txt", r"C:\Users\d\a"),
    ] {
        assert_eq!(of(path), folder);
    }
}
