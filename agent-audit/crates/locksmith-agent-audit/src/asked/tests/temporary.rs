//! Temporary files with secrets, and the counts that are kept ready.

use super::*;

#[test]
fn a_secret_in_a_temporary_file_is_followed_through_its_names() {
    let f = Fake::new();
    let at = |t: u64, mut row: Value| {
        row["t"] = json!(T + t);
        row
    };
    let left = |t: u64, path: &str, secrets: Value| {
        at(
            t,
            json!({ "do": "left_secrets", "path": path, "program": "cp", "secrets": secrets }),
        )
    };
    let moved = |t: u64, from: &str, path: &str| {
        at(t, json!({ "do": "rename", "from": from, "path": path }))
    };
    let read = |t: u64, path: &str| {
        at(
            t,
            json!({ "do": "secret_read", "path": path, "program": "curl", "temporary": true }),
        )
    };
    let mut an_apps = left(11, "/tmp/app", json!([{}]));
    an_apps["linked"] = json!(true);
    f.write(
        A,
        &[
            begun("Codex", "/p"),
            left(
                1,
                "/tmp/x",
                json!([{ "name": "KEY", "kind": "stripe-live-key", "from": "/p/.env" }]),
            ),
            at(5, json!({ "do": "delete", "path": "/tmp/x" })),
            left(7, "/tmp/a", json!([{ "from": "/p/key" }])),
            moved(8, "/tmp/a", "/tmp/b"),
            moved(9, "/tmp/b", "/p/key"),
            // From a recorder that told no names yet. The second was not of the agent.
            at(9, json!({ "do": "create", "path": "/tmp/new" })),
            moved(9, "/tmp/new", "/tmp/old"),
            read(10, "/tmp/theirs"),
            read(10, "/tmp/old"),
            read(10, "/tmp/old"),
            // Now it is known which.
            left(12, "/tmp/old", json!([{ "name": "N" }])),
            an_apps,
        ],
    );
    let all = f.ask("temporary", json!({}));
    let say = |s: &Value| {
        json!([
            s["names"],
            s["name"],
            s["from"],
            s["at"],
            s["over"],
            s["moved_to"]
        ])
    };
    assert_eq!(
        all.iter().map(say).collect::<Vec<_>>(),
        [
            json!([["/tmp/x"], "KEY", "/p/.env", T + 1, T + 5, null]),
            json!([["/tmp/a", "/tmp/b"], "", "/p/key", T + 7, T + 9, "/p/key"]),
            json!([["/tmp/old"], "N", "", T + 12, null, null]),
        ]
    );
    assert_eq!(
        (&all[0]["kind"], &all[0]["recording"]),
        (&json!("stripe-live-key"), &json!(A))
    );
}

#[test]
fn a_temporary_file_that_is_gone_still_has_its_story() {
    let f = Fake::new();
    let x = "/tmp/x";
    let at = |t: u64, did: &str, mut row: Value| {
        row["t"] = json!(T + t * 1_000_000_000);
        row["do"] = json!(did);
        row
    };
    let of = |t: u64, did: &str, path: &str| at(t, did, json!({ "path": path }));
    let secret = json!({ "path": x, "program": "zsh", "secrets": [{ "name": "KEY" }] });
    f.write(
        A,
        &[
            begun("Codex", "/p"),
            // Another file of that name, before.
            of(1, "create", x),
            of(2, "delete", x),
            of(2, "program", "/bin/zsh"),
            at(
                2,
                "args",
                json!({ "args": ["zsh", "-c", "cat .env > /tmp/x"] }),
            ),
            of(3, "create", x),
            of(3, "open_write", x),
            at(4, "saved", json!({ "path": x, "size": 40 })),
            at(4, "left_secrets", secret),
            at(
                4,
                "content",
                json!({ "of": "saved", "name": x, "bytes": 41, "text": "KEY= \"[REDACTED]\"" }),
            ),
        ],
    );
    let file = f.ask("temporary", json!({}))[0]["file"].clone();
    let story = || f.ask("story", json!({ "file": file })).remove(0);
    assert_eq!(story()["events"].as_array().unwrap().len(), 1);
    // It goes on in the next look, with another program.
    f.write(
        A,
        &[
            at(5, "start", json!({ "child": 1 })),
            of(5, "read", x),
            of(5, "read", x),
            of(5, "read", "/p/other"),
            at(6, "rename", json!({ "from": x, "path": "/tmp/y" })),
            of(7, "delete", "/tmp/y"),
            of(8, "create", x),
            of(8, "create", "/tmp/y"),
            at(9, "summary", json!({})),
        ],
    );
    let shell = "zsh -c cat .env > /tmp/x";
    let event = |t: u64, did: &str, other: Option<&str>| json!({ "at": (T + t * 1_000_000_000) / 1_000_000, "did": did, "other": other, "program": "zsh", "command": shell });
    let events = [
        event(3, "created", None),
        event(5, "read", None),
        event(6, "renamed", Some("/tmp/y")),
        event(7, "deleted", None),
    ];
    assert_eq!(
        story(),
        json!({ "size": 41, "text": "KEY= \"[REDACTED]\"", "events": events })
    );
    let kim = f.says("kim", "story", &json!({ "file": file }));
    assert_eq!(kim, Some(vec![]));
    assert!(f.says("dana", "story", &json!({ "path": x })).is_none());
    // Nothing is kept of files without a secret, nor of processes that are over.
    let db = reader(f.path()).unwrap();
    let count = |sql: &str| db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
    assert_eq!(count("SELECT count(*) FROM step WHERE file IS NULL"), 0);
    assert_eq!(count("SELECT count(*) FROM process"), 0);
}

#[test]
fn a_temporary_file_that_another_replaces_or_that_leaves_ends_there() {
    let f = Fake::new();
    let mut t = 0;
    let mut row = |did: &str, mut row: Value| {
        t += 1_000_000;
        row["t"] = json!(T + t);
        row["do"] = json!(did);
        row
    };
    let secret = |path: &str| json!({ "path": path, "secrets": [{ "name": "KEY" }] });
    let mut rows = vec![
        begun("Codex", "/p"),
        row("left_secrets", secret("/tmp/a")),
        row("rename", json!({ "from": "/p/b", "path": "/tmp/a" })),
        row("left_secrets", secret("/tmp/a")),
        row("rename", json!({ "from": "/tmp/a", "path": "/p/kept" })),
        row("left_secrets", secret("/tmp/log")),
    ];
    for i in 0..300 {
        let did = if i % 2 == 0 { "read" } else { "open_write" };
        rows.push(row(did, json!({ "path": "/tmp/log" })));
    }
    rows.push(row("delete", json!({ "path": "/tmp/log" })));
    f.write(A, &rows);
    let did: Vec<Vec<String>> = f
        .ask("temporary", json!({}))
        .iter()
        .map(|s| {
            let story = f.ask("story", json!({ "file": s["file"] })).remove(0);
            let events = story["events"].as_array().unwrap().iter();
            events
                .map(|e| format!("{} {}", e["did"], e["other"]).replace('"', ""))
                .collect()
        })
        .collect();
    assert_eq!(did[0], ["deleted null"]);
    assert_eq!(did[1], ["renamed /tmp/a", "renamed /p/kept"]);
    assert_eq!((did[2].len(), did[2][200].as_str()), (201, "deleted null"));
}

/// Each row's number of commands, files, files read and sites.
pub(super) fn counted(rows: &[Value]) -> Vec<String> {
    let of = |r: &Value| {
        let n = ["commands", "files", "files_read", "sites"].map(|k| r[k].to_string());
        format!("{} {}", r["id"].as_str().unwrap(), n.join(" "))
    };
    rows.iter().map(of).collect()
}

pub(super) fn began(user: &str) -> Value {
    json!({ "do": "recording", "agent": "Claude Code", "platform": "macos", "version": "0", "folder": "/p", "user": user })
}

#[test]
fn the_counts_are_ready_and_the_same_as_when_all_is_counted_anew() {
    let f = Fake::new();
    let session = |id: &str| json!({ "do": "session", "session": id });
    let wrote = |name: &str| json!({ "do": "create", "path": format!("/p/{name}") });
    let call = |id: &str, source: &str| json!({ "do": "call", "id": id, "tool": "Bash", "source": source });
    let site = |host: &str| json!({ "do": "connect", "to": "1.2.3.4:443", "host": host });
    // What came before the conversation was named is of it, also when an earlier recording has that conversation.
    f.write(
        A,
        &[
            began("dana"),
            session("one"),
            wrote("a"),
            wrote("b"),
            wrote("a"),
            site("x.example"),
            call("1", "log"),
        ],
    );
    f.list(json!({}));
    f.write(
        B,
        &[began("dana"), wrote("b"), wrote("c"), call("1", "log")],
    );
    assert_eq!(
        counted(&f.list(json!({}))),
        [format!("{B} 1 2 0 0"), format!("{A} 1 2 0 1")]
    );
    f.write(
        B,
        &[
            session("one"),
            site("x.example"),
            site("y.example"),
            call("1", ""),
            call("2", ""),
        ],
    );
    // Somebody else's agent says the same name.
    f.write(
        "2026-12-27T100009-codex-9",
        &[began("noa"), session("one"), wrote("z")],
    );
    let all = f.list(json!({}));
    assert_eq!(
        counted(&all),
        [format!("{B} 2 3 0 2"), format!("{A} 2 3 0 2")]
    );
    assert_eq!(all[0]["site_names"], json!(["x.example", "y.example"]));
    // Another conversation in the same recording, and back.
    f.write(
        B,
        &[
            session("two"),
            wrote("a"),
            session("one"),
            wrote("d"),
            wrote("a"),
        ],
    );
    // A part has another number in an index that is made anew.
    let list = || {
        let mut all = f.list(json!({}));
        all.iter_mut().for_each(|r| r["part"] = Value::Null);
        all
    };
    let before = list();
    assert_eq!(
        counted(&before),
        [
            format!("{B} 2 4 0 2"),
            format!("{B} null 1 0 0"),
            format!("{A} 2 4 0 2")
        ]
    );
    let again = || {
        let db = Connection::open(f.path().join("index.sqlite")).unwrap();
        db.pragma_update(None, "user_version", 3).unwrap();
        // An index of the version before is made anew.
        f.index.replace(Index::open(f.path()).unwrap());
    };
    again();
    assert_eq!(list(), before);
    // What only a deleted recording had is no longer counted.
    std::fs::remove_file(f.path().join(format!("{A}{END}"))).unwrap();
    let left = list();
    assert_eq!(
        counted(&left),
        [format!("{B} 2 4 0 2"), format!("{B} null 1 0 0")]
    );
    again();
    assert_eq!(list(), left);
}

#[test]
fn who_asks_again_hears_only_what_changed() {
    let f = Fake::new();
    let over = json!({ "do": "summary", "events": 1, "first": "", "last": "" });
    let session = |id: &str| json!({ "do": "session", "session": id });
    f.write(A, &[began("dana"), session("one"), over.clone()]);
    f.write(B, &[began("dana"), session("two"), over.clone()]);
    f.write(
        "2026-12-27T100009-codex-9",
        &[began("noa"), session("one"), over],
    );
    let ask = |after: &Value| {
        let mut said = f.ask("changes", json!({ "after": after }));
        let head = said.remove(0);
        (head, said)
    };
    let (head, rows) = ask(&Value::Null);
    assert_eq!(head["all"], true);
    assert_eq!(rows, f.list(json!({})));
    let (same, none) = ask(&head["token"]);
    assert_eq!((&same["all"], none.len()), (&json!(false), 0));
    assert_eq!(same["token"], head["token"]);
    // A name that another recording tells is of the first one too.
    let c = "2026-12-27T100005-claude-code-5";
    f.write(
        c,
        &[
            began("dana"),
            json!({ "do": "title", "session": "one", "title": "New" }),
        ],
    );
    let (next, rows) = ask(&head["token"]);
    assert_eq!(ids(&rows), [c, A]);
    assert_eq!(rows[1]["title"], "New");
    // One that is not over is always told: nobody writes down that an agent was killed.
    assert_eq!(ids(&ask(&next["token"]).1), [c]);
    std::fs::remove_file(f.path().join(format!("{A}{END}"))).unwrap();
    let (gone, rows) = ask(&next["token"]);
    assert_eq!(ids(&rows), [c]);
    assert_eq!(
        gone["names"],
        json!([format!("{c}{END}"), format!("{B}{END}")])
    );
    // The answer of another index says nothing of this one.
    assert_eq!(ask(&json!("other-1")).0["all"], true);
}

#[test]
fn who_asks_again_does_not_have_every_recording_looked_at() {
    let f = Fake::new();
    let db = reader(f.path()).unwrap();
    let sql = format!("EXPLAIN QUERY PLAN {PARTS} AND {CHANGED}");
    let steps = list(&db, &sql, params!["dana", 1], |r| r.get::<_, String>(3)).unwrap();
    let has = |what: &str| steps.iter().any(|s| s.contains(what));
    assert!(has("part_changed (changed>?)"), "{steps:#?}");
    assert!(!has("SCAN p"), "{steps:#?}");
    assert!(
        !steps.iter().any(|s| s == "SCAN r" || s == "SCAN k"),
        "{steps:#?}"
    );
}
