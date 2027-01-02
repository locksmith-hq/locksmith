use super::*;
use serde_json::json;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

const T: u64 = 1_798_000_000_000_000_000;

/// A recorder that answers as the real one does.
pub struct Fake {
    pub folder: PathBuf,
    /// The bytes it handed out.
    gave: Arc<AtomicU64>,
}

impl Fake {
    pub fn new(name: &str) -> Self {
        let folder = std::env::temp_dir().join(format!("ls-local-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        let listener = UnixListener::bind(folder.join("sock")).unwrap();
        let (at, gave) = (folder.clone(), Arc::new(AtomicU64::new(0)));
        let count = gave.clone();
        std::thread::spawn(move || {
            for c in listener.incoming() {
                let mut c = c.unwrap();
                let mut asked = String::new();
                BufReader::new(c.try_clone().unwrap())
                    .read_line(&mut asked)
                    .unwrap();
                let words: Vec<&str> = asked.split_whitespace().collect();
                let said = match words.as_slice() {
                    ["list"] => {
                        let mut out = "ok\n".to_owned();
                        for f in std::fs::read_dir(&at).unwrap().flatten() {
                            let name = f.file_name().into_string().unwrap();
                            if name.ends_with(END) {
                                let size = f.metadata().unwrap().len();
                                out += &format!("{}\n", json!({ "name": name, "size": size }));
                            }
                        }
                        out.into_bytes()
                    }
                    ["read", name, from, to] => match std::fs::read(at.join(name)) {
                        Ok(b) => {
                            let to = to.parse::<usize>().unwrap().min(b.len());
                            let part = &b[from.parse::<usize>().unwrap().min(to)..to];
                            count.fetch_add(part.len() as u64, Ordering::SeqCst);
                            [format!("ok {}\n", b.len()).as_bytes(), part].concat()
                        }
                        Err(_) => b"no\n".to_vec(),
                    },
                    _ => b"no\n".to_vec(),
                };
                let _ = c.write_all(&said);
            }
        });
        Self { folder, gave }
    }

    pub fn at(&self) -> PathBuf {
        self.folder.join("sock")
    }

    pub fn write(&self, id: &str, rows: &[Value]) {
        let text: String = rows.iter().map(|r| format!("{}\n", line(r))).collect();
        let mut f = std::fs::File::options()
            .create(true)
            .append(true)
            .open(self.folder.join(format!("{id}{END}")))
            .unwrap();
        f.write_all(text.as_bytes()).unwrap();
    }

    fn list(&self, all: &Kept, looking: Value) -> Vec<Value> {
        let looking = serde_json::from_value(looking).unwrap();
        list_at(&self.at(), all, "rcc_1", None, LISTED, &looking).unwrap()
    }
}

impl Drop for Fake {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

/// The recorder writes the time first and then what was done.
fn line(row: &Value) -> String {
    let mut rest = row.as_object().unwrap().clone();
    let (t, did) = (rest.remove("t").unwrap(), rest.remove("do").unwrap());
    let rest = Value::Object(rest).to_string();
    let rest = rest.trim_start_matches('{');
    let comma = if rest == "}" { "" } else { "," };
    format!("{{\"t\":{t},\"pid\":1,\"do\":{did}{comma}{rest}")
}

pub fn begun(agent: &str, folder: &str) -> Value {
    json!({ "t": T, "do": "recording", "agent": agent, "platform": "linux", "version": "0", "folder": folder, "user": "dana" })
}

const A: &str = "2026-12-23T084640-codex-5";
const B: &str = "2026-12-24T084640-claude-code-6";

fn two(name: &str) -> Fake {
    let f = Fake::new(name);
    f.write(
            A,
            &[
                begun("Codex", "/home/dana/invoices/"),
                json!({ "t": T + 1_000_000_000, "do": "secret_read", "path": "/home/dana/invoices/.env", "program": "cat", "refused": true, "by": "Locksmith" }),
                json!({ "t": T + 2_000_000_000, "do": "connect", "to": "192.0.2.1:443", "host": "api.github.com" }),
                json!({ "t": T + 3_000_000_000, "do": "open_write", "path": "/home/dana/invoices/a.ts" }),
                json!({ "t": T + 4_500_000_000, "do": "summary", "rows": 4 }),
            ],
        );
    f.write(
            B,
            &[
                begun("Claude Code", "/home/dana/shop"),
                json!({ "t": T, "do": "content", "of": "sent", "name": "evil.test:443", "bytes": 3, "text": "\"do\":\"summary\"", "holds": ["/p/.env"] }),
                json!({ "t": T, "do": "content", "of": "read", "name": "/p/a", "bytes": 3, "text": "abc" }),
                json!({ "t": T, "do": "secret_read", "path": "/p/.env", "program": "cat" }),
            ],
        );
    f
}

fn ids(list: &[Value]) -> Vec<&str> {
    list.iter().map(|r| r["id"].as_str().unwrap()).collect()
}

#[test]
fn a_recording_reads_as_the_server_would_tell_it() {
    let f = two("told");
    let list = f.list(&Kept::default(), json!({}));
    assert_eq!(ids(&list), [B, A]);
    let a = &list[1];
    assert_eq!(a["agent"], "Codex");
    assert_eq!(a["account"], "dana");
    assert_eq!(a["secret_blocks"], json!(["/home/dana/invoices/.env"]));
    assert_eq!((&a["files"], &a["sites"]), (&json!(1), &json!(1)));
    assert_eq!((&a["lines"], &a["ended"]), (&json!(5), &json!(true)));
    // It was refused the only file it tried to read.
    assert_eq!(
        (&a["files_read"], &list[0]["files_read"]),
        (&json!(0), &json!(1))
    );
    assert_eq!(a["began_at"], "2026-12-23T04:26:40.000Z");
    assert_eq!(a["last_at"], "2026-12-23T04:26:44.500Z");
    assert_eq!(a["changed_at"], Value::Null);
    let b = &list[0];
    assert_eq!(b["secret_sent_to"], json!(["evil.test"]));
    assert_eq!(b["secret_reads"], json!(["/p/.env"]));
    // What a file held is not what the recorder says.
    assert_eq!(b["ended"], false);
}

#[test]
fn the_list_counts_temporary_files_with_secrets_and_the_files_whose_secrets_were_sent() {
    let f = Fake::new("amounts");
    let read = |path: &str| json!({ "t": T, "do": "secret_read", "path": path, "program": "cat", "temporary": true });
    let sent = |to: &str, holds: Value| json!({ "t": T, "do": "content", "of": "sent", "name": to, "bytes": 3, "holds": holds });
    let mut by_an_app = read("/tmp/app");
    by_an_app["linked"] = json!(true);
    f.write(
        A,
        &[
            begun("Codex", "/p"),
            json!({ "t": T, "do": "secret_read", "path": "/p/.env", "program": "cat" }),
            // One that is gone before the recorder tells of it, one that stays, and one of an app.
            json!({ "t": T, "do": "delete", "path": "/tmp/a" }),
            read("/tmp/a"),
            read("/tmp/a"),
            read("/tmp/stays"),
            by_an_app,
            json!({ "t": T, "do": "delete", "path": "/tmp/app" }),
            json!({ "t": T, "do": "delete", "path": "/p/.env" }),
            sent("evil.test:443", json!(["/p/.env", "/p/key.pem"])),
            sent("paste.test:443", json!(["/p/.env"])),
            sent("paste.test:443", json!(["/p/.env"])),
            // This one did not leave the computer.
            sent("127.0.0.1:80", json!(["/p/other"])),
        ],
    );
    let row = &f.list(&Kept::default(), json!({}))[0];
    assert_eq!(
        row["secret_reads"],
        json!(["/p/.env", "/tmp/a", "/tmp/stays"])
    );
    assert_eq!(row["secret_temporary"], json!(["/tmp/a"]));
    assert_eq!(
        row["secret_sent"],
        json!([
            { "from": "/p/.env", "to": ["evil.test", "paste.test"] },
            { "from": "/p/key.pem", "to": ["evil.test"] },
        ])
    );
    assert_eq!(row["secret_sent_to"], json!(["evil.test", "paste.test"]));
}

/// A recorder with an index, which says this to a question that begins so. The rest is as in [`Fake`].
pub fn with_index(f: &Fake, says: &'static [(&str, &str)]) -> PathBuf {
    let (at, plain) = (f.folder.join("index-sock"), f.at());
    let listener = UnixListener::bind(&at).unwrap();
    std::thread::spawn(move || {
        for c in listener.incoming() {
            let mut c = c.unwrap();
            let mut asked = String::new();
            BufReader::new(c.try_clone().unwrap())
                .read_line(&mut asked)
                .unwrap();
            if let Some((_, said)) = says.iter().find(|s| asked.trim() == s.0) {
                c.write_all(said.as_bytes()).unwrap();
            } else {
                let mut other = UnixStream::connect(&plain).unwrap();
                other.write_all(asked.as_bytes()).unwrap();
                std::io::copy(&mut other, &mut c).unwrap();
            }
        }
    });
    at
}

#[test]
fn a_recorder_says_a_word_or_is_from_before_it_could() {
    let f = Fake::new("word");
    let at = with_index(&f, &[("late", "ok 4\n"), ("sends", "no\n")]);
    assert_eq!(word(&at, "late").as_deref(), Some("4"));
    assert_eq!(word(&at, "sends"), None);
    assert_eq!(word(&f.folder.join("nobody"), "late"), None);
}

#[test]
fn what_claude_code_says_of_itself_comes_before_what_the_recorder_heard() {
    let row = |pid: u32, more: Value| {
        let mut r = json!({ "name": format!("2026-12-31T072827-claude-code-{pid}.jsonl"), "agent": SAYS, "open": true });
        r.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        r
    };
    let mut rows = vec![
        row(
            1,
            json!({ "working": null, "last_at": "2025-12-31T23:00:00.000Z" }),
        ),
        row(2, json!({ "working": null })),
        // It gave its last answer, and a command that it started still runs.
        row(3, json!({ "working": true })),
        row(4, json!({ "working": false })),
        // Nothing is known of this one, another agent has that number, and one is over.
        row(5, json!({ "working": null })),
        row(1, json!({ "working": false, "agent": "Codex" })),
        row(1, json!({ "working": false, "open": false })),
        // It asks to be allowed a command, which the recorder takes for one that runs.
        row(6, json!({ "working": true })),
    ];
    let one = |pid, doing| AtWork {
        pid,
        doing,
        since: 1_767_225_600_000,
    };
    let said = [
        one(1, Doing::Works),
        one(2, Doing::Rests),
        one(3, Doing::Rests),
        one(4, Doing::Works),
        one(6, Doing::Asks),
        one(9, Doing::Works),
    ];
    let new = unheard(&rows, &said);
    assert_eq!(new, [one(9, Doing::Works)]);
    let new = new_one(&new[0]);
    assert_eq!(
        (&new["working"], &new["last_at"]),
        (&json!(true), &json!("2026-01-01T00:00:00.000Z"))
    );
    rows[3]["last_at"] = "2026-01-01T00:00:01.000Z".into();
    rows[1]["last_at"] = "2025-12-31T23:00:00.000Z".into();
    say(&mut rows, &said);
    // Only what is newer than what the recorder heard.
    let last = |i: usize| rows[i]["last_at"].as_str().unwrap();
    assert_eq!(last(0), "2026-01-01T00:00:00.000Z");
    assert_eq!(last(1), "2025-12-31T23:00:00.000Z");
    assert_eq!(last(3), "2026-01-01T00:00:01.000Z");
    let working: Vec<_> = rows.iter().map(|r| r["working"].clone()).collect();
    assert_eq!(
        working,
        [
            json!(true),
            json!(false),
            json!(true),
            json!(true),
            Value::Null,
            json!(false),
            json!(false),
            json!(false)
        ]
    );
    // An older recorder tells no names, so nobody knows which are new.
    assert!(unheard(&[json!({ "agent": SAYS })], &said).is_empty());
}

#[test]
fn a_recorder_with_an_index_is_asked_and_no_recording_is_read() {
    let f = two("index");
    let at = with_index(
        &f,
        &[
            (
                r#"recordings {"agent":null,"before":null,"conversation":null,"did":null,"most":9,"project":null,"q":"x\ny","secrets":null,"since":null}"#,
                "ok 0\n{\"id\":\"1\"}\n",
            ),
            ("working null", "ok 2\n{\"agent\":\"Codex\"}\n"),
            ("secrets null", "ok 0\n"),
        ],
    );
    let all = &Kept::default();
    let looking = Looking {
        q: Some("x\ny".into()),
        ..Looking::default()
    };
    let list = list_at(&at, all, "rcc_1", None, 9, &looking).unwrap();
    assert_eq!(list, [json!({ "id": "1", "computer_id": "rcc_1" })]);
    let working = working_at(&at, all).unwrap().unwrap();
    assert_eq!(working, [json!({ "agent": "Codex" })]);
    assert_eq!(recorded_at(&at, all).unwrap(), Some(vec![]));
    assert_eq!(f.gave.load(Ordering::SeqCst), 0);
}

#[test]
fn the_last_time_of_a_secret_is_read_from_the_place_that_the_index_knows() {
    let f = Fake::new("about");
    let read =
        |n: u64| json!({ "t": T + n, "do": "secret_read", "path": "/p/.env", "program": "cat" });
    let noise = json!({ "t": T, "do": "content", "of": "read", "name": "/p/a", "bytes": 3, "text": "x".repeat(400 << 10) });
    let mut rows = vec![begun("Codex", "/p"), noise.clone(), read(1)];
    let place: usize = rows.iter().map(|r| line(r).len() + 1).sum();
    rows.extend([noise.clone(), noise]);
    f.write(A, &rows);
    let said = |place: usize| -> &'static str { format!("ok 0\n{place}\n").leak() };
    let asks = |by: &str| -> &'static str {
        let asks =
            json!({ "id": A, "conversation": "one", "kind": "read", "by": by, "what": "/p/.env" });
        format!("place {asks}").leak()
    };
    let says = vec![(asks("cat"), said(place)), (asks("cp"), "ok 0\n")];
    let at = with_index(&f, says.leak());
    let about = |at: &Path, by: &str| {
        let secret = json!({ "kind": "read", "by": by, "what": "/p/.env" });
        let secret = serde_json::from_value(secret).unwrap();
        about_at(at, A, Some("one"), &secret, 300 << 10).unwrap()
    };
    let page = about(&at, "cat").unwrap();
    // It says how the recording began, and no more than a page is read.
    let of = |v: &Value| v.as_str().unwrap().to_owned();
    assert!(of(&page["start"]["body"]).contains("\"agent\":\"Codex\""));
    assert_eq!(of(&page["body"]), format!("{}\n", line(&read(1))));
    assert_eq!(about(&at, "cp"), None);
    // One from before the index: the window reads back to it.
    assert_eq!(about(&f.at(), "cat"), None);
}

#[test]
fn a_command_counts_once_whoever_told_of_it_and_in_whichever_file() {
    let f = Fake::new("commands");
    let call = |tool: &str, id: &str, source: &str| json!({ "t": T, "do": "call", "agent": "codex", "session": "s", "id": id, "tool": tool, "asks": ["ls"], "source": source });
    let session = json!({ "t": T, "do": "session", "agent": "codex", "session": "s" });
    f.write(
        A,
        &[
            begun("Codex", "/p"),
            session.clone(),
            call("Bash", "1", "hook"),
            call("exec_command", "1", "log"),
            call("exec_command", "2", "log"),
            // Another tool, though its name has the word.
            call("BashOutput", "3", "log"),
        ],
    );
    f.write(
        B,
        &[
            begun("Codex", "/p"),
            session,
            call("exec_command", "2", "log"),
            call("shell", "4", "log"),
            call("shell", "5", "model"),
        ],
    );
    let list = f.list(&Kept::default(), json!({}));
    assert_eq!((list.len(), &list[0]["commands"]), (2, &json!(3)));
    assert_eq!(list[1]["commands"], 3);
    // An agent that does not say which tools it calls is not made to say none.
    let quiet = two("quiet");
    assert_eq!(
        quiet.list(&Kept::default(), json!({}))[0]["commands"],
        Value::Null
    );
}

#[test]
fn an_agent_works_until_it_says_it_is_done_or_its_tools_answered() {
    let f = Fake::new("works");
    let all = Kept::default();
    let now = |rows: &[Value]| {
        f.write(A, rows);
        let list = f.list(&all, json!({}));
        let here = working_at(&f.at(), &all).unwrap().unwrap();
        assert_eq!(here[0]["working"], list[0]["working"]);
        list[0]["working"].clone()
    };
    let turn = |t: u64, open: bool| json!({ "t": T + t, "do": "turn", "agent": "codex", "session": "a", "open": open });
    let tool = |t: u64, what: &str, id: &str| json!({ "t": T + t, "do": what, "agent": "codex", "session": "a", "id": id, "tool": "x" });
    // Only what a tool does is known of it.
    assert_eq!(now(&[begun("Codex", "/p")]), Value::Null);
    assert_eq!(now(&[tool(1, "call", "1"), tool(2, "call", "2")]), true);
    assert_eq!(now(&[tool(3, "answer", "1")]), true);
    assert_eq!(now(&[tool(4, "answer", "2")]), Value::Null);
    // The session file tells of the same call later.
    assert_eq!(now(&[tool(1, "call", "1")]), Value::Null);
    // One that was refused never answers.
    assert_eq!(now(&[tool(5, "call", "3")]), true);
    assert_eq!(
        now(&[json!({ "t": T + 6, "do": "prompt", "chars": 1 })]),
        Value::Null
    );
    // It says so itself.
    assert_eq!(now(&[turn(7, true)]), true);
    assert_eq!(now(&[tool(8, "call", "4"), turn(9, false)]), false);
    assert_eq!(now(&[tool(8, "call", "4")]), false);
    assert_eq!(now(&[turn(10, true)]), true);
}

#[test]
fn an_agent_that_went_on_to_another_conversation_is_done_with_the_first() {
    let f = Fake::new("left");
    let says =
        |t: u64, id: &str| json!({ "t": T + t, "do": "session", "agent": "codex", "session": id });
    f.write(A, &[begun("Codex", "/p"), says(1, "a"), says(2, "b")]);
    let list = f.list(&Kept::default(), json!({}));
    let of = |id: &str| {
        list.iter()
            .find(|r| r["conversation"]["body"] == id)
            .unwrap()
    };
    assert_eq!(
        (&of("a")["ended"], &of("b")["ended"]),
        (&json!(true), &json!(false))
    );
}

#[test]
fn what_a_program_the_agent_installed_reads_is_told_apart_from_what_the_agent_reads() {
    let f = Fake::new("others");
    let linked = |pid: u64, mut row: Value| {
        row["linked"] = json!(true);
        let line = line(&row);
        line.replacen("\"pid\":1", &format!("\"pid\":{pid},\"linked\":true"), 1)
    };
    let read = |path: &str| json!({ "t": T, "do": "secret_read", "path": path, "program": "x" });
    let app = "/Applications/Shop.app/Contents/MacOS/shop-desktop";
    let picked = |path: &str| json!({ "t": T, "do": "picked_up", "path": path, "written_by": 1, "program": path, "followed": true });
    let rows = [
        line(&begun("Codex", "/p")),
        line(&read("/p/.env")),
        linked(7, picked(app)),
        linked(7, read("/p/.env")),
        linked(7, json!({ "t": T, "do": "start", "child": 8 })),
        linked(8, read("/q/.env")),
        linked(9, picked("/p/job.sh")),
        linked(
            9,
            json!({ "t": T, "do": "secret_read", "path": "/etc/shadow", "program": "cat", "refused": true }),
        ),
    ];
    std::fs::write(
        f.folder.join(format!("{A}{END}")),
        rows.map(|r| r + "\n").concat(),
    )
    .unwrap();
    let all = &Kept::default();
    let list = f.list(all, json!({ "secrets": "true" }));
    assert_eq!(list[0]["secret_reads"], json!(["/p/.env"]));
    // What the others read is not what the agent read.
    assert_eq!(list[0]["files_read"], 1);
    assert_eq!(
        list[0]["secret_others"],
        json!([
            { "by": "Shop", "reads": ["/p/.env", "/q/.env"], "tries": [], "blocks": [] },
            { "by": "job.sh", "reads": [], "tries": ["/etc/shadow"], "blocks": [] },
        ])
    );
    let home = recorded_at(&f.at(), all).unwrap().unwrap();
    assert_eq!(home[0]["secrets"].as_array().unwrap().len(), 1);
}

#[test]
fn every_secret_is_listed_however_many_there_are() {
    let f = Fake::new("many");
    let rows: Vec<Value> = (0..600)
            .map(|i| json!({ "t": T, "do": "secret_read", "path": format!("/p{i}/.env"), "program": "x" }))
            .collect();
    f.write(A, &rows);
    let list = f.list(&Kept::default(), json!({}));
    assert_eq!(list[0]["secret_reads"].as_array().unwrap().len(), 600);
}

#[test]
fn each_conversation_is_a_row_and_goes_on_in_another_recording() {
    let f = Fake::new("talks");
    let says =
        |t: u64, id: &str| json!({ "t": T + t, "do": "session", "agent": "codex", "session": id });
    let wrote = |t: u64, path: &str| json!({ "t": T + t, "do": "open_write", "path": path });
    let read = |t: u64, path: &str| json!({ "t": T + t, "do": "secret_read", "path": path, "program": "cat" });
    let day = 86_400_000_000_000;
    f.write(
        A,
        &[
            begun("Codex", "/p"),
            wrote(1, "/p/a"),
            says(2, "one"),
            read(3, "/p/.env"),
            json!({ "t": T + 4, "do": "gap", "lost": 7 }),
            says(1_000_000_000, "two"),
            wrote(1_000_000_001, "/p/b"),
            says(2_000_000_000, "one"),
            wrote(2_000_000_000, "/p/c"),
        ],
    );
    f.write(
        B,
        &[says(day, "one"), wrote(day, "/p/c"), wrote(day, "/p/d")],
    );
    f.write("2026-12-25T084640-cline-7", &[begun("Cline", "/p")]);
    let all = &Kept::default();
    let list = f.list(all, json!({}));
    assert_eq!(list.iter().filter(|r| r["lost"] == 7).count(), 1);
    let row = |r: &Value| {
        json!([
            r["conversation"]["body"],
            r["files"],
            r["secret_reads"],
            r["lines"],
            r["began_at"],
            r["last_at"]
        ])
    };
    // What came before the first id is of the first one. Files are counted over all its recordings.
    assert_eq!(
        list.iter().map(row).collect::<Vec<_>>(),
        [
            json!([
                null,
                0,
                [],
                1,
                "2026-12-23T04:26:40.000Z",
                "2026-12-23T04:26:40.000Z"
            ]),
            json!([
                "one",
                3,
                [],
                3,
                "2026-12-24T04:26:40.000Z",
                "2026-12-24T04:26:40.000Z"
            ]),
            json!([
                "one",
                3,
                ["/p/.env"],
                9,
                "2026-12-23T04:26:40.000Z",
                "2026-12-23T04:26:42.000Z"
            ]),
            json!([
                "two",
                1,
                [],
                9,
                "2026-12-23T04:26:41.000Z",
                "2026-12-23T04:26:41.000Z"
            ]),
        ]
    );
    assert_eq!(list[2]["conversation"]["count"], 2);
    assert_eq!(list[2]["computer_id"], "rcc_1");
    assert_eq!(ids(&f.list(all, json!({ "conversation": "one" }))), [B, A]);
    assert_eq!(f.list(all, json!({ "q": "/p/b" })).len(), 1);
    let home = recorded_at(&f.at(), all).unwrap().unwrap();
    let home: Vec<_> = home.iter().map(|r| r["id"].as_str().unwrap()).collect();
    assert_eq!(home, ["2026-12-25T084640-cline-7", "one", "one", "two"]);
    // It goes on where the last lines were.
    f.write(A, &[wrote(2_000_000_001, "/p/e")]);
    assert_eq!(f.list(all, json!({ "conversation": "one" }))[0]["files"], 4);
}

#[test]
fn a_conversation_has_its_newest_name_wherever_that_was_written_down() {
    let f = Fake::new("titles");
    let says =
        |t: u64, id: &str| json!({ "t": T + t, "do": "session", "agent": "gemini", "session": id });
    let title = |t: u64, id: &str, name: &str| json!({ "t": T + t, "do": "title", "agent": "gemini", "session": id, "title": name });
    let day = 86_400_000_000_000;
    f.write(
        A,
        &[
            begun("Gemini CLI", "/p"),
            says(1, "one"),
            title(2, "one", "Fix the invoice totals"),
            title(3, "two", "Another"),
        ],
    );
    let all = &Kept::default();
    assert_eq!(f.list(all, json!({}))[0]["title"], "Fix the invoice totals");
    // Gemini names one when it is started the next time, so the name is in another recording.
    f.write(
        B,
        &[
            begun("Gemini CLI", "/p"),
            says(day, "three"),
            title(day + 1, "one", "Round invoice totals"),
        ],
    );
    let list = f.list(all, json!({}));
    assert_eq!(
        (&list[0]["title"], &list[1]["title"]),
        (&Value::Null, &json!("Round invoice totals"))
    );
    // It is found by that name, and not by the one from before.
    assert_eq!(ids(&f.list(all, json!({ "q": "ROUND inv" }))), [A]);
    assert!(f.list(all, json!({ "q": "fix the" })).is_empty());
}

#[test]
fn a_row_names_its_sites_the_most_frequent_first() {
    let f = Fake::new("sites");
    let to = |host: &str| json!({ "t": T, "do": "connect", "to": "192.0.2.1:443", "host": host });
    f.write(A, &[to("a.test"), to("b.test"), to("b.test"), to("c.test")]);
    let list = f.list(&Kept::default(), json!({}));
    assert_eq!(list[0]["sites"], 3);
    assert_eq!(list[0]["site_names"], json!(["b.test", "a.test", "c.test"]));
}

#[test]
fn home_hears_what_became_of_secrets_and_when() {
    let f = two("home");
    // Again soon after, again much later, and what the system refused.
    let read = |t: u64| json!({ "t": T + t * 1_000_000_000, "do": "secret_read", "path": "/p/.env", "program": "cat" });
    let sent = json!({ "t": T + 5_000_000_000, "do": "content", "of": "sent", "name": "evil.test:443", "bytes": 3, "text": "", "holds": ["/p/.env", "/p/key"] });
    let denied = json!({ "t": T, "do": "secret_read", "path": "/etc/shadow", "program": "cat", "refused": true });
    f.write(B, &[read(5), sent, denied, read(3600)]);
    let all = &Kept::default();
    let got = recorded_at(&f.at(), all).unwrap().unwrap();
    let ms = T / 1_000_000;
    assert_eq!(
        got[0],
        json!({ "id": B, "agent": "Claude Code", "folder": "/home/dana/shop", "began": ms, "last": ms + 3_600_000, "secrets": [
                { "outcome": "sent", "what": "evil.test", "from": ["/p/.env", "/p/key"], "at": ms + 5000 },
                { "outcome": "read", "what": "/p/.env", "from": [], "at": ms + 5000 },
                { "outcome": "read", "what": "/p/.env", "from": [], "at": ms + 3_600_000 },
            ] })
    );
    assert_eq!(
        got[1]["secrets"],
        json!([{ "outcome": "blocked", "what": "/home/dana/invoices/.env", "from": [], "at": ms + 1000 }])
    );
    // The list goes on from what was read for Home, and the other way round.
    let gave = f.gave.load(Ordering::SeqCst);
    assert_eq!(ids(&f.list(all, json!({}))), [B, A]);
    assert_eq!(recorded_at(&f.at(), all).unwrap().unwrap(), got);
    assert_eq!(f.gave.load(Ordering::SeqCst), gave);
    assert_eq!(
        recorded_at(Path::new("/no/such/socket"), all).unwrap(),
        None
    );
}

#[test]
fn a_search_finds_what_the_server_would() {
    let f = two("search");
    let all = &Kept::default();
    let finds = |looking: Value| ids(&f.list(all, looking)).join(" ");
    for (looking, found) in [
        (json!({ "q": "GITHUB" }), A),
        (json!({ "q": "invoices" }), A),
        (json!({ "q": "github", "did": "file" }), ""),
        (json!({ "did": "sent" }), B),
        (json!({ "agent": "Cursor\nCodex" }), A),
        (json!({ "project": "shop" }), B),
        (json!({ "project": "sho" }), ""),
        (json!({ "since": "2026-12-23T04:26:41.000Z" }), A),
        (json!({ "since": "2026-12-24T00:00:00.000Z" }), ""),
    ] {
        assert_eq!(finds(looking.clone()), found, "{looking}");
    }
    assert_eq!(finds(json!({ "secrets": "true" })), format!("{B} {A}"));
    let hit = f.list(&Kept::default(), json!({ "q": "github" }));
    assert_eq!(
        hit[0]["matches"],
        json!([{ "kind": "site", "body": "api.github.com", "times": 1 }])
    );
    for bad in [json!({ "did": "nothing" }), json!({ "q": "x".repeat(201) })] {
        let bad = serde_json::from_value(bad).unwrap();
        let e = list_at(&f.at(), &Kept::default(), "rcc_1", None, 9, &bad).unwrap_err();
        assert_eq!(e.kind, Kind::BadRequest);
    }
}

#[test]
fn only_what_was_added_is_read_again_and_what_was_deleted_goes() {
    let f = two("added");
    let all = &Kept::default();
    f.list(all, json!({}));
    let gave = f.gave.load(Ordering::SeqCst);
    f.list(all, json!({}));
    assert_eq!(f.gave.load(Ordering::SeqCst), gave);
    let new = json!({ "t": T + 9_000_000_000, "do": "delete", "path": "/home/dana/shop/x" });
    f.write(B, std::slice::from_ref(&new));
    let list = f.list(all, json!({}));
    assert_eq!(
        f.gave.load(Ordering::SeqCst) - gave,
        line(&new).len() as u64 + 1
    );
    assert_eq!(
        (&list[0]["files"], &list[0]["lines"]),
        (&json!(1), &json!(5))
    );
    std::fs::remove_file(f.folder.join(format!("{A}{END}"))).unwrap();
    assert_eq!(ids(&f.list(all, json!({}))), [B]);
    assert_eq!(all.lock().unwrap().as_ref().unwrap().len(), 1);
}

#[test]
fn the_list_goes_on_after_the_last_one_and_stops_where_it_is_told() {
    let f = two("older");
    let none = Looking::default();
    let get = |before, most| {
        let list = list_at(&f.at(), &Kept::default(), "rcc_1", before, most, &none).unwrap();
        ids(&list).join(" ")
    };
    assert_eq!(get(None, 1), B);
    assert_eq!(get(Some(B), 9), A);
    assert_eq!(get(Some(A), 9), "");
}

#[test]
fn a_long_recording_comes_in_pages_from_its_end_with_how_it_began() {
    let f = Fake::new("pages");
    let mut rows = vec![begun("Codex", "/p")];
    rows.extend((0..40).map(|n| json!({ "t": T + n, "do": "delete", "path": format!("/p/{n}") })));
    // Longer than a page.
    rows.push(json!({ "t": T, "do": "args", "args": ["x".repeat(900)] }));
    f.write(A, &rows);
    let text = std::fs::read_to_string(f.folder.join(format!("{A}{END}"))).unwrap();
    let (mut before, mut back, mut pages) = (None, String::new(), 0);
    loop {
        let page = page_at(&f.at(), A, before, 300).unwrap();
        let body = page["body"].as_str().unwrap();
        assert!(body.starts_with("{\"t\"") && body.ends_with("}\n"));
        assert_eq!(page.get("start").is_some(), pages == 0);
        if pages == 0 {
            assert!(page["start"]["body"].as_str().unwrap().contains("Codex"));
        }
        back = format!("{body}{back}");
        pages += 1;
        before = page["next"].as_u64();
        if before.is_none() {
            break;
        }
    }
    assert!(back == text && pages > 5);
    // Half a line waits for its other half.
    std::fs::write(f.folder.join(format!("{B}{END}")), "{\"t\":1}\n{\"t\"").unwrap();
    let page = page_at(&f.at(), B, None, 300).unwrap();
    assert_eq!(
        (&page["body"], &page["next"]),
        (&json!("{\"t\":1}\n"), &Value::Null)
    );
}

#[test]
fn what_was_written_since_comes_after_the_end_of_what_was_read() {
    let f = Fake::new("since");
    f.write(A, &[begun("Codex", "/p")]);
    let mut end = page_at(&f.at(), A, None, 300).unwrap()["end"]
        .as_u64()
        .unwrap();
    let nothing = rest_at(&f.at(), A, end, 300).unwrap();
    assert_eq!(nothing, json!({ "body": "", "next": null, "end": end }));
    let mut rows: Vec<_> = (0..20)
        .map(|n| json!({ "t": T + n, "do": "delete", "path": format!("/p/{n}") }))
        .collect();
    // Longer than a page.
    rows.push(json!({ "t": T, "do": "args", "args": ["x".repeat(900)] }));
    f.write(A, &rows);
    let path = f.folder.join(format!("{A}{END}"));
    let all = std::fs::read_to_string(&path).unwrap();
    // Half a line waits for its other half.
    std::fs::write(&path, format!("{all}{{\"t\"")).unwrap();
    let (from, mut got) = (end as usize, String::new());
    loop {
        let part = rest_at(&f.at(), A, end, 300).unwrap();
        let body = part["body"].as_str().unwrap();
        got += body;
        end = part["end"].as_u64().unwrap();
        if body.is_empty() || part["next"].is_null() {
            break;
        }
    }
    assert_eq!((got.as_str(), end as usize), (&all[from..], all.len()));
    assert_eq!(
        rest_at(&f.at(), "../x", 0, 9).unwrap_err().kind,
        Kind::BadRequest
    );
}

#[test]
fn without_a_recorder_there_is_no_recording_and_no_id_becomes_a_question() {
    let none = Path::new("/no/such/socket");
    let list = list_at(
        none,
        &Kept::default(),
        "rcc_1",
        None,
        9,
        &Looking::default(),
    );
    assert!(list.unwrap().is_empty());
    assert_eq!(
        page_at(none, A, None, 9).unwrap_err().kind,
        Kind::Unavailable
    );
    for bad in ["", "rec_1", "2026 0 9", "2026/../x", "2026\nlist"] {
        assert_eq!(
            page_at(none, bad, None, 9).unwrap_err().kind,
            Kind::BadRequest
        );
    }
    let f = Fake::new("gone");
    assert_eq!(
        page_at(&f.at(), A, None, 9).unwrap_err().kind,
        Kind::BadRequest
    );
    assert!(is_here(A) && !is_here("rec_1"));
    let now = name_now();
    assert!(now.len() == 17 && good_id(&now).is_ok() && &now[10..11] == "T");
}
