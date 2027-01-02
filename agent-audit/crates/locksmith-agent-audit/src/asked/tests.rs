use super::*;
use crate::index::Index;
use std::io::Write as _;

mod temporary;

const T: u64 = 1_798_000_000_000_000_000;

struct Fake {
    folder: tempfile::TempDir,
    index: std::cell::RefCell<Index>,
}

impl Fake {
    fn new() -> Self {
        let folder = tempfile::tempdir().unwrap();
        let index = Index::open(folder.path()).unwrap().into();
        Self { folder, index }
    }

    fn path(&self) -> &Path {
        self.folder.path()
    }

    fn write(&self, id: &str, rows: &[Value]) {
        let text: String = rows.iter().map(|r| format!("{}\n", line(r))).collect();
        let file = self.path().join(format!("{id}{END}"));
        let mut f = std::fs::File::options()
            .create(true)
            .append(true)
            .open(file)
            .unwrap();
        f.write_all(text.as_bytes()).unwrap();
    }

    fn says(&self, who: &str, what: &str, about: &Value) -> Option<Vec<Value>> {
        let mut index = self.index.borrow_mut();
        index.look(self.path(), |_| {}).unwrap();
        let said = answer(self.path(), who, what, &about.to_string()).unwrap()?;
        let (head, rows) = said.split_once('\n').unwrap();
        assert!(head.starts_with("ok "));
        Some(
            rows.lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect(),
        )
    }

    fn ask(&self, what: &str, about: Value) -> Vec<Value> {
        self.says("dana", what, &about).unwrap()
    }

    fn list(&self, mut looking: Value) -> Vec<Value> {
        if looking["most"].is_null() {
            looking["most"] = json!(200);
        }
        self.ask("recordings", looking)
    }
}

/// The recorder writes the time first and then what was done.
fn line(row: &Value) -> String {
    let mut rest = row.as_object().unwrap().clone();
    let (t, did) = (
        rest.remove("t").unwrap_or(json!(T)),
        rest.remove("do").unwrap(),
    );
    let rest = Value::Object(rest).to_string();
    let rest = rest.trim_start_matches('{');
    let comma = if rest == "}" { "" } else { "," };
    format!("{{\"t\":{t},\"pid\":1,\"do\":{did}{comma}{rest}")
}

fn begun(agent: &str, folder: &str) -> Value {
    json!({ "t": T, "do": "recording", "agent": agent, "platform": "linux", "version": "0", "folder": folder, "user": "dana" })
}

const A: &str = "2026-12-23T084640-codex-5";
const B: &str = "2026-12-24T084640-claude-code-6";

fn two() -> Fake {
    let f = Fake::new();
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
    let f = two();
    let list = f.list(json!({}));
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
fn what_may_have_been_sent_is_not_told_as_sent() {
    let f = Fake::new();
    f.write(
            A,
            &[
                begun("Codex", "/p"),
                json!({ "t": T, "do": "may_send", "to": "192.0.2.1:443", "host": "paste.test", "holds": ["/p/.env"] }),
                json!({ "t": T, "do": "may_send", "to": "192.0.2.2:443", "holds": ["/p/.env"] }),
            ],
        );
    let row = &f.list(json!({}))[0];
    assert_eq!(row["secret_maybe"], json!(["paste.test", "192.0.2.2"]));
    assert_eq!(row["secret_sent_to"], json!([]));
    assert_eq!(row["secret_sent"], json!([]));
    assert!(f.list(json!({ "secrets": "true" })).is_empty());
}

#[test]
fn the_list_counts_temporary_files_with_secrets_and_the_files_whose_secrets_were_sent() {
    let f = Fake::new();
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
    let row = &f.list(json!({}))[0];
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

#[test]
fn a_command_counts_once_whoever_told_of_it_and_in_whichever_file() {
    let f = Fake::new();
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
    let list = f.list(json!({}));
    assert_eq!((list.len(), &list[0]["commands"]), (2, &json!(3)));
    assert_eq!(list[1]["commands"], 3);
    // An agent that does not say which tools it calls is not made to say none.
    let quiet = two();
    assert_eq!(quiet.list(json!({}))[0]["commands"], Value::Null);
}

#[test]
fn an_agent_works_until_it_says_it_is_done_or_its_tools_answered() {
    let f = Fake::new();
    let now = |rows: &[Value]| {
        f.write(A, rows);
        let list = f.list(json!({}));
        let here = f.ask("working", json!({}));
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
fn an_app_that_is_busy_by_itself_works_only_from_a_question_to_its_answer() {
    let f = Fake::new();
    let now = |rows: &[Value]| {
        f.write(A, rows);
        f.ask("working", json!({}))[0]["working"].clone()
    };
    let says = |t: u64, what: &str| json!({ "t": T + t, "do": what, "agent": "antigravity", "session": "a", "id": "1", "tool": "x" });
    let itself = |t: u64| json!({ "t": T + t, "do": "connect", "pid": 9, "host": "a.test" });
    assert_eq!(now(&[begun("Antigravity", "/p"), itself(1)]), false);
    assert_eq!(now(&[says(2, "session"), says(2, "prompt")]), true);
    assert_eq!(now(&[says(3, "call"), says(4, "answer")]), true);
    assert_eq!(now(&[says(5, "reply"), itself(6)]), false);
    // What is told late changes nothing.
    assert_eq!(now(&[says(2, "prompt")]), false);
    assert_eq!(now(&[says(3, "call")]), false);
    // Something woke it: it works until it answers again, also between its calls.
    let woken = |t: u64, what: &str| {
        let mut row = says(t, what);
        row["id"] = "2".into();
        row
    };
    assert_eq!(now(&[woken(7, "call"), woken(8, "answer")]), true);
    assert_eq!(now(&[says(9, "reply")]), false);
    assert_eq!(now(&[says(10, "prompt")]), true);
    // Of others, that they do something is all there is to go by.
    f.write(B, &[begun("Cursor", "/p"), says(8, "reply")]);
    assert_eq!(f.ask("working", json!({}))[0]["working"], Value::Null);
}

#[test]
fn an_agent_that_was_opened_and_left_alone_says_that_nobody_wrote_to_it() {
    let f = Fake::new();
    f.write(A, &[begun("Codex", "/p")]);
    let here = f.ask("working", json!({}));
    assert_eq!(here[0]["used"], false);
    assert_eq!(here[0]["name"], format!("{A}.jsonl"));
    f.write(
        A,
        &[json!({ "t": T + 1, "do": "session", "agent": "codex", "session": "a" })],
    );
    assert_eq!(f.ask("working", json!({}))[0]["used"], true);
}

#[test]
fn an_agent_that_went_on_to_another_conversation_is_done_with_the_first() {
    let f = Fake::new();
    let says =
        |t: u64, id: &str| json!({ "t": T + t, "do": "session", "agent": "codex", "session": id });
    f.write(A, &[begun("Codex", "/p"), says(1, "a"), says(2, "b")]);
    let list = f.list(json!({}));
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
    let f = Fake::new();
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
        f.path().join(format!("{A}{END}")),
        rows.map(|r| r + "\n").concat(),
    )
    .unwrap();
    let list = f.list(json!({ "secrets": "true" }));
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
    let home = f.ask("secrets", json!({}));
    assert_eq!(home[0]["secrets"].as_array().unwrap().len(), 1);
}

#[test]
fn every_secret_is_listed_however_many_there_are() {
    let f = Fake::new();
    f.write(A, &[begun("Codex", "/p")]);
    let rows: Vec<Value> = (0..600)
            .map(|i| json!({ "t": T, "do": "secret_read", "path": format!("/p{i}/.env"), "program": "x" }))
            .collect();
    f.write(A, &rows);
    let list = f.list(json!({}));
    assert_eq!(list[0]["secret_reads"].as_array().unwrap().len(), 600);
}

#[test]
fn each_conversation_is_a_row_and_goes_on_in_another_recording() {
    let f = Fake::new();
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
    let mut again = begun("Codex", "/p");
    again["t"] = json!(T + day);
    f.write(
        B,
        &[
            again,
            says(day, "one"),
            wrote(day, "/p/c"),
            wrote(day, "/p/d"),
        ],
    );
    f.write("2026-12-25T084640-cline-7", &[begun("Cline", "/p")]);
    let list = f.list(json!({}));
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
                4,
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
    assert_eq!(ids(&f.list(json!({ "conversation": "one" }))), [B, A]);
    assert_eq!(f.list(json!({ "q": "/p/b" })).len(), 1);
    let home = f.ask("secrets", json!({}));
    let home: Vec<_> = home.iter().map(|r| r["id"].as_str().unwrap()).collect();
    assert_eq!(home, ["2026-12-25T084640-cline-7", "one", "one", "two"]);
    // It goes on where the last lines were.
    f.write(A, &[wrote(2_000_000_001, "/p/e")]);
    assert_eq!(f.list(json!({ "conversation": "one" }))[0]["files"], 4);
}

#[test]
fn a_conversation_has_its_newest_name_wherever_that_was_written_down() {
    let f = Fake::new();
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
    assert_eq!(f.list(json!({}))[0]["title"], "Fix the invoice totals");
    // Gemini names one when it is started the next time, so the name is in another recording.
    f.write(
        B,
        &[
            begun("Gemini CLI", "/p"),
            says(day, "three"),
            title(day + 1, "one", "Round invoice totals"),
        ],
    );
    let list = f.list(json!({}));
    assert_eq!(
        (&list[0]["title"], &list[1]["title"]),
        (&Value::Null, &json!("Round invoice totals"))
    );
    // It is found by that name, and not by the one from before.
    assert_eq!(ids(&f.list(json!({ "q": "ROUND inv" }))), [A]);
    assert!(f.list(json!({ "q": "fix the" })).is_empty());
}

#[test]
fn a_row_names_its_sites_the_most_frequent_first() {
    let f = Fake::new();
    let to = |host: &str| json!({ "t": T, "do": "connect", "to": "192.0.2.1:443", "host": host });
    f.write(
        A,
        &[
            begun("Codex", "/p"),
            to("a.test"),
            to("b.test"),
            to("b.test"),
            to("c.test"),
        ],
    );
    let list = f.list(json!({}));
    assert_eq!(list[0]["sites"], 3);
    assert_eq!(list[0]["site_names"], json!(["b.test", "a.test", "c.test"]));
}

#[test]
fn home_hears_what_became_of_secrets_and_when() {
    let f = two();
    // Again soon after, again much later, and what the system refused.
    let read = |t: u64| json!({ "t": T + t * 1_000_000_000, "do": "secret_read", "path": "/p/.env", "program": "cat" });
    let sent = json!({ "t": T + 5_000_000_000, "do": "content", "of": "sent", "name": "evil.test:443", "bytes": 3, "text": "", "holds": ["/p/.env", "/p/key"] });
    let denied = json!({ "t": T, "do": "secret_read", "path": "/etc/shadow", "program": "cat", "refused": true });
    f.write(B, &[read(5), sent, denied, read(3600)]);
    let got = f.ask("secrets", json!({}));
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
}

#[test]
fn a_search_finds_what_the_server_would() {
    let f = two();
    let finds = |looking: Value| ids(&f.list(looking)).join(" ");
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
    let hit = f.list(json!({ "q": "github" }));
    assert_eq!(
        hit[0]["matches"],
        json!([{ "kind": "site", "body": "api.github.com", "times": 1 }])
    );
    for bad in [json!({ "did": "nothing" }), json!({ "q": "x".repeat(201) })] {
        assert_eq!(f.says("dana", "recordings", &bad), None);
    }
}

#[test]
fn a_search_finds_a_changed_file_that_was_only_counted() {
    let f = Fake::new();
    let line = |did, path: &str| listed::line(did, path);
    let names = vec![
        line(listed::MADE, "/p/gen/Ledger-7.ts"),
        line(listed::DELETED, "/p/gen/old.ts"),
        line(listed::READ, "/usr/share/zoneinfo"),
    ];
    let many = json!({ "t": T, "do": "many_files", "path": "/p/gen", "files": 1, "deleted": 1, "names": listed::pack(names)[0] });
    let named = json!({ "t": T, "do": "create", "path": "/p/ledger.md" });
    f.write(A, &[begun("Codex", "/p"), many, named]);
    let hits = |q: &str, did: Option<&str>| {
        let all = f.list(json!({ "q": q, "did": did }));
        let bodies = all.first().map(|r| r["matches"].clone());
        bodies.map_or(vec![], |m| {
            let m = m.as_array().cloned().unwrap_or_default();
            m.iter()
                .map(|m| m["body"].as_str().unwrap().to_owned())
                .collect()
        })
    };
    assert_eq!(hits("ledger", None), ["/p/ledger.md", "/p/gen/Ledger-7.ts"]);
    assert_eq!(hits("old.ts", Some("file")), ["/p/gen/old.ts"]);
    assert!(hits("old.ts", Some("site")).is_empty());
    // The kinds a search knows are what was changed.
    assert!(hits("zoneinfo", None).is_empty());
}

#[test]
fn the_place_is_where_the_last_line_ends_that_tells_of_a_secret() {
    let f = Fake::new();
    let session = |id: &str| json!({ "t": T, "do": "session", "agent": "codex", "session": id });
    let read = |path: &str| json!({ "t": T, "do": "secret_read", "path": path, "program": "cat" });
    let mut by_an_app = read("/p/.env");
    by_an_app["linked"] = json!(true);
    let mut refused = read("/p/key.pem");
    refused["refused"] = json!(true);
    let rows = [
        begun("Codex", "/p"),
        session("one"),
        read("/p/.env"),
        read("/p/.env"),
        session("two"),
        read("/p/.env"),
        by_an_app,
        refused,
        json!({ "t": T, "do": "content", "of": "sent", "name": "evil.test:443", "bytes": 3, "holds": ["/p/.env"] }),
    ];
    f.write(A, &rows);
    let ends = |n: usize| rows[..n].iter().map(|r| line(r).len() + 1).sum::<usize>();
    let place = |talk: Option<&str>, kind: &str, by: Option<&str>, what: &str| {
        let about = json!({ "id": A, "conversation": talk, "kind": kind, "by": by, "what": what });
        f.ask("place", about)
    };
    for (talk, kind, by, what, n) in [
        (Some("one"), "read", None, "/p/.env", 4),
        (Some("two"), "read", None, "/p/.env", 6),
        (None, "read", None, "/p/.env", 6),
        (None, "read", Some("cat"), "/p/.env", 7),
        (None, "denied", None, "/p/key.pem", 8),
        (Some("two"), "sent", None, "evil.test", 9),
    ] {
        assert_eq!(place(talk, kind, by, what), [json!(ends(n))]);
    }
    assert!(place(Some("one"), "sent", None, "evil.test").is_empty());
    assert!(place(None, "blocked", None, "/p/.env").is_empty());
}

#[test]
fn only_what_was_added_is_read_again_and_what_was_deleted_goes() {
    let f = two();
    f.list(json!({}));
    let file = f.path().join(format!("{B}{END}"));
    // Were it read from its beginning again, it would say something else now.
    let text = std::fs::read_to_string(&file).unwrap();
    std::fs::write(&file, text.replace("/p/.env", "/p/.xyz")).unwrap();
    let new = json!({ "t": T + 9_000_000_000, "do": "delete", "path": "/home/dana/shop/x" });
    f.write(B, &[new]);
    let row = &f.list(json!({}))[0];
    assert_eq!((&row["files"], &row["lines"]), (&json!(1), &json!(5)));
    assert_eq!(row["secret_reads"], json!(["/p/.env"]));
    // The end of a line that is still being written waits.
    let mut half = std::fs::File::options().append(true).open(&file).unwrap();
    half.write_all(b"{\"t\":1").unwrap();
    assert_eq!(f.list(json!({}))[0]["lines"], 5);
    // One that is shorter than before is another one.
    std::fs::write(&file, "").unwrap();
    f.write(B, &[begun("Codex", "/p")]);
    assert_eq!(f.list(json!({}))[0]["lines"], 1);
    std::fs::remove_file(f.path().join(format!("{A}{END}"))).unwrap();
    assert_eq!(ids(&f.list(json!({}))), [B]);
    assert_eq!(f.ask("secrets", json!({})).len(), 1);
}

#[test]
fn the_list_goes_on_after_the_last_one_and_stops_where_it_is_told() {
    let f = two();
    let get = |before, most| ids(&f.list(json!({ "before": before, "most": most }))).join(" ");
    assert_eq!(get(None::<&str>, 1), B);
    assert_eq!(get(Some(B), 9), A);
    assert_eq!(get(Some(A), 9), "");
}

#[test]
fn nobody_hears_of_the_recordings_of_somebody_else() {
    let f = two();
    let mut theirs = begun("Codex", "/home/kim/x");
    theirs["user"] = json!("kim");
    let title = json!({ "t": T + 9, "do": "title", "session": "one", "title": "Theirs" });
    let session = json!({ "t": T, "do": "session", "agent": "codex", "session": "one" });
    let wrote = |path: &str| json!({ "t": T, "do": "open_write", "path": path });
    let read = json!({ "t": T, "do": "secret_read", "path": "/k/.env", "program": "cat" });
    let left =
        json!({ "t": T, "do": "left_secrets", "path": "/tmp/k", "secrets": [{ "name": "K" }] });
    let c = "2026-12-25T084640-codex-7";
    f.write(
        c,
        &[theirs, session.clone(), title, wrote("/k/a"), read, left],
    );
    f.write(A, &[session, wrote("/home/dana/b")]);
    // The account of one from before there was one to tell.
    let mut old = begun("Codex", "/old");
    old["user"] = json!("");
    f.write("2026-12-26T084640-codex-8", &[old]);
    let mine = f.list(json!({}));
    assert_eq!(ids(&mine), [B, A]);
    // The same conversation, as theirs says, adds nothing to mine.
    assert_eq!(
        (&mine[1]["files"], &mine[1]["title"]),
        (&json!(2), &json!(null))
    );
    assert_eq!(f.ask("secrets", json!({})).len(), 2);
    assert_eq!(f.ask("working", json!({})).len(), 1);
    assert!(f.ask("temporary", json!({})).is_empty());
    let about = json!({ "id": c, "kind": "read", "what": "/k/.env" });
    assert!(f.ask("place", about.clone()).is_empty());
    let kim = |what: &str, about: &Value| f.says("kim", what, about).unwrap().len();
    assert_eq!(kim("place", &about), 1);
    assert_eq!(kim("recordings", &json!({ "most": 9 })), 1);
    assert_eq!(kim("temporary", &json!({})), 1);
    assert_eq!(f.says("", "recordings", &json!({ "most": 9 })), None);
}

#[test]
fn a_question_that_is_not_understood_and_one_without_an_index_are_answered_no() {
    let f = two();
    assert!(answer(f.path(), "dana", "list", "").is_none());
    for bad in [json!({}), json!({ "most": 1, "computer": "x" })] {
        assert_eq!(f.says("dana", "recordings", &bad), None);
    }
    let d = tempfile::tempdir().unwrap();
    assert_eq!(answer(d.path(), "dana", "working", ""), Some(None));
}

#[test]
fn a_broken_index_and_one_of_another_version_are_made_again() {
    let f = two();
    let list = f.list(json!({}));
    let file = f.path().join("index.sqlite");
    for broken in [&b"no database, and longer than the head of one"[..], b""] {
        f.index
            .replace(Index::open(tempfile::tempdir().unwrap().path()).unwrap());
        std::fs::write(&file, broken.repeat(100)).unwrap();
        f.index.replace(Index::open(f.path()).unwrap());
        assert_eq!(f.list(json!({})), list);
    }
    let db = Connection::open(&file).unwrap();
    db.pragma_update(None, "user_version", 99).unwrap();
    assert_eq!(answer(f.path(), "dana", "working", ""), Some(None));
    drop(db);
    f.index.replace(Index::open(f.path()).unwrap());
    assert_eq!(f.list(json!({})), list);
    let mode = std::os::unix::fs::PermissionsExt::mode(&file.metadata().unwrap().permissions());
    assert_eq!(mode & 0o777, 0o600);
}
