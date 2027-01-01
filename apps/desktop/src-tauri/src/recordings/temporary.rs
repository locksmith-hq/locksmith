//! The secrets that agents left in temporary files. The recorder tells which: the name each has in the file it came from,
//! and the kind of key when its form says so, never a value (`left_secrets` in `agent-audit/crates/agent-audit-core/src/row.rs`).
//! Nothing is left to do about most of them, so the user can dismiss them. What was dismissed is kept in the
//! database of the findings, as numbers that say nothing.

use super::local::{self, SOCKET, lines_at};
use crate::error::{Kind, Result, err};
use crate::findings::left::{self, By, Secret as Sought};
use crate::findings::store::Store;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// No recording is kept as long, so what was dismissed before is in none.
const FORGET: u64 = 400 * 24 * 60 * 60 * 1000;
/// Of one recording.
const MOST: usize = 2_000;
const MOST_MADE: usize = 10_000;
const MOST_EVENTS: usize = 200;
/// Characters of a command line: an agent's shell gets whole scripts.
const MOST_COMMAND: usize = 1_000;

/// The temporary files with secrets of one recording, in the order they were written.
#[derive(Default)]
pub struct Temporary {
    files: Vec<File>,
    /// The temporary files that the agent wrote and that are still there. What it only read, somebody else left.
    made: HashSet<String>,
}

struct File {
    /// Its name now, and those it had before.
    names: Vec<String>,
    /// Which of the recording's conversations it is of.
    part: usize,
    program: String,
    secrets: Vec<Secret>,
    /// When it was deleted or got a name outside the temporary folders, and that name.
    over: Option<(u64, Option<String>)>,
}

#[derive(Clone, PartialEq, Default)]
struct Secret {
    name: String,
    kind: String,
    from: String,
    /// In nanoseconds since 1970.
    at: u64,
}

impl Secret {
    fn is_unknown(&self) -> bool {
        self.name.is_empty() && self.kind.is_empty() && self.from.is_empty()
    }
}

impl File {
    fn path(&self) -> &str {
        self.names.last().map_or("", String::as_str)
    }
}

impl Temporary {
    /// `agents`: the agent did this, or what it started.
    pub fn follow(&mut self, row: &Value, part: usize, agents: bool) {
        let text = |key: &str| row[key].as_str().unwrap_or_default();
        let t = row["t"].as_u64().unwrap_or_default();
        let (secrets, path) = match row["do"].as_str() {
            Some("create" | "open_write") => {
                if agents && is_temporary(text("path")) && self.made.len() < MOST_MADE {
                    self.made.insert(text("path").to_owned());
                }
                return;
            }
            Some("left_secrets") if agents => {
                let of = |s: &Value| {
                    let text = |key: &str| s[key].as_str().unwrap_or_default().to_owned();
                    Secret {
                        name: text("name"),
                        kind: text("kind"),
                        from: text("from"),
                        at: t,
                    }
                };
                let all = row["secrets"].as_array().into_iter().flatten();
                (all.map(of).collect(), text("path"))
            }
            // A recorder from before it told their names says only that there were some.
            Some("secret_read") if agents && row["temporary"] == true && row["refused"] != true => {
                if !self.made.contains(text("path")) || self.there(text("path")).is_some() {
                    return;
                }
                let unknown = Secret {
                    at: t,
                    ..Secret::default()
                };
                (vec![unknown], text("path"))
            }
            Some("delete") => {
                self.made.remove(text("path"));
                if let Some(f) = self.there(text("path")) {
                    f.over = Some((t, None));
                }
                return;
            }
            Some("rename") => {
                if self.made.remove(text("from")) && is_temporary(text("path")) {
                    self.made.insert(text("path").to_owned());
                }
                // What had this name before is no more.
                if let Some(f) = self.there(text("path")) {
                    f.over = Some((t, None));
                }
                if let Some(f) = self.there(text("from")) {
                    if is_temporary(text("path")) {
                        f.names.push(text("path").to_owned());
                    } else {
                        f.over = Some((t, Some(text("path").to_owned())));
                    }
                }
                return;
            }
            _ => return,
        };
        if let Some(f) = self.there(path) {
            f.secrets.retain(|s| !s.is_unknown());
            f.secrets.extend(secrets);
        } else if self.files.len() < MOST {
            self.files.push(File {
                names: vec![path.to_owned()],
                part,
                program: text("program").to_owned(),
                secrets,
                over: None,
            });
        }
    }

    fn there(&mut self, path: &str) -> Option<&mut File> {
        let mut all = self.files.iter_mut().rev();
        all.find(|f| f.over.is_none() && f.path() == path)
    }
}

/// As the recorder sees it (`is_temporary` in `agent-audit/crates/agent-audit-core/src/secret.rs`).
fn is_temporary(path: &str) -> bool {
    let path = path.strip_prefix("/private").unwrap_or(path);
    ["/tmp/", "/var/tmp/", "/var/folders/", "/dev/shm/"]
        .iter()
        .any(|t| path.starts_with(t))
}

/// One secret in one temporary file, as the recorder's index tells it (`temporary` in its `src/asked.rs`). Times are
/// nanoseconds since 1970.
#[derive(Deserialize)]
struct Left {
    recording: String,
    /// Empty when the agent did not say.
    conversation: String,
    title: Option<String>,
    agent: String,
    folder: String,
    program: String,
    names: Vec<String>,
    over: Option<u64>,
    moved_to: Option<String>,
    name: String,
    kind: String,
    from: String,
    at: u64,
    /// Its number in the index, to ask for its story. None when it was read from the recordings.
    file: Option<i64>,
}

/// One secret in one temporary file, for the window. Times are milliseconds since 1970.
#[derive(Serialize)]
struct Shown<'a> {
    /// Stays the same as long as the recording is here, also when the app starts again.
    key: String,
    name: &'a str,
    kind: &'a str,
    from: &'a str,
    path: &'a str,
    at: u64,
    /// `there`, `removed` when only the secret is gone from the file, `deleted` or `moved`.
    state: &'static str,
    /// When, if that was seen.
    gone_at: Option<u64>,
    moved_to: Option<&'a str>,
    program: &'a str,
    agent: &'a str,
    folder: &'a str,
    /// The conversation it was recorded in, or else the recording, and what that is called.
    recording: &'a str,
    title: Option<&'a str>,
    dismissed: bool,
}

impl Left {
    fn path(&self) -> &str {
        self.names.last().map_or("", String::as_str)
    }

    fn sought(&self) -> Sought<'_> {
        Sought {
            name: &self.name,
            kind: &self.kind,
            from: &self.from,
        }
    }

    /// A number made from what tells it apart from every other.
    fn key(&self) -> String {
        let mut h = Sha256::new();
        let at = self.at.to_string();
        let first = self.names.first().map_or("", String::as_str);
        for part in [
            &self.recording,
            first,
            &at,
            &self.name,
            &self.kind,
            &self.from,
        ] {
            h.update((part.len() as u64).to_le_bytes());
            h.update(part);
        }
        h.finalize()
            .iter()
            .take(12)
            .fold(String::new(), |mut out, b| {
                let _ = write!(out, "{b:02x}");
                out
            })
    }
}

/// All of them, the newest recording first. None when nothing records here.
fn left_at(at: &Path) -> Result<Option<Vec<Left>>> {
    if let Some(rows) = local::asked(at, "temporary", &Value::Null)? {
        let all = rows.into_iter().map(serde_json::from_value);
        return all
            .collect::<serde_json::Result<_>>()
            .map(Some)
            .map_err(|_| unknown());
    }
    local::all_at(at, |all, ids| {
        let titles = local::titles(all);
        let of = |id: &String| {
            let known = &all[id];
            let mut out = vec![];
            for f in &known.temporary.files {
                let conversation = known.conversation(f.part);
                for s in &f.secrets {
                    let (over, moved_to) = f.over.clone().unzip();
                    out.push(Left {
                        recording: id.clone(),
                        conversation: conversation.to_owned(),
                        title: titles.get(conversation).map(|(_, name)| (*name).to_owned()),
                        agent: known.agent.clone(),
                        folder: known.folder.clone(),
                        program: f.program.clone(),
                        names: f.names.clone(),
                        over,
                        moved_to: moved_to.flatten(),
                        name: s.name.clone(),
                        kind: s.kind.clone(),
                        from: s.from.clone(),
                        at: s.at,
                        file: None,
                    });
                }
            }
            out
        };
        ids.iter().flat_map(of).collect()
    })
}

pub fn list(config: &Path) -> Result<Option<Vec<Value>>> {
    list_at(Path::new(SOCKET), config)
}

fn list_at(at: &Path, config: &Path) -> Result<Option<Vec<Value>>> {
    let Some(mut all) = left_at(at)? else {
        return Ok(None);
    };
    all.sort_by_key(|l| std::cmp::Reverse(l.at));
    let store = Store::at(config);
    let show = |l: &Left| {
        let key = l.key();
        let state = match (&l.over, &l.moved_to) {
            (Some(_), Some(_)) => "moved",
            // It can go without anybody seeing it, such as when the computer starts again.
            (None, _) if Path::new(l.path()).symlink_metadata().is_ok() => {
                if is_removed(&store, &key, l) {
                    "removed"
                } else {
                    "there"
                }
            }
            _ => "deleted",
        };
        let shown = Shown {
            dismissed: store.is_dismissed(&key),
            key,
            name: &l.name,
            kind: &l.kind,
            from: &l.from,
            path: l.path(),
            at: l.at / 1_000_000,
            state,
            gone_at: l.over.map(|t| t / 1_000_000),
            moved_to: l.moved_to.as_deref(),
            program: &l.program,
            agent: &l.agent,
            folder: &l.folder,
            recording: if l.conversation.is_empty() {
                &l.recording
            } else {
                &l.conversation
            },
            title: l.title.as_deref(),
        };
        serde_json::to_value(shown).map_err(|_| unknown())
    };
    all.iter().map(show).collect::<Result<_>>().map(Some)
}

/// Whether its file is there without it. Only the few that the user did something about are looked for.
fn is_removed(store: &Store, key: &str, l: &Left) -> bool {
    let Some((by, gone)) = store.sought(key) else {
        return false;
    };
    let path = Path::new(l.path());
    let time = path.symlink_metadata().and_then(|m| m.modified()).ok();
    let time = time.and_then(|t| t.duration_since(UNIX_EPOCH).ok());
    let Some(time) = time.and_then(|t| i64::try_from(t.as_nanos()).ok()) else {
        return false;
    };
    // The file it came from may not say any more what to look for.
    if gone == Some(time) {
        return true;
    }
    let out = left::is_out(path, &l.sought(), by);
    if out {
        let _ = store.saw_gone(key, time);
    }
    out
}

fn unknown() -> crate::error::Error {
    err(Kind::BadRequest, "That is no longer here.")
}

/// What was recorded of a file while it had these secrets.
#[derive(Serialize, Default)]
struct About {
    size: Option<u64>,
    /// How it begins, when the recorder could look into it in time. The recorder took every secret out.
    text: Option<String>,
    events: Vec<Event>,
}

#[derive(Serialize)]
struct Event {
    at: u64,
    did: &'static str,
    /// The other name, when it was renamed.
    other: Option<String>,
    program: String,
    command: String,
    #[serde(skip)]
    pid: u64,
}

pub fn about(key: &str) -> Result<Value> {
    about_at(Path::new(SOCKET), key)
}

fn about_at(at: &Path, key: &str) -> Result<Value> {
    let all = left_at(at)?.unwrap_or_default();
    let found = all.into_iter().find(|l| l.key() == key);
    let found = found.ok_or_else(unknown)?;
    if let Some(file) = found.file {
        let told = local::asked(at, "story", &json!({ "file": file }))?;
        return told.and_then(|mut t| t.pop()).ok_or_else(unknown);
    }
    let mut reader = Reader::new(found.names, found.at);
    lines_at(at, &found.recording, |line| reader.line(line))?;
    serde_json::to_value(reader.about).map_err(|_| unknown())
}

/// Goes through a recording and picks out what is of one file.
struct Reader {
    names: Vec<String>,
    /// As they are written in a line.
    written: Vec<String>,
    since: u64,
    /// What each process runs, and how it was called.
    runs: HashMap<u64, (String, String)>,
    about: About,
}

impl Reader {
    fn new(names: Vec<String>, since: u64) -> Self {
        let written = names.iter().map(|n| Value::from(n.as_str()).to_string());
        Self {
            written: written.collect(),
            names,
            since,
            runs: HashMap::new(),
            about: About::default(),
        }
    }

    /// False once the file is no more.
    fn line(&mut self, line: &str) -> bool {
        let runs = ["start", "program", "args", "end"]
            .iter()
            .any(|d| line.contains(&format!("\"do\":\"{d}\"")));
        if !runs && !self.written.iter().any(|n| line.contains(n)) {
            return true;
        }
        let Ok(row) = serde_json::from_str::<Value>(line) else {
            return true;
        };
        let text = |key: &str| row[key].as_str().unwrap_or_default();
        let is = |key: &str| self.names.iter().any(|n| n == text(key));
        let pid = row["pid"].as_u64().unwrap_or_default();
        let t = row["t"].as_u64().unwrap_or_default();
        let did = match text("do") {
            "start" => {
                if let (Some(of), Some(child)) =
                    (self.runs.get(&pid).cloned(), row["child"].as_u64())
                {
                    self.runs.insert(child, of);
                }
                return true;
            }
            "program" => {
                let name = text("path").rsplit('/').next().unwrap_or_default();
                self.runs.insert(pid, (name.to_owned(), String::new()));
                return true;
            }
            "args" => {
                let args = row["args"].as_array().into_iter().flatten();
                let args: Vec<&str> = args.filter_map(Value::as_str).collect();
                let all = args.join(" ");
                let command = match all.char_indices().nth(MOST_COMMAND) {
                    Some((i, _)) => format!("{}…", &all[..i]),
                    None => all,
                };
                self.runs.entry(pid).or_default().1 = command;
                return true;
            }
            "end" => {
                self.runs.remove(&pid);
                return true;
            }
            "content" if is("name") => {
                self.about.size = row["bytes"].as_u64().or(self.about.size);
                let text = text("text");
                if !text.is_empty() {
                    self.about.text = Some(text.to_owned());
                }
                return true;
            }
            "create" if is("path") => "created",
            "open_write" | "saved" if is("path") => {
                self.about.size = row["size"].as_u64().or(self.about.size);
                "written"
            }
            "read" if is("path") => "read",
            "rename" if is("from") || is("path") => "renamed",
            "delete" if is("path") => "deleted",
            _ => return true,
        };
        let other = (did == "renamed").then(|| text("path").to_owned());
        // What is told in several rows is one thing: created, opened to write and saved.
        let same = self.about.events.last().is_some_and(|e| {
            e.pid == pid && (e.did == did || e.did == "created" && did == "written")
        });
        if !same || did == "renamed" {
            let (program, command) = self.runs.get(&pid).cloned().unwrap_or_default();
            if self.about.events.len() < MOST_EVENTS || did == "deleted" {
                self.about.events.push(Event {
                    at: t / 1_000_000,
                    did,
                    other,
                    program,
                    command,
                    pid,
                });
            }
        }
        if did == "deleted" {
            // One of the same name before it is another file.
            if t >= self.since {
                return false;
            }
            self.about = About::default();
        }
        // It is no temporary file any more, and its name can become that of another.
        !(did == "renamed" && t >= self.since && !is("path"))
    }
}

/// The file of one of them, to be opened. Whether the user takes the secret out of it is seen afterwards.
pub fn to_open(config: &Path, key: &str) -> Result<PathBuf> {
    to_open_at(Path::new(SOCKET), config, key)
}

fn to_open_at(at: &Path, config: &Path, key: &str) -> Result<PathBuf> {
    let (left, path) = still_there_at(at, key)?;
    if let Some(by) = left::known_by(&path, &left.sought()) {
        // The file opens all the same.
        let _ = seek(config, key, by);
    }
    Ok(path)
}

/// Takes one of them out of its file for good.
pub fn remove(config: &Path, key: &str) -> Result<()> {
    remove_at(Path::new(SOCKET), config, key)
}

fn remove_at(at: &Path, config: &Path, key: &str) -> Result<()> {
    let (left, path) = still_there_at(at, key)?;
    let by = left::take_out(&path, &left.sought())?;
    seek(config, key, by).map_err(|_| not_saved())
}

fn seek(config: &Path, key: &str, by: By) -> crate::findings::store::Done<()> {
    let now = now();
    Store::open(config)?.seek(key, by, now, now.saturating_sub(FORGET))
}

fn now() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.map_or(0, |d| d.as_millis() as u64)
}

fn not_saved() -> crate::error::Error {
    err(
        Kind::Unavailable,
        "This could not be saved on this computer.",
    )
}

/// One of them and its file, while that is there under the name it had. The window gives a key and never a path.
fn still_there_at(at: &Path, key: &str) -> Result<(Left, PathBuf)> {
    let all = left_at(at)?.unwrap_or_default();
    let found = all.into_iter().find(|l| l.key() == key);
    let found = found.ok_or_else(unknown)?;
    let path = PathBuf::from(found.path());
    // Anybody can put a link to another file in such a folder.
    let is_file = path.symlink_metadata().is_ok_and(|m| m.is_file());
    if found.over.is_some() || !is_file {
        return Err(err(Kind::BadRequest, "That file is no longer there."));
    }
    Ok((found, path))
}

pub fn dismiss(config: &Path, keys: &[String], on: bool) -> Result<()> {
    let now = now();
    let good = |key: &&str| key.len() == 24 && key.bytes().all(|b| b.is_ascii_hexdigit());
    let keys: Vec<&str> = keys.iter().map(String::as_str).filter(good).collect();
    let kept =
        Store::open(config).and_then(|mut s| s.dismiss(&keys, on, now, now.saturating_sub(FORGET)));
    kept.map_err(|_| not_saved())
}

#[cfg(test)]
mod tests {
    use super::super::local::tests::{Fake, begun, with_index};
    use super::*;

    const T: u64 = 1_798_000_000_000_000_000;
    const MS: u64 = T / 1_000_000;
    const X: &str = "/tmp/tmp.never-there-5";

    fn left(t: u64, path: &str, secrets: Value) -> Value {
        json!({ "t": T + t * 1_000_000_000, "do": "left_secrets", "path": path, "program": "cp", "secrets": secrets })
    }
    fn did(t: u64, what: &str, path: &str) -> Value {
        json!({ "t": T + t * 1_000_000_000, "do": what, "path": path })
    }

    #[test]
    fn each_secret_is_told_with_its_file_and_conversation_until_it_is_dismissed() {
        let f = Fake::new("temporary-list");
        let id = "2026-12-23T084641-claude-code-5";
        let there = f.folder.join("there");
        std::fs::write(&there, "x").unwrap();
        let there = there.to_str().unwrap();
        f.write(
            id,
            &[
                begun("Claude Code", "/p/shop"),
                json!({ "t": T, "do": "session", "agent": "claude-code", "session": "one" }),
                json!({ "t": T, "do": "title", "agent": "claude-code", "session": "one", "title": "Fix the shop" }),
                left(1, X, json!([{ "name": "STRIPE_KEY", "kind": "stripe-live-key", "from": "/p/shop/.env" }, { "name": "SMTP_PASSWORD", "from": "/p/shop/.env" }])),
                did(5, "delete", X),
                left(6, there, json!([{ "kind": "github-token" }])),
                left(7, "/tmp/a", json!([{ "from": "/p/key" }])),
                json!({ "t": T + 8_000_000_000, "do": "rename", "from": "/tmp/a", "path": "/tmp/b" }),
                json!({ "t": T + 9_000_000_000, "do": "rename", "from": "/tmp/b", "path": "/p/shop/key" }),
                // From a recorder that told no names yet. The second was not of the agent.
                json!({ "t": T + 9_000_000_000, "do": "create", "path": "/tmp/new" }),
                json!({ "t": T + 9_000_000_000, "do": "rename", "from": "/tmp/new", "path": "/tmp/old" }),
                json!({ "t": T + 10_000_000_000, "do": "secret_read", "path": "/tmp/theirs", "program": "cat", "temporary": true }),
                json!({ "t": T + 10_000_000_000, "do": "secret_read", "path": "/tmp/old", "program": "curl", "temporary": true }),
                json!({ "t": T + 10_000_000_000, "do": "secret_read", "path": there, "program": "curl", "temporary": true }),
                // What an installed app does is not the agent's.
                json!({ "t": T + 11_000_000_000, "do": "left_secrets", "path": "/tmp/app", "linked": true, "secrets": [{}] }),
            ],
        );
        let config = f.folder.join("config");
        let list = || list_at(&f.at(), &config).unwrap().unwrap();
        let all = list();
        let say = |s: &Value| {
            json!([
                s["name"],
                s["kind"],
                s["from"],
                s["path"],
                s["state"],
                s["at"],
                s["gone_at"],
                s["moved_to"]
            ])
        };
        assert_eq!(
            all.iter().map(say).collect::<Vec<_>>(),
            [
                json!(["", "", "", "/tmp/old", "deleted", MS + 10_000, null, null]),
                json!([
                    "",
                    "",
                    "/p/key",
                    "/tmp/b",
                    "moved",
                    MS + 7000,
                    MS + 9000,
                    "/p/shop/key"
                ]),
                json!([
                    "",
                    "github-token",
                    "",
                    there,
                    "there",
                    MS + 6000,
                    null,
                    null
                ]),
                json!([
                    "STRIPE_KEY",
                    "stripe-live-key",
                    "/p/shop/.env",
                    X,
                    "deleted",
                    MS + 1000,
                    MS + 5000,
                    null
                ]),
                json!([
                    "SMTP_PASSWORD",
                    "",
                    "/p/shop/.env",
                    X,
                    "deleted",
                    MS + 1000,
                    MS + 5000,
                    null
                ]),
            ]
        );
        let of = |s: &Value| {
            json!([
                s["agent"],
                s["folder"],
                s["recording"],
                s["title"],
                s["program"],
                s["dismissed"]
            ])
        };
        assert_eq!(
            of(&all[3]),
            json!(["Claude Code", "/p/shop", "one", "Fix the shop", "cp", false])
        );

        let key = all[3]["key"].as_str().unwrap().to_owned();
        let hidden = || -> Vec<bool> { list().iter().map(|s| s["dismissed"] == true).collect() };
        dismiss(&config, &[key.clone(), "../x".into()], true).unwrap();
        assert_eq!(hidden(), [false, false, false, true, false]);
        let kept = std::fs::read(config.join(crate::findings::store::NAME)).unwrap();
        let kept = String::from_utf8_lossy(&kept);
        assert!(!kept.contains("STRIPE") && !kept.contains("tmp") && !kept.contains(".."));
        dismiss(&config, &[key], false).unwrap();
        assert_eq!(hidden(), [false; 5]);
        assert!(
            list_at(Path::new("/no/such/socket"), &config)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn only_a_file_that_is_still_there_is_opened() {
        let f = Fake::new("temporary-open");
        let named = |name: &str| f.folder.join(name).to_str().unwrap().to_owned();
        let [there, gone, over, link] = ["there", "gone", "over", "link"].map(named);
        std::fs::write(&there, "x").unwrap();
        // Another file has its name now.
        std::fs::write(&over, "x").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&there, &link).unwrap();
        let secret = || json!([{ "name": "STRIPE_KEY" }]);
        f.write(
            "2026-12-23T084643-codex-5",
            &[
                begun("Codex", "/p/shop"),
                left(1, &there, secret()),
                left(2, &gone, secret()),
                left(3, &over, secret()),
                did(4, "delete", &over),
                left(5, &link, secret()),
            ],
        );
        let all = list_at(&f.at(), &f.folder).unwrap().unwrap();
        let open = |path: &str| {
            let one = all.iter().find(|s| s["path"] == path).unwrap();
            to_open_at(&f.at(), &f.folder, one["key"].as_str().unwrap())
        };
        assert_eq!(open(&there).unwrap(), Path::new(&there));
        for path in [&gone, &over, &link] {
            assert_eq!(open(path).unwrap_err().kind, Kind::BadRequest, "{path}");
        }
        assert!(still_there_at(&f.at(), &there).is_err());
    }

    #[test]
    fn a_secret_that_was_taken_out_is_told_as_removed_until_it_is_back() {
        let f = Fake::new("temporary-remove");
        let file = f.folder.join("copy.env");
        let path = file.to_str().unwrap();
        let secrets = json!([{ "name": "DB_PASS" }, { "name": "SMTP_PASS" }]);
        f.write(
            "2026-12-23T084644-codex-6",
            &[begun("Codex", "/p/shop"), left(1, path, secrets)],
        );
        let text = "PORT=1\nDB_PASS=Zt7kQ2mLw9Rb4XcV\nSMTP_PASS=Hq3nT8vYp5Wd1JsF\n";
        std::fs::write(&file, text).unwrap();
        let states = || -> Vec<(String, String)> {
            let all = list_at(&f.at(), &f.folder).unwrap().unwrap();
            let text = |v: &Value| v.as_str().unwrap().to_owned();
            let mut all: Vec<_> = all
                .iter()
                .map(|s| (text(&s["name"]), text(&s["state"])))
                .collect();
            all.sort();
            all
        };
        let is = |db: &str, smtp: &str| {
            let own = |(n, s): (&str, &str)| (n.to_owned(), s.to_owned());
            [("DB_PASS", db), ("SMTP_PASS", smtp)].map(own).to_vec()
        };
        let key = |name: &str| {
            let all = list_at(&f.at(), &f.folder).unwrap().unwrap();
            let one = all.iter().find(|s| s["name"] == name).unwrap();
            one["key"].as_str().unwrap().to_owned()
        };
        assert_eq!(states(), is("there", "there"));
        remove_at(&f.at(), &f.folder, &key("DB_PASS")).unwrap();
        assert_eq!(states(), is("removed", "there"));
        let now = std::fs::read_to_string(&file).unwrap();
        assert_eq!(now, "PORT=1\nSMTP_PASS=Hq3nT8vYp5Wd1JsF\n");
        // The user takes the other one out in the editor.
        to_open_at(&f.at(), &f.folder, &key("SMTP_PASS")).unwrap();
        assert_eq!(states(), is("removed", "there"));
        std::fs::write(&file, "PORT=1\n").unwrap();
        assert_eq!(states(), is("removed", "removed"));
        // An agent writes the file again.
        std::fs::write(&file, text).unwrap();
        assert_eq!(states(), is("there", "there"));
        std::fs::remove_file(&file).unwrap();
        assert!(remove_at(&f.at(), &f.folder, &key("DB_PASS")).is_err());
        assert_eq!(states(), is("deleted", "deleted"));
    }

    #[test]
    fn a_file_that_is_gone_still_has_its_story() {
        let f = Fake::new("temporary-about");
        let shell = "zsh -c cat .env > /tmp/x";
        f.write(
            "2026-12-23T084642-codex-5",
            &[
                begun("Codex", "/p/shop"),
                // Another file of that name, before.
                did(1, "create", X),
                did(2, "delete", X),
                json!({ "t": T, "do": "program", "path": "/bin/zsh" }),
                json!({ "t": T, "do": "args", "args": ["zsh", "-c", "cat .env > /tmp/x"] }),
                did(3, "create", X),
                did(3, "open_write", X),
                json!({ "t": T + 4_000_000_000, "do": "saved", "path": X, "size": 40 }),
                left(4, X, json!([{ "name": "STRIPE_KEY" }])),
                json!({ "t": T + 4_000_000_000, "do": "content", "of": "saved", "name": X, "bytes": 41, "text": "STRIPE_KEY= [REDACTED]" }),
                did(5, "read", X),
                did(5, "read", "/p/other"),
                did(6, "delete", X),
                did(7, "create", X),
            ],
        );
        let all = list_at(&f.at(), &f.folder).unwrap().unwrap();
        let about = about_at(&f.at(), all[0]["key"].as_str().unwrap()).unwrap();
        let event = |t: u64, did: &str| json!({ "at": MS + t * 1000, "did": did, "other": null, "program": "zsh", "command": shell });
        assert_eq!(
            about,
            json!({
                "size": 41,
                "text": "STRIPE_KEY= [REDACTED]",
                "events": [event(3, "created"), event(5, "read"), event(6, "deleted")],
            })
        );
        assert_eq!(about_at(&f.at(), "0").unwrap_err().kind, Kind::BadRequest);
    }

    #[test]
    fn a_recorder_with_an_index_tells_the_story_and_no_recording_is_read() {
        let f = Fake::new("temporary-story");
        let row = concat!(
            "ok 0\n",
            r#"{"recording":"1","conversation":"","title":null,"agent":"Codex","folder":"/p","program":"cp","#,
            r#""names":["/tmp/never-there-6"],"over":null,"moved_to":null,"name":"STRIPE_KEY","kind":"","#,
            r#""from":"/p/.env","at":1798000000000000000,"file":7}"#,
            "\n"
        );
        let says: &'static [_] = Box::leak(Box::new([
            ("temporary null", row),
            (r#"story {"file":7}"#, "ok 0\n{\"size\":41}\n"),
        ]));
        let at = with_index(&f, says);
        let all = list_at(&at, &f.folder).unwrap().unwrap();
        let about = about_at(&at, all[0]["key"].as_str().unwrap()).unwrap();
        assert_eq!(about, json!({ "size": 41 }));
    }

    #[test]
    fn a_file_is_followed_through_its_names_and_no_further() {
        let mut r = Reader::new(vec!["/tmp/a".into(), "/tmp/b".into()], T);
        let line = |row: Value| row.to_string();
        let moves = |from: &str, path: &str| {
            line(json!({ "t": T, "pid": 1, "do": "rename", "from": from, "path": path }))
        };
        assert!(r.line(&line(
            json!({ "t": T, "pid": 2, "do": "program", "path": "/bin/sh" })
        )));
        assert!(r.line(&line(
            json!({ "t": T, "pid": 2, "do": "start", "child": 1 })
        )));
        assert!(r.line(&line(
            json!({ "t": T, "pid": 1, "do": "create", "path": "/tmp/a" })
        )));
        assert!(r.line(&moves("/tmp/a", "/tmp/b")));
        assert!(r.line("not a row with /tmp/a"));
        assert!(!r.line(&moves("/tmp/b", "/p/kept")));
        let did: Vec<_> = r
            .about
            .events
            .iter()
            .map(|e| (e.did, e.program.as_str(), e.other.as_deref()))
            .collect();
        assert_eq!(
            did,
            [
                ("created", "sh", None),
                ("renamed", "sh", Some("/tmp/b")),
                ("renamed", "sh", Some("/p/kept"))
            ]
        );
    }
}
