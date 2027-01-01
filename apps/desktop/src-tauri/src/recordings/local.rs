//! The recordings that are on this computer, on every plan. The recorder hands out this user's own over a socket
//! (`agent-audit/crates/locksmith-agent-audit/src/local.rs`), and here they become what the server would answer, so the page
//! draws both alike. Nothing of them goes to the server.
//!
//! The recorder has an index of them and answers from that (`src/asked.rs` there, [`asked`] here). One from before the index
//! only hands out whole recordings: then each is read, and what it says is kept in memory. All of that ([`Known`]) can go
//! once no such recorder is installed any more.

use super::Looking;
use super::mirror;
use super::names::{FAILED, FILE, Found, KINDS, SENT, SITE, found, was_read};
use super::temporary::Temporary;
use crate::error::{Kind, Result, err};
use ls_agents::at_work::{AtWork, Doing};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

pub const SOCKET: &str = if cfg!(target_os = "macos") {
    "/var/run/locksmith-agent-audit.sock"
} else {
    "/run/locksmith-agent-audit/recordings.sock"
};
const PATIENCE: Duration = Duration::from_secs(15);
/// Recordings read at the same time. The recorder answers eight.
const READERS: usize = 4;
const END: &str = ".jsonl";
/// As the server: what one answer lists, what one page holds, and how much of a search is told.
pub const LISTED: usize = 200;
const PAGE: u64 = 2_500_000;
const BEGINNING: u64 = 64 << 10;
/// Read after the line that tells of a secret: the agent's own file can tell of the command a little later.
const AFTER: u64 = 256 << 10;
const MOST_MATCHES: usize = 3;
const MOST_WORDS: usize = 200;
/// More than one scan of a computer finds, so that the list and the opened recording say the same number.
const MOST_SECRETS: usize = 2_000;
const MOST_SENT: usize = 20;
/// Sites that a row names. The page says how many more there are.
const MOST_SITES: usize = 200;
const MOST_NAMES: usize = 10_000;
/// Conversations of one recording. What comes after so many stays with the last.
const MOST_CONVERSATIONS: usize = 200;
const MOST_DEEDS: usize = 2_000;
/// One secret within this many nanoseconds is one entry: an agent opens a file again and again, and sends what it read with
/// every question. Every time zone's day begins at a multiple of it.
const QUARTER: u64 = 15 * 60 * 1_000_000_000;

/// What one recording has of one conversation, in the server's words. `changed_at` and `cut_at` are never set: only a copy that is somewhere else can prove that a file was changed.
#[derive(Serialize, Debug)]
struct Recording<'a> {
    id: &'a str,
    name: String,
    agent: &'a str,
    folder: &'a str,
    computer: &'static str,
    computer_id: &'a str,
    conversation: Option<Conversation<'a>>,
    /// What the agent calls the conversation, or the user. None when the agent does not write it down.
    title: Option<&'a str>,
    account: &'a str,
    secret_reads: &'a [String],
    secret_tries: &'a [String],
    secret_blocks: &'a [String],
    secret_sent_to: Vec<&'a str>,
    /// Among `secret_reads`: the temporary files into which a secret was copied and that were deleted since.
    secret_temporary: Vec<&'a str>,
    /// The files whose secrets were sent to those sites, each with where it went.
    secret_sent: &'a [Sent],
    secret_others: &'a [Others],
    calls: u64,
    /// Events that are not in it, because the computer was too busy.
    lost: u64,
    lines: u64,
    ended: bool,
    /// Whether the agent is still open. None when the recorder is from before it told.
    open: Option<bool>,
    /// Whether it works on what the user asked, by what the agent says itself. None when it does not say.
    working: Option<bool>,
    changed_at: Option<()>,
    cut_at: Option<()>,
    began_at: String,
    last_at: String,
    /// Commands the agent called a tool for. None when it does not say which tools it calls.
    commands: Option<usize>,
    files: usize,
    files_read: usize,
    sites: usize,
    /// Which sites, the ones it reached most often first.
    site_names: Vec<&'a str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    matches: Vec<Match<'a>>,
}

/// What a program did with secrets that the agent installed and did not start: an app that was opened after it, or a
/// script that a schedule runs. It is told apart, never left out, or an agent could hide what it reads that way.
#[derive(Serialize, Debug, Default)]
struct Others {
    by: String,
    reads: Vec<String>,
    tries: Vec<String>,
    blocks: Vec<String>,
}

/// A file whose secrets left the computer, and the sites they went to.
#[derive(Serialize, Debug)]
struct Sent {
    from: String,
    to: Vec<String>,
}

#[derive(Serialize, Debug)]
struct Conversation<'a> {
    body: &'a str,
    count: usize,
}

#[derive(Serialize, Debug)]
struct Match<'a> {
    kind: &'static str,
    body: &'a str,
    times: i64,
}

/// What an agent did with a secret, or tried to, for the app's Home (`Recorded` in `src/pages/recordings`). What the
/// system refused is none of them: Locksmith did not block it, and nothing was read.
#[derive(Serialize, Debug, Clone)]
struct Deed {
    outcome: &'static str,
    /// The file, the credential's name, or the site it was sent to.
    what: String,
    /// The files that what was sent came from.
    from: Vec<String>,
    /// The last time, in milliseconds since 1970.
    at: u64,
}

/// What happened with one secret, in the words of the window (`Happened` in `src/pages/recordings/secrets.tsx`).
#[derive(Serialize, Deserialize)]
pub struct Secret {
    /// `read`, `denied`, `blocked` or `sent`.
    kind: String,
    /// The program, when the agent did not start it.
    by: Option<String>,
    /// The file, the credential's name, or the site it was sent to.
    what: String,
}

/// What one recording has of one conversation. `id` is the conversation's, and the recording's when the agent did not say.
#[derive(Serialize, Debug)]
struct Recorded<'a> {
    id: &'a str,
    agent: &'a str,
    folder: &'a str,
    began: u64,
    last: u64,
    secrets: &'a [Deed],
}

/// What is known of one recording, as far as it was read.
#[derive(Default)]
pub struct Known {
    /// Whole lines, in bytes.
    read: u64,
    lines: u64,
    pub agent: String,
    pub folder: String,
    account: String,
    ended: bool,
    open: Option<bool>,
    /// What it has of each conversation, and which of them the next lines are of.
    parts: Vec<Part>,
    pub now: usize,
    /// The secrets that its agent left in temporary files.
    pub temporary: Temporary,
    /// The processes of programs that the agent installed and did not start, by the name of the program.
    others: HashMap<u64, String>,
    /// The names of conversations, by the agent's own id, and when each was told. An agent can name one that it worked on
    /// in an earlier recording.
    titles: HashMap<String, (u64, String)>,
}

#[derive(Default)]
struct Part {
    /// By the agent's own id; empty while it did not say.
    conversation: String,
    reads: Vec<String>,
    tries: Vec<String>,
    blocks: Vec<String>,
    others: Vec<Others>,
    /// The temporary files into which a secret was copied, among `reads`.
    temporary: Vec<String>,
    /// What was deleted, as in `changed`. The recorder can tell of a file with a secret after it is gone.
    deleted: HashSet<u64>,
    /// The files whose secrets were sent out, and where to.
    sent: Vec<Sent>,
    /// What the user asked and which tools the agent called.
    calls: u64,
    lost: u64,
    deeds: Vec<Deed>,
    turn: Turn,
    /// In nanoseconds since 1970.
    began: u64,
    last: u64,
    finds: Found,
    /// The files it changed and read, as numbers made from their names: a long recording has more than [`MOST_NAMES`].
    changed: HashSet<u64>,
    read: HashSet<u64>,
    called: Called,
}

/// The tool calls that ran a command, by who told of them: a call that the agent's hook and its session file both tell is
/// one. As in `changed`, numbers, because a recording that goes on in a new file has some calls again.
#[derive(Default)]
struct Called {
    /// Whether anything told of a call, of any tool.
    any: bool,
    hook: HashSet<u64>,
    log: HashSet<u64>,
    model: HashSet<u64>,
}

impl Called {
    fn follow(&mut self, row: &Value) {
        self.any = true;
        if !runs_commands(row["tool"].as_str().unwrap_or_default()) {
            return;
        }
        let id = row["id"].as_str().unwrap_or_default();
        // Without an id, its moment tells it from the others.
        let id = if id.is_empty() {
            row["t"].to_string()
        } else {
            id.to_owned()
        };
        let of = match row["source"].as_str() {
            Some("log") => &mut self.log,
            Some("model") => &mut self.model,
            _ => &mut self.hook,
        };
        of.insert(number(&id));
    }

    /// The one that knows most, and what went to a model only when there is nothing else (`sources` in the window).
    fn count(all: &[&Self]) -> Option<usize> {
        let count = |of: fn(&Self) -> &HashSet<u64>| {
            all.iter().flat_map(|c| of(c)).collect::<HashSet<_>>().len()
        };
        let known = count(|c| &c.hook).max(count(|c| &c.log));
        all.iter().any(|c| c.any).then(|| {
            if known > 0 {
                known
            } else {
                count(|c| &c.model)
            }
        })
    }
}

/// Whether an agent calls its tool that runs a command this: `Bash`, `run_shell_command`, `exec_command`.
fn runs_commands(tool: &str) -> bool {
    const TOOLS: [&str; 15] = [
        "bash",
        "exec",
        "execcommand",
        "executebash",
        "executecommand",
        "localshell",
        "powershell",
        "runcommand",
        "runcommands",
        "runinterminal",
        "runshellcommand",
        "runterminalcmd",
        "runterminalcommand",
        "shell",
        "shellcommand",
    ];
    let name = tool.replace('_', "").to_ascii_lowercase();
    TOOLS.contains(&name.as_str())
}

/// What the agent said of its own work.
#[derive(Default)]
struct Turn {
    /// When it last began or was done, and which of both. Not every agent says so.
    told: Option<(u64, bool)>,
    /// The tools it waits for, and those that answered: the agent's hook and its session file both tell, one of them late.
    waits: HashSet<String>,
    done: HashSet<String>,
}

impl Turn {
    fn follow(&mut self, row: &Value) {
        let t = row["t"].as_u64().unwrap_or_default();
        let id = row["id"].as_str().unwrap_or_default();
        let over = self.told.is_some_and(|(at, open)| !open && t <= at);
        match row["do"].as_str() {
            Some("turn") if self.told.is_none_or(|(at, _)| t >= at) => {
                self.told = Some((t, row["open"] == true));
                self.forget();
            }
            // What it still waited for was given up.
            Some("prompt") => self.forget(),
            Some("call") if !over && !id.is_empty() && !self.done.contains(id) => {
                self.waits.insert(id.to_owned());
            }
            Some("answer") => {
                self.waits.remove(id);
                self.done.insert(id.to_owned());
            }
            _ => {}
        }
    }

    fn forget(&mut self) {
        self.waits.clear();
        self.done.clear();
    }

    fn working(&self) -> Option<bool> {
        if self.waits.is_empty() {
            self.told.map(|(_, open)| open)
        } else {
            Some(true)
        }
    }
}

/// By id. A recording is read once, and then only what was added to it.
pub type All = HashMap<String, Known>;
pub type Kept = Mutex<Option<All>>;
static ALL: Kept = Mutex::new(None);

#[derive(Deserialize)]
struct File {
    name: String,
    size: u64,
    /// Whether the recorder still writes it.
    #[serde(default)]
    open: Option<bool>,
}

impl File {
    fn id(&self) -> &str {
        self.name.strip_suffix(END).unwrap_or(&self.name)
    }
}

/// Whether this id is of a recording on this computer. They begin with the date, those of the server with letters.
pub fn is_here(id: &str) -> bool {
    id.starts_with(|c: char| c.is_ascii_digit())
}

/// An id becomes one word of a question, so nothing in it may be another word.
fn good_id(id: &str) -> Result<&str> {
    let good = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-');
    (is_here(id) && id.len() <= 150 && id.bytes().all(good))
        .then_some(id)
        .ok_or_else(|| err(Kind::BadRequest, "That is not a valid id."))
}

/// Whether the recorder also sends what it records. None when it does not run, or is from before it could say.
pub fn sends() -> Option<bool> {
    match word(Path::new(SOCKET), "sends")?.as_str() {
        "yes" => Some(true),
        "no" => Some(false),
        _ => None,
    }
}

/// By how many minutes the recorder hears late what happens here. None when it does not run, or is from before it could say.
pub fn late() -> Option<u64> {
    word(Path::new(SOCKET), "late")?.parse().ok()
}

/// What a recorder answers after `ok`, when that is one word.
pub fn word(at: &Path, question: &str) -> Option<String> {
    let mut said = String::new();
    ask(at, question).ok()??.read_line(&mut said).ok()?;
    said.trim().strip_prefix("ok ").map(str::to_owned)
}

/// The newest recordings that match, up to `most`. `before`: only older ones than this one. `computer`: what the server
/// calls this one.
pub fn list(
    computer: &str,
    before: Option<&str>,
    most: usize,
    looking: &Looking,
) -> Result<Vec<Value>> {
    let kept = match looking.only_conversation() {
        Some(talk) => {
            if let Some(before) = before {
                good_id(before)?;
            }
            mirror::with(|m| m.list(before, most, talk))?
        }
        // A search is the index's.
        None => None,
    };
    let mut rows = match kept {
        Some(mut rows) => {
            rows.iter_mut()
                .for_each(|r| r["computer_id"] = computer.into());
            rows
        }
        None => list_at(Path::new(SOCKET), &ALL, computer, before, most, looking)?,
    };
    say(&mut rows, &at_work());
    Ok(rows)
}

fn list_at(
    at: &Path,
    all: &Kept,
    computer: &str,
    before: Option<&str>,
    most: usize,
    looking: &Looking,
) -> Result<Vec<Value>> {
    let wanted = Wanted::new(looking)?;
    if let Some(before) = before {
        good_id(before)?;
    }
    let mut about = serde_json::to_value(looking).map_err(|_| unread())?;
    (about["before"], about["most"]) = (before.into(), most.into());
    if let Some(mut rows) = asked(at, "recordings", &about)? {
        for r in &mut rows {
            r["computer_id"] = computer.into();
        }
        return Ok(rows);
    }
    // Only here: one slow answer of the index must not hold up the others.
    let mut all = all.lock().unwrap_or_else(PoisonError::into_inner);
    let all = all.get_or_insert_default();
    // Without a recorder there is nothing to show. The page says what it needs.
    let Some(files) = files_at(at, all)? else {
        return Ok(vec![]);
    };
    // Each is read before the first is told: what a conversation changed is counted over all its recordings.
    let files = read_at(at, all, files)?;
    let titles = titles(all);
    let mut out = vec![];
    // A long conversation is in many recordings, and each has a row.
    let mut changed: HashMap<&str, Changed<'_>> = HashMap::new();
    for id in &files {
        if out.len() >= most {
            break;
        }
        let id = id.as_str();
        if before.is_some_and(|b| id >= b) {
            continue;
        }
        let known = &all[id];
        for part in &known.parts {
            let title = titles
                .get(part.conversation.as_str())
                .map(|(_, name)| *name);
            if let Some(matches) = wanted.matches(known, part, title) {
                let of = Of {
                    id,
                    computer,
                    known,
                    part,
                    title,
                };
                let conversation = part.conversation.as_str();
                let changed = if conversation.is_empty() {
                    Changed::of(&[part])
                } else {
                    changed
                        .entry(conversation)
                        .or_insert_with(|| {
                            let parts = all.values().flat_map(|k| &k.parts);
                            let parts = parts.filter(|p| p.conversation == conversation);
                            Changed::of(&parts.collect::<Vec<_>>())
                        })
                        .clone()
                };
                let row = of.row(changed, matches);
                out.push(serde_json::to_value(row).map_err(|_| unread())?);
            }
        }
    }
    Ok(out)
}

/// The newest name of each conversation, whichever recording has it.
pub fn titles(all: &All) -> HashMap<&str, (u64, &str)> {
    let mut newest: HashMap<&str, (u64, &str)> = HashMap::new();
    for (id, (t, name)) in all.values().flat_map(|k| &k.titles) {
        let had = newest.entry(id).or_insert((*t, name));
        if *t > had.0 {
            *had = (*t, name);
        }
    }
    newest
}

/// The files of all recordings here, also of those that a search does not find.
pub fn names() -> Result<HashSet<String>> {
    if let Some(names) = mirror::with(|m| m.names.clone())? {
        return Ok(names);
    }
    let Some(answer) = ask(Path::new(SOCKET), "list")? else {
        return Ok(HashSet::new());
    };
    Ok(files_of(answer)?.into_iter().map(|f| f.name).collect())
}

/// The recordings that are not over, in the words of the list. None when nothing records here.
pub fn working() -> Result<Option<Vec<Value>>> {
    let mut rows = match mirror::with(|m| m.working())? {
        Some(rows) => Some(rows),
        None => working_at(Path::new(SOCKET), &ALL)?,
    };
    if let Some(rows) = &mut rows {
        let said = at_work();
        let new = unheard(rows, &said).into_iter().filter(AtWork::runs);
        let new: Vec<_> = new.map(|a| new_one(&a)).collect();
        say(rows, &said);
        rows.extend(new);
    }
    Ok(rows)
}

/// The agent of the recorder that says itself whether it works.
const SAYS: &str = "Claude Code";

fn at_work() -> Vec<AtWork> {
    std::env::home_dir().map_or_else(Vec::new, |home| ls_agents::at_work::claude_code(&home))
}

/// The process of a recording: the end of its name.
fn process_of(row: &Value) -> Option<u32> {
    let name = row["name"].as_str()?;
    let name = name.strip_suffix(END).unwrap_or(name);
    name.rsplit_once('-')?.1.parse().ok()
}

/// On a busy Mac the recorder hears minutes later what an agent does. What Claude Code says itself is of now. Without a task
/// it can still wait for something it started, which only the recorder knows. While it asks the user, the recorder sees a tool
/// call without an end and takes it for work.
fn say(rows: &mut [Value], said: &[AtWork]) {
    for r in rows {
        if r["agent"] != SAYS || r["open"] != true {
            continue;
        }
        let pid = process_of(r);
        if let Some(a) = said.iter().find(|a| Some(a.pid) == pid) {
            r["working"] = match a.doing {
                Doing::Works => true.into(),
                Doing::Rests => (r["working"] == true).into(),
                Doing::Asks => false.into(),
            };
            // It began to after the last thing that the recorder heard of, which can be long ago.
            let since = stamp(a.since * 1_000_000);
            if a.doing == Doing::Works
                && r["last_at"]
                    .as_str()
                    .is_some_and(|last| last < since.as_str())
            {
                r["last_at"] = since.into();
            }
        }
    }
}

/// Those that the recorder has not heard of yet.
fn unheard(rows: &[Value], said: &[AtWork]) -> Vec<AtWork> {
    let known: Vec<_> = rows.iter().map(process_of).collect();
    // A recorder from before it told their names.
    if known.contains(&None) {
        return vec![];
    }
    let new = said.iter().filter(|a| !known.contains(&Some(a.pid)));
    new.copied().collect()
}

fn new_one(a: &AtWork) -> Value {
    serde_json::json!({
        "agent": SAYS,
        "ended": false,
        "changed_at": null,
        "cut_at": null,
        "last_at": stamp(a.since * 1_000_000),
        "open": true,
        "working": a.doing == Doing::Works,
    })
}

fn working_at(at: &Path, all: &Kept) -> Result<Option<Vec<Value>>> {
    if let Some(rows) = asked(at, "working", &Value::Null)? {
        return Ok(Some(rows));
    }
    let mut all = all.lock().unwrap_or_else(PoisonError::into_inner);
    let all = all.get_or_insert_default();
    let Some(files) = files_at(at, all)? else {
        return Ok(None);
    };
    let ids = read_at(at, all, files)?;
    let known = ids.iter().map(|id| &all[id]);
    let row = |k: &Known| {
        let part = k.parts.get(k.now).filter(|_| !k.ended)?;
        Some(serde_json::json!({
            "agent": k.agent,
            "ended": false,
            "changed_at": null,
            "cut_at": null,
            "last_at": stamp(part.last),
            "open": k.open,
            "working": part.turn.working(),
        }))
    };
    Ok(Some(known.filter_map(row).collect()))
}

/// What every recording says of its agent and of secrets, the newest first. None when nothing records here.
pub fn recorded() -> Result<Option<Vec<Value>>> {
    recorded_at(Path::new(SOCKET), &ALL)
}

fn recorded_at(at: &Path, all: &Kept) -> Result<Option<Vec<Value>>> {
    if let Some(rows) = asked(at, "secrets", &Value::Null)? {
        return Ok(Some(rows));
    }
    let mut all = all.lock().unwrap_or_else(PoisonError::into_inner);
    let all = all.get_or_insert_default();
    let Some(files) = files_at(at, all)? else {
        return Ok(None);
    };
    let mut out = vec![];
    for id in read_at(at, all, files)? {
        let known = &all[&id];
        for part in &known.parts {
            let said = !part.conversation.is_empty();
            let one = Recorded {
                id: if said { &part.conversation } else { &id },
                agent: &known.agent,
                folder: &known.folder,
                began: part.began / 1_000_000,
                last: part.last / 1_000_000,
                secrets: &part.deeds,
            };
            out.push(serde_json::to_value(one).map_err(|_| unread())?);
        }
    }
    Ok(Some(out))
}

/// Every recording that is here, read to its end, the newest first. None when nothing records here.
pub fn all_at<T>(at: &Path, use_them: impl FnOnce(&All, &[String]) -> T) -> Result<Option<T>> {
    let mut all = ALL.lock().unwrap_or_else(PoisonError::into_inner);
    let all = all.get_or_insert_default();
    let Some(files) = files_at(at, all)? else {
        return Ok(None);
    };
    let ids = read_at(at, all, files)?;
    Ok(Some(use_them(all, &ids)))
}

/// The lines of one recording, one by one, until `each` says that it has enough.
pub fn lines_at(at: &Path, id: &str, mut each: impl FnMut(&str) -> bool) -> Result<()> {
    let id = good_id(id)?;
    let gone = || err(Kind::BadRequest, "That is no longer here.");
    let mut answer = ask(at, &format!("read {id}{END} 0 {}", u64::MAX))?.ok_or_else(gone)?;
    let mut line = vec![];
    let mut first = true;
    while answer.read_until(b'\n', &mut line).map_err(|_| unread())? > 0 {
        let text = String::from_utf8_lossy(&line);
        if first && !text.starts_with("ok ") {
            return Err(gone());
        }
        if !first && !each(&text) {
            break;
        }
        first = false;
        line.clear();
    }
    Ok(())
}

/// The recordings the recorder has, the newest first. None when there is no recorder.
fn files_at(at: &Path, all: &mut All) -> Result<Option<Vec<File>>> {
    let Some(answer) = ask(at, "list")? else {
        return Ok(None);
    };
    let mut files = files_of(answer)?;
    files.sort_by(|a, b| b.name.cmp(&a.name));
    // The recorder deleted the old ones.
    all.retain(|id, _| files.iter().any(|f| f.id() == id));
    Ok(Some(files))
}

fn files_of(answer: BufReader<UnixStream>) -> Result<Vec<File>> {
    let mut files: Vec<File> = vec![];
    for line in answer.lines().skip(1) {
        let line = line.map_err(|_| unread())?;
        files.push(serde_json::from_str(&line).map_err(|_| unread())?);
    }
    files.retain(|f| f.name.ends_with(END) && good_id(f.id()).is_ok());
    Ok(files)
}

/// Reads what was added to these recordings, and gives the ids of those that are still there.
fn read_at(at: &Path, all: &mut All, files: Vec<File>) -> Result<Vec<String>> {
    let mut ids: Vec<String> = files.iter().map(|f| f.id().to_owned()).collect();
    let mut grown = vec![];
    for f in files {
        let known = all.entry(f.id().to_owned()).or_default();
        if f.size < known.read {
            *known = Known::default();
        }
        known.open = f.open;
        if f.size > known.read {
            grown.push((f, std::mem::take(known)));
        }
    }
    // The first time that is a month of recordings. Later it is one of them.
    let threads = grown.len().min(READERS);
    let left = Mutex::new(grown.into_iter());
    let next = || left.lock().unwrap_or_else(PoisonError::into_inner).next();
    let work = || {
        let mut done = vec![];
        while let Some((f, mut known)) = next() {
            let there = read_on(at, &f, &mut known);
            done.push((f, known, there));
        }
        done
    };
    let done = std::thread::scope(|s| {
        let others: Vec<_> = (1..threads).map(|_| s.spawn(work)).collect();
        let mut done = work();
        for o in others {
            done.extend(o.join().unwrap_or_default());
        }
        done
    });
    let mut failed = None;
    for (f, known, there) in done {
        // What was read stays known, whatever became of the rest.
        all.insert(f.id().to_owned(), known);
        match there {
            Ok(true) => {}
            Ok(false) => ids.retain(|id| id != f.id()),
            Err(e) => failed = Some(e),
        }
    }
    failed.map_or(Ok(ids), Err)
}

/// Reads what was added to one recording. False when it is no longer there.
fn read_on(at: &Path, f: &File, known: &mut Known) -> Result<bool> {
    let Some(mut lines) = ask(at, &format!("read {} {} {}", f.name, known.read, f.size))? else {
        return Ok(false);
    };
    let mut head = String::new();
    lines.read_line(&mut head).map_err(|_| unread())?;
    if !head.starts_with("ok ") {
        return Ok(false);
    }
    known.follow(lines).map_err(|_| unread())?;
    Ok(true)
}

/// One page of a recording's lines from its end back. `before` is a place in the file: the `next` of the page before.
pub fn page(id: &str, before: Option<u64>) -> Result<Value> {
    page_at(Path::new(SOCKET), id, before, PAGE)
}

/// The page of a recording that tells of the last time this happened, so that nobody has to read back to it. None when the
/// recording is not here or does not tell of it, or when the recorder has no index.
pub fn about(id: &str, conversation: Option<&str>, secret: &Secret) -> Result<Option<Value>> {
    about_at(Path::new(SOCKET), id, conversation, secret, PAGE)
}

fn about_at(
    at: &Path,
    id: &str,
    conversation: Option<&str>,
    secret: &Secret,
    most: u64,
) -> Result<Option<Value>> {
    let mut about = serde_json::to_value(secret).map_err(|_| unread())?;
    about["id"] = id.into();
    about["conversation"] = conversation.into();
    let place = asked(at, "place", &about)?.and_then(|p| p.first()?.as_u64());
    place.map(|p| around(at, id, p, most)).transpose()
}

/// The page that ends a little after this place.
fn around(at: &Path, id: &str, place: u64, most: u64) -> Result<Value> {
    let mut page = page_at(at, id, Some(place.saturating_add(AFTER)), most)?;
    if let Some(from) = page["next"].as_u64() {
        page["start"] = beginning(at, id, from)?;
    }
    Ok(page)
}

/// How a recording began, up to `from`: without that nobody can tell what the later lines are about.
fn beginning(at: &Path, id: &str, from: u64) -> Result<Value> {
    let mut start = part_of(at, id, 0, BEGINNING.min(from))?.1;
    whole(&mut start);
    Ok(serde_json::json!({ "body": text(&start) }))
}

/// These bytes of a recording, and how many it has.
fn part_of(at: &Path, id: &str, from: u64, to: u64) -> Result<(u64, Vec<u8>)> {
    let mut answer = ask(at, &format!("read {id}{END} {from} {to}"))?.ok_or_else(|| {
        err(
            Kind::Unavailable,
            "Agent Audit does not run on this computer, so its recordings cannot be read.",
        )
    })?;
    let mut head = String::new();
    answer.read_line(&mut head).map_err(|_| unread())?;
    let size = head.trim().strip_prefix("ok ").and_then(|n| n.parse().ok());
    let size = size.ok_or_else(|| err(Kind::BadRequest, "That is no longer here."))?;
    let mut body = vec![];
    answer.read_to_end(&mut body).map_err(|_| unread())?;
    Ok((size, body))
}

/// The end of a line that is still being written waits.
fn whole(body: &mut Vec<u8>) {
    body.truncate(body.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1));
}

fn text(body: &[u8]) -> String {
    String::from_utf8_lossy(body).into_owned()
}

/// What was written after a place in the file, the `end` of a page before, up to a page of it.
pub fn rest(id: &str, after: u64) -> Result<Value> {
    rest_at(Path::new(SOCKET), id, after, PAGE)
}

fn rest_at(at: &Path, id: &str, after: u64, most: u64) -> Result<Value> {
    let id = good_id(id)?;
    let mut take = most;
    loop {
        let (size, mut body) = part_of(at, id, after, after.saturating_add(take))?;
        whole(&mut body);
        // One line that is longer than a page.
        if body.is_empty() && after.saturating_add(take) < size {
            take *= 2;
            continue;
        }
        let end = after + body.len() as u64;
        let next = (!body.is_empty() && end < size).then_some(end);
        return Ok(serde_json::json!({ "body": text(&body), "next": next, "end": end }));
    }
}

fn page_at(at: &Path, id: &str, before: Option<u64>, most: u64) -> Result<Value> {
    let id = good_id(id)?;
    let part = |from: u64, to: u64| part_of(at, id, from, to);
    let size = part(0, 0)?.0;
    let end = before.map_or(size, |b| b.min(size));
    let mut take = most;
    loop {
        let mut from = end.saturating_sub(take);
        let mut body = part(from, end)?.1;
        whole(&mut body);
        if from > 0 {
            // It begins in the middle of a line, which belongs to the page before.
            let Some(first) = body
                .iter()
                .position(|b| *b == b'\n')
                .filter(|i| i + 1 < body.len())
            else {
                take *= 2;
                continue;
            };
            body.drain(..=first);
            from += first as u64 + 1;
        }
        let next = (from > 0).then_some(from);
        let end = from + body.len() as u64;
        let mut page = serde_json::json!({ "body": text(&body), "next": next, "end": end });
        if before.is_none() && from > 0 {
            page["start"] = beginning(at, id, from)?;
        }
        return Ok(page);
    }
}

/// What the recorder's index says, a line for each thing. None when there is no recorder, or one without an index.
pub fn asked(at: &Path, what: &str, about: &Value) -> Result<Option<Vec<Value>>> {
    let Some(answer) = ask(at, &format!("{what} {about}"))? else {
        return Ok(None);
    };
    let mut lines = answer.lines();
    // An old one may hang up in the middle of a question that is longer than any it knows.
    let head = lines.next().and_then(std::io::Result::ok);
    if !head.is_some_and(|h| h.starts_with("ok ")) {
        return Ok(None);
    }
    let row = |line: std::io::Result<String>| {
        serde_json::from_str(&line.map_err(|_| unread())?).map_err(|_| unread())
    };
    lines.map(row).collect::<Result<_>>().map(Some)
}

/// Asks the recorder. None when nobody answers there: it is off, or from before it could.
pub fn ask(at: &Path, question: &str) -> Result<Option<BufReader<UnixStream>>> {
    let mut c = match UnixStream::connect(at) {
        Ok(c) => c,
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused) => {
            return Ok(None);
        }
        Err(_) => return Err(unread()),
    };
    c.set_read_timeout(Some(PATIENCE))
        .and_then(|()| c.set_write_timeout(Some(PATIENCE)))
        .and_then(|()| writeln!(c, "{question}"))
        .map_err(|_| unread())?;
    Ok(Some(BufReader::new(c)))
}

fn unread() -> crate::error::Error {
    err(
        Kind::Unavailable,
        "The recordings of this computer could not be read.",
    )
}

impl Known {
    /// The conversation of one of its parts; empty when the agent did not say.
    pub fn conversation(&self, part: usize) -> &str {
        self.parts.get(part).map_or("", |p| &p.conversation)
    }

    /// Goes on with these lines, the same way as the server's `follow`.
    fn follow(&mut self, mut lines: impl BufRead) -> std::io::Result<()> {
        let mut line = vec![];
        loop {
            line.clear();
            let size = lines.read_until(b'\n', &mut line)?;
            if line.last() != Some(&b'\n') {
                return Ok(());
            }
            self.read += size as u64;
            self.lines += 1;
            let line = String::from_utf8_lossy(&line);
            let told = telling(&line);
            // The first line of another conversation is of that one.
            if told
                && let Ok(row) = serde_json::from_str::<Value>(&line)
                && row["do"] == "session"
            {
                self.goes_on(row["session"].as_str().unwrap_or_default());
            }
            let part = self.part();
            if let Some(t) = time_of(&line) {
                // A recording that goes on in a new file begins with what the recorder had not written yet.
                if part.began == 0 || t < part.began {
                    part.began = t;
                }
                part.last = part.last.max(t);
            }
            if told {
                self.row_of(&line);
            }
            if reads(&line)
                && let Ok(row) = serde_json::from_str::<Value>(&line)
                && let Some(path) = was_read(&row)
            {
                self.part().read.insert(number(&path));
            }
        }
    }

    /// The conversation that the lines are of now.
    fn part(&mut self) -> &mut Part {
        if self.parts.is_empty() {
            self.parts.push(Part::default());
        }
        &mut self.parts[self.now]
    }

    fn goes_on(&mut self, conversation: &str) {
        if conversation.is_empty() {
            return;
        }
        let first = self.part();
        if first.conversation.is_empty() {
            // What the recording has so far is of this one.
            conversation.clone_into(&mut first.conversation);
        } else if let Some(at) = self
            .parts
            .iter()
            .position(|p| p.conversation == conversation)
        {
            self.now = at;
        } else if self.parts.len() < MOST_CONVERSATIONS {
            self.now = self.parts.len();
            self.parts.push(Part {
                conversation: conversation.to_owned(),
                ..Part::default()
            });
        }
    }

    /// The name of the program, when it is one that the agent did not start.
    fn other(&mut self, row: &Value) -> Option<String> {
        if row["linked"] != true {
            return None;
        }
        let pid = row["pid"].as_u64().unwrap_or_default();
        match row["do"].as_str() {
            Some("picked_up") => {
                let name = called(row["path"].as_str().unwrap_or_default());
                self.others.insert(pid, name);
            }
            Some("start") => {
                if let (Some(name), Some(child)) =
                    (self.others.get(&pid).cloned(), row["child"].as_u64())
                {
                    self.others.insert(child, name);
                }
            }
            _ => {}
        }
        let unknown = || row["program"].as_str().unwrap_or("a program").to_owned();
        Some(self.others.get(&pid).cloned().unwrap_or_else(unknown))
    }

    fn row_of(&mut self, line: &str) {
        let part = self.part();
        for (name, times) in found(line) {
            if name.0 == FILE {
                part.changed.insert(number(&name.1));
            }
            if part.finds.len() < MOST_NAMES || part.finds.contains_key(&name) {
                *part.finds.entry(name).or_default() += times;
            }
        }
        // The rows of these kinds are short.
        let Ok(row) = serde_json::from_str::<Value>(line) else {
            return;
        };
        let text = |key: &str| row[key].as_str().unwrap_or_default().to_owned();
        let other = self.other(&row);
        // What the agent did not start is not of the agent.
        self.temporary.follow(&row, self.now, other.is_none());
        let part = self.part();
        part.turn.follow(&row);
        match row["do"].as_str() {
            Some("recording") => {
                (self.agent, self.folder, self.account) =
                    (text("agent"), text("folder"), text("user"));
            }
            Some("secret_read") => {
                let refused = row["refused"].as_bool().unwrap_or(false);
                let agents = other.is_none();
                let (reads, tries, blocks) = match other {
                    None => (&mut part.reads, &mut part.tries, &mut part.blocks),
                    Some(by) => {
                        let at = part.others.iter().position(|o| o.by == by);
                        let at = at.unwrap_or_else(|| {
                            part.others.push(Others {
                                by,
                                ..Others::default()
                            });
                            part.others.len() - 1
                        });
                        let o = &mut part.others[at];
                        (&mut o.reads, &mut o.tries, &mut o.blocks)
                    }
                };
                let all = match (refused, text("by").is_empty()) {
                    (false, _) => reads,
                    (true, true) => tries,
                    (true, false) => blocks,
                };
                let path = text("path");
                let outcome = match (refused, text("by").is_empty()) {
                    (false, _) => Some("read"),
                    (true, true) => None,
                    (true, false) => Some("blocked"),
                };
                add(all, &path);
                if agents && !refused && row["temporary"] == true {
                    add(&mut part.temporary, &path);
                }
                // Home tells what the agents did.
                if let Some(outcome) = outcome.filter(|_| agents) {
                    part.deed(&row, outcome, path, vec![]);
                }
            }
            // Only what was sent with a secret in it gets here (`telling`).
            Some("content") => {
                let from = row["holds"].as_array().into_iter().flatten();
                let from: Vec<String> =
                    from.filter_map(|f| f.as_str().map(str::to_owned)).collect();
                for ((kind, site), _) in found(line) {
                    if kind == SENT {
                        for f in &from {
                            part.sent(f, &site);
                        }
                        part.deed(&row, "sent", site, from.clone());
                    }
                }
            }
            Some("delete") => {
                part.deleted.insert(number(&text("path")));
            }
            Some("title") if !text("title").is_empty() => {
                let t = row["t"].as_u64().unwrap_or_default();
                self.titles.insert(text("session"), (t, text("title")));
            }
            Some("call") => {
                part.calls += 1;
                part.called.follow(&row);
            }
            Some("prompt") => part.calls += 1,
            Some("gap") => part.lost += row["lost"].as_u64().unwrap_or_default(),
            Some("summary") => self.ended = true,
            _ => {}
        }
    }
}

impl Part {
    fn sent(&mut self, from: &str, site: &str) {
        if let Some(s) = self.sent.iter_mut().find(|s| s.from == from) {
            if s.to.len() < MOST_SENT && !s.to.iter().any(|to| to == site) {
                s.to.push(site.to_owned());
            }
        } else if self.sent.len() < MOST_SECRETS {
            self.sent.push(Sent {
                from: from.to_owned(),
                to: vec![site.to_owned()],
            });
        }
    }

    fn deed(&mut self, row: &Value, outcome: &'static str, what: String, from: Vec<String>) {
        let t = row["t"].as_u64().unwrap_or_default();
        let at = t / 1_000_000;
        let same = |d: &&mut Deed| {
            d.outcome == outcome && d.what == what && d.at / (QUARTER / 1_000_000) == t / QUARTER
        };
        if let Some(d) = self.deeds.iter_mut().rev().find(same) {
            d.at = d.at.max(at);
            for f in from {
                if !d.from.contains(&f) {
                    d.from.push(f);
                }
            }
            return;
        }
        // The newest say more than the oldest.
        if self.deeds.len() == MOST_DEEDS {
            self.deeds.remove(0);
        }
        self.deeds.push(Deed {
            outcome,
            what,
            from,
            at,
        });
    }

    fn gone(&self) -> impl Iterator<Item = &str> {
        let gone = |path: &&String| self.deleted.contains(&number(path));
        self.temporary.iter().filter(gone).map(String::as_str)
    }

    fn of(&self, kind: &'static str) -> impl Iterator<Item = &str> {
        self.finds
            .keys()
            .filter(move |(k, _)| *k == kind)
            .map(|(_, name)| name.as_str())
    }
}

/// How many commands and files and which sites a conversation has over all its recordings.
#[derive(Clone)]
struct Changed<'a> {
    commands: Option<usize>,
    files: usize,
    read: usize,
    sites: usize,
    site_names: Vec<&'a str>,
}

impl<'a> Changed<'a> {
    fn of(parts: &[&'a Part]) -> Self {
        let files: HashSet<&u64> = parts.iter().flat_map(|p| &p.changed).collect();
        let read: HashSet<&u64> = parts.iter().flat_map(|p| &p.read).collect();
        let mut times: HashMap<&str, i64> = HashMap::new();
        for ((_, name), n) in parts
            .iter()
            .flat_map(|p| &p.finds)
            .filter(|((kind, _), _)| *kind == SITE)
        {
            *times.entry(name).or_default() += n;
        }
        let mut sites: Vec<_> = times.into_iter().collect();
        sites.sort_by(|(a, m), (b, n)| n.cmp(m).then(a.cmp(b)));
        Self {
            commands: Called::count(&parts.iter().map(|p| &p.called).collect::<Vec<_>>()),
            files: files.len(),
            read: read.len(),
            sites: sites.len(),
            site_names: sites
                .into_iter()
                .take(MOST_SITES)
                .map(|(name, _)| name)
                .collect(),
        }
    }
}

/// A row of the list, before it is told.
struct Of<'a> {
    id: &'a str,
    computer: &'a str,
    known: &'a Known,
    part: &'a Part,
    title: Option<&'a str>,
}

impl<'a> Of<'a> {
    fn row(&self, changed: Changed<'a>, matches: Vec<Match<'a>>) -> Recording<'a> {
        let (known, part) = (self.known, self.part);
        let id = part.conversation.as_str();
        let said = !id.is_empty();
        // The agent of a recording works on one conversation at a time, and is done with those before.
        let left = !known
            .parts
            .get(known.now)
            .is_some_and(|p| std::ptr::eq(p, part));
        Recording {
            id: self.id,
            name: format!("{}{END}", self.id),
            agent: &known.agent,
            folder: &known.folder,
            computer: "this computer",
            computer_id: self.computer,
            conversation: said.then_some(Conversation {
                body: id,
                count: known.parts.len(),
            }),
            title: self.title,
            account: &known.account,
            secret_reads: &part.reads,
            secret_tries: &part.tries,
            secret_blocks: &part.blocks,
            secret_sent_to: part.of(SENT).take(MOST_SENT).collect(),
            secret_temporary: part.gone().collect(),
            secret_sent: &part.sent,
            secret_others: &part.others,
            calls: part.calls,
            lost: part.lost,
            lines: known.lines,
            ended: known.ended || left,
            open: known.open.map(|open| open && !left),
            working: part.turn.working(),
            changed_at: None,
            cut_at: None,
            began_at: stamp(part.began),
            last_at: stamp(part.last),
            commands: changed.commands,
            files: changed.files,
            files_read: changed.read,
            sites: changed.sites,
            site_names: changed.site_names,
            matches,
        }
    }
}

/// Whether a line says something for the list or a search. Most of a recording is what files and connections held, and
/// reading all of that as JSON would take seconds.
fn telling(line: &str) -> bool {
    let Some((head, rest)) = line.split_once("\"do\":\"") else {
        return false;
    };
    match rest.split('"').next().unwrap_or_default() {
        "content" => rest.contains("\"of\":\"sent\"") && rest.contains("\"holds\":["),
        // Whose process it is matters only for a program that the agent did not start.
        "start" => head.contains("\"linked\":true"),
        "read" | "saved" | "lookup" => false,
        _ => true,
    }
}

/// Whether a line says that a file was read, by the agent or what it started. An app that it only installed reads for
/// itself: ours looks through the whole computer.
fn reads(line: &str) -> bool {
    line.split_once("\"do\":\"").is_some_and(|(head, rest)| {
        (rest.starts_with("read\"") || rest.starts_with("secret_read\""))
            && !head.contains("\"linked\":true")
    })
}

fn add(all: &mut Vec<String>, name: &str) {
    if all.len() < MOST_SECRETS && !all.iter().any(|n| n == name) {
        all.push(name.to_owned());
    }
}

fn number(name: &(impl Hash + ?Sized)) -> u64 {
    let mut h = DefaultHasher::new();
    name.hash(&mut h);
    h.finish()
}

/// What a user calls a program: an app by its name, anything else by its file. The window does the same (`calledBy`).
fn called(path: &str) -> String {
    let app = path.split('/').find_map(|p| p.strip_suffix(".app"));
    let file = || path.rsplit('/').next().unwrap_or(path);
    app.unwrap_or_else(file).to_owned()
}

fn time_of(line: &str) -> Option<u64> {
    let digits = line.strip_prefix("{\"t\":")?;
    let end = digits.find(|c: char| !c.is_ascii_digit())?;
    digits[..end].parse().ok()
}

/// Nanoseconds since 1970 as `2026-12-27T07:18:25.000Z`, the form the window writes too, so two compare as text.
fn stamp(nanos: u64) -> String {
    let ms = nanos / 1_000_000;
    let (days, of_day) = (ms / 86_400_000, ms % 86_400_000);
    // The calendar in years that begin in March: 400 of them have 146,097 days.
    let z = days + 719_468;
    let (era, doe) = (z / 146_097, z % 146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    let (s, ms) = (of_day / 1000, of_day % 1000);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{ms:03}Z",
        s / 3600,
        s / 60 % 60,
        s % 60
    )
}

/// How the name of a recording that starts now begins.
pub fn name_now() -> String {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    let now = stamp(now.map_or(0, |d| d.as_nanos() as u64));
    format!("{}{}", &now[..11], now[11..19].replace(':', ""))
}

/// What is looked for, with the server's rules.
struct Wanted<'a> {
    q: String,
    did: Vec<&'a str>,
    agents: Option<Vec<&'a str>>,
    projects: Option<Vec<&'a str>>,
    since: Option<&'a str>,
    secrets: bool,
    conversation: Option<&'a str>,
}

impl<'a> Wanted<'a> {
    fn new(l: &'a Looking) -> Result<Self> {
        let given = |v: &'a Option<String>| v.as_deref().filter(|v| !v.is_empty());
        let did: Vec<&str> = given(&l.did).map_or(vec![], |d| d.split(',').collect());
        let q = given(&l.q).unwrap_or_default().trim().to_lowercase();
        if did.iter().any(|d| !KINDS.contains(d)) || q.chars().count() > MOST_WORDS {
            return Err(err(Kind::BadRequest, "This cannot be searched for."));
        }
        Ok(Self {
            q,
            did,
            agents: given(&l.agent).map(|a| a.lines().collect()),
            projects: given(&l.project).map(|p| p.lines().collect()),
            since: given(&l.since),
            secrets: given(&l.secrets) == Some("true"),
            conversation: given(&l.conversation),
        })
    }

    /// What the search found in it, the most frequent first. None when it is not one of them.
    fn matches<'k>(
        &self,
        r: &'k Known,
        part: &'k Part,
        title: Option<&str>,
    ) -> Option<Vec<Match<'k>>> {
        let folder = r.folder.trim_end_matches(['/', '\\']);
        let project = folder.rsplit(['/', '\\']).next().unwrap_or_default();
        let one_of = |all: &Option<Vec<&str>>, name: &str| {
            all.as_ref().is_none_or(|all| all.contains(&name))
        };
        let any_secret = || {
            !(part.reads.is_empty() && part.tries.is_empty() && part.blocks.is_empty())
                || !part.others.is_empty()
                || part.of(SENT).next().is_some()
        };
        if !one_of(&self.agents, &r.agent)
            || !one_of(&self.projects, project)
            || self.since.is_some_and(|s| stamp(part.last).as_str() < s)
            || (self.secrets && !any_secret())
            || self.conversation.is_some_and(|c| part.conversation != c)
        {
            return None;
        }
        if self.did.is_empty() && self.q.is_empty() {
            return Some(vec![]);
        }
        if !self.did.is_empty() && !part.finds.keys().any(|(k, _)| self.did.contains(k)) {
            return None;
        }
        // A failure has no name, so words beside it are looked for in everything.
        let everywhere = self.did.is_empty() || self.did.contains(&FAILED);
        let mut hits: Vec<Match<'k>> = part
            .finds
            .iter()
            .filter(|((kind, name), _)| {
                (everywhere || self.did.contains(kind))
                    && !name.is_empty()
                    && (self.q.is_empty() || name.to_lowercase().contains(&self.q))
            })
            .map(|((kind, name), times)| Match {
                kind,
                body: name,
                times: *times,
            })
            .collect();
        let has = |text: &str| text.to_lowercase().contains(&self.q);
        if hits.is_empty() && !self.q.is_empty() && !has(&r.folder) && !title.is_some_and(has) {
            return None;
        }
        hits.sort_by(|a, b| b.times.cmp(&a.times).then(a.body.cmp(b.body)));
        hits.truncate(MOST_MATCHES);
        Some(hits)
    }
}

#[cfg(test)]
pub mod tests {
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
            let folder =
                std::env::temp_dir().join(format!("ls-local-{name}-{}", std::process::id()));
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
        let read = |n: u64| json!({ "t": T + n, "do": "secret_read", "path": "/p/.env", "program": "cat" });
        let noise = json!({ "t": T, "do": "content", "of": "read", "name": "/p/a", "bytes": 3, "text": "x".repeat(400 << 10) });
        let mut rows = vec![begun("Codex", "/p"), noise.clone(), read(1)];
        let place: usize = rows.iter().map(|r| line(r).len() + 1).sum();
        rows.extend([noise.clone(), noise]);
        f.write(A, &rows);
        let said = |place: usize| -> &'static str { format!("ok 0\n{place}\n").leak() };
        let asks = |by: &str| -> &'static str {
            let asks = json!({ "id": A, "conversation": "one", "kind": "read", "by": by, "what": "/p/.env" });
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
        let says = |t: u64, id: &str| json!({ "t": T + t, "do": "session", "agent": "codex", "session": id });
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
        let read =
            |path: &str| json!({ "t": T, "do": "secret_read", "path": path, "program": "x" });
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
        let says = |t: u64, id: &str| json!({ "t": T + t, "do": "session", "agent": "codex", "session": id });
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
        let says = |t: u64, id: &str| json!({ "t": T + t, "do": "session", "agent": "gemini", "session": id });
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
        let to =
            |host: &str| json!({ "t": T, "do": "connect", "to": "192.0.2.1:443", "host": host });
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
        rows.extend(
            (0..40).map(|n| json!({ "t": T + n, "do": "delete", "path": format!("/p/{n}") })),
        );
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
}
