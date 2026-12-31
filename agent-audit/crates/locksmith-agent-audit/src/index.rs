//! What the app shows of the recordings, in a database beside them, so that nobody reads a whole recording to know what is
//! in it. A recording itself stays the truth: its lines are chained, and this can be made again from them at any time.
//! So nothing here may stop the recorder: whatever is wrong with the database, it is made anew.
//!
//! It is in the administrator's folder like the recordings, because an agent runs as the user and could change it anywhere
//! else. It holds names, commands, times and places in the files. Never what a file or a connection held.
//!
//! One thread follows the files and writes. [`crate::asked`] answers from it.
use crate::{Fail, local, safe};
use agent_audit_core::names::{SENT, names_of, was_read};
use agent_audit_core::secret::is_temporary;
use rusqlite::{Connection, OpenFlags, OptionalExtension as _, params};
use serde_json::Value;
use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

const NAME: &str = "index.sqlite";
/// Another number makes the database anew. Raise it with every change of [`TABLES`] or of what is put in them.
const VERSION: i64 = 2;
/// How much of a recording is put in at once: what a recorder that is killed does again.
const AT_ONCE: u64 = 32 << 20;
/// Between two looks while an app follows, and while none does.
const SOON: Duration = Duration::from_millis(200);
const LATER: Duration = Duration::from_secs(5);
/// Steps of one temporary file, and characters of a command line: an agent's shell gets whole scripts.
const MOST_STEPS: u64 = 200;
const MOST_COMMAND: usize = 1_000;
/// One secret within this many nanoseconds is one entry: an agent opens a file again and again, and sends what it read with
/// every question. Every time zone's day begins at a multiple of it.
const QUARTER: u64 = 15 * 60 * 1_000_000_000;

/// `recording.now`: the part that the next lines are of. A part is what a recording has of one conversation.
/// `seen`: what it can be found by (`agent_audit_core::names`), and the files that were read and deleted.
/// `secret.place`: where the line ends that last tells of it.
/// `process`: what each one that runs now runs. `step`: what was done with a temporary file. It has the file's name while it
/// is there, and `file` once that got a secret; the steps of the others go with them. The step `content` says only how large
/// the file was, and where the line begins that has its text.
const TABLES: &str = "
CREATE TABLE recording (
    id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, user TEXT NOT NULL DEFAULT '', agent TEXT NOT NULL DEFAULT '',
    folder TEXT NOT NULL DEFAULT '', read INTEGER NOT NULL DEFAULT 0, lines INTEGER NOT NULL DEFAULT 0,
    ended INTEGER NOT NULL DEFAULT 0, now INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE TABLE part (
    id INTEGER PRIMARY KEY, recording INTEGER NOT NULL REFERENCES recording ON DELETE CASCADE,
    conversation TEXT NOT NULL DEFAULT '', began INTEGER NOT NULL DEFAULT 0, last INTEGER NOT NULL DEFAULT 0,
    asked INTEGER NOT NULL DEFAULT 0, lost INTEGER NOT NULL DEFAULT 0, told INTEGER, turn INTEGER
) STRICT;
CREATE INDEX part_recording ON part (recording);
CREATE INDEX part_conversation ON part (conversation);
CREATE TABLE seen (
    part INTEGER NOT NULL REFERENCES part ON DELETE CASCADE, kind TEXT NOT NULL, name TEXT NOT NULL,
    times INTEGER NOT NULL DEFAULT 1, PRIMARY KEY (part, kind, name)
) STRICT, WITHOUT ROWID;
CREATE TABLE call (
    part INTEGER NOT NULL REFERENCES part ON DELETE CASCADE, id TEXT NOT NULL, source TEXT NOT NULL,
    command INTEGER NOT NULL, waits INTEGER NOT NULL, PRIMARY KEY (part, id, source)
) STRICT, WITHOUT ROWID;
CREATE INDEX call_waits ON call (part) WHERE waits;
CREATE TABLE secret (
    id INTEGER PRIMARY KEY, part INTEGER NOT NULL REFERENCES part ON DELETE CASCADE, kind TEXT NOT NULL, by TEXT NOT NULL,
    what TEXT NOT NULL, quarter INTEGER NOT NULL, at INTEGER NOT NULL, place INTEGER NOT NULL,
    temporary INTEGER NOT NULL, UNIQUE (part, kind, by, what, quarter)
) STRICT;
CREATE TABLE sent (
    id INTEGER PRIMARY KEY, part INTEGER NOT NULL REFERENCES part ON DELETE CASCADE, source TEXT NOT NULL,
    site TEXT NOT NULL, quarter INTEGER NOT NULL, UNIQUE (part, site, quarter, source)
) STRICT;
CREATE TABLE program (
    recording INTEGER NOT NULL REFERENCES recording ON DELETE CASCADE, pid INTEGER NOT NULL, name TEXT NOT NULL,
    PRIMARY KEY (recording, pid)
) STRICT, WITHOUT ROWID;
CREATE TABLE title (
    recording INTEGER NOT NULL REFERENCES recording ON DELETE CASCADE, session TEXT NOT NULL, t INTEGER NOT NULL,
    title TEXT NOT NULL, PRIMARY KEY (recording, session)
) STRICT, WITHOUT ROWID;
CREATE INDEX title_session ON title (session);
CREATE TABLE made (
    recording INTEGER NOT NULL REFERENCES recording ON DELETE CASCADE, path TEXT NOT NULL, PRIMARY KEY (recording, path)
) STRICT, WITHOUT ROWID;
CREATE TABLE file (
    id INTEGER PRIMARY KEY, recording INTEGER NOT NULL REFERENCES recording ON DELETE CASCADE, part INTEGER NOT NULL,
    first TEXT NOT NULL, names TEXT NOT NULL, path TEXT NOT NULL, program TEXT NOT NULL, over INTEGER, moved_to TEXT
) STRICT;
CREATE INDEX file_there ON file (recording, path) WHERE over IS NULL;
CREATE TABLE file_secret (
    id INTEGER PRIMARY KEY, file INTEGER NOT NULL REFERENCES file ON DELETE CASCADE, name TEXT NOT NULL,
    kind TEXT NOT NULL, source TEXT NOT NULL, at INTEGER NOT NULL
) STRICT;
CREATE INDEX file_secret_file ON file_secret (file);
CREATE TABLE process (
    recording INTEGER NOT NULL REFERENCES recording ON DELETE CASCADE, pid INTEGER NOT NULL, name TEXT NOT NULL,
    command TEXT NOT NULL DEFAULT '', PRIMARY KEY (recording, pid)
) STRICT, WITHOUT ROWID;
CREATE TABLE step (
    id INTEGER PRIMARY KEY, recording INTEGER NOT NULL REFERENCES recording ON DELETE CASCADE,
    file INTEGER REFERENCES file ON DELETE CASCADE, path TEXT, did TEXT NOT NULL, at INTEGER NOT NULL, pid INTEGER NOT NULL,
    other TEXT, program TEXT NOT NULL DEFAULT '', command TEXT NOT NULL DEFAULT '', size INTEGER, place INTEGER
) STRICT;
CREATE INDEX step_path ON step (recording, path) WHERE path IS NOT NULL;
CREATE INDEX step_file ON step (file) WHERE file IS NOT NULL;
";

/// Wakes the thread. None when it does not run, as in `run`.
static WAKE: Mutex<Option<SyncSender<()>>> = Mutex::new(None);
/// Recordings that it has not read to their end yet.
static LEFT: AtomicUsize = AtomicUsize::new(0);

/// What happened before this moment is in the recordings. On a busy Mac that is minutes ago.
static HANDLED: AtomicU64 = AtomicU64::new(0);

pub fn handled(t: u64) {
    HANDLED.store(t, Ordering::Relaxed);
}

/// The same moment. None when nobody said.
pub fn handled_to() -> Option<u64> {
    Some(HANDLED.load(Ordering::Relaxed)).filter(|t| *t > 0)
}

pub fn left() -> usize {
    LEFT.load(Ordering::Relaxed)
}

/// Asks for a look at the recordings. False when nobody looks.
pub fn wake() -> bool {
    let wake = WAKE.lock().unwrap_or_else(PoisonError::into_inner);
    // It has one waiting already when this is full.
    wake.as_ref()
        .is_some_and(|w| !matches!(w.try_send(()), Err(TrySendError::Disconnected(()))))
}

/// Something was added to a recording of this account. Who follows hears of it once it is in the database.
pub fn news(user: &str) {
    if !wake() {
        local::tell(user, local::WRITTEN);
    }
}

/// Follows the recordings in this folder for as long as this program runs.
pub fn start(folder: PathBuf) {
    let (wake, woken) = sync_channel(1);
    *WAKE.lock().unwrap_or_else(PoisonError::into_inner) = Some(wake);
    std::thread::spawn(move || {
        local::after_the_agent();
        follow(&folder, &woken);
    });
}

fn follow(folder: &Path, woken: &Receiver<()>) {
    let mut index = None;
    let mut wrong: u32 = 0;
    loop {
        let look = |index: &mut Option<Index>| -> Result<(), Fail> {
            if index.is_none() {
                *index = Some(Index::open(folder)?);
            }
            let news = |users: &[String]| users.iter().for_each(|u| local::tell(u, local::WRITTEN));
            index.as_mut().map_or(Ok(()), |i| i.look(folder, news))
        };
        if let Err(e) = look(&mut index) {
            // What a crash left, or a full disk. The recordings are there, whatever this is.
            eprintln!("The index of the recordings is made again: {e}");
            index = None;
            remove(folder);
            local::tell_all(local::WRITTEN);
            wrong = (wrong + 1).min(7);
            std::thread::sleep(LATER * 2_u32.pow(wrong));
            continue;
        }
        wrong = 0;
        std::thread::sleep(SOON);
        // Without anybody who follows, now and then is enough. One who begins to wakes this too.
        let until = Instant::now() + LATER;
        while !until.saturating_duration_since(Instant::now()).is_zero() {
            match woken.recv_timeout(until.saturating_duration_since(Instant::now())) {
                Ok(()) if local::followed() => break,
                Err(RecvTimeoutError::Disconnected) => return,
                _ => {}
            }
        }
    }
}

fn remove(folder: &Path) {
    for end in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(folder.join(format!("{NAME}{end}")));
    }
}

/// How much room it takes.
pub fn room(folder: &Path) -> u64 {
    let size = |end| std::fs::metadata(folder.join(format!("{NAME}{end}"))).map_or(0, |m| m.len());
    size("") + size("-wal")
}

/// For one answer. The thread writes meanwhile: an answer sees the database as it was when it began.
pub fn reader(folder: &Path) -> rusqlite::Result<Connection> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let db = Connection::open_with_flags(folder.join(NAME), flags)?;
    db.busy_timeout(Duration::from_secs(2))?;
    let version: i64 = db.pragma_query_value(None, "user_version", |r| r.get(0))?;
    if version == VERSION {
        Ok(db)
    } else {
        Err(rusqlite::Error::InvalidQuery)
    }
}

pub struct Index {
    db: Connection,
}

/// One recording while its lines are put in.
struct Reading<'a> {
    db: &'a Connection,
    id: i64,
    part: i64,
    read: u64,
    /// Where the line begins that is put in now.
    begins: u64,
    lines: u64,
    /// The first and the last time of `part` in the lines since it was written down.
    times: Option<(u64, u64)>,
}

impl Index {
    pub fn open(folder: &Path) -> Result<Self, Fail> {
        match Self::at(folder) {
            Ok(i) => Ok(i),
            Err(_) => {
                remove(folder);
                Self::at(folder)
            }
        }
    }

    fn at(folder: &Path) -> Result<Self, Fail> {
        // Below, no link is followed in the whole path, and `/var` is one on macOS.
        let path = folder.canonicalize()?.join(NAME);
        if std::fs::symlink_metadata(&path).is_err() {
            // Only an administrator reads it. SQLite gives its other files the same rights.
            agent_audit_core::store::create_private(&path)?;
        }
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let mut db = Connection::open_with_flags(&path, flags | OpenFlags::SQLITE_OPEN_NOFOLLOW)?;
        db.busy_timeout(Duration::from_secs(10))?;
        db.set_prepared_statement_cache_capacity(64);
        db.execute_batch(
            "PRAGMA auto_vacuum = INCREMENTAL; PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON; PRAGMA journal_size_limit = 16777216;",
        )?;
        let version: i64 = db.pragma_query_value(None, "user_version", |r| r.get(0))?;
        if version == 0 {
            let t = db.transaction()?;
            t.execute_batch(TABLES)?;
            t.pragma_update(None, "user_version", VERSION)?;
            t.commit()?;
        } else if version != VERSION {
            return Err("it is of another version".into());
        }
        Ok(Self { db })
    }

    /// Puts in what was added to the recordings since the last time, and takes out those that were deleted. `news` hears
    /// which accounts have some, after each recording.
    pub fn look(&mut self, folder: &Path, mut news: impl FnMut(&[String])) -> Result<(), Fail> {
        let mut there = vec![];
        for f in std::fs::read_dir(folder)?.flatten() {
            let name = f.file_name().to_string_lossy().into_owned();
            if crate::send::good_name(&name)
                && name.ends_with(".jsonl")
                && let Ok(m) = f.path().symlink_metadata()
                && m.is_file()
            {
                there.push((name, m.len()));
            }
        }
        let known: Vec<(i64, String, u64, String)> = {
            let mut all = self
                .db
                .prepare_cached("SELECT id, name, read, user FROM recording")?;
            let rows = all.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        let names: std::collections::HashMap<&str, u64> =
            there.iter().map(|(n, size)| (n.as_str(), *size)).collect();
        let mut fewer = BTreeSet::new();
        for (id, name, read, user) in &known {
            // One that is shorter than before is another one.
            if names.get(name.as_str()).is_none_or(|size| size < read) {
                self.db
                    .execute("DELETE FROM recording WHERE id = ?", [id])?;
                fewer.insert(user.clone());
            }
        }
        if !fewer.is_empty() {
            self.db.execute_batch("PRAGMA incremental_vacuum;")?;
            news(&fewer.into_iter().collect::<Vec<_>>());
        }
        let read: std::collections::HashMap<&str, u64> =
            known.iter().map(|k| (k.1.as_str(), k.2)).collect();
        there.retain(|(name, size)| read.get(name.as_str()).is_none_or(|read| read != size));
        // The newest first: that is what somebody looks at.
        there.sort_by(|a, b| b.0.cmp(&a.0));
        let grown = there.len();
        for (i, (name, size)) in there.iter().enumerate() {
            LEFT.store(grown - i, Ordering::Relaxed);
            while self.add(folder, name, *size, AT_ONCE)? {}
            let user = "SELECT user FROM recording WHERE name = ?";
            let user = self.db.query_row(user, [name], |r| r.get(0)).optional()?;
            LEFT.store(grown - i - 1, Ordering::Relaxed);
            news(user.as_slice());
        }
        Ok(())
    }

    /// Puts in the next lines of one recording, `most` bytes and the rest of a line. True when there are more.
    fn add(&mut self, folder: &Path, name: &str, size: u64, most: u64) -> Result<bool, Fail> {
        // It may be deleted by now.
        let Ok(mut file) = safe::open(&folder.join(name)) else {
            return Ok(false);
        };
        let t = self.db.transaction()?;
        t.prepare_cached("INSERT INTO recording (name) VALUES (?) ON CONFLICT DO NOTHING")?
            .execute([name])?;
        let mut r = t
            .prepare_cached("SELECT id, now, read, lines FROM recording WHERE name = ?")?
            .query_row([name], |r| {
                Ok(Reading {
                    db: &t,
                    id: r.get(0)?,
                    part: r.get(1)?,
                    read: r.get(2)?,
                    begins: 0,
                    lines: r.get(3)?,
                    times: None,
                })
            })?;
        let from = r.read;
        file.seek(SeekFrom::Start(from))?;
        let mut file = BufReader::with_capacity(1 << 18, file);
        let mut line = vec![];
        let mut whole = true;
        while whole && r.read < size && r.read - from < most {
            line.clear();
            let n = file.read_until(b'\n', &mut line)?;
            // The end of a line that is still being written waits.
            whole = line.last() == Some(&b'\n');
            if whole {
                r.begins = r.read;
                r.read += n as u64;
                r.lines += 1;
                r.line(&String::from_utf8_lossy(&line))?;
            }
        }
        let more = whole && r.read < size;
        r.keep_times()?;
        let done = (r.read, r.lines, r.part, r.id);
        t.prepare_cached("UPDATE recording SET read = ?, lines = ?, now = ? WHERE id = ?")?
            .execute(done)?;
        t.commit()?;
        Ok(more)
    }
}

impl Reading<'_> {
    fn run(&self, sql: &str, with: impl rusqlite::Params) -> rusqlite::Result<usize> {
        self.db.prepare_cached(sql)?.execute(with)
    }

    fn line(&mut self, line: &str) -> rusqlite::Result<()> {
        if self.part == 0 {
            self.part = self.new_part("")?;
        }
        let told = telling(line);
        let step = is_step(line);
        // Most lines say only when it was.
        let row = (told || step || reads(line)).then(|| serde_json::from_str::<Value>(line).ok());
        let row = row.flatten();
        // The first line of another conversation is of that one.
        if let Some(row) = row.as_ref().filter(|r| r["do"] == "session") {
            self.goes_on(row["session"].as_str().unwrap_or_default())?;
        }
        if let Some(t) = time_of(line) {
            let (first, last) = self.times.unwrap_or((t, t));
            // A recording that goes on in a new file begins with what the recorder had not written yet.
            self.times = Some((first.min(t), last.max(t)));
        }
        let Some(row) = row else { return Ok(()) };
        if step {
            // Before the file goes or gets its other name below.
            self.story(&row)?;
        }
        if told {
            self.row(&row)?;
        }
        if reads(line)
            && let Some(path) = was_read(&row)
        {
            self.seen("read", &path)?;
        }
        Ok(())
    }

    fn new_part(&self, conversation: &str) -> rusqlite::Result<i64> {
        let new = "INSERT INTO part (recording, conversation) VALUES (?, ?)";
        self.db
            .prepare_cached(new)?
            .insert(params![self.id, conversation])
    }

    fn keep_times(&mut self) -> rusqlite::Result<()> {
        let Some((first, last)) = self.times.take() else {
            return Ok(());
        };
        self.run(
            "UPDATE part SET began = iif(began = 0, ?1, min(began, ?1)), last = max(last, ?2) WHERE id = ?3",
            params![first, last, self.part],
        )?;
        Ok(())
    }

    fn goes_on(&mut self, conversation: &str) -> rusqlite::Result<()> {
        if conversation.is_empty() {
            return Ok(());
        }
        self.keep_times()?;
        let named = "UPDATE part SET conversation = ? WHERE recording = ? AND conversation = ''";
        // What the recording has so far is of this one.
        if self.run(named, params![conversation, self.id])? > 0 {
            return Ok(());
        }
        let had = "SELECT id FROM part WHERE recording = ? AND conversation = ?";
        let had = self
            .db
            .prepare_cached(had)?
            .query_row(params![self.id, conversation], |r| r.get(0))
            .optional()?;
        self.part = match had {
            Some(part) => part,
            None => self.new_part(conversation)?,
        };
        Ok(())
    }

    fn seen(&self, kind: &str, name: &str) -> rusqlite::Result<()> {
        self.run(
            "INSERT INTO seen (part, kind, name) VALUES (?, ?, ?) ON CONFLICT DO UPDATE SET times = times + 1",
            params![self.part, kind, name],
        )?;
        Ok(())
    }

    /// The name of the program, when it is one that the agent did not start.
    fn other(&self, row: &Value) -> rusqlite::Result<Option<String>> {
        if row["linked"] != true {
            return Ok(None);
        }
        let pid = row["pid"].as_u64().unwrap_or_default();
        let is = "INSERT OR REPLACE INTO program (recording, pid, name) VALUES (?, ?, ?)";
        let name = "SELECT name FROM program WHERE recording = ? AND pid = ?";
        let name = |pid: u64| {
            let mut name = self.db.prepare_cached(name)?;
            name.query_row(params![self.id, pid], |r| r.get::<_, String>(0))
                .optional()
        };
        match row["do"].as_str() {
            Some("picked_up") => {
                let name = called(row["path"].as_str().unwrap_or_default());
                self.run(is, params![self.id, pid, name])?;
            }
            Some("start") => {
                if let (Some(name), Some(child)) = (name(pid)?, row["child"].as_u64()) {
                    self.run(is, params![self.id, child, name])?;
                }
            }
            _ => {}
        }
        let unknown = || row["program"].as_str().unwrap_or("a program").to_owned();
        Ok(Some(name(pid)?.unwrap_or_else(unknown)))
    }

    fn row(&self, row: &Value) -> rusqlite::Result<()> {
        let text = |key: &str| row[key].as_str().unwrap_or_default();
        let t = row["t"].as_u64().unwrap_or_default();
        let names = names_of(row);
        for (kind, name) in &names {
            self.seen(kind, name)?;
        }
        let other = self.other(row)?;
        // What the agent did not start is not of the agent.
        self.temporary(row, t, other.is_none())?;
        match text("do") {
            "recording" => {
                self.run(
                    "UPDATE recording SET agent = ?, folder = ?, user = ? WHERE id = ?",
                    params![text("agent"), text("folder"), text("user"), self.id],
                )?;
            }
            "secret_read" => {
                let kind = match (row["refused"] == true, text("by").is_empty()) {
                    (false, _) => "read",
                    (true, true) => "denied",
                    (true, false) => "blocked",
                };
                let temporary = row["temporary"] == true;
                let by = other.as_deref().unwrap_or_default();
                self.secret(kind, by, text("path"), t, temporary)?;
            }
            // Only what was sent with a secret in it gets here (`telling`).
            "content" => {
                for (_, site) in names.iter().filter(|(kind, _)| *kind == SENT) {
                    self.secret("sent", "", site, t, false)?;
                    let from = row["holds"].as_array().into_iter().flatten();
                    for from in from.filter_map(Value::as_str) {
                        self.run(
                            "INSERT INTO sent (part, source, site, quarter) VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING",
                            params![self.part, from, site, t / QUARTER],
                        )?;
                    }
                }
            }
            "delete" if is_temporary(text("path")) => self.seen("deleted", text("path"))?,
            "title" if !text("title").is_empty() => {
                self.run(
                    "INSERT OR REPLACE INTO title (recording, session, t, title) VALUES (?, ?, ?, ?)",
                    params![self.id, text("session"), t, text("title")],
                )?;
            }
            "call" => self.call(row, t)?,
            "answer" => {
                self.run(
                    "UPDATE call SET waits = 0 WHERE part = ? AND id = ?",
                    params![self.part, text("id")],
                )?;
                self.run(
                    "INSERT INTO call (part, id, source, command, waits) VALUES (?, ?, 'answer', 0, 0) ON CONFLICT DO NOTHING",
                    params![self.part, text("id")],
                )?;
            }
            "prompt" => {
                self.run(
                    "UPDATE part SET asked = asked + 1 WHERE id = ?",
                    [self.part],
                )?;
                // What it still waited for was given up.
                self.forget()?;
            }
            "turn" => {
                let newer = self.run(
                    "UPDATE part SET told = ?1, turn = ?2 WHERE id = ?3 AND (told IS NULL OR told <= ?1)",
                    params![t, row["open"] == true, self.part],
                )?;
                if newer > 0 {
                    self.forget()?;
                }
            }
            "gap" => {
                let lost = row["lost"].as_u64().unwrap_or_default();
                self.run(
                    "UPDATE part SET lost = lost + ? WHERE id = ?",
                    params![lost, self.part],
                )?;
            }
            "summary" => {
                self.run("UPDATE recording SET ended = 1 WHERE id = ?", [self.id])?;
                self.run("DELETE FROM process WHERE recording = ?", [self.id])?;
                self.run(
                    "DELETE FROM step WHERE recording = ? AND path IS NOT NULL AND file IS NULL",
                    [self.id],
                )?;
            }
            _ => {}
        }
        Ok(())
    }

    fn forget(&self) -> rusqlite::Result<usize> {
        self.run(
            "UPDATE call SET waits = 0 WHERE part = ? AND waits",
            [self.part],
        )
    }

    /// The agent's hook and its session file both tell of a call, one of them late.
    fn call(&self, row: &Value, t: u64) -> rusqlite::Result<()> {
        let text = |key: &str| row[key].as_str().unwrap_or_default();
        self.run(
            "UPDATE part SET asked = asked + 1 WHERE id = ?",
            [self.part],
        )?;
        // Without an id, its moment tells it from the others, and nobody can say when it is answered.
        let (id, waits) = match text("id") {
            "" => (t.to_string(), false),
            id => (id.to_owned(), true),
        };
        let source = match text("source") {
            "" => "hook",
            source => source,
        };
        self.run(
            "INSERT INTO call (part, id, source, command, waits) SELECT ?1, ?2, ?3, ?4,
                ?5 AND NOT EXISTS (SELECT 1 FROM call WHERE part = ?1 AND id = ?2 AND source = 'answer')
                AND NOT EXISTS (SELECT 1 FROM part WHERE id = ?1 AND NOT turn AND told >= ?6)
             ON CONFLICT DO NOTHING",
            params![self.part, id, source, runs_commands(text("tool")), waits, t],
        )?;
        Ok(())
    }

    fn secret(
        &self,
        kind: &str,
        by: &str,
        what: &str,
        t: u64,
        temporary: bool,
    ) -> rusqlite::Result<()> {
        self.run(
            "INSERT INTO secret (part, kind, by, what, quarter, at, place, temporary) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT DO UPDATE SET at = max(at, excluded.at), place = excluded.place,
                temporary = max(temporary, excluded.temporary)",
            params![self.part, kind, by, what, t / QUARTER, t, self.read, temporary],
        )?;
        Ok(())
    }

    /// Follows the secrets that the agent left in temporary files. `agents`: the agent did this, or what it started.
    fn temporary(&self, row: &Value, t: u64, agents: bool) -> rusqlite::Result<()> {
        let text = |key: &str| row[key].as_str().unwrap_or_default();
        let path = text("path");
        let make = "INSERT OR IGNORE INTO made (recording, path) VALUES (?, ?)";
        let made = "DELETE FROM made WHERE recording = ? AND path = ?";
        let gone = "UPDATE file SET over = ?1, moved_to = ?2 WHERE recording = ?3 AND path = ?4 AND over IS NULL";
        match text("do") {
            "create" | "open_write" if agents && is_temporary(path) => {
                self.run(make, params![self.id, path])?;
            }
            "left_secrets" if agents => {
                let file = self.file(path, text("program"))?;
                // Now it is known which.
                self.run(
                    "DELETE FROM file_secret WHERE file = ? AND name = '' AND kind = '' AND source = ''",
                    [file],
                )?;
                for s in row["secrets"].as_array().into_iter().flatten() {
                    let text = |key: &str| s[key].as_str().unwrap_or_default();
                    self.left(file, [text("name"), text("kind"), text("from")], t)?;
                }
            }
            // A recorder from before it told their names says only that there were some.
            "secret_read" if agents && row["temporary"] == true && row["refused"] != true => {
                let is = "SELECT EXISTS (SELECT 1 FROM made WHERE recording = ? AND path = ?)";
                let mut is = self.db.prepare_cached(is)?;
                if is.query_row(params![self.id, path], |r| r.get(0))?
                    && self.there(path)?.is_none()
                {
                    let file = self.file(path, text("program"))?;
                    self.left(file, [""; 3], t)?;
                }
            }
            "delete" => {
                self.run(made, params![self.id, path])?;
                self.run(gone, params![t, None::<&str>, self.id, path])?;
            }
            "rename" => {
                let from = text("from");
                let stays = is_temporary(path);
                if self.run(made, params![self.id, from])? > 0 && stays {
                    self.run(make, params![self.id, path])?;
                }
                if stays {
                    self.run(
                        "UPDATE file SET path = ?1, names = json_insert(names, '$[#]', ?1)
                         WHERE recording = ?2 AND path = ?3 AND over IS NULL",
                        params![path, self.id, from],
                    )?;
                } else {
                    self.run(gone, params![t, path, self.id, from])?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn there(&self, path: &str) -> rusqlite::Result<Option<i64>> {
        let there = "SELECT id FROM file WHERE recording = ? AND path = ? AND over IS NULL";
        let mut there = self.db.prepare_cached(there)?;
        there
            .query_row(params![self.id, path], |r| r.get(0))
            .optional()
    }

    /// The temporary file with this name, as it is now.
    fn file(&self, path: &str, program: &str) -> rusqlite::Result<i64> {
        if let Some(file) = self.there(path)? {
            return Ok(file);
        }
        let new = "INSERT INTO file (recording, part, first, names, path, program)
                   VALUES (?1, ?2, ?3, json_array(?3), ?3, ?4)";
        let file = self
            .db
            .prepare_cached(new)?
            .insert(params![self.id, self.part, path, program])?;
        // What was done with it before it was known to have a secret.
        self.run(
            "UPDATE step SET file = ? WHERE recording = ? AND path = ? AND file IS NULL",
            params![file, self.id, path],
        )?;
        Ok(file)
    }

    /// Follows what each process runs, and what was done with each temporary file: one can get a secret at any time, and then
    /// the user asks for all of it.
    fn story(&self, row: &Value) -> rusqlite::Result<()> {
        let text = |key: &str| row[key].as_str().unwrap_or_default();
        let pid = row["pid"].as_u64().unwrap_or_default();
        let path = text("path");
        match text("do") {
            "start" => {
                self.run(
                    "INSERT OR REPLACE INTO process SELECT recording, ?, name, command FROM process
                     WHERE recording = ? AND pid = ?",
                    params![row["child"].as_u64().unwrap_or_default(), self.id, pid],
                )?;
            }
            "program" => {
                let name = path.rsplit('/').next().unwrap_or_default();
                self.run(
                    "INSERT OR REPLACE INTO process (recording, pid, name) VALUES (?, ?, ?)",
                    params![self.id, pid, name],
                )?;
            }
            "args" => {
                let args = row["args"].as_array().into_iter().flatten();
                let args: Vec<&str> = args.filter_map(Value::as_str).collect();
                let mut command = args.join(" ");
                if let Some((end, _)) = command.char_indices().nth(MOST_COMMAND) {
                    command.truncate(end);
                    command.push('…');
                }
                self.run(
                    "INSERT INTO process (recording, pid, name, command) VALUES (?, ?, '', ?)
                     ON CONFLICT DO UPDATE SET command = excluded.command",
                    params![self.id, pid, command],
                )?;
            }
            "end" => {
                self.run(
                    "DELETE FROM process WHERE recording = ? AND pid = ?",
                    params![self.id, pid],
                )?;
            }
            "create" => self.step(row, path, "created", None)?,
            "open_write" | "saved" => self.step(row, path, "written", None)?,
            "read" => self.step(row, path, "read", None)?,
            "content" => {
                let place = (!text("text").is_empty()).then_some(self.begins);
                self.held(row, text("name"), row["bytes"].as_u64(), place)?;
            }
            "delete" => {
                self.step(row, path, "deleted", None)?;
                self.closed(path)?;
            }
            "rename" => {
                let from = text("from");
                // What had this name before is no more.
                self.step(row, path, "deleted", None)?;
                self.closed(path)?;
                self.run(
                    "UPDATE file SET over = ? WHERE recording = ? AND path = ? AND over IS NULL",
                    params![row["t"].as_u64().unwrap_or_default(), self.id, path],
                )?;
                if is_temporary(from) {
                    self.step(row, from, "renamed", Some(path))?;
                } else {
                    self.step(row, path, "renamed", Some(path))?;
                }
                if is_temporary(path) {
                    self.run(
                        "UPDATE step SET path = ? WHERE recording = ? AND path = ?",
                        params![path, self.id, from],
                    )?;
                } else {
                    self.closed(from)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn step(
        &self,
        row: &Value,
        path: &str,
        did: &str,
        other: Option<&str>,
    ) -> rusqlite::Result<()> {
        if !is_temporary(path) {
            return Ok(());
        }
        let pid = row["pid"].as_u64().unwrap_or_default();
        let size = row["size"].as_u64();
        let last = "SELECT did, pid FROM step WHERE recording = ? AND path = ? AND did <> 'content' ORDER BY id DESC LIMIT 1";
        let last: Option<(String, u64)> = self
            .db
            .prepare_cached(last)?
            .query_row(params![self.id, path], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        // Of a file that nothing is known of, its end is nothing to tell.
        if did == "deleted" && last.is_none() && self.there(path)?.is_none() {
            return Ok(());
        }
        if size.is_some() {
            self.held(row, path, size, None)?;
        }
        // What is told in several rows is one thing: created, opened to write and saved.
        let same = last.is_some_and(|(was, by)| {
            by == pid && did != "renamed" && (was == did || was == "created" && did == "written")
        });
        if same {
            return Ok(());
        }
        let many = "SELECT count(*) FROM step WHERE recording = ? AND path = ?";
        let many: u64 = self
            .db
            .prepare_cached(many)?
            .query_row(params![self.id, path], |r| r.get(0))?;
        if many >= MOST_STEPS && did != "deleted" {
            return Ok(());
        }
        self.run(
            "INSERT INTO step (recording, file, path, did, at, pid, other, program, command)
             SELECT ?1, (SELECT id FROM file WHERE recording = ?1 AND path = ?2 AND over IS NULL), ?2, ?3, ?4, ?5, ?6,
                coalesce(max(name), ''), coalesce(max(command), '') FROM process WHERE recording = ?1 AND pid = ?5",
            params![self.id, path, did, row["t"].as_u64().unwrap_or_default(), pid, other],
        )?;
        Ok(())
    }

    /// How large a temporary file is now, and where its text is told, when it is.
    fn held(
        &self,
        row: &Value,
        path: &str,
        size: Option<u64>,
        place: Option<u64>,
    ) -> rusqlite::Result<()> {
        if !is_temporary(path) {
            return Ok(());
        }
        let new = "UPDATE step SET size = coalesce(?, size), place = coalesce(?, place)
                   WHERE recording = ? AND path = ? AND did = 'content'";
        if self.run(new, params![size, place, self.id, path])? == 0 {
            self.run(
                "INSERT INTO step (recording, file, path, did, at, pid, size, place)
                 SELECT ?1, (SELECT id FROM file WHERE recording = ?1 AND path = ?2 AND over IS NULL), ?2, 'content', ?3, 0, ?4, ?5",
                params![self.id, path, row["t"].as_u64().unwrap_or_default(), size, place],
            )?;
        }
        Ok(())
    }

    /// No file has this name any more, and the next one that gets it is another.
    fn closed(&self, path: &str) -> rusqlite::Result<()> {
        let with = params![self.id, path];
        self.run(
            "DELETE FROM step WHERE recording = ? AND path = ? AND file IS NULL",
            with,
        )?;
        self.run(
            "UPDATE step SET path = NULL WHERE recording = ? AND path = ?",
            with,
        )?;
        Ok(())
    }

    fn left(&self, file: i64, [name, kind, from]: [&str; 3], t: u64) -> rusqlite::Result<()> {
        self.run(
            "INSERT INTO file_secret (file, name, kind, source, at) VALUES (?, ?, ?, ?, ?)",
            params![file, name, kind, from, t],
        )?;
        Ok(())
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

/// Whether a line says what a process runs, or what was done with a temporary file. The name is looked at before the line is
/// read as JSON, because most files are none.
fn is_step(line: &str) -> bool {
    let Some((_, rest)) = line.split_once("\"do\":\"") else {
        return false;
    };
    // Within a text its quotes are escaped, so this is only found as a key.
    let of = |key: &str| {
        let name = rest.split_once(key).map_or("", |(_, name)| name);
        is_temporary(name.split('"').next().unwrap_or_default())
    };
    match rest.split('"').next().unwrap_or_default() {
        "start" | "program" | "args" | "end" => true,
        "create" | "open_write" | "saved" | "read" | "delete" => of("\"path\":\""),
        "rename" => of("\"path\":\"") || of("\"from\":\""),
        "content" => of("\"name\":\""),
        _ => false,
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

fn time_of(line: &str) -> Option<u64> {
    let digits = line.strip_prefix("{\"t\":")?;
    let end = digits.find(|c: char| !c.is_ascii_digit())?;
    digits[..end].parse().ok()
}

/// What a user calls a program: an app by its name, anything else by its file. The app's window does the same (`calledBy`).
fn called(path: &str) -> String {
    let app = path.split('/').find_map(|p| p.strip_suffix(".app"));
    let file = || path.rsplit('/').next().unwrap_or(path);
    app.unwrap_or_else(file).to_owned()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_folder_may_be_behind_a_link_and_the_index_may_not() {
        let d = tempfile::tempdir().unwrap();
        let (folder, link) = (d.path().join("kept"), d.path().join("link"));
        std::fs::create_dir(&folder).unwrap();
        std::os::unix::fs::symlink(&folder, &link).unwrap();
        drop(Index::open(&link).unwrap());
        assert!(reader(&link).is_ok());
        // What a link of that name points to stays as it is, and the link goes.
        let theirs = d.path().join("theirs");
        std::fs::write(&theirs, "x").unwrap();
        remove(&folder);
        std::os::unix::fs::symlink(&theirs, folder.join(NAME)).unwrap();
        drop(Index::open(&folder).unwrap());
        assert_eq!(std::fs::read_to_string(&theirs).unwrap(), "x");
        assert!(folder.join(NAME).symlink_metadata().unwrap().is_file());
    }

    #[test]
    fn who_follows_hears_once_it_is_in_the_index_and_a_broken_index_is_made_again() {
        let d = tempfile::tempdir().unwrap();
        let who = "only-index";
        let mut hears = local::hears(who);
        let (wake, woken) = sync_channel(1);
        let folder = d.path().to_owned();
        let thread = std::thread::spawn(move || follow(&folder, &woken));
        let mut heard = || {
            let until = Instant::now() + Duration::from_secs(20);
            while hears().is_empty() {
                assert!(Instant::now() < until);
                std::thread::sleep(Duration::from_millis(5));
            }
        };
        local::tests::recording(d.path(), "2026-12-27T100000-codex-1.jsonl", who);
        let _ = wake.try_send(());
        heard();
        let known = || -> i64 {
            let db = reader(d.path()).unwrap();
            let count = "SELECT count(*) FROM recording WHERE user = 'only-index'";
            db.query_row(count, [], |r| r.get(0)).unwrap()
        };
        assert_eq!(known(), 1);
        // The other tests have an index too, and the count is one for the whole program.
        let until = Instant::now() + Duration::from_secs(20);
        while left() > 0 {
            assert!(Instant::now() < until);
            std::thread::sleep(Duration::from_millis(1));
        }
        // Somebody with the rights to it took a table out.
        let db = Connection::open(d.path().join(NAME)).unwrap();
        db.execute_batch("PRAGMA foreign_keys = OFF; DROP TABLE part")
            .unwrap();
        drop(db);
        local::tests::recording(d.path(), "2026-12-27T100001-codex-2.jsonl", who);
        let until = Instant::now() + Duration::from_secs(40);
        while reader(d.path()).is_ok() {
            let _ = wake.try_send(());
            assert!(Instant::now() < until);
            std::thread::sleep(Duration::from_millis(5));
        }
        heard();
        while !reader(d.path()).is_ok_and(|_| known() == 2) {
            assert!(Instant::now() < until);
            std::thread::sleep(Duration::from_millis(50));
        }
        drop(wake);
        thread.join().unwrap();
    }
}
