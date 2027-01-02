//! What the app shows of the recordings, in a database beside them, so that nobody reads a whole recording to know what is
//! in it. A recording itself stays the truth: its lines are chained, and this can be made again from them at any time.
//! So nothing here may stop the recorder: whatever is wrong with the database, it is made anew.
//!
//! It is in the administrator's folder like the recordings, because an agent runs as the user and could change it anywhere
//! else. It holds names, commands, times and places in the files. Never what a file or a connection held.
//!
//! One thread follows the files and writes. [`crate::asked`] answers from it.
use crate::{Fail, local, safe};
use agent_audit_core::names::{FILE, SENT, SITE, names_of, site, was_read};
use agent_audit_core::secret::is_temporary;
use rusqlite::{Connection, OpenFlags, OptionalExtension as _, params};
use serde_json::Value;
use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

mod reading;

use reading::*;

const NAME: &str = "index.sqlite";
/// Another number makes the database anew. Raise it with every change of [`TABLES`] or of what is put in them.
const VERSION: i64 = 5;
/// How much of a recording is put in at once: what a recorder that is killed does again.
const AT_ONCE: u64 = 32 << 20;
/// What is written within this time is put in together, while an app follows and while none does.
const SOON: Duration = Duration::from_secs(1);
const LATER: Duration = Duration::from_secs(5);
/// Steps of one temporary file, and characters of a command line: an agent's shell gets whole scripts.
const MOST_STEPS: u64 = 200;
const MOST_COMMAND: usize = 1_000;
/// One secret within this many nanoseconds is one entry: an agent opens a file again and again, and sends what it read with
/// every question. Every time zone's day begins at a multiple of it.
const QUARTER: u64 = 15 * 60 * 1_000_000_000;

/// Its app reads, saves and connects all the time, also while nobody asks it anything, so that it does something does not
/// say that it works. It tells what it is asked and what it answers.
pub const BUSY: &str = "Antigravity";

/// `recording.now`: the part that the next lines are of. A part is what a recording has of one conversation.
/// `part.changed`: the `state.revision` with which something last changed that the part's row says. `state.made` tells this
/// database from another one, whose revisions say nothing here.
/// `talk`: a conversation of an account, which can be in many recordings, with its counts ready: nobody counts them for an
/// answer. A part without a conversation has one of its own. `by_hook`, `by_log`, `by_model`: calls that ran a command, by
/// who told of them, and `calls` is how many told of any.
/// `seen`: what it can be found by (`agent_audit_core::names`), and the files that were read and deleted.
/// `listed`: the packed names of the files that were only counted. They stay packed, because a row for each would take ten
/// times the room, and a search unpacks them.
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
    asked INTEGER NOT NULL DEFAULT 0, lost INTEGER NOT NULL DEFAULT 0, told INTEGER, turn INTEGER,
    talk INTEGER NOT NULL DEFAULT 0, changed INTEGER NOT NULL DEFAULT 1
) STRICT;
CREATE INDEX part_recording ON part (recording);
CREATE INDEX part_conversation ON part (conversation);
CREATE INDEX part_talk ON part (talk);
CREATE INDEX part_changed ON part (changed);
CREATE TABLE talk (
    id INTEGER PRIMARY KEY, user TEXT NOT NULL, conversation TEXT NOT NULL, files INTEGER NOT NULL DEFAULT 0,
    files_read INTEGER NOT NULL DEFAULT 0, sites INTEGER NOT NULL DEFAULT 0, by_hook INTEGER NOT NULL DEFAULT 0,
    by_log INTEGER NOT NULL DEFAULT 0, by_model INTEGER NOT NULL DEFAULT 0, calls INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE UNIQUE INDEX talk_of ON talk (user, conversation) WHERE conversation <> '';
CREATE TABLE state (made TEXT NOT NULL, revision INTEGER NOT NULL) STRICT;
INSERT INTO state VALUES (lower(hex(randomblob(8))), 1);
CREATE TABLE seen (
    part INTEGER NOT NULL REFERENCES part ON DELETE CASCADE, kind TEXT NOT NULL, name TEXT NOT NULL,
    times INTEGER NOT NULL DEFAULT 1, PRIMARY KEY (part, kind, name)
) STRICT, WITHOUT ROWID;
CREATE TABLE listed (
    id INTEGER PRIMARY KEY, part INTEGER NOT NULL REFERENCES part ON DELETE CASCADE, names TEXT NOT NULL
) STRICT;
CREATE INDEX listed_part ON listed (part);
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
CREATE INDEX file_recording ON file (recording);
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

/// Counts a conversation anew, over all its parts. Every other change adds what is new.
const COUNT: &str = "
UPDATE talk SET
    files = (SELECT count(DISTINCT s.name) FROM part p JOIN seen s ON s.part = p.id WHERE p.talk = talk.id AND s.kind = 'file'),
    files_read = (SELECT count(DISTINCT s.name) FROM part p JOIN seen s ON s.part = p.id WHERE p.talk = talk.id AND s.kind = 'read'),
    sites = (SELECT count(DISTINCT s.name) FROM part p JOIN seen s ON s.part = p.id WHERE p.talk = talk.id AND s.kind = 'site'),
    (by_hook, by_log, by_model, calls) = (
        SELECT count(DISTINCT c.id) FILTER (WHERE c.command AND c.source NOT IN ('log', 'model')),
            count(DISTINCT c.id) FILTER (WHERE c.command AND c.source = 'log'),
            count(DISTINCT c.id) FILTER (WHERE c.command AND c.source = 'model'), count(*)
        FROM part p JOIN call c ON c.part = p.id WHERE p.talk = talk.id AND c.source <> 'answer')
WHERE id = ?";

/// Wakes the thread. None when it does not run, as in `run`.
static WAKE: Mutex<Option<SyncSender<()>>> = Mutex::new(None);
/// Whether somebody asked since the last look, who does not wait for more to come.
static ASKED: AtomicBool = AtomicBool::new(false);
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

/// The same for one who asks: another program of ours may have recorded something, and says nothing here.
pub fn asked() {
    ASKED.store(true, Ordering::Relaxed);
    wake();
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
        // Nothing is looked for on a timer: who writes, deletes or asks wakes this.
        if woken.recv().is_err() {
            return;
        }
        let began = Instant::now();
        loop {
            let hurry = local::followed() || ASKED.load(Ordering::Relaxed);
            let left = if hurry { SOON } else { LATER }.saturating_sub(began.elapsed());
            match woken.recv_timeout(left) {
                Err(RecvTimeoutError::Disconnected) => return,
                Err(RecvTimeoutError::Timeout) => break,
                Ok(()) => {}
            }
        }
        ASKED.store(false, Ordering::Relaxed);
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
                self.delete(*id)?;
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

    fn delete(&mut self, recording: i64) -> Result<(), Fail> {
        let t = self.db.transaction()?;
        let talks: Vec<i64> = t
            .prepare_cached("SELECT DISTINCT talk FROM part WHERE recording = ?")?
            .query_map([recording], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        t.execute("DELETE FROM recording WHERE id = ?", [recording])?;
        for talk in &talks {
            // Its other recordings count what they have without this one.
            if !without_parts(&t, *talk)? {
                t.prepare_cached(COUNT)?.execute([talk])?;
            }
        }
        changed(&t, recording, talks)?;
        t.commit()?;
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
                    talk: 0,
                    touched: BTreeSet::new(),
                    read: r.get(2)?,
                    begins: 0,
                    lines: r.get(3)?,
                    times: None,
                })
            })?;
        r.at_talk()?;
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
        let touched = std::mem::take(&mut r.touched);
        changed(&t, done.3, touched)?;
        t.commit()?;
        Ok(more)
    }
}

#[cfg(test)]
mod tests;
