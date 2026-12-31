//! What the app remembers of findings and recordings between two starts: one SQLite database in Locksmith's config folder that only the
//! user can read. It holds paths, names and times, never a key or anything made from one, nor where in a file one stands.
//!
//! It is not the recorder's `index.sqlite`. That one is the administrator's, is made again from the recordings, and is there
//! only while recording is on. This one is the user's, as the scan is.

use super::history::How;
use super::left::By;
use rusqlite::{Connection, ErrorCode, OptionalExtension as _, Transaction, params};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const NAME: &str = "findings.sqlite";
const VERSION: i64 = 3;

/// Times are milliseconds since 1970, but `file.modified`, which is compared, is in nanoseconds.
/// `finding`: one key in one file, open while `resolved` is null. `page` names its page in the window and is never used twice.
/// `file`: every file that was looked at. `read` is 0 for one that nothing is known of.
/// `scan`: when all was scanned last, and by which build of the app: a newer one may find more.
/// `dismissed`: secrets in temporary files, by their hash.
const TABLES: &str = "
CREATE TABLE finding (
    page INTEGER PRIMARY KEY AUTOINCREMENT, path TEXT NOT NULL, rule TEXT NOT NULL, name TEXT, since INTEGER NOT NULL,
    how TEXT CHECK (how IN ('moved', 'removed')), resolved INTEGER, CHECK ((how IS NULL) = (resolved IS NULL))
) STRICT;
CREATE INDEX finding_path ON finding (path);
CREATE TABLE file (
    path TEXT PRIMARY KEY, root TEXT NOT NULL, modified INTEGER, read INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE TABLE folder (name TEXT PRIMARY KEY) STRICT, WITHOUT ROWID;
CREATE TABLE scan (id INTEGER PRIMARY KEY CHECK (id = 1), at INTEGER NOT NULL, app INTEGER) STRICT;
CREATE TABLE dismissed (key TEXT PRIMARY KEY, at INTEGER NOT NULL) STRICT, WITHOUT ROWID;
";

/// Since version 2. What the user has looked at in the recordings: a mark is a recording and how much there was to see, in
/// the window's words.
const LOOKED: &str = "
CREATE TABLE looked (mark TEXT PRIMARY KEY, at INTEGER NOT NULL) STRICT, WITHOUT ROWID;
";
/// Since version 3. Secrets in temporary files, by their hash, that stood in their file for sure when the user opened it or had
/// them taken out. So one that is not found there any more was removed. `by`: how it was found.
/// `gone`: the time of the file, in nanoseconds, when it was seen to be without the secret.
const SOUGHT: &str = "
CREATE TABLE sought (
    key TEXT PRIMARY KEY, at INTEGER NOT NULL, by TEXT NOT NULL CHECK (by IN ('name', 'source', 'kind')), gone INTEGER
) STRICT, WITHOUT ROWID;
";
/// The list of recordings has at most a few hundred, so older marks are of no use.
const MARKS: usize = 500;
/// Far more than a mark has.
const MARK: usize = 300;

/// The files that were there before the database.
const FINDINGS: &str = "findings.json";
const FOLDERS: &str = "scanned-folders.json";
const DISMISSED: &str = "dismissed.json";

pub type Done<T> = rusqlite::Result<T>;

pub struct Store {
    pub(super) db: Connection,
    /// The database could not be used, so this one lasts as long as the app.
    lost: bool,
}

/// A file that was looked at.
#[derive(Debug, Clone)]
pub struct Seen {
    pub root: PathBuf,
    /// When it was last changed.
    pub modified: Option<SystemTime>,
    /// False for a binary, a large or an unreadable file: nothing is known of its keys.
    pub read: bool,
}

/// One in memory, that is gone with the app.
impl Default for Store {
    fn default() -> Self {
        let db = Connection::open_in_memory().expect("a database in memory");
        db.execute_batch(TABLES).expect("the tables");
        db.execute_batch(LOOKED).expect("the tables");
        Self { db, lost: false }
    }
}

impl Store {
    /// The app works without it too, and then forgets when it closes.
    pub fn at(config_dir: &Path) -> Self {
        Self::open(config_dir).unwrap_or_else(|_| Self::forgetful())
    }

    fn forgetful() -> Self {
        Self {
            lost: true,
            ..Self::default()
        }
    }

    pub fn open(config_dir: &Path) -> Done<Self> {
        let file = config_dir.join(NAME);
        let db = match connect(&file, config_dir) {
            // A broken one is an empty one.
            Err(e) if is_broken(&e) => {
                // First what an unfinished change left, which would be put into the new one.
                let _ = std::fs::remove_file(config_dir.join(format!("{NAME}-journal")));
                let _ = std::fs::remove_file(&file);
                connect(&file, config_dir)?
            }
            other => other?,
        };
        Ok(Self { db, lost: false })
    }

    /// What was asked, or nothing when it cannot be read.
    pub(super) fn ask<T: Default>(&self, question: impl FnOnce(&Connection) -> Done<T>) -> T {
        question(&self.db).unwrap_or_default()
    }

    /// Changes all of it or nothing. When that fails, such as on a full disk, the app goes on with one in memory.
    pub(super) fn change<T: Default>(&mut self, work: impl Fn(&Connection) -> Done<T>) -> T {
        let done = if self.db.is_autocommit() {
            self.db.unchecked_transaction().and_then(|t| {
                let done = work(&t)?;
                t.commit()?;
                Ok(done)
            })
        } else {
            work(&self.db)
        };
        done.unwrap_or_else(|_| {
            *self = Self::forgetful();
            work(&self.db).unwrap_or_default()
        })
    }

    /// Every change until [`Self::end`] is one.
    pub fn begin(&mut self) {
        if self.db.execute_batch("BEGIN IMMEDIATE").is_err() {
            *self = Self::forgetful();
        }
    }

    pub fn end(&mut self) {
        if !self.db.is_autocommit() && self.db.execute_batch("COMMIT").is_err() {
            *self = Self::forgetful();
        }
    }

    pub fn files(&self) -> Vec<(PathBuf, Seen)> {
        self.ask(|db| {
            let mut all = db.prepare_cached("SELECT path, root, modified, read FROM file")?;
            let all = all.query_map([], |r| Ok((path(r.get(0)?), seen(r, 1)?)))?;
            all.collect()
        })
    }

    pub fn file(&self, of: &Path) -> Option<Seen> {
        self.ask(|db| {
            db.prepare_cached("SELECT root, modified, read FROM file WHERE path = ?1")?
                .query_row([text(of)], |r| seen(r, 0))
                .optional()
        })
    }

    pub fn how_many_files(&self) -> usize {
        self.ask(|db| db.query_row("SELECT count(*) FROM file", [], |r| r.get(0)))
    }

    pub fn saw(&mut self, file: &Path, s: &Seen) {
        self.change(|db| {
            db.prepare_cached("INSERT OR REPLACE INTO file VALUES (?1, ?2, ?3, ?4)")?
                .execute(params![
                    text(file),
                    text(&s.root),
                    s.modified.and_then(nanos),
                    s.read
                ])
        });
    }

    pub fn forget_files(&mut self) {
        self.change(|db| db.execute("DELETE FROM file", []));
    }

    /// When all was scanned, if this build of the app did it.
    pub fn scanned(&self) -> Option<SystemTime> {
        let at: Option<u64> = self.ask(|db| {
            db.query_row("SELECT at FROM scan WHERE app IS ?1", [app()], |r| r.get(0))
                .optional()
        });
        at.map(|at| UNIX_EPOCH + Duration::from_millis(at))
    }

    pub fn was_scanned(&mut self, at: SystemTime) {
        let at = super::millis(at).unwrap_or(0);
        self.change(|db| {
            db.execute(
                "INSERT OR REPLACE INTO scan VALUES (1, ?1, ?2)",
                params![at, app()],
            )
        });
    }

    /// Folders of the home folder the user added, by name.
    pub fn folders(&self) -> Vec<String> {
        self.ask(|db| {
            let mut all = db.prepare_cached("SELECT name FROM folder")?;
            all.query_map([], |r| r.get(0))?.collect()
        })
    }

    /// The user is told when it is not kept, so this one may fail.
    pub fn add_folder(&self, name: &str, on: bool) -> Done<()> {
        if self.lost {
            return Err(rusqlite::Error::InvalidQuery);
        }
        let how = if on {
            "INSERT OR IGNORE INTO folder VALUES (?1)"
        } else {
            "DELETE FROM folder WHERE name = ?1"
        };
        self.db.execute(how, [name]).map(drop)
    }

    pub fn is_dismissed(&self, key: &str) -> bool {
        self.ask(|db| {
            db.prepare_cached("SELECT 1 FROM dismissed WHERE key = ?1")?
                .exists([key])
        })
    }

    /// `forget`: what was dismissed before this is in no recording any more.
    pub fn dismiss(&mut self, keys: &[&str], on: bool, now: u64, forget: u64) -> Done<()> {
        let t = self.db.transaction()?;
        for key in keys {
            if on {
                t.execute(
                    "INSERT OR REPLACE INTO dismissed VALUES (?1, ?2)",
                    params![key, now],
                )?;
            } else {
                t.execute("DELETE FROM dismissed WHERE key = ?1", [key])?;
            }
        }
        t.execute("DELETE FROM dismissed WHERE at < ?1", [forget])?;
        t.commit()
    }

    /// By what it was found in its file, and the time of that file when it was seen to be gone.
    pub fn sought(&self, key: &str) -> Option<(By, Option<i64>)> {
        let row: Option<(String, Option<i64>)> = self.ask(|db| {
            db.prepare_cached("SELECT by, gone FROM sought WHERE key = ?1")?
                .query_row([key], |r| Ok((r.get(0)?, r.get(1)?)))
                .optional()
        });
        let (by, gone) = row?;
        let by = By::ALL.into_iter().find(|b| b.word() == by)?;
        Some((by, gone))
    }

    pub fn saw_gone(&self, key: &str, file: i64) -> Done<()> {
        let how = "UPDATE sought SET gone = ?2 WHERE key = ?1";
        self.db.execute(how, params![key, file]).map(drop)
    }

    /// `forget`: as in [`Store::dismiss`].
    pub fn seek(&mut self, key: &str, by: By, now: u64, forget: u64) -> Done<()> {
        let t = self.db.transaction()?;
        t.execute(
            "INSERT OR REPLACE INTO sought VALUES (?1, ?2, ?3, NULL)",
            params![key, now, by.word()],
        )?;
        t.execute("DELETE FROM sought WHERE at < ?1", [forget])?;
        t.commit()
    }

    /// The marks of what was looked at in the recordings, the newest first.
    pub fn looked(&self) -> Vec<String> {
        self.ask(|db| {
            db.prepare("SELECT mark FROM looked ORDER BY at DESC, mark")?
                .query_map([], |r| r.get(0))?
                .collect()
        })
    }

    pub fn look(&mut self, marks: &[String], now: u64) -> Done<()> {
        let t = self.db.transaction()?;
        for mark in marks.iter().filter(|m| m.len() <= MARK).take(MARKS) {
            t.execute(
                "INSERT OR REPLACE INTO looked VALUES (?1, ?2)",
                params![mark, now],
            )?;
        }
        t.execute(
            "DELETE FROM looked WHERE mark NOT IN (SELECT mark FROM looked ORDER BY at DESC, mark LIMIT ?1)",
            [MARKS],
        )?;
        t.commit()
    }
}

fn connect(file: &Path, config_dir: &Path) -> Done<Connection> {
    let _ = std::fs::create_dir_all(config_dir);
    let mut o = std::fs::OpenOptions::new();
    o.append(true).create(true);
    // SQLite gives its journal the rights of the database.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(file)
        .map_err(|_| rusqlite::Error::InvalidPath(file.into()))?;
    let mut db = Connection::open(file)?;
    db.busy_timeout(Duration::from_secs(5))?;
    let fine: String = db.query_row("PRAGMA quick_check(1)", [], |r| r.get(0))?;
    if fine != "ok" {
        return Err(broken());
    }
    let version = |db: &Connection| db.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0));
    if version(&db)? < VERSION {
        // Two at once make it once.
        let t = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let had = version(&t)?;
        if had < 1 {
            t.execute_batch(TABLES)?;
            bring_over(&t, config_dir)?;
        }
        if had < 2 {
            t.execute_batch(LOOKED)?;
        }
        if had < 3 {
            t.execute_batch(SOUGHT)?;
        }
        if had < VERSION {
            t.pragma_update(None, "user_version", VERSION)?;
        }
        t.commit()?;
    }
    // One of a newer app stays as it is.
    if version(&db)? != VERSION {
        return Err(rusqlite::Error::InvalidQuery);
    }
    for old in [FINDINGS, FOLDERS, DISMISSED] {
        let _ = std::fs::remove_file(config_dir.join(old));
    }
    Ok(db)
}

fn broken() -> rusqlite::Error {
    rusqlite::Error::SqliteFailure(
        rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CORRUPT),
        None,
    )
}

fn is_broken(e: &rusqlite::Error) -> bool {
    matches!(
        e.sqlite_error_code(),
        Some(ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase)
    )
}

/// What the app kept before it had a database.
fn bring_over(t: &Transaction<'_>, config_dir: &Path) -> Done<()> {
    #[derive(Deserialize)]
    struct Entry {
        path: PathBuf,
        rule: String,
        name: Option<String>,
        since: u64,
        resolved: Option<Resolved>,
    }
    #[derive(Deserialize)]
    struct Resolved {
        how: How,
        at: u64,
    }
    fn old<T: DeserializeOwned + Default>(config_dir: &Path, name: &str) -> T {
        let text = std::fs::read(config_dir.join(name)).unwrap_or_default();
        serde_json::from_slice(&text).unwrap_or_default()
    }
    for e in old::<Vec<Entry>>(config_dir, FINDINGS) {
        let (how, at) = e.resolved.map(|r| (r.how.word(), r.at)).unzip();
        t.execute(
            "INSERT INTO finding (path, rule, name, since, how, resolved) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![text(&e.path), e.rule, e.name, e.since, how, at],
        )?;
    }
    for name in old::<Vec<String>>(config_dir, FOLDERS) {
        t.execute("INSERT OR IGNORE INTO folder VALUES (?1)", [name])?;
    }
    for (key, at) in old::<BTreeMap<String, u64>>(config_dir, DISMISSED) {
        t.execute("INSERT INTO dismissed VALUES (?1, ?2)", params![key, at])?;
    }
    Ok(())
}

fn seen(r: &rusqlite::Row<'_>, at: usize) -> Done<Seen> {
    let modified: Option<u64> = r.get(at + 1)?;
    Ok(Seen {
        root: path(r.get(at)?),
        modified: modified.map(|n| UNIX_EPOCH + Duration::from_nanos(n)),
        read: r.get(at + 2)?,
    })
}

/// The scan reads no file whose name is not Unicode, so nothing is lost.
pub fn text(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

pub fn path(text: String) -> PathBuf {
    text.into()
}

fn nanos(at: SystemTime) -> Option<u64> {
    let since = at.duration_since(UNIX_EPOCH).ok()?;
    u64::try_from(since.as_nanos()).ok()
}

/// Tells one build of the app from another: when its program was written.
fn app() -> Option<u64> {
    super::changed_at(&std::env::current_exe().ok()?).and_then(nanos)
}
