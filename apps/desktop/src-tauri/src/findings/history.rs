//! When a finding was first seen, and what became of it. A finding is a key that is in a file now; once it is moved or
//! removed it is resolved, and the list says so for a while.

use super::store::{Done, Store, path as path_of, text};
use rusqlite::{Connection, OptionalExtension as _, Row, params};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// How long a resolved finding is listed.
const LISTED: Duration = Duration::from_secs(30 * 24 * 60 * 60);
const ALL: &str = "SELECT page, path, rule, name, how, resolved FROM finding";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum How {
    /// To the workspace, by this app.
    Moved,
    /// The key or its file is gone.
    Removed,
}

impl How {
    pub fn word(self) -> &'static str {
        match self {
            Self::Moved => "moved",
            Self::Removed => "removed",
        }
    }
}

/// A key as far as it can be told from others without keeping anything of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Is {
    pub rule: String,
    /// The name it has in its file, such as `STRIPE_KEY`.
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Names its page in the window, open or resolved.
    pub page: u64,
    pub path: PathBuf,
    pub is: Is,
    pub resolved: Option<Resolved>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Resolved {
    pub how: How,
    /// Milliseconds since 1970.
    pub at: u64,
}

fn entry(r: &Row<'_>) -> Done<Entry> {
    let how: Option<String> = r.get(4)?;
    let at: Option<u64> = r.get(5)?;
    let how = how.map(|h| {
        if h == How::Moved.word() {
            How::Moved
        } else {
            How::Removed
        }
    });
    Ok(Entry {
        page: r.get(0)?,
        path: path_of(r.get(1)?),
        is: Is {
            rule: r.get(2)?,
            name: r.get(3)?,
        },
        resolved: how.zip(at).map(|(how, at)| Resolved { how, at }),
    })
}

fn of_file(db: &Connection, path: &Path) -> Done<Vec<Entry>> {
    let mut all = db.prepare_cached(&format!("{ALL} WHERE path = ?1 ORDER BY page"))?;
    all.query_map([text(path)], entry)?.collect()
}

impl Store {
    /// The keys that are in `path` now, each with its page when it was there before, and the page of each. One that no longer
    /// is was resolved, unless the user hid its rule: then it was no key.
    pub fn update(
        &mut self,
        path: &Path,
        now: &[(Option<u64>, Is)],
        how: How,
        hidden: impl Fn(&str) -> bool,
    ) -> Vec<u64> {
        let at = millis();
        self.change(|db| {
            let (gone, open): (Vec<_>, Vec<_>) = of_file(db, path)?
                .into_iter()
                .partition(|e| e.resolved.is_some());
            let mut gone = gone;
            let mut pages: Vec<Option<u64>> = vec![None; now.len()];
            // The same key first, which may go by another name now.
            for e in &open {
                if let Some(i) = now.iter().position(|(page, _)| *page == Some(e.page)) {
                    pages[i] = Some(e.page);
                    let is = &now[i].1;
                    if e.is != *is {
                        db.execute(
                            "UPDATE finding SET rule = ?2, name = ?3 WHERE page = ?1",
                            params![e.page, is.rule, is.name],
                        )?;
                    }
                }
            }
            for e in open {
                if pages.contains(&Some(e.page)) {
                    continue;
                }
                if let Some(i) = (0..now.len()).find(|&i| pages[i].is_none() && now[i].1 == e.is) {
                    pages[i] = Some(e.page);
                } else if hidden(&e.is.rule) {
                    db.execute("DELETE FROM finding WHERE page = ?1", [e.page])?;
                } else {
                    db.execute(
                        "UPDATE finding SET how = ?2, resolved = ?3 WHERE page = ?1",
                        params![e.page, how.word(), at],
                    )?;
                    gone.push(e);
                }
            }
            let mut all = Vec::new();
            for ((_, is), page) in now.iter().zip(pages) {
                all.push(if let Some(page) = page {
                    page
                } else if let Some(i) = gone.iter().position(|e| e.is == *is) {
                    // It is back, so it is not resolved.
                    let page = gone.remove(i).page;
                    db.execute(
                        "UPDATE finding SET how = NULL, resolved = NULL, since = ?2 WHERE page = ?1",
                        params![page, at],
                    )?;
                    page
                } else {
                    db.query_row(
                        "INSERT INTO finding (path, rule, name, since) VALUES (?1, ?2, ?3, ?4) RETURNING page",
                        params![text(path), is.rule, is.name, at],
                        |r| r.get(0),
                    )?
                });
            }
            Ok(all)
        })
    }

    /// Whether a key was ever found in this file.
    pub fn knows(&self, path: &Path) -> bool {
        self.ask(|db| {
            db.prepare_cached("SELECT 1 FROM finding WHERE path = ?1")?
                .exists([text(path)])
        })
    }

    /// The files with a key that is not resolved.
    pub fn open_files(&self) -> Vec<PathBuf> {
        self.ask(|db| {
            let mut all = db.prepare(
                "SELECT DISTINCT path FROM finding WHERE resolved IS NULL ORDER BY path",
            )?;
            all.query_map([], |r| Ok(path_of(r.get(0)?)))?.collect()
        })
    }

    /// Forgets the open findings of a file that is not read any more: nothing is known of them.
    pub fn forget(&mut self, path: &Path) {
        self.change(|db| {
            db.execute(
                "DELETE FROM finding WHERE path = ?1 AND resolved IS NULL",
                [text(path)],
            )
        });
    }

    /// Forgets what was resolved long ago.
    pub fn tidy(&mut self) {
        let from = millis().saturating_sub(LISTED.as_millis() as u64);
        self.change(|db| db.execute("DELETE FROM finding WHERE resolved < ?1", [from]));
    }

    pub fn since(&self, page: u64) -> Option<u64> {
        self.ask(|db| {
            db.prepare_cached("SELECT since FROM finding WHERE page = ?1")?
                .query_row([page], |r| r.get(0))
                .optional()
        })
    }

    /// What became of the keys of this file since `at`, the newest first.
    pub fn resolved_since(&self, path: &Path, at: u64) -> Vec<(Entry, Resolved)> {
        let mut all = self.resolved();
        all.retain(|(e, r)| e.path == path && r.at >= at);
        all
    }

    /// The newest first.
    pub fn resolved(&self) -> Vec<(Entry, Resolved)> {
        let all: Vec<Entry> = self.ask(|db| {
            let mut all = db.prepare_cached(&format!(
                "{ALL} WHERE resolved IS NOT NULL ORDER BY resolved DESC, page"
            ))?;
            all.query_map([], entry)?.collect()
        });
        all.into_iter()
            .filter_map(|e| e.resolved.map(|r| (e, r)))
            .collect()
    }
}

fn millis() -> u64 {
    super::millis(SystemTime::now()).unwrap_or(0)
}
