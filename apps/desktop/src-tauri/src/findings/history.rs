//! When a finding was first seen, and what became of it. A finding is a key that is in a file now; once it is moved or
//! removed it is resolved, and the list says so for a while.

use super::kept::Kept;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

const FILE: &str = "findings.json";
/// How long a resolved finding is listed.
const LISTED: Duration = Duration::from_secs(30 * 24 * 60 * 60);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum How {
    /// To the workspace, by this app.
    Moved,
    /// The key or its file is gone.
    Removed,
}

/// A key as far as it can be told from others without keeping anything of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Is {
    pub rule: String,
    /// The name it has in its file, such as `STRIPE_KEY`.
    pub name: Option<String>,
}

/// Times are milliseconds since 1970.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// Names its page in the window, open or resolved, until the app closes.
    #[serde(skip)]
    pub page: u64,
    pub path: PathBuf,
    #[serde(flatten)]
    pub is: Is,
    pub since: u64,
    pub resolved: Option<Resolved>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resolved {
    pub how: How,
    pub at: u64,
}

#[derive(Default)]
pub struct History {
    kept: Kept<Vec<Entry>>,
    last_page: u64,
    changed: bool,
}

impl History {
    pub fn at(config_dir: &Path) -> Self {
        let mut kept: Kept<Vec<Entry>> = Kept::at(config_dir, FILE);
        let mut last_page = 0;
        for e in &mut kept.value {
            last_page += 1;
            e.page = last_page;
        }
        Self {
            kept,
            last_page,
            changed: false,
        }
    }

    /// The keys that are in `path` now, each with its page when it was there before, and the page of each. One that no longer
    /// is was resolved, unless the user hid its rule: then it was no key.
    pub fn update(
        &mut self,
        path: &Path,
        now: Vec<(Option<u64>, Is)>,
        how: How,
        hidden: impl Fn(&str) -> bool,
    ) -> Vec<u64> {
        let at = millis();
        let mut changed = false;
        let mut pages: Vec<Option<u64>> = vec![None; now.len()];
        // The same key first, which may go by another name now.
        let open = |e: &&mut Entry| e.path == path && e.resolved.is_none();
        for e in self.kept.value.iter_mut().filter(open) {
            if let Some(i) = now.iter().position(|(page, _)| *page == Some(e.page)) {
                pages[i] = Some(e.page);
                if e.is != now[i].1 {
                    e.is = now[i].1.clone();
                    changed = true;
                }
            }
        }
        self.kept.value.retain_mut(|e| {
            if e.path != path || e.resolved.is_some() || pages.contains(&Some(e.page)) {
                return true;
            }
            if let Some(i) = (0..now.len()).find(|&i| pages[i].is_none() && now[i].1 == e.is) {
                pages[i] = Some(e.page);
                return true;
            }
            changed = true;
            e.resolved = Some(Resolved { how, at });
            !hidden(&e.is.rule)
        });
        let mut all = Vec::new();
        for ((_, is), page) in now.into_iter().zip(pages) {
            let page = page.unwrap_or_else(|| {
                changed = true;
                // It is back, so it is not resolved.
                let back = |e: &Entry| e.path == path && e.resolved.is_some() && e.is == is;
                let had = self.kept.value.iter().find(|e| back(e)).map(|e| e.page);
                self.kept.value.retain(|e| !back(e));
                let page = had.unwrap_or_else(|| {
                    self.last_page += 1;
                    self.last_page
                });
                self.kept.value.push(Entry {
                    page,
                    path: path.to_owned(),
                    is,
                    since: at,
                    resolved: None,
                });
                page
            });
            all.push(page);
        }
        self.changed |= changed;
        all
    }

    /// Whether a key was ever found in this file.
    pub fn knows(&self, path: &Path) -> bool {
        self.kept.value.iter().any(|e| e.path == path)
    }

    /// The files with a key that is not resolved.
    pub fn open(&self) -> Vec<PathBuf> {
        let open = self.kept.value.iter().filter(|e| e.resolved.is_none());
        let mut all: Vec<_> = open.map(|e| e.path.clone()).collect();
        all.sort();
        all.dedup();
        all
    }

    /// Forgets the open findings of a file that is not read any more: nothing is known of them.
    pub fn forget(&mut self, path: &Path) {
        self.kept
            .value
            .retain(|e| e.path != path || e.resolved.is_some());
        self.changed = true;
    }

    /// Writes what changed. When it cannot be written, it is known until the app closes.
    pub fn save(&mut self) {
        let from = millis().saturating_sub(LISTED.as_millis() as u64);
        let before = self.kept.value.len();
        self.kept
            .value
            .retain(|e| e.resolved.is_none_or(|r| r.at >= from));
        if (self.changed || self.kept.value.len() != before) && self.kept.save().is_ok() {
            self.changed = false;
        }
    }

    pub fn since(&self, page: u64) -> Option<u64> {
        let mut all = self.kept.value.iter();
        all.find(|e| e.page == page).map(|e| e.since)
    }

    /// What became of the keys of this file since `at`, the newest first.
    pub fn resolved_since(&self, path: &Path, at: u64) -> Vec<(&Entry, Resolved)> {
        let mut all = self.resolved();
        all.retain(|(e, r)| e.path == path && r.at >= at);
        all
    }

    /// The newest first.
    pub fn resolved(&self) -> Vec<(&Entry, Resolved)> {
        let all = self.kept.value.iter();
        let mut all: Vec<_> = all.filter_map(|e| Some((e, e.resolved?))).collect();
        all.sort_by_key(|(_, r)| std::cmp::Reverse(r.at));
        all
    }
}

fn millis() -> u64 {
    super::millis(SystemTime::now()).unwrap_or(0)
}
