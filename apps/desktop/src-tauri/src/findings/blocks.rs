//! How a file that an agent was kept from is now, for the Recordings page, which a private build adds. The recording says
//! only how it was then.

use super::history::{Entry, How};
use super::{Scan, is_gone, refusals};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// A file in a recording, or a credential by its name, and when the agent was kept from it.
#[derive(Deserialize, Debug)]
pub struct Blocked {
    pub what: PathBuf,
    /// In milliseconds since 1970.
    pub at: u64,
}

/// How such a file is now.
#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Now {
    /// A key is in it.
    Exposed,
    Moved,
    Removed,
    /// It was read, and no known key is in it.
    Clean,
    Missing,
    NotScanned,
}

/// How it is, and the pages of its findings, for a link to each.
#[derive(Serialize, Debug, PartialEq, Eq)]
pub struct State {
    pub now: Now,
    pub pages: Vec<u64>,
}

impl From<Now> for State {
    fn from(now: Now) -> Self {
        let pages = Vec::new();
        Self { now, pages }
    }
}

impl Scan {
    /// One answer for each; none for what is no file.
    pub fn states(&self, of: &[Blocked], home: &Path) -> Vec<Option<State>> {
        of.iter()
            .map(|b| b.what.is_absolute().then(|| self.now(&b.what, b.at, home)))
            .collect()
    }

    fn now(&self, path: &Path, blocked: u64, home: &Path) -> State {
        let left_out = self.left_out();
        // Even looking for a file there would make the system ask the user.
        if refusals::is_left_out(path, home, &left_out) {
            return Now::NotScanned.into();
        }
        // The window is not trusted, so it does not learn whether any other file is there.
        let seen = self.seen.get(path);
        if seen.is_none() && !self.history.knows(path) {
            return Now::NotScanned.into();
        }
        let open = self.findings.iter().filter(|f| f.path == path);
        let pages: Vec<u64> = open.map(|f| f.page).collect();
        if !pages.is_empty() {
            let now = Now::Exposed;
            return State { now, pages };
        }
        // What was resolved before the block says nothing about it.
        let resolved = self.history.resolved_since(path, blocked);
        if let Some((_, last)) = resolved.first() {
            let now = match last.how {
                How::Moved => Now::Moved,
                How::Removed => Now::Removed,
            };
            let page = |(e, _): &(&Entry, _)| e.page;
            let pages = resolved.iter().map(page).collect();
            return State { now, pages };
        }
        if is_gone(path) {
            Now::Missing
        } else if seen.is_some_and(|s| s.read) {
            Now::Clean
        } else {
            Now::NotScanned
        }
        .into()
    }
}
