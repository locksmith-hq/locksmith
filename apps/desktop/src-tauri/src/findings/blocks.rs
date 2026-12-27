//! How a file that an agent was kept from is now, for the Recordings page, which a private build adds. The recording says
//! only how it was then.

use super::history::How;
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

impl Scan {
    /// One answer for each; none for what is no file.
    pub fn states(&self, of: &[Blocked], home: &Path) -> Vec<Option<Now>> {
        of.iter()
            .map(|b| b.what.is_absolute().then(|| self.now(&b.what, b.at, home)))
            .collect()
    }

    fn now(&self, path: &Path, blocked: u64, home: &Path) -> Now {
        let left_out = self.left_out();
        // Even looking for a file there would make the system ask the user.
        if refusals::is_left_out(path, home, &left_out) {
            return Now::NotScanned;
        }
        // The window is not trusted, so it does not learn whether any other file is there.
        let seen = self.seen.get(path);
        if seen.is_none() && !self.history.knows(path) {
            return Now::NotScanned;
        }
        if self.findings.iter().any(|f| f.path == path) {
            return Now::Exposed;
        }
        // What was resolved before the block says nothing about it.
        if let Some(r) = self.history.last(path).filter(|r| r.at >= blocked) {
            return match r.how {
                How::Moved => Now::Moved,
                How::Removed => Now::Removed,
            };
        }
        if is_gone(path) {
            Now::Missing
        } else if seen.is_some_and(|s| s.read) {
            Now::Clean
        } else {
            Now::NotScanned
        }
    }
}
