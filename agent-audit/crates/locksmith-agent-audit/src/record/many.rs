//! Programs that open very many files are told in numbers.

use super::*;

/// How long is counted before it is told, in nanoseconds: a program can run for days.
pub(super) const TOLD_TOGETHER: u64 = 60_000_000_000;

/// So many names wait in memory for that, of one program and folder.
pub(super) const MOST_LISTED: usize = 20_000;

/// The disk is asked this often to keep what was written, in nanoseconds: what a power cut can take.
pub(super) const SYNCED: u64 = 5_000_000_000;

#[derive(Default)]
pub(super) struct ByName {
    pub(super) since: u64,
    pub(super) changed: Names,
    pub(super) read: Names,
}

/// Those of the project apart from all others, so that what an agent unpacks for itself does not take their place.
#[derive(Default)]
pub(super) struct Names {
    pub(super) project: HashSet<String>,
    pub(super) others: HashSet<String>,
}

/// What a program did with the files of a folder that are only counted ([`Act::ManyFiles`]).
#[derive(Default)]
pub(super) struct Many {
    pub(super) files: u64,
    pub(super) deleted: u64,
    pub(super) other: u64,
    pub(super) read: u64,
    pub(super) since: u64,
    pub(super) last: u64,
    pub(super) ppid: u32,
    pub(super) linked: bool,
    /// What the packed list is made of: [`listed::line`].
    pub(super) names: HashSet<String>,
}

pub(super) fn hash(path: &str) -> u64 {
    use std::hash::{DefaultHasher, Hash as _, Hasher as _};
    let mut h = DefaultHasher::new();
    path.hash(&mut h);
    h.finish()
}

/// Where a file is counted: the folder of the packages or of the system that it is in, the one right in the project, or
/// one near the top, so that there are few.
pub(super) fn counted_in(path: &str, project: &Path) -> String {
    if let Some(folder) = packages(path).or_else(|| routine_folder(path)) {
        return folder.to_owned();
    }
    let project = project.to_str().unwrap_or_default().trim_end_matches('/');
    let in_project = path
        .strip_prefix(project)
        .filter(|rest| !project.is_empty() && rest.starts_with(['/', '\\']));
    let (skip, deep) = match in_project {
        Some(_) => (project.len(), 1),
        None => (0, 4),
    };
    let ends = path[skip..].match_indices(['/', '\\']).map(|(at, _)| at);
    // The first one begins the name.
    let ends: Vec<_> = ends.filter(|at| *at > 0).take(deep).collect();
    path[..skip + ends.last().copied().unwrap_or(0)].to_owned()
}

impl Many {
    pub(super) fn is_empty(&self) -> bool {
        self.files + self.deleted + self.other + self.read == 0
    }
}
