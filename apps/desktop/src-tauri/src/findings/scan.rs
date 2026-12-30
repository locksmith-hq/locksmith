//! Which files are read, and the keys found in them.
//!
//! Not every file of the home folder: only those where keys are kept in plain text, such as `.env` files, cloud
//! credentials, shell profiles and the settings of coding agents. Source code is `smith scan`'s work.

use super::place::{self, Place};
use ls_hooks::ignore::Ignore;
use ls_hooks::rules::{self, Confidence};
use std::hash::{BuildHasher, RandomState};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::LazyLock;
use zeroize::Zeroizing;

/// Larger files are skipped, as `smith scan` does.
const MAX_FILE: u64 = 2 << 20;
/// How many folders deep a project may be.
const MAX_DEPTH: usize = 12;

/// Folders with a leading dot that hold settings; every other one is a cache or a program's own data.
const DOT_FOLDERS: &[&str] = &[
    ".aws", ".claude", ".codex", ".cursor", ".docker", ".gemini", ".kube", ".vscode",
];

/// Folders of installed or built code.
const NOT_OURS: &[&str] = &[
    "node_modules",
    "target",
    "vendor",
    "venv",
    "site-packages",
    "__pycache__",
    "bower_components",
];

/// Folders macOS asks the user about before an app may read them. The app makes it ask only when the user adds one.
const ASKED_ABOUT: &[&str] = &[
    "Desktop",
    "Documents",
    "Downloads",
    "Movies",
    "Music",
    "Pictures",
];

/// Files of the home folder with a known place. They may be links into a folder of the user's.
const KNOWN: &[&str] = &[
    ".zshrc",
    ".zshenv",
    ".zprofile",
    ".zlogin",
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".profile",
    ".claude.json",
    ".config/Claude/claude_desktop_config.json",
    "Library/Application Support/Claude/claude_desktop_config.json",
];

/// The folders of the home folder that are read only when the user adds them.
pub fn asked_about() -> &'static [&'static str] {
    if cfg!(target_os = "macos") {
        ASKED_ABOUT
    } else {
        &[]
    }
}

/// A file to read.
#[derive(Clone)]
pub struct File {
    pub path: PathBuf,
    /// The repository it is in, else the home folder: `.locksmithignore` is looked for there.
    pub root: Rc<Path>,
}

/// Its seed is made when the app starts and never leaves it, so a mark says nothing about the key to anybody else.
static MARKS: LazyLock<RandomState> = LazyLock::new(RandomState::new);

/// One key in one file, wherever it stands in it. Never the key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    pub rule: &'static str,
    pub confidence: Confidence,
    /// Two marks are the same when the keys are, wherever they stand. Only for this run of the app.
    pub mark: u64,
    /// Every place it stands in, in order; there is at least one.
    pub spots: Vec<Spot>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spot {
    /// Counted from 1.
    pub line: usize,
    /// Where the key is in the file, as far as that is known.
    pub at: Range<usize>,
    /// How to move it to the workspace; none when that could break the file or the key is not one line.
    pub place: Option<Place>,
    /// What to take out when it cannot be moved; none when the user has to do it.
    pub only: Option<Range<usize>>,
    /// How many lines the cut is on.
    pub lines: usize,
}

impl Spot {
    fn cut(&self) -> Option<Range<usize>> {
        self.place
            .as_ref()
            .map(|p| &p.cut)
            .or(self.only.as_ref())
            .cloned()
    }
}

impl Key {
    /// What removing the key takes out of the file; none when it cannot be taken out of every place.
    pub fn cuts(&self) -> Option<Vec<Range<usize>>> {
        self.spots.iter().map(Spot::cut).collect()
    }

    /// The name it has in the file, where that is known.
    pub fn name(&self) -> Option<&str> {
        let place = self.spots.iter().find_map(|s| s.place.as_ref())?;
        Some(&place.name)
    }

    /// The changes that move it; none when one of them could break the file.
    pub fn places(&self) -> Option<Vec<&Place>> {
        self.spots.iter().map(|s| s.place.as_ref()).collect()
    }
}

pub fn is_kept_here(path: &Path, name: &str) -> bool {
    ls_hooks::is_secret_path(path)
        || matches!(
            name,
            ".envrc" | ".mcp.json" | "mcp.json" | "mcp_config.json"
        )
        || name.ends_with(".tfvars")
        || (matches!(
            name,
            "settings.json" | "settings.local.json" | "config.toml"
        ) && path
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|d| d.to_string_lossy().starts_with('.')))
}

#[cfg(unix)]
fn device(m: &std::fs::Metadata) -> u64 {
    std::os::unix::fs::MetadataExt::dev(m)
}
#[cfg(not(unix))]
fn device(_: &std::fs::Metadata) -> u64 {
    0
}

/// Every file under `home` that is read, but for the folders in `left_out`. Links and other disks are not followed.
pub fn files(home: &Path, left_out: &[&str]) -> Vec<File> {
    let whole: Rc<Path> = home.into();
    let disk = std::fs::metadata(home).map(|m| device(&m)).ok();
    let mut out: Vec<File> = KNOWN
        .iter()
        .filter_map(|k| home.join(k).canonicalize().ok())
        .filter(|p| p.is_file())
        .map(|path| File {
            path,
            root: whole.clone(),
        })
        .collect();
    let mut folders = vec![(home.to_owned(), whole.clone(), 0)];
    while let Some((folder, root, depth)) = folders.pop() {
        let Ok(entries) = std::fs::read_dir(&folder) else {
            continue;
        };
        let entries: Vec<_> = entries.flatten().collect();
        let root = if entries.iter().any(|e| e.file_name() == ".git") {
            Rc::from(folder.as_path())
        } else {
            root
        };
        for e in entries {
            let (Ok(kind), Ok(name)) = (e.file_type(), e.file_name().into_string()) else {
                continue;
            };
            let path = e.path();
            if kind.is_file() && is_kept_here(&path, &name) {
                out.push(File {
                    path,
                    root: root.clone(),
                });
            } else if kind.is_dir() {
                let skipped = depth == MAX_DEPTH
                    || NOT_OURS.contains(&name.as_str())
                    || (name.starts_with('.') && !DOT_FOLDERS.contains(&name.as_str()))
                    || (depth == 0 && (name == "Library" || left_out.contains(&name.as_str())))
                    || e.metadata().map(|m| device(&m)).ok() != disk;
                if !skipped {
                    folders.push((path, root.clone(), depth + 1));
                }
            }
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out.dedup_by(|a, b| a.path == b.path);
    out
}

/// The file's text, wiped from memory after use. None for a binary, a large or an unreadable file.
pub fn read(path: &Path) -> Option<Zeroizing<Vec<u8>>> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_FILE {
        return None;
    }
    let data = Zeroizing::new(std::fs::read(path).ok()?);
    (!data[..data.len().min(8192)].contains(&0)).then_some(data)
}

/// Sample values, such as `sk_live_your_key`.
fn is_sample(value: &str) -> bool {
    let v = Zeroizing::new(value.to_ascii_lowercase());
    [
        "xxxx",
        "example",
        "your",
        "placeholder",
        "changeme",
        "redacted",
    ]
    .iter()
    .any(|w| v.contains(w))
}

/// The path of a file in its repository or the home folder, as `.locksmithignore` writes it.
pub fn within(path: &Path, root: &Path) -> String {
    let within = path.strip_prefix(root).unwrap_or(path);
    within.to_string_lossy().replace('\\', "/")
}

/// Whether a `.locksmithignore` hides `rule` in this file.
pub fn is_hidden(file: &File, rule: &str) -> bool {
    Ignore::load(&file.root).covers(&within(&file.path, &file.root), rule)
}

/// The line of `.locksmithignore` that hides `rule` in this file; none when the path cannot be written there, such as
/// one with a space.
pub fn ignore_line(path: &Path, root: &Path, rule: &str) -> Option<String> {
    let within = within(path, root);
    let line = format!("/{within} {rule}");
    let ignore = Ignore::parse(&line);
    (ignore.covers(&within, rule) && !ignore.covers(&within, "")).then_some(line)
}

/// The name the rules read a file by. They read values without quotes only in files whose name says they are written so.
pub fn read_as(within: &str) -> String {
    if place::is_shell(within) {
        format!("{within}.sh")
    } else {
        within.to_owned()
    }
}

/// The keys in `data`, the content of `file`.
pub fn keys(file: &File, data: &[u8]) -> Vec<Key> {
    let within = within(&file.path, &file.root);
    let ignore = Ignore::load(&file.root);
    // Offsets of a text with replaced bytes are not the file's, so nothing is offered to be changed there.
    let exact = std::str::from_utf8(data).is_ok();
    let text = Zeroizing::new(String::from_utf8_lossy(data).into_owned());
    let mut out: Vec<Key> = Vec::new();
    for hit in rules::find(&read_as(&within), &text) {
        if hit.confidence < Confidence::Medium
            || ignore.covers(&within, hit.rule)
            || (hit.rule != "private-key" && is_sample(&text[hit.at.clone()]))
        {
            continue;
        }
        let place = exact
            .then(|| place::place(&within, &text, &hit.at))
            .flatten()
            .filter(|_| hit.rule != "private-key");
        let only = (exact && place.is_none())
            .then(|| place::only_key(&within, &text, &hit.at))
            .flatten();
        let at = place.as_ref().map(|p| &p.value).or(only.as_ref());
        let at = at.unwrap_or(&hit.at).clone();
        // The rule reads only the first characters of a private key, the same in all of them. When its end is not known,
        // it is told from others by its place.
        let nth = (hit.rule == "private-key" && only.is_none()).then_some(at.start);
        let mark = MARKS.hash_one((&text[at.clone()], nth));
        let mut spot = Spot {
            line: text[..hit.at.start].matches('\n').count() + 1,
            at,
            place,
            only,
            lines: 0,
        };
        spot.lines = spot.cut().map_or(0, |c| text[c].lines().count());
        // Two rules may find one key, or two parts of it.
        let within_one = |k: &Key| {
            k.spots
                .iter()
                .any(|s| s.at.start <= spot.at.start && spot.at.end <= s.at.end)
        };
        let known = out.iter().position(|k| within_one(k) || k.mark == mark);
        let Some(i) = known else {
            out.push(Key {
                rule: hit.rule,
                confidence: hit.confidence,
                mark,
                spots: vec![spot],
            });
            continue;
        };
        let key = &mut out[i];
        if hit.confidence > key.confidence {
            (key.rule, key.confidence) = (hit.rule, hit.confidence);
        }
        // The change of another place may take this one out too, such as the comment behind a value.
        let goes_too = key
            .spots
            .iter()
            .filter_map(Spot::cut)
            .any(|c| c.start <= spot.at.start && spot.at.end <= c.end);
        if !goes_too && !within_one(key) {
            key.spots.push(spot);
        }
    }
    out
}
