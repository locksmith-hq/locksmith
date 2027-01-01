//! Part of the app: keys left in files on this computer, and moving them to the workspace. A Tauri plugin; its commands
//! are named in `commands.txt`. The window hears `findings` when the list changed.
//!
//! A key is read here, sealed and sent, and its memory is wiped. The window learns the file, the line, the kind of key and
//! the lines around it with every secret masked (`around.rs`), never the key, and names a finding by its number: it cannot name a file, except to ask how one that was read here
//! already is now (`states`). A file is changed only after the
//! workspace has the key, or when the user says to remove it.

mod around;
mod blocks;
mod history;
/// This one file of the recorder's crate, without what the rest of it brings.
#[path = "../../../../../agent-audit/crates/agent-audit-core/src/kinds.rs"]
mod kinds;
pub(crate) mod left;
mod place;
mod refusals;
mod scan;
pub mod store;
#[cfg(test)]
mod tests;

mod workspace;

use crate::error::{Kind, Result, err};
use crate::session::Session;
use blocks::{Blocked, State as FileState};
use history::{How, Is};
use ls_envelope::SecretBytes;
use ls_hooks::refused::Log;
use ls_hooks::rules::Confidence;
use refusals::{LastBlock, Refusal};
use scan::{File, Key};
use serde::Serialize;
use std::io::Write;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use store::{Seen, Store};
use tauri::plugin::{Builder, TauriPlugin};
use tauri::{AppHandle, Emitter, Manager, State, Wry};
use workspace::{Saved, Target};
use zeroize::Zeroizing;

/// An older scan is made again when the window asks.
const FRESH: Duration = Duration::from_secs(12 * 60 * 60);
/// How often the size and time of the hooks' log are looked at: one file, and nothing else is read while it is the same.
const EVERY: Duration = Duration::from_secs(5);

pub fn init() -> TauriPlugin<Wry> {
    Builder::new("findings")
        .invoke_handler(tauri::generate_handler![
            found,
            move_key,
            remove_keys,
            open_file,
            lines_around,
            add_folder,
            states,
            refused
        ])
        .setup(|app, _| {
            let state = Scan::at(&ls_core::config_dir(), scan::asked_about());
            let state = Arc::new(Findings(Mutex::new(state)));
            app.manage(state.clone());
            let app = app.clone();
            std::thread::Builder::new()
                .name("findings".into())
                .spawn(move || watch(&app, &state))?;
            Ok(())
        })
        .build()
}

/// The last scan. Its lock is held through a scan and a move, so there is never more than one of either.
#[derive(Default)]
struct Findings(Mutex<Scan>);

#[derive(Default)]
struct Scan {
    at: Option<SystemTime>,
    /// The keys of the files the store has as open are in `findings`.
    loaded: bool,
    /// Where each key stands, so what is only true while its file is the same. It is read anew after a start.
    findings: Vec<Finding>,
    /// Numbers are never used twice, so an old window cannot mean another finding.
    last_id: u64,
    /// The files that were looked at, the history of the findings and the folders the user added.
    store: Store,
    /// Folders of the home folder the system asks the user about.
    asked_about: &'static [&'static str],
    /// Where the hooks note what they refused.
    log: Option<Log>,
    /// The log's length and time when it was read.
    log_read: Option<(u64, SystemTime)>,
    refusals: Vec<Refusal>,
}

/// A file as it is now, and the keys in it; none when it could not be read.
struct Looked {
    file: File,
    modified: Option<SystemTime>,
    keys: Option<Vec<Key>>,
}

impl Looked {
    fn at(file: File) -> Self {
        // Asked before the file is read, so a change in between is seen the next time.
        let modified = changed_at(&file.path);
        let keys = scan::read(&file.path).map(|d| scan::keys(&file, &d));
        Self {
            file,
            modified,
            keys,
        }
    }
}

struct Finding {
    id: u64,
    /// Its entry in the history. Another key in the same place takes the page over, never the number.
    page: u64,
    path: PathBuf,
    root: PathBuf,
    /// When the file was last changed.
    modified: Option<SystemTime>,
    key: Key,
}

/// What the window shows of a scan.
#[derive(Serialize, Debug)]
struct Report {
    /// When, in milliseconds since 1970.
    at: u64,
    /// How many files were read.
    files: usize,
    /// Folders of the home folder that are looked in only when the user adds them.
    folders: Vec<Folder>,
    findings: Vec<Shown>,
    /// What was moved or removed lately, the newest first.
    resolved: Vec<Gone>,
}

#[derive(Serialize, Debug)]
struct Folder {
    name: &'static str,
    added: bool,
}

/// A finding that is none any more.
#[derive(Serialize, Debug)]
struct Gone {
    page: u64,
    file: String,
    rule: String,
    name: Option<String>,
    how: How,
    /// In milliseconds since 1970.
    at: u64,
    watched: Watched,
}

#[derive(Serialize, Debug)]
struct Shown {
    id: u64,
    /// Names its page, which stays the same when it is resolved.
    page: u64,
    file: String,
    /// Every line the key starts on.
    lines: Vec<usize>,
    /// The rule that found it, such as `stripe-live-key`.
    rule: &'static str,
    /// The format is one only that kind of key has; else it looks like a secret and stands beside a name that says so.
    sure: bool,
    /// When the file was last changed, in milliseconds since 1970.
    modified: Option<u64>,
    /// When the app found it, in milliseconds since 1970.
    since: Option<u64>,
    /// How to hide it when it is no key.
    ignore: Option<Hide>,
    /// The repository's folder.
    repository: Option<String>,
    /// What moving it does; none when it cannot be moved.
    change: Option<Change>,
    /// How many lines go in all when it is removed; none when the user has to do that.
    removes: Option<usize>,
    /// The last time an agent was refused its file.
    blocked: Option<LastBlock>,
    watched: Watched,
}

/// A line to add to a `.locksmithignore`.
#[derive(Serialize, Debug)]
struct Hide {
    file: String,
    line: String,
}

#[derive(Serialize, Debug)]
struct Change {
    /// A name for the secret.
    name: String,
    /// One for each place the key stands in.
    edits: Vec<Edit>,
}

#[derive(Serialize, Debug)]
struct Edit {
    before: String,
    after: Option<String>,
}

#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    /// In the workspace, and out of the file.
    Moved,
    /// The key waits for an approval; the file is unchanged.
    WaitsForApproval,
    /// In the workspace, but the file could not be changed.
    StillInFile,
}

#[derive(Serialize, Debug)]
struct Moved {
    outcome: Outcome,
    report: Report,
}

/// A file that still has its keys, and why.
#[derive(Serialize, Debug)]
struct Unchanged {
    /// None when the finding is of an older scan.
    file: Option<String>,
    why: String,
}

#[derive(Serialize, Debug)]
struct Removed {
    kept: Vec<Unchanged>,
    report: Report,
}

impl Scan {
    fn at(config_dir: &Path, asked_about: &'static [&'static str]) -> Self {
        let store = Store::at(config_dir);
        Self {
            at: store.scanned(),
            store,
            asked_about,
            log: Some(Log::at(config_dir)),
            ..Self::default()
        }
    }

    /// Folders of the home folder that are not looked in.
    fn left_out(&self) -> Vec<&'static str> {
        let added = self.store.folders();
        let all = self.asked_about.iter().copied();
        all.filter(|f| !added.iter().any(|a| a == f)).collect()
    }

    fn run(&mut self, home: &Path) {
        if let Some(log) = &self.log {
            // Without it nothing is noted, and the scan is as good.
            let _ = log.start().and_then(|()| log.drop_old());
        }
        let left_out = self.left_out();
        let mut before = std::mem::take(&mut self.findings);
        // It takes a while, and nothing waits for the database meanwhile.
        let files = scan::files(home, &left_out).into_iter();
        let all: Vec<_> = files.map(Looked::at).collect();
        self.store.begin();
        self.store.forget_files();
        for l in all {
            self.put(self.findings.len(), l, &mut before, How::Removed);
        }
        self.log_read = None;
        self.hear(home, &mut before);
        // Files the scan does not come by, such as one an agent was refused long ago.
        for path in self.store.open_files() {
            if self.store.file(&path).is_some() {
                continue;
            }
            let real = path
                .to_str()
                .and_then(|p| refusals::file_of(p, home, &left_out));
            if real.as_ref() == Some(&path) {
                self.read(&refusals::file(&path, home), &mut before);
            } else if !refusals::is_left_out(&path, home, &left_out) && is_gone(&path) {
                self.store.update(&path, &[], How::Removed, |_| false);
            } else {
                self.store.forget(&path);
            }
        }
        self.store.tidy();
        let now = SystemTime::now();
        self.store.was_scanned(now);
        self.store.end();
        (self.at, self.loaded) = (Some(now), true);
    }

    /// Finds the keys again that the last scan found, after a start of the app: it reads only the files that had one.
    fn load(&mut self) {
        for path in self.store.open_files() {
            if let Some(Seen { root, .. }) = self.store.file(&path) {
                let root = root.into();
                self.read(&File { path, root }, &mut Vec::new());
            }
        }
        self.loaded = true;
    }

    /// Looks for what changed since the last time: files that were read, and what agents were refused. Says whether something
    /// did.
    fn round(&mut self, home: &Path) -> bool {
        let changed: Vec<File> = self
            .store
            .files()
            .into_iter()
            .filter(|(path, then)| changed_at(path) != then.modified)
            .map(|(path, then)| File {
                path,
                root: then.root.into(),
            })
            .collect();
        for f in &changed {
            self.look(f, How::Removed);
        }
        self.hear(home, &mut Vec::new()) || !changed.is_empty()
    }

    /// Reads what the hooks refused, when there is more of it, and looks at the files it names. Says whether there was.
    fn hear(&mut self, home: &Path, before: &mut Vec<Finding>) -> bool {
        let Some(log) = &self.log else { return false };
        let now = std::fs::metadata(log.path()).ok();
        let now = now.and_then(|m| Some((m.len(), m.modified().ok()?)));
        if now == self.log_read {
            return false;
        }
        self.log_read = now;
        self.refusals = refusals::all(&log.read(), home, &self.left_out());
        for t in self.refusals.clone() {
            let then = self.store.file(&t.path).map(|s| s.modified);
            if then.is_none() {
                self.read(&refusals::file(&t.path, home), before);
            } else if then != Some(changed_at(&t.path)) {
                self.look(&refusals::file(&t.path, home), How::Removed);
            }
        }
        self.store.tidy();
        true
    }

    /// Reads one file, in place of what was known of it. `how`: what became of the keys that are no longer in it.
    fn look(&mut self, file: &File, how: How) {
        let at = self
            .findings
            .iter()
            .position(|f| f.path == file.path)
            .unwrap_or(self.findings.len());
        let all = std::mem::take(&mut self.findings);
        let (mut before, others) = all.into_iter().partition(|f| f.path == file.path);
        self.findings = others;
        self.put(at, Looked::at(file.clone()), &mut before, how);
        self.store.tidy();
    }

    /// Reads a file nothing is known of now.
    fn read(&mut self, file: &File, before: &mut Vec<Finding>) {
        let looked = Looked::at(file.clone());
        self.put(self.findings.len(), looked, before, How::Removed);
    }

    /// Puts what is known of a file at `at`. A key that was there `before` keeps its number, so what the user selected or
    /// opened stays when a program writes the file again.
    fn put(&mut self, at: usize, looked: Looked, before: &mut Vec<Finding>, how: How) {
        let Looked {
            file,
            modified,
            keys,
        } = looked;
        let seen = Seen {
            root: file.root.to_path_buf(),
            modified,
            read: keys.is_some(),
        };
        self.store.saw(&file.path, &seen);
        let known = keys.is_some() || is_gone(&file.path);
        let keys = keys.unwrap_or_default();
        // What cannot be read has no keys.
        let mut pages = Vec::new();
        if known {
            // The same key under another name is still there.
            let now = keys.iter().map(|k| {
                let mut all = before.iter();
                let was = all.find(|b| b.path == file.path && b.key.mark == k.mark);
                (was.map(|w| w.page), k.is())
            });
            let now: Vec<_> = now.collect();
            pages = self
                .store
                .update(&file.path, &now, how, |rule| scan::is_hidden(&file, rule));
        }
        for (i, (key, page)) in keys.into_iter().zip(pages).enumerate() {
            let same = before
                .iter()
                .position(|b| b.path == file.path && b.key.mark == key.mark);
            let id = same.map_or_else(
                || {
                    self.last_id += 1;
                    self.last_id
                },
                |i| before.remove(i).id,
            );
            let finding = Finding {
                id,
                page,
                path: file.path.clone(),
                root: file.root.to_path_buf(),
                modified,
                key,
            };
            self.findings.insert(at + i, finding);
        }
    }

    fn refresh(&mut self, home: &Path, again: bool) {
        if again || !self.is_fresh() {
            self.run(home);
        } else {
            if !self.loaded {
                self.load();
            }
            self.round(home);
        }
    }

    fn is_fresh(&self) -> bool {
        self.at
            .is_some_and(|at| at.elapsed().is_ok_and(|age| age < FRESH))
    }

    fn report(&self, home: &Path) -> Report {
        let left_out = self.left_out();
        Report {
            at: self.at.and_then(millis).unwrap_or(0),
            files: self.store.how_many_files(),
            folders: self
                .asked_about
                .iter()
                .map(|name| Folder {
                    name,
                    added: !left_out.contains(name),
                })
                .collect(),
            findings: self
                .findings
                .iter()
                .map(|f| {
                    let blocked = self.refusals.iter().find(|t| t.path == f.path);
                    let since = self.store.since(f.page);
                    f.shown(home, since, blocked.map(Refusal::shown))
                })
                .collect(),
            resolved: self
                .store
                .resolved()
                .into_iter()
                .map(|(e, r)| Gone {
                    page: e.page,
                    file: short(&e.path, home),
                    rule: e.is.rule,
                    name: e.is.name,
                    how: r.how,
                    at: r.at,
                    watched: Watched::of(&e.path),
                })
                .collect(),
        }
    }

    /// Adds a folder to the scan, or takes it out again. The system may ask the user first.
    fn add_folder(&mut self, name: &str, on: bool, home: &Path) -> Result<()> {
        if !self.asked_about.contains(&name) {
            return Err(err(Kind::BadRequest, "This folder cannot be added."));
        }
        if on && let Err(e) = std::fs::read_dir(home.join(name)) {
            return Err(if e.kind() == std::io::ErrorKind::NotFound {
                err(Kind::BadRequest, "This folder is not there.")
            } else {
                err(
                    Kind::Unavailable,
                    "Locksmith may not read this folder. Allow it in System Settings, Privacy & Security, Files & Folders.",
                )
            });
        }
        if self.store.add_folder(name, on).is_err() {
            return Err(err(
                Kind::Unavailable,
                "This could not be saved. Try again.",
            ));
        }
        self.run(home);
        Ok(())
    }

    /// The file of finding `id`, if it is still there.
    fn file(&self, id: u64) -> Result<&Path> {
        self.findings
            .iter()
            .find(|f| f.id == id)
            .map(|f| f.path.as_path())
            .filter(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file()))
            .ok_or_else(|| err(Kind::BadRequest, "The file is no longer there. Scan again."))
    }

    /// Findings of one file as the file is now, not as it was at the scan. When one changed, the file is read again and
    /// it fails.
    fn current(&mut self, ids: &[u64]) -> Result<(File, Zeroizing<Vec<u8>>, Vec<Key>)> {
        let changed = || {
            err(
                Kind::BadRequest,
                "The file changed since the scan. Look at the finding again.",
            )
        };
        let of = |id: &u64| self.findings.iter().find(|f| f.id == *id);
        let all: Option<Vec<_>> = ids.iter().map(of).collect();
        let all = all.ok_or_else(changed)?;
        let f = all.first().ok_or_else(changed)?;
        let file = File {
            path: f.path.clone(),
            root: f.root.as_path().into(),
        };
        let keys: Vec<Key> = all.iter().map(|f| f.key.clone()).collect();
        if let Some(data) = scan::read(&file.path) {
            let now = scan::keys(&file, &data);
            if keys.iter().all(|k| now.contains(k)) {
                return Ok((file, data, keys));
            }
        }
        self.look(&file, How::Removed);
        Err(changed())
    }

    /// The lines around the key of finding `id`, with every secret masked.
    fn around(&mut self, id: u64) -> Result<Vec<around::Line>> {
        let (file, data, keys) = self.current(&[id])?;
        Ok(around::around(&file, &data, &keys[0]))
    }

    /// Takes keys out of their files for good. A file changes once, for all its keys or for none.
    fn remove_keys(&mut self, ids: &[u64], home: &Path) -> Vec<Unchanged> {
        // By file, as they are before any of the numbers change.
        let mut files: Vec<(Option<PathBuf>, Vec<u64>)> = Vec::new();
        for &id in ids {
            let path = self.findings.iter().find(|f| f.id == id);
            let path = path.map(|f| f.path.clone());
            match files.iter_mut().find(|(p, _)| *p == path) {
                Some((_, ids)) => ids.push(id),
                None => files.push((path, vec![id])),
            }
        }
        let mut kept = Vec::new();
        for (path, ids) in files {
            if let Err(e) = self.remove_from_file(&ids) {
                kept.push(Unchanged {
                    file: path.map(|p| short(&p, home)),
                    why: e.message,
                });
            }
        }
        kept
    }

    fn remove_from_file(&mut self, ids: &[u64]) -> Result<()> {
        let (file, data, keys) = self.current(ids)?;
        let cuts: Option<Vec<_>> = keys.iter().map(Key::cuts).collect();
        let cuts =
            cuts.ok_or_else(|| err(Kind::BadRequest, "Remove this key from the file yourself."))?;
        remove(&file.path, &data, cuts.concat()).map_err(|_| {
            err(
                Kind::Unavailable,
                "The file could not be changed. Remove the key from it yourself.",
            )
        })?;
        self.look(&file, How::Removed);
        Ok(())
    }

    fn move_key(&mut self, session: &Session, id: u64, to: &Target) -> Result<Outcome> {
        let (file, data, keys) = self.current(&[id])?;
        let places = keys[0]
            .places()
            .ok_or_else(|| err(Kind::BadRequest, "This key cannot be moved from its file."))?;
        let value = SecretBytes::new(data[places[0].value.clone()].to_vec());
        let saved = workspace::save(session, to, &value)?;
        drop(value);
        let cuts = places.iter().map(|p| p.cut.clone()).collect();
        let outcome = match saved {
            Saved::WaitsForApproval => Outcome::WaitsForApproval,
            Saved::Now if remove(&file.path, &data, cuts).is_ok() => Outcome::Moved,
            Saved::Now => Outcome::StillInFile,
        };
        self.look(&file, How::Moved);
        Ok(outcome)
    }
}

/// Milliseconds since 1970.
fn millis(at: SystemTime) -> Option<u64> {
    let since = at.duration_since(UNIX_EPOCH).ok()?;
    u64::try_from(since.as_millis()).ok()
}

/// A path as the user writes it, with `~` for the home folder.
fn short(path: &Path, home: &Path) -> String {
    match path.strip_prefix(home) {
        Ok(p) => format!("~/{}", p.display()),
        Err(_) => path.display().to_string(),
    }
}

fn changed_at(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

/// The file is not there, which is not the same as the system keeping it from the app.
fn is_gone(path: &Path) -> bool {
    std::fs::metadata(path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
}

/// The name of the repository's folder, when `root` is one.
fn repository(root: &Path, home: &Path) -> Option<String> {
    let name = (root != home).then(|| root.file_name()).flatten()?;
    Some(name.to_string_lossy().into_owned())
}

fn hide(path: &Path, root: &Path, rule: &str, home: &Path) -> Option<Hide> {
    scan::ignore_line(path, root, rule).map(|line| Hide {
        file: short(&root.join(ls_hooks::ignore::FILE), home),
        line,
    })
}

impl Key {
    fn is(&self) -> Is {
        Is {
            rule: self.rule.to_owned(),
            name: self.name().map(str::to_owned),
        }
    }
}

impl Finding {
    fn shown(&self, home: &Path, since: Option<u64>, blocked: Option<LastBlock>) -> Shown {
        Shown {
            id: self.id,
            page: self.page,
            file: short(&self.path, home),
            lines: self.key.spots.iter().map(|s| s.line).collect(),
            rule: self.key.rule,
            sure: self.key.confidence == Confidence::High,
            modified: self.modified.and_then(millis),
            since,
            ignore: hide(&self.path, &self.root, self.key.rule, home),
            repository: repository(&self.root, home),
            change: self.key.places().map(|places| Change {
                name: places[0].name.clone(),
                edits: places
                    .iter()
                    .map(|p| Edit {
                        before: p.before.clone(),
                        after: p.after.clone(),
                    })
                    .collect(),
            }),
            removes: (self.key.cuts()).map(|_| self.key.spots.iter().map(|s| s.lines).sum()),
            blocked,
            watched: Watched::of(&self.path),
        }
    }
}

/// Which reads of a file by an agent the recorder tells of. It goes by the file's name (`secret.rs` in `agent-audit`): that
/// nobody read a `.zshrc` is not known.
#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Watched {
    Yes,
    /// Not of the programs that sign in with it, such as `aws` with `~/.aws/credentials`.
    NotSignIn,
    No,
}

impl Watched {
    fn of(path: &Path) -> Self {
        match ls_secret_files::find(&path.to_string_lossy()) {
            Some(f) if f.tools.is_empty() => Self::Yes,
            Some(_) => Self::NotSignIn,
            None => Self::No,
        }
    }
}

/// Takes `cuts` out of the file, which must still hold `data`. The new content is written beside it and put in its place
/// in one step, so a crash leaves the old file or the new one.
fn remove(path: &Path, data: &[u8], mut cuts: Vec<Range<usize>>) -> std::io::Result<()> {
    cuts.sort_by_key(|c| c.start);
    let folder = path.parent().ok_or(std::io::ErrorKind::NotFound)?;
    let beside = folder.join(format!(".locksmith-{}.tmp", std::process::id()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    // It holds the rest of the file, which may have other keys.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut new = options.open(&beside)?;
    let written = (|| {
        // Two rules may find the same text, so a cut may start inside the one before it.
        let mut at = 0;
        for cut in cuts {
            new.write_all(&data[at..cut.start.max(at)])?;
            at = at.max(cut.end);
        }
        new.write_all(&data[at..])?;
        new.set_permissions(std::fs::metadata(path)?.permissions())?;
        new.sync_all()?;
        if *Zeroizing::new(std::fs::read(path)?) != *data {
            return Err(std::io::ErrorKind::ResourceBusy.into());
        }
        std::fs::rename(&beside, path)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&beside);
    }
    written
}

/// Opens a file in the user's text editor. macOS has no app for a name like `.env`, so it is told to use the editor.
pub(crate) fn edit(path: &Path) -> std::io::Result<()> {
    if cfg!(target_os = "macos") {
        let done = std::process::Command::new("/usr/bin/open")
            .arg("-t")
            .arg(path)
            .status()?;
        return if done.success() {
            Ok(())
        } else {
            Err(std::io::ErrorKind::Other.into())
        };
    }
    open::that_detached(path)
}

fn home(app: &AppHandle) -> Result<PathBuf> {
    app.path()
        .home_dir()
        .and_then(|h| Ok(h.canonicalize()?))
        .map_err(|_| err(Kind::Unavailable, "Your home folder could not be read."))
}

/// Adds what agents try to use, from the first scan on, and tells the window. It never scans the computer.
fn watch(app: &AppHandle, state: &Findings) {
    loop {
        std::thread::sleep(EVERY);
        let Ok(home) = home(app) else { continue };
        let changed = {
            let mut scan = state.0.lock().unwrap_or_else(PoisonError::into_inner);
            scan.loaded && scan.hear(&home, &mut Vec::new())
        };
        if changed {
            let _ = app.emit("findings", ());
        }
    }
}

/// The last scan with the files that changed since read again, or a new one when there is none, it is old, or the user
/// asks for it (`again`).
#[tauri::command]
async fn found(app: AppHandle, state: State<'_, Arc<Findings>>, again: bool) -> Result<Report> {
    with(&app, &state, move |scan, home| {
        scan.refresh(home, again);
        Ok(scan.report(home))
    })
    .await
}

/// Adds the folder `name` of the home folder to the scan, or takes it out again.
#[tauri::command]
async fn add_folder(
    app: AppHandle,
    state: State<'_, Arc<Findings>>,
    name: String,
    on: bool,
) -> Result<Report> {
    with(&app, &state, move |scan, home| {
        scan.add_folder(&name, on, home)?;
        Ok(scan.report(home))
    })
    .await
}

/// How the files agents were kept from are now.
#[tauri::command]
async fn states(
    app: AppHandle,
    state: State<'_, Arc<Findings>>,
    of: Vec<Blocked>,
) -> Result<Vec<Option<FileState>>> {
    with(&app, &state, move |scan, home| {
        scan.refresh(home, false);
        Ok(scan.states(&of, home))
    })
    .await
}

/// What the hooks kept from agents in the last 30 days. It waits for no scan.
#[tauri::command]
async fn refused() -> Result<Vec<refusals::Kept>> {
    crate::blocking(|| Ok(refusals::kept(&Log::at(&ls_core::config_dir()).read()))).await
}

/// Runs `work` on the last scan, away from the window's thread.
async fn with<T: Send + 'static>(
    app: &AppHandle,
    state: &Arc<Findings>,
    work: impl FnOnce(&mut Scan, &Path) -> Result<T> + Send + 'static,
) -> Result<T> {
    let state = state.clone();
    let home = home(app)?;
    crate::blocking(move || {
        let mut scan = state.0.lock().unwrap_or_else(PoisonError::into_inner);
        work(&mut scan, &home)
    })
    .await
}

/// Moves the key of finding `id` to a new secret `name`, and takes it out of its file.
#[tauri::command]
async fn move_key(
    app: AppHandle,
    state: State<'_, Arc<Findings>>,
    session: State<'_, Arc<Session>>,
    id: u64,
    project: String,
    environment: String,
    name: String,
) -> Result<Moved> {
    let session = session.inner().clone();
    let to = Target {
        project,
        environment,
        name,
    };
    with(&app, &state, move |scan, home| {
        let outcome = scan.move_key(&session, id, &to)?;
        Ok(Moved {
            outcome,
            report: scan.report(home),
        })
    })
    .await
}

/// The lines around the key of finding `id`, as its file is now.
#[tauri::command]
async fn lines_around(
    app: AppHandle,
    state: State<'_, Arc<Findings>>,
    id: u64,
) -> Result<Vec<around::Line>> {
    with(&app, &state, move |scan, _| scan.around(id)).await
}

/// Opens the file of finding `id` in the user's text editor.
#[tauri::command]
async fn open_file(state: State<'_, Arc<Findings>>, id: u64) -> Result<()> {
    let state = state.inner().clone();
    crate::blocking(move || {
        let scan = state.0.lock().unwrap_or_else(PoisonError::into_inner);
        edit(scan.file(id)?).map_err(|_| err(Kind::Unavailable, "The file could not be opened."))
    })
    .await
}

/// Takes the keys of findings `ids` out of their files. No copy is kept, so the window asks the user first.
#[tauri::command]
async fn remove_keys(
    app: AppHandle,
    state: State<'_, Arc<Findings>>,
    ids: Vec<u64>,
) -> Result<Removed> {
    with(&app, &state, move |scan, home| {
        let kept = scan.remove_keys(&ids, home);
        Ok(Removed {
            kept,
            report: scan.report(home),
        })
    })
    .await
}
