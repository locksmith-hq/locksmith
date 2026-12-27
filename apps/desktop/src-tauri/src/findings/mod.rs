//! Part of the app: keys left in files on this computer, and moving them to the workspace. A Tauri plugin; its commands
//! are named in `commands.txt`. The window hears `findings` when the list changed.
//!
//! A key is read here, sealed and sent, and its memory is wiped. The window learns the file, the line and the kind of
//! key, never the key, and names a finding by its number: it cannot name a file. A file is changed only after the
//! workspace has the key, or when the user says to remove it.

mod followed;
mod place;
mod scan;
#[cfg(test)]
mod tests;
mod tried;
mod workspace;

use crate::error::{Kind, Result, err};
use crate::session::Session;
use followed::Followed;
use ls_envelope::SecretBytes;
use ls_hooks::refused::Log;
use ls_hooks::rules::Confidence;
use scan::{File, Key};
use serde::Serialize;
use std::collections::BTreeMap;
use std::io::Write;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tauri::plugin::{Builder, TauriPlugin};
use tauri::{AppHandle, Emitter, Manager, State, Wry};
use tried::{Tried, Try};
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
            dismiss,
            scan_file
        ])
        .setup(|app, _| {
            let state = Arc::new(Findings(Mutex::new(Scan {
                left_out: scan::left_out(),
                log: Some(Log::at(&ls_core::config_dir())),
                followed: Followed::at(&ls_core::config_dir()),
                ..Scan::default()
            })));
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
    files: usize,
    findings: Vec<Finding>,
    /// Numbers are never used twice, so an old window cannot mean another finding.
    last_id: u64,
    /// Every file that was read, with its root and when it was last changed.
    seen: BTreeMap<PathBuf, (PathBuf, Option<SystemTime>)>,
    /// Folders of the home folder that are not looked in.
    left_out: &'static [&'static str],
    /// Files in those folders that are read all the same, because the user had them scanned.
    followed: Followed,
    /// Where the hooks note what they refused.
    log: Option<Log>,
    /// The log's length and time when it was read.
    log_read: Option<(u64, SystemTime)>,
    tried: Vec<(u64, Tried)>,
}

struct Finding {
    id: u64,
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
    /// Folders of the home folder that were not looked in.
    left_out: &'static [&'static str],
    findings: Vec<Shown>,
}

#[derive(Serialize, Debug)]
struct Shown {
    id: u64,
    file: String,
    /// Every line the key starts on; none when no key is known in the file.
    lines: Vec<usize>,
    /// The rule that found it, such as `stripe-live-key`.
    rule: &'static str,
    /// The format is one only that kind of key has; else it looks like a secret and stands beside a name that says so.
    sure: bool,
    /// When the file was last changed, in milliseconds since 1970.
    modified: Option<u64>,
    /// How to hide it when it is no key.
    ignore: Option<Hide>,
    /// The repository's folder.
    repository: Option<String>,
    /// What moving it does; none when it cannot be moved.
    change: Option<Change>,
    /// How many lines go in all when it is removed; none when the user has to do that.
    removes: Option<usize>,
    /// The last time an agent tried to use it.
    tried: Option<Try>,
    kind: Is,
}

#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Is {
    Key,
    /// A file made for secrets in which no key is known.
    File,
    /// The same in a folder that is not looked in.
    UnreadFile,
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
struct Kept {
    /// None when the finding is of an older scan.
    file: Option<String>,
    why: String,
}

#[derive(Serialize, Debug)]
struct Removed {
    kept: Vec<Kept>,
    report: Report,
}

impl Scan {
    fn run(&mut self, home: &Path) {
        if let Some(log) = &self.log {
            // Without it nothing is noted, and the scan is as good.
            let _ = log.start().and_then(|()| log.drop_lines(|_| false));
        }
        let mut before = std::mem::take(&mut self.findings);
        self.seen.clear();
        for f in &scan::files(home) {
            self.read(f, &mut before);
        }
        // A list that cannot be written is tidied the next time.
        let _ = self.followed.drop_deleted();
        for path in self.followed.paths().to_vec() {
            // The list is a file any program of the user can write, so a name is judged here too.
            let secret = ls_secret_files::find(&path.to_string_lossy()).is_some();
            if secret && !self.seen.contains_key(&path) && std::fs::File::open(&path).is_ok() {
                self.read(&tried::file(&path, home), &mut before);
            }
        }
        self.log_read = None;
        self.hear(home, &mut before);
        self.files = self.seen.len();
        self.at = Some(SystemTime::now());
    }

    /// Looks for what changed since the last time: files that were read, and what agents tried. Says whether something
    /// did.
    fn round(&mut self, home: &Path) -> bool {
        let changed: Vec<File> = self
            .seen
            .iter()
            .filter(|(path, (_, then))| changed_at(path) != *then)
            .map(|(path, (root, _))| File {
                path: path.clone(),
                root: root.as_path().into(),
            })
            .collect();
        for f in &changed {
            self.look(f);
        }
        self.hear(home, &mut Vec::new()) || !changed.is_empty()
    }

    /// Reads what the hooks refused, when there is more of it, and looks at the files it names. Says whether something
    /// changed.
    fn hear(&mut self, home: &Path, before: &mut Vec<Finding>) -> bool {
        let Some(log) = &self.log else { return false };
        let now = std::fs::metadata(log.path()).ok();
        let now = now.and_then(|m| Some((m.len(), m.modified().ok()?)));
        if now == self.log_read {
            return false;
        }
        self.log_read = now;
        let new = tried::all(&log.read(), home, self.left_out, self.followed.paths());
        let mut tried = Vec::new();
        for t in new {
            let then = self.seen.get(&t.path).map(|(_, then)| *then);
            if t.unread || then == Some(changed_at(&t.path)) {
                // Nothing to read.
            } else if then.is_some() {
                self.look(&tried::file(&t.path, home));
            } else {
                self.read(&tried::file(&t.path, home), before);
            }
            let known = self.tried.iter().find(|(_, b)| b.path == t.path);
            let id = known.map_or_else(
                || {
                    self.last_id += 1;
                    self.last_id
                },
                |(id, _)| *id,
            );
            tried.push((id, t));
        }
        let changed = tried != self.tried;
        self.tried = tried;
        changed
    }

    /// A file an agent tried, when the list has no key of it.
    fn only_tried(&self, id: u64, t: &Tried, home: &Path) -> Option<Shown> {
        let (root, modified) = if t.unread {
            (home, None)
        } else {
            let (root, modified) = self.seen.get(&t.path)?;
            let known = self.findings.iter().any(|f| f.path == t.path);
            let empty = std::fs::metadata(&t.path).map_or(true, |m| m.len() == 0);
            if known || empty {
                return None;
            }
            (root.as_path(), *modified)
        };
        let file = File {
            path: t.path.clone(),
            root: root.into(),
        };
        (!scan::is_hidden(&file, tried::FILE_RULE)).then(|| Shown {
            id,
            file: short(&t.path, home),
            lines: Vec::new(),
            rule: tried::FILE_RULE,
            sure: false,
            modified: modified.and_then(millis),
            ignore: hide(&t.path, root, tried::FILE_RULE, home),
            repository: repository(root, home),
            change: None,
            removes: None,
            tried: Some(t.shown()),
            kind: if t.unread { Is::UnreadFile } else { Is::File },
        })
    }

    /// Reads the file of finding `id`, which is in a folder the app does not look in, now and from now on. The system may
    /// ask the user first.
    fn follow(&mut self, id: u64, home: &Path) -> Result<()> {
        let gone = "The file is no longer there.";
        let tried = self.tried.iter().find(|(i, t)| *i == id && t.unread);
        let path = tried.map(|(_, t)| t.path.clone());
        let path = path.ok_or_else(|| err(Kind::BadRequest, gone))?;
        if let Err(e) = std::fs::File::open(&path) {
            if e.kind() == std::io::ErrorKind::NotFound {
                // If the log cannot be changed, it is listed until the user dismisses it.
                let _ = self.forget(|i, _| i == id);
                return Err(err(Kind::BadRequest, gone));
            }
            return Err(err(
                Kind::Unavailable,
                "Locksmith may not read this file. Allow it in System Settings, Privacy & Security, Files & Folders.",
            ));
        }
        let real = path.canonicalize().unwrap_or_else(|_| path.clone());
        self.followed
            .add(&path)
            .and_then(|()| self.followed.add(&real))
            .map_err(|_| err(Kind::Unavailable, "The file could not be added. Try again."))?;
        self.log_read = None;
        self.hear(home, &mut Vec::new());
        Ok(())
    }

    /// Forgets that an agent tried a file. It comes back when an agent tries again.
    fn forget(&mut self, is: impl Fn(u64, &Tried) -> bool) -> std::io::Result<()> {
        let Some(at) = self.tried.iter().position(|(id, t)| is(*id, t)) else {
            return Ok(());
        };
        let names = &self.tried[at].1.names;
        if let Some(log) = &self.log {
            log.drop_lines(|r| names.contains(&r.path))?;
        }
        self.tried.remove(at);
        Ok(())
    }

    /// Reads one file, in place of what was known of it.
    fn look(&mut self, file: &File) {
        let at = self
            .findings
            .iter()
            .position(|f| f.path == file.path)
            .unwrap_or(self.findings.len());
        let all = std::mem::take(&mut self.findings);
        let (mut before, others) = all.into_iter().partition(|f| f.path == file.path);
        self.findings = others;
        let had = !before.is_empty();
        self.read_at(at, file, &mut before);
        if had && !self.findings.iter().any(|f| f.path == file.path) {
            // Its keys were taken out, so what an agent tried before that is settled. If the log cannot be changed, the
            // file is listed until the user dismisses it.
            let _ = self.forget(|_, t| t.path == file.path);
        }
    }

    /// Reads a file nothing is known of now.
    fn read(&mut self, file: &File, before: &mut Vec<Finding>) {
        self.read_at(self.findings.len(), file, before);
    }

    /// A key that was there `before` keeps its number, so what the user selected or opened stays when a program writes
    /// the file again.
    fn read_at(&mut self, at: usize, file: &File, before: &mut Vec<Finding>) {
        // Asked before the file is read, so a change in between is seen the next time.
        let modified = changed_at(&file.path);
        self.seen
            .insert(file.path.clone(), (file.root.to_path_buf(), modified));
        let keys = scan::read(&file.path).map_or_else(Vec::new, |d| scan::keys(file, &d));
        for (i, key) in keys.into_iter().enumerate() {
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
                path: file.path.clone(),
                root: file.root.to_path_buf(),
                modified,
                key,
            };
            self.findings.insert(at + i, finding);
        }
    }

    fn is_fresh(&self) -> bool {
        self.at
            .is_some_and(|at| at.elapsed().is_ok_and(|age| age < FRESH))
    }

    fn report(&self, home: &Path) -> Report {
        Report {
            at: self.at.and_then(millis).unwrap_or(0),
            files: self.files,
            left_out: self.left_out,
            findings: self
                .findings
                .iter()
                .map(|f| {
                    let tried = self.tried.iter().find(|(_, t)| t.path == f.path);
                    f.shown(home, tried.map(|(_, t)| t.shown()))
                })
                .chain(
                    self.tried
                        .iter()
                        .filter_map(|(id, t)| self.only_tried(*id, t, home)),
                )
                .collect(),
        }
    }

    /// The file of finding `id`, if it is still there.
    fn file(&self, id: u64) -> Result<&Path> {
        self.findings
            .iter()
            .find(|f| f.id == id)
            .map(|f| f.path.as_path())
            .or_else(|| {
                let (_, t) = self.tried.iter().find(|(i, _)| *i == id)?;
                Some(t.path.as_path())
            })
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
        self.look(&file);
        Err(changed())
    }

    /// Takes keys out of their files for good. A file changes once, for all its keys or for none.
    fn remove_keys(&mut self, ids: &[u64], home: &Path) -> Vec<Kept> {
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
                kept.push(Kept {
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
        self.look(&file);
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
        self.look(&file);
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

impl Finding {
    fn shown(&self, home: &Path, tried: Option<Try>) -> Shown {
        Shown {
            id: self.id,
            file: short(&self.path, home),
            lines: self.key.spots.iter().map(|s| s.line).collect(),
            rule: self.key.rule,
            sure: self.key.confidence == Confidence::High,
            modified: self.modified.and_then(millis),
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
            tried,
            kind: Is::Key,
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
fn edit(path: &Path) -> std::io::Result<()> {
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
            scan.at.is_some() && scan.hear(&home, &mut Vec::new())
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
    let state = state.inner().clone();
    let home = home(&app)?;
    crate::blocking(move || {
        let mut scan = state.0.lock().unwrap_or_else(PoisonError::into_inner);
        if again || !scan.is_fresh() {
            scan.run(&home);
        } else {
            scan.round(&home);
        }
        Ok(scan.report(&home))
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
    let (state, session) = (state.inner().clone(), session.inner().clone());
    let home = home(&app)?;
    let to = Target {
        project,
        environment,
        name,
    };
    crate::blocking(move || {
        let mut scan = state.0.lock().unwrap_or_else(PoisonError::into_inner);
        let outcome = scan.move_key(&session, id, &to)?;
        Ok(Moved {
            outcome,
            report: scan.report(&home),
        })
    })
    .await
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
    let state = state.inner().clone();
    let home = home(&app)?;
    crate::blocking(move || {
        let mut scan = state.0.lock().unwrap_or_else(PoisonError::into_inner);
        let kept = scan.remove_keys(&ids, &home);
        Ok(Removed {
            kept,
            report: scan.report(&home),
        })
    })
    .await
}

/// Takes finding `id`, which only says that an agent tried something, off the list.
#[tauri::command]
async fn dismiss(app: AppHandle, state: State<'_, Arc<Findings>>, id: u64) -> Result<Report> {
    let state = state.inner().clone();
    let home = home(&app)?;
    crate::blocking(move || {
        let mut scan = state.0.lock().unwrap_or_else(PoisonError::into_inner);
        scan.forget(|i, _| i == id)
            .map_err(|_| err(Kind::Unavailable, "It could not be dismissed. Try again."))?;
        Ok(scan.report(&home))
    })
    .await
}

/// Reads the file of finding `id` in a folder that is not scanned, and follows it from now on.
#[tauri::command]
async fn scan_file(app: AppHandle, state: State<'_, Arc<Findings>>, id: u64) -> Result<Report> {
    let state = state.inner().clone();
    let home = home(&app)?;
    crate::blocking(move || {
        let mut scan = state.0.lock().unwrap_or_else(PoisonError::into_inner);
        scan.follow(id, &home)?;
        Ok(scan.report(&home))
    })
    .await
}
