//! Part of the app: keys left in files on this computer, and moving them to the workspace. A Tauri plugin; its commands
//! are named in `commands.txt`.
//!
//! A key is read here, sealed and sent, and its memory is wiped. The window learns the file, the line and the kind of
//! key, never the key, and names a finding by its number: it cannot name a file. A file is changed only after the
//! workspace has the key.

mod place;
mod scan;
#[cfg(test)]
mod tests;
mod workspace;

use crate::error::{Kind, Result, err};
use crate::session::Session;
use ls_envelope::SecretBytes;
use ls_hooks::rules::Confidence;
use scan::{File, Key};
use serde::Serialize;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tauri::plugin::{Builder, TauriPlugin};
use tauri::{AppHandle, Manager, State, Wry};
use workspace::{Saved, Target};
use zeroize::Zeroizing;

/// An older scan is made again when the window asks.
const FRESH: Duration = Duration::from_secs(12 * 60 * 60);

pub fn init() -> TauriPlugin<Wry> {
    Builder::new("findings")
        .invoke_handler(tauri::generate_handler![found, move_key])
        .setup(|app, _| {
            app.manage(Arc::new(Findings::default()));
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
    line: usize,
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
    /// What moving it does; none when the user has to take it out by hand.
    change: Option<Change>,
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

impl Scan {
    fn run(&mut self, home: &Path) {
        let files = scan::files(home);
        self.findings.clear();
        for f in &files {
            self.look(f);
        }
        self.files = files.len();
        self.at = Some(SystemTime::now());
    }

    /// Reads one file, in place of what was known of it.
    fn look(&mut self, file: &File) {
        let at = self
            .findings
            .iter()
            .position(|f| f.path == file.path)
            .unwrap_or(self.findings.len());
        self.findings.retain(|f| f.path != file.path);
        let keys = scan::read(&file.path).map_or_else(Vec::new, |d| scan::keys(file, &d));
        let modified = std::fs::metadata(&file.path)
            .and_then(|m| m.modified())
            .ok();
        for (i, key) in keys.into_iter().enumerate() {
            self.last_id += 1;
            let finding = Finding {
                id: self.last_id,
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
            left_out: scan::left_out(),
            findings: self.findings.iter().map(|f| f.shown(home)).collect(),
        }
    }

    fn move_key(&mut self, session: &Session, id: u64, to: &Target) -> Result<Outcome> {
        let changed = || {
            err(
                Kind::BadRequest,
                "The file changed since the scan. Look at the finding again.",
            )
        };
        let f = self
            .findings
            .iter()
            .find(|f| f.id == id)
            .ok_or_else(changed)?;
        let file = File {
            path: f.path.clone(),
            root: f.root.as_path().into(),
        };
        // The file as it is now, not as it was at the scan.
        let data = scan::read(&file.path);
        let same = data
            .as_deref()
            .is_some_and(|d| scan::keys(&file, d).contains(&f.key));
        let (Some(data), Some(place), true) = (data, &f.key.place, same) else {
            self.look(&file);
            return Err(changed());
        };
        let value = SecretBytes::new(data[place.value.clone()].to_vec());
        let saved = workspace::save(session, to, &value)?;
        drop(value);
        let outcome = match saved {
            Saved::WaitsForApproval => Outcome::WaitsForApproval,
            Saved::Now if remove(&file.path, &data, place.cut.clone()).is_ok() => Outcome::Moved,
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

impl Finding {
    fn shown(&self, home: &Path) -> Shown {
        let repository = (self.root != home)
            .then(|| self.root.file_name())
            .flatten()
            .map(|n| n.to_string_lossy().into_owned());
        Shown {
            id: self.id,
            file: short(&self.path, home),
            line: self.key.line,
            rule: self.key.rule,
            sure: self.key.confidence == Confidence::High,
            modified: self.modified.and_then(millis),
            ignore: scan::ignore_line(&self.path, &self.root, self.key.rule).map(|line| Hide {
                file: short(&self.root.join(ls_hooks::ignore::FILE), home),
                line,
            }),
            repository,
            change: self.key.place.as_ref().map(|p| Change {
                name: p.name.clone(),
                before: p.before.clone(),
                after: p.after.clone(),
            }),
        }
    }
}

/// Takes `cut` out of the file, which must still hold `data`. The new content is written beside it and put in its place
/// in one step, so a crash leaves the old file or the new one.
fn remove(path: &Path, data: &[u8], cut: std::ops::Range<usize>) -> std::io::Result<()> {
    let folder = path.parent().ok_or(std::io::ErrorKind::NotFound)?;
    let beside = folder.join(format!(".locksmith-{}.tmp", std::process::id()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    // It holds the rest of the file, which may have other keys.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut new = options.open(&beside)?;
    let written = (|| {
        new.write_all(&data[..cut.start])?;
        new.write_all(&data[cut.end..])?;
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

fn home(app: &AppHandle) -> Result<PathBuf> {
    app.path()
        .home_dir()
        .and_then(|h| Ok(h.canonicalize()?))
        .map_err(|_| err(Kind::Unavailable, "Your home folder could not be read."))
}

/// The last scan, or a new one when there is none, it is old, or the user asks for it (`again`).
#[tauri::command]
async fn found(app: AppHandle, state: State<'_, Arc<Findings>>, again: bool) -> Result<Report> {
    let state = state.inner().clone();
    let home = home(&app)?;
    crate::blocking(move || {
        let mut scan = state.0.lock().unwrap_or_else(PoisonError::into_inner);
        if again || !scan.is_fresh() {
            scan.run(&home);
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
