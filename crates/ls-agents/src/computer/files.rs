//! Changing a file that others write to as well.

use std::fs;
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub(crate) fn said(what: &str, e: &std::io::Error) -> String {
    format!("cannot {what}: {}", e.kind())
}

/// The file's text, `None` when there is no such file.
pub(crate) fn read(path: &Path) -> Result<Option<String>, String> {
    match fs::read_to_string(path) {
        Ok(t) => Ok(Some(t)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(said("read the file", &e)),
    }
}

pub(crate) fn delete(path: &Path) -> Result<bool, String> {
    fs::remove_file(path)
        .map(|()| true)
        .map_err(|e| said("delete the file", &e))
}

pub(crate) fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(suffix);
    p.into()
}

/// Where the file really is: people keep their settings in another folder and link to them.
pub(crate) fn real(path: &Path) -> Result<PathBuf, String> {
    match path.symlink_metadata() {
        Ok(m) if m.is_symlink() => {
            fs::canonicalize(path).map_err(|_| "is a link to a file that does not exist".into())
        }
        _ => Ok(path.to_owned()),
    }
}

/// Replace the file's text with what `f` makes of it. `false` when that is the same text. `f` runs
/// again when somebody else wrote the file meanwhile.
pub(crate) fn edit(
    path: &Path,
    mode_if_new: u32,
    mut f: impl FnMut(&str) -> Result<String, String>,
) -> Result<bool, String> {
    for _ in 0..5 {
        let old = read(path)?;
        let new = f(old.as_deref().unwrap_or(""))?;
        if new == old.as_deref().unwrap_or("") {
            return Ok(false);
        }
        let target = real(path)?;
        let temp = write_beside(&target, &new, mode_if_new)?;
        if read(path)? != old {
            let _ = fs::remove_file(&temp);
            continue;
        }
        return fs::rename(&temp, &target).map(|()| true).map_err(|e| {
            let _ = fs::remove_file(&temp);
            said("replace the file", &e)
        });
    }
    Err("another program keeps writing to it".into())
}

/// The new text in a hidden file in the same folder, with the permissions of the one it replaces.
fn write_beside(target: &Path, text: &str, mode_if_new: u32) -> Result<PathBuf, String> {
    let dir = target.parent().ok_or("has no folder")?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| said("make its folder", &e))?;
    let mode = fs::metadata(target).map_or(mode_if_new, |m| m.permissions().mode() & 0o7777);
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let temp = dir.join(format!(".locksmith-{}-{nonce}.tmp", std::process::id()));
    let write = || {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        file.write_all(text.as_bytes())?;
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        file.sync_all()
    };
    write().map_err(|e| {
        let _ = fs::remove_file(&temp);
        said("write the file", &e)
    })?;
    Ok(temp)
}

/// The lock of an agent that keeps a folder beside the file while it writes.
pub(crate) struct Lock(PathBuf);

impl Lock {
    /// A lock this old was left behind by a program that died (the agent's own limit).
    const STALE: Duration = Duration::from_secs(10);

    pub fn take(path: PathBuf) -> Result<Lock, String> {
        for _ in 0..20 {
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Lock(path)),
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
                Err(e) => return Err(said("lock the file", &e)),
            }
            let age = fs::metadata(&path)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok());
            if age.is_some_and(|a| a > Self::STALE) {
                let _ = fs::remove_dir(&path);
            } else {
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        Err("the agent is writing to it now".into())
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = fs::remove_dir(&self.0);
    }
}
