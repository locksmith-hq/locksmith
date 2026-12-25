//! `smith` and `locksmith-mcp`, which the agents' settings name by their full path. The app ships them beside itself, but
//! that place can move (an AppImage is mounted at a new one on each start), so they are copied to one that stays.

use std::fs::{self, File};
use std::io::{self, BufReader, Read};
use std::path::{Path, PathBuf};

const NAMES: [&str; 2] = ["smith", "locksmith-mcp"];

/// Puts the two programs of `shipped` into `kept`, replacing one that is missing or another version. False when they
/// are not there afterwards, as in a development build, which ships none.
pub fn keep(shipped: &Path, kept: &Path) -> bool {
    NAMES.iter().all(|name| {
        let (from, to) = (shipped.join(name), kept.join(name));
        same(&from, &to).unwrap_or(false) || copy(&from, &to).is_ok()
    })
}

/// Whether both are there. Much cheaper than [`keep`].
pub fn there(kept: &Path) -> bool {
    NAMES.iter().all(|name| kept.join(name).is_file())
}

pub fn paths(kept: &Path) -> [PathBuf; 2] {
    NAMES.map(|name| kept.join(name))
}

/// The folder the app was started from.
pub fn shipped() -> Option<PathBuf> {
    Some(std::env::current_exe().ok()?.parent()?.to_owned())
}

fn same(a: &Path, b: &Path) -> io::Result<bool> {
    let (a, b) = (File::open(a)?, File::open(b)?);
    if a.metadata()?.len() != b.metadata()?.len() {
        return Ok(false);
    }
    let (mut a, mut b) = (BufReader::new(a), BufReader::new(b));
    let (mut x, mut y) = ([0; 8192], [0; 8192]);
    loop {
        let n = a.read(&mut x)?;
        if n == 0 {
            return Ok(true);
        }
        b.read_exact(&mut y[..n])?;
        if x[..n] != y[..n] {
            return Ok(false);
        }
    }
}

/// In one step, so an agent that starts the program meanwhile gets the old one or the new one, never half of it.
fn copy(from: &Path, to: &Path) -> io::Result<()> {
    if !from.is_file() {
        return Err(io::ErrorKind::NotFound.into());
    }
    let folder = to.parent().ok_or(io::ErrorKind::InvalidInput)?;
    fs::create_dir_all(folder)?;
    let new = to.with_extension("new");
    // Takes the permissions along, so it stays a program.
    let copied = fs::copy(from, &new).and_then(|_| fs::rename(&new, to));
    if copied.is_err() {
        let _ = fs::remove_file(&new);
    }
    copied
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::watch::tests::Folder;

    #[test]
    fn the_programs_are_copied_once_and_again_when_they_differ() {
        let dir = Folder::new();
        let (shipped, kept) = (dir.0.join("app"), dir.0.join("data/bin"));
        assert!(!keep(&shipped, &kept));
        dir.programs("app", "one");
        assert!(keep(&shipped, &kept) && there(&kept));
        let made = |name: &str| fs::metadata(kept.join(name)).unwrap().modified().unwrap();
        let first = made("smith");
        assert!(keep(&shipped, &kept));
        assert_eq!(made("smith"), first, "nothing is written twice");

        dir.programs("app", "two");
        assert!(keep(&shipped, &kept));
        for p in paths(&kept) {
            assert!(fs::read_to_string(&p).unwrap().contains("two"));
        }
        fs::remove_file(kept.join("locksmith-mcp")).unwrap();
        assert!(!there(&kept));
        assert_eq!(fs::read_dir(&kept).unwrap().count(), 1, "no half copies");
    }

    #[test]
    fn a_folder_that_cannot_be_written_to_is_no_place() {
        let dir = Folder::new();
        dir.programs("app", "one");
        fs::write(dir.0.join("data"), "").unwrap();
        assert!(!keep(&dir.0.join("app"), &dir.0.join("data/bin")));
    }
}
