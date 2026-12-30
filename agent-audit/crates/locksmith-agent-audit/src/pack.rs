//! Finished recordings take far less room on macOS: the system itself keeps a file compressed, and every program
//! still reads it as it was.
#[cfg(any(all(test, unix), target_os = "macos"))]
use std::{
    io::{Read, Result},
    path::Path,
};

/// How much room a file takes. One that the system keeps compressed takes less than its size.
pub fn room(m: &std::fs::Metadata) -> u64 {
    #[cfg(target_os = "macos")]
    if is_packed(m) {
        return std::os::macos::fs::MetadataExt::st_blocks(m) * 512;
    }
    m.len()
}

/// `UF_COMPRESSED`.
#[cfg(target_os = "macos")]
pub fn is_packed(m: &std::fs::Metadata) -> bool {
    std::os::macos::fs::MetadataExt::st_flags(m) & 0x20 != 0
}

#[cfg(target_os = "macos")]
pub fn all(files: &[std::path::PathBuf]) {
    let ditto = |from: &Path, to: &Path| {
        let mut c = std::process::Command::new("/usr/bin/nice");
        c.args(["-n", "19", "/usr/bin/ditto", "--hfsCompression"]);
        Ok(c.arg(from).arg(to).status()?.success())
    };
    for f in files {
        if let Err(e) = one(f, ditto) {
            eprintln!("Not compressed: {}: {e}", f.display());
        }
    }
}

/// Puts the copy that `copy` makes of a file in its place, when it says the same.
#[cfg(any(all(test, unix), target_os = "macos"))]
pub fn one(file: &Path, copy: impl Fn(&Path, &Path) -> Result<bool>) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    const BESIDE: &str = ".packing-";
    let folder = file.parent().unwrap_or(Path::new(""));
    // What a recorder that was stopped left. Without its folder, another one that packs now only fails.
    for f in std::fs::read_dir(folder)?.flatten() {
        if f.file_name().to_string_lossy().starts_with(BESIDE) {
            std::fs::remove_dir_all(f.path())?;
        }
    }
    // Nobody else looks into it, whatever the copy may be read by at first.
    let beside = folder.join(format!("{BESIDE}{}", std::process::id()));
    std::fs::DirBuilder::new().mode(0o700).create(&beside)?;
    let new = beside.join("x");
    let done = (|| {
        let before = std::fs::symlink_metadata(file)?;
        if !copy(file, &new)? || !same(file, &new)? {
            return Err(std::io::Error::other("the copy is not the same"));
        }
        std::fs::File::open(&new)?.set_modified(before.modified()?)?;
        let is = |m: std::fs::Metadata| (m.ino(), m.len(), m.mtime(), m.mtime_nsec());
        // It may be deleted by now, and must not come back.
        if is(std::fs::symlink_metadata(file)?) != is(before) {
            return Err(std::io::Error::other("it changed meanwhile"));
        }
        std::fs::rename(&new, file)
    })();
    let _ = std::fs::remove_dir_all(&beside);
    done
}

#[cfg(any(all(test, unix), target_os = "macos"))]
fn same(a: &Path, b: &Path) -> Result<bool> {
    let (mut a, mut b) = (std::fs::File::open(a)?, std::fs::File::open(b)?);
    let (mut x, mut y) = (vec![], vec![]);
    loop {
        x.clear();
        y.clear();
        a.by_ref().take(1 << 20).read_to_end(&mut x)?;
        b.by_ref().take(1 << 20).read_to_end(&mut y)?;
        if x != y || x.is_empty() {
            return Ok(x == y);
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn only_a_copy_that_says_the_same_takes_the_place_of_a_recording() {
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("2026-12-25T100000-x-1.jsonl");
        std::fs::write(&file, "abc\n").unwrap();
        let old = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::new(1_700_000_000, 42);
        let open = std::fs::File::options().write(true).open(&file).unwrap();
        open.set_modified(old).unwrap();
        // One that was stopped in the middle.
        std::fs::create_dir(d.path().join(".packing-1")).unwrap();

        let is = || std::fs::read_to_string(&file).unwrap();
        assert!(one(&file, |_, to| std::fs::write(to, "abd\n").map(|()| true)).is_err());
        assert!(one(&file, |a, b| std::fs::copy(a, b).map(|_| false)).is_err());
        let changes = |a: &Path, b: &Path| {
            std::fs::copy(a, b)?;
            std::fs::remove_file(a)?;
            std::fs::copy(b, a).map(|_| true)
        };
        let other = d.path().join("2026-12-25T100000-x-2.jsonl");
        std::fs::write(&other, "abc\n").unwrap();
        assert!(one(&other, changes).is_err());
        assert_eq!(is(), "abc\n");

        one(&file, |a, b| std::fs::copy(a, b).map(|_| true)).unwrap();
        assert_eq!(is(), "abc\n");
        let now = std::fs::metadata(&file).unwrap();
        assert_eq!((now.modified().unwrap(), room(&now)), (old, 4));
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 2);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_system_keeps_a_recording_in_less_room() {
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("2026-12-25T100000-x-1.jsonl");
        let text = "{\"t\":1,\"act\":\"read\",\"path\":\"/p/a\"}\n".repeat(100_000);
        std::fs::write(&file, &text).unwrap();
        let before = std::fs::metadata(&file).unwrap();
        assert!(!is_packed(&before));
        all(std::slice::from_ref(&file));
        let m = std::fs::metadata(&file).unwrap();
        assert!(is_packed(&m) && room(&m) < before.len() / 4, "{}", room(&m));
        assert_eq!(
            (m.len(), m.modified().unwrap()),
            (before.len(), before.modified().unwrap())
        );
        assert_eq!(std::fs::read_to_string(&file).unwrap(), text);
    }
}
