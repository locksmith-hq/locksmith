//! Opening files that an agent can change. Behind any name in a folder of its own it can put a link to a file only an
//! administrator may read, or a pipe that never ends.
use std::fs::File;
use std::io;
use std::path::Path;

/// An ordinary file. Never follows a link in the last part of the name, and never waits.
pub fn open(path: &Path) -> io::Result<File> {
    let mut o = std::fs::OpenOptions::new();
    o.read(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut o, libc::O_NONBLOCK | libc::O_NOFOLLOW);
    ordinary(o.open(path)?)
}

fn ordinary(f: File) -> io::Result<File> {
    if f.metadata()?.is_file() {
        Ok(f)
    } else {
        Err(io::Error::other("it is no ordinary file"))
    }
}

/// The file a process named. The kernel told the name with every link in it followed already, so a link that is there
/// now was put there since, and is refused. A process in a container has other files under the same names.
#[cfg(target_os = "linux")]
pub fn named_by(pid: u32, path: &Path) -> io::Result<File> {
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::{ffi::OsStrExt, fs::OpenOptionsExt};
    let full = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    let at = |root: &str| -> io::Result<File> {
        let mut o = std::fs::OpenOptions::new();
        let root = o.read(true).custom_flags(libc::O_PATH).open(root)?;
        // SAFETY: a structure of numbers, for which zero means "nothing special".
        let mut how: libc::open_how = unsafe { std::mem::zeroed() };
        how.flags = (libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC) as u64;
        how.resolve = libc::RESOLVE_IN_ROOT | libc::RESOLVE_NO_SYMLINKS;
        // SAFETY: the name and the structure live until the call is over, and the size is the structure's.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                root.as_raw_fd(),
                full.as_ptr(),
                &raw const how,
                size_of::<libc::open_how>(),
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the kernel just gave this number to us alone.
        ordinary(unsafe { File::from_raw_fd(fd as i32) })
    };
    at(&format!("/proc/{pid}/root")).or_else(|_| at("/"))
}
#[cfg(not(target_os = "linux"))]
pub fn named_by(_: u32, path: &Path) -> io::Result<File> {
    open(path)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn only_an_ordinary_file_is_opened_and_nothing_waits() {
        let d = tempfile::tempdir().unwrap();
        let real = std::fs::canonicalize(d.path()).unwrap();
        let at = |n: &str| real.join(n);
        std::fs::create_dir(at("folder")).unwrap();
        std::fs::write(at("folder/file"), "x").unwrap();
        std::os::unix::fs::symlink(at("folder/file"), at("link")).unwrap();
        std::os::unix::fs::symlink(at("folder"), at("other")).unwrap();
        let pipe = std::process::Command::new("mkfifo")
            .arg(at("pipe"))
            .status();
        assert!(pipe.unwrap().success());
        let me = std::process::id();
        for (name, good) in [
            ("folder/file", true),
            ("folder", false),
            ("link", false),
            ("pipe", false),
            ("none", false),
        ] {
            assert_eq!(open(&at(name)).is_ok(), good, "{name}");
            for pid in [me, u32::MAX] {
                assert_eq!(named_by(pid, &at(name)).is_ok(), good, "{name}");
            }
        }
        // Also not through a folder that is a link now.
        #[cfg(target_os = "linux")]
        assert!(named_by(me, &at("other/file")).is_err());
    }
}
