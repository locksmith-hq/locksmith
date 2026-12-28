//! Opening files that an agent can change. Behind any name in a folder of its own it can put a link to a file only an
//! administrator may read, or a pipe that never ends.
use std::fs::File;
use std::io;
use std::path::Path;

/// Whose recording it is. A recording is shown to this account, so what is read for it is read with the rights of this
/// account and no others: what `sudo` reads for an agent, or a name that leads to the file of somebody else by now, is
/// refused by the system itself.
#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(windows, allow(dead_code))]
pub struct Account {
    uid: u32,
    gid: u32,
    groups: Vec<u32>,
}

/// An administrator, as the recorder itself is.
pub const ADMIN: Account = Account {
    uid: 0,
    gid: 0,
    groups: vec![],
};

impl Account {
    #[cfg(target_os = "macos")]
    pub fn new(uid: u32, gid: u32) -> Self {
        // macOS knows the groups of an account itself.
        Self {
            uid,
            gid,
            groups: vec![],
        }
    }

    #[cfg(unix)]
    pub fn name(&self) -> String {
        crate::platform::name_of(self.uid)
    }

    /// The account that a process runs as.
    #[cfg(target_os = "linux")]
    pub fn of(pid: u32) -> Option<Self> {
        let uid = crate::platform::uid_of(pid)?;
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        let of = |name: &str| -> Option<Vec<u32>> {
            let l = status.lines().find_map(|l| l.strip_prefix(name))?;
            Some(
                l.split_whitespace()
                    .filter_map(|n| n.parse().ok())
                    .collect(),
            )
        };
        // The second is the one that counts. Where the system hides whose the process is, that is an administrator.
        if *of("Uid:")?.get(1)? != uid {
            return (uid == 0).then_some(ADMIN);
        }
        Some(Self {
            uid,
            gid: *of("Gid:")?.get(1)?,
            groups: of("Groups:")?,
        })
    }
    #[cfg(target_os = "macos")]
    pub fn of(pid: u32) -> Option<Self> {
        crate::platform::ids_of(pid).map(|(uid, gid)| Self::new(uid, gid))
    }
    /// Only an administrator can read a recording there.
    #[cfg(windows)]
    pub fn of(_: u32) -> Option<Self> {
        Some(ADMIN)
    }

    /// Opens a file with the rights of this account. Only this thread has them, and only for as long.
    #[cfg(unix)]
    fn open(&self, open: impl FnOnce() -> io::Result<File>) -> io::Result<File> {
        // SAFETY: takes nothing and returns a number.
        if self.uid == 0 || unsafe { libc::geteuid() } != 0 {
            return open();
        }
        let _back = as_account::Rights::take(self)?;
        open()
    }
}

/// Another account's rights on files, for one thread. The library's own calls would change all threads.
#[cfg(target_os = "linux")]
mod as_account {
    use super::{Account, io};

    pub struct Rights(Vec<u32>);

    fn set_groups(groups: &[u32]) -> bool {
        // SAFETY: the list is there for the call, with this many numbers.
        unsafe { libc::syscall(libc::SYS_setgroups, groups.len(), groups.as_ptr()) == 0 }
    }

    impl Rights {
        pub fn take(a: &Account) -> io::Result<Self> {
            let mut had = vec![0; 65_536];
            // SAFETY: writes at most as many numbers as `had` has.
            let n = unsafe { libc::getgroups(had.len() as i32, had.as_mut_ptr()) };
            had.truncate(usize::try_from(n).map_err(|_| io::Error::last_os_error())?);
            let back = Rights(had);
            let set = set_groups(&a.groups);
            // SAFETY: these take and return numbers. Asked for an account that does not exist, they only say which it is.
            let is = unsafe {
                libc::setfsgid(a.gid);
                libc::setfsuid(a.uid);
                (libc::setfsuid(u32::MAX), libc::setfsgid(u32::MAX))
            };
            if set && is == (a.uid as i32, a.gid as i32) {
                Ok(back)
            } else {
                Err(io::Error::other("the rights of the account were not given"))
            }
        }
    }

    impl Drop for Rights {
        fn drop(&mut self) {
            // SAFETY: takes numbers. The way back to the account of the process is always allowed.
            unsafe {
                libc::setfsuid(0);
                libc::setfsgid(0);
            }
            set_groups(&self.0);
        }
    }
}
#[cfg(target_os = "macos")]
mod as_account {
    use super::{Account, io};

    unsafe extern "C" {
        /// For the calling thread only. `NONE` for both gives it the rights of the process again.
        fn pthread_setugid_np(uid: libc::uid_t, gid: libc::gid_t) -> libc::c_int;
    }
    /// `KAUTH_UID_NONE`.
    const NONE: u32 = u32::MAX - 100;

    pub struct Rights;

    impl Rights {
        pub fn take(a: &Account) -> io::Result<Self> {
            // SAFETY: takes numbers and changes this thread only.
            if unsafe { pthread_setugid_np(a.uid, a.gid) } == 0 {
                Ok(Rights)
            } else {
                Err(io::Error::last_os_error())
            }
        }
    }

    impl Drop for Rights {
        fn drop(&mut self) {
            // SAFETY: as above.
            unsafe { pthread_setugid_np(NONE, NONE) };
        }
    }
}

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
/// now was put there since, and is refused. A process in a container has other files under the same names, which are only
/// `there`: when it is gone, no other file is taken for them.
#[cfg(target_os = "linux")]
pub fn named_by(pid: u32, path: &Path, whose: &Account, there: bool) -> io::Result<File> {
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
        let file = whose.open(|| {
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
            Ok(unsafe { File::from_raw_fd(fd as i32) })
        });
        ordinary(file?)
    };
    at(&format!("/proc/{pid}/root")).or_else(|e| if there { Err(e) } else { at("/") })
}
/// macOS tells the name with every link in it followed, so here too a link was put there since.
#[cfg(target_os = "macos")]
pub fn named_by(_: u32, path: &Path, whose: &Account, _: bool) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut o = std::fs::OpenOptions::new();
    o.read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW_ANY);
    ordinary(whose.open(|| o.open(path))?)
}
#[cfg(windows)]
pub fn named_by(_: u32, path: &Path, _: &Account, _: bool) -> io::Result<File> {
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
        let mine = Account::of(me).unwrap();
        for (name, good) in [
            ("folder/file", true),
            ("folder", false),
            ("link", false),
            ("pipe", false),
            ("none", false),
        ] {
            assert_eq!(open(&at(name)).is_ok(), good, "{name}");
            for pid in [me, u32::MAX] {
                let there = named_by(pid, &at(name), &mine, false);
                assert_eq!(there.is_ok(), good, "{name}");
            }
        }
        // Also not through a folder that is a link now.
        assert!(named_by(me, &at("other/file"), &mine, false).is_err());
        // A file of a program in a container that is gone is not the one of the same name here.
        #[cfg(target_os = "linux")]
        assert!(named_by(u32::MAX, &at("folder/file"), &mine, true).is_err());
    }

    /// Only an administrator can take the rights of another account: in CI this runs as one.
    #[test]
    fn a_file_is_read_with_the_rights_of_the_account_that_sees_the_recording() {
        use std::os::unix::fs::{PermissionsExt, chown};
        let nobody = Account {
            uid: 65534,
            gid: 65534,
            groups: vec![4242],
        };
        let me = std::process::id();
        if Account::of(me).unwrap().uid != 0 {
            assert!(Account::of(1).is_none_or(|a| a.uid == 0));
            return;
        }
        // Everybody may go through this one, which the usual one of macOS does not allow.
        let d = tempfile::tempdir_in("/tmp").unwrap();
        let real = std::fs::canonicalize(d.path()).unwrap();
        std::fs::set_permissions(&real, PermissionsExt::from_mode(0o755)).unwrap();
        let read = |name: &str, whose: &Account| named_by(me, &real.join(name), whose, false);
        for (name, uid, gid, mode, good) in [
            ("everyone", 0, 0, 0o644, true),
            ("root", 0, 0, 0o600, false),
            // Root is in this group, and so is no other account by that.
            ("group", 0, 0, 0o640, false),
            ("own", 65534, 65534, 0o600, true),
            ("another", 1234, 1234, 0o600, false),
            #[cfg(target_os = "linux")]
            ("shared", 0, 4242, 0o640, true),
        ] {
            let f = real.join(name);
            std::fs::write(&f, "x").unwrap();
            chown(&f, Some(uid), Some(gid)).unwrap();
            std::fs::set_permissions(&f, PermissionsExt::from_mode(mode)).unwrap();
            assert_eq!(read(name, &nobody).is_ok(), good, "{name}");
            // The rights are back at once.
            assert!(open(&f).is_ok(), "{name}");
            assert!(read(name, &Account::of(me).unwrap()).is_ok(), "{name}");
        }
    }
}
