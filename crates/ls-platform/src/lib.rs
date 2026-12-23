//! OS-specific code. The only crate allowed `unsafe`; every block states why it is sound.

// net, proc and prompt compile on every OS; where an OS has no implementation yet (Windows, x1
// task 2.1) they fail closed: no peer is attested, no TCP owner is found, no prompt is shown.
pub mod fs;
pub mod net;
pub mod proc;
pub mod prompt;
pub mod screen;

use std::io;

/// Disable core dumps for this process so decrypted memory never reaches disk.
/// On Linux also marks the process non-dumpable, which blocks same-user ptrace attach.
pub fn disable_core_dumps() -> io::Result<()> {
    #[cfg(unix)]
    {
        let zero = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: setrlimit reads a valid, initialised rlimit struct we own.
        if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &zero) } != 0 {
            return Err(io::Error::last_os_error());
        }
        #[cfg(target_os = "linux")]
        // SAFETY: prctl(PR_SET_DUMPABLE, 0) takes plain integer arguments.
        if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Doctor probe: check [`disable_core_dumps`] works, then mark the process dumpable again. A
/// non-dumpable process's `/proc/<pid>/exe` is unreadable to its own (non-root) user, so leaving
/// `smith doctor` non-dumpable would make the daemon refuse to attest it for the checks that follow.
pub fn probe_core_dumps() -> io::Result<()> {
    disable_core_dumps()?;
    #[cfg(target_os = "linux")]
    // SAFETY: prctl(PR_SET_DUMPABLE, 1) takes plain integer arguments.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Best-effort: keep `len` bytes at `ptr` out of swap. Returns false when the OS refuses
/// (e.g. RLIMIT_MEMLOCK exhausted); callers continue without the lock.
pub fn mlock(ptr: *const u8, len: usize) -> bool {
    #[cfg(unix)]
    {
        // SAFETY: mlock only changes paging attributes of the given range; it never
        // dereferences it. Callers pass a live allocation they own.
        unsafe { libc::mlock(ptr.cast(), len) == 0 }
    }
    #[cfg(not(unix))]
    {
        let _ = (ptr, len);
        false
    }
}

/// Undo [`mlock`]. Safe to call on a range that was never locked.
pub fn munlock(ptr: *const u8, len: usize) {
    #[cfg(unix)]
    // SAFETY: as for mlock; munlock on an unlocked range is a harmless no-op.
    unsafe {
        libc::munlock(ptr.cast(), len);
    }
    #[cfg(not(unix))]
    let _ = (ptr, len);
}

/// Real user id of this process (unix). Used to verify vault file ownership.
#[cfg(unix)]
pub fn current_uid() -> u32 {
    // SAFETY: getuid has no arguments, cannot fail and touches no memory.
    unsafe { libc::getuid() }
}

/// Terminal put into raw mode on construction; the original settings are restored on drop.
#[cfg(unix)]
pub struct RawMode(libc::termios);

#[cfg(unix)]
impl RawMode {
    /// Raw mode on stdin. Errors when stdin is not a terminal.
    pub fn enable() -> io::Result<Self> {
        // SAFETY: termios is plain data; tcgetattr fills it for fd 0 and we check the result.
        let mut t: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(0, &mut t) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let orig = RawMode(t);
        // SAFETY: cfmakeraw edits the struct we own; tcsetattr reads it.
        unsafe { libc::cfmakeraw(&mut t) };
        // SAFETY: fd 0 is our terminal and `t` is a fully initialised termios from tcgetattr.
        if unsafe { libc::tcsetattr(0, libc::TCSANOW, &t) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(orig)
    }
}

#[cfg(unix)]
impl Drop for RawMode {
    fn drop(&mut self) {
        // SAFETY: restores the termios captured in `enable`; failure leaves nothing to undo.
        unsafe { libc::tcsetattr(0, libc::TCSANOW, &self.0) };
    }
}

/// (rows, cols) of the terminal on stdout, if it is one.
#[cfg(unix)]
pub fn term_size() -> Option<(u16, u16)> {
    // SAFETY: winsize is plain data; TIOCGWINSZ writes into it.
    let mut w: libc::winsize = unsafe { std::mem::zeroed() };
    (unsafe { libc::ioctl(1, libc::TIOCGWINSZ, &mut w) } == 0 && w.ws_row > 0)
        .then_some((w.ws_row, w.ws_col))
}

/// Send `sig` to process `pid` (best effort).
#[cfg(unix)]
pub fn kill(pid: u32, sig: i32) {
    // SAFETY: kill takes plain integers; a stale pid at worst signals nothing.
    unsafe { libc::kill(pid as libc::pid_t, sig) };
}

#[cfg(test)]
mod tests {
    #[test]
    fn core_dumps_disabled() {
        super::disable_core_dumps().unwrap();
        #[cfg(unix)]
        {
            let mut r = libc::rlimit {
                rlim_cur: 1,
                rlim_max: 1,
            };
            // SAFETY: getrlimit writes into the struct we own.
            assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut r) }, 0);
            assert_eq!(r.rlim_cur, 0);
        }
    }

    #[test]
    fn mlock_roundtrip_does_not_crash() {
        let buf = Box::new([0u8; 32]);
        let _locked = super::mlock(buf.as_ptr(), 32);
        super::munlock(buf.as_ptr(), 32);
    }

    /// What a person at a terminal goes through, run in a child whose terminal is the parent's pty.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "child process of at_a_terminal; needs a pty as its terminal"]
    fn terminal_child() {
        use super::prompt::{Native, Outcome, Prompter as _, Request};
        assert_eq!(super::term_size(), Some((40, 120)));
        let echo = || {
            // SAFETY: tcgetattr fills a zeroed termios for fd 0, our terminal.
            let mut t: libc::termios = unsafe { std::mem::zeroed() };
            assert_eq!(unsafe { libc::tcgetattr(0, &mut t) }, 0);
            t.c_lflag & libc::ECHO != 0
        };
        assert!(echo());
        let raw = super::RawMode::enable().unwrap();
        assert!(!echo());
        drop(raw);
        assert!(echo(), "the terminal is as it was");
        let asked = Native.ask_secret(&Request {
            key: "GITHUB_TOKEN".into(),
            purpose: "ci".into(),
        });
        let Outcome::Created(v) = asked.unwrap() else {
            panic!("declined");
        };
        assert!(v.expose() == b"typed-by-hand");
        assert!(echo(), "typing shows again");
        println!("child-done");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn at_a_terminal() {
        use std::io::{Read as _, Write as _};
        use std::os::fd::{FromRawFd as _, OwnedFd};
        use std::os::unix::process::CommandExt as _;
        let (mut master, mut slave) = (0, 0);
        let size = libc::winsize {
            ws_row: 40,
            ws_col: 120,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: openpty writes two new descriptors, which we then own; the size is a live struct.
        let (mut master, slave) = unsafe {
            let null = std::ptr::null_mut();
            assert_eq!(
                libc::openpty(&mut master, &mut slave, null, null.cast(), &size),
                0
            );
            (
                std::fs::File::from_raw_fd(master),
                OwnedFd::from_raw_fd(slave),
            )
        };
        let mut c = std::process::Command::new(std::env::current_exe().unwrap());
        c.args([
            "--exact",
            "tests::terminal_child",
            "--ignored",
            "--nocapture",
        ])
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .stdin(slave.try_clone().unwrap())
        .stdout(slave.try_clone().unwrap())
        .stderr(slave);
        // SAFETY: setsid and ioctl are async-signal-safe; they make fd 0 the child's own terminal.
        unsafe {
            c.pre_exec(|| {
                if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = c.spawn().unwrap();
        drop(c); // our copies of the terminal, so reading ends with the child
        let (mut shown, mut typed) = (String::new(), false);
        let mut buf = [0u8; 1024];
        // The read fails (EIO) once the child has closed the terminal.
        while let Ok(n @ 1..) = master.read(&mut buf) {
            shown.push_str(&String::from_utf8_lossy(&buf[..n]));
            if !typed && shown.contains("empty line declines: ") {
                master.write_all(b"typed-by-hand\n").unwrap();
                typed = true;
            }
        }
        assert!(child.wait().unwrap().success(), "{shown}");
        assert!(
            shown.contains("agent says") && shown.contains("child-done"),
            "{shown}"
        );
        assert!(
            !shown.contains("typed-by-hand"),
            "the value is never echoed"
        );
    }
}
