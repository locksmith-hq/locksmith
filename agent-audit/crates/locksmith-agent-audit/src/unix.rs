//! Starting a command stopped, on Linux and macOS.
use crate::Fail;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command, ExitCode};

pub struct Held(Child);

/// The name of the account a program runs as, or its number when it has no name.
pub fn user_of(pid: u32) -> Option<String> {
    #[cfg(target_os = "linux")]
    let uid = {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(format!("/proc/{pid}")).ok()?.uid()
    };
    #[cfg(target_os = "macos")]
    let uid = crate::platform::uid_of(pid)?;
    Some(name_of(uid))
}

/// The name of an account, or its number when it has no name.
pub fn name_of(uid: u32) -> String {
    // SAFETY: a struct of numbers and pointers, for which zero is a value.
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let (mut text, mut found) = ([0; 4096], std::ptr::null_mut());
    // SAFETY: the system writes in `entry` and at most the length of `text`, which both live until the name is copied.
    let bad = unsafe {
        libc::getpwuid_r(
            uid,
            &raw mut entry,
            text.as_mut_ptr(),
            text.len(),
            &raw mut found,
        )
    };
    if bad != 0 || found.is_null() || entry.pw_name.is_null() {
        return uid.to_string();
    }
    // SAFETY: the call above put a text that ends with a zero there, inside `text`.
    let name = unsafe { std::ffi::CStr::from_ptr(entry.pw_name) };
    name.to_string_lossy().into_owned()
}

/// Starts this program as `held -- command`. It stops itself, and becomes the command when it is told to go on, so the
/// process id is known and watched before the command's first action.
pub fn start_held(command: &[String]) -> Result<Held, Fail> {
    let child = Command::new(std::env::current_exe()?)
        .args(["held", "--"])
        .args(command)
        .spawn()?;
    let mut status = 0;
    // SAFETY: the process is our own child, and `status` is a local number.
    if unsafe { libc::waitpid(child.id() as i32, &raw mut status, libc::WUNTRACED) } < 0
        || !libc::WIFSTOPPED(status)
    {
        return Err("the command could not be prepared".into());
    }
    Ok(Held(child))
}

pub fn held(command: &[String]) -> Result<ExitCode, Fail> {
    // SAFETY: sends a signal to this process only.
    unsafe { libc::raise(libc::SIGSTOP) };
    let e = Command::new(&command[0]).args(&command[1..]).exec();
    eprintln!("locksmith-agent-audit: {}: {e}", command[0]);
    Ok(ExitCode::from(127))
}

impl Held {
    pub fn pid(&self) -> u32 {
        self.0.id()
    }

    /// Lets it run and waits for its end.
    pub fn go(mut self) -> Result<ExitCode, Fail> {
        // SAFETY: the process is our own child and was not waited for yet, so the number is still its.
        unsafe { libc::kill(self.0.id() as i32, libc::SIGCONT) };
        let s = self.0.wait()?;
        Ok(ExitCode::from(
            s.code()
                .or_else(|| s.signal().map(|n| 128 + n))
                .unwrap_or(1) as u8,
        ))
    }

    pub fn stop(&mut self) -> std::io::Result<()> {
        self.0.kill()?;
        self.0.wait().map(drop)
    }
}

/// Ctrl-C reaches every program of the terminal. It is for the agent; the recorder ends when the agent does.
pub fn leave_interrupts_to_the_agent() {
    for s in [libc::SIGINT, libc::SIGQUIT, libc::SIGHUP] {
        // SAFETY: only sets "ignore" for this process.
        unsafe { libc::signal(s, libc::SIG_IGN) };
    }
}

static STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

extern "C" fn stop(_: libc::c_int) {
    STOP.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// Ends the always-on recorder in good order when the service manager asks.
pub fn stop_when_asked() {
    for s in [libc::SIGTERM, libc::SIGINT] {
        // SAFETY: the handler only sets a flag.
        unsafe { libc::signal(s, stop as *const () as libc::sighandler_t) };
    }
}

pub fn asked_to_stop() -> bool {
    STOP.load(std::sync::atomic::Ordering::Relaxed)
}

/// Says to systemd how the service does, where it asked for it. The recorder works on when it cannot be told.
#[cfg(target_os = "linux")]
pub fn tell_service(state: &str) {
    let Some(at) = std::env::var_os("NOTIFY_SOCKET") else {
        return;
    };
    if let Ok(s) = std::os::unix::net::UnixDatagram::unbound() {
        let _ = s.send_to(state.as_bytes(), at);
    }
}

/// Every few seconds. A recorder that hangs records nothing, so systemd starts it again when this stops.
#[cfg(target_os = "linux")]
pub fn still_working() {
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
    static LAST: AtomicU64 = AtomicU64::new(0);
    let now = crate::hook::now() / 10_000_000_000;
    if LAST.swap(now, Relaxed) != now {
        tell_service("WATCHDOG=1");
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    #[test]
    fn the_service_manager_is_told_where_it_listens() {
        let d = tempfile::tempdir().unwrap();
        let at = d.path().join("notify");
        super::tell_service("READY=1");
        let s = std::os::unix::net::UnixDatagram::bind(&at).unwrap();
        // SAFETY: no other test of this program reads or sets this name.
        unsafe { std::env::set_var("NOTIFY_SOCKET", &at) };
        super::tell_service("READY=1");
        let mut b = [0; 20];
        let n = s.recv(&mut b).unwrap();
        assert_eq!(&b[..n], b"READY=1");
    }
}
