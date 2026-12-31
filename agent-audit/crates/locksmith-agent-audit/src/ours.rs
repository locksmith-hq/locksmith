//! macOS: whether a program is the Locksmith app itself. The app looks for keys left in files, so when an agent installed it,
//! its reads would stand in the recording as hundreds of secrets.
//!
//! An agent could call its own program by the name of the app, change the app, or start it with a library of its own. So a
//! program is the app only when
//! - the system started it from code with this hash, and runs it hardened: no library that is not part of it, no debugger,
//!   and no change while it runs (`agent_audit_core::macos`), with no variable that asks for a library, and
//! - this very code is signed with the key of Locksmith's builds. The recorder is built with the fingerprint of that
//!   certificate. One that was built without it knows no app.
use agent_audit_core::macos::APP;
use std::path::Path;
use std::process::{Command, Stdio};

/// The SHA-1 of the certificate the app is signed with, as `codesign` compares it.
pub const SIGNED_WITH: Option<&str> = option_env!("LOCKSMITH_APP_CERTIFICATE");
/// Programs that say they are the app and are not. An agent that starts many must not keep the recorder busy.
const MOST: usize = 50;

/// What was asked before, by the hash of the code.
#[derive(Default)]
pub struct Apps(Vec<(String, bool)>);

impl Apps {
    pub fn is_app(&mut self, program: &str, code: &str) -> bool {
        self.asks(code, || {
            SIGNED_WITH.is_some_and(|by| signed(Path::new(program), code, by))
        })
    }

    fn asks(&mut self, code: &str, look: impl FnOnce() -> bool) -> bool {
        if let Some((_, is)) = self.0.iter().find(|a| a.0 == code) {
            return *is;
        }
        if self.0.len() >= MOST {
            return false;
        }
        let is = look();
        self.0.push((code.to_owned(), is));
        is
    }
}

/// Whether the file has this very code, signed as the app with this certificate. Its other files are not looked at: what
/// runs is this code.
fn signed(program: &Path, code: &str, by: &str) -> bool {
    let hex = |s: &str| s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit());
    if !hex(code) || !hex(by) {
        return false;
    }
    let must =
        format!("=identifier \"{APP}\" and cdhash H\"{code}\" and certificate leaf = H\"{by}\"");
    Command::new("/usr/bin/codesign")
        .args(["--verify", "--ignore-resources", "-R", &must])
        .arg(program)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Whether this process runs code that is signed as the app with this certificate, and is not another one by now.
pub fn runs_signed(pid: u32, by: &str) -> bool {
    let hex = by.len() == 40 && by.bytes().all(|b| b.is_ascii_hexdigit());
    hex && Command::new("/usr/bin/codesign")
        .args(["--verify", "-R"])
        .arg(format!(
            "=identifier \"{APP}\" and certificate leaf = H\"{by}\""
        ))
        .arg(pid.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_is_looked_at_once_and_not_too_many_are() {
        let mut a = Apps::default();
        assert!(a.asks("app", || true) && a.asks("app", || unreachable!()));
        for n in 1..MOST {
            assert!(!a.asks(&n.to_string(), || false));
        }
        assert!(!a.asks("one more", || unreachable!()));
        assert!(a.asks("app", || unreachable!()));
    }

    #[test]
    fn nothing_else_gets_into_the_question() {
        let good = "0123456789abcdef0123456789abcdef01234567";
        for (code, by) in [(good, "\" or anchor apple"), ("", good), (good, "0123")] {
            assert!(!signed(Path::new("/bin/ls"), code, by));
        }
        // A program of the system, or no program at all.
        assert!(!signed(Path::new("/bin/ls"), good, good));
        assert!(!Apps::default().is_app("/nowhere", good));
    }
}
