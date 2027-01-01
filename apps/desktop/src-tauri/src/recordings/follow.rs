//! Hears from the recorder that it wrote something down, so that the window reads again
//! (`agent-audit/crates/locksmith-agent-audit/src/local.rs` says it, for this user's recordings only). What the blocking
//! of secret files refused is in the recordings too. It says that there is news, never what.
//!
//! Nothing asks on a timer. Without a recorder, or with one from before it could say, this ends at once, and the window
//! reads when it comes to the front, which also starts it again.

use super::local::SOCKET;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tauri::{AppHandle, Emitter, Manager, Runtime};

/// The topic of the window's `live` event (`src/lib/read.ts`).
pub const WRITTEN: &str = "recordings";
/// A busy agent does something many times a second, and the window reads what changed each time it is told. The
/// first news is told at once, and what comes in this time after it is told together.
const TOGETHER: Duration = Duration::from_secs(3);
/// An update of the recorder ends the connection. How long until the first try to have it back, and how many there are.
const FIRST_WAIT: Duration = Duration::from_secs(2);
const TRIES: u32 = 5;

static RUNS: AtomicBool = AtomicBool::new(false);

/// Follows the recorder, unless it is followed already.
pub fn start<R: Runtime>(app: &AppHandle<R>) {
    super::open::start();
    if RUNS.swap(true, Ordering::AcqRel) {
        return;
    }
    let app = app.clone();
    std::thread::spawn(move || {
        follow(Path::new(SOCKET), FIRST_WAIT, TOGETHER, &mut || {
            // A hidden window reads again when it comes back.
            let mut windows = app.webview_windows().into_values();
            if windows.any(|w| w.is_visible().unwrap_or(true)) {
                let _ = app.emit("live", [WRITTEN]);
            }
        });
        RUNS.store(false, Ordering::Release);
    });
}

/// Until the recorder is gone, or when there was none.
fn follow(at: &Path, first_wait: Duration, together: Duration, tell: &mut dyn FnMut()) {
    let mut left = 0;
    loop {
        if once(at, together, tell) {
            left = TRIES;
        }
        if left == 0 {
            return;
        }
        std::thread::sleep(first_wait * 2u32.pow(TRIES - left));
        left -= 1;
    }
}

/// One connection, to its end. False when there was none.
fn once(at: &Path, together: Duration, tell: &mut dyn FnMut()) -> bool {
    let Ok(mut c) = UnixStream::connect(at) else {
        return false;
    };
    if writeln!(c, "follow").is_err() {
        return false;
    }
    let mut c = BufReader::new(c);
    let mut line = String::new();
    if c.read_line(&mut line).is_err() || line != "ok\n" {
        return false;
    }
    // Whatever was missed until now.
    tell();
    loop {
        let mut news = false;
        loop {
            line.clear();
            if !matches!(c.read_line(&mut line), Ok(n) if n > 0) {
                // What it said last, such as that it is late, holds no more.
                tell();
                return true;
            }
            // It also says when the server took some of a recording: nothing here changes with that.
            news |= matches!(line.trim(), "written" | "late");
            if !c.buffer().contains(&b'\n') {
                break;
            }
        }
        if news {
            tell();
            std::thread::sleep(together);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    /// A recorder that says each of these on a connection of its own, and is gone then. How often there was news.
    fn told(name: &str, says: &'static [&'static str]) -> usize {
        let at = std::env::temp_dir().join(format!("ls-follow-{name}-{}", std::process::id()));
        let _ = std::fs::remove_file(&at);
        let listener = UnixListener::bind(&at).unwrap();
        let recorder = std::thread::spawn(move || {
            for said in says {
                let (mut c, _) = listener.accept().unwrap();
                let mut asked = String::new();
                BufReader::new(c.try_clone().unwrap())
                    .read_line(&mut asked)
                    .unwrap();
                assert_eq!(asked, "follow\n");
                c.write_all(said.as_bytes()).unwrap();
            }
        });
        let mut all = 0;
        let ms = Duration::from_millis(1);
        follow(&at, ms, ms, &mut || all += 1);
        recorder.join().unwrap();
        let _ = std::fs::remove_file(&at);
        all
    }

    #[test]
    fn news_that_comes_together_is_told_once() {
        assert_eq!(
            told("news", &["ok\nwritten\nwritten\nsent\nsomething new\n"]),
            3
        );
        assert_eq!(told("one", &["ok\nwritten\n"]), 3);
        // What it writes comes late now.
        assert_eq!(told("late", &["ok\nlate\n"]), 3);
        // The server took some of it.
        assert_eq!(told("sent", &["ok\nsent\n"]), 2);
    }

    #[test]
    fn a_recorder_that_starts_again_is_followed_again_and_what_was_missed_is_read() {
        assert_eq!(told("again", &["ok\n", "ok\n", "ok\n"]), 6);
    }

    #[test]
    fn without_a_recorder_that_can_say_it_nothing_is_tried_again() {
        assert_eq!(told("old", &["no\n"]), 0);
        assert_eq!(told("silent", &[""]), 0);
        let none = std::env::temp_dir().join("ls-follow-none");
        follow(&none, Duration::MAX, Duration::MAX, &mut || panic!());
    }
}
