//! Tells the recorder that the app is open, and that the user quits it. The user can choose, with an administrator's
//! password, that nothing is recorded while the app is closed. The recorder then ends at Quit and the system starts it when
//! this part asks for it (`agent-audit/crates/locksmith-agent-audit/src/quit.rs`). It ends only when the app says so on the
//! connection it kept, never because the app is gone: agents can end the app.

use super::here;
use super::local::SOCKET;
use crate::error::{Kind, Result, err};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

/// An update of the recorder ends the connection. How long until the first try to have it back, and how many there are.
const FIRST_WAIT: Duration = Duration::from_secs(1);
const TRIES: u32 = 6;
/// How long the app waits, as it quits, for the recorder to hear it: at once, unless the app was only just opened.
const PATIENCE: Duration = Duration::from_secs(5);
const WHY_STOP: &str = "Locksmith wants to stop recording what agents do while it is closed.";

struct Line {
    to: UnixStream,
    answers: Receiver<String>,
}

static LINE: Mutex<Option<Line>> = Mutex::new(None);
static RUNS: AtomicBool = AtomicBool::new(false);
/// The workspace's plan keeps recordings on the server. Then this computer is recorded also while the app is closed.
static ALWAYS: AtomicBool = AtomicBool::new(false);

fn line() -> std::sync::MutexGuard<'static, Option<Line>> {
    LINE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Keeps the connection, unless it is kept already.
pub fn start() {
    if RUNS.swap(true, Ordering::AcqRel) {
        return;
    }
    std::thread::spawn(|| {
        stay(Path::new(SOCKET), FIRST_WAIT);
        RUNS.store(false, Ordering::Release);
    });
}

/// Until the recorder is gone, or when there was none.
fn stay(at: &Path, first_wait: Duration) {
    let mut left = 0;
    loop {
        if once(at) {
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
fn once(at: &Path) -> bool {
    let Some((mut said, to)) = hello(at) else {
        return false;
    };
    let (tell, answers) = channel();
    *line() = Some(Line { to, answers });
    let mut word = String::new();
    while matches!(said.read_line(&mut word), Ok(n) if n > 0) {
        let _ = tell.send(std::mem::take(&mut word));
    }
    *line() = None;
    true
}

fn hello(at: &Path) -> Option<(BufReader<UnixStream>, UnixStream)> {
    let mut to = UnixStream::connect(at).ok()?;
    to.write_all(b"open\n").ok()?;
    let mut said = BufReader::new(to.try_clone().ok()?);
    let mut word = String::new();
    said.read_line(&mut word).ok()?;
    (word == "ok\n").then_some((said, to))
}

/// The user quits the app. Returns once the recorder heard it. When it does not, it goes on recording.
pub fn quits() {
    if ALWAYS.load(Ordering::Acquire) {
        return;
    }
    if let Some(l) = line().as_mut()
        && l.to.write_all(b"quit\n").is_ok()
    {
        let _ = l.answers.recv_timeout(PATIENCE);
    }
}

/// Whether this computer is recorded while the app is closed.
#[derive(Serialize, Debug, PartialEq, Clone, Copy)]
pub struct AfterQuit {
    pub on: bool,
    /// The workspace keeps it on.
    pub locked: bool,
}

fn after(word: &str, always: bool) -> Option<AfterQuit> {
    let (on, locked) = match word {
        "locked" => (true, true),
        "keep" | "stop" if always => (true, true),
        "keep" => (true, false),
        "stop" => (false, false),
        _ => return None,
    };
    Some(AfterQuit { on, locked })
}

/// None when nothing records here, or a recorder from before anybody could choose.
pub fn after_quit() -> Option<AfterQuit> {
    let word = super::local::word(Path::new(SOCKET), "after-quit")?;
    after(&word, ALWAYS.load(Ordering::Acquire))
}

/// `always`: whether the workspace's plan keeps recordings, where the window knows it.
#[tauri::command]
pub async fn recorder_after_quit(always: Option<bool>) -> Result<Option<AfterQuit>> {
    if let Some(always) = always {
        ALWAYS.store(always, Ordering::Release);
    }
    crate::blocking(|| Ok(after_quit())).await
}

/// To record less needs an administrator's password, as turning it off does. To record more does not.
#[tauri::command]
pub async fn recorder_after_quit_set(on: bool) -> Result<()> {
    crate::blocking(move || {
        if on {
            let mut said = String::new();
            let answer = super::local::ask(Path::new(SOCKET), "after-quit keep")?;
            let heard = answer.is_some_and(|mut a| a.read_line(&mut said).is_ok());
            return (heard && said == "ok\n")
                .then_some(())
                .ok_or_else(|| err(Kind::Unavailable, "Agent Audit does not answer. Try again."));
        }
        let program = here::shipped().ok_or_else(here::not_shipped)?;
        let out = here::as_admin(&program, &["after-quit", "stop"], WHY_STOP).output();
        here::said(&out.map_err(|_| here::cannot_ask())?)?;
        here::settle(&program);
        start();
        Ok(())
    })
    .await
}

/// A time in which nothing was recorded, because the user had quit the app. In milliseconds since 1970.
#[derive(Serialize, Deserialize, Debug, PartialEq)]
pub struct Pause {
    from: u64,
    to: u64,
}

/// The oldest first. None before the recorder could say.
#[tauri::command]
pub async fn recorder_pauses() -> Result<Vec<Pause>> {
    crate::blocking(|| Ok(pauses(Path::new(SOCKET)))).await
}

fn pauses(at: &Path) -> Vec<Pause> {
    let Ok(Some(answer)) = super::local::ask(at, "pauses") else {
        return vec![];
    };
    let mut lines = answer.lines().map_while(std::io::Result::ok);
    if lines.next().as_deref() != Some("ok") {
        return vec![];
    }
    lines
        .filter_map(|l| serde_json::from_str(&l).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    fn at(name: &str) -> std::path::PathBuf {
        let at = std::env::temp_dir().join(format!("ls-open-{name}-{}", std::process::id()));
        let _ = std::fs::remove_file(&at);
        at
    }

    /// Reads one line of who asks.
    fn heard(c: &UnixStream) -> String {
        let mut line = String::new();
        BufReader::new(c).read_line(&mut line).unwrap();
        line
    }

    #[test]
    fn the_recorder_hears_that_the_user_quits_on_the_connection_that_was_kept() {
        let at = at("quits");
        let listener = UnixListener::bind(&at).unwrap();
        let recorder = std::thread::spawn(move || {
            // An update ends the first one.
            let (mut c, _) = listener.accept().unwrap();
            assert_eq!(heard(&c), "open\n");
            c.write_all(b"ok\n").unwrap();
            drop(c);
            let (mut c, _) = listener.accept().unwrap();
            assert_eq!(heard(&c), "open\n");
            c.write_all(b"ok\n").unwrap();
            let word = heard(&c);
            c.write_all(b"ok\n").unwrap();
            word
        });
        let to = at.clone();
        let app = std::thread::spawn(move || stay(&to, Duration::from_millis(1)));
        // On a workspace that records always it is not even said.
        ALWAYS.store(true, Ordering::Release);
        quits();
        ALWAYS.store(false, Ordering::Release);
        while !recorder.is_finished() {
            quits();
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(recorder.join().unwrap(), "quit\n");
        app.join().unwrap();
        quits();
        let _ = std::fs::remove_file(&at);
    }

    #[test]
    fn a_recorder_from_before_is_let_be() {
        let at = at("old");
        let listener = UnixListener::bind(&at).unwrap();
        let recorder = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut c, _) = listener.accept().unwrap();
                heard(&c);
                c.write_all(b"no\n").unwrap();
            }
        });
        assert!(!once(&at));
        assert_eq!(pauses(&at), []);
        recorder.join().unwrap();
        let _ = std::fs::remove_file(&at);
        stay(&at, Duration::MAX);
        assert_eq!(pauses(&at), []);
    }

    #[test]
    fn a_workspace_that_keeps_recordings_locks_the_choice() {
        let said = |on, locked| Some(AfterQuit { on, locked });
        assert_eq!(after("keep", false), said(true, false));
        assert_eq!(after("stop", false), said(false, false));
        assert_eq!(after("locked", false), said(true, true));
        assert_eq!(after("stop", true), said(true, true));
        assert_eq!(after("something", true), None);
    }

    #[test]
    fn the_times_without_a_recording_are_read() {
        let at = at("pauses");
        let listener = UnixListener::bind(&at).unwrap();
        let recorder = std::thread::spawn(move || {
            let (mut c, _) = listener.accept().unwrap();
            assert_eq!(heard(&c), "pauses\n");
            c.write_all(b"ok\n{\"from\":1,\"to\":2}\nodd\n").unwrap();
        });
        assert_eq!(pauses(&at), [Pause { from: 1, to: 2 }]);
        recorder.join().unwrap();
        let _ = std::fs::remove_file(&at);
    }
}
