//! Where the events about programs and files come from: `eslogger`, which comes with macOS and needs no permission from Apple.
//!
//! This is the one part to replace by a reader of the system's own interface (Endpoint Security), for which Apple has to give
//! the permission. Another source has the same two: `start`, which gives what must be kept as long as it is to report and
//! returns once it does report, and `Events::each`, which hands over an [`Event`] for each thing that happened, in order.
use super::{Tool, start as tool};
use crate::Fail;
use crate::lines::in_order;
use agent_audit_core::macos::{Event, known};
use std::io::{BufRead, BufReader, Read};
use std::os::unix::process::CommandExt;
use std::process::{ChildStdout, Command};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::time::Duration;

pub struct Events {
    /// Read already, to know that it reports.
    first: String,
    lines: BufReader<ChildStdout>,
}

pub fn start() -> Result<(Tool, Events), Fail> {
    let list = Command::new("/usr/bin/eslogger")
        .arg("--list-events")
        .output()?;
    let mut source = tool(
        "/usr/bin/eslogger",
        &known(&String::from_utf8_lossy(&list.stdout)),
    )?;
    let mut lines = BufReader::new(source.0.stdout.take().ok_or("no output")?);
    // It does not say when it is ready, so make something happen until it reports something.
    let (done, stopped) = channel::<()>();
    let poke = std::thread::spawn(move || {
        while stopped.recv_timeout(Duration::from_millis(200)) == Err(RecvTimeoutError::Timeout) {
            let _ = Command::new("/usr/bin/true").process_group(0).status();
        }
    });
    let mut first = String::new();
    let n = lines.read_line(&mut first)?;
    drop(done);
    let _ = poke.join();
    if n == 0 {
        let mut why = String::new();
        if let Some(mut e) = source.0.stderr.take() {
            e.read_to_string(&mut why)?;
        }
        return Err(format!(
            "macOS does not let Agent Audit watch programs and files. Allow it in System Settings, Privacy & Security, {}: your \
             terminal for `run`, Locksmith for the always-on service. ({})",
            crate::service::ACCESS,
            why.trim()
        )
        .into());
    }
    if let Some(mut e) = source.0.stderr.take() {
        std::thread::spawn(move || std::io::copy(&mut e, &mut std::io::sink()));
    }
    Ok((source, Events { first, lines }))
}

impl Events {
    /// Until the source ends or `each` says `false`.
    pub fn each(self, each: impl FnMut(Event) -> bool) {
        in_order(self.first.into_bytes(), self.lines, Event::read, each);
    }
}
