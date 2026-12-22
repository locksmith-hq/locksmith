//! Small helpers every command shares: one way to answer (`--json` or text), readable times,
//! and running a system tool.

use crate::Fail;
use ls_core::ExitCode;
use std::process::{Command, Stdio};
use time::OffsetDateTime;

/// The command's answer on stdout: one JSON document with `--json`, else `text`.
pub fn answer(json: bool, text: &str, doc: serde_json::Value) {
    if json {
        println!("{doc}");
    } else {
        println!("{text}");
    }
}

/// A unix time as `2026-12-22 09:30 UTC` (`--json` output keeps the number).
pub fn when(unix: i64) -> String {
    OffsetDateTime::from_unix_timestamp(unix).map_or_else(
        |_| unix.to_string(),
        |t| {
            format!(
                "{:04}-{:02}-{:02} {:02}:{:02} UTC",
                t.year(),
                u8::from(t.month()),
                t.day(),
                t.hour(),
                t.minute()
            )
        },
    )
}

/// Text from a server, safe on a terminal: control characters could rewrite what is shown.
pub fn plain(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { '\u{fffd}' } else { c })
        .collect()
}

/// Run a system tool. What it prints goes to stderr, so stdout holds only smith's own answer.
pub fn sh(prog: &str, args: &[&str]) -> Result<(), Fail> {
    let ok = Command::new(prog)
        .args(args)
        .stdout(Stdio::from(std::io::stderr()))
        .status()
        .is_ok_and(|s| s.success());
    ok.then_some(()).ok_or_else(|| {
        Fail(
            ExitCode::Failure,
            format!("`{prog} {}` failed", args.join(" ")),
        )
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn times_are_readable() {
        assert_eq!(super::when(0), "1970-01-01 00:00 UTC");
        assert_eq!(super::when(1_798_018_260), "2026-12-23 09:31 UTC");
        assert_eq!(super::when(i64::MAX), i64::MAX.to_string());
    }
}
