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

/// Text from a server, safe on a terminal: control characters could rewrite what is shown,
/// direction marks could reorder it, and invisible ones could make two names look the same.
/// Joiners (U+200C, U+200D) stay: some scripts and emoji need them.
pub fn plain(s: &str) -> String {
    s.chars()
        .map(|c| if hides(c) { '\u{fffd}' } else { c })
        .collect()
}

fn hides(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{61c}'
                | '\u{200b}'
                | '\u{200e}'
                | '\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'
                | '\u{2066}'..='\u{2069}'
                | '\u{feff}'
        )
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
    fn server_text_cannot_rewrite_or_reorder_the_screen() {
        assert_eq!(super::plain("a\u{1b}[2Jb\nc"), "a\u{fffd}[2Jb\u{fffd}c");
        assert_eq!(
            super::plain("x\u{202e}y\u{2066}z\u{200b}"),
            "x\u{fffd}y\u{fffd}z\u{fffd}"
        );
        assert_eq!(
            super::plain("Zoë שלום 👩\u{200d}💻"),
            "Zoë שלום 👩\u{200d}💻"
        );
    }

    #[test]
    fn times_are_readable() {
        assert_eq!(super::when(0), "1970-01-01 00:00 UTC");
        assert_eq!(super::when(1_798_018_260), "2026-12-23 09:31 UTC");
        assert_eq!(super::when(i64::MAX), i64::MAX.to_string());
    }
}
