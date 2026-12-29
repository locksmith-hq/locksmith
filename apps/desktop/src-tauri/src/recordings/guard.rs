//! Keeps the files that hold secrets, such as SSH keys and sign-ins, from the agents on this computer (Linux). The
//! recorder's program does it, in a second process (`agent-audit/crates/agent-audit-ee/src/guard.rs`), so it comes
//! with the recorder and is turned on with it by one password. It asks no server and no plan. What it refused is in the
//! recordings.

use super::here;
use crate::error::{Kind, Result, err};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::process::{Command, Stdio};

/// How it does, as `guard status --json` says it to anybody.
#[derive(Serialize, Deserialize, Debug, PartialEq)]
pub struct Blocks {
    /// `off`, `on`, `failed` or `not_running`.
    state: String,
    /// Why it does not block although it is turned on.
    problem: Option<String>,
    /// Whether it refuses `.env` files too. None when that is not known.
    env: Option<bool>,
}

/// None where the recorder cannot do it, as on macOS.
pub fn read(program: &Path) -> Option<Blocks> {
    let out = Command::new(program)
        .args(["guard", "status", "--json"])
        .stdin(Stdio::null())
        .output()
        .ok()?;
    serde_json::from_slice(&out.stdout).ok()
}

/// What is asked of the recorder's program.
fn words(on: bool, env: bool) -> &'static [&'static str] {
    match (on, env) {
        (true, true) => &["guard", "on", "--env"],
        (true, false) => &["guard", "on"],
        (false, _) => &["guard", "off"],
    }
}

/// Turns it on, with `.env` files or without, or off. Returns when it blocks, or says why it does not.
#[tauri::command]
pub async fn recorder_here_block(on: bool, env: bool) -> Result<()> {
    crate::blocking(move || {
        let program = here::shipped().ok_or_else(here::not_shipped)?;
        let why = "Locksmith wants to change which files agents can read on this computer.";
        let out = here::as_admin(&program, words(on, env), why).output();
        here::said_or(&out.map_err(|_| here::cannot_ask())?, failed)
    })
    .await
}

/// The program's own words, as a sentence for the user.
pub fn failed(why: &str) -> crate::error::Error {
    let why = why.strip_prefix("secrets are NOT blocked: ").unwrap_or(why);
    err(
        Kind::Unavailable,
        format!("Secret files are not blocked: {why}."),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_that_cannot_block_is_none() {
        assert!(read(Path::new("/no/such/program")).is_none());
        // It prints no such answer.
        assert!(read(Path::new("/bin/echo")).is_none());
    }

    #[test]
    fn the_answer_is_read_with_what_only_an_administrator_learns_left_out() {
        let said =
            r#"{"state":"failed","problem":"no disk","way":"marks","env":null,"allowed":null}"#;
        let b: Blocks = serde_json::from_str(said).unwrap();
        assert_eq!((b.state.as_str(), b.env), ("failed", None));
        assert_eq!(b.problem.as_deref(), Some("no disk"));
    }

    #[test]
    fn env_files_are_asked_for_by_name() {
        assert_eq!(words(true, false), ["guard", "on"]);
        assert_eq!(words(true, true), ["guard", "on", "--env"]);
        assert_eq!(words(false, true), ["guard", "off"]);
    }

    #[test]
    fn the_reason_is_a_sentence() {
        assert_eq!(
            failed("secrets are NOT blocked: this system cannot refuse files (fanotify)").message,
            "Secret files are not blocked: this system cannot refuse files (fanotify)."
        );
    }
}
