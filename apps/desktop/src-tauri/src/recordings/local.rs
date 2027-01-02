//! The recordings that are on this computer, on every plan. The recorder hands out this user's own over a socket
//! (`agent-audit/crates/locksmith-agent-audit/src/local.rs`), and here they become what the server would answer, so the page
//! draws both alike. Nothing of them goes to the server.
//!
//! The recorder has an index of them and answers from that (`src/asked.rs` there, [`asked`] here). One from before the index
//! only hands out whole recordings: then each is read, and what it says is kept in memory. All of that ([`Known`]) can go
//! once no such recorder is installed any more.

use super::Looking;
use super::mirror;
use super::names::{FAILED, FILE, Found, KINDS, SENT, SITE, found, was_read};
use super::temporary::Temporary;
use crate::error::{Kind, Result, err};
use ls_agents::at_work::{AtWork, Doing};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

mod conversations;
mod known;
mod lines;
mod recorded;
mod wanted;

pub use conversations::*;
use known::*;
pub use lines::*;
pub use recorded::*;
use wanted::*;

pub const SOCKET: &str = if cfg!(target_os = "macos") {
    "/var/run/locksmith-agent-audit.sock"
} else {
    "/run/locksmith-agent-audit/recordings.sock"
};
const PATIENCE: Duration = Duration::from_secs(15);
/// Recordings read at the same time. The recorder answers eight.
const READERS: usize = 4;
const END: &str = ".jsonl";
/// As the server: what one answer lists, what one page holds, and how much of a search is told.
pub const LISTED: usize = 200;
const PAGE: u64 = 2_500_000;
const BEGINNING: u64 = 64 << 10;
/// Read after the line that tells of a secret: the agent's own file can tell of the command a little later.
const AFTER: u64 = 256 << 10;
const MOST_MATCHES: usize = 3;
const MOST_WORDS: usize = 200;
/// More than one scan of a computer finds, so that the list and the opened recording say the same number.
const MOST_SECRETS: usize = 2_000;
const MOST_SENT: usize = 20;
/// Sites that a row names. The page says how many more there are.
const MOST_SITES: usize = 200;
const MOST_NAMES: usize = 10_000;
/// Conversations of one recording. What comes after so many stays with the last.
const MOST_CONVERSATIONS: usize = 200;
const MOST_DEEDS: usize = 2_000;
/// One secret within this many nanoseconds is one entry: an agent opens a file again and again, and sends what it read with
/// every question. Every time zone's day begins at a multiple of it.
const QUARTER: u64 = 15 * 60 * 1_000_000_000;

/// What an agent did with a secret, or tried to, for the app's Home (`Recorded` in `src/pages/recordings`). What the
/// system refused is none of them: Locksmith did not block it, and nothing was read.
#[derive(Serialize, Debug, Clone)]
struct Deed {
    outcome: &'static str,
    /// The file, the credential's name, or the site it was sent to.
    what: String,
    /// The files that what was sent came from.
    from: Vec<String>,
    /// The last time, in milliseconds since 1970.
    at: u64,
}

/// What happened with one secret, in the words of the window (`Happened` in `src/pages/recordings/secrets.tsx`).
#[derive(Serialize, Deserialize)]
pub struct Secret {
    /// `read`, `denied`, `blocked` or `sent`.
    kind: String,
    /// The program, when the agent did not start it.
    by: Option<String>,
    /// The file, the credential's name, or the site it was sent to.
    what: String,
}

/// By id. A recording is read once, and then only what was added to it.
pub type All = HashMap<String, Known>;
pub type Kept = Mutex<Option<All>>;
static ALL: Kept = Mutex::new(None);

#[derive(Deserialize)]
struct File {
    name: String,
    size: u64,
    /// Whether the recorder still writes it.
    #[serde(default)]
    open: Option<bool>,
}

impl File {
    fn id(&self) -> &str {
        self.name.strip_suffix(END).unwrap_or(&self.name)
    }
}

/// Whether this id is of a recording on this computer. They begin with the date, those of the server with letters.
pub fn is_here(id: &str) -> bool {
    id.starts_with(|c: char| c.is_ascii_digit())
}

/// An id becomes one word of a question, so nothing in it may be another word.
fn good_id(id: &str) -> Result<&str> {
    let good = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-');
    (is_here(id) && id.len() <= 150 && id.bytes().all(good))
        .then_some(id)
        .ok_or_else(|| err(Kind::BadRequest, "That is not a valid id."))
}

/// Whether the recorder also sends what it records. None when it does not run, or is from before it could say.
pub fn sends() -> Option<bool> {
    match word(Path::new(SOCKET), "sends")?.as_str() {
        "yes" => Some(true),
        "no" => Some(false),
        _ => None,
    }
}

/// By how many minutes the recorder hears late what happens here. None when it does not run, or is from before it could say.
pub fn late() -> Option<u64> {
    word(Path::new(SOCKET), "late")?.parse().ok()
}

/// What a recorder answers after `ok`, when that is one word.
pub fn word(at: &Path, question: &str) -> Option<String> {
    let mut said = String::new();
    ask(at, question).ok()??.read_line(&mut said).ok()?;
    said.trim().strip_prefix("ok ").map(str::to_owned)
}

fn unread() -> crate::error::Error {
    err(
        Kind::Unavailable,
        "The recordings of this computer could not be read.",
    )
}

/// How the name of a recording that starts now begins.
pub fn name_now() -> String {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    let now = stamp(now.map_or(0, |d| d.as_nanos() as u64));
    format!("{}{}", &now[..11], now[11..19].replace(':', ""))
}

#[cfg(test)]
pub mod tests;
