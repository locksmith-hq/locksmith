//! The copy on the server. An agent with administrator rights can change every file on the computer, this program's
//! included. It cannot change what already arrived there: the server only takes lines that follow the ones it has.
//!
//! Only the lines about a secret that an agent read, sent or may have sent go there, with what led to it: see
//! [`agent_audit_core::exposed`]. All the others stay here, and the server hears how many they are. Of a recording without
//! such a line it hears no more than that somebody changed or deleted it, or stopped the recorder, with its name.
//!
//! A server from before that takes no line without the ones before it. It gets a recording in which a secret left this
//! computer, or may have, and then all of it.
//!
//! The lines are sent as they are in the file, so secrets were taken out before. The system's own `curl` sends them,
//! which brings the computer's trusted certificates and no TLS code of ours.
use crate::place::Place;
use crate::{Fail, record::is_admin, safe, service};
use agent_audit_core::Row;
use agent_audit_core::exposed::{Picker, STAYS, counted, stands_for};
use agent_audit_core::names::{SENT, names_of};
use agent_audit_core::store::{finished, left, still_running};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use time::OffsetDateTime;
use zeroize::Zeroizing;

mod copies;
mod far;
mod round;
mod server;
mod state;

pub use copies::*;
use far::*;
pub use server::*;
pub use state::*;

/// In the folder only an administrator can open. A settings file of `curl`, so the token is on no command line.
const FILE: &str = "server.conf";
const TOKEN: &str = "lsrec_";
/// The key that many machines join with, in the same form. Kept for a copy of this machine, which joins again.
#[cfg(target_os = "linux")]
const KEY_FILE: &str = "enrol.conf";
/// The most the server takes in one request: 100 KB as they travel, and 1 MB once unpacked, with the lines written as
/// JSON.
const REQUEST: usize = 100_000;
const UNPACKED: usize = 1_000_000;
/// How much of a file is looked at for one request, and for one to a server that does not unpack.
const PART: u64 = 1 << 20;
const PART_PLAIN: u64 = 64 << 10;
/// How the sending goes, for `status`. Beside the settings.
const STATE: &str = "server.state";
/// The recordings that the recorder itself deleted lately, one `seconds name` on a line. A recorder that starts again
/// must not take them for ones that somebody else deleted.
const DELETED: &str = "server.deleted";
/// How long that list gets before the old ones leave it.
const MOST_DELETED: u64 = 64 << 10;
/// How long a new line waits at most while the server answers.
const EVERY: Duration = Duration::from_secs(2);
/// How long the new lines of a recording are gathered once the server has all before them. An agent at work writes some all
/// the time, and each round costs the server a question and a request for each recording. Not longer: until they are there,
/// an agent with administrator rights can change them.
const GATHER: Duration = Duration::from_secs(10);
const DAY: Duration = Duration::from_secs(86_400);
const MOST_WAIT: Duration = Duration::from_secs(300);
/// How long the computer waits for the last lines when it shuts down.
const STOPPING: Duration = Duration::from_secs(8);
/// Follows nothing, so the server marks the recording: the lines it had are gone from this computer.
const GONE: &str = "{\"do\":\"gap\",\"lost\":0,\"chain\":\"0000000000000000000000000000000000000000000000000000000000000000\"}\n";

/// `send`: everything that did not arrive yet.
pub fn now(place: &Place) -> Result<(), Fail> {
    Server::read(&place.recordings())
        .ok_or("it is not connected, or this needs administrator rights")?;
    // Only then: its settings are given to `curl`, so nobody else may have written them.
    let folder = place.prepare()?;
    let server = Server::read(&folder).ok_or("it is not connected")?;
    let mut s = Sender::new(folder);
    let lines = s.round(&server.since, &mut |p, b| server.ask(p, b))?;
    println!("Sent {lines} rows to {}.", server.url);
    if s.held() > 0 {
        return Err(held(s.held()).into());
    }
    Ok(())
}

/// Whether a secret left the computer in what this line tells, or may have left it (see `agent_audit_core::maybe`).
fn left_in(line: &str) -> bool {
    // Hardly any line does, and taking each one apart takes long.
    if !line.contains("\"may_send\"") && !line.contains("\"holds\":[") {
        return false;
    }
    serde_json::from_str(line).is_ok_and(|row: serde_json::Value| {
        row["do"] == "may_send" || names_of(&row).iter().any(|(kind, _)| *kind == SENT)
    })
}

struct Sender {
    folder: PathBuf,
    far: HashMap<String, Far>,
    /// Whether the server said how far each one got.
    asked: bool,
    /// Whether the server takes parts of a recording.
    parts: bool,
    /// Whether the server unpacks what comes packed; `None` until it answered to that.
    packs: Option<bool>,
    /// Whether the server had another number of lines than this sender thought, and was asked again.
    clash: bool,
    /// The recordings whose recorder was stopped while the agent worked, until the server knows.
    cut: BTreeSet<String>,
    /// The ones that say so in their last row. The recorder before this one may have told the server, or not.
    stopped: BTreeSet<String>,
    /// Files that could not be read, to say it once.
    odd: BTreeSet<String>,
    /// How long one round takes at most, before the next looks for new recordings. None is until all is sent.
    most: Option<Duration>,
    /// How long the new lines of one that the server had all of wait, if they do.
    gather: Option<Duration>,
    /// The last round had no time for everything.
    more: bool,
    /// Whether a recording with this line goes to the server.
    matters: fn(&str) -> bool,
}

impl Sender {
    fn new(folder: PathBuf) -> Self {
        Self {
            folder,
            far: HashMap::new(),
            asked: false,
            parts: false,
            packs: None,
            clash: false,
            cut: BTreeSet::new(),
            stopped: BTreeSet::new(),
            odd: BTreeSet::new(),
            most: None,
            gather: None,
            more: false,
            matters: left_in,
        }
    }

    /// The recordings that a recorder before this one left without an end, though the computer kept running: it was
    /// killed. A computer that went down does the same to them, and that is nobody's doing.
    fn left(&mut self, since: &str, booted: Option<SystemTime>) {
        let (Some(booted), Ok(files)) = (booted, self.files(since)) else {
            return;
        };
        for (name, (_, changed)) in files {
            if changed.is_none_or(|c| c < booted) {
                continue;
            }
            let path = self.folder.join(&name);
            if left(&path).unwrap_or(false) {
                self.cut.insert(name);
            } else if still_running(&path).unwrap_or(0) > 0 {
                self.stopped.insert(name);
            }
        }
    }

    /// The recordings that ended just now because this recorder is asked to stop, with the agent still at work.
    fn stopped(&mut self, since: &str) {
        for (name, (_, changed)) in self.files(since).unwrap_or_default() {
            let now = changed
                .and_then(|c| c.elapsed().ok())
                .is_some_and(|e| e < Duration::from_secs(30));
            if now && still_running(&self.folder.join(&name)).unwrap_or(0) > 0 {
                self.cut.insert(name);
            }
        }
    }

    /// The recordings to send, with their sizes. Anything else in the folder is nobody's recording: one odd name must
    /// not stop all the others.
    fn files(&self, since: &str) -> std::io::Result<BTreeMap<String, (u64, Option<SystemTime>)>> {
        let mut all = BTreeMap::new();
        for f in std::fs::read_dir(&self.folder)?.flatten() {
            let name = f.file_name().to_string_lossy().into_owned();
            if name.ends_with(".jsonl")
                && name.as_str() >= since
                && good_name(&name)
                // Not the entry's own: Windows keeps the old size there while the file is open.
                && let Ok(m) = std::fs::symlink_metadata(f.path())
                && m.is_file()
            {
                all.insert(name, (m.len(), m.modified().ok()));
            }
        }
        Ok(all)
    }

    /// Recordings to send of which somebody touched the file.
    fn touched(&self, since: &str) -> Vec<String> {
        names(&REPLACED)
            .iter()
            .filter(|p| p.parent() == Some(&self.folder))
            .filter_map(|p| Some(p.file_name()?.to_string_lossy().into_owned()))
            .filter(|n| n.as_str() >= since)
            .collect()
    }

    /// Forgets the recordings that the recorder deleted itself. `there`: the files, listed before this is asked.
    fn deleted(&mut self, there: &BTreeMap<String, (u64, Option<SystemTime>)>) {
        let mut lost: Vec<_> = self
            .far
            .iter_mut()
            .filter(|(n, f)| f.lost(there.contains_key(*n)))
            .collect();
        if lost.is_empty() {
            return;
        }
        let ours = std::fs::read_to_string(self.folder.join(DELETED)).unwrap_or_default();
        let ours: BTreeSet<_> = ours.lines().filter_map(|l| l.split_once(' ')).collect();
        let ours: BTreeSet<_> = ours.into_iter().map(|(_, name)| name).collect();
        for (_, far) in lost.iter_mut().filter(|(n, _)| {
            ours.contains(n.as_str()) || names(&OURS).contains(&self.folder.join(n))
        }) {
            // No more of it comes.
            far.ended = true;
        }
    }

    /// Whether something is new since the last round.
    fn news(&mut self, since: &str) -> bool {
        let Ok(files) = self.files(since) else {
            return false;
        };
        self.deleted(&files);
        let new = |(n, (size, _)): (&String, &(u64, _))| match self.far.get(n) {
            Some(f) if self.parts && f.seen != Some(*size) => !f.over && !f.waits(),
            Some(f) => !f.over && !f.waits() && !f.done(*size) && !self.gathers(n, f, self.gather),
            None => *size > 0,
        };
        !self.cut.is_empty()
            || self
                .touched(since)
                .iter()
                .any(|n| !self.far.get(n).is_some_and(Far::waits))
            || files.iter().any(new)
            || self
                .far
                .iter()
                .any(|(n, f)| f.lost(files.contains_key(n)) && !f.waits())
    }

    /// Whether the new lines of this one wait for more of them. None come after its last.
    fn gathers(&self, name: &str, far: &Far, gather: Option<Duration>) -> bool {
        far.whole
            .is_some_and(|at| gather.is_some_and(|g| at.elapsed() < g))
            && !finished(&self.folder.join(name)).unwrap_or(false)
    }

    /// Looks through what is new in all of them, for a server that takes parts. Whether time ran out.
    fn scan(&mut self, files: &BTreeMap<String, (u64, Option<SystemTime>)>) -> bool {
        let began = Instant::now();
        // The newest first: what an agent does now is not to wait for what others did before.
        for (name, (size, _)) in files.iter().rev() {
            let far = self.far.entry(name.clone()).or_default();
            if far.over || far.waits() || far.seen == Some(*size) {
                continue;
            }
            if self.most.is_some_and(|m| began.elapsed() >= m) {
                return true;
            }
            let path = self.folder.join(name);
            match far.scan(&path) {
                Ok(Looked::Whole) => {}
                Ok(Looked::Broken) if far.lines == 0 => {
                    // The power may have gone while it was written. The server has nothing that this would change.
                    far.over = true;
                    eprintln!("{name}: not sent: one of its lines does not follow the one before");
                }
                Ok(Looked::Cut | Looked::Broken) => replaced(&path),
                Err(e) => {
                    if self.odd.insert(name.clone()) {
                        eprintln!("{name}: not looked at: {e}");
                    }
                }
            }
        }
        false
    }

    /// How many recordings have a part that does not get through.
    fn held(&self) -> usize {
        self.far
            .values()
            .filter(|f| f.held.is_some() && !f.over)
            .count()
    }
}

/// Recordings the server takes no more of, until the recorder began another one.
static REFUSED: Mutex<Vec<String>> = Mutex::new(vec![]);
/// Recordings whose file is no longer the one that was written, until the server knows.
static REPLACED: Mutex<Vec<PathBuf>> = Mutex::new(vec![]);

fn names<T>(of: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    of.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Whether the server takes no more of this one. Says so once.
pub fn no_more(name: &str) -> bool {
    let mut all = names(&REFUSED);
    let at = all.iter().position(|n| n == name);
    at.map(|i| all.swap_remove(i)).is_some()
}

/// Somebody put another file in the place of this recording, or deleted it.
pub fn replaced(file: &Path) {
    names(&REPLACED).push(file.to_owned());
}

/// The next whole lines of a file, or [`GONE`] when it is shorter than what was sent. For a server that takes no parts: it
/// gets a recording up to the first words of a conversation, and the rest once it takes parts.
fn next(path: &Path, far: &mut Far, most: u64) -> std::io::Result<String> {
    let mut f = BufReader::new(safe::open(path)?);
    let size = f.get_ref().metadata()?.len();
    let mut line = Vec::new();
    let at = match far.at {
        Some(at) => at,
        None => {
            let mut at = 0;
            for _ in 0..far.lines {
                line.clear();
                at += f.read_until(b'\n', &mut line)? as u64;
                if line.last() != Some(&b'\n') {
                    return Ok(GONE.into());
                }
            }
            at
        }
    };
    if at > size {
        return Ok(GONE.into());
    }
    far.at = Some(at);
    f.seek(SeekFrom::Start(at))?;
    let mut part = Vec::new();
    f.by_ref().take(most).read_to_end(&mut part)?;
    if !part.contains(&b'\n') {
        f.read_until(b'\n', &mut part)?;
    }
    // The end of a line that is still being written waits.
    part.truncate(part.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1));
    let Ok(mut part) = String::from_utf8(part) else {
        return Ok(GONE.into());
    };
    let before: usize = part
        .split_inclusive('\n')
        .take_while(|l| !has_words(l))
        .map(str::len)
        .sum();
    part.truncate(before);
    Ok(part)
}

#[cfg(test)]
mod tests;
