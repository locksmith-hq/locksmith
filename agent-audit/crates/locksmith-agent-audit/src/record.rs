//! Recording: one file per agent, and starting a command so that its very first action is seen.
use crate::hook::now;
use crate::place::Place;
use crate::{Fail, pack, platform, safe, send};
use agent_audit_core::agents::Agents;
use agent_audit_core::content::{Contents, FILE, LOOK, routine};
use agent_audit_core::keep::{self, Known, Lane, Of};
use agent_audit_core::listed;
use agent_audit_core::logs::{self, Log, Shape};
use agent_audit_core::maybe::Maybe;
use agent_audit_core::model::Calls;
use agent_audit_core::names::{here, packages, routine_folder};
use agent_audit_core::secret::{
    Copies, Program, agent_signs_in_with, asked_for, is_secret, is_temporary, its_own,
};
use agent_audit_core::shared::Shared;
use agent_audit_core::store::{Private, Writer, in_use};
use agent_audit_core::wire::{Piece, Wire};
use agent_audit_core::{Act, Left, Row, Source};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use time::OffsetDateTime;
use zeroize::Zeroizing;

mod calls;
mod many;
mod origin;
mod person;
mod rows;
mod running;
mod secrets;
mod sites;
mod talk;
mod writing;

pub use calls::*;
use many::*;
pub use origin::*;
pub use person::*;
pub use running::*;
use sites::*;

/// The server takes 100 MB of one recording. A longer one goes on in a new one.
const LONGEST: u64 = 90 << 20;

struct Open {
    out: Writer<Private>,
    path: PathBuf,
    contents: Contents,
    /// What each process runs.
    programs: HashMap<u32, Program>,
    /// What each process that runs is part of, when that is a program the agent did not start.
    picked_up: BTreeMap<u32, Act>,
    /// The programs that are the Locksmith app itself. What they start is not.
    ours: BTreeMap<u32, String>,
    /// The tool call each program was started for. What a program starts has it from there, and is not told again.
    calls: HashMap<u32, String>,
    /// The secrets that were told of, and whether that was a refusal.
    secrets: HashSet<(u32, String, bool)>,
    /// The temporary files that got what was in a file with secrets.
    copies: Copies,
    /// Which program had secrets, where what is sent cannot be read.
    maybe: Maybe,
    /// What was told of the temporary files with secrets that are still there.
    left: HashMap<String, HashSet<Left>>,
    /// The temporary files that were written here and are still there, and the process that alone wrote each, or 0. One that
    /// was only read was left by somebody else.
    made: HashMap<String, u32>,
    /// By process, the files that were told by name in this minute.
    named: HashMap<u32, ByName>,
    /// By process and folder, what was done with files that are only counted.
    many: BTreeMap<(u32, String), Many>,
    /// The files that were only counted as read and that a list names already, as hashes: every program reads the same ones.
    listed: HashSet<u64>,
    /// The conversations that were worked on here, and what each was called last.
    titles: HashMap<String, Named>,
    /// Calls to read a secret that nothing came of yet.
    asked: Vec<Asked>,
    agent: String,
    /// Who sees the recording. Nothing is read from files when that is not known.
    whose: Option<safe::Account>,
    /// Where the agent was started.
    folder: PathBuf,
    began: u64,
    /// When the agent started, if that was before the recorder did.
    up: Option<u64>,
    /// Its tool calls are those since then. One before is of an earlier recording, or of nobody's.
    since: u64,
    /// The tool calls in what each program sends to a model and gets from it.
    models: HashMap<u32, Calls>,
    /// The conversation that each program works on, and since when that is known.
    sessions: HashMap<u32, (u64, String)>,
    /// The files that agents here write and that may tell of their tool calls.
    logs: HashMap<String, Kept>,
    /// The calls and the answers those told of.
    heard: HashSet<(String, bool)>,
    /// The last tool call of each hook that is in the recording: a file that is saved twice says it twice.
    told: HashMap<u32, u64>,
    /// What the hooks told the recording of this agent that was broken off, until their file was read once.
    broken: Option<Vec<Row>>,
    /// Whose it is, by name, and how much of it was written when the app was last told.
    #[cfg_attr(windows, allow(dead_code))]
    user: String,
    #[cfg_attr(windows, allow(dead_code))]
    heard_of: u64,
}

/// What a conversation is called.
#[derive(Default)]
struct Named {
    /// The name that was told last.
    told: Option<String>,
    /// What each file calls it: only a file that changes its name has something new to say.
    by: HashMap<String, String>,
    /// When the file of the Claude app for it was looked for. `u64::MAX` once it is known.
    looked: u64,
}

/// A file that an agent may keep its session in.
struct Kept {
    pid: u32,
    ppid: u32,
    shape: Shape,
    log: Log,
    /// How much of it was read.
    read: u64,
    /// Its size and when it was changed, the last time.
    was: (u64, Option<std::time::SystemTime>),
}

/// How often those are looked at, and how much is read at once.
const LOOKED: u64 = 1_000_000_000;
/// How often the file of the Claude app is looked for, and among how many.
const LOOKED_IN_APP: u64 = 10_000_000_000;
const MOST_IN_APP: usize = 20_000;
const AT_ONCE: u64 = 64 << 20;

/// A tool call that asks to read a file with secrets. An agent that is not allowed to says so to nobody: no file is opened,
/// and often no answer comes.
struct Asked {
    t: u64,
    pid: u32,
    ppid: u32,
    session: String,
    id: String,
    path: String,
}

/// How long after such a call the file must have been opened. A user who is asked first can take longer: then the
/// recording says that the agent tried, and later that it read.
const ANSWERED: u64 = 10_000_000_000;

/// The guard writes down what it refused several times a second, but not while it takes new rules.
const TOLD: u64 = 5_000_000_000;
/// The two programs see the same try this close together.
const CLOSE: u64 = 2_000_000_000;
/// It tells of the same program and file once a minute.
const AGAIN: u64 = 62_000_000_000;

struct Told {
    t: u64,
    pid: u32,
    path: String,
    /// The process opened it by this name, so it is not what another name of the process means.
    named: bool,
}

/// Where a program that refuses agents some files (the guard) writes down what it refused, a row for each, in the folder of
/// the recordings. It is not part of this one, and there may be none. While it runs, `rules.json` is beside it.
const REFUSED: &str = "guard/refused.jsonl";

/// Reads what the guard writes down, each row once.
pub struct Refusals {
    file: PathBuf,
    read: u64,
}

impl Refusals {
    pub fn new(folder: &Path) -> Self {
        let file = folder.join(REFUSED);
        // What is there was told before this recorder ran.
        let read = std::fs::metadata(&file).map_or(0, |m| m.len());
        Self { file, read }
    }

    /// The new ones: when, by which process, and the file.
    pub fn new_ones(&mut self) -> Vec<(u64, u32, String)> {
        use std::io::{Read, Seek, SeekFrom};
        let Ok(mut f) = std::fs::File::open(&self.file) else {
            self.read = 0;
            return vec![];
        };
        if f.metadata().is_ok_and(|m| m.len() < self.read) {
            self.read = 0;
        }
        let mut new = vec![];
        if f.seek(SeekFrom::Start(self.read)).is_err() || f.read_to_end(&mut new).is_err() {
            return vec![];
        }
        // A line may be half written.
        let whole = new.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
        self.read += whole as u64;
        let rows = new[..whole].split(|b| *b == b'\n');
        let rows = rows.filter_map(|l| serde_json::from_slice::<Row>(l).ok());
        rows.filter_map(|r| match r.act {
            Act::SecretRead { path, .. } => Some((r.t, r.pid, path)),
            _ => None,
        })
        .collect()
    }
}

/// What the guard told of its refusals.
struct Guarded {
    rows: Refusals,
    told: Vec<Told>,
}

impl Guarded {
    fn new(folder: &Path) -> Self {
        Self {
            rows: Refusals::new(folder),
            told: vec![],
        }
    }

    fn runs(&self) -> bool {
        self.rows.file.with_file_name("rules.json").exists()
    }

    fn read(&mut self, now: u64) {
        self.told.retain(|told| now.saturating_sub(told.t) < AGAIN);
        let new = self.rows.new_ones().into_iter();
        self.told.extend(new.map(|(t, pid, path)| Told {
            t,
            pid,
            path,
            named: false,
        }));
    }

    fn name(&mut self, pid: u32, t: u64, path: &str) {
        for told in &mut self.told {
            told.named |= told.pid == pid && told.path == path && t.abs_diff(told.t) < CLOSE;
        }
    }

    /// The first name of the file that the guard refused this process then.
    fn refused(&self, pid: u32, t: u64, path: &str) -> Option<String> {
        let by_name = |told: &&Told| told.path == path && t + CLOSE > told.t;
        let by_process =
            |told: &&Told| told.pid == pid && !told.named && t.abs_diff(told.t) < CLOSE;
        let of = self.told.iter().filter(by_process);
        let near = || of.min_by_key(|told| t.abs_diff(told.t));
        let found = self.told.iter().find(by_name).or_else(near);
        found.map(|told| told.path.clone())
    }
}

/// So many are remembered of one agent.
const REMEMBERED: usize = 10_000;

/// The open recordings.
pub struct Sink {
    folder: PathBuf,
    open: HashMap<u32, Open>,
    wire: Wire,
    /// The agents that keep their sessions in a database, which several can share.
    shared: Shared,
    keep: Keep,
    /// When old recordings were last looked for.
    tidied: u64,
    /// Whether finished recordings are compressed.
    #[cfg(target_os = "macos")]
    pub packs: bool,
    /// Old recordings are being compressed.
    packing: Option<std::thread::JoinHandle<()>>,
    /// When this recorder started.
    started: u64,
    /// When the files that agents keep their sessions in were last looked at.
    looked: u64,
    /// When the disk was last asked to keep what was written.
    synced: u64,
    /// Everything that happened before this moment was handed over.
    pub handled: u64,
    /// Since when the recorder was to be on, when the one before this was killed.
    on_since: Option<u64>,
    /// The next row names a file that only its own process has under that name.
    pub there: bool,
    /// What programs send cannot be read here when it is encrypted, so what they may have sent is told.
    pub blind: bool,
    /// By process and the time it started.
    origins: BTreeMap<(u32, u64), Origin>,
    app: IsApp,
    /// Files that were saved and renamed before they could be looked at.
    missed: VecDeque<(u32, String)>,
    /// Files that a program was refused, until it is known by whom.
    denied: Vec<(u32, Row)>,
    guard: Guarded,
    /// Agents that ended while some of `denied` were theirs, and what still ran.
    leaving: Vec<(u32, u64)>,
    /// Finished files and the last link of each.
    pub done: Vec<(PathBuf, String)>,
    /// Finished, but the disk has no room for their last rows yet. Last is the account it is of.
    ending: Vec<(PathBuf, String, Writer<Private>, String)>,
    /// The disk was full at the last flush.
    full: bool,
    failed: Option<std::io::Error>,
}

impl Sink {
    /// What the guard refuses from now on, for a source of events that does not see refusals itself.
    #[cfg(target_os = "linux")]
    pub fn refusals(&self) -> Refusals {
        Refusals::new(&self.folder)
    }

    pub fn new(folder: PathBuf, keep: Keep) -> Self {
        Self {
            keep,
            tidied: 0,
            #[cfg(target_os = "macos")]
            packs: false,
            packing: None,
            started: now(),
            looked: 0,
            synced: 0,
            denied: vec![],
            guard: Guarded::new(&folder),
            leaving: vec![],
            folder,
            open: HashMap::new(),
            wire: Wire::default(),
            shared: Shared::default(),
            handled: 0,
            on_since: None,
            there: false,
            blind: !cfg!(target_os = "linux"),
            origins: BTreeMap::new(),
            app: app(),
            missed: VecDeque::new(),
            done: vec![],
            ending: vec![],
            full: false,
            failed: None,
        }
    }

    #[cfg_attr(target_os = "linux", allow(dead_code))]
    pub fn began(&mut self, t: u64, pid: u32, from: Origin) {
        // Only when many ends were lost.
        if self.origins.len() > REMEMBERED {
            self.origins.clear();
        }
        self.origins.insert((pid, t), from);
    }

    /// The system may give the number to another program from now on, or did so already.
    #[cfg_attr(target_os = "linux", allow(dead_code))]
    pub fn ended(&mut self, t: u64, pid: u32) {
        let of: Vec<_> = self
            .origins
            .range((pid, 0)..=(pid, t))
            .map(|o| *o.0)
            .collect();
        for o in of {
            self.origins.remove(&o);
        }
    }

    pub fn begin(&mut self, root: u32, agent: &str, t: u64) {
        // Agents write their times in milliseconds.
        let since = t.min(now()) / 1_000_000 * 1_000_000;
        self.begin_as(root, agent, t, since);
    }

    /// `t` is what its name says.
    fn begin_as(&mut self, root: u32, agent: &str, t: u64, since: u64) {
        // The system gave the number of an agent that just ended to another one.
        if self.leaving.iter().any(|l| l.0 == root) {
            self.by_whom(true);
        }
        let when = OffsetDateTime::from_unix_timestamp_nanos(i128::from(t))
            .unwrap_or(OffsetDateTime::UNIX_EPOCH);
        let name: String = agent
            .to_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect();
        let (d, h) = (when.date(), when.time());
        let name = format!(
            "{d}T{:02}{:02}{:02}-{name}-{root}.jsonl",
            h.hour(),
            h.minute(),
            h.second()
        );
        let path = self.folder.join(name);
        if path.exists() {
            // The same agent a second time in one second: see `again`.
            return self.begin_as(root, agent, t + 1_000_000_000, since);
        }
        let from = self.origins.range((root, 0)..=(root, t)).next_back();
        let (folder, whose) =
            from.map_or((None, None), |(_, o)| (o.folder.clone(), o.whose.clone()));
        let folder = folder.map_or_else(|| folder_of(root), project);
        let whose = whose.or_else(|| safe::Account::of(root));
        // The programs of tests are made up, and only Linux happens to have some with their numbers.
        #[cfg(test)]
        let whose = whose.or_else(|| safe::Account::of(std::process::id()));
        match Writer::create(&path) {
            Ok(w) => {
                let contents = Contents::default();
                // The same account whose rights files are read with: it is who may see the recording.
                let user = user_of(whose.as_ref());
                self.open.insert(
                    root,
                    Open {
                        out: w,
                        path,
                        contents,
                        programs: HashMap::new(),
                        picked_up: BTreeMap::new(),
                        ours: BTreeMap::new(),
                        calls: HashMap::new(),
                        secrets: HashSet::new(),
                        copies: Copies::default(),
                        maybe: Maybe::default(),
                        left: HashMap::new(),
                        made: HashMap::new(),
                        named: HashMap::new(),
                        many: BTreeMap::new(),
                        listed: HashSet::new(),
                        titles: HashMap::new(),
                        asked: vec![],
                        agent: agent.into(),
                        whose: whose.clone(),
                        folder: folder.clone().into(),
                        began: t,
                        since,
                        up: None,
                        models: HashMap::new(),
                        sessions: HashMap::new(),
                        logs: HashMap::new(),
                        heard: HashSet::new(),
                        told: HashMap::new(),
                        broken: None,
                        user: user.clone(),
                        heard_of: 0,
                    },
                );
                let act = Act::Recording {
                    agent: agent.into(),
                    platform: std::env::consts::OS.into(),
                    version: env!("CARGO_PKG_VERSION").into(),
                    folder,
                    user,
                };
                self.row(
                    root,
                    Row {
                        t,
                        pid: root,
                        ppid: 0,
                        linked: false,
                        act,
                    },
                );
                // Whoever goes on after a kill needs to read that it began.
                let written = self.open.get_mut(&root).map(|o| o.out.flush());
                self.failed = written.and_then(Result::err).or(self.failed.take());
            }
            Err(e) => self.failed = Some(e),
        }
    }
}

#[cfg(test)]
mod tests;
