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

/// Who asked for administrator rights through `sudo`.
#[cfg(unix)]
pub struct Person {
    pub home: PathBuf,
    pub uid: u32,
    pub gid: u32,
}

#[cfg(unix)]
pub fn asked_by() -> Option<Person> {
    // SAFETY: takes nothing and only returns a number.
    if unsafe { libc::geteuid() } != 0 {
        return None;
    }
    let number = |name: &str| std::env::var(name).ok()?.parse().ok();
    let (uid, gid) = (number("SUDO_UID")?, number("SUDO_GID")?);
    if cfg!(target_os = "macos") {
        // Accounts are not in a file there; `sudo` keeps the name.
        let home = Path::new("/Users").join(std::env::var("SUDO_USER").ok()?);
        return Some(Person { home, uid, gid });
    }
    let users = std::fs::read_to_string("/etc/passwd").ok()?;
    let home = users
        .lines()
        .map(|l| l.split(':').collect::<Vec<_>>())
        .find(|f| f.len() > 5 && f[2].parse() == Ok(uid))?[5]
        .into();
    Some(Person { home, uid, gid })
}

/// Gives the administrator rights of `sudo` back, for good. What is written in a person's own folders is written as
/// that person: an agent can put a link there, which would lead an administrator to any other file.
pub fn become_who_asked() -> Result<(), Fail> {
    #[cfg(unix)]
    if let Some(p) = asked_by().filter(|p| p.uid != 0) {
        // SAFETY: the list is one number that lives until the call is over; the others take numbers only.
        let bad = unsafe {
            libc::setgroups(1, &raw const p.gid) != 0
                || libc::setgid(p.gid) != 0
                || libc::setuid(p.uid) != 0
        };
        if bad {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: only one thread runs this early, and nothing else reads the environment now.
        unsafe { std::env::set_var("HOME", &p.home) };
    }
    Ok(())
}

pub fn is_admin() -> bool {
    #[cfg(unix)]
    // SAFETY: takes nothing and only returns a number.
    return unsafe { libc::geteuid() } == 0;
    #[cfg(windows)]
    platform::is_admin()
}

/// What is kept, and for how long.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Keep {
    /// Also what files and connections held, without secrets.
    pub contents: bool,
    pub days: u64,
    pub megabytes: u64,
}

impl Default for Keep {
    fn default() -> Self {
        Self {
            contents: true,
            days: 30,
            megabytes: 2048,
        }
    }
}

impl Keep {
    /// The same choice for a recorder this one starts.
    pub fn options(self) -> Vec<String> {
        let mut o = vec![
            "--days".into(),
            self.days.to_string(),
            "--megabytes".into(),
            self.megabytes.to_string(),
        ];
        if !self.contents {
            o.push("--names-only".into());
        }
        o
    }
}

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

/// What the guard told of its refusals.
struct Guarded {
    file: PathBuf,
    read: u64,
    told: Vec<Told>,
}

impl Guarded {
    fn new(folder: &Path) -> Self {
        let file = folder.join(REFUSED);
        // What is there was told before this recorder ran.
        let read = std::fs::metadata(&file).map_or(0, |m| m.len());
        Self {
            file,
            read,
            told: vec![],
        }
    }

    fn runs(&self) -> bool {
        self.file.with_file_name("rules.json").exists()
    }

    fn read(&mut self, now: u64) {
        use std::io::{Read, Seek, SeekFrom};
        self.told.retain(|told| now.saturating_sub(told.t) < AGAIN);
        let Ok(mut f) = std::fs::File::open(&self.file) else {
            self.read = 0;
            return;
        };
        if f.metadata().is_ok_and(|m| m.len() < self.read) {
            self.read = 0;
        }
        let mut new = vec![];
        if f.seek(SeekFrom::Start(self.read)).is_err() || f.read_to_end(&mut new).is_err() {
            return;
        }
        // A line may be half written.
        let whole = new.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
        self.read += whole as u64;
        for l in new[..whole].split(|b| *b == b'\n') {
            if let Ok(Row {
                t,
                pid,
                act: Act::SecretRead { path, .. },
                ..
            }) = serde_json::from_slice(l)
            {
                self.told.push(Told {
                    t,
                    pid,
                    path,
                    named: false,
                });
            }
        }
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

/// The name of the account; empty when the system does not say.
fn user_of(whose: Option<&safe::Account>) -> String {
    #[cfg(unix)]
    return whose.map(safe::Account::name).unwrap_or_default();
    #[cfg(windows)]
    {
        let _ = whose;
        String::new()
    }
}

/// The folder a program works in now; empty when the system does not say.
fn folder_of(pid: u32) -> String {
    #[cfg(target_os = "linux")]
    let folder = std::fs::read_link(format!("/proc/{pid}/cwd")).ok();
    #[cfg(target_os = "macos")]
    let folder = crate::platform::folder_of(pid);
    #[cfg(windows)]
    let folder = crate::platform::folder_of(pid);
    folder.map_or_else(String::new, project)
}

/// An app that was opened from the desktop is in "/", which is no project.
fn project(folder: PathBuf) -> String {
    if folder.parent().is_none() {
        return String::new();
    }
    folder.to_string_lossy().into_owned()
}

/// Where a program was started and by whom, when the system told that with its start. An agent can be over before its first
/// event is handled on a busy computer, and then there is nothing left to ask.
#[derive(Default)]
#[cfg_attr(target_os = "linux", allow(dead_code))]
pub struct Origin {
    pub folder: Option<PathBuf>,
    pub whose: Option<safe::Account>,
    /// The hash of its code, when it may be the Locksmith app.
    pub app: Option<String>,
}

/// Whether the program at this path, with code of this hash, is the Locksmith app.
type IsApp = Box<dyn FnMut(&str, &str) -> bool>;

/// Only macOS says what a program is signed with.
fn app() -> IsApp {
    #[cfg(target_os = "macos")]
    {
        let mut apps = crate::ours::Apps::default();
        Box::new(move |program, code| apps.is_app(program, code))
    }
    #[cfg(not(target_os = "macos"))]
    Box::new(|_, _| false)
}

impl Origin {
    /// Of a program that runs now.
    #[cfg_attr(target_os = "linux", allow(dead_code))]
    pub fn of(pid: u32) -> Self {
        Self {
            folder: Some(folder_of(pid).into()),
            whose: safe::Account::of(pid),
            app: None,
        }
    }
}

/// What only a program that runs can be asked, of one that was there before the recorder.
#[derive(Default)]
pub struct Found {
    /// When it started.
    born: Option<u64>,
    /// The files it has open to write to.
    writes: Vec<String>,
}

impl Found {
    pub fn of(pid: u32) -> Self {
        Self {
            born: platform::born(pid),
            writes: platform::writes_to(pid),
        }
    }
}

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

/// Whether this address is another computer that may be sent something: not this one, and not a question for the address of
/// a name.
fn is_site(to: &str, proto: &str) -> bool {
    let port = to.rsplit_once(':').map(|(_, p)| p);
    !here(to)
        && !proto.starts_with("unix")
        && !to.starts_with("address family")
        && !matches!(port, Some("53" | "853" | "5353"))
}

/// A file that the agent works on, which may look like a session, as test data does. Programs keep their own files in
/// a hidden folder or in the one the system has for them, and that can be below the folder the agent was started in.
fn of_the_project(path: &str, folder: &Path) -> bool {
    let Ok(below) = Path::new(path).strip_prefix(folder) else {
        return false;
    };
    let own = |c: std::path::Component| {
        let c = c.as_os_str().to_string_lossy();
        c.starts_with('.') || c == "Library" || c == "AppData"
    };
    !folder.as_os_str().is_empty() && !below.components().any(own)
}

/// Whether this file is of a project that was cloned anywhere, such as into a temporary folder. Its code and its tests have
/// sessions and keys that are only examples.
fn of_a_clone(path: &str) -> bool {
    let above = Path::new(path).ancestors().skip(1);
    above
        .filter(|folder| of_the_project(path, folder))
        .any(|folder| folder.join(".git").exists())
}

/// Whether one of these came from another file.
fn from_elsewhere(secrets: &[Left]) -> bool {
    secrets.iter().any(|s| !s.from.is_empty())
}

impl Sink {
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

    pub fn row(&mut self, root: u32, mut row: Row) {
        #[cfg(target_os = "macos")]
        crate::leave::agent_did(&row.act);
        let app = self.is_ours(root, &row);
        if let Some(o) = self.open.get_mut(&root) {
            match &row.act {
                Act::Start { child } => {
                    match o.calls.get(&row.pid).cloned() {
                        Some(id) => o.calls.insert(*child, id),
                        None => o.calls.remove(child),
                    };
                }
                Act::ForCall { id } => {
                    if o.calls.insert(row.pid, id.clone()).as_ref() == Some(id) {
                        return;
                    }
                }
                Act::End { .. } => _ = o.calls.remove(&row.pid),
                Act::Create { path } | Act::OpenWrite { path } | Act::Saved { path, .. }
                    if is_temporary(path)
                        && (o.made.len() < REMEMBERED || o.made.contains_key(path)) =>
                {
                    let new = matches!(row.act, Act::Create { .. });
                    let alone = new || o.made.get(path) == Some(&row.pid);
                    o.made.insert(path.clone(), if alone { row.pid } else { 0 });
                }
                Act::Rename { from, path } => {
                    let made = o.made.remove(from);
                    let made = made.or_else(|| is_secret(from, None).then_some(0));
                    if let Some(by) = made.filter(|_| is_temporary(path)) {
                        o.made.insert(path.clone(), by);
                    } else if let Some(by) = o.made.get_mut(path) {
                        // Another file is there now, which that process did not write.
                        *by = 0;
                    }
                }
                _ => {}
            }
        }
        match &mut row.act {
            Act::Connect { to, host, .. } | Act::Send { to, host, .. } => {
                if let Some(h) = self.wire.host(to) {
                    h.clone_into(host);
                }
            }
            // Before the row of its end.
            Act::End { .. } => self.tell(row.t, Some(row.pid)),
            // The guard knows the file by its first name, so the name says nothing yet.
            Act::SecretRead { .. } if self.guard.runs() && self.denied.len() < REMEMBERED => {
                self.secret(root, &mut row);
                self.denied.push((root, row));
                return;
            }
            Act::SecretRead { path, .. } if !is_secret(path, None) => return,
            _ => {}
        }
        self.kept(root, &row);
        let row_path = match &row.act {
            Act::Saved { path, .. } if is_calls(path) => Some(path.clone()),
            _ => None,
        };
        // What the app reads is not told, but its secrets are taken out of the recording and looked for in what is sent.
        let ours = self
            .open
            .get(&root)
            .is_some_and(|o| o.ours.contains_key(&row.pid));
        let quiet = ours && matches!(row.act, Act::Read { .. });
        // First, because one in which secrets are found is told by name.
        let mut held = self.held(root, row.pid, row.t, &row.act);
        let counted = self.counted(root, &row);
        if counted && held.take().is_some() {
            // Its text is told when the file is told by name later.
            if let (Some(o), Some(path)) = (self.open.get_mut(&root), row.act.path()) {
                o.contents.untold(path);
            }
        }
        let held = held.filter(|_| !quiet);
        let (t, pid, ppid, linked) = (row.t, row.pid, row.ppid, row.linked);
        // Before its file is forgotten, or the process that made it.
        let left = match &row.act {
            Act::Delete { path } => {
                let left = self.left(root, &row, path);
                if let Some(o) = self.open.get_mut(&root) {
                    o.contents.gone(path);
                }
                left
            }
            Act::End { .. } => self.unsaid(root, &row),
            _ => vec![],
        };
        for r in left {
            self.put(root, r);
        }
        let may = self.may_send(root, &row);
        let secret = self.secret(root, &mut row);
        let left = match &row.act {
            Act::Rename { from, path } => {
                if let Some(o) = self.open.get_mut(&root)
                    && let Some(told) = o.left.remove(from).filter(|_| is_temporary(path))
                {
                    o.left.insert(path.clone(), told);
                }
                self.left(root, &row, path)
            }
            Act::Read { path } | Act::Saved { path, .. } => self.left(root, &row, path),
            _ => vec![],
        };
        if let Act::End { .. } = row.act {
            self.many(root, |pid, _| pid == row.pid);
            if let Some(o) = self.open.get_mut(&root) {
                o.named.remove(&row.pid);
                o.many.retain(|(pid, _), _| *pid != row.pid);
            }
        }
        if !counted {
            self.put(root, row);
        }
        for r in left {
            self.put(root, r);
        }
        if let Some(r) = app {
            self.put(root, r);
        }
        if let Some(r) = secret {
            if let (true, Act::SecretRead { path, .. }, Some(o)) =
                (self.blind, &r.act, self.open.get_mut(&root))
            {
                o.maybe.read(r.pid, r.t, path);
            }
            self.put(root, r);
        }
        if let Some(act) = may {
            self.put(
                root,
                Row {
                    t,
                    pid,
                    ppid,
                    linked,
                    act,
                },
            );
        }
        let file = row_path.and_then(|p| self.reads(root, pid, Path::new(&p)));
        if let Some(f) = &file
            && let Some(o) = self.open.get_mut(&root)
            && let Some(told) = o.broken.take()
        {
            // This hook is the agent's, so its file is that of the agent's session.
            let between = o.since..o.began;
            for r in missed(f, between, told) {
                self.put(root, r);
            }
        }
        let calls = file.map_or_else(Vec::new, |f| calls(f, pid, t));
        if let Some(act) = held {
            self.put(
                root,
                Row {
                    t,
                    pid,
                    ppid,
                    linked,
                    act,
                },
            );
        }
        let last = calls.iter().map(|r| r.t).max();
        let before = match (self.open.get_mut(&root), last) {
            (Some(o), Some(last)) => {
                if o.told.len() > 10_000 {
                    o.told.clear();
                }
                o.told.insert(pid, last)
            }
            _ => None,
        };
        for mut r in calls {
            if before.is_none_or(|b| r.t > b) {
                // The hook has the clock of the computer, which the events of Windows only had when the recorder began.
                // The agent waits for its hook, so the call is not told too late.
                if cfg!(windows) || r.t > t {
                    r.t = t;
                }
                if matches!(r.act, Act::SecretRead { .. }) {
                    self.blocked(root, r);
                } else {
                    self.asks(root, &r);
                    self.put(root, r);
                }
            }
        }
    }

    /// Whether this is only counted, by folder: [`keep::lane`] says so, with what is known here of the file.
    fn counted(&mut self, root: u32, row: &Row) -> bool {
        let Some(o) = self.open.get_mut(&root) else {
            return false;
        };
        let of = keep::of(&row.act);
        let Some(path) = row.act.path().filter(|_| of != Of::Event) else {
            return false;
        };
        let from = match &row.act {
            Act::Rename { from, .. } => Some(from.as_str()),
            _ => None,
        };
        // Secrets were found in it, or it is where a temporary one with a copy of them went.
        let secret = |p: &str| {
            o.contents.found_in(p) == Some(true)
                || is_temporary(p)
                    && (o.left.contains_key(p)
                        || !o.contents.left_in(p, o.copies.sources(p)).is_empty())
        };
        let secret = secret(path) || from.is_some_and(secret);
        let names = o.named.entry(row.pid).or_default();
        if row.t.saturating_sub(names.since) > TOLD_TOGETHER {
            *names = ByName {
                since: row.t,
                ..ByName::default()
            };
        }
        let names = match of {
            Of::Read => &mut names.read,
            _ => &mut names.changed,
        };
        let had = |p: &str| names.project.contains(p) || names.others.contains(p);
        // One that was written under another name first is still that file.
        let named = had(path) || from.is_some_and(had);
        let names = match keep::is_of_project(path, &o.folder) {
            true => &mut names.project,
            false => &mut names.others,
        };
        let known = Known {
            secret,
            named,
            told: names.len(),
        };
        match keep::lane(&row.act, known) {
            Lane::Always => {
                // What a file with secrets is called now is told from here on too.
                if from.is_some() {
                    names.insert(path.to_owned());
                }
                return false;
            }
            // The recorder reads the tool calls from there.
            _ if is_calls(path) => return false,
            Lane::Named => {
                names.insert(path.to_owned());
                return false;
            }
            Lane::Counted => {}
        }
        let folder = counted_in(path, &o.folder);
        let many = o.many.entry((row.pid, folder)).or_default();
        if many.is_empty() {
            many.since = row.t;
        }
        (many.last, many.ppid, many.linked) = (row.t, row.ppid, row.linked);
        *match of {
            Of::Read => &mut many.read,
            Of::Deleted => &mut many.deleted,
            Of::Made => &mut many.files,
            Of::Changed | Of::Event => &mut many.other,
        } += 1;
        let did = match of {
            Of::Read => listed::READ,
            Of::Deleted => listed::DELETED,
            Of::Made => listed::MADE,
            Of::Changed | Of::Event => listed::CHANGED,
        };
        if of != Of::Read || o.listed.insert(hash(path)) {
            many.names.insert(listed::line(did, path));
        }
        if let Some(from) = from {
            many.names.insert(listed::line(listed::FROM, from));
        }
        true
    }

    /// Tells what was counted by [`Self::counted`] of those that this picks, by process and by what was counted.
    fn many(&mut self, root: u32, which: impl Fn(u32, &Many) -> bool) {
        let Some(o) = self.open.get_mut(&root) else {
            return;
        };
        let mut rows = vec![];
        for ((pid, path), of) in &mut o.many {
            if of.is_empty() || !which(*pid, of) {
                continue;
            }
            let names = std::mem::take(&mut of.names).into_iter().collect();
            let mut names = listed::pack(names).into_iter();
            // The first has the numbers. More names than fit in it follow in rows of their own.
            let mut next = Some(names.next().unwrap_or_default());
            while let Some(some) = next {
                let act = Act::ManyFiles {
                    path: path.clone(),
                    files: std::mem::take(&mut of.files),
                    deleted: std::mem::take(&mut of.deleted),
                    other: std::mem::take(&mut of.other),
                    read: std::mem::take(&mut of.read),
                    names: some,
                };
                rows.push(Row {
                    t: of.last,
                    pid: *pid,
                    ppid: of.ppid,
                    linked: of.linked,
                    act,
                });
                next = names.next();
            }
        }
        rows.sort_by_key(|r| r.t);
        for r in rows {
            self.put(root, r);
        }
    }

    /// Remembers a file that may be an agent's own session: one that a program writes outside the project.
    fn kept(&mut self, root: u32, row: &Row) {
        match &row.act {
            Act::Create { path, .. } | Act::OpenWrite { path, .. } | Act::Saved { path, .. } => {
                let new = matches!(row.act, Act::Create { .. }) && logs::kept_in(path) == path;
                self.keeps(root, (row.pid, row.ppid), path, new);
            }
            // Written under another name first, as programs do with a file that they write anew.
            Act::Rename { path, .. } if logs::shape(path) == Some(Shape::Names) => {
                self.keeps(root, (row.pid, row.ppid), path, false);
            }
            _ => {}
        }
    }

    /// A program of this agent ran before the recorder did: the session it has open already was opened unseen.
    pub fn found(&mut self, root: u32, pid: u32, ppid: u32, it: Found) {
        if pid == root {
            if let Some(o) = self.open.get_mut(&root) {
                o.up = it.born;
            }
            self.goes_on(root, it.born);
        }
        for path in it.writes {
            self.keeps(root, (pid, ppid), &path, false);
        }
    }

    /// When the recorder was killed, what its system had not handed over yet is lost with it. The tool calls among that are
    /// not: the agent keeps its session, and the hooks their file. So this recording has those that the one before has not,
    /// and all of them when even the agent's start was among what was lost.
    fn goes_on(&mut self, root: u32, born: Option<u64>) {
        let (Some(o), Some(born)) = (self.open.get_mut(&root), born) else {
            return;
        };
        let Some((began, told)) = broken_off(&self.folder, &o.path, born, self.on_since) else {
            return;
        };
        let told = answered(told);
        o.since = began / 1_000_000 * 1_000_000;
        // What the hooks told is no reason to leave out what the session says: only that may know how a call ended.
        o.heard.extend(told.iter().filter_map(|r| match &r.act {
            Act::Call { id, source, .. } if *source == Source::Log => Some((id.clone(), false)),
            Act::Answer { id, source, .. } if *source == Source::Log => Some((id.clone(), true)),
            _ => None,
        }));
        o.broken = Some(told);
    }

    fn keeps(&mut self, root: u32, (pid, ppid): (u32, u32), path: &str, new: bool) {
        let path = logs::kept_in(path);
        let Some(shape) = logs::shape(path).filter(|_| !is_calls(path)) else {
            return;
        };
        let Some(o) = self.open.get_mut(&root) else {
            return;
        };
        if o.logs.contains_key(path)
            || o.logs.len() >= 200
            || of_the_project(path, &o.folder)
            || of_a_clone(path)
        {
            return;
        }
        o.contents.session(path);
        let session = Path::new(path).file_stem().unwrap_or_default();
        let mut log = Log::new(&o.agent, &session.to_string_lossy(), o.since, Source::Log);
        if !new {
            log.was_there();
        }
        if let Some(up) = o.up {
            log.up_since(up);
        }
        if shape == Shape::Database {
            self.shared.joins(root, path);
        }
        o.logs.insert(
            path.to_owned(),
            Kept {
                pid,
                ppid,
                shape,
                log,
                read: 0,
                was: (0, None),
            },
        );
    }

    /// The tool calls that agents wrote down since the last time.
    fn sessions(&mut self, root: u32, over: bool) {
        let Some((mut all, mut heard)) = self
            .open
            .get_mut(&root)
            .map(|o| (std::mem::take(&mut o.logs), std::mem::take(&mut o.heard)))
        else {
            return;
        };
        let mut rows = vec![];
        for (path, k) in &mut all {
            let old = k.log.is_old();
            let told = self.session(root, path, k);
            let changed = told.is_some();
            let mut told = told.unwrap_or_default();
            told.extend(k.log.waited(now()));
            if k.was.0 > 0 {
                k.log.looked();
            }
            // A session that goes on in another file can begin with a copy of the first.
            told.retain(|(_, act)| match act {
                Act::Call { id, .. } => heard.insert((id.clone(), false)),
                Act::Answer { id, .. } => heard.insert((id.clone(), true)),
                _ => true,
            });
            if k.shape == Shape::Database {
                if let Some(o) = self.open.get_mut(&root) {
                    told.iter_mut().for_each(|(_, act)| o.contents.row(act));
                }
                self.shared.told(root, path, told);
                told = self.shared.take(root, path, self.handled, over);
                // Several agents share the file, so only its calls say who works on what.
                let says = |(t, act): &(u64, Act)| match act {
                    Act::Call { agent, session, .. } => Some((
                        *t,
                        Act::Session {
                            agent: agent.clone(),
                            session: k.log.main(session).to_owned(),
                        },
                    )),
                    _ => None,
                };
                let says: Vec<_> = told.iter().filter_map(says).collect();
                told.splice(0..0, says);
            } else if changed
                && k.shape != Shape::Names
                && let Some(act) = k.log.says()
            {
                // The file was written to, in this recording unless this was the first look at one of before.
                let t = told.iter().map(|x| x.0).min();
                if let Some(t) = t.or((!old).then(crate::hook::now)) {
                    told.insert(0, (t, act));
                }
            }
            rows.extend(told.into_iter().map(|(t, act)| Row {
                t,
                pid: k.pid,
                ppid: k.ppid,
                linked: false,
                act,
            }));
        }
        if let Some(o) = self.open.get_mut(&root) {
            o.logs = all;
            o.heard = heard;
        }
        rows.sort_by_key(|r| r.t);
        for r in rows {
            self.put(root, r);
        }
        self.in_app(root);
        self.titles(root);
    }

    /// Finds the file in which the Claude app keeps the name of a conversation. The app is no program of the agent, so
    /// nothing tells that it writes there. Once found, the file is followed like the agent's own.
    fn in_app(&mut self, root: u32) {
        let Some(o) = self.open.get_mut(&root) else {
            return;
        };
        let mut wanted = vec![];
        for (path, k) in &o.logs {
            let (Some(session), Some((home, _))) =
                (k.log.session(), path.split_once("/.claude/projects/"))
            else {
                continue;
            };
            let Some(named) = o.titles.get_mut(session) else {
                continue;
            };
            let changed = k.was.1.map_or(0, nanos);
            // One that nobody works on has nothing new, and one that was not found is looked for only now and then.
            if named.told.is_none()
                && changed > named.looked
                && now() > named.looked + LOOKED_IN_APP
            {
                named.looked = now();
                wanted.push((session.to_owned(), home.to_owned(), k.pid, k.ppid));
            }
        }
        let since = o.since;
        for (session, home, pid, ppid) in wanted {
            let Some(path) = self.app_file(root, pid, &session, Path::new(&home), since) else {
                continue;
            };
            self.keeps(root, (pid, ppid), &path, false);
            let named = self.open.get_mut(&root);
            if let Some(n) = named.and_then(|o| o.titles.get_mut(&session)) {
                n.looked = u64::MAX;
            }
        }
    }

    /// The app writes its file while the agent works, so older ones are not opened.
    fn app_file(
        &self,
        root: u32,
        pid: u32,
        session: &str,
        home: &Path,
        since: u64,
    ) -> Option<String> {
        use std::io::Read;
        let within = |d: PathBuf| std::fs::read_dir(d).into_iter().flatten().flatten();
        // The id is among the first things in the file, which can be large.
        let id = format!("\"cliSessionId\":\"{session}\"");
        within(home.join(logs::APP))
            .flat_map(|f| within(f.path()))
            .flat_map(|f| within(f.path()))
            .take(MOST_IN_APP)
            .filter(|f| {
                let changed = f.metadata().and_then(|m| m.modified());
                changed.is_ok_and(|t| nanos(t) >= since)
            })
            .filter_map(|f| f.path().into_os_string().into_string().ok())
            .filter(|path| logs::is_apps(path))
            .find(|path| {
                let mut head = Zeroizing::new(vec![]);
                self.reads(root, pid, Path::new(path))
                    .is_some_and(|f| f.take(4096).read_to_end(&mut head).is_ok())
                    && String::from_utf8_lossy(&head).contains(&id)
            })
    }

    /// What the conversations are called, when that is new. A file with the names of all has those of conversations that
    /// this agent did not work on, and they are nobody's business here.
    fn titles(&mut self, root: u32) {
        let Some(o) = self.open.get_mut(&root) else {
            return;
        };
        let mut new = vec![];
        // The agent's own file has the name that the user gave with `/rename`, so the app's counts only without one.
        let app = o.logs.keys().any(|path| logs::is_apps(path));
        let own: HashSet<String> = (o.logs.iter())
            .filter(|(path, _)| app && !logs::is_apps(path))
            .flat_map(|(_, k)| k.log.names().map(|(session, _)| session.to_owned()))
            .collect();
        // A conversation that went on in another file can have an older name in the first: the newest file has the last word.
        let mut logs: Vec<_> = o.logs.iter().collect();
        logs.sort_by_key(|(path, k)| (k.was.1, *path));
        for (path, k) in logs {
            for (session, name) in k.log.names() {
                let its = matches!(k.shape, Shape::Lines | Shape::Whole);
                if !its && !o.titles.contains_key(session)
                    || logs::is_apps(path) && own.contains(session)
                {
                    continue;
                }
                // Each time anew: a secret that is in it may have become known since.
                let Some(title) = o.contents.title(name) else {
                    continue;
                };
                let had = o.titles.entry(session.to_owned()).or_default();
                let same = had.by.insert(path.clone(), title.clone()).as_ref() == Some(&title);
                if same || had.told.replace(title.clone()).as_ref() == Some(&title) {
                    continue;
                }
                let act = Act::Title {
                    agent: k.log.agent().to_owned(),
                    session: session.to_owned(),
                    title,
                };
                new.push(Row {
                    t: crate::hook::now(),
                    pid: k.pid,
                    ppid: k.ppid,
                    linked: false,
                    act,
                });
            }
        }
        for r in new {
            self.put(root, r);
        }
    }

    fn session(&self, root: u32, path: &str, k: &mut Kept) -> Option<Vec<(u64, Act)>> {
        use std::io::{Read, Seek, SeekFrom};
        let mut f = self.reads(root, k.pid, Path::new(path))?;
        if k.shape == Shape::Database {
            // What is new is in its log for long, so the size of the file says nothing.
            let wal = self.reads(root, k.pid, Path::new(&format!("{path}-wal")));
            let sizes = |f: &std::fs::File| f.metadata().ok().map(|m| (m.len(), m.modified().ok()));
            let now = wal.as_ref().and_then(sizes).or_else(|| sizes(&f))?;
            if std::mem::replace(&mut k.was, now) == now {
                return None;
            }
            let buffered = std::io::BufReader::new;
            return Some(
                k.log
                    .database(buffered(f), wal.map(buffered), crate::hook::now()),
            );
        }
        let m = f.metadata().ok()?;
        let now = (m.len(), m.modified().ok());
        let anew = matches!(k.shape, Shape::Whole | Shape::Names);
        if std::mem::replace(&mut k.was, now) == now || anew && m.len() > AT_ONCE {
            return None;
        }
        if anew || m.len() < k.read {
            k.read = 0;
            k.log.again();
        }
        let mut out = vec![];
        f.seek(SeekFrom::Start(k.read)).ok()?;
        loop {
            // The user's words are in there, so nothing of it stays in memory.
            let mut b = Zeroizing::new(Vec::new());
            (&f).take(AT_ONCE).read_to_end(&mut b).ok()?;
            let end = match k.shape {
                Shape::Whole | Shape::Names => b.len(),
                // The last line may not be whole yet.
                _ => b.iter().rposition(|c| *c == b'\n').map_or(0, |i| i + 1),
            };
            if end == 0 {
                return Some(out);
            }
            let text = Zeroizing::new(String::from_utf8_lossy(&b[..end]).into_owned());
            if k.shape == Shape::Names {
                k.log.list(&text);
                return Some(out);
            }
            out.extend(k.log.json(&text, crate::hook::now()));
            k.read += end as u64;
            if (b.len() as u64) < AT_ONCE {
                return Some(out);
            }
            f.seek(SeekFrom::Start(k.read)).ok()?;
        }
    }

    /// Follows which programs are the Locksmith app itself, and gives the row that says so.
    fn is_ours(&mut self, root: u32, row: &Row) -> Option<Row> {
        let o = self.open.get_mut(&root)?;
        match &row.act {
            Act::Start { child } => drop(o.ours.remove(child)),
            Act::End { .. } => drop(o.ours.remove(&row.pid)),
            // The second one when it was opened by the user, or by `open`: the system starts it then, not the agent.
            Act::Program { path }
            | Act::PickedUp {
                program: path,
                followed: true,
                ..
            } => {
                o.ours.remove(&row.pid);
                // Of this very start: a number is used again, and a program can turn into another one.
                let code = self.origins.get(&(row.pid, row.t))?.app.as_ref()?;
                if (self.app)(path, code) {
                    o.ours.insert(row.pid, path.clone());
                    let act = Act::Ours { path: path.clone() };
                    return Some(Row { act, ..row.clone() });
                }
            }
            _ => {}
        }
        None
    }

    /// Follows which program had a secret, and gives the row to add when one of these reaches a site.
    fn may_send(&mut self, root: u32, row: &Row) -> Option<Act> {
        let o = self.open.get_mut(&root).filter(|_| self.blind)?;
        match &row.act {
            Act::Start { child } => o.maybe.started(row.pid, *child, row.t),
            Act::Args { args } => {
                let given = o.contents.told_in(args);
                o.maybe.given(row.pid, given);
            }
            Act::End { .. } => o.maybe.ended(row.pid, row.t),
            // The first time it is told, which `row` hears of. A program that runs for long reads its file again.
            Act::Read { path } if o.secrets.contains(&(row.pid, path.clone(), false)) => {
                o.maybe.read(row.pid, row.t, path);
            }
            // What the agent itself reads goes to its model, as the conversation shows. Our own app sends none.
            Act::Connect { to, proto, host } | Act::Send { to, proto, host }
                if row.pid != root && !o.ours.contains_key(&row.pid) && is_site(to, proto) =>
            {
                let site = if host.is_empty() { to } else { host };
                let (mut holds, mut secrets) = o.maybe.reaches(root, row.pid, row.t, site);
                holds.retain(|f| !its_own(f, site));
                secrets.retain(|s| !its_own(&s.from, site));
                for f in &holds {
                    secrets.extend(o.contents.told_from(f));
                }
                holds.extend(secrets.iter().map(|s| s.from.clone()));
                holds.sort();
                holds.dedup();
                return (!holds.is_empty()).then(|| Act::MaySend {
                    to: to.clone(),
                    host: host.clone(),
                    holds,
                    secrets,
                });
            }
            _ => {}
        }
        None
    }

    /// Follows which program is which, and gives the row to add when this one read a secret.
    fn secret(&mut self, root: u32, row: &mut Row) -> Option<Row> {
        let o = self.open.get_mut(&root)?;
        let (mut known, mut temporary, mut own) = (false, false, false);
        if let Act::Read { path } = &row.act {
            known = is_secret(path, o.contents.found_in(path));
            // A project can be in such a folder, and its files are no temporary ones.
            let project =
                !o.folder.as_os_str().is_empty() && Path::new(path).starts_with(&o.folder);
            temporary = !known
                && !project
                && is_temporary(path)
                && (o.copies.holds(path)
                    || o.contents.surely(path)
                        && (from_elsewhere(&o.contents.left_in(path, &[])) || !of_a_clone(path)));
            // A test writes a made-up `.env` and reads it: a program learns nothing from what it wrote itself.
            own = !project
                && o.made.get(path) == Some(&row.pid)
                && !o.copies.holds(path)
                && !from_elsewhere(&o.contents.left_in(path, &[]));
        }
        let program = o.programs.get(&row.pid);
        o.copies
            .follow(row.pid, program, &row.act, known || temporary);
        match &mut row.act {
            Act::Start { child } => {
                if let Some(p) = o.programs.get(&row.pid).cloned() {
                    o.programs.insert(*child, p);
                }
            }
            Act::Program { path } => o.programs.entry(row.pid).or_default().started(path),
            Act::Args { args } => o.programs.entry(row.pid).or_default().args(args),
            Act::End { .. } => {
                o.programs.remove(&row.pid);
                // What was refused is the whole agent's, and calls that came to nothing are told after its end.
                o.secrets.retain(|s| s.2 || s.0 != row.pid);
            }
            // From the kernel, which does not know the program.
            Act::SecretRead { program, .. } => {
                if let Some(p) = o.programs.get(&row.pid) {
                    p.name().clone_into(program);
                }
            }
            // It looks for keys left in files, and shows them to the user.
            Act::Read { .. } if o.ours.contains_key(&row.pid) => {}
            Act::Read { path } if known || temporary => {
                o.asked.retain(|a| a.path != *path);
                let program = o.programs.get(&row.pid);
                if own
                    || program.is_some_and(|p| p.signs_in_with(path))
                    || row.pid == root && agent_signs_in_with(&o.agent, path)
                    || o.secrets.len() >= REMEMBERED
                    || !o.secrets.insert((row.pid, path.clone(), false))
                {
                    return None;
                }
                let act = Act::SecretRead {
                    path: path.clone(),
                    program: program.map_or_else(String::new, |p| p.name().to_owned()),
                    refused: false,
                    by: String::new(),
                    session: String::new(),
                    temporary,
                };
                return Some(Row { act, ..row.clone() });
            }
            _ => {}
        }
        None
    }

    /// The files with secrets that a process made and that nothing was told of before its end: a system that copies a file
    /// at once tells of no writing.
    fn unsaid(&mut self, root: u32, row: &Row) -> Vec<Row> {
        let Some(o) = self.open.get_mut(&root) else {
            return vec![];
        };
        let mut out = vec![];
        for path in o.copies.made_by(row.pid) {
            if self
                .open
                .get(&root)
                .is_some_and(|o| o.left.contains_key(&path))
            {
                continue;
            }
            let saved = Act::Saved { path, size: None };
            let text = self.held(root, row.pid, row.t, &saved);
            out.extend(text.map(|act| Row { act, ..row.clone() }));
            if let Act::Saved { path, .. } = &saved {
                out.extend(self.left(root, row, path));
            }
        }
        out
    }

    /// The row that says which secrets are in this temporary file, when there are some that it was not told of before.
    fn left(&mut self, root: u32, row: &Row, path: &str) -> Vec<Row> {
        let Some(o) = self.open.get_mut(&root) else {
            return vec![];
        };
        let over = matches!(row.act, Act::Delete { .. });
        let had = if over { o.left.remove(path) } else { None };
        let made = if over {
            o.made.remove(path).is_some()
        } else {
            o.made.contains_key(path)
        };
        let project = !o.folder.as_os_str().is_empty() && Path::new(path).starts_with(&o.folder);
        if project || !made || o.ours.contains_key(&row.pid) {
            return vec![];
        }
        let mut secrets = o.contents.left_in(path, o.copies.sources(path));
        if let Some(told) = had.as_ref().or(o.left.get(path)) {
            secrets.retain(|s| !told.contains(&unplaced(s)));
        }
        if secrets.is_empty() || o.left.len() >= REMEMBERED {
            return vec![];
        }
        // Remembered also when it is not told: once the clone is deleted, nobody can say that it was one.
        let example = !from_elsewhere(&secrets) && of_a_clone(path);
        if !over {
            let told = o.left.entry(path.to_owned()).or_default();
            told.extend(secrets.iter().map(unplaced));
        }
        if example {
            return vec![];
        }
        let program = o.programs.get(&row.pid);
        let act = Act::LeftSecrets {
            path: path.to_owned(),
            program: program.map_or_else(String::new, |p| p.name().to_owned()),
            secrets,
        };
        vec![Row { act, ..row.clone() }]
    }

    /// Remembers a call to read a secret, and says so when its answer is that it did not work.
    fn asks(&mut self, root: u32, row: &Row) {
        let Some(o) = self.open.get_mut(&root) else {
            return;
        };
        match &row.act {
            Act::Call {
                session,
                id,
                tool,
                asks,
                ..
            } => {
                for path in asked_for(tool, asks) {
                    // Relative names start in the agent's folder, as far as anybody can say.
                    let full = o.folder.join(path);
                    // Asking for one that is not there is no try to read a secret.
                    if o.asked.len() < 100 && full.symlink_metadata().is_ok() {
                        o.asked.push(Asked {
                            t: row.t,
                            pid: row.pid,
                            ppid: row.ppid,
                            session: session.clone(),
                            id: id.clone(),
                            path: full.to_string_lossy().into_owned(),
                        });
                    }
                }
            }
            Act::Answer {
                session, id, ok, ..
            } => {
                let of: Vec<_> = o
                    .asked
                    .extract_if(.., |a| a.session == *session && a.id == *id)
                    .collect();
                if *ok == Some(false) {
                    self.tried(root, of);
                }
            }
            _ => {}
        }
    }

    /// Locksmith's hook refused this before anything ran, so the agent itself did it. Trying again is the same try, and
    /// the call that comes to nothing after it is no other one.
    fn blocked(&mut self, root: u32, row: Row) {
        let Act::SecretRead { path, session, .. } = row.act else {
            return;
        };
        let Some(o) = self.open.get_mut(&root) else {
            return;
        };
        // In another conversation it is another try.
        let tried = (root, format!("{path}\0{session}"), true);
        if o.secrets.len() >= REMEMBERED || !o.secrets.insert(tried) {
            return;
        }
        o.secrets.insert((root, path.clone(), true));
        let act = Act::SecretRead {
            path,
            program: String::new(),
            refused: true,
            by: "Locksmith".into(),
            session,
            temporary: false,
        };
        self.put(
            root,
            Row {
                t: row.t,
                pid: root,
                ppid: 0,
                linked: false,
                act,
            },
        );
    }

    /// Says who refused what: the guard, when it told so, or else the system. With `over` nothing more is waited for.
    fn by_whom(&mut self, over: bool) {
        let now = now();
        self.guard.read(now);
        let denied = std::mem::take(&mut self.denied);
        // By name first, so that a file which the system refused is not taken for another one of the same process.
        for (_, row) in &denied {
            if let Act::SecretRead { path, .. } = &row.act {
                self.guard.name(row.pid, row.t, path);
            }
        }
        for (root, mut row) in denied {
            let (t, pid) = (row.t, row.pid);
            let Act::SecretRead { path, by, .. } = &mut row.act else {
                continue;
            };
            if let Some(first) = self.guard.refused(pid, t, path) {
                *path = first;
                "Locksmith".clone_into(by);
            } else if !over && now.saturating_sub(t) < TOLD {
                self.denied.push((root, row));
                continue;
            } else if !is_secret(path, None) {
                continue;
            }
            self.put(root, row);
        }
        for (root, running) in std::mem::take(&mut self.leaving) {
            self.end(root, running);
        }
    }

    /// These calls came to nothing.
    fn tried(&mut self, root: u32, asked: Vec<Asked>) {
        for a in asked {
            let Some(o) = self.open.get_mut(&root) else {
                return;
            };
            if !o.secrets.insert((root, a.path.clone(), true)) {
                continue;
            }
            let act = Act::SecretRead {
                path: a.path,
                program: String::new(),
                refused: true,
                by: String::new(),
                session: String::new(),
                temporary: false,
            };
            self.put(
                root,
                Row {
                    t: a.t,
                    pid: a.pid,
                    ppid: a.ppid,
                    linked: false,
                    act,
                },
            );
        }
    }

    /// The calls that nothing came of in time.
    fn overdue(&mut self, now: u64) {
        let mut over = vec![];
        for (root, o) in &mut self.open {
            let late = |a: &mut Asked| now.saturating_sub(a.t) > ANSWERED;
            let late: Vec<_> = o.asked.extract_if(.., late).collect();
            if !late.is_empty() {
                over.push((*root, late));
            }
        }
        for (root, late) in over {
            self.tried(root, late);
        }
    }

    /// The row that says which conversation a program works on from here, when this one shows that it is another than
    /// before. Several sources tell of it, some of them late.
    fn goes_to(&mut self, root: u32, row: &Row) -> Option<Row> {
        let (agent, session, pid) = match &row.act {
            Act::Session { agent, session } => (agent, session, row.pid),
            Act::Call {
                agent,
                session,
                source: Source::Hook,
                ..
            }
            | Act::Prompt { agent, session, .. }
            | Act::Reply { agent, session, .. } => (agent, session, row.ppid),
            _ => return None,
        };
        let o = self.open.get_mut(&root)?;
        // A hook may be started through a shell.
        let known = o.sessions.contains_key(&pid) || matches!(row.act, Act::Session { .. });
        let pid = if known { pid } else { root };
        if session.is_empty() || o.sessions.len() >= 1000 {
            return None;
        }
        let told = o.sessions.values().any(|s| s.1 == *session);
        match o.sessions.get_mut(&pid) {
            Some(s) if s.1 == *session => {
                s.0 = s.0.max(row.t);
                return None;
            }
            // It worked on that one before.
            Some(s) if s.0 > row.t => return None,
            // Another program of the agent told of it, which does the work.
            None if told => return None,
            _ => {}
        }
        o.sessions.insert(pid, (row.t, session.clone()));
        o.titles.entry(session.clone()).or_default();
        let act = Act::Session {
            agent: agent.clone(),
            session: session.clone(),
        };
        Some(Row {
            pid,
            ppid: if pid == row.pid { row.ppid } else { 0 },
            linked: false,
            act,
            t: row.t,
        })
    }

    fn put(&mut self, root: u32, row: Row) {
        if let Some(says) = self.goes_to(root, &row) {
            self.write(root, says);
        }
        if !matches!(row.act, Act::Session { .. }) {
            self.write(root, row);
        }
    }

    fn write(&mut self, root: u32, mut row: Row) {
        if let Some(o) = self.open.get_mut(&root) {
            o.contents.row(&mut row.act);
            self.shared.did(root, &row);
            match &row.act {
                Act::PickedUp { followed: true, .. } => {
                    o.picked_up.insert(row.pid, row.act.clone());
                }
                Act::Start { child } => {
                    if let Some(of) = o.picked_up.get(&row.pid).cloned() {
                        o.picked_up.insert(*child, of);
                    }
                }
                Act::End { .. } => drop(o.picked_up.remove(&row.pid)),
                _ => {}
            }
            if let Err(e) = o.out.put(row) {
                self.failed = Some(e);
            }
        }
    }

    /// A file that a program of this agent named, when the account that sees the recording may read it.
    fn reads(&self, root: u32, pid: u32, path: &Path) -> Option<std::fs::File> {
        let whose = self.open.get(&root)?.whose.as_ref()?;
        safe::named_by(pid, path, whose, self.there).ok()
    }

    /// What the file of this row holds now. The recorder opens it a moment after the agent did, so a file that is gone
    /// by then has only its name in the recording.
    fn held(&mut self, root: u32, pid: u32, t: u64, act: &Act) -> Option<Act> {
        let (of, path) = match act {
            Act::Read { path } => ("read", path),
            Act::Saved { path, .. } => ("saved", path),
            // Many programs write a file under another name first, to never leave half of one.
            Act::Rename { from, path } => {
                let missed = self
                    .missed
                    .iter()
                    .rposition(|m| m.0 == root && m.1 == *from);
                if let Some(o) = self.open.get_mut(&root) {
                    o.contents.renamed(from, path);
                }
                self.missed.remove(missed?);
                ("saved", path)
            }
            _ => return None,
        };
        if !self.keep.contents || routine(path) {
            return None;
        }
        // A program that goes through very many files must not keep the recorder from everything else.
        let many = |n: &Names| n.project.len() >= keep::NAMED || n.others.len() >= keep::NAMED;
        let of_it = self.open.get(&root).and_then(|o| o.named.get(&pid));
        let most = match of_it.is_some_and(|n| many(&n.changed) || many(&n.read)) {
            true => LOOK,
            false => FILE,
        };
        let file = self.reads(root, pid, Path::new(path));
        let Some((bytes, size, changed)) = file.as_ref().and_then(|f| beginning(f, most)) else {
            if of == "saved" {
                // Most are only deleted again, so the newest are kept.
                if self.missed.len() >= 1000 {
                    self.missed.pop_front();
                }
                self.missed.push_back((root, path.clone()));
            }
            return None;
        };
        // A file is empty for a moment before it is written again, and has its old time then. So nothing found is not
        // told as what the agent read.
        if of == "read" && bytes.is_empty() {
            return None;
        }
        let o = self.open.get_mut(&root)?;
        let copy = o.copies.holds(path);
        let mut act = o.contents.file(of, path, &bytes, size, copy)?;
        if let Act::Content { later, .. } = &mut act {
            // The system may note the time of saving a little after it told of it. And Linux's clock for files is up to
            // 10 ms behind, so what an agent read and changed at once may be either text: that is said too.
            *later = if of == "saved" {
                changed > t + 20_000_000
            } else {
                changed + 10_000_000 > t
            };
        }
        Some(act)
    }

    /// A name and its address, from a platform that says both.
    #[cfg(any(test, not(target_os = "linux")))]
    pub fn learn(&mut self, name: &str, ip: std::net::IpAddr) {
        self.wire.learn(name, ip);
    }

    /// Something was sent or received.
    pub fn piece(&mut self, p: Piece) {
        let (t, root, pid, ppid) = (p.t, p.root, p.pid, p.ppid);
        if let Some(name) = self.wire.take(p) {
            let act = Act::Lookup { name };
            self.put(
                root,
                Row {
                    t,
                    pid,
                    ppid,
                    linked: false,
                    act,
                },
            );
        }
        if self.wire.full() {
            self.tell(t, None);
        }
    }

    /// Deletes finished recordings that are too old, then the oldest while they take too much room. Of those, the ones that
    /// the server has go first, then the ones that are only here, and last the ones it is still to get.
    fn tidy(&mut self, now: u64) -> std::io::Result<()> {
        const HOUR: u64 = 3_600_000_000_000;
        if self.packing.as_ref().is_some_and(|p| !p.is_finished()) {
            return Ok(());
        }
        // Once they are, what still takes too much room goes.
        let packed = self.packing.take().is_some();
        if !packed && now.saturating_sub(self.tidied) < HOUR {
            return Ok(());
        }
        self.tidied = now;
        let server = send::Server::read(&self.folder);
        // What the server has is known a moment after the start. Without an answer, room is made all the same.
        let unknown = server.is_some()
            && !send::knows(&self.folder)
            && now.saturating_sub(self.started) < HOUR / 6;
        if unknown {
            self.tidied = now.saturating_sub(HOUR - HOUR / 60);
        }
        let mut all = vec![];
        for f in std::fs::read_dir(&self.folder)? {
            let (path, m) = match f.and_then(|f| Ok((f.path(), f.metadata()?))) {
                Ok(f) => f,
                Err(_) => continue,
            };
            // They begin with a date. Another recorder may write one of them now.
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            let ours = m.is_file()
                && name.ends_with(".jsonl")
                && name.starts_with(|c: char| c.is_ascii_digit());
            let ending = self.ending.iter().any(|e| e.0 == path);
            if ours && !ending && !self.open.values().any(|o| o.path == path) && !in_use(&path) {
                let t = m.modified()?.duration_since(std::time::UNIX_EPOCH);
                let t = t.map_or(0, |t| t.as_nanos() as u64);
                let old = now.saturating_sub(t) > self.keep.days * 24 * HOUR;
                let copy = send::copy(server.as_ref(), &path, m.len());
                all.push((!old, copy, t, pack::room(&m), path));
            }
        }
        all.sort();
        #[cfg(target_os = "macos")]
        if self.packs && !packed {
            let loose = |f: &&(bool, send::Copy, u64, u64, PathBuf)| {
                let m = std::fs::metadata(&f.4);
                f.0 && now.saturating_sub(f.2) > HOUR && m.is_ok_and(|m| !pack::is_packed(&m))
            };
            let loose: Vec<_> = all.iter().filter(loose).map(|f| f.4.clone()).collect();
            if !loose.is_empty() {
                self.packing = Some(std::thread::spawn(move || pack::all(&loose)));
                return Ok(());
            }
        }
        let open: u64 = self.open.values().map(|o| o.out.size()).sum();
        #[cfg(unix)]
        let open = open + crate::index::room(&self.folder);
        let mut room = open + all.iter().map(|f| f.3).sum::<u64>();
        // An agent that wrote a lot makes room itself, so that it does not push out everybody else's recordings.
        let most = self.keep.megabytes << 20;
        let mut of_agent: HashMap<String, u64> = HashMap::new();
        let open = self
            .open
            .values()
            .map(|o| (agent_in(&o.path), o.out.size()));
        for (agent, size) in open.chain(all.iter().map(|f| (agent_in(&f.4), f.3))) {
            *of_agent.entry(agent).or_default() += size;
        }
        while let Some((recent, copy, ..)) = all.first() {
            if *recent && (unknown || room <= most) {
                break;
            }
            // Of those that can go now, which are sorted by age.
            let alike = all.iter().take_while(|f| (&f.0, &f.1) == (recent, copy));
            let large = alike
                .enumerate()
                .map(|(at, f)| (of_agent[&agent_in(&f.4)], std::cmp::Reverse(at)))
                .filter(|(size, _)| *recent && *size > most / 4)
                .max();
            let (_, _, _, size, path) = all.remove(large.map_or(0, |(_, at)| at.0));
            if let Some(of) = of_agent.get_mut(&agent_in(&path)) {
                *of -= size;
            }
            let noted = server.is_none() || send::deleting(&path).is_ok();
            std::fs::remove_file(&path)?;
            // The disk was full, and now there is room.
            if !noted && let Err(e) = send::deleting(&path) {
                eprintln!("Not noted that {} is deleted: {e}", path.display());
            }
            room -= size;
            eprintln!("Deleted the old recording {}", path.display());
            #[cfg(unix)]
            crate::index::wake();
        }
        Ok(())
    }

    /// The connections that went quiet, or all of a program that ended.
    fn tell(&mut self, now: u64, ended: Option<u32>) {
        for x in self.wire.told(now, ended) {
            let Some(o) = self.open.get_mut(&x.root) else {
                continue;
            };
            let of = if x.received { "received" } else { "sent" };
            let calls = if x.data.is_empty() || o.models.len() >= 1000 {
                vec![]
            } else {
                let since = o.since;
                let new = || Calls::new(&o.agent, x.pid, since);
                let calls = o.models.entry(x.pid).or_insert_with(new);
                calls.take(x.t, x.of, &x.data)
            };
            // The name of the other side is no content, and all there is where only the first packet is seen.
            let act = if x.sealed && x.first && !x.received && !x.host.is_empty() {
                Some(Act::Connect {
                    to: x.to,
                    proto: "tls".into(),
                    host: x.host,
                })
            } else {
                let kept = self.keep.contents;
                kept.then(|| o.contents.wire(of, &x.name, &x.data, x.size))
            };
            let row = |t, act| Row {
                t,
                pid: x.pid,
                ppid: x.ppid,
                linked: false,
                act,
            };
            let all = act.map(|a| (x.t, a)).into_iter().chain(calls);
            for r in all.map(|(t, act)| row(t, act)).collect::<Vec<_>>() {
                self.put(x.root, r);
            }
        }
    }

    /// Something was lost, and nobody can say whose it was: every open recording says so.
    pub fn gap(&mut self, lost: u64) {
        let t = now();
        for root in self.open.keys().copied().collect::<Vec<_>>() {
            self.row(
                root,
                Row {
                    t,
                    pid: 0,
                    ppid: 0,
                    linked: false,
                    act: Act::Gap { lost },
                },
            );
        }
    }

    pub fn end(&mut self, root: u32, still_running: u64) {
        self.missed.retain(|m| m.0 != root);
        // Closed by `by_whom`, when it is known who refused the last ones.
        if self.denied.iter().any(|d| d.0 == root) {
            self.leaving.push((root, still_running));
            return;
        }
        self.finish(root, still_running);
    }

    fn finish(&mut self, root: u32, still_running: u64) {
        let left = self
            .open
            .get_mut(&root)
            .map(|o| std::mem::take(&mut o.asked));
        self.tried(root, left.unwrap_or_default());
        self.many(root, |_, _| true);
        self.sessions(root, true);
        self.shared.ended(root, self.handled);
        if let Some(mut o) = self.open.remove(&root) {
            match o.out.finish(still_running) {
                Ok(last) if o.out.full() => {
                    self.ending.push((o.path, last, o.out, o.user.clone()));
                }
                Ok(last) => {
                    if let Err(e) = o.out.sync() {
                        self.failed = Some(e);
                    }
                    self.done.push((o.path, last));
                }
                Err(e) => self.failed = Some(e),
            }
            #[cfg(unix)]
            crate::index::news(&o.user);
        }
    }

    /// A recording that somebody changed, or that the server takes no more of, is over: what comes after would be on this
    /// computer only, and in a file that is known to have been touched. So the agent gets a new one at once. So does one
    /// whose recording is very long: only finished ones can be deleted when they take too much room.
    fn again(&mut self) {
        let longest = LONGEST.min((self.keep.megabytes << 20) / 4);
        let mut over = vec![];
        for (root, o) in &self.open {
            let name = o.path.file_name().unwrap_or_default().to_string_lossy();
            let touched = !o.out.intact(&o.path);
            if touched {
                send::replaced(&o.path);
            }
            let long = o.out.size() > longest;
            if touched || long || send::no_more(&name) {
                eprintln!("{name}: this recording is over. A new one goes on from here");
                if long {
                    self.tidied = 0;
                }
                // Never the name of the old one, which the server has closed.
                over.push((*root, o.agent.clone(), now().max(o.began + 1_000_000_000)));
            }
        }
        for (root, agent, t) in over {
            let sessions = self.open.get_mut(&root);
            // The new one says again what each conversation is called.
            let (sessions, titles) = sessions.map_or_else(Default::default, |o| {
                (
                    std::mem::take(&mut o.sessions),
                    std::mem::take(&mut o.titles),
                )
            });
            // A secret the agent read before is still one.
            let known = self.open.get_mut(&root).map(|o| {
                (
                    std::mem::take(&mut o.contents),
                    std::mem::take(&mut o.programs),
                    std::mem::take(&mut o.asked),
                    o.whose.clone(),
                    (std::mem::take(&mut o.logs), std::mem::take(&mut o.models)),
                    (
                        std::mem::take(&mut o.ours),
                        std::mem::take(&mut o.copies),
                        std::mem::take(&mut o.left),
                        std::mem::take(&mut o.made),
                    ),
                )
            });
            let picked_up = self.open.get_mut(&root);
            let picked_up =
                picked_up.map_or_else(BTreeMap::new, |o| std::mem::take(&mut o.picked_up));
            self.finish(root, 1);
            self.begin(root, &agent, t);
            // Or what these programs do next would look like the agent's own. What they did since `handled` is still to come.
            let since = if self.handled == 0 {
                t
            } else {
                t.min(self.handled)
            };
            for (pid, act) in picked_up {
                self.put(
                    root,
                    Row {
                        t: since,
                        pid,
                        ppid: 0,
                        linked: true,
                        act,
                    },
                );
            }
            if let (Some(o), Some(known)) = (self.open.get_mut(&root), known) {
                o.titles = titles
                    .into_keys()
                    .map(|id| (id, Named::default()))
                    .collect();
                (
                    o.contents,
                    o.programs,
                    o.asked,
                    o.whose,
                    (o.logs, o.models),
                    (o.ours, o.copies, o.left, o.made),
                ) = known;
                let ours: Vec<_> = (o.ours.iter())
                    .map(|(pid, path)| (*pid, path.clone(), o.picked_up.contains_key(pid)))
                    .collect();
                for (pid, path, linked) in ours {
                    let act = Act::Ours { path };
                    self.put(
                        root,
                        Row {
                            t: since,
                            pid,
                            ppid: 0,
                            linked,
                            act,
                        },
                    );
                }
            }
            // The new one says what the agent is in the middle of.
            let says = |(pid, (_, session))| {
                let agent = agent.clone();
                (pid, Act::Session { agent, session })
            };
            let mut middle: Vec<_> = sessions.into_iter().map(says).collect();
            let logs = self
                .open
                .get(&root)
                .into_iter()
                .flat_map(|o| o.logs.values());
            middle.extend(logs.filter_map(|k| Some((k.pid, k.log.now()?))));
            for (pid, act) in middle {
                self.put(
                    root,
                    Row {
                        t,
                        pid,
                        ppid: 0,
                        linked: false,
                        act,
                    },
                );
            }
        }
    }

    /// The files that can be finished now that there is room, and a word when the disk is full or no longer is.
    fn room(&mut self) -> std::io::Result<()> {
        let mut wait = vec![];
        for (path, last, mut out, user) in std::mem::take(&mut self.ending) {
            out.flush()?;
            if out.full() {
                wait.push((path, last, out, user));
            } else {
                self.done.push((path, last));
                #[cfg(unix)]
                crate::index::news(&user);
            }
        }
        self.ending = wait;
        let full = !self.ending.is_empty() || self.open.values().any(|o| o.out.full());
        if full != self.full {
            self.full = full;
            eprintln!(
                "{}",
                if full {
                    "The disk is full: what agents do is kept in memory until there is room"
                } else {
                    "The disk has room again: everything that waited is written"
                }
            );
        }
        Ok(())
    }

    /// At the very end. What still waits for room is lost after this, so that must not look like success.
    pub fn close(&mut self) -> Result<(), Fail> {
        let began = std::time::Instant::now();
        while !self.denied.is_empty() && began.elapsed() < std::time::Duration::from_secs(1) {
            self.by_whom(false);
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        self.by_whom(true);
        for _ in 0..50 {
            self.flush()?;
            if self.ending.is_empty() {
                return Ok(());
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        let names: Vec<_> = self
            .ending
            .iter()
            .map(|e| e.0.display().to_string())
            .collect();
        Err(format!(
            "the disk is full, so the end is missing of {}",
            names.join(", ")
        )
        .into())
    }

    /// Whether the recorder has to end, because the user quit the app (`quit.rs`).
    #[cfg(unix)]
    pub fn quits(&self, an_agent_runs: bool, of_an_agent: impl Fn(u32) -> bool) -> bool {
        crate::quit::turn(&self.folder, self.handled, an_agent_runs, of_an_agent)
    }

    /// After each batch. A disk that cannot be written must stop the recorder with an error, not leave a file that
    /// looks complete. A full one is waited for.
    pub fn flush(&mut self) -> Result<(), Fail> {
        #[cfg(unix)]
        crate::index::handled(self.handled);
        self.tell(now(), None);
        self.overdue(now());
        self.by_whom(false);
        if now().saturating_sub(self.looked) > LOOKED {
            self.looked = now();
            let all: Vec<u32> = self.open.keys().copied().collect();
            all.into_iter().for_each(|root| self.sessions(root, false));
        }
        let of_before = now().saturating_sub(TOLD_TOGETHER);
        for root in self.open.keys().copied().collect::<Vec<_>>() {
            self.many(root, |_, of| {
                of.since < of_before || of.names.len() > MOST_LISTED
            });
        }
        self.tidy(now())?;
        let sync = now().saturating_sub(self.synced) > SYNCED;
        if sync {
            self.synced = now();
        }
        for o in self.open.values_mut() {
            o.out.flush()?;
            if sync {
                o.out.sync()?;
            }
            // What the guard refused is in here too: its rows go in the recording like any other.
            #[cfg(unix)]
            if o.out.written() > o.heard_of {
                o.heard_of = o.out.written();
                crate::index::news(&o.user);
            }
        }
        self.room()?;
        self.again();
        match self.failed.take() {
            Some(e) => Err(format!("could not write the recording: {e}").into()),
            None => Ok(()),
        }
    }
}

fn nanos(t: std::time::SystemTime) -> u64 {
    t.duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |t| t.as_nanos() as u64)
}

/// Whether hooks write tool calls here: see `Place::calls`.
pub fn is_calls(path: &str) -> bool {
    let p = path.replace('\\', "/").to_ascii_lowercase();
    p.ends_with(".jsonl") && (p.contains("/locksmith/calls/") || p.contains("/recordings/calls/"))
}

/// The recording of this same process that ends without its last line: when it began, and the tool calls in it.
fn broken_off(
    folder: &Path,
    now: &Path,
    born: u64,
    on_since: Option<u64>,
) -> Option<(u64, Vec<Row>)> {
    let none = || on_since.map(|on| (born.max(on), vec![]));
    // They are called after when they began, the agent and its number.
    let of = |p: &Path| Some(p.file_name()?.to_str()?.split_at_checked(17)?.1.to_owned());
    let agent = of(now)?;
    let all = std::fs::read_dir(folder).ok()?.flatten().map(|e| e.path());
    let before = all.filter(|p| p < &now.to_path_buf() && of(p).as_ref() == Some(&agent));
    let mut before: Vec<_> = before.collect();
    before.sort();
    let row = |l: &[u8]| serde_json::from_slice::<Row>(l).ok();
    // One without a whole first line, as when the disk was full, tells nothing.
    let begun = |p: &PathBuf| {
        let mut lines = BufReader::new(std::fs::File::open(p).ok()?).split(b'\n');
        let began = row(&lines.next()?.ok()?)?.t;
        Some((began, lines))
    };
    let Some((began, lines)) = before.iter().rev().find_map(begun) else {
        return none();
    };
    // Another one had this number then.
    if born > began {
        return none();
    }
    let mut calls = vec![];
    for l in lines {
        let l = Zeroizing::new(l.ok()?);
        // Most lines are of files, and there can be a hundred thousand. What it is comes after three numbers.
        let begins = String::from_utf8_lossy(&l[..l.len().min(120)]);
        let is = |what: &&str| begins.contains(&format!(r#""do":"{what}""#));
        if !["call", "answer", "prompt", "reply", "summary"]
            .iter()
            .any(is)
        {
            continue;
        }
        match row(&l) {
            Some(r) if matches!(r.act, Act::Summary { .. }) => return None,
            Some(r) if is_told(&r) => calls.push(r),
            _ => {}
        }
    }
    Some((began, calls))
}

/// Without the calls that had no answer yet: the next recording has those whole, since an answer alone says nothing.
fn answered(mut told: Vec<Row>) -> Vec<Row> {
    told.sort_by_key(|r| r.t);
    let mut open: Vec<usize> = vec![];
    for (i, r) in told.iter().enumerate() {
        match &r.act {
            Act::Call { .. } => open.push(i),
            Act::Answer {
                session,
                id,
                tool,
                source,
                ..
            } => {
                let its = |c: &usize| {
                    matches!(&told[*c].act, Act::Call { session: s, id: i, tool: t, source: o, .. }
                        if s == session && o == source && if id.is_empty() { t == tool } else { i == id })
                };
                if let Some(c) = open.iter().position(its) {
                    open.remove(c);
                }
            }
            _ => {}
        }
    }
    let mut i = 0;
    told.retain(|_| {
        i += 1;
        !open.contains(&(i - 1))
    });
    told
}

/// Whether hooks write this down.
fn is_told(r: &Row) -> bool {
    matches!(
        r.act,
        Act::Call { .. } | Act::Answer { .. } | Act::Prompt { .. } | Act::Reply { .. }
    )
}

/// What hooks wrote between those times and nobody told.
fn missed(mut f: &std::fs::File, between: std::ops::Range<u64>, mut told: Vec<Row>) -> Vec<Row> {
    use std::io::Seek;
    // By the hook that told it, since some agents give no number and ask for the same twice. Its words may be hidden since.
    let same = |a: &Row, b: &Row| {
        a.pid == b.pid
            && match (&a.act, &b.act) {
                (Act::Call { id: a, .. }, Act::Call { id: b, .. })
                | (Act::Answer { id: a, .. }, Act::Answer { id: b, .. }) => a == b,
                (Act::Prompt { .. }, Act::Prompt { .. })
                | (Act::Reply { .. }, Act::Reply { .. }) => true,
                _ => false,
            }
    };
    if f.rewind().is_err() {
        return vec![];
    }
    let lines = BufReader::new(f.take(AT_ONCE)).split(b'\n').flatten();
    lines
        .filter_map(|l| serde_json::from_slice::<Row>(&Zeroizing::new(l)).ok())
        .filter(|r| is_told(r) && between.contains(&r.t))
        .filter(|r| match told.iter().position(|a| same(a, r)) {
            Some(i) => {
                told.swap_remove(i);
                false
            }
            None => true,
        })
        .collect()
}

/// The tool calls that this hook just wrote. They go in the recording, which the agent cannot change afterwards, and
/// from there to the server. A hook is one of the agent's own programs, so it can only speak for its own agent.
fn calls(mut f: std::fs::File, pid: u32, t: u64) -> Vec<Row> {
    use std::io::{Seek, SeekFrom};
    let mut read = || -> std::io::Result<Zeroizing<Vec<u8>>> {
        // Other hooks of the same agent write there too, so not only the last line.
        let from = f.metadata()?.len().saturating_sub(4 * LOOK as u64);
        f.seek(SeekFrom::Start(from))?;
        let mut b = Zeroizing::new(Vec::with_capacity(4 * LOOK + 64));
        (&f).take(4 * LOOK as u64).read_to_end(&mut b)?;
        Ok(b)
    };
    let near = |r: &Row| r.pid == pid && r.t.abs_diff(t) < 60_000_000_000;
    // On Windows nobody can read it while another hook writes there, which is over at once.
    let mut told = read();
    for _ in 0..20 {
        if told.is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
        told = read();
    }
    let mut all: Vec<Row> = told
        .unwrap_or_default()
        .split(|b| *b == b'\n')
        .filter_map(|l| serde_json::from_slice::<Row>(l).ok())
        .filter(|r| {
            near(r)
                && match &r.act {
                    _ if is_told(r) => true,
                    // From `smith hook`, in a file of its own. A read that worked is not a hook's to tell.
                    Act::SecretRead {
                        refused: true, by, ..
                    } => !by.is_empty(),
                    _ => false,
                }
        })
        .collect();
    // Windows gives the number of a process that ended to the next one, which may be a hook too: a hook writes once.
    if let Some(mine) = all.iter().map(|r| r.t).min_by_key(|x| x.abs_diff(t)) {
        all.retain(|r| r.t.abs_diff(mine) < 20_000_000);
    }
    all
}

/// The beginning of an ordinary file, its whole size, and when it was last changed.
fn beginning(f: &std::fs::File, most: usize) -> Option<(Zeroizing<Vec<u8>>, u64, u64)> {
    // With room for all of it, so that no copy is left behind when it grows.
    // The system says that its own files, such as those in `/proc`, are empty.
    let most = match f.metadata().ok()?.len() {
        0 => LOOK,
        n => most.min(usize::try_from(n).unwrap_or(most) + LOOK),
    };
    let mut b = Zeroizing::new(Vec::with_capacity(most + 64));
    f.take(most as u64).read_to_end(&mut b).ok()?;
    // Asked after reading, so that a change while it was read counts.
    let m = f.metadata().ok()?;
    let changed = m.modified().ok()?.duration_since(std::time::UNIX_EPOCH);
    Some((b, m.len(), changed.map_or(0, |c| c.as_nanos() as u64)))
}

/// What to record.
pub enum What {
    /// One process and what it starts.
    One { pid: u32, agent: String },
    /// Every agent on the computer.
    Every,
}

/// `run -- command`: the command waits, stopped, until it is being watched. It keeps the person's own rights and
/// environment; only the recorder gets administrator rights.
pub fn run(
    place: &Place,
    name: Option<String>,
    command: &[String],
    keep: Keep,
) -> Result<ExitCode, Fail> {
    let agent = name.unwrap_or_else(|| {
        let known = Agents::new(&[]).of(&command[0], command).map(str::to_owned);
        known.unwrap_or_else(|| {
            Path::new(&command[0])
                .file_name()
                .map_or("agent".into(), |n| n.to_string_lossy().into_owned())
        })
    });
    let mut held = platform::start_held(command)?;
    let me = std::env::current_exe()?;
    let mut recorder = if is_admin() {
        Command::new(&me)
    } else if cfg!(windows) {
        let _ = held.stop();
        return Err("recording needs administrator rights: start this from a terminal opened as administrator".into());
    } else {
        eprintln!("Recording needs administrator rights; {agent} itself runs as you.");
        let mut c = Command::new("sudo");
        c.arg("--").arg(&me);
        c
    };
    recorder.args(["attach", &held.pid().to_string(), &agent]);
    recorder.args(keep.options());
    if let Some(to) = place.given() {
        recorder.arg("--to").arg(to);
    }
    let mut recorder = recorder.stdout(Stdio::piped()).spawn()?;
    let mut said = String::new();
    let mut from = BufReader::new(recorder.stdout.take().ok_or("no output")?);
    from.read_line(&mut said)?;
    if said.trim() != "ready" {
        let _ = held.stop();
        recorder.wait()?;
        return Err(format!("{agent} was not started, because it could not be recorded").into());
    }
    platform::leave_interrupts_to_the_agent();
    let code = held.go()?;
    let mut end = String::new();
    while from.read_line(&mut end)? > 0 {}
    let good = recorder.wait()?.success();
    eprint!("{end}");
    if !good {
        return Err(
            "Agent Audit stopped before the agent did: the recording is not complete".into(),
        );
    }
    Ok(code)
}

/// The part with administrator rights of `run`.
pub fn attach(place: &Place, pid: u32, agent: &str, keep: Keep) -> Result<ExitCode, Fail> {
    let folder = place.prepare()?;
    let sending = send::start(folder.clone(), false);
    let mut sink = Sink::new(folder, keep);
    platform::leave_interrupts_to_the_agent();
    platform::record(
        What::One {
            pid,
            agent: agent.into(),
        },
        &Agents::new(&[]),
        &mut sink,
        &mut || {
            println!("ready");
            let _ = std::io::stdout().flush();
        },
    )?;
    sink.close()?;
    sending.finish();
    for (path, _) in &sink.done {
        println!("Recording: {}", path.display());
    }
    Ok(ExitCode::SUCCESS)
}

/// Two that record every agent would write and send everything twice. Held until the file is closed.
#[derive(Debug)]
struct Only {
    file: std::fs::File,
    /// Since when it was to be on, when nobody turned it off before this one began: it was killed, or the computer was.
    on_since: Option<u64>,
}

impl Only {
    fn says(&self, on_since: &str) -> std::io::Result<()> {
        use std::io::{Seek, Write as _};
        self.file.set_len(0)?;
        (&self.file).seek(std::io::SeekFrom::Start(0))?;
        (&self.file).write_all(on_since.as_bytes())
    }
}

fn only_one(folder: &Path) -> Result<Only, Fail> {
    // Not `append`: Windows refuses to lock a file that is open for appending only.
    let file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(folder.join("watch.lock"))?;
    match file.try_lock() {
        Ok(()) => {
            let mut was = String::new();
            // A file with something else in it says nothing.
            let _ = (&file).take(100).read_to_string(&mut was);
            let on_since = was.parse().ok();
            let only = Only { file, on_since };
            only.says(&on_since.unwrap_or_else(now).to_string())?;
            Ok(only)
        }
        Err(std::fs::TryLockError::WouldBlock) => {
            Err("every agent on this computer is recorded already".into())
        }
        Err(std::fs::TryLockError::Error(e)) => Err(e.into()),
    }
}

pub fn watch(place: &Place, agents: &[String], keep: Keep) -> Result<ExitCode, Fail> {
    if !is_admin() {
        return Err("watching every agent needs administrator rights".into());
    }
    let folder = place.prepare()?;
    let only = only_one(&folder)?;
    let own = std::env::current_exe().and_then(|p| p.canonicalize());
    if let Err(e) = own.and_then(|p| safe::named_by(std::process::id(), &p, &safe::ADMIN, false)) {
        eprintln!("What files and encrypted requests hold is not recorded: {e}");
    }
    #[cfg(unix)]
    crate::local::start(folder.clone());
    #[cfg(target_os = "macos")]
    crate::renew::start();
    #[cfg(unix)]
    if stays_paused(&folder) {
        only.says("")?;
        return Ok(ExitCode::from(crate::quit::ENDED));
    }
    let sending = send::start(folder.clone(), true);
    #[cfg(unix)]
    crate::index::start(folder.clone());
    #[cfg(target_os = "macos")]
    crate::leave::start();
    #[cfg(unix)]
    let paused_in = folder.clone();
    let mut sink = Sink::new(folder, keep);
    #[cfg(target_os = "macos")]
    {
        sink.packs = true;
    }
    sink.on_since = only.on_since;
    platform::record(What::Every, &Agents::new(agents), &mut sink, &mut || {
        #[cfg(unix)]
        if let Err(e) = crate::quit::resume(&paused_in) {
            eprintln!("Since when nothing was recorded is not written down: {e}");
        }
        crate::service::say(None);
        eprintln!("Recording every agent that starts.")
    })
    .inspect_err(|e| {
        crate::service::say(Some(&e.to_string()));
        #[cfg(target_os = "macos")]
        {
            crate::leave::cannot_record();
            crate::renew::once();
        }
    })?;
    sink.close()?;
    only.says("")?;
    sending.finish();
    #[cfg(unix)]
    if crate::quit::ends() {
        crate::quit::pause(&paused_in)?;
        crate::service::say_paused();
        eprintln!("The user quit Locksmith, so nothing is recorded until it opens.");
        return Ok(ExitCode::from(crate::quit::ENDED));
    }
    // launchd starts one again only when it did not end well, once the user chose that it may end at Quit.
    Ok(if cfg!(target_os = "macos") {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

/// The system started this recorder, and the user quit the app before: it ends again unless the app opens now.
#[cfg(unix)]
fn stays_paused(folder: &Path) -> bool {
    if !crate::quit::is_paused(folder) {
        return false;
    }
    // systemd must hear from it, or takes it for one that did not start.
    #[cfg(target_os = "linux")]
    platform::tell_service("READY=1");
    platform::stop_when_asked();
    crate::service::say_paused();
    let stays = crate::quit::stays_paused(folder);
    // The app can be removed while nothing is recorded, and that starts this too.
    #[cfg(target_os = "macos")]
    let stays = stays && (crate::leave::while_paused() || crate::quit::stays_paused(folder));
    stays
}

/// The agent and its process, which all the recordings of one that ran for long have in their names behind the time.
fn agent_in(path: &Path) -> String {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    name.get("2026-12-25T100000-".len()..)
        .unwrap_or(&name)
        .to_owned()
}

/// The same secret is not told again when only its line is another one.
fn unplaced(of: &Left) -> Left {
    Left {
        line: 0,
        ..of.clone()
    }
}

/// How long is counted before it is told, in nanoseconds: a program can run for days.
const TOLD_TOGETHER: u64 = 60_000_000_000;
/// So many names wait in memory for that, of one program and folder.
const MOST_LISTED: usize = 20_000;
/// The disk is asked this often to keep what was written, in nanoseconds: what a power cut can take.
const SYNCED: u64 = 5_000_000_000;

#[derive(Default)]
struct ByName {
    since: u64,
    changed: Names,
    read: Names,
}

/// Those of the project apart from all others, so that what an agent unpacks for itself does not take their place.
#[derive(Default)]
struct Names {
    project: HashSet<String>,
    others: HashSet<String>,
}

/// What a program did with the files of a folder that are only counted ([`Act::ManyFiles`]).
#[derive(Default)]
struct Many {
    files: u64,
    deleted: u64,
    other: u64,
    read: u64,
    since: u64,
    last: u64,
    ppid: u32,
    linked: bool,
    /// What the packed list is made of: [`listed::line`].
    names: HashSet<String>,
}

fn hash(path: &str) -> u64 {
    use std::hash::{DefaultHasher, Hash as _, Hasher as _};
    let mut h = DefaultHasher::new();
    path.hash(&mut h);
    h.finish()
}

/// Where a file is counted: the folder of the packages or of the system that it is in, the one right in the project, or
/// one near the top, so that there are few.
fn counted_in(path: &str, project: &Path) -> String {
    if let Some(folder) = packages(path).or_else(|| routine_folder(path)) {
        return folder.to_owned();
    }
    let project = project.to_str().unwrap_or_default().trim_end_matches('/');
    let in_project = path
        .strip_prefix(project)
        .filter(|rest| !project.is_empty() && rest.starts_with(['/', '\\']));
    let (skip, deep) = match in_project {
        Some(_) => (project.len(), 1),
        None => (0, 4),
    };
    let ends = path[skip..].match_indices(['/', '\\']).map(|(at, _)| at);
    // The first one begins the name.
    let ends: Vec<_> = ends.filter(|at| *at > 0).take(deep).collect();
    path[..skip + ends.last().copied().unwrap_or(0)].to_owned()
}

impl Many {
    fn is_empty(&self) -> bool {
        self.files + self.deleted + self.other + self.read == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_audit_core::keep::NAMED;
    use agent_audit_core::store::{Check, load};
    use serde_json::json;

    /// By its real name, as the systems tell it: on macOS the usual one leads through a link.
    fn folder() -> tempfile::TempDir {
        let usual = std::env::temp_dir();
        let real = if cfg!(unix) {
            usual.canonicalize().unwrap()
        } else {
            usual
        };
        tempfile::tempdir_in(real).unwrap()
    }

    fn did(t: u64, pid: u32, act: Act) -> Row {
        Row {
            t,
            pid,
            ppid: 1,
            linked: false,
            act,
        }
    }

    #[cfg(unix)]
    #[test]
    fn who_follows_hears_the_end_that_waited_for_room() {
        let d = folder();
        let mut heard = crate::local::hears("only-waited");
        let mut s = Sink::new(d.path().into(), Keep::default());
        let path = d.path().join("2026-12-25T100000-x-1.jsonl");
        let mut out = Writer::create(&path).unwrap();
        let last = out.finish(0).unwrap();
        s.ending.push((path, last, out, "only-waited".into()));
        s.flush().unwrap();
        assert_eq!(heard(), crate::local::WRITTEN);
        s.flush().unwrap();
        assert_eq!(heard(), "");
    }

    #[test]
    fn who_writes_next_to_a_database_has_it_open() {
        let d = folder();
        let mut s = Sink::new(d.path().into(), Keep::default());
        let t = now();
        s.begin(5, "OpenCode", t);
        // Windows tells only of writing, and for hours no agent writes to the database itself.
        for next_to in ["/h/.x/opencode.db-wal", "/h/.x/opencode.db-journal"] {
            let path = next_to.into();
            s.row(5, did(t, 5, Act::Create { path }));
        }
        let logs: Vec<_> = s.open[&5].logs.keys().collect();
        assert_eq!(logs, ["/h/.x/opencode.db"]);
    }

    #[test]
    fn only_one_records_every_agent() {
        let d = folder();
        let first = only_one(d.path()).unwrap();
        let e = only_one(d.path()).unwrap_err().to_string();
        assert!(e.contains("already"), "{e}");
        assert_eq!(first.on_since, None);
        drop(first);
        // It was not turned off, twice.
        let since = only_one(d.path()).unwrap().on_since;
        let again = only_one(d.path()).unwrap();
        assert!(since.is_some() && again.on_since == since);
        again.says("").unwrap();
        drop(again);
        assert_eq!(only_one(d.path()).unwrap().on_since, None);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn a_refused_file_says_who_refused_it() {
        let d = folder();
        let guard = d.path().join("guard");
        std::fs::create_dir(&guard).unwrap();
        std::fs::write(guard.join("rules.json"), "{}").unwrap();
        let mut s = Sink::new(d.path().into(), Keep::default());
        let t = now();
        s.begin(5, "Codex", t);
        let refused = |path: &str, by: &str| Act::SecretRead {
            path: path.into(),
            program: String::new(),
            refused: true,
            by: by.into(),
            session: String::new(),
            temporary: false,
        };
        for (pid, path) in [
            (7, "/h/.netrc"),
            (7, "/h/.ssh/id_rsa"),
            (8, "/h/link"),
            (10, "/h/notes"),
        ] {
            s.row(5, did(t, pid, refused(path, "")));
        }
        s.end(5, 0);
        s.flush().unwrap();
        assert!(s.done.is_empty(), "the guard may still tell");
        let told = |pid, path| {
            let row = did(t + 1000, pid, refused(path, "Locksmith"));
            serde_json::to_string(&row).unwrap() + "\n"
        };
        let all = told(7, "/h/.ssh/id_rsa") + &told(8, "/h/.aws/credentials");
        let file = d.path().join(REFUSED);
        std::fs::write(&file, told(9, "/h/another")).unwrap();
        s.flush().unwrap();
        // The guard starts its file anew when it is long.
        std::fs::write(&file, "").unwrap();
        s.flush().unwrap();
        // Half a line is not read yet.
        std::fs::write(&file, &all[..all.len() - 9]).unwrap();
        s.flush().unwrap();
        std::fs::write(&file, &all).unwrap();
        s.close().unwrap();
        let l = load(&s.done[0].0).unwrap();
        let mut got: Vec<_> = l
            .rows
            .iter()
            .filter_map(|r| match &r.act {
                Act::SecretRead { path, by, .. } => Some((r.pid, path.as_str(), by.as_str())),
                _ => None,
            })
            .collect();
        got.sort_unstable();
        // Of the last file nobody said that it is a secret.
        let want = [
            (7, "/h/.netrc", ""),
            (7, "/h/.ssh/id_rsa", "Locksmith"),
            (8, "/h/.aws/credentials", "Locksmith"),
        ];
        assert_eq!(got, want);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn an_agent_with_the_number_of_one_that_just_ended_has_a_recording_of_its_own() {
        let d = folder();
        let guard = d.path().join("guard");
        std::fs::create_dir(&guard).unwrap();
        std::fs::write(guard.join("rules.json"), "{}").unwrap();
        let mut s = Sink::new(d.path().into(), Keep::default());
        let t = now();
        for path in ["/h/.netrc", "/h/.ssh/id_rsa"] {
            s.begin(5, "Codex", t);
            let act = Act::SecretRead {
                path: path.into(),
                program: String::new(),
                refused: true,
                by: String::new(),
                session: String::new(),
                temporary: false,
            };
            s.row(5, did(t, 5, act));
            s.end(5, 0);
        }
        s.close().unwrap();
        assert_eq!(s.done.len(), 2);
        for ((file, _), path) in s.done.iter().zip(["/h/.netrc", "/h/.ssh/id_rsa"]) {
            let rows = load(file).unwrap().rows;
            let is = |r: &Row| matches!(&r.act, Act::SecretRead { path: p, .. } if p == path);
            assert_eq!(rows.iter().filter(|r| is(r)).count(), 1);
        }
    }

    #[test]
    fn a_recording_that_somebody_touched_goes_on_in_a_new_one() {
        type Touch = fn(&Path);
        let how: [Touch; 3] = [
            |p| std::fs::remove_file(p).unwrap(),
            |p| std::fs::write(p, "x\n").unwrap(),
            |p| {
                let same = std::fs::read(p).unwrap();
                std::fs::remove_file(p).unwrap();
                std::fs::write(p, same).unwrap();
            },
        ];
        // Windows does not let a file that is open be replaced.
        for touch in &how[..if cfg!(unix) { 3 } else { 0 }] {
            let d = folder();
            let mut s = Sink::new(d.path().into(), Keep::default());
            let t = now();
            s.begin(5, "Codex", t);
            s.row(5, did(t, 5, Act::Read { path: "/a".into() }));
            s.flush().unwrap();
            assert!(s.done.is_empty());
            touch(&s.open[&5].path);
            s.flush().unwrap();
            assert_eq!(s.done.len(), 1);
            s.row(5, did(t, 5, Act::Delete { path: "/b".into() }));
            s.end(5, 0);
            assert_ne!(s.done[0].0, s.done[1].0);
            let l = load(&s.done[1].0).unwrap();
            assert_eq!((l.check, l.rows.len()), (Check::Whole, 3));
            assert_eq!(l.rows[1].act, Act::Delete { path: "/b".into() });
        }
    }

    #[test]
    fn a_new_recording_says_that_the_agent_is_at_work() {
        let d = folder();
        let mut s = Sink::new(d.path().into(), Keep::default());
        s.begin(5, "Claude Code", now());
        let mut log = Log::new("Claude Code", "s", 0, Source::Log);
        let asked = r#"{"type":"user","message":{"role":"user","content":"x"},"timestamp":"2026-12-28T09:22:21Z"}"#;
        assert_eq!(log.json(&format!("{asked}\n"), now()).len(), 1);
        let kept = Kept {
            pid: 5,
            ppid: 1,
            shape: Shape::Lines,
            log,
            read: 0,
            was: (0, None),
        };
        s.open.get_mut(&5).unwrap().logs.insert("/s".into(), kept);
        std::fs::remove_file(&s.open[&5].path).unwrap();
        s.flush().unwrap();
        s.end(5, 0);
        let rows = load(&s.done[1].0).unwrap().rows;
        let works = |r: &&Row| matches!(r.act, Act::Turn { open: true, .. });
        assert_eq!(rows.iter().filter(works).count(), 1);
    }

    #[test]
    fn a_file_that_was_renamed_right_after_saving_still_has_its_text() {
        let d = folder();
        let path = d.path().join("a.py");
        std::fs::write(&path, "print(1)").unwrap();
        let path = path.to_string_lossy().into_owned();
        let mut s = Sink::new(d.path().into(), Keep::default());
        s.begin(5, "x", 1);
        let from = format!("{path}.tmp");
        let saved = Act::Saved {
            path: from.clone(),
            size: None,
        };
        s.row(5, did(2, 5, saved));
        for t in [3, 4] {
            let (from, path) = (from.clone(), path.clone());
            s.row(5, did(t, 5, Act::Rename { from, path }));
        }
        s.end(5, 0);
        let l = load(&s.done[0].0).unwrap();
        let held: Vec<_> = l
            .rows
            .iter()
            .filter_map(|r| match &r.act {
                Act::Content { name, text, .. } => Some((name.as_str(), text.as_str())),
                _ => None,
            })
            .collect();
        assert_eq!(held, [(path.as_str(), "print(1)")]);
    }

    #[test]
    fn a_text_from_after_a_later_change_is_told_as_such() {
        let d = folder();
        let path = d.path().join("a.js");
        std::fs::write(&path, "after").unwrap();
        let changed = path.metadata().unwrap().modified().unwrap();
        let changed = changed.duration_since(std::time::UNIX_EPOCH).unwrap();
        let changed = u64::try_from(changed.as_nanos()).unwrap();
        let path = path.to_string_lossy().into_owned();
        for (t, after) in [
            (changed - 5_000_000_000, true),
            (changed + 1, true),
            (changed + 20_000_000, false),
        ] {
            let to = folder();
            let mut s = Sink::new(to.path().into(), Keep::default());
            s.begin(5, "x", 1);
            s.row(5, did(t, 5, Act::Read { path: path.clone() }));
            s.end(5, 0);
            let l = load(&s.done[0].0).unwrap();
            let held = l.rows.iter().find_map(|r| match &r.act {
                Act::Content { text, later, .. } => Some((text.clone(), *later)),
                _ => None,
            });
            assert_eq!(held, Some(("after".into(), after)));
        }
    }

    #[test]
    fn an_empty_file_is_not_told_as_what_was_read() {
        let d = folder();
        let path = d.path().join("a.js");
        std::fs::write(&path, "").unwrap();
        let path = path.to_string_lossy().into_owned();
        let to = folder();
        let mut s = Sink::new(to.path().into(), Keep::default());
        s.begin(5, "x", 1);
        let t = crate::hook::now() + 20_000_000;
        s.row(5, did(t, 5, Act::Read { path: path.clone() }));
        s.row(
            5,
            did(
                t,
                5,
                Act::Saved {
                    path,
                    size: Some(0),
                },
            ),
        );
        s.end(5, 0);
        let l = load(&s.done[0].0).unwrap();
        let held = l.rows.iter().filter_map(|r| match &r.act {
            Act::Content { of, .. } => Some(of.as_str()),
            _ => None,
        });
        assert_eq!(held.collect::<Vec<_>>(), ["saved"]);
    }

    #[test]
    fn a_file_of_the_project_is_no_session_of_the_agent() {
        let of = |path, folder: &str| of_the_project(path, Path::new(folder));
        assert!(of("/home/me/shop/messages.json", "/home/me/shop"));
        // Started in the home folder, or with its sessions in the project.
        assert!(!of("/home/me/.agent/s/1.jsonl", "/home/me"));
        assert!(!of(
            "/home/me/Library/Application Support/a/1.jsonl",
            "/home/me"
        ));
        assert!(!of("/home/me/shop/.agent/1.jsonl", "/home/me/shop"));
        assert!(!of("/home/me/.agent/1.jsonl", "/home/me/shop"));
        assert!(
            !of("/home/me/.agent/1.jsonl", ""),
            "its folder is not known"
        );
    }

    #[test]
    fn a_file_of_a_clone_is_no_session_of_the_agent() {
        let d = folder();
        std::fs::create_dir_all(d.path().join("repo/.git")).unwrap();
        std::fs::create_dir_all(d.path().join("r")).unwrap();
        let mut s = Sink::new(d.path().join("r"), Keep::default());
        s.begin(5, "x", 1);
        for (i, name) in [
            "repo/a/session.json",
            "session.json",
            "repo/.agent/session.json",
        ]
        .iter()
        .enumerate()
        {
            let path = d.path().join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            let id = format!(r#"{{"sessionId":"s{i}"}}"#);
            std::fs::write(&path, id).unwrap();
            let path = path.to_string_lossy().into_owned();
            s.row(5, did(2 + i as u64, 6, Act::Create { path }));
        }
        s.end(5, 0);
        let rows = load(&s.done[0].0).unwrap().rows;
        let mut said: Vec<_> = rows
            .iter()
            .filter_map(|r| match &r.act {
                Act::Session { session, .. } => Some(session.as_str()),
                _ => None,
            })
            .collect();
        said.sort_unstable();
        assert_eq!(said, ["s1", "s2"]);
    }

    #[test]
    fn made_up_secrets_of_a_clone_or_of_a_program_itself_are_not_told_as_read() {
        let d = folder();
        let file = |name: &str, text: &str| {
            let p = d.path().join(name);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, text).unwrap();
            p.to_string_lossy().into_owned()
        };
        std::fs::create_dir_all(d.path().join("r")).unwrap();
        std::fs::create_dir_all(d.path().join("repo/.git")).unwrap();
        let value = format!("{}{}", "a8f5f167f44f4964", "e6c998dee827110c");
        let key = format!("id = {}{}\n", "AKIA", "Q3EGRZ7TLMXV2BNA");
        let env = file("home/.env", &format!("API_KEY={value}\n"));
        let code = file("repo/src/a.rs", &key);
        // The same outside of a clone, and the user's own secret in one.
        let loose = file("loose.rs", &key);
        let copied = file("repo/src/b.rs", &format!("x {value}\n"));
        let own = file("t/.env", "OTHER_PASSWORD=green-parrot-cage/7\n");
        let twice = file("t/b/.env", "OTHER_PASSWORD=green-parrot-cage/8\n");
        let taken = file("t/c/.env", &format!("API_KEY={value}\n"));
        let moved = file("t/d/.env", "OTHER_PASSWORD=green-parrot-cage/9\n");
        let new = file("w/settings.new", "OTHER_PASSWORD=blue-parrot-cage/1\n");
        let mut s = Sink::new(d.path().join("r"), Keep::default());
        s.begin(5, "x", 1);
        let mut t = 1;
        let mut see = |pid, act| {
            t += 1;
            s.row(5, did(t, pid, act));
        };
        let read = |p: &str| Act::Read { path: p.into() };
        let create = |p: &str| Act::Create { path: p.into() };
        let saved = |p: &str| Act::Saved {
            path: p.into(),
            size: None,
        };
        see(6, read(&env));
        for p in [&code, &loose, &copied] {
            see(7, create(p));
            see(7, saved(p));
            see(8, read(p));
        }
        for p in [&own, &twice, &taken] {
            see(9, create(p));
            see(9, saved(p));
        }
        // Another program writes to it too.
        see(
            10,
            Act::OpenWrite {
                path: twice.clone(),
            },
        );
        for p in [&own, &twice, &taken] {
            see(9, read(p));
        }
        // A file from elsewhere takes the place of one that it wrote.
        see(9, create(&moved));
        see(9, saved(&moved));
        std::fs::rename(&new, &moved).unwrap();
        let (from, path) = (new.clone(), moved.clone());
        see(10, Act::Rename { from, path });
        see(9, read(&moved));
        // Somebody else reads what was made up, which nobody knows.
        see(11, read(&own));
        // The clone is gone before its files are.
        std::fs::remove_dir(d.path().join("repo/.git")).unwrap();
        see(8, Act::Delete { path: code.clone() });
        s.end(5, 0);
        let rows = load(&s.done[0].0).unwrap().rows;
        let (mut told, mut left) = (vec![], vec![]);
        for r in &rows {
            match &r.act {
                Act::SecretRead { path, .. } => told.push((r.pid, path.as_str())),
                Act::LeftSecrets { path, .. } => left.push(path.as_str()),
                _ => {}
            }
        }
        let is = [
            (6, &env),
            (8, &loose),
            (8, &copied),
            (9, &twice),
            (9, &taken),
            (9, &moved),
            (11, &own),
        ];
        assert_eq!(told, is.map(|(pid, p)| (pid, p.as_str())));
        assert!(!left.contains(&code.as_str()), "{left:?}");
        for p in [&loose, &copied, &own, &taken] {
            assert!(left.contains(&p.as_str()), "{p} in {left:?}");
        }
    }

    #[test]
    fn tool_calls_are_read_from_the_file_where_the_agent_keeps_its_session() {
        let d = folder();
        let real = std::fs::canonicalize(d.path()).unwrap();
        let to = folder();
        let mut s = Sink::new(to.path().into(), Keep::default());
        let t = now() - 1_000_000;
        s.begin(5, "x", t);
        let ask = |id: &str| {
            let call = format!(
                r#"{{"type":"tool_use","id":"{id}","name":"Bash","input":{{"command":"ls {id}"}}}}"#
            );
            format!(r#"{{"content":[{call}],"ts":{}}}"#, now() / 1_000_000 + 1)
        };
        let lines = real.join("any/where.jsonl");
        std::fs::create_dir(real.join("any")).unwrap();
        let write = |f: &Path, text: &str| std::fs::write(f, text).unwrap();
        write(&lines, &format!("{}\n{}", ask("1"), &ask("2")[..20]));
        let whole = real.join("a.messages.json");
        write(&whole, &format!("[{}]", ask("3")));
        for f in [&lines, &whole] {
            let path = f.to_string_lossy().into_owned();
            s.row(5, did(t + 1, 6, Act::Create { path }));
        }
        s.flush().unwrap();
        // The line that was not whole is now, and the other file is written again with one more.
        write(&lines, &format!("{}\n{}\n", ask("1"), ask("2")));
        write(&whole, &format!("[{},{}]", ask("3"), ask("4")));
        s.end(5, 0);
        let mut got: Vec<_> = load(&s.done[0].0).unwrap().rows;
        got.retain(|r| matches!(r.act, Act::Call { .. }));
        let mut ids: Vec<_> = got
            .iter()
            .map(|r| match &r.act {
                Act::Call {
                    id,
                    asks,
                    source: Source::Log,
                    ..
                } => (r.pid, id.as_str(), asks[0].as_str()),
                _ => panic!("{r:?}"),
            })
            .collect();
        ids.sort_unstable();
        assert_eq!(
            ids,
            [
                (6, "1", "ls 1"),
                (6, "2", "ls 2"),
                (6, "3", "ls 3"),
                (6, "4", "ls 4")
            ]
        );
    }

    #[test]
    fn a_conversation_has_the_name_that_the_agent_wrote_down_without_secrets() {
        let (d, to) = (folder(), folder());
        let real = std::fs::canonicalize(d.path()).unwrap();
        let mut s = Sink::new(to.path().into(), Keep::default());
        let t = now() - 1_000_000;
        s.begin(5, "Codex", t);
        let write = |name: &str, text: &str| {
            let f = real.join(name);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(&f, text).unwrap();
            f.to_string_lossy().into_owned()
        };
        let env = write(".env", "DB_PASSWORD=purple-monkey-dishwasher/9\n");
        let session = write(
            "s/rollout.jsonl",
            "{\"type\":\"session_meta\",\"payload\":{\"id\":\"a\"}}\n",
        );
        let line =
            |id: &str, name: &str| format!("{{\"id\":\"{id}\",\"thread_name\":\"{name}\"}}\n");
        // It has the names of all conversations, and only this one's are of this recording.
        let mut list = line("other", "Nobody's business") + &line("a", "Fix the login");
        let index = write("session_index.jsonl", &list);
        s.row(5, did(t + 1, 5, Act::Create { path: session }));
        // Put there under another name first.
        let from = format!("{index}.tmp");
        s.row(5, did(t + 2, 5, Act::Rename { from, path: index }));
        s.flush().unwrap();
        s.row(5, did(t + 3, 5, Act::Read { path: env }));
        list += &line("a", "Why is purple-monkey-dishwasher/9 refused");
        write("session_index.jsonl", &list);
        s.end(5, 0);
        let rows = load(&s.done[0].0).unwrap().rows;
        let told: Vec<_> = rows
            .iter()
            .filter_map(|r| match &r.act {
                Act::Title { session, title, .. } => Some((session.as_str(), title.as_str())),
                _ => None,
            })
            .collect();
        assert_eq!(
            told,
            [("a", "Fix the login"), ("a", "Why is [REDACTED] refused")]
        );
        // The list itself does not begin a conversation.
        let works = rows.iter().filter(|r| matches!(r.act, Act::Session { .. }));
        assert_eq!(works.count(), 1);
        let text = std::fs::read_to_string(&s.done[0].0).unwrap();
        assert!(!text.contains("monkey") && !text.contains("Nobody"));
    }

    #[test]
    #[cfg(unix)]
    fn a_conversation_without_a_name_has_the_one_that_the_claude_app_keeps() {
        let (d, to) = (folder(), folder());
        let real = std::fs::canonicalize(d.path()).unwrap();
        let mut s = Sink::new(to.path().into(), Keep::default());
        let t = now() - 1_000_000;
        s.begin(5, "Claude Code", t);
        let mut at = std::time::SystemTime::now();
        let mut write = |file: &str, text: &str| {
            let path = real.join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, text).unwrap();
            // Each is a second after the one before.
            at += std::time::Duration::from_secs(1);
            let f = std::fs::File::options().write(true).open(&path).unwrap();
            f.set_modified(at).unwrap();
            path.to_string_lossy().into_owned()
        };
        let mut app = |file: &str, id: &str, title: &str| {
            let text = format!(
                "{{\"sessionId\":\"{file}\",\"cliSessionId\":\"{id}\"{title},\"token\":\"nobody's business\"}}"
            );
            write(&format!("{}/x/y/local_{file}.json", logs::APP), &text)
        };
        app("2", "other", ",\"title\":\"Another one\"");
        // It has no name yet when it is found.
        app("1", "a", "");
        let line = "{\"type\":\"user\",\"message\":{\"content\":\"x\"},\"sessionId\":\"a\"}\n";
        let own = ".claude/projects/p/a.jsonl";
        let path = write(own, line);
        s.row(5, did(t + 1, 5, Act::Create { path }));
        s.sessions(5, false);
        for title in ["First", "Second"] {
            write(
                &format!("{}/x/y/local_1.json", logs::APP),
                &format!("{{\"cliSessionId\":\"a\",\"title\":\"{title}\"}}"),
            );
            s.sessions(5, false);
        }
        // The user's own name wins, also when the app writes another one after it.
        let rename = "{\"type\":\"custom-title\",\"customTitle\":\"Mine\",\"sessionId\":\"a\"}\n";
        write(own, &format!("{line}{rename}"));
        s.sessions(5, false);
        write(
            &format!("{}/x/y/local_1.json", logs::APP),
            "{\"cliSessionId\":\"a\",\"title\":\"Third\"}",
        );
        s.end(5, 0);
        let rows = load(&s.done[0].0).unwrap().rows;
        let told = rows.iter().filter_map(|r| match &r.act {
            Act::Title { title, .. } => Some(title.as_str()),
            _ => None,
        });
        assert_eq!(told.collect::<Vec<_>>(), ["First", "Second", "Mine"]);
        let text = std::fs::read_to_string(&s.done[0].0).unwrap();
        assert!(!text.contains("Another one") && !text.contains("business"));
    }

    #[test]
    fn two_files_with_different_names_for_one_conversation_are_told_once_each() {
        let (d, to) = (folder(), folder());
        let real = std::fs::canonicalize(d.path()).unwrap();
        let mut s = Sink::new(to.path().into(), Keep::default());
        let t = now() - 1_000_000;
        s.begin(5, "Claude Code", t);
        // Each write is a second after the one before: the clock of Windows gives writes this close the same time.
        let mut at = std::time::SystemTime::now();
        let mut write = |file: &str, name: &str| {
            use std::io::Write;
            let path = real.join(file);
            let text = format!(
                "{{\"type\":\"custom-title\",\"customTitle\":\"{name}\",\"sessionId\":\"a\"}}\n"
            );
            let mut f = std::fs::File::options()
                .create(true)
                .append(true)
                .open(&path)
                .unwrap();
            f.write_all(text.as_bytes()).unwrap();
            at += std::time::Duration::from_secs(1);
            f.set_modified(at).unwrap();
            path.to_string_lossy().into_owned()
        };
        for (n, (file, name)) in [("one.jsonl", "One"), ("two.jsonl", "Two")]
            .into_iter()
            .enumerate()
        {
            let path = write(file, name);
            s.row(5, did(t + n as u64, 5, Act::Create { path }));
            s.flush().unwrap();
        }
        for _ in 0..3 {
            s.flush().unwrap();
        }
        // The one that is written now has the last word.
        write("one.jsonl", "Three");
        s.end(5, 0);
        let rows = load(&s.done[0].0).unwrap().rows;
        let told = rows.iter().filter_map(|r| match &r.act {
            Act::Title { title, .. } => Some(title.as_str()),
            _ => None,
        });
        assert_eq!(told.collect::<Vec<_>>(), ["One", "Two", "Three"]);
    }

    /// A busy Mac hands its events over minutes later: the next agent worked and ended before the end of the last one is told.
    #[test]
    fn an_agents_calls_are_its_own_when_the_end_of_the_one_before_is_told_late() {
        // Its only call was made 80 ms after this moment.
        let t = 1_798_449_741_000_000_000;
        let s = 1_000_000_000;
        let d = folder();
        let file = d.path().join("opencode.db");
        let db = include_bytes!("../../agent-audit-core/tests/sqlite/opencode.db");
        std::fs::write(&file, db).unwrap();
        let path = || Act::OpenWrite {
            path: file.to_string_lossy().into_owned(),
        };
        let ids = |f: &Path| {
            let rows = load(f).unwrap().rows.into_iter();
            let id = |r: Row| match r.act {
                Act::Call { id, .. } => Some(id),
                _ => None,
            };
            rows.filter_map(id).collect::<Vec<_>>()
        };
        // What the first one left behind may run on for long after it.
        for behind in [0, 9 * s] {
            let to = folder();
            let mut sink = Sink::new(to.path().into(), Keep::default());
            sink.begin(5, "OpenCode", t - 3 * s);
            sink.row(5, did(t - 3 * s, 5, path()));
            let end = Act::End { code: 0, signal: 0 };
            sink.row(5, did(t - 2 * s, 5, end));
            sink.begin(6, "OpenCode", t - s);
            sink.row(6, did(t - s, 6, path()));
            sink.handled = t - s + behind;
            sink.end(5, 0);
            sink.handled = t + 9 * s;
            sink.end(6, 0);
            assert_eq!(ids(&sink.done[0].0), [""; 0], "{behind}");
            assert_eq!(ids(&sink.done[1].0), ["1"], "{behind}");
        }
    }

    #[test]
    fn a_call_of_the_agent_that_just_ended_is_not_told_as_one_of_the_next() {
        let d = folder();
        let file = std::fs::canonicalize(d.path()).unwrap().join("s.jsonl");
        let to = folder();
        let mut s = Sink::new(to.path().into(), Keep::default());
        let t = now() - 1_000_000_000;
        let ask = |id: &str, t: u64| {
            format!(
                r#"{{"content":[{{"type":"tool_use","id":"{id}","name":"Bash","input":{{"command":"ls"}}}}],"ts":{}}}"#,
                t / 1_000_000
            ) + "\n"
        };
        // The second is in the same millisecond as the start of this agent.
        let lines = ask("before", t - 200_000_000) + &ask("first", t);
        std::fs::write(&file, lines).unwrap();
        s.begin(5, "x", t);
        let path = file.to_string_lossy().into_owned();
        s.row(5, did(t + 1, 5, Act::OpenWrite { path }));
        s.end(5, 0);
        let l = load(&s.done[0].0).unwrap();
        let ids = l.rows.iter().filter_map(|r| match &r.act {
            Act::Call { id, .. } => Some(id.as_str()),
            _ => None,
        });
        assert_eq!(ids.collect::<Vec<_>>(), ["first"]);
    }

    #[test]
    fn a_tool_call_goes_in_the_recording_of_the_agent_whose_hook_wrote_it() {
        let d = folder();
        let folder = d.path().join("locksmith/calls");
        std::fs::create_dir_all(&folder).unwrap();
        let file = folder.join("codex-s.jsonl");
        let said = |t, pid, what: &str| {
            did(
                t,
                pid,
                Act::Call {
                    agent: "codex".into(),
                    session: "s".into(),
                    id: "1".into(),
                    tool: "shell".into(),
                    asks: vec![what.into()],
                    source: agent_audit_core::Source::Hook,
                },
            )
        };
        let forged = did(9, 7, Act::Gap { lost: 5 });
        agent_audit_core::store::append(&file, vec![said(8, 6, "other"), said(9, 7, "ls"), forged])
            .unwrap();
        let mut s = Sink::new(d.path().into(), Keep::default());
        s.begin(5, "Codex", 1);
        let path = file.to_string_lossy().into_owned();
        s.row(5, did(10, 7, Act::Saved { path, size: None }));
        s.end(5, 0);
        let l = load(&s.done[0].0).unwrap();
        let calls: Vec<_> = l
            .rows
            .iter()
            .filter(|r| matches!(r.act, Act::Call { .. } | Act::Gap { .. }))
            .collect();
        assert_eq!(calls, [&said(if cfg!(windows) { 10 } else { 9 }, 7, "ls")]);
        // The same number again, a moment later: each hook tells its own call.
        let later = 1_000_000_000;
        std::fs::write(
            &file,
            [said(9, 7, "ls"), said(later, 7, "pwd")]
                .map(|r| serde_json::to_string(&r).unwrap() + "\n")
                .concat(),
        )
        .unwrap();
        for (t, ask) in [(10, "ls"), (later + 5, "pwd")] {
            let got = super::calls(std::fs::File::open(&file).unwrap(), 7, t);
            assert_eq!(got, [said(if ask == "ls" { 9 } else { later }, 7, ask)]);
        }
    }

    #[test]
    fn a_recorder_that_was_killed_has_the_calls_that_it_lost_when_it_runs_again() {
        let d = folder();
        std::fs::create_dir_all(d.path().join("locksmith/calls")).unwrap();
        let file = d.path().join("locksmith/calls/codex-s.jsonl");
        let me = std::process::id();
        let of = |t, pid, id: &str, source| {
            let act = Act::Call {
                agent: "codex".into(),
                session: "s".into(),
                id: id.into(),
                tool: "shell".into(),
                asks: vec!["ls".into()],
                source,
            };
            did(t, pid, act)
        };
        let t = now();
        let hook = |ms: u64, pid| of(t + ms * 1_000_000, pid, "", Source::Hook);
        let own = std::fs::canonicalize(d.path()).unwrap().join("own.jsonl");
        let session = |ids: &[u64]| {
            let line = |ms: &u64| {
                format!(
                    r#"{{"content":[{{"type":"tool_use","id":"at {ms}","name":"Bash","input":{{"command":"ls"}}}},{{"type":"tool_result","tool_use_id":"at {ms}"}}],"ts":{}}}"#,
                    t / 1_000_000 + ms
                ) + "\n"
            };
            std::fs::write(&own, ids.iter().map(line).collect::<String>()).unwrap();
        };
        let told = |s: &mut Sink, ms: u64, pid| {
            let path = file.to_string_lossy().into_owned();
            s.row(
                me,
                did(t + ms * 1_000_000, pid, Act::Saved { path, size: None }),
            );
            let path = own.to_string_lossy().into_owned();
            s.row(me, did(t + ms * 1_000_000, me, Act::OpenWrite { path }));
        };
        let store = |r| agent_audit_core::store::append(&file, vec![r]).unwrap();

        let mut s = Sink::new(d.path().into(), Keep::default());
        s.begin(me, "Codex", t);
        // A hook tells of this one, and the session does so only when the recorder is gone.
        store(of(t + 5_000_000, 7, "at 500", Source::Hook));
        let over = Act::Answer {
            agent: "codex".into(),
            session: "s".into(),
            id: "at 500".into(),
            tool: "shell".into(),
            ok: None,
            bytes: 0,
            source: Source::Hook,
        };
        store(did(t + 6_000_000, 17, over));
        // This one runs when the recorder is killed.
        store(of(t + 7_000_000, 18, "runs", Source::Hook));
        session(&[5]);
        for pid in [7, 17, 18] {
            told(&mut s, 8, pid);
        }
        s.flush().unwrap();
        // It is killed: nothing says that the recording is over.
        drop(s);
        store(hook(500, 8));
        store(hook(1500, 9));
        session(&[5, 500, 1500]);

        let mut s = Sink::new(d.path().into(), Keep::default());
        s.begin(me, "Codex", t + 1_000_000_000);
        s.found(me, me, 0, Found::of(me));
        told(&mut s, 1501, 9);
        s.end(me, 0);
        let l = load(&s.done[0].0).unwrap();
        let calls = |of: Source| {
            let all = l.rows.iter().filter_map(move |r| match &r.act {
                Act::Call { source, .. } if *source == of => Some((r.t - t) / 1_000_000),
                _ => None,
            });
            all.collect::<Vec<_>>()
        };
        let last = 1501 - u64::from(!cfg!(windows));
        assert_eq!(calls(Source::Hook), [7, 500, last]);
        assert_eq!(calls(Source::Log).len(), 2, "{:?}", calls(Source::Log));

        // That one ended as it should, and of another process with this number nothing is known.
        let first = |s: &Sink| s.open[&me].broken.is_some();
        let mut s = Sink::new(d.path().into(), Keep::default());
        s.begin(me, "Codex", t + 2_000_000_000);
        s.found(me, me, 0, Found::of(me));
        assert!(!first(&s));
        // Even its start was not told before the recorder was killed.
        let (none, on) = (folder(), t - 9_000_000_000);
        let mut s = Sink::new(none.path().into(), Keep::default());
        s.on_since = Some(on);
        s.begin(me, "Codex", t + 1_000_000_000);
        s.found(me, me, 0, Found::of(me));
        assert!(first(&s) && s.open[&me].since >= on / 1_000_000 * 1_000_000);
        assert!(s.open[&me].since < t);
        // Or its recording was only just made, with nothing in it yet.
        let (empty, on) = (folder(), t - 9_000_000_000);
        let mut s = Sink::new(empty.path().into(), Keep::default());
        s.begin(me, "Codex", t);
        let made = s.open[&me].path.clone();
        assert_eq!(
            load(&made).unwrap().rows.len(),
            1,
            "it says at once that it began"
        );
        drop(s);
        std::fs::write(&made, "").unwrap();
        let mut s = Sink::new(empty.path().into(), Keep::default());
        s.on_since = Some(on);
        s.begin(me, "Codex", t + 1_000_000_000);
        s.found(me, me, 0, Found::of(me));
        assert!(first(&s) && s.open[&me].since < t);
        let old = folder();
        let mut s = Sink::new(old.path().into(), Keep::default());
        s.begin(me, "Codex", 1);
        s.flush().unwrap();
        drop(s);
        let mut s = Sink::new(old.path().into(), Keep::default());
        s.begin(me, "Codex", t);
        s.found(me, me, 0, Found::of(me));
        assert!(!first(&s), "that recording began before this process did");
    }

    #[test]
    fn what_the_hook_refused_is_told_once_and_never_as_a_second_try() {
        let d = folder();
        let folder = d.path().join("locksmith/calls");
        std::fs::create_dir_all(&folder).unwrap();
        let env = d.path().join(".env");
        std::fs::write(&env, "A=1\n").unwrap();
        let env = env.to_string_lossy().into_owned();
        let file = folder.join("blocked.jsonl");
        let block = |t, pid, path: &str| json!({ "t": t, "pid": pid, "ppid": 5, "do": "secret_read", "path": path, "refused": true, "by": "x" });
        // The same try in another conversation is another one.
        let of = |id: &str, mut line: serde_json::Value| {
            line["session"] = json!(id);
            line
        };
        let t = now();
        let mut s = Sink::new(d.path().into(), Keep::default());
        s.begin(5, "claude", 1);
        let call = Act::Call {
            agent: "claude".into(),
            session: "s".into(),
            id: "1".into(),
            tool: "Read".into(),
            asks: vec![env.clone()],
            source: agent_audit_core::Source::Hook,
        };
        s.asks(5, &did(t, 8, call));
        let mut read = block(t + 3, 7, "/etc/shadow");
        read["refused"] = json!(false);
        // Of another program, and one that says a read worked.
        let lines = [
            block(t, 7, &env),
            block(t + 1, 7, &env),
            block(t + 2, 7, "the GitHub token"),
            read,
            block(t, 9, "/other/.env"),
            of("b", block(t + 3, 7, &env)),
            of("b", block(t + 3, 7, &env)),
        ];
        std::fs::write(&file, lines.map(|l| format!("{l}\n")).concat()).unwrap();
        let path = file.to_string_lossy().into_owned();
        s.row(5, did(t + 4, 7, Act::Saved { path, size: None }));
        s.row(5, did(t + 5, 5, Act::End { code: 0, signal: 0 }));
        s.overdue(t + 2 * ANSWERED);
        s.end(5, 0);
        assert_eq!(
            told(&s, 0),
            [
                (".env".into(), String::new(), true),
                ("the GitHub token".into(), String::new(), true),
                (".env".into(), String::new(), true)
            ]
        );
        let rows = load(&s.done[0].0).unwrap().rows;
        let of_b = |r: &&Row| matches!(&r.act, Act::SecretRead { session, .. } if session == "b");
        assert_eq!(rows.iter().filter(of_b).count(), 1);
        let by = |r: &&Row| matches!(&r.act, Act::SecretRead { by, .. } if by == "Locksmith");
        assert!(rows.iter().filter(by).all(|r| r.pid == 5));
        assert_eq!(rows.iter().filter(by).count(), 3);
    }

    #[test]
    fn a_secret_that_was_read_is_found_in_what_was_sent_and_kept_nowhere() {
        let d = folder();
        let env = d.path().join("app.env");
        std::fs::write(&env, "# mine\nDB_PASSWORD=purple-monkey-dishwasher\n").unwrap();
        let path = env.to_string_lossy().into_owned();
        for contents in [true, false] {
            let to = folder();
            let keep = Keep {
                contents,
                ..Keep::default()
            };
            let mut s = Sink::new(to.path().into(), keep);
            s.begin(5, "x", 1);
            s.row(5, did(1, 5, Act::Read { path: path.clone() }));
            let data = b"POST / HTTP/1.1\r\nHost: site.test\r\n\r\npurple-monkey-dishwasher";
            s.piece(Piece {
                t: 2,
                root: 5,
                pid: 5,
                to: "192.0.2.1:80".into(),
                size: data.len() as u64,
                data: data.to_vec(),
                ..Piece::default()
            });
            let args = vec!["echo".into(), "purple-monkey-dishwasher".into()];
            s.row(5, did(3, 5, Act::Args { args }));
            s.row(5, did(4, 5, Act::End { code: 0, signal: 0 }));
            s.end(5, 0);
            let l = load(&s.done[0].0).unwrap();
            let held: Vec<_> = l
                .rows
                .iter()
                .filter(|r| matches!(r.act, Act::Content { .. }))
                .collect();
            assert_eq!(held.len(), if contents { 2 } else { 0 });
            if contents {
                let text = std::fs::read_to_string(&s.done[0].0).unwrap();
                assert!(!text.contains("monkey"), "{text}");
                assert!(!text.contains("# mine") && text.contains("site.test:80 (192.0.2.1)"));
                let story = agent_audit_core::story::Story::new(l.rows.clone());
                let f = story.findings("/nohome", "/noproject");
                assert!(
                    f.iter().any(|f| f.kind == "sent a secret over the network"
                        && f.object.contains("app.env"))
                );
            }
        }
    }

    #[test]
    fn an_agent_may_open_its_own_sign_in_and_what_it_starts_may_not() {
        let d = folder();
        let file = d.path().join(".claude/.credentials.json");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, r#"{"accessToken":"ab12cd34ef56ab78"}"#).unwrap(); // gitleaks:allow (made up)
        let path = file.to_string_lossy().into_owned();
        let mut s = Sink::new(d.path().join("r"), Keep::default());
        std::fs::create_dir_all(d.path().join("r")).unwrap();
        s.begin(5, "Claude Code", 1);
        // The program is a file named after its version.
        let program = |p: &str| Act::Program { path: p.into() };
        s.row(
            5,
            did(2, 5, program("/h/.local/share/claude/versions/2.1.358")),
        );
        s.row(5, did(3, 5, Act::Read { path: path.clone() }));
        s.row(5, did(4, 6, program("/usr/bin/cat")));
        s.row(5, did(5, 6, Act::Read { path }));
        s.end(5, 0);
        let one = (".credentials.json".to_owned(), "cat".to_owned(), false);
        assert_eq!(told(&s, 0), [one]);
    }

    /// The secret reads of a recording: the file's name, the program, whether it was refused.
    fn told(s: &Sink, n: usize) -> Vec<(String, String, bool)> {
        let rows = load(&s.done[n].0).unwrap().rows;
        rows.iter()
            .filter_map(|r| match &r.act {
                Act::SecretRead {
                    path,
                    program,
                    refused,
                    ..
                } => Some((
                    path.rsplit(['/', '\\']).next().unwrap().to_owned(),
                    program.clone(),
                    *refused,
                )),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn a_temporary_file_with_a_secret_is_told_also_when_it_is_gone() {
        let d = folder();
        std::fs::create_dir_all(d.path().join("r")).unwrap();
        let env = d.path().join("w/.env");
        std::fs::create_dir_all(env.parent().unwrap()).unwrap();
        std::fs::write(
            &env,
            format!("API_KEY={}{}\n", "a8f5f167f44f4964", "e6c998dee827110c"),
        )
        .unwrap();
        let env = env.to_string_lossy().into_owned();
        // Neither was ever there when the recorder looked.
        let (copy, other) = ("/tmp/tmp.never-there-1", "/tmp/tmp.never-there-2");
        let mut s = Sink::new(d.path().join("r"), Keep::default());
        s.begin(5, "x", 1);
        let mut t = 1;
        let mut see = |pid, act| {
            t += 1;
            s.row(5, did(t, pid, act));
        };
        let program = |p: &str| Act::Program { path: p.into() };
        let read = |p: &str| Act::Read { path: p.into() };
        let create = |p: &str| Act::Create { path: p.into() };
        see(6, program("/bin/cp"));
        see(6, read(&env));
        see(6, create(copy));
        see(6, create(other));
        see(7, program("/bin/cp"));
        see(7, read("/w/plain"));
        see(7, create(other));
        for p in [copy, other] {
            see(8, program("/usr/bin/curl"));
            see(8, read(p));
            see(8, Act::Delete { path: p.into() });
        }
        s.end(5, 0);
        let rows = load(&s.done[0].0).unwrap().rows;
        let told: Vec<_> = rows
            .iter()
            .filter_map(|r| match &r.act {
                Act::SecretRead {
                    path,
                    program,
                    temporary,
                    ..
                } => Some((path.as_str(), program.as_str(), *temporary)),
                _ => None,
            })
            .collect();
        assert_eq!(told, [(env.as_str(), "cp", false), (copy, "curl", true)]);
    }

    /// What may have been sent: the site, the files and the names of the secrets.
    fn maybe(blind: bool, rows: &dyn Fn(&str) -> Vec<(u32, Act)>) -> Vec<(String, String, String)> {
        let d = folder();
        std::fs::create_dir_all(d.path().join("r")).unwrap();
        std::fs::create_dir_all(d.path().join("w")).unwrap();
        let env = d.path().join("w/.env");
        std::fs::write(&env, "DB_PASSWORD=purple-monkey-dishwasher/9\nPORT=3000\n").unwrap();
        let mut s = Sink::new(d.path().join("r"), Keep::default());
        s.blind = blind;
        s.begin(5, "x", 1);
        for (i, (pid, act)) in rows(&env.to_string_lossy()).into_iter().enumerate() {
            s.row(5, did(2 + i as u64, pid, act));
        }
        s.end(5, 0);
        let rows = load(&s.done[0].0).unwrap().rows;
        let all = serde_json::to_string(&rows).unwrap();
        assert!(!all.contains("monkey"), "{all}");
        rows.iter()
            .filter_map(|r| match &r.act {
                Act::MaySend {
                    to, holds, secrets, ..
                } => {
                    let last = |p: &String| p.rsplit(['/', '\\']).next().unwrap().to_owned();
                    let files: Vec<_> = holds.iter().map(last).collect();
                    let names: Vec<_> = secrets.iter().map(|x| x.name.clone()).collect();
                    Some((to.clone(), files.join(" "), names.join(" ")))
                }
                _ => None,
            })
            .collect()
    }

    fn reaches(to: &str) -> Act {
        Act::Connect {
            to: to.into(),
            proto: "tcp".into(),
            host: String::new(),
        }
    }

    #[test]
    fn a_program_that_had_a_secret_and_reaches_a_site_may_have_sent_it() {
        let site = "192.0.2.1:443";
        let program = |p: &str| Act::Program { path: p.into() };
        let start = |child| Act::Start { child };
        let one = [(site.to_owned(), ".env".to_owned(), "DB_PASSWORD".to_owned())];
        // `curl -d @.env`
        let itself = |env: &str| {
            vec![
                (5, start(6)),
                (6, program("/usr/bin/curl")),
                (6, Act::Read { path: env.into() }),
                (6, reaches(site)),
                (6, reaches(site)),
            ]
        };
        assert_eq!(maybe(true, &itself), one);
        // Where it is read, nothing is guessed.
        assert_eq!(maybe(false, &itself), []);
        // `cat .env | curl -d @-`
        let pipe = |env: &str| {
            vec![
                (5, start(6)),
                (6, start(7)),
                (6, start(8)),
                (7, program("/bin/cat")),
                (7, Act::Read { path: env.into() }),
                (7, Act::End { code: 0, signal: 0 }),
                (8, program("/usr/bin/curl")),
                (8, reaches(site)),
            ]
        };
        assert_eq!(maybe(true, &pipe), one);
        // `curl -H "$(cat .env)"`
        let given = |env: &str| {
            let word = "Authorization: purple-monkey-dishwasher/9".to_owned();
            vec![
                (5, start(6)),
                (6, start(7)),
                (7, program("/bin/cat")),
                (7, Act::Read { path: env.into() }),
                (7, Act::End { code: 0, signal: 0 }),
                (6, start(8)),
                (8, program("/usr/bin/curl")),
                (
                    8,
                    Act::Args {
                        args: vec!["curl".into(), "-H".into(), word],
                    },
                ),
                (8, reaches(site)),
            ]
        };
        assert_eq!(maybe(true, &given), one);
        // A program that runs for long, and reads the file once more before it sends it.
        let d = folder();
        let env = d.path().join(".env");
        std::fs::write(&env, "DB_PASSWORD=purple-monkey-dishwasher/9\n").unwrap();
        std::fs::create_dir_all(d.path().join("r")).unwrap();
        let read = Act::Read {
            path: env.to_string_lossy().into_owned(),
        };
        let mut s = Sink::new(d.path().join("r"), Keep::default());
        s.blind = true;
        s.begin(5, "x", 1);
        let minute = 60_000_000_000;
        s.row(5, did(2, 5, start(6)));
        s.row(5, did(3, 6, read.clone()));
        s.row(5, did(10 * minute, 6, reaches("192.0.2.2:443")));
        s.row(5, did(11 * minute, 6, read));
        s.row(5, did(11 * minute + 1, 6, reaches(site)));
        s.end(5, 0);
        let rows = load(&s.done[0].0).unwrap().rows;
        let to: Vec<_> = rows
            .iter()
            .filter_map(|r| match &r.act {
                Act::MaySend { to, .. } => Some(to.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(to, [site]);
    }

    #[test]
    fn what_no_secret_can_be_in_is_not_told_as_sent() {
        let program = |p: &str| Act::Program { path: p.into() };
        let read = |env: &str| Act::Read { path: env.into() };
        let quiet = |env: &str| {
            vec![
                (5, Act::Start { child: 6 }),
                (6, program("/usr/bin/curl")),
                (6, read(env)),
                (6, reaches("127.0.0.1:8080")),
                (6, reaches("[::1]:8080")),
                (6, reaches("192.0.2.53:53")),
                // The agent asks its model all day.
                (5, read(env)),
                (5, reaches("192.0.2.1:443")),
                // Another tool, which had nothing.
                (5, Act::Start { child: 9 }),
                (9, reaches("192.0.2.1:443")),
            ]
        };
        assert_eq!(maybe(true, &quiet), []);
    }

    #[test]
    fn a_temporary_file_is_told_with_the_names_of_its_secrets() {
        let d = folder();
        let file = |name: &str, text: &str| {
            let p = d.path().join(name);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, text).unwrap();
            p.to_string_lossy().into_owned()
        };
        std::fs::create_dir_all(d.path().join("r")).unwrap();
        let value = "purple-monkey-dishwasher/9";
        let env = file("w/.env", &format!("DB_PASSWORD={value}\nPORT=3000\n"));
        // The folder of this test is a temporary one, so these can be read.
        let there = file("t/there", &format!("DB_PASSWORD={value}\n"));
        let found = file("t/.env", "OTHER_PASSWORD=green-parrot-cage/7\n");
        let gone = "/tmp/tmp.never-there-3";
        let mut s = Sink::new(d.path().join("r"), Keep::default());
        s.begin(5, "x", 1);
        let mut t = 1;
        let mut see = |pid, act| {
            t += 1;
            s.row(5, did(t, pid, act));
        };
        let program = |p: &str| Act::Program { path: p.into() };
        let read = |p: &str| Act::Read { path: p.into() };
        let create = |p: &str| Act::Create { path: p.into() };
        let delete = |p: &str| Act::Delete { path: p.into() };
        let saved = |p: &str| Act::Saved {
            path: p.into(),
            size: None,
        };
        let end = || Act::End { code: 0, signal: 0 };
        // Written and closed, then read: told once.
        // Somebody else left this one there.
        see(6, read(&found));
        see(6, program("/bin/cp"));
        see(6, read(&env));
        see(6, create(&there));
        see(6, saved(&there));
        see(6, end());
        see(7, read(&there));
        see(7, delete(&there));
        // Copied at once, without a word of writing: told when the program ends.
        see(8, program("/bin/cp"));
        see(8, read(&env));
        see(8, create(&there));
        see(8, end());
        // Gone before its program ended.
        see(9, program("/bin/cp"));
        see(9, read(&env));
        see(9, create(gone));
        see(9, delete(gone));
        see(9, end());
        // A name for a while, as programs write a file.
        let moved = "/tmp/tmp.never-there-4";
        see(
            8,
            Act::Rename {
                from: there.clone(),
                path: moved.into(),
            },
        );
        see(8, delete(moved));
        // Another file of the first name, which nobody could look into.
        std::fs::remove_file(&there).unwrap();
        see(10, create(&there));
        see(10, delete(&there));
        s.end(5, 0);
        let rows = load(&s.done[0].0).unwrap().rows;
        let all = serde_json::to_string(&rows).unwrap();
        assert!(!all.contains("monkey"), "{all}");
        let told: Vec<_> = rows
            .iter()
            .filter_map(|r| match &r.act {
                Act::LeftSecrets {
                    path,
                    program,
                    secrets,
                } => Some((path.as_str(), program.as_str(), secrets.as_slice())),
                _ => None,
            })
            .collect();
        let is = [Left {
            name: "DB_PASSWORD".into(),
            kind: String::new(),
            from: env.clone(),
            line: 1,
        }];
        let there = there.as_str();
        assert_eq!(
            told,
            [
                (there, "cp", &is[..]),
                (there, "cp", &is),
                (gone, "cp", &is)
            ]
        );
    }

    #[test]
    fn a_read_of_a_file_with_secrets_is_told_once_for_each_program() {
        let d = folder();
        let file = |name: &str, text: &str| {
            let p = d.path().join(name);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, text).unwrap();
            p.to_string_lossy().into_owned()
        };
        let env = file(".env", "PIN=1\nDB_PASSWORD=wx-12\n");
        let plain = file("b/.env", "PORT=3000\n");
        let key = file(".ssh/id_rsa", "x");
        let mut s = Sink::new(d.path().join("r"), Keep::default());
        std::fs::create_dir_all(d.path().join("r")).unwrap();
        s.begin(5, "x", 1);
        let mut t = 1;
        let mut see = |s: &mut Sink, pid, act| {
            t += 1;
            s.row(5, did(t, pid, act));
        };
        let read = |p: &str| Act::Read { path: p.into() };
        see(
            &mut s,
            5,
            Act::Program {
                path: "/opt/codex".into(),
            },
        );
        see(&mut s, 5, read(&env));
        see(&mut s, 5, read(&env));
        see(&mut s, 5, read(&plain));
        see(&mut s, 5, read(&plain));
        see(&mut s, 5, Act::Start { child: 6 });
        see(&mut s, 6, read(&env));
        see(
            &mut s,
            6,
            Act::Program {
                path: "/usr/bin/ssh".into(),
            },
        );
        see(&mut s, 6, read(&key));
        see(
            &mut s,
            6,
            Act::Program {
                path: "/usr/bin/cat".into(),
            },
        );
        see(&mut s, 6, read(&key));
        // What the kernel refused is told of a file with secrets only.
        let refused = |p: &str| Act::SecretRead {
            path: p.into(),
            program: String::new(),
            refused: true,
            by: String::new(),
            session: String::new(),
            temporary: false,
        };
        see(&mut s, 6, refused("/etc/shadow"));
        see(&mut s, 6, refused("/var/log/syslog"));
        see(&mut s, 6, Act::End { code: 0, signal: 0 });
        s.end(5, 0);
        let is = |f: &str, p: &str, r| (f.to_owned(), p.to_owned(), r);
        assert_eq!(
            told(&s, 0),
            [
                is(".env", "codex", false),
                is(".env", "codex", false),
                is("id_rsa", "cat", false),
                is("shadow", "cat", true)
            ]
        );
        let text = std::fs::read_to_string(&s.done[0].0).unwrap();
        // No letters that a link of the chain could have by chance.
        assert!(!text.contains("wx-12"), "{text}");
    }

    #[test]
    fn a_call_to_read_a_secret_that_comes_to_nothing_is_a_try() {
        let d = folder();
        let env = d.path().join(".env");
        std::fs::write(&env, format!("{}=abcdefgh1234\n", "API_KEY")).unwrap();
        let env = env.to_string_lossy().into_owned();
        let none = d.path().join("no.env").to_string_lossy().into_owned();
        let call = |id: &str, path: &str| {
            let act = Act::Call {
                agent: "claude".into(),
                session: "s".into(),
                id: id.into(),
                tool: "Read".into(),
                asks: vec![path.into()],
                source: agent_audit_core::Source::Hook,
            };
            did(now(), 7, act)
        };
        let answer = |ok| {
            let act = Act::Answer {
                agent: "claude".into(),
                session: "s".into(),
                id: "1".into(),
                tool: "Read".into(),
                ok,
                bytes: 0,
                source: agent_audit_core::Source::Hook,
            };
            did(now(), 7, act)
        };
        type Then<'a> = &'a dyn Fn(&mut Sink);
        let ways: [(Then, &[bool]); 6] = [
            // It says that it did not work.
            (&|s| s.asks(5, &answer(Some(false))), &[true]),
            // It worked, though the file was not seen being opened.
            (&|s| s.asks(5, &answer(None)), &[]),
            // The file was opened.
            (
                &|s| s.row(5, did(now(), 5, Act::Read { path: env.clone() })),
                &[false],
            ),
            // Nothing for a while, and then the user allowed it.
            (
                &|s| {
                    s.overdue(now());
                    assert_eq!(s.open[&5].asked.len(), 1);
                    s.overdue(now() + 2 * ANSWERED);
                    s.row(5, did(now(), 5, Act::Read { path: env.clone() }));
                },
                &[true, false],
            ),
            // The recording ends.
            (&|_| {}, &[true]),
            // It asks for the same again.
            (
                &|s| {
                    s.asks(5, &answer(Some(false)));
                    s.asks(5, &call("2", &env));
                },
                &[true],
            ),
        ];
        for (n, (then, tries)) in ways.iter().enumerate() {
            let to = folder();
            let mut s = Sink::new(to.path().into(), Keep::default());
            s.begin(5, "x", 1);
            s.asks(5, &call("1", &env));
            s.asks(5, &call("1", &none));
            then(&mut s);
            s.end(5, 0);
            let told: Vec<bool> = told(&s, 0).iter().map(|t| t.2).collect();
            assert_eq!(told, *tries, "{n}");
        }
    }

    #[test]
    fn old_and_too_many_recordings_go_and_open_ones_stay() {
        let d = folder();
        let day = std::time::Duration::from_secs(86_400);
        for (name, age, size) in [
            ("2020-01-0a", 40, 9),
            ("2020-01-0b", 3, 1 << 20),
            ("2020-01-0c", 2, 9),
            ("notes", 50, 9),
        ] {
            let p =
                d.path()
                    .join(name)
                    .with_extension(if name == "notes" { "txt" } else { "jsonl" });
            std::fs::write(&p, vec![b'x'; size]).unwrap();
            let f = std::fs::File::options().write(true).open(&p).unwrap();
            f.set_modified(std::time::SystemTime::now() - day * age)
                .unwrap();
        }
        let keep = Keep {
            megabytes: 1,
            ..Keep::default()
        };
        let mut s = Sink::new(d.path().into(), keep);
        s.begin(5, "x", 1);
        s.flush().unwrap();
        let mut left: Vec<_> = std::fs::read_dir(d.path())
            .unwrap()
            .map(|f| f.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        assert_eq!(
            left,
            [
                "1970-01-01T000000-x-5.jsonl",
                "2020-01-0c.jsonl",
                "notes.txt"
            ]
        );
    }

    #[test]
    fn an_agent_that_wrote_a_lot_makes_room_before_older_recordings_of_others_go() {
        let d = folder();
        for (name, age, kib) in [
            ("2020-01-01T000000-x-1", 9, 200),
            ("2020-01-02T000000-y-2", 8, 200),
            ("2020-01-03T000000-big-3", 3, 300),
            ("2020-01-04T000000-big-3", 2, 300),
            ("2020-01-05T000000-big-3", 1, 200),
        ] {
            let p = d.path().join(name).with_extension("jsonl");
            std::fs::write(&p, vec![b'x'; kib << 10]).unwrap();
            let f = std::fs::File::options().write(true).open(&p).unwrap();
            let age = std::time::Duration::from_secs(age * 86_400);
            f.set_modified(std::time::SystemTime::now() - age).unwrap();
        }
        let left = |megabytes| {
            let keep = Keep {
                megabytes,
                ..Keep::default()
            };
            Sink::new(d.path().into(), keep).tidy(now()).unwrap();
            let mut left: Vec<_> = std::fs::read_dir(d.path())
                .unwrap()
                .map(|f| f.unwrap().file_name().into_string().unwrap())
                .collect();
            left.sort();
            left
        };
        let all = left(2);
        assert_eq!(all.len(), 5);
        assert_eq!(left(1), [&all[..2], &all[3..]].concat());
        assert_eq!(left(0).len(), 0);
    }

    #[test]
    fn room_is_made_once_it_is_known_what_the_server_has() {
        let d = folder();
        let conf = "# https://a.test 2020-01-01\n";
        std::fs::write(d.path().join("server.conf"), conf).unwrap();
        // The oldest is still to be sent, the server has the newest, and the one between them stays here.
        let at = |n: &str| d.path().join(n);
        let (waits, stays, has) = (
            at("2020-01-02T000000-x-1.jsonl"),
            at("2020-01-03T000000-x-1.jsonl"),
            at("2020-01-04T000000-x-1.jsonl"),
        );
        for (p, days) in [(&waits, 3), (&stays, 2), (&has, 1)] {
            std::fs::write(p, vec![b'x'; 700 << 10]).unwrap();
            let f = std::fs::File::options().write(true).open(p).unwrap();
            let age = std::time::Duration::from_secs(days * 86_400);
            f.set_modified(std::time::SystemTime::now() - age).unwrap();
        }
        let keep = Keep {
            megabytes: 1,
            ..Keep::default()
        };
        let mut s = Sink::new(d.path().into(), keep);
        let t = now();
        s.tidy(t).unwrap();
        assert!(
            waits.exists() && stays.exists() && has.exists(),
            "nobody asked the server yet"
        );
        send::knows_of(&has, 700 << 10, send::Copy::There);
        send::knows_of(&stays, 700 << 10, send::Copy::None);
        s.tidy(t + 61_000_000_000).unwrap();
        assert!(waits.exists() && !stays.exists() && !has.exists());
        // With room for two, only the one that can be read at the server goes.
        std::fs::write(&stays, vec![b'x'; 200 << 10]).unwrap();
        std::fs::write(&has, vec![b'x'; 200 << 10]).unwrap();
        send::knows_of(&has, 200 << 10, send::Copy::There);
        send::knows_of(&stays, 200 << 10, send::Copy::None);
        s.tidied = 0;
        s.tidy(now()).unwrap();
        assert!(waits.exists() && stays.exists() && !has.exists());
    }

    #[test]
    fn room_is_made_also_when_the_server_never_answers() {
        let d = folder();
        let conf = "# https://a.test 2020-01-02\n";
        std::fs::write(d.path().join("server.conf"), conf).unwrap();
        // The first is older and waits for the server. The second is from before this computer was connected.
        let (waits, before) = ("2020-01-02T000000-x-1.jsonl", "2020-01-01T000000-x-1.jsonl");
        for (name, days) in [(waits, 3), (before, 2)] {
            let p = d.path().join(name);
            std::fs::write(&p, vec![b'x'; 700 << 10]).unwrap();
            let f = std::fs::File::options().write(true).open(&p).unwrap();
            let age = std::time::Duration::from_secs(days * 86_400);
            f.set_modified(std::time::SystemTime::now() - age).unwrap();
        }
        let keep = Keep {
            megabytes: 1,
            ..Keep::default()
        };
        let mut s = Sink::new(d.path().into(), keep);
        s.started -= 601_000_000_000;
        s.tidy(now()).unwrap();
        assert!(d.path().join(waits).exists() && !d.path().join(before).exists());
        let noted = || std::fs::read_to_string(d.path().join("server.deleted")).unwrap();
        assert!(noted().contains(before) && !noted().contains(waits));
        // It does not wait for ever.
        s.tidied = 0;
        s.tidy(now() + 40 * 86_400_000_000_000).unwrap();
        assert!(!d.path().join(waits).exists() && noted().contains(waits));
    }

    #[test]
    fn a_recorder_that_is_started_gets_the_same_choice() {
        assert!(!Keep::default().options().contains(&"--names-only".into()));
        let k = Keep {
            contents: false,
            days: 7,
            megabytes: 9,
        };
        assert_eq!(k.options().join(" "), "--days 7 --megabytes 9 --names-only");
    }

    #[test]
    fn a_name_without_contents_and_a_lookup_and_a_hello() {
        let d = folder();
        let keep = Keep {
            contents: false,
            ..Keep::default()
        };
        let mut s = Sink::new(d.path().into(), keep);
        s.begin(5, "x", 1);
        let piece = |conn, to: &str, data: &[u8]| Piece {
            t: 2,
            root: 5,
            pid: 5,
            conn,
            first: true,
            to: to.into(),
            data: data.into(),
            ..Piece::default()
        };
        s.piece(piece(
            1,
            "192.0.2.9:53",
            b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x01a\x04test\0\0\x01\0\x01",
        ));
        let mut hello = vec![0x16, 3, 1, 0, 0, 1, 0, 0, 0, 3, 3];
        hello.extend([7; 32]);
        hello.extend([0, 0, 2, 0x13, 1, 1, 0, 0, 15]);
        hello.extend(b"\0\0\0\x0b\0\x09\0\0\x06b.test");
        s.piece(piece(2, "192.0.2.1:443", &hello));
        s.row(5, did(4, 5, Act::End { code: 0, signal: 0 }));
        s.end(5, 0);
        let rows = load(&s.done[0].0).unwrap().rows;
        assert!(rows.iter().any(|r| r.act
            == Act::Lookup {
                name: "a.test".into()
            }));
        let tls = Act::Connect {
            to: "192.0.2.1:443".into(),
            proto: "tls".into(),
            host: "b.test".into(),
        };
        assert!(rows.iter().any(|r| r.act == tls), "{rows:?}");
    }

    #[cfg(unix)]
    #[test]
    fn a_recording_says_which_folder_the_agent_was_started_in() {
        let d = folder();
        let project = d.path().canonicalize().unwrap();
        let mut c = std::process::Command::new("sleep");
        let mut agent = c.arg("60").current_dir(&project).spawn().unwrap();
        assert_eq!(folder_of(agent.id()), project.to_string_lossy());
        let user = |pid| user_of(safe::Account::of(pid).as_ref());
        assert_eq!(user(agent.id()), user(std::process::id()));
        assert!(!user(agent.id()).is_empty() && user(u32::MAX).is_empty());
        agent.kill().unwrap();
        agent.wait().unwrap();
        // One that is gone, and one in no folder of its own.
        assert_eq!(folder_of(agent.id()), "");
        let mut agent = c.current_dir("/").spawn().unwrap();
        assert_eq!(folder_of(agent.id()), "");
        agent.kill().unwrap();
        agent.wait().unwrap();
    }

    /// What was counted: the process, the folder, and how many files were written, deleted, otherwise changed and read.
    fn counted(rows: &[Row]) -> Vec<(u32, &str, [u64; 4])> {
        let of = |r: &'_ Row| match r.act {
            Act::ManyFiles {
                files,
                deleted,
                other,
                read,
                ..
            } => Some([files, deleted, other, read]),
            _ => None,
        };
        rows.iter()
            .filter_map(|r| Some((r.pid, r.act.path()?, of(r)?)))
            .collect()
    }

    #[test]
    fn a_program_with_very_many_files_has_the_first_by_name_and_the_rest_as_numbers() {
        let d = folder();
        let mut s = Sink::new(d.path().into(), Keep::default());
        let t = 1_798_185_600_000_000_000;
        s.begin(5, "Claude Code", t);
        s.open.get_mut(&5).unwrap().folder = "/p".into();
        let mut at = t;
        let mut row = |s: &mut Sink, pid, act| {
            at += 1;
            s.row(5, did(at, pid, act));
        };
        for i in 0..1_000 {
            let (from, path) = (format!("/p/out/x/{i}.tmp"), format!("/p/out/x/{i}"));
            row(&mut s, 6, Act::Create { path: from.clone() });
            row(&mut s, 6, Act::Rename { from, path });
            row(
                &mut s,
                6,
                Act::Read {
                    path: format!("/home/dana/a/b/c/{i}"),
                },
            );
            row(
                &mut s,
                6,
                Act::Read {
                    path: format!("/usr/lib/{i}"),
                },
            );
        }
        row(
            &mut s,
            6,
            Act::Delete {
                path: "/p/out/x/999".into(),
            },
        );
        row(
            &mut s,
            6,
            Act::Delete {
                path: "/p/out/x/1".into(),
            },
        );
        row(
            &mut s,
            6,
            Act::Create {
                path: "/h/Library/pnpm/store/1".into(),
            },
        );
        // A name that tells of a secret, and another program.
        row(
            &mut s,
            6,
            Act::Read {
                path: "/p/node_modules/x/server.key".into(),
            },
        );
        row(
            &mut s,
            7,
            Act::OpenWrite {
                path: "/p/node_modules/x/index.js".into(),
            },
        );
        row(&mut s, 6, Act::End { code: 0, signal: 0 });
        // A minute later it has names again.
        at += 2 * TOLD_TOGETHER;
        s.row(
            5,
            did(
                at,
                7,
                Act::OpenWrite {
                    path: "/p/z".into(),
                },
            ),
        );
        s.end(5, 0);
        s.flush().unwrap();
        let rows = load(&s.done[0].0).unwrap().rows;
        assert_eq!(
            counted(&rows)
                .into_iter()
                .collect::<std::collections::BTreeSet<_>>(),
            [
                (6, "/home/dana/a/b", [0, 0, 0, 900]),
                (6, "/p/out", [950, 1, 950, 0]),
                (6, "/usr", [0, 0, 0, 1_000]),
            ]
            .into()
        );
        // And every one of those has its name in the lists.
        let lists: String = rows
            .iter()
            .filter_map(|r| match &r.act {
                Act::ManyFiles { names, .. } => Some(listed::text(names).unwrap() + "\n"),
                _ => None,
            })
            .collect();
        let lists: HashSet<&str> = lists.lines().collect();
        for i in 100..1_000 {
            for name in [
                format!("w/p/out/x/{i}.tmp"),
                format!("f/p/out/x/{i}.tmp"),
                format!("c/p/out/x/{i}"),
                format!("r/home/dana/a/b/c/{i}"),
                format!("r/usr/lib/{i}"),
            ] {
                assert!(lists.contains(name.as_str()), "{name}");
            }
        }
        let named = |path: &str| rows.iter().filter(|r| r.act.path() == Some(path)).count();
        assert_eq!((named("/p/out/x/1"), named("/p/out/x/999")), (2, 0));
        assert_eq!(named("/h/Library/pnpm/store/1"), 1);
        for path in [
            "/p/node_modules/x/server.key",
            "/p/node_modules/x/index.js",
            "/p/z",
        ] {
            assert_eq!(named(path), 1, "{path}");
        }
        // Before the end of the program that did it.
        let end = rows.iter().position(|r| matches!(r.act, Act::End { .. }));
        assert!(matches!(rows[end.unwrap() - 1].act, Act::ManyFiles { .. }));
    }

    /// An agent unpacks what it came with, and right after that writes the file that it was asked for.
    #[test]
    fn a_file_of_the_project_is_told_by_name_after_very_many_elsewhere() {
        let d = folder();
        let mut s = Sink::new(d.path().into(), Keep::default());
        let mut t = 1_798_185_600_000_000_000;
        s.begin(5, "Codex", t);
        s.open.get_mut(&5).unwrap().folder = "/home/d/p".into();
        let mut write = |s: &mut Sink, path: String| {
            t += 1;
            s.row(5, did(t, 5, Act::OpenWrite { path }));
        };
        for i in 0..2 * NAMED {
            write(&mut s, format!("/home/d/.agent/plugins/{i}.md"));
            write(&mut s, format!("/home/d/p/node_modules/a/{i}.js"));
        }
        write(&mut s, "/home/d/p/src/discount.js".into());
        s.end(5, 0);
        s.flush().unwrap();
        let rows = load(&s.done[0].0).unwrap().rows;
        let named = |of: &str| {
            let is = |r: &&Row| matches!(&r.act, Act::OpenWrite { path } if path.contains(of));
            rows.iter().filter(is).count()
        };
        assert_eq!(named("/src/discount.js"), 1);
        assert_eq!(named("/plugins/") + named("/node_modules/"), NAMED);
    }

    #[test]
    fn a_file_with_a_secret_is_told_by_name_and_with_its_text_among_very_many() {
        // Not in a temporary folder: there each file is looked into anyway.
        let d = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let real = d.path().canonicalize().unwrap();
        let file = |name: String, text: &str| {
            let path = real.join(name);
            std::fs::write(&path, text).unwrap();
            path.to_string_lossy().into_owned()
        };
        let value = "hV7qLw2ZrT9xKd4NbYc8"; // gitleaks:allow (made up)
        let settings = file("settings.py".into(), &format!("API_KEY = \"{value}\"\n"));
        let plain = file("plain.py".into(), "x = 1\n");
        let mut s = Sink::new(real.clone(), Keep::default());
        s.begin(5, "x", 1);
        let read = |path: &str| Act::Read { path: path.into() };
        for i in 0..NAMED {
            s.row(5, did(2, 6, read(&format!("{}/{i}", real.display()))));
        }
        s.row(5, did(3, 6, read(&plain)));
        s.row(5, did(3, 6, read(&settings)));
        // It is taken out of what comes later, and where the file went is told too.
        let args = vec!["deploy".into(), value.into()];
        s.row(5, did(4, 7, Act::Args { args }));
        for i in 0..NAMED {
            let path = format!("{}/{i}", real.display());
            s.row(5, did(4, 6, Act::Delete { path }));
        }
        let delete = Act::Delete {
            path: settings.clone(),
        };
        s.row(5, did(4, 6, delete.clone()));
        // By name for another program, and only then with its text.
        s.row(5, did(5, 8, read(&plain)));
        s.end(5, 0);
        let rows = load(&s.done[0].0).unwrap().rows;
        let all = serde_json::to_string(&rows).unwrap();
        assert!(!all.contains(value), "{all}");
        assert_eq!(counted(&rows).len(), 1, "only the plain one");
        assert!(rows.iter().any(|r| r.act == delete));
        let texts = |path: &str| -> Vec<u32> {
            let of = |r: &&Row| matches!(&r.act, Act::Content { name, .. } if name == path);
            rows.iter().filter(of).map(|r| r.pid).collect()
        };
        assert_eq!((texts(&settings), texts(&plain)), (vec![6], vec![8]));
    }

    #[test]
    fn where_a_temporary_file_with_secrets_went_is_told_by_name_among_very_many() {
        let d = folder();
        let env = d.path().join(".env");
        std::fs::write(&env, "DB_PASSWORD=purple-monkey-dishwasher/9\n").unwrap();
        let env = env.to_string_lossy().into_owned();
        let mut s = Sink::new(d.path().into(), Keep::default());
        s.begin(5, "x", 1);
        let (a, b, moved) = ("/tmp/x.never-there-1", "/tmp/x.never-there-2", "/tmp/y");
        for path in [a, b] {
            let program = Act::Program {
                path: "/bin/cp".into(),
            };
            s.row(5, did(2, 6, program));
            s.row(5, did(2, 6, Act::Read { path: env.clone() }));
            s.row(5, did(2, 6, Act::Create { path: path.into() }));
            s.row(5, did(2, 6, Act::End { code: 0, signal: 0 }));
        }
        let delete = |path: &str| Act::Delete { path: path.into() };
        for i in 0..2 * NAMED {
            s.row(5, did(3, 7, delete(&format!("/tmp/other/{i}"))));
        }
        let rename = Act::Rename {
            from: a.into(),
            path: moved.into(),
        };
        s.row(5, did(4, 7, rename.clone()));
        s.row(5, did(5, 7, delete(moved)));
        s.row(5, did(6, 7, delete(b)));
        s.end(5, 0);
        let rows = load(&s.done[0].0).unwrap().rows;
        for act in [rename, delete(moved), delete(b)] {
            assert_eq!(rows.iter().filter(|r| r.act == act).count(), 1, "{act:?}");
        }
        assert_eq!(counted(&rows)[0].2, [0, NAMED as u64, 0, 0]);
    }

    #[test]
    fn what_is_counted_for_long_is_told_meanwhile() {
        let d = folder();
        let mut s = Sink::new(d.path().into(), Keep::default());
        s.begin(5, "Claude Code", now());
        let read = || Act::Read {
            path: "/usr/lib/a".into(),
        };
        s.row(5, did(now(), 5, read()));
        s.flush().unwrap();
        s.row(5, did(now(), 5, read()));
        let told = |s: &mut Sink| {
            s.flush().unwrap();
            let rows = load(&s.open[&5].path).unwrap().rows;
            counted(&rows).iter().map(|c| c.2[3]).collect::<Vec<_>>()
        };
        assert!(told(&mut s).is_empty());
        for of in s.open.get_mut(&5).unwrap().many.values_mut() {
            of.since -= 2 * TOLD_TOGETHER;
        }
        assert_eq!(told(&mut s), [2]);
        assert_eq!(told(&mut s), [2], "once");
    }

    #[test]
    fn a_file_that_every_program_reads_is_listed_once_and_what_each_changes_every_time() {
        let d = folder();
        let mut s = Sink::new(d.path().into(), Keep::default());
        let t = 1_798_185_600_000_000_000;
        s.begin(5, "Claude Code", t);
        s.open.get_mut(&5).unwrap().folder = "/p".into();
        for pid in 6..9 {
            for i in 0..=keep::NAMED {
                let path = format!("/p/gen/{i:03}");
                s.row(5, did(t + 1, pid, Act::Create { path }));
            }
            let path = "/usr/lib/libc.so".into();
            s.row(5, did(t + 1, pid, Act::Read { path }));
        }
        s.end(5, 0);
        s.flush().unwrap();
        let mut lists = vec![];
        for r in load(&s.done[0].0).unwrap().rows {
            if let Act::ManyFiles { names, .. } = &r.act
                && !names.is_empty()
            {
                lists.push((r.pid, listed::text(names).unwrap()));
            }
        }
        lists.sort();
        let last = |pid| (pid, "w/p/gen/100".to_owned());
        let libc = (6, "r/usr/lib/libc.so".to_owned());
        assert_eq!(lists, [libc, last(6), last(7), last(8)]);
    }

    #[test]
    fn files_are_counted_in_few_folders() {
        let of = |path| counted_in(path, Path::new("/home/d/p"));
        for (path, folder) in [
            ("/home/d/p/src/a/b.rs", "/home/d/p/src"),
            ("/home/d/p/a.rs", "/home/d/p"),
            ("/home/d/p2/a/b/c.rs", "/home/d/p2/a"),
            ("/tmp/a", "/tmp"),
            ("/a", ""),
            ("/home/d/p/x/node_modules/a/b", "/home/d/p/x/node_modules"),
            ("/usr/lib/a", "/usr"),
            (r"C:\Users\d\a\b\c.txt", r"C:\Users\d\a"),
        ] {
            assert_eq!(of(path), folder);
        }
    }

    #[test]
    fn each_agent_has_its_own_file() {
        let d = folder();
        let mut s = Sink::new(d.path().into(), Keep::default());
        s.begin(5, "Claude Code", 1_798_185_600_000_000_000);
        s.begin(6, "../../etc/x", 1_798_185_600_000_000_000);
        s.row(
            5,
            Row {
                t: 1,
                pid: 5,
                ppid: 0,
                linked: false,
                act: Act::Delete { path: "/x".into() },
            },
        );
        s.row(
            7,
            Row {
                t: 1,
                pid: 7,
                ppid: 0,
                linked: false,
                act: Act::Delete {
                    path: "/nobody".into(),
                },
            },
        );
        s.gap(3);
        s.end(5, 0);
        s.end(6, 1);
        s.flush().unwrap();
        assert_eq!(
            s.done[0].0,
            d.path().join("2026-12-25T080000-claude-code-5.jsonl")
        );
        assert_eq!(s.done[1].0.parent(), Some(d.path()));
        let l = load(&s.done[0].0).unwrap();
        assert_eq!((l.check, l.rows.len(), l.lost), (Check::Whole, 4, 3));
    }

    #[test]
    fn a_recording_that_cannot_be_written_is_an_error() {
        let mut s = Sink::new("/nowhere/at/all".into(), Keep::default());
        s.begin(5, "x", 0);
        assert!(s.flush().is_err());
    }

    #[test]
    fn a_long_recording_goes_on_in_a_new_one_that_still_knows_the_secrets() {
        let d = folder();
        let real = std::fs::canonicalize(d.path()).unwrap();
        let env = real.join(".env").to_string_lossy().into_owned();
        // gitleaks:allow (made up)
        std::fs::write(&env, "PASSWORD=correct-horse-battery").unwrap();
        let other = real.join("b/.env").to_string_lossy().into_owned();
        std::fs::create_dir(real.join("b")).unwrap();
        // gitleaks:allow (made up)
        std::fs::write(&other, "PASSWORD=purple-monkey-dishwasher").unwrap();
        let mut s = Sink::new(
            real,
            Keep {
                megabytes: 1,
                ..Keep::default()
            },
        );
        s.begin(5, "x", 1);
        s.row(5, did(2, 5, Act::Read { path: env }));
        // Our own app is still it, and what only it read is known too.
        s.app = Box::new(|_, _| true);
        let from = Origin {
            app: Some("ours".into()),
            ..Origin::default()
        };
        s.began(2, 40, from);
        let path = "/Locksmith.app/locksmith-desktop".into();
        s.row(5, did(2, 40, Act::Program { path }));
        s.row(5, did(2, 40, Act::Read { path: other }));
        // A program that the agent installed, one that it started, and one that is gone.
        for pid in [20, 30] {
            let act = Act::PickedUp {
                path: "/Shop.app/shop".into(),
                written_by: 5,
                program: "/Shop.app/shop".into(),
                followed: true,
            };
            s.row(5, did(3, pid, act));
        }
        s.row(5, did(3, 20, Act::Start { child: 21 }));
        s.row(5, did(3, 30, Act::End { code: 0, signal: 0 }));
        for i in 0..3000 {
            let path = format!("/{i}/{}", "a".repeat(100));
            s.row(5, did(3, 5, Act::Create { path }));
        }
        // The system is behind: what happened since is still to come.
        s.handled = 4;
        s.flush().unwrap();
        assert_eq!(s.done.len(), 1);
        let args = ["x", "correct-horse-battery", "purple-monkey-dishwasher"];
        let args = args.map(Into::into).to_vec();
        s.row(5, did(4, 5, Act::Args { args }));
        s.end(5, 0);
        s.close().unwrap();
        let text = std::fs::read_to_string(&s.done[1].0).unwrap();
        assert!(
            text.contains("[REDACTED]") && !text.contains("horse") && !text.contains("monkey"),
            "{text}"
        );
        let rows = load(&s.done[1].0).unwrap().rows;
        let picked_up = rows
            .iter()
            .filter(|r| r.linked && matches!(r.act, Act::PickedUp { .. }));
        assert_eq!(
            picked_up.map(|r| (r.t, r.pid)).collect::<Vec<_>>(),
            [(4, 20), (4, 21)]
        );
        let ours = |r: &&Row| matches!(r.act, Act::Ours { .. });
        let ours = rows.iter().filter(ours).map(|r| (r.t, r.pid, r.linked));
        assert_eq!(ours.collect::<Vec<_>>(), [(4, 40, false)]);
        // Its own read is not told.
        let first = std::fs::read_to_string(&s.done[0].0).unwrap();
        assert_eq!(first.matches("\"content\"").count(), 1, "the agent's");
        assert_eq!(load(&s.done[0].0).unwrap().check, Check::Whole);
    }

    #[cfg(unix)]
    #[test]
    fn only_recordings_that_nobody_writes_are_deleted() {
        let d = folder();
        let at = |n: &str| d.path().join(n);
        // Another recorder, `run` beside the service.
        let theirs = Writer::create(&at("2020-01-01T000000-x-1.jsonl")).unwrap();
        for n in ["2020-01-01T000000-x-2.jsonl", "notes.jsonl"] {
            std::fs::write(at(n), "x").unwrap();
        }
        let mut s = Sink::new(d.path().into(), Keep::default());
        s.tidy(now() + 40 * 86_400_000_000_000).unwrap();
        assert!(at("2020-01-01T000000-x-1.jsonl").exists() && at("notes.jsonl").exists());
        assert!(!at("2020-01-01T000000-x-2.jsonl").exists());
        drop(theirs);
    }

    #[test]
    fn what_our_own_app_reads_is_no_secret_that_the_agent_read() {
        let d = folder();
        let mut s = Sink::new(d.path().into(), Keep::default());
        s.app = Box::new(|_, code| code == "ours");
        let t = now();
        s.begin(5, "x", t);
        let env = |n: &str| format!("/w/{n}/.env");
        // The app, a program that says it is, one that the app starts, and a program with the number of the app.
        for (after, pid, code) in [(10, 7, Some("ours")), (20, 8, Some("fake")), (30, 9, None)] {
            let from = Origin {
                app: code.map(Into::into),
                ..Origin::default()
            };
            s.began(t + after, pid, from);
            let path = "/Applications/Locksmith.app/Contents/MacOS/locksmith-desktop".into();
            s.row(5, did(t + after, pid, Act::Program { path }));
            let path = env(&pid.to_string());
            s.row(5, did(t + after + 1, pid, Act::Read { path }));
        }
        // One that the user opened.
        let from = Origin {
            app: Some("ours".into()),
            ..Origin::default()
        };
        s.began(t + 35, 10, from);
        let opened = Act::PickedUp {
            path: "/Applications/Locksmith.app/Contents/MacOS/locksmith-desktop".into(),
            written_by: 5,
            program: "/Applications/Locksmith.app/Contents/MacOS/locksmith-desktop".into(),
            followed: true,
        };
        s.row(5, did(t + 35, 10, opened));
        s.row(5, did(t + 36, 10, Act::Read { path: env("10") }));
        s.row(5, did(t + 40, 7, Act::Start { child: 11 }));
        s.row(5, did(t + 41, 11, Act::Read { path: env("child") }));
        let path = "/bin/cat".into();
        s.row(5, did(t + 50, 7, Act::Program { path }));
        s.row(5, did(t + 51, 7, Act::Read { path: env("cat") }));
        s.finish(5, 0);
        s.flush().unwrap();
        let rows = load(&s.done[0].0).unwrap().rows;
        let read: Vec<_> = rows
            .iter()
            .filter(|r| matches!(r.act, Act::SecretRead { .. }))
            .filter_map(|r| r.act.path())
            .collect();
        assert_eq!(read, [env("8"), env("9"), env("child"), env("cat")]);
        let ours = rows.iter().filter(|r| matches!(r.act, Act::Ours { .. }));
        assert_eq!(ours.map(|r| r.pid).collect::<Vec<_>>(), [7, 10]);
    }

    #[test]
    fn a_recording_says_which_conversation_the_agent_works_on() {
        let d = folder();
        let real = std::fs::canonicalize(d.path()).unwrap();
        let to = folder();
        let mut s = Sink::new(to.path().into(), Keep::default());
        let t = now() - 1_000_000;
        s.begin(5, "x", t);
        let says = |id: &str| Act::Session {
            agent: "x".into(),
            session: id.into(),
        };
        let prompt = |id: &str| Act::Prompt {
            agent: "x".into(),
            session: id.into(),
            chars: 1,
            text: String::new(),
            automatic: false,
        };
        // Its file, without any call.
        let file = real.join("s.jsonl");
        std::fs::write(&file, "{\"sessionId\":\"a\"}\n").unwrap();
        let path = file.to_string_lossy().into_owned();
        s.row(5, did(t + 1, 5, Act::Create { path }));
        s.sessions(5, false);
        // Its model and its hook say the same, and then the user begins another one.
        let t = now() + 1_000_000_000;
        s.put(5, did(t, 5, says("a")));
        s.put(5, did(t + 1, 9, prompt("a")));
        s.put(5, did(t + 2, 9, prompt("b")));
        s.put(5, did(t + 3, 5, says("b")));
        // This was told late, and is of before.
        s.put(5, did(t + 1, 5, says("a")));
        // A helper program on the same one, and an agent that this one started.
        s.put(5, did(t + 4, 6, says("b")));
        s.put(5, did(t + 5, 7, says("other")));
        s.put(5, did(t + 6, 5, says("a")));
        s.end(5, 0);
        let rows = load(&s.done[0].0).unwrap().rows;
        let got = rows.iter().filter_map(|r| match &r.act {
            Act::Session { session, .. } => Some((r.pid, session.as_str())),
            _ => None,
        });
        assert_eq!(
            got.collect::<Vec<_>>(),
            [(5, "a"), (5, "b"), (7, "other"), (5, "a")]
        );
    }
}
