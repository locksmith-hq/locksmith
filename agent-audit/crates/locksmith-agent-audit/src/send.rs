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

/// Where recordings are sent.
#[derive(Clone, Debug, PartialEq)]
pub struct Server {
    pub url: String,
    /// Recordings from this moment on, as their names begin.
    since: String,
    file: PathBuf,
}

impl Server {
    /// `None` when there is none, or this person may not know.
    pub fn read(folder: &Path) -> Option<Self> {
        Self::read_from(folder.join(FILE))
    }

    fn read_from(file: PathBuf) -> Option<Self> {
        let text = std::fs::read_to_string(&file).ok()?;
        let (url, since) = text.lines().next()?.strip_prefix("# ")?.split_once(' ')?;
        Some(Self {
            url: url.into(),
            since: since.into(),
            file,
        })
    }

    fn write(folder: &Path, url: &str, token: &str) -> Result<Self, Fail> {
        Self::write_to(folder.join(FILE), url, token)
    }

    fn write_to(file: PathBuf, url: &str, token: &str) -> Result<Self, Fail> {
        let since = name_now();
        let _ = std::fs::remove_file(&file);
        agent_audit_core::store::create_private(&file)?.write_all(
            // The token is wiped from memory after each use. Twice: what
            // stands before a server may use `Authorization` for itself.
            Zeroizing::new(format!(
                "# {url} {since}\nheader = \"Authorization: Bearer {token}\"\n\
                 header = \"X-Locksmith-Authorization: Bearer {token}\"\n"
            ))
            .as_bytes(),
        )?;
        Ok(Self {
            url: url.into(),
            since,
            file,
        })
    }

    /// The same with only the recordings that start from now on. The workspace's plan does not take them now, and what an
    /// agent does in that time stays on this computer, also when the plan takes them again.
    fn starting_now(&self) -> Result<Self, Fail> {
        let text = Zeroizing::new(std::fs::read_to_string(&self.file)?);
        let (_, settings) = text.split_once('\n').ok_or("its settings are gone")?;
        let since = name_now();
        let new = Zeroizing::new(format!("# {} {since}\n{settings}", self.url));
        let beside = self.file.with_extension("new");
        let _ = std::fs::remove_file(&beside);
        agent_audit_core::store::create_private(&beside)?.write_all(new.as_bytes())?;
        std::fs::rename(&beside, &self.file)?;
        Ok(Self {
            since,
            ..self.clone()
        })
    }

    /// Whether the server still takes this computer's token.
    #[cfg(target_os = "linux")]
    pub fn known(&self) -> Result<bool, Fail> {
        match self.ask("?from=9", None)? {
            (200, _) => Ok(true),
            (401, _) => Ok(false),
            (code, said) => Err(refused(code, &said).into()),
        }
    }

    /// One request about recordings: the status and the answer.
    fn ask(&self, path: &str, body: Option<&[u8]>) -> Result<(u16, String), Fail> {
        self.call(&format!("recordings{path}"), body)
    }

    fn call(&self, path: &str, body: Option<&[u8]>) -> Result<(u16, String), Fail> {
        let program = if cfg!(windows) {
            PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into()))
                .join(r"System32\curl.exe")
        } else {
            "/usr/bin/curl".into()
        };
        let mut c = Command::new(&program);
        // `-q` first: no settings of the person.
        c.args(["-q", "-sS", "--proto", "=https,http", "--max-time", "60"])
            .args(["-w", "\n%{http_code}", "-K"])
            .arg(&self.file)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(b) = body {
            // What stands before a server may refuse a body that comes without its hash.
            let hash = format!(
                "x-amz-content-sha256: {}",
                agent_audit_core::store::sha256(b)
            );
            c.args([
                "-H",
                &hash,
                "-H",
                "Content-Type: application/json",
                "--data-binary",
                "@-",
            ])
            .stdin(Stdio::piped());
            if b.starts_with(&GZIP) {
                c.args(["-H", "Content-Encoding: gzip"]);
            }
        }
        let mut child = c
            .arg(format!("{}/v1/recorder/{path}", self.url))
            .spawn()
            .map_err(|e| format!("{}: {e}", program.display()))?;
        if let (Some(b), Some(mut to)) = (body, child.stdin.take()) {
            // A server that answers early closes it; what it answered says more than this error.
            let _ = to.write_all(b);
        }
        let mut out = child.wait_with_output()?;
        // The answer to `enrol` is this computer's token.
        let answer = Zeroizing::new(std::mem::take(&mut out.stdout));
        if !out.status.success() {
            let said = String::from_utf8_lossy(&out.stderr);
            return Err(match said.trim() {
                "" => format!("curl ended early ({})", out.status).into(),
                s => s.into(),
            });
        }
        let text = String::from_utf8_lossy(&answer);
        let (answer, code) = text.rsplit_once('\n').ok_or("no answer")?;
        Ok((code.parse()?, answer.to_owned()))
    }
}

/// How the name of a recording that starts now begins.
fn name_now() -> String {
    let now = OffsetDateTime::now_utc();
    let (d, h) = (now.date(), now.time());
    format!("{d}T{:02}{:02}{:02}", h.hour(), h.minute(), h.second())
}

/// As the server names them. What begins with a letter would be sent for ever, whatever the day.
pub fn good_name(name: &str) -> bool {
    let good = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-');
    name.len() <= 150 && name.bytes().all(good) && name.starts_with(|c: char| c.is_ascii_digit())
}

fn good_url(url: &str) -> bool {
    let plain = url
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b".-_~:/[]".contains(&b));
    let here = ["http://127.0.0.1:", "http://localhost:"];
    plain && (url.starts_with("https://") || here.iter().any(|h| url.starts_with(h)))
}

/// The server's address as it is kept.
pub fn server_url(url: &str) -> Result<String, Fail> {
    let url = url.trim_end_matches('/');
    if !good_url(url) {
        return Err("the address of the server starts with https://".into());
    }
    Ok(url.into())
}

pub fn good_token(token: &str, begins: &str) -> bool {
    let good = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
    token.starts_with(begins) && token.bytes().all(good)
}

#[cfg(target_os = "linux")]
pub fn keep_key(folder: &Path, url: &str, key: &str) -> Result<(), Fail> {
    Server::write_to(folder.join(KEY_FILE), url, key).map(drop)
}

#[cfg(target_os = "linux")]
pub fn has_key(folder: &Path, url: &str) -> bool {
    Server::read_from(folder.join(KEY_FILE)).is_some_and(|s| s.url == url)
}

#[cfg(target_os = "linux")]
pub fn forget_key(folder: &Path) {
    let _ = std::fs::remove_file(folder.join(KEY_FILE));
}

/// This machine joins with the kept key, and keeps the token it gets. The network of a machine that just started may not be
/// there yet, so that is tried again.
#[cfg(target_os = "linux")]
pub fn enrol(folder: &Path, url: &str, name: &str, short_lived: bool) -> Result<(), Fail> {
    let key = Server::read_from(folder.join(KEY_FILE)).ok_or("there is no enrollment key")?;
    let body = serde_json::json!({ "name": name, "short_lived": short_lived }).to_string();
    let mut tries = 0;
    let (code, answer) = loop {
        match key.call("enrol", Some(body.as_bytes())) {
            Ok(a) => break a,
            Err(e) if tries == 3 => return Err(format!("not joined: {e}").into()),
            Err(_) => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(300 * tries));
            }
        }
    };
    let answer = Zeroizing::new(answer);
    if code != 201 {
        let why = match code {
            401 => "the server does not take this enrollment key (any more)".into(),
            404 => "this server does not take enrollment keys yet".into(),
            _ => refused(code, &answer),
        };
        return Err(format!("not joined: {why}").into());
    }
    #[derive(serde::Deserialize)]
    struct New<'a> {
        token: &'a str,
    }
    let new: New<'_> = serde_json::from_str(&answer).map_err(|_| "not joined: no token came")?;
    if !good_token(new.token, TOKEN) {
        return Err("not joined: what came is no token".into());
    }
    Server::write(folder, url, new.token).map(drop)
}

/// The server's word for a plan without recordings (`Kind::PlanFeature` of the API). Another 403, such as one of a proxy,
/// says nothing about the plan, and then everything is sent later.
fn no_plan(code: u16, answer: &str) -> bool {
    code == 403 && answer.contains("plan-feature")
}

/// Whether this answer is about the one request and not about all of them, and not Locksmith's own: what stands between
/// this computer and the server, such as a company's proxy that looks into what is sent, did not let it through.
fn on_the_way(code: u16, answer: &str) -> bool {
    code == 403 && !answer.contains("urn:locksmith:problem:") && !no_plan(code, answer)
}

/// Why the server did not take it.
fn refused(code: u16, answer: &str) -> String {
    match code {
        401 => "the server does not know this computer (any more): connect it again".into(),
        403 if no_plan(code, answer) => "the workspace's plan does not include recordings".into(),
        403 if on_the_way(code, answer) => {
            "it did not get through (403), and the answer is not Locksmith's: a proxy or \
             security program between this computer and the server may stop it"
                .into()
        }
        _ => format!("the server answered {code}"),
    }
}

/// What `status` says of recordings with a part that does not get through.
fn held(many: usize) -> String {
    let are = if many == 1 {
        "recording is"
    } else {
        "recordings are"
    };
    format!(
        "{many} {are} not complete on the server: {}",
        refused(403, "")
    )
}

/// `from` is a file with the token in its first line, for a program that connects this computer. Without it a person is
/// asked. Never an argument: every program of the computer can read those.
pub fn connect(place: &Place, url: &str, from: Option<&Path>) -> Result<(), Fail> {
    if !is_admin() {
        return Err("this needs administrator rights".into());
    }
    let url = &*server_url(url)?;
    let mut token = Zeroizing::new(String::with_capacity(512));
    if let Some(f) = from {
        // A buffer of one byte, so no copy of the token stays in memory.
        BufReader::with_capacity(1, std::fs::File::open(f)?)
            .take(500)
            .read_line(&mut token)?;
    } else {
        eprintln!("Paste the token of this computer, then press Enter:");
        std::io::stdin().lock().take(500).read_line(&mut token)?;
    }
    let token = token.trim();
    if !good_token(token, TOKEN) {
        return Err(format!("a computer's token starts with {TOKEN}").into());
    }
    let folder = place.prepare()?;
    let before = std::fs::read(folder.join(FILE)).ok().map(Zeroizing::new);
    let server = Server::write(&folder, url, token)?;
    let answer = server.ask("?from=9", None);
    let bad = match answer {
        Ok((200, _)) => None,
        Ok((code, said)) => Some(refused(code, &said)),
        Err(e) => Some(e.to_string()),
    };
    if let Some(why) = bad {
        // As it was.
        match before {
            Some(b) => std::fs::write(folder.join(FILE), b)?,
            None => std::fs::remove_file(folder.join(FILE))?,
        }
        return Err(format!("not connected: {why}").into());
    }
    service::network(true)?;
    println!(
        "Of the recordings that start from now on, the parts in which an agent read a secret, or sent one or may have, are also kept at {url}."
    );
    Ok(())
}

pub fn disconnect(place: &Place) -> Result<(), Fail> {
    if !is_admin() {
        return Err("this needs administrator rights".into());
    }
    std::fs::remove_file(place.recordings().join(FILE)).map_err(|_| "it is not connected")?;
    service::network(false)?;
    println!("Recordings stay on this computer from now on. What was sent is still on the server.");
    Ok(())
}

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

/// How far one recording got.
#[derive(Default)]
struct Far {
    /// How many the server has, or knows to have stayed here.
    lines: u64,
    /// The hash of the last of them, when the server says it.
    head: String,
    /// How many were sent.
    rows: u64,
    /// Where the next line starts in the file, once it was looked for.
    at: Option<u64>,
    ended: bool,
    /// The server takes no more of it.
    over: bool,
    changed: Option<SystemTime>,
    /// When a part of it was last sent.
    served: Option<Instant>,
    /// When the server last had all of it.
    whole: Option<Instant>,
    /// Since when its next part does not get through, and how long until it is tried again.
    held: Option<(Instant, Duration)>,
    /// A secret left in it, or the server has a part of it already: it is sent to its end. The others stay here.
    goes: bool,
    /// How far one that stays was looked through for that, in whole lines, and how long the file was then.
    looked: u64,
    seen: Option<u64>,
    /// What of it goes to a server that takes parts.
    picker: Option<Picker>,
}

/// How a recording that stays here was found.
enum Looked {
    Whole,
    /// Shorter than it was.
    Cut,
    /// A line does not follow the one before.
    Broken,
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

/// What became of one part.
enum Took {
    Yes,
    /// The server has another number of lines.
    Another,
    /// It did not get to the server: see [`on_the_way`].
    Held,
}

type Ask<'a> = &'a mut dyn FnMut(&str, Option<&[u8]>) -> Result<(u16, String), Fail>;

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

    /// Sends what did not arrive yet, and says how many rows that were.
    fn round(&mut self, since: &str, ask: Ask) -> Result<u64, Fail> {
        // The plan can have changed since the last round, and then no line may leave this computer. So the server is asked
        // before the first one of each round, without any.
        let mut takes = !self.asked;
        if !self.asked {
            let (mut code, mut text) = ask(&format!("?from={since}&parts=true"), None)?;
            let parts = code == 200;
            if matches!(code, 400 | 422) {
                // A server from before it took parts does not know the word.
                (code, text) = ask(&format!("?from={since}"), None)?;
            }
            if code != 200 {
                return Err(refused(code, &text).into());
            }
            let known: serde_json::Value = serde_json::from_str(&text)?;
            // What is no longer there is sent anew, as all is that another kind of server gets.
            let other = std::mem::replace(&mut self.parts, parts) != parts;
            for (name, f) in &mut self.far {
                let all = known.as_array().into_iter().flatten();
                let has = all
                    .filter(|k| k["name"] == **name)
                    .find_map(|k| k["lines"].as_u64());
                if other || has.unwrap_or(0) != f.lines {
                    (f.lines, f.at, f.goes) = (0, None, false);
                    (f.looked, f.seen, f.picker) = (0, None, None);
                }
            }
            for k in known.as_array().into_iter().flatten() {
                let f = self
                    .far
                    .entry(k["name"].as_str().unwrap_or_default().into())
                    .or_default();
                f.lines = k["lines"].as_u64().unwrap_or(0);
                k["head"].as_str().unwrap_or("").clone_into(&mut f.head);
                f.goes |= f.lines > 0;
                f.ended = k["ended"].as_bool().unwrap_or(false) || !f.goes && f.ended;
                f.at = None;
                // Its file can be gone since a time when no recorder ran.
                let arrived = k["updated_at"].as_str().and_then(|t| {
                    OffsetDateTime::parse(t, &time::format_description::well_known::Rfc3339).ok()
                });
                f.changed = f.changed.or(arrived.map(SystemTime::from));
            }
            for name in std::mem::take(&mut self.stopped) {
                if !self.far.get(&name).is_some_and(|f| f.ended) {
                    self.cut.insert(name);
                }
            }
            self.asked = true;
            // It may be a newer one by now.
            self.packs = self.packs.filter(|p| *p);
        }
        let parts = self.parts;
        let ask: Ask = &mut |path: &str, body: Option<&[u8]>| {
            if body.is_some() && !takes {
                // While a server is replaced, the old one can still answer after the new one has started. So one that took
                // no parts is asked each time whether it does now, or whole recordings would go to it for a day.
                // That one was interrupted is no line of it, and there may be no next round to tell it in.
                let line = !path.ends_with("/cut");
                if !parts && line {
                    match ask("?from=9&parts=true", None)? {
                        // As when it has another number of lines: how far each one got is asked anew, and then only parts go.
                        (200, _) => {
                            takes = true;
                            return Ok((409, String::new()));
                        }
                        // A server from before it took parts does not know the word.
                        (400 | 422, _) => {}
                        (code, said) => return Err(refused(code, &said).into()),
                    }
                }
                let (code, said) = ask("?from=9", None)?;
                if code != 200 {
                    return Err(refused(code, &said).into());
                }
                takes = parts || line;
            }
            ask(path, body)
        };
        let mut sent = 0;
        let unfinished = self.parts && self.scan(&self.files(since)?);
        // Before anything of the file that is there now is sent.
        for name in self.touched(since) {
            let far = self.far.entry(name.clone()).or_default();
            if far.waits() {
                continue;
            }
            if !far.over {
                match far.send(&name, GONE, &mut self.packs, ask)? {
                    Took::Yes => far.over = true,
                    Took::Another => return self.ask_again(&name, since, sent, ask),
                    Took::Held => continue,
                }
            }
            let path = self.folder.join(name);
            names(&REPLACED).retain(|p| *p != path);
        }
        let files = self.files(since)?;
        for (name, (_, changed)) in &files {
            self.far.entry(name.clone()).or_default().changed = *changed;
        }
        // One part of each in turn: an agent that does very much does not hold back what the others did. First the ones
        // that were cut off, then the ones that wait longest, and of those the newest.
        let mut left: Vec<_> = files.iter().collect();
        left.sort_by_key(|(n, f)| {
            let served = self.far.get(*n).and_then(|f| f.served);
            (!self.cut.contains(*n), served, std::cmp::Reverse(f.1))
        });
        // Once one of them goes, the others go with it: the question before the first line is then for all.
        let gather = self.gather.filter(|_| {
            !files.iter().any(|(n, (size, _))| {
                let f = &self.far[n];
                let due = !f.over && !f.waits() && !f.done(*size);
                // Of one that was not looked through yet nobody knows.
                let due = due && (!self.parts || f.wants());
                f.goes && due && !self.gathers(n, f, self.gather)
            })
        });
        let (began, mut did) = (Instant::now(), false);
        self.more = unfinished;
        'time: while !left.is_empty() {
            let mut more = vec![];
            for (name, file) in left {
                if did && self.most.is_some_and(|m| began.elapsed() >= m) {
                    self.more = true;
                    break 'time;
                }
                let far = self.far.entry(name.clone()).or_default();
                if far.over || far.done(file.0) || far.waits() || self.parts && !far.wants() {
                    continue;
                }
                // One that went in this round already can have grown since: that waits for the next.
                let far = &self.far[name];
                let went = far.whole.is_some_and(|at| at >= began);
                if self.gathers(name, far, if went { self.gather } else { gather }) {
                    continue;
                }
                let far = self.far.entry(name.clone()).or_default();
                if !far.goes {
                    did = true;
                    match far.look(&self.folder.join(name), self.matters) {
                        Ok(Looked::Whole) => {}
                        // As one that was sent and is shorter now: the server marks it.
                        Ok(Looked::Cut | Looked::Broken) => {
                            match far.send(name, GONE, &mut self.packs, ask)? {
                                Took::Yes => far.over = true,
                                Took::Another => return self.ask_again(name, since, sent, ask),
                                Took::Held => {}
                            }
                            continue;
                        }
                        Err(e) => {
                            // The others are still looked at.
                            if self.odd.insert(name.clone()) {
                                eprintln!("{name}: not looked at: {e}");
                            }
                            continue;
                        }
                    }
                    if !far.goes {
                        continue;
                    }
                }
                let most = if self.packs == Some(false) || far.held.is_some() {
                    // Of one that a proxy stopped, what comes before the reason may still get through.
                    PART_PLAIN
                } else {
                    PART
                };
                let path = self.folder.join(name);
                let part = match &mut far.picker {
                    Some(p) => safe::open(&path).and_then(|mut f| p.part(&mut f, most as usize)),
                    None => next(&path, far, most),
                };
                let part = match part {
                    Ok(p) => p,
                    Err(e) if self.parts && e.kind() == std::io::ErrorKind::InvalidData => {
                        // Since it was looked through, somebody changed it. The next round tells the server.
                        replaced(&path);
                        far.over = far.lines == 0;
                        continue;
                    }
                    Err(e) => {
                        // The others are still sent.
                        if self.odd.insert(name.clone()) {
                            eprintln!("{name}: not sent: {e}");
                        }
                        // Nor may it make them go each time.
                        far.whole = Some(Instant::now());
                        continue;
                    }
                };
                if part.is_empty() {
                    // All but the beginning of a line, which may never get its end.
                    far.whole = Some(Instant::now());
                    continue;
                }
                let (rows, start) = (far.rows, far.at.unwrap_or(0));
                match far.send(name, &part, &mut self.packs, ask)? {
                    Took::Yes => {}
                    Took::Another => return self.ask_again(name, since, sent, ask),
                    Took::Held => continue,
                }
                (far.served, did) = (Some(Instant::now()), true);
                // The agent can have written more in the meantime, and the end of a line can be missing.
                let read_to_end = start.saturating_add(most) >= file.0;
                let all = read_to_end && far.at == Some(start + part.len() as u64);
                let all = if self.parts { !far.wants() } else { all };
                far.whole = all.then_some(Instant::now());
                // One that is refused as too long, or as changed, is taken no further.
                #[cfg(unix)]
                if far.rows > rows {
                    crate::local::tell_of(&self.folder, name, crate::local::SENT);
                }
                sent += far.rows - rows;
                more.push((name, file));
            }
            left = more;
            self.tell_cut(ask)?;
        }
        self.arrived(&files);
        self.deleted(&files);
        let mut clash = None;
        for (name, far) in &mut self.far {
            if far.lost(files.contains_key(name)) && !far.waits() {
                match far.send(name, GONE, &mut self.packs, ask)? {
                    Took::Yes => far.over = true,
                    Took::Another => {
                        clash = Some(name.clone());
                        break;
                    }
                    Took::Held => {}
                }
            }
        }
        if let Some(name) = clash {
            return self.ask_again(&name, since, sent, ask);
        }
        self.tell_cut(ask)?;
        if !self.more {
            self.cut.clear();
        }
        self.clash = false;
        Ok(sent)
    }

    /// Notes which files need not be kept for the server, or not any longer.
    fn arrived(&self, files: &BTreeMap<String, (u64, Option<SystemTime>)>) {
        let done = files.iter().filter_map(|(name, (size, _))| {
            let far = self.far.get(name)?;
            // Of one that stayed here and was changed, the server has only the name, and of others no more than parts.
            let copy = if far.lines > 0 && !self.parts {
                Copy::There
            } else {
                Copy::None
            };
            (far.over || far.done(*size)).then(|| (name.clone(), (*size, copy)))
        });
        names(&ARRIVED).insert(self.folder.clone(), done.collect());
    }

    /// The server has another number of lines: what was on its way when the last one was stopped may have arrived after
    /// all. Nothing is given up before the server took it.
    fn ask_again(&mut self, name: &str, since: &str, sent: u64, ask: Ask) -> Result<u64, Fail> {
        self.asked = false;
        if std::mem::replace(&mut self.clash, true) {
            return Err(format!("{name}: another one sends it too: asking again").into());
        }
        Ok(sent + self.round(since, ask)?)
    }

    /// Tells the server which recordings were cut off: of the ones it gets once it has a part, of the others only this.
    fn tell_cut(&mut self, ask: Ask) -> Result<(), Fail> {
        let stays = |f: &Far| !f.goes && f.seen.is_some();
        let known = |n: &&String| self.far.get(*n).is_some_and(|f| f.lines > 0 || stays(f));
        for name in self.cut.iter().filter(known).cloned().collect::<Vec<_>>() {
            // One that was changed is marked as that already.
            if !self.far[&name].over {
                let (code, said) = ask(&format!("/{name}/cut"), Some(b"{}"))?;
                if code != 200 {
                    return Err(refused(code, &said).into());
                }
            }
            self.cut.remove(&name);
        }
        Ok(())
    }
}

impl Far {
    /// Whether its file went away before its end. See [`Sender::deleted`] for those the recorder deletes itself.
    fn lost(&self, there: bool) -> bool {
        let fresh = |t: SystemTime| t.elapsed().is_ok_and(|e| e < DAY);
        !there && !self.ended && !self.over && self.changed.is_some_and(fresh)
    }

    /// Whether there is nothing to do for it as long as its file is this long.
    fn done(&self, size: u64) -> bool {
        if self.picker.is_some() {
            return self.seen == Some(size) && !self.wants();
        }
        (if self.goes { self.at } else { self.seen }) == Some(size)
    }

    /// Whether something of it is to go to a server that takes parts.
    fn wants(&self) -> bool {
        self.picker.as_ref().is_some_and(Picker::wants)
    }

    /// Looks through what is new, for what a server that takes parts is to get.
    fn scan(&mut self, path: &Path) -> std::io::Result<Looked> {
        let picker = self
            .picker
            .get_or_insert_with(|| Picker::new(self.lines, &self.head));
        let mut f = BufReader::with_capacity(PART as usize, safe::open(path)?);
        let size = f.get_ref().metadata()?.len();
        if self.looked > size {
            return Ok(Looked::Cut);
        }
        f.seek(SeekFrom::Start(self.looked))?;
        let mut line = Vec::new();
        loop {
            line.clear();
            f.read_until(b'\n', &mut line)?;
            // The end of a line that is still being written waits.
            let Some(text) = line.strip_suffix(b"\n") else {
                break;
            };
            let fits = std::str::from_utf8(text).is_ok_and(|t| picker.feed(t, self.looked).is_ok());
            if !fits {
                return Ok(Looked::Broken);
            }
            self.looked += line.len() as u64;
        }
        if picker.lines() < self.lines {
            return Ok(Looked::Cut);
        }
        self.seen = Some(size);
        self.goes = self.lines > 0 || picker.wants();
        // The server says when it has the last line of one that goes.
        self.ended |= !self.goes && picker.ended();
        Ok(Looked::Whole)
    }

    /// Looks through what is new in one that stayed here so far, up to a line with which it goes.
    fn look(&mut self, path: &Path, matters: fn(&str) -> bool) -> std::io::Result<Looked> {
        let mut f = BufReader::with_capacity(PART as usize, safe::open(path)?);
        let size = f.get_ref().metadata()?.len();
        if self.looked > size {
            // The recorder only adds, so somebody else did this.
            return Ok(Looked::Cut);
        }
        f.seek(SeekFrom::Start(self.looked))?;
        let mut line = Vec::new();
        loop {
            line.clear();
            f.read_until(b'\n', &mut line)?;
            // The end of a line that is still being written waits.
            if line.last() != Some(&b'\n') {
                self.seen = Some(size);
                return Ok(Looked::Whole);
            }
            self.looked += line.len() as u64;
            let text = String::from_utf8_lossy(&line);
            if matters(&text) {
                self.goes = true;
                return Ok(Looked::Whole);
            }
            // As the server says of the others: one that is over may go away.
            self.ended = line.len() < 1000 && text.contains("\"do\":\"summary\"");
        }
    }

    /// Whether it waits before its next part is tried again.
    fn waits(&self) -> bool {
        self.held.is_some_and(|(at, wait)| at.elapsed() < wait)
    }

    /// Sends as many of these lines as fit.
    fn send(
        &mut self,
        name: &str,
        part: &str,
        packs: &mut Option<bool>,
        ask: Ask,
    ) -> Result<Took, Fail> {
        let pack = part != GONE && *packs != Some(false);
        let (part, body) = request(self.lines, part, pack)?;
        let (code, text) = ask(&format!("/{name}"), Some(&body))?;
        if pack && matches!(code, 200 | 409 | 422) {
            *packs = Some(true);
        }
        match code {
            // A server from before it could unpack takes this for broken JSON, which says nothing about the recording. It
            // can also be put back to that later.
            _ if pack && (matches!(code, 400 | 415) || code == 413 && packs.is_none()) => {
                *packs = Some(false);
                return self.send(name, part, packs, ask);
            }
            200 => {
                let v: serde_json::Value = serde_json::from_str(&text)?;
                self.lines += counted(part);
                self.rows += part.lines().filter(|l| !l.starts_with(STAYS)).count() as u64;
                if let Some(p) = &mut self.picker {
                    p.took(part);
                }
                self.at = self.at.map(|a| a + part.len() as u64);
                self.ended = v["ended"].as_bool().unwrap_or(false);
            }
            409 => return Ok(Took::Another),
            // What is there now is no recording: the server marks it when it gets a line that follows nothing. Without
            // this, one broken file would keep all the others back.
            400 if part != GONE => return self.send(name, GONE, packs, ask),
            413 | 422 => {
                self.over = true;
                names(&REFUSED).push(name.to_owned());
                eprintln!(
                    "{name}: {}",
                    if code == 413 {
                        "it is too long for the server, which has its beginning"
                    } else {
                        "it was changed on this computer. The server has it as it was"
                    }
                );
            }
            _ if on_the_way(code, &text) => {
                // Only this part is known to be stopped. The other recordings go on, and this one is tried again later.
                let wait = self.held.map_or(EVERY, |(_, w)| (w * 2).min(MOST_WAIT));
                self.held = Some((Instant::now(), wait));
                return Ok(Took::Held);
            }
            _ => return Err(refused(code, &text).into()),
        }
        self.held = None;
        Ok(Took::Yes)
    }
}

/// What packed bytes begin with. JSON never does.
const GZIP: [u8; 2] = [0x1f, 0x8b];

fn gzip(plain: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut z = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    z.write_all(plain)?;
    z.finish()
}

/// As many of these lines as one request can hold, at least one, and that request.
fn request(after: u64, mut part: &str, pack: bool) -> std::io::Result<(&str, Vec<u8>)> {
    loop {
        // What is told again counts for nothing, so it goes with the line after it.
        let mut first = 0;
        for l in part.split_inclusive('\n') {
            first += l.len();
            if stands_for(l.trim_end_matches('\n')) > 0 {
                break;
            }
        }
        let plain = serde_json::json!({ "after": after, "lines": part }).to_string();
        let (mut size, mut most) = (plain.len(), if pack { UNPACKED } else { REQUEST });
        if size <= most || first == part.len() {
            let body = if pack {
                gzip(plain.as_bytes())?
            } else {
                plain.into_bytes()
            };
            (size, most) = (body.len(), REQUEST);
            if size <= most || first == part.len() {
                return Ok((part, body));
            }
        }
        // A bit less than its share: some lines take more room than others.
        let keep = part.floor_char_boundary(part.len() * most / size * 9 / 10);
        part = &part[..part[..keep].rfind('\n').map_or(first, |i| first.max(i + 1))];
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

/// Whether there is a copy of a recording on the server, in the order in which they make room for others.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Copy {
    /// All of it, or all that the server takes.
    There,
    /// None, and none is to come: no secret left in it, or this computer is not connected or was not then.
    None,
    /// The server is still to get lines of it.
    Waits,
}

/// How long each recording was when nothing of it was left to send, and what the server has of it. By folder, once a round
/// was finished.
type Arrived = BTreeMap<String, (u64, Copy)>;
static ARRIVED: Mutex<BTreeMap<PathBuf, Arrived>> = Mutex::new(BTreeMap::new());
/// What this recorder deleted itself, also when that could not be written down.
static OURS: Mutex<BTreeSet<PathBuf>> = Mutex::new(BTreeSet::new());

/// Whether it is known what the server has of the recordings in this folder.
pub fn knows(folder: &Path) -> bool {
    names(&ARRIVED).contains_key(folder)
}

/// What the server has of this recording, which is `size` long.
pub fn copy(server: Option<&Server>, file: &Path, size: u64) -> Copy {
    let name = file.file_name().unwrap_or_default().to_string_lossy();
    let folder = file.parent().unwrap_or(Path::new(""));
    if server.is_none_or(|s| *name < *s.since) {
        return Copy::None;
    }
    let all = names(&ARRIVED);
    let known = all.get(folder).and_then(|a| a.get(&*name));
    known.map_or(
        Copy::Waits,
        |(of, copy)| {
            if *of == size { *copy } else { Copy::Waits }
        },
    )
}

/// As if a round had ended with this.
#[cfg(test)]
pub fn knows_of(file: &Path, size: u64, copy: Copy) {
    let name = file.file_name().unwrap().to_string_lossy().into_owned();
    let mut all = names(&ARRIVED);
    let folder = all.entry(file.parent().unwrap().into()).or_default();
    folder.insert(name, (size, copy));
}

/// The recorder deletes this recording, to make room or because it is old. That is no change that the server is told of,
/// also not by the recorder that starts next. Only added to, a line at a time: more than one program may do so at once.
pub fn deleting(file: &Path) -> std::io::Result<()> {
    names(&OURS).insert(file.to_owned());
    let folder = file.parent().unwrap_or(Path::new(""));
    let name = file.file_name().unwrap_or_default().to_string_lossy();
    let now = crate::hook::now() / 1_000_000_000;
    let list = folder.join(DELETED);
    if std::fs::metadata(&list).is_ok_and(|m| m.len() > MOST_DELETED) {
        // After a day nobody asks for them: see `Far::lost`.
        let recent = |l: &&str| {
            let at = l.split_once(' ').and_then(|(at, _)| at.parse::<u64>().ok());
            at.is_some_and(|at| now.saturating_sub(at) < 2 * DAY.as_secs())
        };
        let all = std::fs::read_to_string(&list)?;
        let all: Vec<_> = all.lines().filter(recent).collect();
        // Not the name that `starting_now` uses for the settings.
        let beside = folder.join(format!("{DELETED}.new"));
        let _ = std::fs::remove_file(&beside);
        agent_audit_core::store::create_private(&beside)?
            .write_all((all.join("\n") + "\n").as_bytes())?;
        std::fs::rename(&beside, &list)?;
    }
    let mut to = std::fs::OpenOptions::new();
    to.append(true).create(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut to, 0o600);
    // On a line of its own, whatever a full disk left of the last one.
    to.open(list)?
        .write_all(format!("\n{now} {name}\n").as_bytes())
}

/// Whether a line has what the person and the agent wrote to each other, which stays on this computer.
fn has_words(line: &str) -> bool {
    (line.contains("\"do\":\"prompt\"") || line.contains("\"do\":\"reply\""))
        && serde_json::from_str::<Row>(line).map_or(true, |r| r.act.words().is_some())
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

/// How the sending goes.
#[derive(Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct State {
    /// When the server last took something or said that it would, in seconds since 1970.
    pub sent: Option<u64>,
    /// Why the last try failed.
    pub problem: Option<String>,
}

impl State {
    pub fn read(folder: &Path) -> Self {
        std::fs::read(folder.join(STATE))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }
}

/// Keeps for `status` how a try went. Not being able to is no reason to stop sending.
fn note(folder: &Path, problem: Option<&str>) {
    let sent = match problem {
        Some(_) => State::read(folder).sent,
        None => Some(crate::hook::now() / 1_000_000_000),
    };
    let state = State {
        sent,
        problem: problem.map(str::to_owned),
    };
    if let Ok(b) = serde_json::to_vec(&state) {
        let _ = std::fs::write(folder.join(STATE), b);
    }
}

/// Sends beside the recording, until [`Sending::finish`].
pub struct Sending {
    stop: Arc<AtomicBool>,
    thread: std::thread::JoinHandle<()>,
    /// How long a stop waits for the last lines.
    most: Duration,
}

/// When this computer was started. Only known on Linux: elsewhere nobody is told that a recorder was stopped.
fn booted() -> Option<SystemTime> {
    let stat = std::fs::read_to_string("/proc/stat").ok()?;
    let at = stat.lines().find_map(|l| l.strip_prefix("btime "))?;
    Some(SystemTime::UNIX_EPOCH + Duration::from_secs(at.trim().parse().ok()?))
}

/// Whether the computer itself is going down, which stops the recorder too.
fn going_down() -> bool {
    !cfg!(target_os = "linux")
        || Command::new("systemctl")
            .arg("is-system-running")
            // It is not the service, and systemd would say so in the log.
            .env_remove("NOTIFY_SOCKET")
            .stderr(Stdio::null())
            .output()
            .is_ok_and(|o| o.stdout.starts_with(b"stopping"))
}

/// Looks for the server every time, so `connect` and `disconnect` work while it records. `always`: it is the recorder
/// of the whole computer, which nobody stops while an agent works without a reason.
pub fn start(folder: PathBuf, always: bool) -> Sending {
    let stop = Arc::new(AtomicBool::new(false));
    let asked = stop.clone();
    let thread = std::thread::spawn(move || {
        // The agent's own work goes first. On Linux this counts for this thread and the programs it starts.
        #[cfg(target_os = "linux")]
        // SAFETY: takes numbers only.
        unsafe {
            libc::setpriority(libc::PRIO_PROCESS, 0, 5);
        }
        let (mut sender, mut to) = (Sender::new(folder.clone()), None);
        let (mut last, mut wait) = (None::<Instant>, EVERY);
        // At the start and once a day also when no agent works, so the server can tell a computer that is quiet from
        // one whose recorder is gone. By the wall clock: a laptop sleeps most of the day.
        let mut greeted = None::<SystemTime>;
        // How many recordings the log says are held up, to say it once.
        let mut told = 0;
        loop {
            // The last lines are written by now.
            let ends = asked.load(Ordering::Acquire);
            let server = Server::read(&folder);
            if server != to {
                (sender, wait, last) = (Sender::new(folder.clone()), EVERY, None);
                greeted = None;
                to.clone_from(&server);
                if let Some(s) = server.as_ref().filter(|_| always && !ends) {
                    sender.left(&s.since, booted());
                }
            }
            if let Some(s) = server.as_ref().filter(|_| always && ends)
                && !going_down()
            {
                sender.stopped(&s.since);
            }
            // Agents that start while much is waiting are not to wait for all of it.
            sender.most = (!ends).then_some(EVERY);
            sender.gather = (!ends).then_some(GATHER);
            let day = |g: SystemTime| g.elapsed().is_ok_and(|e| e < DAY);
            let hello = always && !ends && !greeted.is_some_and(day);
            if let Some(s) = &server
                && (ends || last.is_none_or(|l| l.elapsed() >= wait))
                && (hello || sender.news(&s.since))
            {
                sender.asked &= !hello;
                let (mut without_plan, mut answered) = (false, false);
                // A long recording takes many requests: `status` must not wait for the last one.
                let mut ask = |p: &str, b: Option<&[u8]>| {
                    // What was cut off by the stop goes first: begin again.
                    if !ends && asked.load(Ordering::Acquire) {
                        return Err("asked to stop".into());
                    }
                    let answer = s.ask(p, b);
                    if b.is_some() && matches!(answer, Ok((200, _))) {
                        note(&folder, None);
                    }
                    without_plan |= matches!(&answer, Ok((code, said)) if no_plan(*code, said));
                    answered |= matches!(answer, Ok((200, _)));
                    answer
                };
                match sender.round(&s.since, &mut ask) {
                    Ok(_) => {
                        wait = EVERY;
                        let many = sender.held();
                        // Most rounds only look through what stays here, and the server hears nothing of them.
                        if answered {
                            greeted = Some(SystemTime::now());
                            note(&folder, (many > 0).then(|| held(many)).as_deref());
                        }
                        if many != told {
                            told = many;
                            if many > 0 {
                                eprintln!("Not everything is sent to {}: {}", s.url, held(many));
                            }
                        }
                    }
                    Err(_) if !ends && asked.load(Ordering::Acquire) => {}
                    Err(e) => {
                        sender.more = false;
                        note(&folder, Some(&e.to_string()));
                        eprintln!("Not sent to {}: {e}", s.url);
                        wait = (wait * 2).min(MOST_WAIT);
                    }
                }
                if without_plan {
                    // From here on it only asks, without a line of a recording, until the plan takes them again.
                    sender = Sender::new(folder.clone());
                    match s.starting_now() {
                        Ok(new) => to = Some(new),
                        Err(e) => eprintln!("{e}"),
                    }
                }
                last = Some(Instant::now());
            }
            if ends {
                return;
            }
            if std::mem::take(&mut sender.more) {
                last = None;
                continue;
            }
            for _ in 0..10 {
                if !asked.load(Ordering::Acquire) {
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
    });
    Sending {
        stop,
        thread,
        most: if always { STOPPING } else { Duration::MAX },
    }
}

impl Sending {
    /// Sends the last lines. The part that records all the time does not hold up a computer that shuts down: what is left
    /// goes out when it starts again.
    pub fn finish(self) {
        self.stop.store(true, Ordering::Release);
        let asked = Instant::now();
        while !self.thread.is_finished() {
            if asked.elapsed() >= self.most {
                eprintln!("Not everything is sent yet. The rest follows at the next start");
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_audit_core::store::Writer;
    use agent_audit_core::{Act, Row};

    fn row(t: u64) -> Row {
        let act = Act::Read {
            path: format!("/tmp/{t}"),
        };
        Row {
            t,
            pid: 1,
            ppid: 0,
            linked: false,
            act,
        }
    }

    /// Sends every recording, for the tests of how lines get there.
    fn all(folder: PathBuf) -> Sender {
        Sender {
            matters: |_| true,
            ..Sender::new(folder)
        }
    }

    /// Lines of a recording: `cat .env`, what a `curl` that nobody can read may have sent, and what one did send.
    const READ: &str = "{\"t\":1,\"do\":\"secret_read\",\"path\":\"/p/.env\"}\n";
    const MAY: &str =
        "{\"t\":2,\"do\":\"may_send\",\"to\":\"192.0.2.1:443\",\"holds\":[\"/p/.env\"]}\n";
    const SENT_IT: &str = "{\"t\":2,\"do\":\"content\",\"of\":\"sent\",\"name\":\"a.test (192.0.2.1:443)\",\"bytes\":9,\"holds\":[\"/p/.env\"]}\n";
    const END: &str = "{\"t\":3,\"do\":\"summary\"}\n";

    /// What a request holds, unpacked.
    fn plain(body: &[u8]) -> Vec<u8> {
        if !body.starts_with(&GZIP) {
            return body.to_vec();
        }
        let mut out = vec![];
        flate2::read::GzDecoder::new(body)
            .read_to_end(&mut out)
            .unwrap();
        out
    }

    fn b_lines(body: &[u8]) -> String {
        let b: serde_json::Value = serde_json::from_slice(&plain(body)).unwrap_or_default();
        b["lines"].as_str().unwrap_or_default().to_owned()
    }

    /// A server that keeps lines and compares nothing but their number.
    #[derive(Default)]
    struct Fake {
        kept: BTreeMap<String, String>,
        refuse: Option<u16>,
        /// What it says with that.
        said: String,
        calls: usize,
        /// It is from before a server could unpack.
        old: bool,
        /// How many requests came packed.
        packed: usize,
        cut: Vec<String>,
        /// When the last lines came.
        at: String,
        /// Lines with this do not get past the proxy.
        stops: Option<&'static str>,
        /// It takes parts.
        parts: bool,
    }

    impl Fake {
        fn ask(&mut self, path: &str, body: Option<&[u8]>) -> Result<(u16, String), Fail> {
            if path.ends_with("&parts=true") && !self.parts && self.refuse.is_none() {
                return Ok((400, String::new()));
            }
            self.calls += 1;
            if let Some(c) = self.refuse {
                return if c == 0 {
                    Err("offline".into())
                } else {
                    Ok((c, self.said.clone()))
                };
            }
            let count = |s: &String| counted(s);
            let Some(body) = body else {
                let all: Vec<_> = self
                    .kept
                    .iter()
                    .map(|(n, s)| {
                        let head = s.trim_end().rsplit_once("\"chain\":\"").map_or("", |(_, h)| h.trim_end_matches("\"}"));
                        let head = if self.parts { head } else { "" };
                        serde_json::json!({ "name": n, "lines": count(s), "head": head, "ended": s.contains("\"summary\""), "updated_at": self.at })
                    })
                    .collect();
                return Ok((200, serde_json::json!(all).to_string()));
            };
            if let Some(name) = path[1..].strip_suffix("/cut") {
                self.cut.push(name.to_owned());
                return Ok((200, "{}".into()));
            }
            if self.stops.is_some_and(|w| b_lines(body).contains(w)) {
                return Ok((403, "<html>Blocked</html>".into()));
            }
            if body.len() > 100 * 1024 {
                return Ok((413, String::new()));
            }
            if body.starts_with(&GZIP) {
                self.packed += 1;
                if self.old {
                    return Ok((400, String::new()));
                }
            }
            let body = &*plain(body);
            if b_lines(body).contains('\0') {
                return Ok((400, String::new()));
            }
            if body.len() > 1 << 20 {
                return Ok((413, String::new()));
            }
            let b: serde_json::Value = serde_json::from_slice(body)?;
            let kept = self.kept.entry(path[1..].to_owned()).or_default();
            if b["after"] != count(kept) {
                return Ok((409, String::new()));
            }
            if b["lines"] == GONE {
                return Ok((422, String::new()));
            }
            *kept += b["lines"].as_str().unwrap();
            Ok((200, serde_json::json!({ "ended": false }).to_string()))
        }
    }

    const NAME: &str = "2026-12-25T100000-x-1.jsonl";

    fn round(s: &mut Sender, f: &mut Fake) -> Result<u64, Fail> {
        s.round("2026-12-25", &mut |p, b| f.ask(p, b))
    }

    #[test]
    fn a_file_full_of_nothing_does_not_keep_the_others_back() {
        let d = tempfile::tempdir().unwrap();
        let other = "2026-12-25T100001-x-1.jsonl";
        std::fs::write(d.path().join(NAME), "a\n").unwrap();
        let (mut s, mut f) = (all(d.path().into()), Fake::default());
        round(&mut s, &mut f).unwrap();
        // Cut short, and then written on where the recorder was.
        std::fs::write(d.path().join(NAME), "a\n\0\0\0b\n").unwrap();
        std::fs::write(d.path().join(other), "c\n").unwrap();
        round(&mut s, &mut f).unwrap();
        assert!(s.far[NAME].over && no_more(NAME));
        assert_eq!((&*f.kept[NAME], &*f.kept[other]), ("a\n", "c\n"));
    }

    #[test]
    fn new_lines_are_gathered_and_all_go_after_one_question() {
        let since = "2026-12-25";
        let other = "2026-12-25T100001-x-1.jsonl";
        let d = tempfile::tempdir().unwrap();
        let write = |name: &str, text: &str| std::fs::write(d.path().join(name), text).unwrap();
        let (mut s, mut f) = (all(d.path().into()), Fake::default());
        s.gather = Some(GATHER);
        let asks = std::cell::RefCell::new(Vec::<bool>::new());
        let mut go = |s: &mut Sender| {
            asks.borrow_mut().clear();
            s.round(since, &mut |p, b| {
                asks.borrow_mut().push(b.is_some());
                f.ask(p, b)
            })
            .unwrap();
            (f.kept.clone(), asks.borrow().clone())
        };
        write(NAME, "a\n");
        go(&mut s);
        // The server has all of it, so what comes next waits, also when a round begins for another reason.
        write(NAME, "a\nb\n");
        assert!(!s.news(since));
        assert!(go(&mut s).1.is_empty());
        // One that is new does not wait.
        write(other, "c\n");
        assert!(s.news(since));
        assert_eq!(go(&mut s).0[other], "c\n");
        write(other, "c\nd\n");
        write(NAME, "a\nb\nc\n");
        assert!(!s.news(since));
        // The time of one is over, and the other goes along.
        s.far.get_mut(NAME).unwrap().whole = Instant::now().checked_sub(GATHER);
        assert!(s.news(since));
        let (kept, asked) = go(&mut s);
        assert_eq!((&*kept[NAME], &*kept[other]), ("a\nb\nc\n", "c\nd\n"));
        // The first question is whether the server takes parts by now.
        assert_eq!(asked, [false, false, true, true]);
        // One that grows while it is sent has been sent as far as it was then, so it waits too.
        s.far.get_mut(NAME).unwrap().whole = None;
        write(NAME, "a\nb\nc\nd\n");
        let path = d.path().join(NAME);
        let listed = s.files(since).unwrap()[NAME].0;
        s.round(since, &mut |p, b| {
            if b.is_none() {
                std::fs::write(&path, "a\nb\nc\nd\ne\n")?;
            }
            f.ask(p, b)
        })
        .unwrap();
        assert!(std::fs::metadata(&path).unwrap().len() > listed);
        assert!(!s.news(since));
        // When the recorder stops, nothing waits.
        s.gather = None;
        assert!(s.news(since));
        s.round(since, &mut |p, b| f.ask(p, b)).unwrap();
        assert_eq!(f.kept[NAME], "a\nb\nc\nd\ne\n");
        // Nor does one whose agent has ended.
        s.gather = Some(GATHER);
        let end =
            r#"{"t":1,"pid":1,"do":"summary","rows":5,"lost":0,"still_running":0,"chain":"x"}"#;
        write(NAME, &format!("a\nb\nc\nd\ne\n{end}\n"));
        assert!(s.news(since));
        s.round(since, &mut |p, b| f.ask(p, b)).unwrap();
        assert!(f.kept[NAME].ends_with(&format!("{end}\n")));
    }

    #[test]
    fn one_that_grows_or_has_half_a_line_does_not_end_the_gathering() {
        let since = "2026-12-25";
        let other = "2026-12-25T100001-x-1.jsonl";
        let d = tempfile::tempdir().unwrap();
        let add = |name: &str, text: &str| {
            let mut o = std::fs::OpenOptions::new();
            let mut f = o.create(true).append(true).open(d.path().join(name))?;
            f.write_all(text.as_bytes())
        };
        let (mut s, mut f) = (all(d.path().into()), Fake::default());
        s.gather = Some(GATHER);
        add(NAME, "a\n").unwrap();
        add(other, "b\n").unwrap();
        s.round(since, &mut |p, b| f.ask(p, b)).unwrap();
        // Their time is over. Both grow with each part that is sent, and go once all the same.
        for name in [NAME, other] {
            add(name, "c\n").unwrap();
            s.far.get_mut(name).unwrap().whole = Instant::now().checked_sub(GATHER);
        }
        let mut sent = 0;
        s.round(since, &mut |p, b| {
            if b.is_some() {
                sent += 1;
                if sent < 5 {
                    add(NAME, "more\n")?;
                    add(other, "more\n")?;
                }
            }
            f.ask(p, b)
        })
        .unwrap();
        assert_eq!(sent, 2);
        s.gather = None;
        s.round(since, &mut |p, b| f.ask(p, b)).unwrap();
        // A line that never gets its end. After it was looked at once, the other waits as before.
        s.gather = Some(GATHER);
        add(other, "half").unwrap();
        s.far.get_mut(other).unwrap().whole = None;
        s.round(since, &mut |p, b| f.ask(p, b)).unwrap();
        add(NAME, "new\n").unwrap();
        assert!(!s.news(since));
    }

    #[cfg(unix)]
    #[test]
    fn who_follows_hears_what_the_server_took_and_not_what_it_refused() {
        let d = tempfile::tempdir().unwrap();
        let mut heard = crate::local::hears("only-sent");
        let text = crate::local::tests::recording(d.path(), NAME, "only-sent");
        let (mut s, mut f) = (all(d.path().into()), Fake::default());
        round(&mut s, &mut f).unwrap();
        assert_eq!(heard(), crate::local::SENT);
        std::fs::write(d.path().join(NAME), format!("{text}\0\0b\n")).unwrap();
        round(&mut s, &mut f).unwrap();
        assert!(s.far[NAME].over);
        assert_eq!(heard(), "");
    }

    #[test]
    fn a_part_that_a_proxy_stops_does_not_keep_the_others_back() {
        let d = tempfile::tempdir().unwrap();
        let other = "2026-12-25T100001-x-1.jsonl";
        let long = format!("{}\n", "x".repeat(1000)).repeat(200);
        std::fs::write(d.path().join(NAME), &long).unwrap();
        let (mut s, mut f) = (all(d.path().into()), Fake::default());
        round(&mut s, &mut f).unwrap();
        std::fs::write(d.path().join(NAME), format!("{long}odd\n")).unwrap();
        std::fs::write(d.path().join(other), &long).unwrap();
        f.stops = Some("odd");
        round(&mut s, &mut f).unwrap();
        assert_eq!(f.kept[other], long);
        assert_eq!(f.kept[NAME], long);
        assert_eq!(s.held(), 1);
        // It waits, and longer each time, while the others go on.
        assert!(!s.news("2026-12-25"));
        std::fs::write(d.path().join(other), format!("{long}more\n")).unwrap();
        assert!(s.news("2026-12-25"));
        round(&mut s, &mut f).unwrap();
        assert!(f.kept[other].ends_with("more\n"));
        let again = |s: &mut Sender| {
            let (_, wait) = s.far[NAME].held.unwrap();
            let ago = Instant::now().checked_sub(wait).unwrap();
            s.far.get_mut(NAME).unwrap().held = Some((ago, wait));
        };
        again(&mut s);
        round(&mut s, &mut f).unwrap();
        assert_eq!(s.far[NAME].held.unwrap().1, EVERY * 2);
        // Once it gets through, the rest follows where it was.
        f.stops = None;
        again(&mut s);
        assert!(s.news("2026-12-25"));
        round(&mut s, &mut f).unwrap();
        assert_eq!(
            (f.kept[NAME].clone(), s.held()),
            (format!("{long}odd\n"), 0)
        );
    }

    #[test]
    fn a_forged_file_is_marked_and_none_of_its_lines_are_sent() {
        for sent in [true, false] {
            let d = tempfile::tempdir().unwrap();
            let path = d.path().join(NAME);
            let mut w = Writer::create(&path).unwrap();
            w.put(row(1)).unwrap();
            w.flush().unwrap();
            let (mut s, mut f) = (all(d.path().into()), Fake::default());
            if sent {
                round(&mut s, &mut f).unwrap();
            }
            let was = f.kept.get(NAME).cloned().unwrap_or_default();
            // A forger can make lines that follow.
            std::fs::remove_file(&path).unwrap();
            let mut forged = Writer::create(&path).unwrap();
            forged.put(row(1)).unwrap();
            forged.put(row(7)).unwrap();
            forged.flush().unwrap();
            assert!(!w.intact(&path) && forged.intact(&path));
            replaced(&path);
            assert!(s.news("2026-12-25"));
            round(&mut s, &mut f).unwrap();
            assert!(s.far[NAME].over && f.kept[NAME] == was);
            assert!(!s.news("2026-12-25"));
        }
    }

    #[test]
    fn a_long_recording_arrives_whole_in_pieces_the_server_takes() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join(NAME);
        let mut w = Writer::create(&path).unwrap();
        for t in 0..40 {
            let args = vec!["\"\\\n".repeat(if t % 9 == 0 { 30_000 } else { 900 })];
            let act = Act::Args { args };
            w.put(Row { act, ..row(t) }).unwrap();
        }
        w.flush().unwrap();
        for old in [true, false] {
            let (mut s, mut f) = (all(d.path().into()), Fake::default());
            f.old = old;
            assert_eq!(round(&mut s, &mut f).unwrap(), 40);
            assert_eq!(f.kept[NAME], std::fs::read_to_string(&path).unwrap());
            assert!((f.calls > 3 || !old) && !s.far[NAME].over);
        }
    }

    #[test]
    fn status_can_say_since_when_nothing_arrives() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(State::read(d.path()), State::default());
        note(d.path(), None);
        let ok = State::read(d.path());
        assert!(ok.sent.is_some() && ok.problem.is_none());
        note(d.path(), Some("offline"));
        let bad = State::read(d.path());
        assert_eq!(
            (bad.sent, bad.problem.as_deref()),
            (ok.sent, Some("offline"))
        );
    }

    #[test]
    fn each_line_is_sent_once_also_after_a_restart_and_after_being_offline() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join(NAME);
        let mut w = Writer::create(&path).unwrap();
        std::fs::write(d.path().join("2026-12-24T100000-x-1.jsonl"), "old\n").unwrap();
        std::fs::write(d.path().join("server.conf"), "x\n").unwrap();
        let (mut s, mut f) = (all(d.path().into()), Fake::default());
        assert!(!s.news("2026-12-25"));
        w.put(row(1)).unwrap();
        w.put(row(2)).unwrap();
        w.flush().unwrap();
        assert!(s.news("2026-12-25"));
        assert_eq!(round(&mut s, &mut f).unwrap(), 2);
        assert!(!s.news("2026-12-25"));

        f.refuse = Some(0);
        w.put(row(3)).unwrap();
        w.flush().unwrap();
        assert!(round(&mut s, &mut f).is_err() && s.news("2026-12-25"));
        f.refuse = Some(401);
        let e = round(&mut s, &mut f).unwrap_err().to_string();
        assert!(e.contains("connect it again"), "{e}");
        f.refuse = None;
        // Half a line waits for its other half.
        let mut half = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        half.write_all(b"{\"n\":").unwrap();
        let mut again = all(d.path().into());
        assert_eq!(round(&mut again, &mut f).unwrap(), 1);
        // The first one does not know that, asks, and has nothing to add.
        assert_eq!(round(&mut s, &mut f).unwrap(), 0);
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(f.kept[NAME], text.strip_suffix("{\"n\":").unwrap());
        assert_eq!(f.kept.len(), 1);
    }

    #[test]
    fn a_busy_agent_does_not_hold_back_the_others() {
        let d = tempfile::tempdir().unwrap();
        let long = noise(12_000);
        std::fs::write(d.path().join(NAME), &long).unwrap();
        std::fs::write(d.path().join("2026-12-25T100001-x-1.jsonl"), "one\n").unwrap();
        let (mut s, mut f) = (all(d.path().into()), Fake::default());
        let mut order = vec![];
        s.round("2026-12-25", &mut |p, b| {
            order.push(p.to_owned());
            f.ask(p, b)
        })
        .unwrap();
        let early = order[2..4].iter().any(|o| o.contains("100001"));
        assert!(early && order.len() > 5, "{order:?}");
        assert_eq!(f.kept[NAME], long);
    }

    #[test]
    fn a_new_recording_does_not_wait_for_all_that_was_left() {
        let d = tempfile::tempdir().unwrap();
        let long = noise(12_000);
        std::fs::write(d.path().join(NAME), &long).unwrap();
        let (mut s, mut f) = (all(d.path().into()), Fake::default());
        s.most = Some(Duration::ZERO);
        round(&mut s, &mut f).unwrap();
        assert!(s.more && f.kept[NAME].len() < long.len());
        // An agent starts now.
        let new = "2026-12-25T100001-x-1.jsonl";
        std::fs::write(d.path().join(new), "one\n").unwrap();
        round(&mut s, &mut f).unwrap();
        assert_eq!(f.kept[new], "one\n");
        while std::mem::take(&mut s.more) {
            round(&mut s, &mut f).unwrap();
        }
        assert_eq!(f.kept[NAME], long);
    }

    /// Lines that hardly pack, so that a long recording takes many requests.
    fn noise(lines: usize) -> String {
        (0..lines)
            .map(|n| agent_audit_core::store::sha256(n.to_string()) + "\n")
            .collect()
    }

    #[test]
    fn a_long_recording_goes_packed_in_few_requests() {
        let d = tempfile::tempdir().unwrap();
        let text = format!("{}\n", "x".repeat(99)).repeat(30_000);
        std::fs::write(d.path().join(NAME), &text).unwrap();
        let (mut s, mut f) = (all(d.path().into()), Fake::default());
        assert_eq!(round(&mut s, &mut f).unwrap(), 30_000);
        assert!(f.kept[NAME] == text);
        // One that asks how far it got, and 3 MB.
        assert!(f.calls <= 5 && f.packed == f.calls - 1, "{}", f.calls);
    }

    #[test]
    fn a_server_that_does_not_unpack_gets_the_same_as_before() {
        let d = tempfile::tempdir().unwrap();
        let text = noise(6_000);
        std::fs::write(d.path().join(NAME), &text).unwrap();
        let mut f = Fake {
            old: true,
            ..Fake::default()
        };
        let mut s = all(d.path().into());
        assert_eq!(round(&mut s, &mut f).unwrap(), 6_000);
        assert!(f.kept[NAME] == text && !s.far[NAME].over);
        // It is asked once, and again on the next day: it may be a newer one.
        assert_eq!(f.packed, 1);
        f.old = false;
        s.asked = false;
        std::fs::write(d.path().join(NAME), text.clone() + "z\n").unwrap();
        round(&mut s, &mut f).unwrap();
        assert_eq!((f.packed, s.packs), (2, Some(true)));
        // The server is put back to the older one.
        f.old = true;
        std::fs::write(d.path().join(NAME), text.clone() + "z\ny\n").unwrap();
        round(&mut s, &mut f).unwrap();
        assert!(f.kept[NAME] == text + "z\ny\n" && !s.far[NAME].over);
    }

    #[test]
    fn a_request_holds_whole_lines_and_no_more_than_the_server_takes() {
        let long = "\"".repeat(150_000) + "\n";
        for (text, pack) in [
            (noise(20_000), true),
            (noise(20_000), false),
            ("\"\\\n".repeat(400_000), true),
            ("\u{e9}\n".repeat(100_000), false),
            (long.clone() + "b\n", false),
        ] {
            let (part, body) = request(7, &text, pack).unwrap();
            assert!(text.starts_with(part) && part.ends_with('\n'));
            assert_eq!(b_lines(&body), part);
            if part == long {
                // One line too long is still sent, alone: the server says that it is.
                continue;
            }
            assert!(body.len() <= REQUEST && plain(&body).len() <= UNPACKED);
            assert!(body.len() > REQUEST / 2 || plain(&body).len() > UNPACKED / 2);
        }
    }

    #[test]
    fn a_long_recording_goes_in_parts() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join(NAME);
        let text = noise(12_000) + &"y".repeat(80_000) + "\n";
        std::fs::write(&path, &text).unwrap();
        let (mut s, mut f) = (all(d.path().into()), Fake::default());
        assert_eq!(round(&mut s, &mut f).unwrap(), 12_001);
        assert!(f.kept[NAME] == text && f.calls > 3);
    }

    #[test]
    fn a_recording_that_was_cut_or_deleted_is_told_to_the_server_once() {
        for how in ["cut", "gone", "cut before a restart"] {
            let d = tempfile::tempdir().unwrap();
            let path = d.path().join(NAME);
            std::fs::write(&path, "a\nb\n").unwrap();
            let (mut s, mut f) = (all(d.path().into()), Fake::default());
            round(&mut s, &mut f).unwrap();
            if how == "gone" {
                std::fs::remove_file(&path).unwrap();
            } else {
                std::fs::write(&path, "a\n").unwrap();
            }
            if how.ends_with("restart") {
                s = all(d.path().into());
            }
            assert!(s.news("2026-12-25"), "{how}");
            let before = f.calls;
            round(&mut s, &mut f).unwrap();
            assert!(f.calls > before && s.far[NAME].over, "{how}");
            assert!(!s.news("2026-12-25"));
            assert_eq!(f.kept[NAME], "a\nb\n");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_recorder_that_was_stopped_while_the_agent_worked_is_told_to_the_server_once() {
        let d = tempfile::tempdir().unwrap();
        let write = |name: &str| {
            let mut w = Writer::create(&d.path().join(name)).unwrap();
            w.put(row(1)).unwrap();
            w.flush().unwrap();
            w
        };
        let (killed, stopped, whole, running) = (
            "2026-12-25T100000-killed-1.jsonl",
            "2026-12-25T100001-stopped-1.jsonl",
            "2026-12-25T100002-whole-1.jsonl",
            "2026-12-25T100003-running-1.jsonl",
        );
        drop(write(killed));
        write(stopped).finish(2).unwrap();
        write(whole).finish(0).unwrap();
        let _w = write(running);
        let (mut s, mut f) = (all(d.path().into()), Fake::default());
        let ago = |s| Some(SystemTime::now() - Duration::from_secs(s));
        // The computer went down after it, or nobody knows.
        s.left("2026-12-25", ago(0).map(|t| t + Duration::from_secs(60)));
        s.left("2026-12-25", None);
        assert!(s.cut.is_empty());
        s.left("2026-12-25", ago(60));
        round(&mut s, &mut f).unwrap();
        // The one before may have been stopped before it could say so.
        assert_eq!(f.cut, [killed, stopped]);
        let mut again = all(d.path().into());
        again.left("2026-12-25", ago(60));
        round(&mut again, &mut f).unwrap();
        assert_eq!(f.cut, [killed, stopped, killed]);
        f.cut = vec![killed.into()];
        s.stopped("2026-12-25");
        round(&mut s, &mut f).unwrap();
        assert_eq!(f.cut, [killed, stopped]);
        assert!(!s.news("2026-12-25"));
    }

    #[test]
    fn what_was_cut_off_is_told_before_the_rest_of_what_waits() {
        let d = tempfile::tempdir().unwrap();
        let cut = "2026-12-25T100001-x-1.jsonl";
        let long = noise(6_000);
        std::fs::write(d.path().join(NAME), &long).unwrap();
        std::fs::write(d.path().join(cut), &long).unwrap();
        let (mut s, mut f) = (all(d.path().into()), Fake::default());
        s.cut.insert(cut.into());
        // There is time for the list, asked for twice, one part of each and one word more.
        let mut calls = 0;
        let r = s.round("2026-12-25", &mut |p, b| {
            calls += 1;
            if calls > 5 {
                return Err("no more time".into());
            }
            f.ask(p, b)
        });
        assert!(r.is_err());
        assert_eq!(f.cut, [cut]);
        // The rest goes on where it was, and the word is said once.
        round(&mut s, &mut f).unwrap();
        assert_eq!(
            (&f.kept[NAME], &f.kept[cut], f.cut.len()),
            (&long, &long, 1)
        );
    }

    #[test]
    fn a_stop_does_not_wait_for_a_server_that_takes_long() {
        let hold = Arc::new(AtomicBool::new(false));
        let held = hold.clone();
        let sending = Sending {
            stop: Arc::default(),
            thread: std::thread::spawn(move || {
                while !held.load(Ordering::Acquire) {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }),
            most: Duration::from_millis(50),
        };
        let t = Instant::now();
        sending.finish();
        assert!(t.elapsed() < Duration::from_secs(5));
        hold.store(true, Ordering::Release);
    }

    #[test]
    fn only_a_safe_address_is_taken() {
        for good in [
            "https://api.example.com",
            "https://h:8443/x",
            "http://127.0.0.1:80",
        ] {
            assert!(good_url(good), "{good}");
        }
        for bad in [
            "http://api.example.com",
            "https://a b",
            "https://a\"\nx",
            "file:///etc/passwd",
            "http://127.0.0.1.evil.test",
        ] {
            assert!(!good_url(bad), "{bad}");
        }
        assert!(refused(403, "plan-feature").contains("plan") && refused(500, "").contains("500"));
        assert!(refused(403, "<html>").contains("proxy"));
        let ours = refused(403, r#"{"type":"urn:locksmith:problem:forbidden"}"#);
        assert!(ours.ends_with("answered 403"), "{ours}");
    }

    /// Answers one request, and says whether it had something with it.
    fn one(listener: &std::net::TcpListener, fake: &mut Fake) -> bool {
        let (mut c, _) = listener.accept().unwrap();
        let mut r = BufReader::new(c.try_clone().unwrap());
        let (mut head, mut size) = (String::new(), 0);
        loop {
            let mut l = String::new();
            r.read_line(&mut l).unwrap();
            if let Some(n) = l.to_lowercase().strip_prefix("content-length:") {
                size = n.trim().parse().unwrap();
            }
            head += &l;
            if l.trim().is_empty() {
                break;
            }
        }
        // Every server takes the token from either.
        assert!(
            head.contains("\r\nAuthorization: Bearer lsrec_abc"),
            "{head}"
        );
        assert!(
            head.contains("\r\nX-Locksmith-Authorization: Bearer lsrec_abc"),
            "{head}"
        );
        let mut body = vec![0; size];
        r.read_exact(&mut body).unwrap();
        let packed = head.contains("\r\nContent-Encoding: gzip\r\n");
        assert_eq!(packed, body.starts_with(&GZIP), "{head}");
        let hash = agent_audit_core::store::sha256(&body);
        assert!(
            body.is_empty() || head.contains(&format!("x-amz-content-sha256: {hash}")),
            "{head}"
        );
        let path = head.split(' ').nth(1).unwrap();
        let path = path.strip_prefix("/v1/recorder/recordings").unwrap();
        let (code, text) = fake
            .ask(path, (!body.is_empty()).then_some(body.as_slice()))
            .unwrap();
        write!(
            c,
            "HTTP/1.1 {code} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
            text.len()
        )
        .unwrap();
        if code == 400 && path.ends_with("&parts=true") {
            // It asks again, as the server did not know that.
            return one(listener, fake);
        }
        !body.is_empty()
    }

    #[test]
    fn what_an_agent_did_while_the_plan_had_no_recordings_is_never_sent() {
        let d = tempfile::tempdir().unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let first = Server::write(d.path(), &url, "lsrec_abc").unwrap();
        let then = format!("{}-x.jsonl", name_now());
        std::fs::write(d.path().join(&then), SENT_IT).unwrap();
        // Another 403 changes nothing.
        assert!(!no_plan(403, "") && !no_plan(500, "plan-feature"));
        std::thread::sleep(Duration::from_millis(1100));
        let sending = start(d.path().into(), false);
        let mut fake = Fake {
            refuse: Some(403),
            said: r#"{"type":"plan-feature"}"#.into(),
            ..Fake::default()
        };
        assert!(!one(&listener, &mut fake), "a line was sent");
        let until = Instant::now() + Duration::from_secs(10);
        let now = loop {
            match Server::read(d.path()) {
                Some(s) if s.since > first.since => break s,
                _ => assert!(Instant::now() < until, "it is still sent"),
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        assert!(now.since > then);
        // The next one is asked for, too, and nothing of it is sent before the server takes it.
        let next = format!("{}-x.jsonl", name_now());
        std::fs::write(d.path().join(&next), MAY).unwrap();
        fake.refuse = None;
        assert!(!one(&listener, &mut fake));
        assert!(one(&listener, &mut fake));
        sending.finish();
        assert_eq!(
            fake.kept.into_iter().collect::<Vec<_>>(),
            [(next, MAY.into())]
        );
    }

    #[test]
    fn what_comes_before_a_stopped_line_still_gets_through() {
        let d = tempfile::tempdir().unwrap();
        let before = noise(3_000);
        std::fs::write(d.path().join(NAME), format!("{before}odd\n")).unwrap();
        let (mut s, mut f) = (all(d.path().into()), Fake::default());
        f.stops = Some("odd");
        for _ in 0..8 {
            round(&mut s, &mut f).unwrap();
            if let Some(h) = &mut s.far.get_mut(NAME).unwrap().held {
                h.1 = Duration::ZERO;
            }
        }
        // All but less than one small part.
        assert!(before.starts_with(&f.kept[NAME]));
        assert!(before.len() - f.kept[NAME].len() < PART_PLAIN as usize);
        assert_eq!(s.held(), 1);
    }

    #[test]
    fn status_says_that_a_proxy_stops_a_recording() {
        let d = tempfile::tempdir().unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        Server::write(d.path(), &url, "lsrec_abc").unwrap();
        std::fs::write(d.path().join("9999-x.jsonl"), format!("{MAY}odd\n")).unwrap();
        std::fs::write(d.path().join("9999-y.jsonl"), MAY).unwrap();
        let sending = start(d.path().into(), false);
        let mut fake = Fake {
            stops: Some("odd"),
            ..Fake::default()
        };
        // What it has, and one part of each.
        for _ in 0..3 {
            one(&listener, &mut fake);
        }
        let until = Instant::now() + Duration::from_secs(10);
        let said = loop {
            if let Some(p) = State::read(d.path()).problem {
                break p;
            }
            assert!(Instant::now() < until, "nothing is said");
            std::thread::sleep(Duration::from_millis(10));
        };
        assert!(said.starts_with("1 recording is not complete") && said.contains("proxy"));
        assert!(State::read(d.path()).sent.is_some());
        assert_eq!(fake.kept.into_keys().collect::<Vec<_>>(), ["9999-y.jsonl"]);
        // It answers nothing more, so the stop does not wait for it.
        drop(listener);
        sending.finish();
    }

    #[test]
    fn a_deleted_recording_is_told_later_when_a_proxy_stops_that_too() {
        for replaced_too in [false, true] {
            let d = tempfile::tempdir().unwrap();
            let path = d.path().join(NAME);
            std::fs::write(&path, "a\n").unwrap();
            let (mut s, mut f) = (all(d.path().into()), Fake::default());
            round(&mut s, &mut f).unwrap();
            std::fs::remove_file(&path).unwrap();
            if replaced_too {
                std::fs::write(&path, "forged\n").unwrap();
                replaced(&path);
            }
            f.stops = Some("\"gap\"");
            round(&mut s, &mut f).unwrap();
            assert!(!s.far[NAME].over && s.held() == 1 && !s.news("2026-12-25"));
            f.stops = None;
            s.far.get_mut(NAME).unwrap().held = Some((Instant::now(), Duration::ZERO));
            assert!(s.news("2026-12-25"));
            round(&mut s, &mut f).unwrap();
            assert!(s.far[NAME].over && s.held() == 0);
            assert_eq!(f.kept[NAME], "a\n");
        }
    }

    #[test]
    fn it_sends_beside_the_recording_with_the_token_and_the_last_lines_at_the_end() {
        let d = tempfile::tempdir().unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let name = "9999-x.jsonl";
        let (came, comes) = std::sync::mpsc::channel();
        let serve = std::thread::spawn(move || {
            let mut fake = Fake::default();
            while fake
                .kept
                .get(name)
                .is_none_or(|k| *k != format!("{MAY}b\n"))
            {
                if one(&listener, &mut fake) {
                    came.send(fake.kept[name].clone()).unwrap();
                }
            }
        });
        // However slow this computer is, and it does not wait for ever.
        let arrived = || comes.recv_timeout(Duration::from_secs(60)).unwrap();
        assert!(Server::read(d.path()).is_none());
        let server = Server::write(d.path(), &url, "lsrec_abc").unwrap();
        assert_eq!(Server::read(d.path()), Some(server));
        let s = start(d.path().into(), false);
        std::fs::write(d.path().join(name), MAY).unwrap();
        assert_eq!(arrived(), MAY);
        std::fs::write(d.path().join(name), format!("{MAY}b\n")).unwrap();
        s.finish();
        assert_eq!(arrived(), format!("{MAY}b\n"));
        serve.join().unwrap();
        // Nobody answers there any more.
        let s = Server::read(d.path()).unwrap();
        assert!(s.ask("", None).is_err());
    }

    #[test]
    fn a_recording_that_went_away_while_no_recorder_ran_is_told() {
        let d = tempfile::tempdir().unwrap();
        for (at, told) in [
            (OffsetDateTime::now_utc(), true),
            (
                OffsetDateTime::now_utc() - Duration::from_secs(90_000),
                false,
            ),
        ] {
            let mut f = Fake::default();
            f.kept.insert(NAME.into(), "a\nb\n".into());
            f.at = at
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap();
            let mut s = all(d.path().into());
            // Something else to send, or nobody asks.
            std::fs::write(d.path().join("2026-12-25T200000-y-1.jsonl"), "a\n").unwrap();
            round(&mut s, &mut f).unwrap();
            assert_eq!(s.far[NAME].over, told);
        }
    }

    #[test]
    fn a_recording_that_the_recorder_deleted_itself_is_not_told() {
        for restart in [false, true] {
            let d = tempfile::tempdir().unwrap();
            // Names of this test alone: what the server refused is kept for the whole process.
            let (mine, other) = ("2026-12-25T1-mine-1.jsonl", "2026-12-25T1-other-1.jsonl");
            let (ours, theirs) = (d.path().join(mine), d.path().join(other));
            for path in [&ours, &theirs] {
                std::fs::write(path, "a\n").unwrap();
            }
            let (mut s, mut f) = (all(d.path().into()), Fake::default());
            round(&mut s, &mut f).unwrap();
            f.at = OffsetDateTime::now_utc()
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap();
            deleting(&ours).unwrap();
            std::fs::remove_file(&ours).unwrap();
            if restart {
                names(&OURS).remove(&ours);
                s = all(d.path().into());
            } else {
                assert!(!s.news("2026-12-25"));
            }
            // One that somebody else deleted is still told.
            std::fs::remove_file(&theirs).unwrap();
            assert!(restart || s.news("2026-12-25"));
            round(&mut s, &mut f).unwrap();
            assert!(!s.far[mine].over && !no_more(mine), "{restart}");
            assert!(s.far[other].over && no_more(other), "{restart}");
            assert!(!s.news("2026-12-25"));
        }
    }

    #[test]
    fn what_this_recorder_deleted_is_not_told_when_the_disk_is_full() {
        let d = tempfile::tempdir().unwrap();
        let (path, name) = (
            d.path().join("2026-12-25T1-full-1.jsonl"),
            "2026-12-25T1-full-1.jsonl",
        );
        std::fs::write(&path, "a\n").unwrap();
        // Nothing can be written there.
        std::fs::create_dir(d.path().join(DELETED)).unwrap();
        let (mut s, mut f) = (all(d.path().into()), Fake::default());
        round(&mut s, &mut f).unwrap();
        assert!(deleting(&path).is_err());
        std::fs::remove_file(&path).unwrap();
        assert!(!s.news("2026-12-25"));
        round(&mut s, &mut f).unwrap();
        assert!(!s.far[name].over && !no_more(name));
    }

    #[test]
    fn the_note_of_what_was_deleted_forgets_the_old_ones_when_it_is_long() {
        let d = tempfile::tempdir().unwrap();
        let now = crate::hook::now() / 1_000_000_000;
        let (old, new) = (now - 200_000, now - 100_000);
        let before =
            format!("{old} old.jsonl\n").repeat(4000) + &format!("broken\n{new} new.jsonl\n");
        std::fs::write(d.path().join(DELETED), before).unwrap();
        // The new settings, on their way to their place.
        std::fs::write(d.path().join("server.new"), "x").unwrap();
        deleting(&d.path().join(NAME)).unwrap();
        assert!(d.path().join("server.new").exists());
        let text = std::fs::read_to_string(d.path().join(DELETED)).unwrap();
        let left: Vec<_> = text
            .lines()
            .filter_map(|l| Some(l.split_once(' ')?.1))
            .collect();
        assert_eq!(left, ["new.jsonl", NAME]);
    }

    #[test]
    fn a_recording_waits_until_the_server_has_all_of_it() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join(NAME);
        std::fs::write(&path, "a\n").unwrap();
        let server = Server {
            url: "https://a.test".into(),
            since: "2026-12-25".into(),
            file: d.path().join(FILE),
        };
        let is = |server, path: &Path, size| copy(server, path, size);
        assert_eq!(is(Some(&server), &path, 2), Copy::Waits);
        // From before this computer was connected, or never connected.
        let before = d.path().join("2026-12-24.jsonl");
        assert_eq!(is(Some(&server), &before, 2), Copy::None);
        assert_eq!(is(None, &path, 2), Copy::None);
        let (mut s, mut f) = (all(d.path().into()), Fake::default());
        assert!(!knows(d.path()));
        round(&mut s, &mut f).unwrap();
        assert!(knows(d.path()));
        assert_eq!(is(Some(&server), &path, 2), Copy::There);
        // It went on.
        assert_eq!(is(Some(&server), &path, 4), Copy::Waits);
        // Nothing of one that stays here is still to come.
        let stays = "2026-12-25T100001-x-1.jsonl";
        std::fs::write(d.path().join(stays), READ).unwrap();
        s.matters = left_in;
        round(&mut s, &mut f).unwrap();
        let size = READ.len() as u64;
        let of = |size| is(Some(&server), &d.path().join(stays), size);
        assert_eq!((of(size), of(size + 1)), (Copy::None, Copy::Waits));
    }

    #[test]
    fn a_change_is_not_forgotten_when_the_server_is_further_than_we_thought() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join(NAME);
        std::fs::write(&path, "a\nb\n").unwrap();
        let (mut s, mut f) = (all(d.path().into()), Fake::default());
        round(&mut s, &mut f).unwrap();
        // The last part arrived, and its answer did not.
        s.far.get_mut(NAME).unwrap().lines = 1;
        replaced(&path);
        round(&mut s, &mut f).unwrap();
        assert!(s.far[NAME].over && s.far[NAME].lines == 2);
        assert!(s.touched("2026-12-25").is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn odd_things_in_the_folder_do_not_keep_the_others_back() {
        let d = tempfile::tempdir().unwrap();
        let at = |n: &str| d.path().join(n);
        std::fs::create_dir(at("2026-12-25T100000-dir-1.jsonl")).unwrap();
        std::os::unix::fs::symlink("/dev/zero", at("2026-12-25T100000-link-1.jsonl")).unwrap();
        let pipe = std::process::Command::new("mkfifo")
            .arg(at("2026-12-25T100000-pipe-1.jsonl"))
            .status();
        assert!(pipe.unwrap().success());
        for n in [
            "2026-12-25T1 x.jsonl",
            "zzz.jsonl",
            &format!("2026-12-25{}.jsonl", "x".repeat(150)),
        ] {
            std::fs::write(at(n), "x\n").unwrap();
        }
        std::fs::write(at(NAME), "a\n").unwrap();
        let (mut s, mut f) = (all(d.path().into()), Fake::default());
        round(&mut s, &mut f).unwrap();
        assert_eq!(f.kept.keys().collect::<Vec<_>>(), [NAME]);
        assert!(!s.news("2026-12-25"));
    }

    #[test]
    fn only_a_line_with_which_a_secret_left_or_may_have_left_sends_a_recording() {
        let line = |v: serde_json::Value| left_in(&v.to_string());
        let sent = |name: &str| serde_json::json!({ "do": "content", "of": "sent", "name": name, "holds": ["/p/.env"] });
        assert!(left_in(MAY) && left_in(SENT_IT) && line(sent("a.test:443")));
        assert!(!left_in(READ) && !left_in(END));
        // It has not left this computer, and what came in did not leave it.
        assert!(!line(sent("127.0.0.1:4566")));
        let mut came = sent("a.test:443");
        came["of"] = "received".into();
        assert!(!line(came));
        // Locksmith kept it from the agent, or the agent only talks about it.
        for other in [
            serde_json::json!({ "do": "secret_read", "path": "/p/.env", "refused": true, "by": "locksmith" }),
            serde_json::json!({ "do": "connect", "to": "192.0.2.1:443" }),
            serde_json::json!({ "do": "content", "of": "sent", "name": "a.test:443", "text": MAY }),
            serde_json::json!({ "do": "content", "of": "sent", "name": "a.test:443", "text": SENT_IT }),
        ] {
            assert!(!line(other.clone()), "{other}");
        }
        assert!(!left_in("\"may_send\" \"holds\":[") && !left_in(""));
        // As the recorder itself writes them.
        let d = tempfile::tempdir().unwrap();
        for (act, goes) in [
            (
                Act::MaySend {
                    to: "192.0.2.1:443".into(),
                    host: "a.test".into(),
                    holds: vec!["/p/.env".into()],
                    secrets: vec![],
                },
                true,
            ),
            (
                Act::Content {
                    of: "sent".into(),
                    name: "a.test:443".into(),
                    bytes: 1,
                    text: "x".into(),
                    holds: vec!["/p/.env".into()],
                    secrets: vec![],
                    later: false,
                },
                true,
            ),
            (row(1).act, false),
        ] {
            let path = d.path().join(act.name());
            let mut w = Writer::create(&path).unwrap();
            w.put(Row { act, ..row(1) }).unwrap();
            w.flush().unwrap();
            let text = std::fs::read_to_string(&path).unwrap();
            assert_eq!(text.lines().any(left_in), goes, "{text}");
        }
    }

    #[test]
    fn a_recording_stays_here_until_a_secret_leaves_and_then_all_of_it_goes() {
        let d = tempfile::tempdir().unwrap();
        let (path, other) = (d.path().join(NAME), "2026-12-25T100001-x-1.jsonl");
        let before = format!("{READ}{}", noise(20));
        std::fs::write(&path, &before).unwrap();
        std::fs::write(d.path().join(other), READ).unwrap();
        let (mut s, mut f) = (Sender::new(d.path().into()), Fake::default());
        assert!(s.news("2026-12-25"));
        assert_eq!(round(&mut s, &mut f).unwrap(), 0);
        // The server was only asked what it has.
        assert!(f.kept.is_empty() && f.calls == 1);
        assert!(!s.news("2026-12-25"));
        // It goes on, with half a line at its end, and the server hears nothing.
        let more = format!("{before}{READ}");
        std::fs::write(&path, format!("{more}{}", &MAY[..20])).unwrap();
        assert!(s.news("2026-12-25"));
        round(&mut s, &mut f).unwrap();
        assert!(f.calls == 1 && !s.news("2026-12-25"));
        // The secret leaves late.
        let all = format!("{more}{MAY}{READ}");
        std::fs::write(&path, &all).unwrap();
        assert!(s.news("2026-12-25"));
        assert_eq!(round(&mut s, &mut f).unwrap(), all.lines().count() as u64);
        assert_eq!(f.kept.keys().collect::<Vec<_>>(), [NAME]);
        assert_eq!(f.kept[NAME], all);
        // And what comes after, also when another recorder goes on.
        let all = format!("{all}{READ}{END}");
        std::fs::write(&path, &all).unwrap();
        let mut again = Sender::new(d.path().into());
        assert_eq!(round(&mut again, &mut f).unwrap(), 2);
        assert!(f.kept.len() == 1 && f.kept[NAME] == all);
        assert!(!again.news("2026-12-25"));
    }

    #[test]
    fn a_recording_that_the_server_has_a_part_of_goes_on_to_its_end() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join(NAME), format!("{READ}{END}")).unwrap();
        let (mut s, mut f) = (Sender::new(d.path().into()), Fake::default());
        f.kept.insert(NAME.into(), READ.into());
        assert_eq!(round(&mut s, &mut f).unwrap(), 1);
        assert_eq!(f.kept[NAME], format!("{READ}{END}"));
    }

    #[test]
    fn no_line_leaves_after_the_plan_ended() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join(NAME);
        std::fs::write(&path, MAY).unwrap();
        let (mut s, mut f) = (Sender::new(d.path().into()), Fake::default());
        assert_eq!(round(&mut s, &mut f).unwrap(), 1);
        // The workspace goes to Free while the agent works, and nobody told the recorder.
        std::fs::write(&path, format!("{MAY}{READ}")).unwrap();
        (f.refuse, f.said) = (Some(403), "plan-feature".into());
        let mut bodies = 0;
        let e = s.round("2026-12-25", &mut |p, b| {
            bodies += usize::from(b.is_some());
            f.ask(p, b)
        });
        assert!(e.unwrap_err().to_string().contains("plan"));
        assert_eq!(bodies, 0);
        // The same for the word that one was cut off or changed.
        s.cut.insert(NAME.into());
        replaced(&path);
        let e = s.round("2026-12-25", &mut |p, b| {
            bodies += usize::from(b.is_some());
            f.ask(p, b)
        });
        assert!(e.is_err() && bodies == 0);
        names(&REPLACED).retain(|p| *p != path);
    }

    #[test]
    fn of_a_recording_that_stays_here_only_what_was_done_to_it_is_told() {
        let d = tempfile::tempdir().unwrap();
        let at = |n: u8| format!("2026-12-25T10000{n}-stays-1.jsonl");
        let (cut, gone, over, forged) = (at(1), at(2), at(3), at(4));
        for name in [&cut, &gone, &forged] {
            std::fs::write(d.path().join(name), READ).unwrap();
        }
        std::fs::write(d.path().join(&over), format!("{READ}{END}")).unwrap();
        let (mut s, mut f) = (Sender::new(d.path().into()), Fake::default());
        s.cut.insert(cut.clone());
        round(&mut s, &mut f).unwrap();
        assert_eq!(f.cut, [cut.as_str()]);
        assert!(f.kept.is_empty() && !s.news("2026-12-25"));
        // One that is over may be deleted. One that an agent still works in may not, and none may be changed.
        for name in [&gone, &over] {
            std::fs::remove_file(d.path().join(name)).unwrap();
        }
        replaced(&d.path().join(&forged));
        assert!(s.news("2026-12-25"));
        round(&mut s, &mut f).unwrap();
        let told: Vec<_> = f
            .kept
            .iter()
            .map(|(n, l)| (n.as_str(), l.as_str()))
            .collect();
        assert_eq!(told, [(gone.as_str(), ""), (forged.as_str(), "")]);
        assert!(!s.news("2026-12-25"));
    }

    #[test]
    fn one_that_stays_here_and_is_cut_short_is_told_and_its_file_is_not_the_first_to_go() {
        let d = tempfile::tempdir().unwrap();
        let name = "2026-12-25T100001-stays-1.jsonl";
        let path = d.path().join(name);
        std::fs::write(&path, format!("{READ}{READ}{END}")).unwrap();
        let (mut s, mut f) = (Sender::new(d.path().into()), Fake::default());
        round(&mut s, &mut f).unwrap();
        assert!(f.kept.is_empty());
        std::fs::write(&path, format!("{READ}{END}")).unwrap();
        assert!(s.news("2026-12-25"));
        round(&mut s, &mut f).unwrap();
        // Its name, and no line.
        let told: Vec<_> = f.kept.iter().collect();
        assert_eq!(told, [(&name.to_owned(), &String::new())]);
        assert!(!s.news("2026-12-25"));
        // This computer has the only copy.
        let server = Server {
            url: String::new(),
            since: "2026-12-25".into(),
            file: d.path().join(FILE),
        };
        let size = std::fs::metadata(&path).unwrap().len();
        assert_eq!(copy(Some(&server), &path, size), Copy::None);
    }

    #[test]
    fn looking_through_what_stays_here_is_no_word_from_the_server() {
        let d = tempfile::tempdir().unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        Server::write(d.path(), &url, "lsrec_abc").unwrap();
        let path = d.path().join("9999-x.jsonl");
        std::fs::write(&path, READ).unwrap();
        let sending = start(d.path().into(), false);
        assert!(!one(&listener, &mut Fake::default()));
        let sent = || State::read(d.path()).sent;
        let until = Instant::now() + Duration::from_secs(10);
        while sent().is_none() {
            assert!(Instant::now() < until, "the answer is not noted");
            std::thread::sleep(Duration::from_millis(10));
        }
        // From here on nobody answers, and nobody is asked.
        drop(listener);
        std::fs::remove_file(d.path().join(STATE)).unwrap();
        std::fs::write(&path, format!("{READ}{READ}")).unwrap();
        sending.finish();
        assert_eq!(State::read(d.path()), State::default());
    }

    /// A recording with these rows, one second after each other, and its text.
    fn recorded(
        path: &Path,
        rows: &[(u32, Act)],
        end: bool,
    ) -> (Writer<impl Write + use<>>, String) {
        let mut w = Writer::create(path).unwrap();
        for (t, (pid, act)) in rows.iter().enumerate() {
            let (t, pid, act) = (
                1_798_700_000_000_000_000 + t as u64 * 1_000_000_000,
                *pid,
                act.clone(),
            );
            w.put(Row {
                t,
                pid,
                ppid: 0,
                linked: false,
                act,
            })
            .unwrap();
        }
        w.flush().unwrap();
        if end {
            w.finish(0).unwrap();
        }
        (w, std::fs::read_to_string(path).unwrap())
    }

    fn acts(rows: serde_json::Value) -> Vec<(u32, Act)> {
        let all = rows.as_array().unwrap().iter();
        all.map(|r| {
            (
                u32::try_from(r["pid"].as_u64().unwrap()).unwrap(),
                serde_json::from_value(r.clone()).unwrap(),
            )
        })
        .collect()
    }

    /// An agent (pid 1) that reads a secret with `cat` (pid 3) between much other work.
    fn work() -> Vec<(u32, Act)> {
        let mut all = acts(serde_json::json!([
            { "pid": 1, "do": "recording", "agent": "codex", "platform": "linux", "version": "1" },
            { "pid": 1, "do": "args", "args": ["codex"] },
        ]));
        let other = |n: usize| {
            (
                1,
                Act::Read {
                    path: format!("/p/src/{n}.rs"),
                },
            )
        };
        all.extend((0..50).map(other));
        all.extend(acts(serde_json::json!([
            { "pid": 1, "do": "start", "child": 3 },
            { "pid": 3, "do": "args", "args": ["cat", ".env"] },
            { "pid": 3, "do": "read", "path": "/p/.env" },
            { "pid": 3, "do": "secret_read", "path": "/p/.env", "program": "cat" },
            { "pid": 3, "do": "end", "code": 0 },
        ])));
        all.extend((50..100).map(other));
        all
    }

    fn takes_parts() -> Fake {
        Fake {
            parts: true,
            ..Fake::default()
        }
    }

    #[test]
    fn a_server_that_takes_parts_gets_what_is_about_the_secret_and_how_much_stays() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join(NAME);
        let (mut w, text) = recorded(&path, &work(), false);
        let (mut s, mut f) = (Sender::new(d.path().into()), takes_parts());
        assert!(s.news("2026-12-25"));
        // The recording, the agent, the program, its command, the read and its end.
        assert_eq!(round(&mut s, &mut f).unwrap(), 6);
        let kept = f.kept[NAME].clone();
        assert!(!kept.contains("/p/src/"), "{kept}");
        assert_eq!(counted(&kept), 57);
        // All but the lines that stand for others are the ones of the file.
        let of_file = kept.lines().filter(|l| !l.starts_with(STAYS));
        assert!(of_file.clone().all(|l| text.contains(l)) && of_file.count() == 6);
        // What does not matter is no news for the server.
        let calls = f.calls;
        w.put(row(1_798_700_999_000_000_000)).unwrap();
        w.flush().unwrap();
        assert!(s.news("2026-12-25"));
        assert_eq!(round(&mut s, &mut f).unwrap(), 0);
        assert!(!s.news("2026-12-25") && f.calls == calls);
        // A recorder that starts again sends nothing twice, and the last line goes with the number of all.
        w.finish(0).unwrap();
        let mut again = Sender::new(d.path().into());
        assert_eq!(round(&mut again, &mut f).unwrap(), 1);
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(counted(&f.kept[NAME]), text.lines().count() as u64);
        assert!(f.kept[NAME].starts_with(&kept));
        assert_eq!(round(&mut s, &mut f).unwrap(), 0);
        // The whole recording is only here, so it does not go before the others when there is no more room.
        assert_eq!(names(&ARRIVED)[d.path()][NAME].1, Copy::None);
    }

    #[test]
    fn what_was_written_to_the_agent_reaches_no_server_old_or_new() {
        let talk = |kind: &str| serde_json::json!({ "pid": 2, "do": kind, "agent": "codex", "session": "a", "chars": 9, "text": "our words" });
        let mut rows = acts(serde_json::json!([
            { "pid": 1, "do": "recording", "agent": "codex", "platform": "linux", "version": "1" },
            { "pid": 1, "do": "prompt", "agent": "codex", "session": "a", "chars": 9 },
            { "pid": 1, "do": "secret_read", "path": "/p/.env", "program": "cat" },
            talk("prompt"),
            talk("reply"),
        ]));
        rows.extend(work().into_iter().skip(1));
        for (parts, kept) in [(false, 3), (true, 2)] {
            let d = tempfile::tempdir().unwrap();
            let (_, text) = recorded(&d.path().join(NAME), &rows, true);
            let (mut s, mut f) = (all(d.path().into()), Fake::default());
            f.parts = parts;
            assert!(round(&mut s, &mut f).unwrap() >= kept);
            assert!(text.contains("our words") && !f.kept[NAME].contains("our words"));
            // Once the server takes parts, what came after the words goes too.
            (f.parts, s.asked) = (true, false);
            f.kept.clear();
            round(&mut s, &mut f).unwrap();
            let all = &f.kept[NAME];
            assert!(
                all.contains("cat") && all.contains("\"summary\"") && !all.contains("our words")
            );
        }
    }

    #[test]
    fn a_recording_without_a_secret_stays_and_one_that_the_server_lost_is_sent_again() {
        let d = tempfile::tempdir().unwrap();
        let other = "2026-12-25T100001-x-1.jsonl";
        recorded(&d.path().join(NAME), &work(), true);
        recorded(&d.path().join(other), &work()[..40], true);
        let (mut s, mut f) = (Sender::new(d.path().into()), takes_parts());
        round(&mut s, &mut f).unwrap();
        assert_eq!(f.kept.keys().collect::<Vec<_>>(), [NAME]);
        let was = f.kept.clone();
        // It was emptied there. The daily question tells.
        f.kept.clear();
        s.asked = false;
        round(&mut s, &mut f).unwrap();
        assert_eq!(f.kept, was);
    }

    #[test]
    fn a_server_that_learns_to_take_parts_and_was_emptied_gets_only_those() {
        let d = tempfile::tempdir().unwrap();
        let mut rows = work();
        rows.extend(acts(serde_json::json!([
            { "pid": 1, "do": "may_send", "to": "192.0.2.1:443", "holds": ["/p/.env"] },
        ])));
        let (_w, text) = recorded(&d.path().join(NAME), &rows, false);
        let (mut s, mut f) = (Sender::new(d.path().into()), Fake::default());
        round(&mut s, &mut f).unwrap();
        assert_eq!(f.kept[NAME], text);
        (f.parts, s.asked) = (true, false);
        f.kept.clear();
        round(&mut s, &mut f).unwrap();
        assert!(!f.kept[NAME].contains("/p/src/") && f.kept[NAME].contains("may_send"));
        // And one that still has all of it gets nothing more until something matters.
        f.kept.insert(NAME.into(), text.clone());
        s.asked = false;
        round(&mut s, &mut f).unwrap();
        assert_eq!(f.kept[NAME], text);
    }

    /// 2027-01-01: the server was emptied while the one before it still answered, and whole recordings went to the new one.
    #[test]
    fn a_server_replaced_after_it_was_asked_gets_only_parts_from_the_next_line_on() {
        let d = tempfile::tempdir().unwrap();
        let sent = serde_json::json!([{ "pid": 1, "do": "may_send", "to": "192.0.2.1:443", "holds": ["/p/.env"] }]);
        let mut rows = work();
        rows.extend(acts(sent.clone()));
        let (mut w, text) = recorded(&d.path().join(NAME), &rows, false);
        let (mut s, mut f) = (Sender::new(d.path().into()), Fake::default());
        round(&mut s, &mut f).unwrap();
        assert_eq!(f.kept[NAME], text);
        // Emptied, and the old one answers once more: it gets all of it again.
        f.kept.clear();
        let mut t = 1_798_700_900_000_000_000;
        let mut put = || {
            for (pid, act) in acts(sent.clone()) {
                t += 1_000_000_000;
                let (ppid, linked) = (0, false);
                w.put(Row {
                    t,
                    pid,
                    ppid,
                    linked,
                    act,
                })
                .unwrap();
            }
            w.flush().unwrap();
        };
        put();
        round(&mut s, &mut f).unwrap();
        assert!(!s.parts && f.kept[NAME].contains("/p/src/"));
        // The new one takes over and has that. Nobody tells the recorder, which asks before its next line.
        f.parts = true;
        put();
        round(&mut s, &mut f).unwrap();
        assert!(s.parts && s.asked);
        // Once it is emptied again, only the parts come.
        f.kept.clear();
        put();
        round(&mut s, &mut f).unwrap();
        let kept = &f.kept[NAME];
        assert!(
            !kept.contains("/p/src/") && kept.contains("may_send"),
            "{kept}"
        );
    }

    #[test]
    fn nothing_goes_while_it_is_not_known_whether_the_server_takes_parts_now() {
        let d = tempfile::tempdir().unwrap();
        let (mut w, _) = recorded(&d.path().join(NAME), &work(), false);
        let (mut s, mut f) = (all(d.path().into()), Fake::default());
        round(&mut s, &mut f).unwrap();
        let was = f.kept.clone();
        w.put(row(1_798_700_999_000_000_000)).unwrap();
        w.flush().unwrap();
        for code in [429, 502, 503] {
            let said = s.round("2026-12-25", &mut |p, b| {
                assert!(b.is_none(), "{p}");
                if p.ends_with("&parts=true") {
                    return Ok((code, String::new()));
                }
                f.ask(p, b)
            });
            assert!(said.is_err());
        }
        assert_eq!(f.kept, was);
        // The one from before answers again, and gets what is left.
        assert_eq!(round(&mut s, &mut f).unwrap(), 1);
    }

    #[test]
    fn a_server_replaced_before_it_hears_of_an_interruption_hears_of_it_in_that_round() {
        let d = tempfile::tempdir().unwrap();
        recorded(&d.path().join(NAME), &work(), false);
        let (mut s, mut f) = (all(d.path().into()), Fake::default());
        round(&mut s, &mut f).unwrap();
        f.parts = true;
        // The recorder is being stopped, so this round is the last.
        s.cut.insert(NAME.into());
        round(&mut s, &mut f).unwrap();
        assert!(s.cut.is_empty() && f.cut == [NAME]);
    }

    #[test]
    fn what_was_changed_is_told_to_a_server_that_takes_parts() {
        for how in ["changed", "cut", "gone", "changed before a restart"] {
            let d = tempfile::tempdir().unwrap();
            let path = d.path().join(NAME);
            let (_w, text) = recorded(&path, &work(), false);
            let (mut s, mut f) = (Sender::new(d.path().into()), takes_parts());
            round(&mut s, &mut f).unwrap();
            let was = f.kept[NAME].clone();
            let lines: Vec<&str> = text.lines().collect();
            match how {
                "gone" => std::fs::remove_file(&path).unwrap(),
                "cut" => std::fs::write(&path, lines[..30].join("\n") + "\n").unwrap(),
                // With every hash right, and nothing in it that the server is still to get.
                "changed before a restart" => {
                    let mut rows = work();
                    rows.remove(7);
                    std::fs::remove_file(&path).unwrap();
                    recorded(&path, &rows, false);
                }
                _ => std::fs::write(&path, text.replace("/p/src/7.rs", "/p/src/8.rs") + "{}\n")
                    .unwrap(),
            }
            if how.ends_with("restart") {
                s = Sender::new(d.path().into());
            }
            assert!(s.news("2026-12-25"), "{how}");
            round(&mut s, &mut f).unwrap();
            assert!(s.far[NAME].over, "{how}");
            assert_eq!(f.kept[NAME], was);
            assert!(!s.news("2026-12-25"), "{how}");
        }
        // Nobody has anything of one that the power cut while it was written: no alarm, and the others go on.
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join(NAME), "\0\0\n").unwrap();
        let other = "2026-12-25T100001-x-1.jsonl";
        recorded(&d.path().join(other), &work(), true);
        let (mut s, mut f) = (Sender::new(d.path().into()), takes_parts());
        round(&mut s, &mut f).unwrap();
        assert_eq!(f.kept.keys().collect::<Vec<_>>(), [other]);
    }
}
