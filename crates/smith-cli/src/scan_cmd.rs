//! `smith scan [--staged | --since COMMIT | --history | --transcripts | --job-logs FOLDER | PATH]` (M4 task 3.1). Findings are `path:line: NAME`, with the
//! commit when commits were read; values are never printed.

use crate::input::Opts;
use crate::{Fail, scan_history, scan_transcripts, vault_cmds};
use clap::Args;
use ls_core::ExitCode;
use ls_hooks::ignore::Ignore;
use ls_hooks::rules::Confidence;
use ls_ipc::{Client, Request, Response};
use ls_redact::{Redactor, Secret};
use serde_json::json;
use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::process::Command;
use zeroize::Zeroizing;

/// Larger files are skipped (same bound as the daemon's `scan_path`).
const MAX_FILE: usize = 2 << 20;
/// Vault values shorter than this match ordinary text (same bound as the daemon).
const MIN_LEN: usize = 8;
/// Largest text sent to the daemon in one request (frames are capped at 1 MiB).
const CHUNK: usize = 128 << 10;
/// How much two pieces of a line longer than that share, so a value at the edge is whole in one of them.
const OVERLAP: usize = 32 << 10;

/// The least sure finding to show.
#[derive(clap::ValueEnum, Clone, Copy, PartialEq, Eq)]
pub enum Least {
    /// Only formats that nothing else has.
    High,
    /// And values that look like a secret beside a name that says so.
    Medium,
    /// And likely samples: weak passwords, and values in tests and documentation.
    Low,
}

impl Least {
    fn shows(self, c: Confidence) -> bool {
        c >= match self {
            Least::High => Confidence::High,
            Least::Medium => Confidence::Medium,
            Least::Low => Confidence::Low,
        }
    }
}

/// The word for `c` in what we print.
fn word(c: Confidence) -> &'static str {
    match c {
        Confidence::High => "high",
        Confidence::Medium => "medium",
        Confidence::Low => "low",
    }
}

#[derive(Args)]
pub struct ScanArgs {
    /// Scan the files staged for commit (the pre-commit hook uses this).
    #[arg(long, conflicts_with = "path")]
    pub staged: bool,
    /// Scan what the commits after this one added (a commit, branch or tag).
    #[arg(long, value_name = "COMMIT", conflicts_with_all = ["staged", "history", "path"])]
    pub since: Option<String>,
    /// Scan what every commit on every branch added: a key removed later is still in the history.
    #[arg(long, conflicts_with_all = ["staged", "path"])]
    pub history: bool,
    /// Scan what coding agents wrote down of their sessions on this computer (Claude Code and Codex). Nothing is sent.
    #[arg(long, conflicts_with_all = ["staged", "since", "history", "report", "path"])]
    pub transcripts: bool,
    /// Scan the logs of CI jobs: a folder with a `<job>.log` for each, as GitHub gives them.
    #[arg(long, value_name = "FOLDER", conflicts_with_all = ["staged", "since", "history", "transcripts", "path"])]
    pub job_logs: Option<PathBuf>,
    /// Use only the built-in key-format rules; do not open the vault.
    #[arg(long)]
    pub no_vault: bool,
    /// How sure a finding must be. A vault value is always shown.
    #[arg(long, value_enum, default_value = "medium", value_name = "LEVEL")]
    pub confidence: Least,
    /// Fail only on findings this sure; less sure ones are shown all the same (default: fail on everything shown).
    #[arg(long, value_enum, value_name = "LEVEL")]
    pub fail_on: Option<Least>,
    /// In a GitHub Actions job of a repository added under Security > Sources: tell the workspace where keys were found
    /// (the source's handle, `lscan_...`). The server never sees a key. The vault is not opened. A scan of new commits
    /// that finds nothing sends nothing.
    #[arg(
        long,
        value_name = "SOURCE",
        conflicts_with_all = ["staged", "path"],
        requires = "control_plane_url"
    )]
    pub report: Option<String>,
    /// Send the found keys along, sealed to the workspace's key with this SHA-256, so its gateway can tell which stored
    /// secret each one is. The console writes it into the workflow. Without it, or when the server has another key, no
    /// key leaves the job.
    #[arg(long, value_name = "SHA256", requires = "report")]
    pub seal_key: Option<String>,
    /// The server to report to (`https`, or `http` on loopback only).
    #[arg(long, env = ls_connector::CONTROL_PLANE_ENV)]
    pub control_plane_url: Option<String>,
    /// File or directory to scan (default: the current directory).
    pub path: Option<PathBuf>,
}

#[derive(PartialEq, Eq, PartialOrd, Ord, Clone)]
pub struct Finding {
    pub path: String,
    /// 1-based; 0 when a value spans lines and could not be placed.
    pub line: usize,
    pub name: String,
    pub vault: bool,
    /// How sure it is a live secret.
    pub confidence: Confidence,
    /// The commit that added it, when commits were scanned.
    pub commit: Option<String>,
    /// The agent whose transcript it is in, when transcripts were scanned.
    pub agent: Option<&'static str>,
}

/// A finding with what was found. It leaves this process only sealed to the workspace's key; what
/// the server sees is a fingerprint. No `Debug`.
struct Found {
    finding: Finding,
    /// From the top of the repository.
    within: String,
    /// Empty for a vault value: those are never reported.
    value: Zeroizing<Vec<u8>>,
}

pub(crate) enum Source {
    Redactor(Redactor),
    Daemon {
        client: Client,
        /// Whether the user was told that it stopped answering.
        warned: bool,
    },
    None,
}

fn fail(msg: String) -> Fail {
    Fail(ExitCode::Failure, msg)
}

/// Daemon when it is running and unlocked, else the vault opened directly (prompts unless
/// `--passphrase-stdin`), else nothing when there is no vault.
fn source(o: &Opts, no_vault: bool) -> Result<Source, Fail> {
    if no_vault {
        return Ok(Source::None);
    }
    if let Ok(mut c) = Client::connect_default()
        && matches!(
            c.call(&Request::ScanText {
                text: String::new()
            }),
            Ok(Response::Keys { .. })
        )
    {
        return Ok(Source::Daemon {
            client: c,
            warned: false,
        });
    }
    if !ls_vault::exists(&vault_cmds::dir()) {
        return Ok(Source::None);
    }
    let _ = ls_platform::disable_core_dumps();
    let v = vault_cmds::unlock(o)?;
    let mut all = Vec::new();
    for m in v.list_secrets(None, None).map_err(vault_cmds::fail)? {
        let val = v
            .get_secret(&m.project, &m.environment, &m.name)
            .map_err(vault_cmds::fail)?;
        if val.expose().len() >= MIN_LEN {
            all.push(Secret::new(m.name, val.expose()));
        }
    }
    Ok(Source::Redactor(Redactor::new(&all)))
}

fn line_of(data: &[u8], off: usize) -> usize {
    data[..off.min(data.len())]
        .iter()
        .filter(|b| **b == b'\n')
        .count()
        + 1
}

impl Source {
    /// Vault key names found in `data`, with their 1-based line.
    fn vault_hits(&mut self, data: &[u8]) -> Vec<(usize, String)> {
        match self {
            Source::None => vec![],
            Source::Redactor(r) => r
                .find(data)
                .into_iter()
                .map(|(n, off)| (line_of(data, off), n.to_string()))
                .collect(),
            Source::Daemon { client, warned } => in_pieces(data, |bytes| {
                let text = String::from_utf8_lossy(bytes).into_owned();
                if let Ok(Response::Keys { keys }) = client.call(&Request::ScanText { text }) {
                    return keys;
                }
                if !std::mem::replace(warned, true) {
                    eprintln!(
                        "smith: the vault was locked or stopped answering, so not all text was compared with its values"
                    );
                }
                vec![]
            }),
        }
    }
}

/// The names `ask` finds in `data`, with their line. `ask` gets at most [`CHUNK`] bytes at once: whole lines, and then
/// each line of a piece with a hit by itself, to place it. A longer line goes in pieces that overlap.
/// shortcut: a value split over lines is reported at the piece's first line, and missed over a piece's edge.
fn in_pieces(data: &[u8], mut ask: impl FnMut(&[u8]) -> Vec<String>) -> Vec<(usize, String)> {
    let line_end = |from: usize| {
        let rest = data[from..].iter().position(|b| *b == b'\n');
        rest.map_or(data.len(), |i| from + i + 1)
    };
    let mut out = Vec::new();
    let (mut start, mut line) = (0, 1);
    while start < data.len() {
        let mut end = line_end(start);
        if end - start > CHUNK {
            let mut keys = Vec::new();
            let mut from = start;
            loop {
                let to = end.min(from + CHUNK);
                keys.extend(ask(&data[from..to]));
                if to == end {
                    break;
                }
                from = to - OVERLAP;
            }
            keys.sort_unstable();
            keys.dedup();
            out.extend(keys.into_iter().map(|k| (line, k)));
            line += 1;
            start = end;
            continue;
        }
        while end < data.len() {
            let next = line_end(end);
            if next - start > CHUNK {
                break;
            }
            end = next;
        }
        let chunk = &data[start..end];
        let keys = ask(chunk);
        if !keys.is_empty() {
            let mut placed = false;
            for (i, l) in chunk.split_inclusive(|b| *b == b'\n').enumerate() {
                for k in ask(l) {
                    out.push((line + i, k));
                    placed = true;
                }
            }
            if !placed {
                out.extend(keys.into_iter().map(|k| (line, k)));
            }
        }
        line += chunk.iter().filter(|b| **b == b'\n').count();
        start = end;
    }
    out
}

/// Binary (NUL in the first 8 KiB) or oversized content is not scanned.
fn scannable(data: &[u8]) -> bool {
    data.len() <= MAX_FILE && !data[..data.len().min(8192)].contains(&0)
}

/// The part of a hit that is the secret: some formats are a whole connection string (`scheme://user:password@host`,
/// `Endpoint=...;SharedAccessKey=...`) or `user:password`, and the rest of it names a host or an account.
fn credential(text: &[u8], at: Range<usize>) -> Range<usize> {
    let value = &text[at.clone()];
    let find = |b: u8, from: usize| value[from..].iter().position(|c| *c == b).map(|i| from + i);
    let part = if let Some(scheme) = value.windows(3).position(|w| w == b"://")
        && let Some(end) = value.iter().rposition(|c| *c == b'@')
        && let Some(colon) = find(b':', scheme + 3).filter(|c| *c < end)
    {
        colon + 1..end
    } else if value.contains(&b';') {
        // The longest field of the string.
        let mut from = 0;
        let mut longest = 0..0;
        for field in value.split(|c| *c == b';') {
            let start = field.iter().position(|c| *c == b'=').map_or(0, |i| i + 1);
            let is_address = field.windows(3).any(|w| w == b"://");
            if !is_address && field.len() - start > longest.len() {
                longest = from + start..from + field.len();
            }
            from += field.len() + 1;
        }
        longest
    } else {
        find(b':', 0).map_or(0, |i| i + 1)..value.len()
    };
    at.start + part.start..at.start + part.end
}

/// Documentation-style tokens (`AKIAXXXX...`, `xoxb-your-token`) in `.env.example` and READMEs.
/// shortcut: a word list on the matched token, so a real key containing one is missed
/// (random keys essentially never do); tighten the rules in ls-hooks if this proves too loose.
fn placeholder(text: &[u8], at: &Range<usize>) -> bool {
    let key = credential(text, at.clone());
    let word = if key.end < at.end {
        0
    } else {
        text[key.end..]
            .iter()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
            .count()
    };
    let tok = String::from_utf8_lossy(&text[key.start..key.end + word]).to_ascii_lowercase();
    [
        "xxxx",
        "example",
        "your",
        "placeholder",
        "changeme",
        "redacted",
    ]
    .iter()
    .any(|w| tok.contains(w))
}

/// What was found, the same wherever it stands. The rule for private keys matches only the start of one, which many keys
/// share, and the lines of a key may be written with `\n` in place of each line break.
fn value(rule: &str, text: &str, at: &Range<usize>) -> Zeroizing<Vec<u8>> {
    if rule != "private-key" {
        return Zeroizing::new(text.as_bytes()[at.clone()].to_vec());
    }
    let rest = &text[at.start..];
    let end = rest.find("-----END").unwrap_or(at.len());
    let whole = Zeroizing::new(rest[..end].replace("\\n", ""));
    Zeroizing::new(whole.bytes().filter(|b| !b.is_ascii_whitespace()).collect())
}

/// Findings of one file, their lines counted from 1. `within`: the path from the folder of the ignore file.
fn scan_bytes(src: &mut Source, ignore: &Ignore, within: &str, data: &[u8]) -> Vec<Found> {
    if scannable(data) {
        find(src, ignore, within, data)
    } else {
        vec![]
    }
}

/// As [`scan_bytes`], for text that is known to be text, however long.
fn find(src: &mut Source, ignore: &Ignore, within: &str, data: &[u8]) -> Vec<Found> {
    let found = |line, name: &str, vault, confidence, value| Found {
        finding: Finding {
            path: within.into(),
            line,
            name: name.into(),
            vault,
            confidence,
            commit: None,
            agent: None,
        },
        within: within.into(),
        value,
    };
    let mut out: Vec<_> = src
        .vault_hits(data)
        .into_iter()
        .map(|(line, name)| found(line, &name, true, Confidence::High, Zeroizing::default()))
        .collect();
    let text = String::from_utf8_lossy(data);
    for hit in ls_hooks::rules::find(within, &text) {
        if (hit.rule != "private-key" && placeholder(text.as_bytes(), &hit.at))
            || ignore.covers(within, hit.rule)
        {
            continue;
        }
        out.push(found(
            line_of(text.as_bytes(), hit.at.start),
            hit.rule,
            false,
            hit.confidence,
            value(hit.rule, &text, &hit.at),
        ));
    }
    out
}

/// What commits added. One key in one file is one finding, at the commit that first added it: a line that only moved
/// would otherwise be found again in every commit that moved it. It is as sure as its surest place.
fn scan_commits(src: &mut Source, dir: &Path, since: Option<&str>) -> Result<Vec<Found>, Fail> {
    let commits = scan_history::commits(dir, since)?;
    let ignore = Ignore::load(&top(dir).unwrap_or_else(|| dir.to_owned()));
    let hasher = RandomState::new();
    let mut seen: HashMap<u64, usize> = HashMap::new();
    let mut out: Vec<Found> = Vec::new();
    scan_history::read(dir, &commits, MAX_FILE, |added| {
        for mut found in scan_bytes(src, &ignore, &added.path, &added.text) {
            let f = &mut found.finding;
            let at = f.line.saturating_sub(1);
            // What was found is kept only as a number made with a key of this run.
            let line = added
                .text
                .split(|b| *b == b'\n')
                .nth(at)
                .unwrap_or_default();
            let what = if found.value.is_empty() {
                line.trim_ascii()
            } else {
                found.value.as_slice()
            };
            let same = hasher.hash_one((&f.path, &f.name, what));
            if let Some(first) = seen.get(&same) {
                let sure = &mut out[*first].finding.confidence;
                *sure = f.confidence.max(*sure);
            } else {
                seen.insert(same, out.len());
                f.line = added.lines.get(at).copied().unwrap_or(0);
                f.commit = Some(added.commit.clone());
                out.push(found);
            }
        }
    })?;
    Ok(out)
}

/// Files of any length, such as transcripts and logs. They repeat what they saw, so one key in one file is one finding,
/// at its first place and as sure as its surest. `within`: the path the workspace knows the file by.
fn scan_long(
    src: &mut Source,
    file: &Path,
    kind: scan_transcripts::Kind,
    within: &str,
    agent: Option<&'static str>,
) -> Vec<Found> {
    let ignore = Ignore::default();
    let hasher = RandomState::new();
    let mut out: Vec<Found> = Vec::new();
    let mut seen: HashMap<u64, usize> = HashMap::new();
    let read = scan_transcripts::read(file, kind, |part| {
        // The path says nothing about how real a key in such a file is, so the rules get none.
        for mut found in find(src, &ignore, "", part.text.as_bytes()) {
            let f = &mut found.finding;
            let same = hasher.hash_one((&f.name, f.vault, found.value.as_slice()));
            if let Some(first) = seen.get(&same) {
                let sure = &mut out[*first].finding.confidence;
                *sure = f.confidence.max(*sure);
                continue;
            }
            seen.insert(same, out.len());
            let at = f.line.saturating_sub(1);
            f.line = part.lines.get(at).copied().unwrap_or(0);
            f.path = file.to_string_lossy().into_owned();
            f.agent = agent;
            found.within = within.into();
            out.push(found);
        }
    });
    if let Err(e) = read {
        eprintln!("smith: {} not read: {e}", file.display());
    }
    out
}

/// The files under `dir`, in order.
fn files_of(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    walk(dir, dir, &mut files);
    files.sort();
    files
}

/// What agents wrote down.
fn scan_agents(src: &mut Source) -> Vec<Found> {
    let mut out = Vec::new();
    for folder in scan_transcripts::folders() {
        for file in files_of(&folder.path) {
            if let Some(kind) = scan_transcripts::kind(&file) {
                out.extend(scan_long(src, &file, kind, "", Some(folder.agent)));
            }
        }
    }
    out
}

/// What the place of a finding in a job's log starts with; the job's name follows.
const JOB_LOG: &str = "job-log/";

/// The logs in `dir`, one `<job>.log` for each job. A log is no file of the repository, so its path says what it is.
fn scan_job_logs(src: &mut Source, dir: &Path) -> Result<Vec<Found>, Fail> {
    if !dir.is_dir() {
        return Err(Fail(
            ExitCode::NotFound,
            format!("{}: not a folder", dir.display()),
        ));
    }
    let mut out = Vec::new();
    for file in files_of(dir) {
        if file.extension().is_none_or(|e| e != "log") {
            continue;
        }
        let job = file.file_stem().unwrap_or_default().to_string_lossy();
        let within = format!("{JOB_LOG}{job}");
        for mut found in scan_long(src, &file, scan_transcripts::Kind::JobLog, &within, None) {
            found.finding.path.clone_from(&within);
            out.push(found);
        }
    }
    Ok(out)
}

/// The top folder of the repository `dir` is in.
fn top(dir: &Path) -> Option<PathBuf> {
    let out = git(dir, &["rev-parse", "--show-toplevel"])?;
    Some(PathBuf::from(String::from_utf8_lossy(&out).trim_end()))
}

fn git(dir: &Path, args: &[&str]) -> Option<Vec<u8>> {
    let o = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .ok()?;
    o.status.success().then_some(o.stdout)
}

fn nul_list(b: &[u8]) -> Vec<String> {
    b.split(|c| *c == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect()
}

fn walk(dir: &Path, rel: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let name = e.file_name();
        if name == ".git" {
            continue;
        }
        match e.file_type() {
            Ok(t) if t.is_dir() => walk(&e.path(), &rel.join(&name), out),
            Ok(t) if t.is_file() => out.push(rel.join(&name)),
            _ => {}
        }
    }
}

/// A finding as a note on its line in GitHub (a workflow command). A path can hold any character, so what could end the
/// command or start another one is escaped.
fn annotation(f: &Finding, fails: bool, log: bool) -> String {
    let text = |s: &str| {
        s.replace('%', "%25")
            .replace('\r', "%0D")
            .replace('\n', "%0A")
    };
    let property = |s: &str| text(s).replace(':', "%3A").replace(',', "%2C");
    let commit = f.commit.as_deref().map_or(String::new(), |c| {
        format!(" (commit {})", &c[..c.len().min(12)])
    });
    let level = if fails { "error" } else { "warning" };
    let what = if f.confidence == Confidence::High && log {
        "This is a key. Create a new one where it was issued and turn this one off: whoever can read the repository can \
         read its logs."
    } else if f.confidence == Confidence::High {
        "This is a key. Create a new one where it was issued and turn this one off: deleting the line leaves it in the \
         history."
    } else {
        "This looks like a secret. If it is one, replace it."
    };
    format!(
        "::{level} file={},line={},title={}::{}",
        property(&f.path),
        f.line.max(1),
        property(&format!("Secret scan: {}", f.name)),
        // The job's log shows only this part, so it names the rule too.
        text(&format!(
            "{}:{}: {}{commit}. {what}",
            f.path, f.line, f.name
        )),
    )
}

/// Reports `found` to the workspace and takes out what it leaves out or a user closed there. The outer error is one the
/// owner of the workflow has to fix; the inner one says why nothing was reported, and the scan stands without it.
/// `job_logs`: the findings stand in logs, where a path left out counts only when it names [`JOB_LOG`]. The others are
/// folders of the repository, and a job is often named like one (`test`, `docs`).
fn report(
    server: &str,
    source: &str,
    seal_key: Option<&str>,
    job_logs: bool,
    found: &mut Vec<Found>,
) -> Result<Result<ls_connector::ScanReported, String>, Fail> {
    let later = |e: ls_connector::Error| match e.kind {
        ls_connector::ErrorKind::Usage => Err(Fail::from(e)),
        ls_connector::ErrorKind::Failure => Ok(Err(e.message)),
    };
    let job = match ls_connector::scan_job(server, source, seal_key) {
        Ok(job) => job,
        Err(e) => return later(e),
    };
    if job.other_seal_key {
        eprintln!(
            "smith: the server's key is not the one this workflow names, so the found keys were not sent to be \
             compared with the stored secrets. If the workspace has a new key, copy the workflow again from Security > \
             Sources in the console"
        );
    }
    let mut left_out = job.ignore_paths.clone();
    if job_logs {
        left_out.retain(|p| p.trim_start_matches('/').starts_with(JOB_LOG));
    }
    let ignore = Ignore::paths(&left_out);
    found.retain(|f| {
        !job.rules_off.contains(&f.finding.name) && !ignore.covers(&f.within, &f.finding.name)
    });
    let prints: Vec<String> = found.iter().map(|f| job.fingerprint(&f.value)).collect();
    let mut keys: Vec<ls_connector::FoundKey> = Vec::new();
    let mut known: HashMap<&str, usize> = HashMap::new();
    let mut surest: Vec<Confidence> = Vec::new();
    for (f, print) in found.iter().zip(&prints) {
        if let Some(at) = known.get(print.as_str()) {
            keys[*at].finding.places += 1;
            // Named by its surest place: a key in a test can be in use elsewhere.
            if f.finding.confidence > surest[*at] {
                surest[*at] = f.finding.confidence;
                keys[*at].finding.confidence = word(f.finding.confidence);
            }
            continue;
        }
        known.insert(print, keys.len());
        surest.push(f.finding.confidence);
        let finding = ls_connector::ScanFinding {
            fingerprint: print.clone(),
            rule: f.finding.name.clone(),
            path: f.within.clone(),
            line: f.finding.line,
            commit: f.finding.commit.clone(),
            places: 1,
            confidence: word(f.finding.confidence),
        };
        keys.push(ls_connector::FoundKey {
            finding,
            value: f.value.clone(),
        });
    }
    let reported = match ls_connector::scan_report(server, source, &job, &keys) {
        Ok(r) => r,
        Err(e) => return later(e),
    };
    let mut prints = prints.iter();
    found.retain(|_| prints.next().is_some_and(|p| !reported.closed.contains(p)));
    match reported.stopped {
        Some(e) => later(e).map(|r| r.map_err(|why| format!("only a part was: {why}"))),
        None => Ok(Ok(reported)),
    }
}

pub fn run(o: &Opts, a: ScanArgs) -> Result<ExitCode, Fail> {
    let mut src = source(o, a.no_vault || a.report.is_some())?;
    let mut found = Vec::new();
    if a.history || a.since.is_some() {
        found = scan_commits(&mut src, Path::new("."), a.since.as_deref())?;
    } else if a.transcripts {
        found = scan_agents(&mut src);
    } else if let Some(dir) = &a.job_logs {
        found = scan_job_logs(&mut src, dir)?;
    } else if a.staged {
        let cwd = std::env::current_dir().map_err(|e| fail(e.to_string()))?;
        let ignore = Ignore::load(&top(&cwd).unwrap_or_else(|| cwd.clone()));
        let names = git(
            &cwd,
            &[
                "diff",
                "--cached",
                "--name-only",
                "-z",
                "--diff-filter=ACMR",
            ],
        )
        .ok_or_else(|| fail("cannot list staged files (not a git repository?)".into()))?;
        for n in nul_list(&names) {
            if let Some(data) = git(&cwd, &["show", &format!(":{n}")]) {
                found.extend(scan_bytes(&mut src, &ignore, &n, &data));
            }
        }
    } else {
        let root = a.path.unwrap_or_else(|| PathBuf::from("."));
        let meta = std::fs::symlink_metadata(&root)
            .map_err(|e| Fail(ExitCode::NotFound, format!("{}: {e}", root.display())))?;
        let folder = if meta.is_file() {
            root.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."))
        } else {
            root.as_path()
        };
        let ignore = Ignore::load(&top(folder).unwrap_or_else(|| folder.to_owned()));
        // From the top of the repository to `folder`: the ignore file counts from there.
        let prefix = git(folder, &["rev-parse", "--show-prefix"])
            .map(|p| String::from_utf8_lossy(&p).trim_end().to_owned())
            .unwrap_or_default();
        let mut files: Vec<PathBuf> = Vec::new();
        if meta.is_file() {
            files.extend(root.file_name().map(PathBuf::from));
        } else if let Some(l) = git(&root, &["ls-files", "-co", "--exclude-standard", "-z"]) {
            files = nul_list(&l).into_iter().map(PathBuf::from).collect();
        } else {
            walk(&root, Path::new(""), &mut files);
        }
        for rel in files {
            let full = folder.join(&rel);
            // Regular files only: no symlinks, FIFOs or devices.
            if !std::fs::symlink_metadata(&full).is_ok_and(|m| m.is_file()) {
                continue;
            }
            let Ok(data) = std::fs::read(&full) else {
                continue;
            };
            let within = format!("{prefix}{}", rel.to_string_lossy());
            let shown = if folder == Path::new(".") { rel } else { full };
            let shown = shown.to_string_lossy();
            found.extend(
                scan_bytes(&mut src, &ignore, &within, &data)
                    .into_iter()
                    .map(|mut f| {
                        f.finding.path = shown.to_string();
                        f
                    }),
            );
        }
    }
    let all = found.len();
    // What can fail the scan is always shown.
    found.retain(|f| {
        let sure = f.finding.confidence;
        a.confidence.shows(sure) || a.fail_on.is_some_and(|least| least.shows(sure))
    });
    let hidden = all - found.len();
    // A scan of new commits or of logs that finds nothing changes nothing the workspace knows.
    let only_new = a.since.is_some() || a.job_logs.is_some();
    let mut reported = None;
    let mut refused = None;
    if let (Some(source), Some(server)) = (&a.report, &a.control_plane_url)
        && !(only_new && found.is_empty())
    {
        match report(
            server,
            source,
            a.seal_key.as_deref(),
            a.job_logs.is_some(),
            &mut found,
        ) {
            Ok(Ok(r)) => reported = Some(r),
            Ok(Err(why)) => eprintln!("smith: not reported: {why}"),
            Err(e) => refused = Some(e),
        }
    }
    let mut found: Vec<Finding> = found.into_iter().map(|f| f.finding).collect();
    found.sort();
    found.dedup();
    let fails = |f: &Finding| a.fail_on.is_none_or(|least| least.shows(f.confidence));
    let failing = found.iter().filter(|f| fails(f)).count();
    let on_github =
        a.report.is_some() && std::env::var("GITHUB_ACTIONS").is_ok_and(|v| v == "true");
    if o.json {
        let rows: Vec<_> = found
            .iter()
            .map(|f| {
                let k = if f.vault { "key" } else { "rule" };
                let mut row = json!({ "path": f.path, "line": f.line, k: f.name });
                if !f.vault {
                    row["confidence"] = json!(word(f.confidence));
                }
                if let Some(c) = &f.commit {
                    row["commit"] = json!(c);
                }
                if let Some(agent) = f.agent {
                    row["agent"] = json!(agent);
                }
                row
            })
            .collect();
        let mut answer = json!({ "clean": found.is_empty(), "findings": rows, "hidden": hidden });
        if a.report.is_some() {
            answer["reported"] = json!(
                reported
                    .as_ref()
                    .map(|r| json!({ "new": r.new, "open": r.open }))
            );
        }
        println!("{answer}");
    } else {
        for f in &found {
            if on_github {
                println!("{}", annotation(f, fails(f), a.job_logs.is_some()));
                continue;
            }
            let commit = f
                .commit
                .as_deref()
                .map(|c| format!(" (commit {})", &c[..c.len().min(12)]));
            println!(
                "{}:{}: {}{}",
                f.path,
                f.line,
                f.name,
                commit.unwrap_or_default()
            );
        }
        if !found.is_empty() {
            let next = if a.transcripts {
                "Replace each key where it was issued: the agent has already seen it."
            } else if a.job_logs.is_some() {
                "Replace each key where it was issued: whoever can read the repository can read its logs."
            } else {
                "Remove them or move them into the vault."
            };
            eprintln!(
                "smith: {} finding(s); values are not shown. {next}",
                found.len()
            );
        }
        if failing < found.len() {
            eprintln!(
                "smith: {} of them not sure enough to fail the scan.",
                found.len() - failing
            );
        }
        if hidden > 0 {
            eprintln!(
                "smith: {hidden} less sure finding(s) not shown. See them with --confidence low."
            );
        }
    }
    if let Some(r) = reported.filter(|_| !o.json) {
        eprintln!(
            "smith: reported to the workspace: {} new, {} open in this repository",
            r.new, r.open
        );
    }
    if let Some(e) = refused {
        return Err(e);
    }
    Ok(if failing == 0 {
        ExitCode::Ok
    } else {
        ExitCode::Failure
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_cannot_end_a_note_or_start_another_command() {
        let f = Finding {
            path: "a%\r\n::add-mask::b,c".into(),
            line: 0,
            name: "github-token".into(),
            vault: false,
            confidence: Confidence::High,
            commit: None,
            agent: None,
        };
        let note = annotation(&f, true, false);
        assert_eq!(note.lines().count(), 1, "{note}");
        assert!(
            note.starts_with("::error file=a%25%0D%0A%3A%3Aadd-mask%3A%3Ab%2Cc,line=1,title="),
            "{note}"
        );
    }

    #[test]
    fn a_private_key_is_the_whole_of_it_however_it_is_written() {
        let start = concat!("-----BEGIN PRIV", "ATE KEY-----");
        let end = concat!("-----END PRIV", "ATE KEY-----");
        let same = "M".repeat(64);
        let of = |text: String| {
            let hit = ls_hooks::rules::find("a", &text).remove(0);
            assert_eq!(hit.rule, "private-key");
            value(hit.rule, &text, &hit.at)
        };
        let file = of(format!("{start}\n{same}\nfirst\n{end}\n"));
        assert_eq!(
            *file,
            *of(format!("K=\"{start}\\n{same}\\nfirst\\n{end}\""))
        );
        assert_ne!(*file, *of(format!("{start}\n{same}\nsecond\n{end}\n")));
    }

    #[test]
    fn a_placeholder_is_looked_for_in_the_secret_not_around_it() {
        for (hit, sample) in [
            (
                "mongodb+srv://admin:Zt7-kQ2mLw9@yourshop.example.net/app",
                false,
            ),
            ("mongodb+srv://admin:your-password@shop.net/app", true),
            (
                "Endpoint=sb://example.net/;SharedAccessKeyName=yours;SharedAccessKey=Zt7kQ2mLw9Zt7kQ2mLw9=",
                false,
            ),
            (
                "Endpoint=sb://shop.net/;SharedAccessKeyName=a;SharedAccessKey=placeholder-key-here",
                true,
            ),
            ("example-user:Zt7kQ2mLw9", false),
            ("dckr_pat_example7Kq2mLw9", true),
        ] {
            assert_eq!(
                placeholder(hit.as_bytes(), &(0..hit.len())),
                sample,
                "{hit}"
            );
        }
    }

    #[test]
    fn a_value_is_found_beside_and_inside_a_line_of_any_length() {
        const VALUE: &[u8] = b"correct-horse-battery";
        let long = |at: usize| {
            let mut line = vec![b'a'; 2 << 20];
            line[at..at + VALUE.len()].copy_from_slice(VALUE);
            line
        };
        let look = |data: &[u8]| {
            in_pieces(data, |piece| {
                assert!(piece.len() <= CHUNK);
                let hit = piece.windows(VALUE.len()).any(|w| w == VALUE);
                hit.then(|| "KEY".to_owned()).into_iter().collect()
            })
        };
        // The second place is on the edge of the first piece.
        for at in [0, CHUNK - 5, (2 << 20) - VALUE.len()] {
            let data = [b"one\ntwo ", VALUE, b"\n", &long(at), b"\nfour\n", VALUE].concat();
            let lines: Vec<_> = look(&data).into_iter().map(|(line, _)| line).collect();
            assert_eq!(lines, [2, 3, 5]);
        }
        assert!(look(b"").is_empty());
    }
}
