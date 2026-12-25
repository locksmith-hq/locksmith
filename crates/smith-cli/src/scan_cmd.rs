//! `smith scan [--staged | --since COMMIT | --history | PATH]` (M4 task 3.1). Findings are `path:line: NAME`, with the
//! commit when commits were read; values are never printed.

use crate::input::Opts;
use crate::{Fail, scan_history, vault_cmds};
use clap::Args;
use ls_core::ExitCode;
use ls_hooks::ignore::Ignore;
use ls_hooks::rules::Confidence;
use ls_ipc::{Client, Request, Response};
use ls_redact::{Redactor, Secret};
use serde_json::json;
use std::collections::HashSet;
use std::hash::{BuildHasher, RandomState};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Larger files are skipped (same bound as the daemon's `scan_path`).
const MAX_FILE: usize = 2 << 20;
/// Vault values shorter than this match ordinary text (same bound as the daemon).
const MIN_LEN: usize = 8;
/// Largest text sent to the daemon in one request (frames are capped at 1 MiB, JSON-escaped).
const CHUNK: usize = 128 << 10;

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
    /// Use only the built-in key-format rules; do not open the vault.
    #[arg(long)]
    pub no_vault: bool,
    /// How sure a finding must be. A vault value is always shown.
    #[arg(long, value_enum, default_value = "medium", value_name = "LEVEL")]
    pub confidence: Least,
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
}

pub(crate) enum Source {
    Redactor(Redactor),
    Daemon(Client),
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
        return Ok(Source::Daemon(c));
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
            Source::Daemon(c) => {
                let mut ask = |bytes: &[u8]| -> Vec<String> {
                    let text = String::from_utf8_lossy(bytes).into_owned();
                    match c.call(&Request::ScanText { text }) {
                        Ok(Response::Keys { keys }) => keys,
                        _ => vec![],
                    }
                };
                let mut out = Vec::new();
                // Chunks of whole lines; a chunk with a hit is re-asked line by line to place
                // it. shortcut: a value split over lines (or over a chunk edge) is reported at
                // the chunk's first line, and a single line over 128 KiB is sent as is.
                let (mut start, mut line) = (0, 1);
                while start < data.len() {
                    let mut end = start;
                    while end < data.len() && (end == start || end - start < CHUNK) {
                        end = data[end..]
                            .iter()
                            .position(|b| *b == b'\n')
                            .map_or(data.len(), |i| end + i + 1);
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
        }
    }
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

/// Findings of one file, their lines counted from 1. `within`: the path from the folder of the ignore file.
fn scan_bytes(src: &mut Source, ignore: &Ignore, within: &str, data: &[u8]) -> Vec<Finding> {
    if !scannable(data) {
        return vec![];
    }
    let finding = |line, name: &str, vault, confidence| Finding {
        path: within.into(),
        line,
        name: name.into(),
        vault,
        confidence,
        commit: None,
    };
    let mut out: Vec<_> = src
        .vault_hits(data)
        .into_iter()
        .map(|(line, name)| finding(line, &name, true, Confidence::High))
        .collect();
    let text = String::from_utf8_lossy(data);
    for hit in ls_hooks::rules::find(within, &text) {
        if (hit.rule != "private-key" && placeholder(text.as_bytes(), &hit.at))
            || ignore.covers(within, hit.rule)
        {
            continue;
        }
        out.push(finding(
            line_of(text.as_bytes(), hit.at.start),
            hit.rule,
            false,
            hit.confidence,
        ));
    }
    out
}

/// What commits added. One key in one file is one finding, at the commit that first added it: a line that only moved
/// would otherwise be found again in every commit that moved it.
fn scan_commits(src: &mut Source, dir: &Path, since: Option<&str>) -> Result<Vec<Finding>, Fail> {
    let commits = scan_history::commits(dir, since)?;
    let ignore = Ignore::load(&top(dir).unwrap_or_else(|| dir.to_owned()));
    let hasher = RandomState::new();
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    scan_history::read(dir, &commits, MAX_FILE, |added| {
        for mut f in scan_bytes(src, &ignore, &added.path, &added.text) {
            let at = f.line.saturating_sub(1);
            // The line is kept only as a number made with a key of this run.
            let line = added
                .text
                .split(|b| *b == b'\n')
                .nth(at)
                .unwrap_or_default();
            if seen.insert(hasher.hash_one((&f.path, &f.name, line.trim_ascii()))) {
                f.line = added.lines.get(at).copied().unwrap_or(0);
                f.commit = Some(added.commit.clone());
                out.push(f);
            }
        }
    })?;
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

pub fn run(o: &Opts, a: ScanArgs) -> Result<ExitCode, Fail> {
    let mut src = source(o, a.no_vault)?;
    let mut found = Vec::new();
    if a.history || a.since.is_some() {
        found = scan_commits(&mut src, Path::new("."), a.since.as_deref())?;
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
                    .map(|f| Finding {
                        path: shown.to_string(),
                        ..f
                    }),
            );
        }
    }
    found.sort();
    found.dedup();
    let all = found.len();
    found.retain(|f| a.confidence.shows(f.confidence));
    let hidden = all - found.len();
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
                row
            })
            .collect();
        println!(
            "{}",
            json!({ "clean": found.is_empty(), "findings": rows, "hidden": hidden })
        );
    } else {
        for f in &found {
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
            eprintln!(
                "smith: {} finding(s); values are not shown. Remove them or move them into the vault.",
                found.len()
            );
        }
        if hidden > 0 {
            eprintln!(
                "smith: {hidden} less sure finding(s) not shown. See them with --confidence low."
            );
        }
    }
    Ok(if found.is_empty() {
        ExitCode::Ok
    } else {
        ExitCode::Failure
    })
}

#[cfg(test)]
mod tests {
    use super::placeholder;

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
}
