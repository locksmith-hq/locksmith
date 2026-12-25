//! Files that a program wrote line by line and that can be of any length: what coding agents wrote down of their sessions
//! on this computer (`smith scan --transcripts`), where a key an agent read or printed stays in clear text long after the
//! session, and the logs of CI jobs (`--job-logs`).

use serde_json::{Map, Value};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

/// The most text handed over at once.
const PART: usize = 1 << 20;

/// How a file is read.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// One JSON value per line.
    Records,
    /// The whole output of a tool, which Claude Code keeps beside the transcript when it is long.
    Output,
    /// GitHub's log of a job: a time before each line, and colours.
    JobLog,
}

/// How to read `file` of a transcript folder, or `None` when it holds nothing of a session.
pub fn kind(file: &Path) -> Option<Kind> {
    if file.extension().is_some_and(|e| e == "jsonl") {
        return Some(Kind::Records);
    }
    let folder = file.parent()?.file_name()?;
    (folder == "tool-results").then_some(Kind::Output)
}

/// Whether the field `name` of `record` holds no words of the session: a picture or a document in base64, or text that
/// only the model's maker can open. What a tool was given or answered can have fields of these names too, so only the
/// shapes an agent itself writes count.
fn is_opaque(record: &Map<String, Value>, name: &str) -> bool {
    let kind = record.get("type").and_then(Value::as_str);
    match name {
        "data" => match kind {
            Some("base64" | "redacted_thinking") => true,
            Some("image" | "audio") => record.contains_key("mimeType"),
            _ => false,
        },
        "signature" => kind == Some("thinking"),
        "encrypted_content" => true,
        _ => false,
    }
}

/// One agent's folder of transcripts.
pub struct Folder {
    pub agent: &'static str,
    pub path: PathBuf,
}

/// The transcript folders there are on this computer. Only agents that write one JSON value per line to a known folder.
pub fn folders() -> Vec<Folder> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let under = |var: &str, default: &str| {
        std::env::var_os(var)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| home.as_ref().map(|h| h.join(default)))
    };
    let claude = under("CLAUDE_CONFIG_DIR", ".claude");
    let codex = under("CODEX_HOME", ".codex");
    [
        ("claude-code", &claude, "projects"),
        ("codex", &codex, "sessions"),
        ("codex", &codex, "archived_sessions"),
    ]
    .into_iter()
    .filter_map(|(agent, root, name)| {
        let path = root.as_ref()?.join(name);
        path.is_dir().then_some(Folder { agent, path })
    })
    .collect()
}

/// The words of some records of a transcript, as plain text.
#[derive(Default)]
pub struct Part {
    pub text: String,
    /// The line in the file of each line of `text`.
    pub lines: Vec<usize>,
}

impl Part {
    fn add(&mut self, at: usize, text: &str) {
        for line in text.lines() {
            // A NUL would make the whole part look like a binary file.
            self.text
                .extend(line.chars().map(|c| if c == '\0' { ' ' } else { c }));
            self.text.push('\n');
            self.lines.push(at);
        }
    }

    /// Every string of `value`. A word is kept beside its field's name, which can be what says that it is a password.
    /// `quoted`: `value` was written in a string, so it is a tool's and not the agent's own record.
    fn read(&mut self, at: usize, name: &str, value: &Value, quoted: bool) {
        match value {
            Value::String(s) => {
                // The arguments of a tool call are often JSON written in a string.
                if s.starts_with(['{', '['])
                    && let Ok(inner @ (Value::Object(_) | Value::Array(_))) =
                        serde_json::from_str(s)
                {
                    self.read(at, name, &inner, true);
                } else if name.is_empty() || s.contains(char::is_whitespace) {
                    self.add(at, s);
                } else {
                    self.add(at, &format!("{name}: \"{s}\""));
                }
            }
            Value::Array(all) => all.iter().for_each(|v| self.read(at, name, v, quoted)),
            Value::Object(fields) => {
                for (name, v) in fields {
                    if quoted || !v.is_string() || !is_opaque(fields, name) {
                        self.read(at, name, v, quoted);
                    }
                }
            }
            _ => {}
        }
    }
}

/// A line of a job's log without its time and colours, either of which can stand in the middle of a key's text.
fn log_line(line: &str) -> String {
    let line = line.trim_start_matches('\u{feff}');
    let is_time = |s: &str| s.len() >= 20 && s.ends_with('Z') && s.as_bytes()[10] == b'T';
    let line = match line.split_once(' ') {
        Some((time, rest)) if is_time(time) => rest,
        _ => line,
    };
    let mut out = String::with_capacity(line.len());
    let mut rest = line.chars();
    while let Some(c) = rest.next() {
        if c != '\u{1b}' {
            out.push(c);
        } else if rest.as_str().starts_with('[') {
            // An escape sequence ends with a letter.
            rest.by_ref().find(char::is_ascii_alphabetic);
        }
    }
    out
}

/// Hands over the text of the file at `path`, a part at a time. A record is never split over two parts.
pub fn read(path: &Path, kind: Kind, mut each: impl FnMut(&Part)) -> std::io::Result<()> {
    let mut file = BufReader::new(std::fs::File::open(path)?);
    // A tool can also have answered with a picture or an archive.
    if kind == Kind::Output && file.fill_buf()?.contains(&0) {
        return Ok(());
    }
    let mut part = Part::default();
    let mut line = Vec::new();
    for at in 1.. {
        line.clear();
        if file.read_until(b'\n', &mut line)? == 0 {
            break;
        }
        let record = match kind {
            Kind::Records => serde_json::from_slice::<Value>(&line).ok(),
            Kind::Output | Kind::JobLog => None,
        };
        let text = || String::from_utf8_lossy(&line);
        match record {
            Some(record) => part.read(at, "", &record, false),
            None if kind == Kind::JobLog => part.add(at, &log_line(&text())),
            // The last line of a session that is still open can be half written.
            None => part.add(at, &text()),
        }
        if part.text.len() >= PART {
            each(&part);
            part = Part::default();
        }
    }
    if !part.text.is_empty() {
        each(&part);
    }
    Ok(())
}
