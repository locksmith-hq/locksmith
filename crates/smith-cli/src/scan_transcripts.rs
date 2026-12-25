//! Files that a program wrote line by line and that can be of any length: what coding agents wrote down of their sessions
//! on this computer (`smith scan --transcripts`), where a key an agent read or printed stays in clear text long after the
//! session, and the logs of CI jobs (`--job-logs`).

use serde_json::Value;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

/// The most text handed over at once.
const PART: usize = 1 << 20;

/// Fields that hold no words of a session: pictures, and text only the model's maker can open.
const SKIPPED: [&str; 3] = ["data", "signature", "encrypted_content"];

/// How a file is written.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// One JSON value per line.
    Transcript,
    /// GitHub's log of a job: a time before each line, and colours.
    JobLog,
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
    fn read(&mut self, at: usize, name: &str, value: &Value) {
        match value {
            Value::String(s) => {
                // The arguments of a tool call are often JSON written in a string.
                if s.starts_with(['{', '['])
                    && let Ok(inner @ (Value::Object(_) | Value::Array(_))) =
                        serde_json::from_str(s)
                {
                    self.read(at, name, &inner);
                } else if name.is_empty() || s.contains(char::is_whitespace) {
                    self.add(at, s);
                } else {
                    self.add(at, &format!("{name}: \"{s}\""));
                }
            }
            Value::Array(all) => all.iter().for_each(|v| self.read(at, name, v)),
            Value::Object(fields) => {
                for (name, v) in fields {
                    if !SKIPPED.contains(&name.as_str()) {
                        self.read(at, name, v);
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
pub fn read(path: &Path, format: Format, mut each: impl FnMut(&Part)) -> std::io::Result<()> {
    let mut file = BufReader::new(std::fs::File::open(path)?);
    let mut part = Part::default();
    let mut line = Vec::new();
    for at in 1.. {
        line.clear();
        if file.read_until(b'\n', &mut line)? == 0 {
            break;
        }
        if format == Format::JobLog {
            part.add(at, &log_line(&String::from_utf8_lossy(&line)));
        } else if let Ok(record) = serde_json::from_slice::<Value>(&line) {
            part.read(at, "", &record);
        } else {
            // The last line of a session that is still open can be half written.
            part.add(at, &String::from_utf8_lossy(&line));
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
