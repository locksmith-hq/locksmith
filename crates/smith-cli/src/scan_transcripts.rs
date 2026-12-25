//! What coding agents wrote down of their sessions on this computer, for `smith scan --transcripts`. A key an agent read
//! or printed stays there in clear text long after the session. Nothing of a transcript leaves this process.

use serde_json::Value;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

/// The most text handed over at once.
const PART: usize = 1 << 20;

/// Fields that hold no words of a session: pictures, and text only the model's maker can open.
const SKIPPED: [&str; 3] = ["data", "signature", "encrypted_content"];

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

/// Hands over the text of the transcript at `path`, a part at a time. A record is never split over two parts.
pub fn read(path: &Path, mut each: impl FnMut(&Part)) -> std::io::Result<()> {
    let mut file = BufReader::new(std::fs::File::open(path)?);
    let mut part = Part::default();
    let mut line = Vec::new();
    for at in 1.. {
        line.clear();
        if file.read_until(b'\n', &mut line)? == 0 {
            break;
        }
        match serde_json::from_slice::<Value>(&line) {
            Ok(record) => part.read(at, "", &record),
            // The last line of a session that is still open can be half written.
            Err(_) => part.add(at, &String::from_utf8_lossy(&line)),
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
