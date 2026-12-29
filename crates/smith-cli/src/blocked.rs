//! Tells the recorder of agent activity on this computer, where there is one, what the hook kept from an agent. One line
//! says when, in which conversation of the agent, and which file or credential by name: never a command, a value or what a file holds. Without a recorder
//! nothing is written.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const FILE: &str = "blocked.jsonl";
/// The recorder reads a line as it is written, so older ones are of no use.
const MOST_BYTES: u64 = 1 << 20;
const MOST_CHARS: usize = 1000;

/// Never fails: a note that cannot be written must not change what the agent is answered.
pub fn note(what: &str, conversation: Option<&str>) {
    if let Some(folder) = folder().filter(|f| f.is_dir()) {
        let _ = add(&folder, what, conversation);
    }
}

fn add(folder: &Path, what: &str, conversation: Option<&str>) -> std::io::Result<()> {
    let what: String = what
        .chars()
        .filter(|c| !c.is_control())
        .take(MOST_CHARS)
        .collect();
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64);
    // As the recorder writes its own lines.
    let line = serde_json::json!({
        "t": t,
        "pid": std::process::id(),
        "ppid": parent(),
        "do": "secret_read",
        "path": what,
        "refused": true,
        "by": "Locksmith",
        "session": conversation.unwrap_or(""),
    });
    let path = folder.join(FILE);
    let long = path.metadata().is_ok_and(|m| m.len() > MOST_BYTES);
    let mut o = std::fs::OpenOptions::new();
    if long {
        o.write(true).truncate(true);
    } else {
        o.append(true).create(true);
    }
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    // In one write, so that two hooks at once do not mix their lines.
    o.open(path)?.write_all(format!("{line}\n").as_bytes())
}

fn parent() -> u32 {
    #[cfg(unix)]
    return std::os::unix::process::parent_id();
    #[cfg(not(unix))]
    0
}

/// Where the recorder has the agents' hooks write. It makes the folder.
fn folder() -> Option<PathBuf> {
    let set = |name: &str| {
        std::env::var_os(name)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    if let Some(p) = set("LOCKSMITH_RECORDINGS") {
        return Some(p.join("calls"));
    }
    let home = set(if cfg!(windows) { "USERPROFILE" } else { "HOME" })?;
    Some(home.join(if cfg!(target_os = "macos") {
        "Library/Application Support/Locksmith/calls"
    } else if cfg!(windows) {
        r"AppData\Local\Locksmith\calls"
    } else {
        ".local/state/locksmith/calls"
    }))
}
