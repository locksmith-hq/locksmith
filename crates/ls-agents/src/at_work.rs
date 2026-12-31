//! Which Claude Code processes work now, as each writes down itself in `~/.claude/sessions/<pid>.json` when that changes.
//! No other agent says so in a place of its own.
//!
//! Beside those files are others with keys, which are never opened.

use std::io::Read;
use std::path::Path;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};

/// More than such a file ever has.
const MOST: u64 = 64 << 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Doing {
    /// It works on what the user asked.
    Works,
    /// It has answered. A command that it left running can still work.
    Rests,
    /// It stands still until the user allows or answers something, in the middle of a tool call.
    Asks,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AtWork {
    pub pid: u32,
    pub doing: Doing,
    /// Since when, in milliseconds since 1970.
    pub since: u64,
}

/// One for each file, so some may be of a process that was killed ([`AtWork::runs`]). A state with another name than those
/// three is left out.
pub fn claude_code(home: &Path) -> Vec<AtWork> {
    let Ok(all) = std::fs::read_dir(home.join(".claude/sessions")) else {
        return vec![];
    };
    all.flatten().filter_map(|f| read(&f.path())).collect()
}

fn read(path: &Path) -> Option<AtWork> {
    let pid = path.file_name()?.to_str()?.strip_suffix(".json")?;
    let pid = pid.parse().ok()?;
    if !path.symlink_metadata().ok()?.is_file() {
        return None;
    }
    let mut text = String::new();
    let file = std::fs::File::open(path).ok()?;
    file.take(MOST).read_to_string(&mut text).ok()?;
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    let doing = match v["status"].as_str()? {
        "busy" => Doing::Works,
        "idle" => Doing::Rests,
        "waiting" => Doing::Asks,
        _ => return None,
    };
    let since = v["statusUpdatedAt"].as_u64().or(v["updatedAt"].as_u64())?;
    Some(AtWork { pid, doing, since })
}

impl AtWork {
    /// Whether the process that said so still runs. The system can have given its number to a newer one.
    pub fn runs(&self) -> bool {
        let Ok(mut system) = System::new() else {
            return false;
        };
        let pid = Pid::from_u32(self.pid);
        let only = [pid];
        let kind = ProcessRefreshKind::nothing().without_tasks();
        system.refresh_processes_specifics(ProcessesToUpdate::Some(&only), true, kind);
        // In whole seconds.
        system
            .process(pid)
            .is_some_and(|p| p.start_time() <= self.since / 1000 + 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_process_says_whether_it_works_and_nothing_else_is_read() {
        let home = std::env::temp_dir().join(format!("ls-at-work-{}", std::process::id()));
        let folder = home.join(".claude/sessions");
        assert_eq!(claude_code(&home), []);
        std::fs::create_dir_all(&folder).unwrap();
        let write = |name: &str, text: &str| std::fs::write(folder.join(name), text).unwrap();
        write(
            "1.json",
            r#"{"pid":1,"status":"busy","updatedAt":7,"statusUpdatedAt":5}"#,
        );
        write("2.json", r#"{"pid":2,"status":"idle","updatedAt":7}"#);
        write("3.json", r#"{"pid":3,"status":"new word","updatedAt":7}"#);
        write("4.json", "{");
        write("6.json", r#"{"pid":6,"status":"waiting","updatedAt":7}"#);
        write("x.json", r#"{"status":"busy","updatedAt":7}"#);
        write("5.key", r#"{"status":"busy","updatedAt":7}"#);
        let mut all = claude_code(&home);
        std::fs::remove_dir_all(&home).unwrap();
        all.sort_by_key(|a| a.pid);
        let one = |pid, doing, since| AtWork { pid, doing, since };
        assert_eq!(
            all,
            [
                one(1, Doing::Works, 5),
                one(2, Doing::Rests, 7),
                one(6, Doing::Asks, 7)
            ]
        );
    }

    #[test]
    fn a_process_that_is_gone_or_newer_than_what_it_said_does_not_work() {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        let since = now.unwrap().as_millis() as u64;
        let me = std::process::id();
        let one = |pid, since| AtWork {
            pid,
            doing: Doing::Works,
            since,
        };
        assert!(one(me, since).runs());
        assert!(!one(me, 1000).runs());
        assert!(!one(u32::MAX - 7, since).runs());
    }
}
