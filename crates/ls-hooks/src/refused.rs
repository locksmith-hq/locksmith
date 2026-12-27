//! What the hooks kept from agents, for the desktop app's Findings. The app makes the file; without it nothing is
//! written. A line says when, which agent, and which file or credential by name: never a command, a value or what a
//! file holds. Any program of the user can write here, so the app believes no line without looking for itself.

use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const FILE: &str = "refused.jsonl";
/// About two thousand lines. A full file starts over.
const MOST_BYTES: u64 = 256 << 10;
const MOST_CHARS: usize = 1000;
/// Older lines are dropped.
pub const KEPT: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// Credentials without a file that are on this computer, as [`crate::Decision::Deny`] names them. The others are a
/// cloud's, or the whole environment.
pub const CREDENTIALS: &[&str] = &[
    "the GitHub token",
    "AWS credentials",
    "a Google Cloud token",
    "an Azure token",
    "a password from the keychain",
    "the keychain's passwords",
    "a password from the keyring",
    "a saved git password",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Refused {
    /// Nanoseconds since 1970.
    pub t: u64,
    /// The agent's id, such as `claude-code`.
    pub agent: String,
    /// A whole path, or one of [`CREDENTIALS`].
    pub path: String,
}

#[derive(Debug, Clone)]
pub struct Log(PathBuf);

impl Log {
    pub fn at(config_dir: &Path) -> Self {
        Self(config_dir.join(FILE))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    /// Makes the file, so that the hooks write to it from now on.
    pub fn start(&self) -> std::io::Result<()> {
        if let Some(dir) = self.0.parent() {
            std::fs::create_dir_all(dir)?;
        }
        private().append(true).create(true).open(&self.0).map(drop)
    }

    /// Notes `what` was kept from `agent`: a file that is there, or a credential of this computer. Never fails: a note
    /// that cannot be written must not change what the agent is answered.
    pub fn add(&self, agent: &str, what: &str) {
        if !self.0.is_file() {
            return;
        }
        let Some(path) = name(what) else { return };
        let t = nanos(SystemTime::now());
        let agent = agent.to_owned();
        let _ = self.append(&Refused { t, agent, path });
    }

    fn append(&self, line: &Refused) -> std::io::Result<()> {
        let mut text = serde_json::to_string(line)?;
        text.push('\n');
        let mut o = private();
        if self.0.metadata()?.len() > MOST_BYTES {
            o.write(true).truncate(true);
        } else {
            o.append(true);
        }
        // In one write, so that two hooks at once do not mix their lines.
        o.open(&self.0)?.write_all(text.as_bytes())
    }

    /// The lines of the last [`KEPT`], oldest first. What is no line of ours is skipped.
    pub fn read(&self) -> Vec<Refused> {
        let now = SystemTime::now();
        let (from, to) = (nanos(now - KEPT), nanos(now));
        // Another program may have made it larger than the hooks do.
        if self.0.metadata().map_or(true, |m| m.len() > 4 * MOST_BYTES) {
            return Vec::new();
        }
        let text = std::fs::read(&self.0).unwrap_or_default();
        String::from_utf8_lossy(&text)
            .lines()
            .filter_map(|l| serde_json::from_str::<Refused>(l).ok())
            .filter(|r| (from..=to).contains(&r.t))
            .collect()
    }

    /// Drops old lines, and those `gone` says to drop.
    pub fn drop_lines(&self, gone: impl Fn(&Refused) -> bool) -> std::io::Result<()> {
        let mut text = String::new();
        for line in self.read().iter().filter(|r| !gone(r)) {
            text.push_str(&serde_json::to_string(line)?);
            text.push('\n');
        }
        let mut o = private();
        o.write(true).truncate(true);
        o.open(&self.0)?.write_all(text.as_bytes())
    }
}

/// How the log names it; none for a pattern, a file that is not there, or what is not on this computer.
fn name(what: &str) -> Option<String> {
    if CREDENTIALS.contains(&what) {
        return Some(what.to_owned());
    }
    let path = match what.strip_prefix("~/") {
        Some(rest) => std::env::home_dir()?.join(rest),
        None => PathBuf::from(what),
    };
    let text = path.to_str()?;
    (path.is_absolute()
        && text.chars().count() <= MOST_CHARS
        && !text.contains(char::is_control)
        && path.is_file())
    .then(|| text.to_owned())
}

fn nanos(at: SystemTime) -> u64 {
    at.duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64)
}

fn private() -> std::fs::OpenOptions {
    let mut o = std::fs::OpenOptions::new();
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Dir(PathBuf);
    impl Dir {
        fn new(name: &str) -> Self {
            let p = std::env::temp_dir().join(format!("ls-refused-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn only_files_that_are_there_and_credentials_of_this_computer_are_noted() {
        let dir = Dir::new("noted");
        let env = dir.0.join(".env");
        std::fs::write(&env, "A=b").unwrap();
        let env = env.to_str().unwrap();
        let log = Log::at(&dir.0);
        log.add("claude-code", env);
        assert!(!log.path().exists(), "the app did not ask for it");
        log.start().unwrap();
        for what in [
            env,
            "the GitHub token",
            "/nowhere/.env",
            "*.env",
            ".env",
            "the environment",
            "a stored secret",
        ] {
            log.add("claude-code", what);
        }
        let all = log.read();
        let paths: Vec<_> = all.iter().map(|r| r.path.as_str()).collect();
        assert_eq!(paths, [env, "the GitHub token"]);
        assert!(all.iter().all(|r| r.agent == "claude-code"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = log.path().metadata().unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        log.drop_lines(|r| r.path == env).unwrap();
        assert_eq!(log.read().len(), 1);
    }

    #[test]
    fn old_and_broken_lines_are_not_read_and_a_full_file_starts_over() {
        let dir = Dir::new("old");
        let log = Log::at(&dir.0);
        log.start().unwrap();
        let old = nanos(SystemTime::now() - KEPT) - 1;
        let line = format!(r#"{{"t":{old},"agent":"codex","path":"/a/.env"}}"#);
        std::fs::write(log.path(), format!("{line}\nnot json\n{{}}\n")).unwrap();
        assert!(log.read().is_empty());
        std::fs::write(log.path(), "x".repeat(MOST_BYTES as usize + 1)).unwrap();
        log.add("codex", "AWS credentials");
        assert_eq!(log.read().len(), 1);
        assert!(log.path().metadata().unwrap().len() < 200);
        std::fs::write(log.path(), "x".repeat(5 * MOST_BYTES as usize)).unwrap();
        assert!(log.read().is_empty());
    }

    #[test]
    fn the_names_are_those_of_the_hooks() {
        let asked: &[(&str, &[&str])] = &[
            ("gh", &["auth", "token"]),
            ("aws", &["configure", "export-credentials"]),
            ("gcloud", &["auth", "print-access-token"]),
            ("az", &["account", "get-access-token"]),
            ("security", &["find-generic-password", "-w"]),
            ("security", &["dump-keychain", "-d"]),
            ("secret-tool", &["lookup"]),
            ("git", &["credential", "fill"]),
        ];
        let names: Vec<_> = asked
            .iter()
            .map(|(name, args)| crate::credentials::prints(name, args).unwrap())
            .collect();
        assert_eq!(names, CREDENTIALS);
    }
}
