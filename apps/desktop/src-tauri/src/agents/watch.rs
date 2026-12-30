//! One look at the computer after another: which agents are there, whether each has our hook, and what to tell the user.

use super::programs;
use ls_agents::computer::{self, Home, Note, Programs, Report};
use ls_agents::find::{self, Found};
use ls_agents::{Agent, Protection};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

/// How often an agent's settings are read again to see that our hook is still there.
const CHECK: Duration = Duration::from_secs(30);

/// What an agent's hook does for the user right now. Never more than we know.
#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Protected {
    /// The hook refuses reads of secret files.
    Yes,
    /// The hook came after the agent had started, and agents read their settings when they start.
    AfterRestart,
    /// The agent runs a new hook only after the user approves it there (Codex).
    AfterReview,
    /// The user switched every hook of this agent off.
    HooksOff,
    /// The hook is there, but nobody has seen this agent obey it yet.
    Unconfirmed,
    /// No hook.
    No,
}

/// One agent, as the window shows it.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct View {
    pub id: &'static str,
    pub name: &'static str,
    pub protected: Protected,
    /// The names of the folders it works in now, each once.
    pub folders: Vec<String>,
    /// How many of it are open: the same agent in three terminals is three.
    pub open: usize,
    /// Since when it runs; none when it does not. Times are seconds since 1970.
    pub since: Option<u64>,
    /// When it was last seen running, when it does not run now.
    pub seen: Option<u64>,
    /// When its hook was gone and was put back.
    pub put_back: Option<u64>,
    /// Settings that could not be changed, and why. Never holds text from the file.
    pub problem: Option<String>,
}

/// What is kept about an agent between starts of the app, in `agents.json`.
#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq, Eq)]
#[serde(default)]
struct Memory {
    /// When the hook was added; agents that started before it do not have it yet.
    hooked: Option<u64>,
    put_back: Option<u64>,
    seen: Option<u64>,
    /// The folders it worked in when it was last seen.
    folders: Vec<String>,
}

pub struct Watch {
    home: PathBuf,
    settings: Home,
    shipped: Option<PathBuf>,
    /// The app's own folder: the kept programs and `agents.json`.
    data: PathBuf,
    /// Whether the shipped programs were compared with the kept ones since the app started.
    compared: bool,
    memory: BTreeMap<String, Memory>,
    saved: BTreeMap<String, Memory>,
    checked: BTreeMap<&'static str, (Instant, Vec<u32>, Report)>,
}

impl Watch {
    pub fn new(home: PathBuf, data: PathBuf) -> Self {
        let settings = Home::of_user().unwrap_or_else(|| Home::at(&home));
        Self::with(home, settings, programs::shipped(), data)
    }

    fn with(home: PathBuf, settings: Home, shipped: Option<PathBuf>, data: PathBuf) -> Self {
        let memory: BTreeMap<String, Memory> = std::fs::read(data.join("agents.json"))
            .ok()
            .and_then(|t| serde_json::from_slice(&t).ok())
            .unwrap_or_default();
        Self {
            home,
            settings,
            shipped,
            data,
            compared: false,
            saved: memory.clone(),
            memory,
            checked: BTreeMap::new(),
        }
    }

    pub fn round(&mut self) -> Vec<View> {
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let found = find::agents(&self.home);
        self.look(&found, now, Instant::now())
    }

    fn look(&mut self, found: &[Found], now: u64, at: Instant) -> Vec<View> {
        let programs = self.programs();
        let views = found
            .iter()
            .map(|f| {
                let report = self.set_up(f, programs.as_ref(), now, at);
                self.view(f, &report, programs.is_some(), now)
            })
            .collect();
        self.save();
        views
    }

    /// The two programs at the place they stay in. None in a development build, which ships none: then agents are found
    /// and nothing is set up.
    fn programs(&mut self) -> Option<Programs> {
        let kept = self.data.join("bin");
        if !self.compared || !programs::there(&kept) {
            self.compared = programs::keep(self.shipped.as_deref()?, &kept);
            // So that the hooks know when the app is removed.
            if let Ok(exe) = std::env::current_exe() {
                let _ = ls_agents::leave::stays(&kept, &exe);
            }
        }
        let [smith, mcp] = programs::paths(&kept);
        Programs::new(&smith, &mcp).ok()
    }

    /// Brings the agent's settings up to date: when it was just found, when it was started, and every [`CHECK`].
    fn set_up(&mut self, f: &Found, with: Option<&Programs>, now: u64, at: Instant) -> Report {
        let Some(programs) = with else {
            return Report::default();
        };
        let id = f.agent.id();
        let pids: Vec<u32> = f.running.iter().map(|r| r.pid).collect();
        if let Some((then, old, report)) = self.checked.get(id)
            && at.duration_since(*then) < CHECK
            && pids.iter().all(|p| old.contains(p))
        {
            return report.clone();
        }
        let had = computer::has_hook(&self.settings, f.agent);
        let report = computer::set_up(&self.settings, f.agent, programs);
        if !had && computer::has_hook(&self.settings, f.agent) {
            let memory = self.memory.entry(id.to_owned()).or_default();
            if memory.hooked.replace(now).is_some() {
                memory.put_back = Some(now);
            }
        }
        self.checked.insert(id, (at, pids, report.clone()));
        report
    }

    fn view(&mut self, f: &Found, report: &Report, usable: bool, now: u64) -> View {
        let memory = self.memory.entry(f.agent.id().to_owned()).or_default();
        let since = f.running.iter().map(|r| r.started_at).min();
        if since.is_some() {
            memory.seen = Some(now);
            memory.folders = folders(f, &self.home);
        }
        View {
            id: f.agent.id(),
            name: f.agent.name(),
            protected: protected(
                f.agent,
                // A hook whose program is gone lets everything through.
                usable && computer::has_hook(&self.settings, f.agent),
                &report.notes,
                memory.hooked,
                since,
            ),
            folders: memory.folders.clone(),
            open: f.running.len(),
            since,
            seen: memory.seen.filter(|_| since.is_none()),
            put_back: memory.put_back,
            problem: report
                .failed
                .first()
                .map(|x| format!("{}: {}", short(&x.path, &self.home), x.why)),
        }
    }

    /// Writes `agents.json` when something but the time of a running agent changed.
    fn save(&mut self) {
        let still = |m: &BTreeMap<String, Memory>| -> Vec<_> {
            m.iter()
                .map(|(id, m)| {
                    (
                        id.clone(),
                        Memory {
                            seen: None,
                            ..m.clone()
                        },
                    )
                })
                .collect()
        };
        let stopped = |id: &str| {
            self.checked
                .get(id)
                .is_some_and(|(_, pids, _)| pids.is_empty())
        };
        let ended = self
            .memory
            .iter()
            .any(|(id, m)| stopped(id) && self.saved.get(id).map(|s| s.seen) != Some(m.seen));
        if still(&self.memory) == still(&self.saved) && !ended {
            return;
        }
        let Ok(text) = serde_json::to_vec(&self.memory) else {
            return;
        };
        let file = self.data.join("agents.json");
        let new = self.data.join("agents.json.new");
        // Lost memory costs a "last seen" and nothing more.
        let written = std::fs::create_dir_all(&self.data)
            .and_then(|()| std::fs::write(&new, text))
            .and_then(|()| std::fs::rename(&new, &file));
        if written.is_ok() {
            self.saved = self.memory.clone();
        }
    }
}

fn protected(
    a: Agent,
    hook: bool,
    notes: &[Note],
    hooked: Option<u64>,
    since: Option<u64>,
) -> Protected {
    if !hook {
        Protected::No
    } else if notes.contains(&Note::HooksOff) {
        Protected::HooksOff
    } else if a.protection() != Protection::Prevention {
        Protected::Unconfirmed
    } else if notes.contains(&Note::ReviewInAgent) {
        Protected::AfterReview
    } else if since.is_some_and(|s| hooked.is_some_and(|h| s <= h)) {
        Protected::AfterRestart
    } else {
        Protected::Yes
    }
}

/// The names of the folders the agent works in. An app that was started from the desktop works in none.
fn folders(f: &Found, home: &Path) -> Vec<String> {
    let mut names = Vec::new();
    for folder in f.running.iter().filter_map(|r| r.folder.as_deref()) {
        let name = if folder == home {
            Some("your home folder".to_owned())
        } else {
            folder.file_name().map(|n| n.to_string_lossy().into_owned())
        };
        if let Some(n) = name.filter(|n| !names.contains(n)) {
            names.push(n);
        }
    }
    names
}

/// `~/.codex/hooks.json` for a file in the home folder.
pub fn short(path: &Path, home: &Path) -> String {
    match path.strip_prefix(home) {
        Ok(rest) => format!("~/{}", rest.display()),
        Err(_) => path.display().to_string(),
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use ls_agents::find::Running;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// A folder of its own, deleted at the end.
    pub struct Folder(pub PathBuf);

    impl Folder {
        pub fn new() -> Self {
            static N: AtomicU32 = AtomicU32::new(0);
            let n = N.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("ls-desktop-{}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(dir.join("home")).unwrap();
            Self(dir)
        }

        /// The two programs, as a shipped app has them.
        pub fn programs(&self, folder: &str, text: &str) {
            let dir = self.0.join(folder);
            fs::create_dir_all(&dir).unwrap();
            for name in ["smith", "locksmith-mcp"] {
                fs::write(dir.join(name), format!("#!/bin/sh\n# {text}\n")).unwrap();
                fs::set_permissions(dir.join(name), fs::Permissions::from_mode(0o755)).unwrap();
            }
        }

        fn watch(&self) -> Watch {
            let home = self.0.join("home");
            Watch::with(
                home.clone(),
                Home::at(home),
                Some(self.0.join("app")),
                self.0.join("data"),
            )
        }

        fn hooks(&self) -> PathBuf {
            self.0.join("home/.claude/settings.json")
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn found(agent: Agent, running: &[(u32, &str, u64)]) -> Found {
        Found {
            agent,
            program: Some("/usr/bin/agent".into()),
            running: running
                .iter()
                .map(|&(pid, folder, started_at)| Running {
                    pid,
                    folder: Some(folder.into()),
                    started_at,
                })
                .collect(),
        }
    }

    const CLAUDE: Agent = Agent::ClaudeCode;

    #[test]
    fn an_agent_is_protected_without_anything_asked() {
        let dir = Folder::new();
        dir.programs("app", "one");
        let mut watch = dir.watch();
        let start = Instant::now();
        // It ran before its hook was there.
        let v = watch.look(&[found(CLAUDE, &[(7, "/code/acme-api", 50)])], 100, start);
        assert_eq!(v[0].protected, Protected::AfterRestart);
        assert_eq!((v[0].since, v[0].seen), (Some(50), None));
        assert_eq!(v[0].folders, ["acme-api"]);
        assert_eq!((v[0].put_back, &v[0].problem), (None, &None));
        let hook = fs::read_to_string(dir.hooks()).unwrap();
        assert!(hook.contains("data/bin/'smith hook claude-code"), "{hook}");
        // The user started it again.
        let v = watch.look(&[found(CLAUDE, &[(8, "/code/acme-api", 101)])], 102, start);
        assert_eq!(v[0].protected, Protected::Yes);
    }

    #[test]
    fn a_hook_that_was_removed_comes_back_and_the_user_is_told() {
        let dir = Folder::new();
        dir.programs("app", "one");
        let mut watch = dir.watch();
        let start = Instant::now();
        let quiet = [found(CLAUDE, &[])];
        watch.look(&quiet, 100, start);
        fs::write(dir.hooks(), "{}").unwrap();
        // Not looked at again yet, and still not called protected.
        let v = watch.look(&quiet, 105, start + Duration::from_secs(5));
        assert_eq!(v[0].protected, Protected::No);
        let v = watch.look(&quiet, 130, start + CHECK);
        assert_eq!(v[0].protected, Protected::Yes);
        assert_eq!(v[0].put_back, Some(130));
        // Also when the app was not running meanwhile, and at once when an agent starts.
        fs::write(dir.hooks(), "{}").unwrap();
        let v = dir
            .watch()
            .look(&[found(CLAUDE, &[(9, "/", 199)])], 200, start);
        assert_eq!(v[0].put_back, Some(200));
        assert_eq!(v[0].protected, Protected::AfterRestart);
        assert!(v[0].folders.is_empty());
    }

    #[test]
    fn an_agent_that_starts_is_checked_at_once() {
        let dir = Folder::new();
        dir.programs("app", "one");
        let mut watch = dir.watch();
        let start = Instant::now();
        watch.look(&[found(CLAUDE, &[])], 100, start);
        fs::write(dir.hooks(), "{}").unwrap();
        let v = watch.look(&[found(CLAUDE, &[(9, "/x", 101)])], 102, start);
        assert_eq!(v[0].put_back, Some(102));
    }

    #[test]
    fn a_stopped_agent_keeps_when_and_where_it_was_seen() {
        let dir = Folder::new();
        dir.programs("app", "one");
        let mut watch = dir.watch();
        let start = Instant::now();
        let home = dir.0.join("home");
        let home = home.to_str().unwrap();
        let runs = [(1, "/code/web", 10), (2, "/x/web", 5), (3, home, 20)];
        let v = watch.look(&[found(CLAUDE, &runs)], 100, start);
        assert_eq!(v[0].folders, ["web", "your home folder"]);
        assert_eq!((v[0].since, v[0].open), (Some(5), 3));
        watch.look(&[found(CLAUDE, &runs)], 160, start + 2 * CHECK);
        watch.look(&[found(CLAUDE, &[])], 200, start + 4 * CHECK);
        let v = dir.watch().look(&[found(CLAUDE, &[])], 300, start);
        assert_eq!((v[0].since, v[0].seen, v[0].open), (None, Some(160), 0));
        assert_eq!(v[0].folders, ["web", "your home folder"]);
    }

    #[test]
    fn a_development_build_only_finds() {
        let dir = Folder::new();
        let v = dir
            .watch()
            .look(&[found(CLAUDE, &[(1, "/x", 1)])], 100, Instant::now());
        assert_eq!(v[0].protected, Protected::No);
        assert_eq!(v[0].since, Some(1));
        assert!(!dir.hooks().exists());
    }

    #[test]
    fn a_hook_whose_program_is_gone_protects_nothing() {
        let dir = Folder::new();
        dir.programs("app", "one");
        let quiet = [found(CLAUDE, &[])];
        let v = dir.watch().look(&quiet, 100, Instant::now());
        assert_eq!(v[0].protected, Protected::Yes);
        for gone in ["app", "data/bin"] {
            fs::remove_dir_all(dir.0.join(gone)).unwrap();
        }
        let v = dir.watch().look(&quiet, 200, Instant::now());
        assert!(dir.hooks().exists());
        assert_eq!(v[0].protected, Protected::No);
    }

    #[test]
    fn settings_that_cannot_be_read_are_named_without_their_text() {
        let dir = Folder::new();
        dir.programs("app", "one");
        fs::create_dir_all(dir.hooks().parent().unwrap()).unwrap();
        fs::write(dir.hooks(), "{\"key\": sk-very-private").unwrap();
        let v = dir.watch().look(&[found(CLAUDE, &[])], 100, Instant::now());
        let problem = v[0].problem.clone().unwrap();
        assert!(
            problem.starts_with("~/.claude/settings.json: "),
            "{problem}"
        );
        assert!(!problem.contains("private"));
        assert_eq!(v[0].protected, Protected::No);
        assert_eq!(short(Path::new("/etc/x"), Path::new("/home/a")), "/etc/x");
    }

    #[test]
    fn never_claims_more_than_the_hook_does() {
        let p = |a, hook, notes: &[Note], since| protected(a, hook, notes, Some(50), since);
        assert_eq!(p(CLAUDE, false, &[], None), Protected::No);
        assert_eq!(
            p(CLAUDE, true, &[Note::HooksOff], None),
            Protected::HooksOff
        );
        assert_eq!(p(Agent::Kiro, true, &[], None), Protected::Unconfirmed);
        let review = [Note::ReviewInAgent];
        assert_eq!(p(Agent::Codex, true, &review, None), Protected::AfterReview);
        assert_eq!(p(CLAUDE, true, &[], Some(50)), Protected::AfterRestart);
        assert_eq!(
            p(CLAUDE, true, &[Note::OtherServer], Some(51)),
            Protected::Yes
        );
    }

    #[test]
    fn a_look_at_this_computer_ends() {
        let dir = Folder::new();
        dir.watch().round();
        assert!(!dir.0.join("data/bin").exists());
    }
}
