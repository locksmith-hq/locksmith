//! One look at the computer after another: which agents are there, whether each has our hook, and what to tell the user.

use super::programs;
use crate::error::{Kind, Result, err};
use ls_agents::computer::{self, Failure, Home, Note, Programs, Report};
use ls_agents::find::{self, Found};
use ls_agents::{ALL, Agent, Protection};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::ErrorKind;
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
    /// No hook, because neither the user nor a workspace turned the hooks on.
    Off,
    /// The hooks are on, and this agent has none.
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
    /// Settings that could not be changed, and why. Never holds text from the file.
    pub problem: Option<String>,
}

/// What is kept about an agent between starts of the app, in `agents.json`.
#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq, Eq)]
#[serde(default)]
struct Memory {
    /// When the hook was added; agents that started before it do not have it yet.
    hooked: Option<u64>,
    seen: Option<u64>,
    /// The folders it worked in when it was last seen.
    folders: Vec<String>,
}

/// Whether the user wants our hook and MCP server in the agents' settings. Kept in `hooks.json`.
#[derive(Serialize, Deserialize)]
struct Choice {
    on: bool,
    /// Turned off, and some of ours may still be in a settings file.
    #[serde(default)]
    left: bool,
    /// The workspace that keeps them on, as last heard from the server: it counts while that cannot be reached too.
    #[serde(default)]
    kept_by: Option<String>,
}

/// Whether the hooks are on, as the window shows it.
#[derive(Serialize, Debug, PartialEq, Eq)]
pub struct Hooks {
    pub on: bool,
    /// The name of the workspace that keeps them on. The user cannot turn them off then.
    pub kept_by: Option<String>,
}

pub struct Watch {
    home: PathBuf,
    settings: Home,
    shipped: Option<PathBuf>,
    /// The app's own folder: the kept programs and `agents.json`.
    data: PathBuf,
    /// Whether the shipped programs were compared with the kept ones since the app started.
    compared: bool,
    /// The user's [`Choice`]. None when it cannot be read: then no settings are changed, either way.
    on: Option<bool>,
    /// [`Choice::left`], and when it was last tried to take that out.
    left: bool,
    tried: Option<Instant>,
    /// [`Choice::kept_by`].
    kept_by: Option<String>,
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
        let mut watch = Self {
            home,
            settings,
            shipped,
            data,
            compared: false,
            on: None,
            left: false,
            tried: None,
            kept_by: None,
            saved: memory.clone(),
            memory,
            checked: BTreeMap::new(),
        };
        watch.on = watch.chosen();
        watch
    }

    /// Off until the user turns it on. An app from before there was a choice added the hooks without asking: where they
    /// still are they stay, because an update must not quietly let agents read secret files again.
    fn chosen(&mut self) -> Option<bool> {
        match std::fs::read(self.data.join("hooks.json")) {
            Ok(text) => {
                let choice: Choice = serde_json::from_slice(&text).ok()?;
                self.left = !choice.on && choice.left;
                self.kept_by = choice.kept_by;
                Some(choice.on)
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                let before = self.memory.values().any(|m| m.hooked.is_some())
                    && ALL
                        .into_iter()
                        .any(|a| computer::has_hook(&self.settings, a));
                if before {
                    // Not kept is found out again at the next start.
                    let _ = self.keep(true, false);
                }
                Some(before)
            }
            Err(_) => None,
        }
    }

    fn keep(&self, on: bool, left: bool) -> std::io::Result<()> {
        std::fs::create_dir_all(&self.data)?;
        let new = self.data.join("hooks.json.new");
        let kept_by = self.kept_by.clone();
        std::fs::write(&new, serde_json::to_vec(&Choice { on, left, kept_by })?)?;
        std::fs::rename(new, self.data.join("hooks.json"))
    }

    /// On by the user's choice or the workspace's. None when that is not known.
    fn wanted(&self) -> Option<bool> {
        if self.kept_by.is_some() {
            Some(true)
        } else {
            self.on
        }
    }

    pub fn hooks(&self) -> Result<Hooks> {
        let on = self.wanted().ok_or_else(|| {
            err(
                Kind::Unavailable,
                "Locksmith cannot read whether agent hooks are on.",
            )
        })?;
        Ok(Hooks {
            on,
            kept_by: self.kept_by.clone(),
        })
    }

    /// A workspace of the user keeps the hooks on, or none does any more: then the user's own choice counts again.
    /// Whether that changed anything.
    pub fn keep_on(&mut self, by: Option<String>) -> bool {
        if self.kept_by == by {
            return false;
        }
        self.kept_by = by;
        self.checked.clear();
        if let Some(on) = self.on {
            self.left = !on && self.kept_by.is_none();
            // Not kept, the server says it again after the next start.
            let _ = self.keep(on, self.left);
            if self.left {
                self.forget_hooked();
                // What fails is tried again by the next looks.
                self.take_out(Instant::now());
            }
        }
        true
    }

    fn forget_hooked(&mut self) {
        for m in self.memory.values_mut() {
            m.hooked = None;
        }
        self.save();
    }

    /// Turned on, the next look adds them. Turned off, they are taken out of every agent's settings here, also of an
    /// agent that is not found any more.
    pub fn turn(&mut self, on: bool) -> Result<()> {
        if let Some(by) = self.kept_by.as_ref().filter(|_| !on) {
            return Err(err(Kind::Denied, format!("{by} keeps agent hooks on.")));
        }
        if on && self.programs().is_none() {
            return Err(err(
                Kind::Unavailable,
                "This copy of Locksmith came without its hook. Install the app again.",
            ));
        }
        // First: were it lost after the change, the next start would undo the change.
        self.keep(on, !on)
            .map_err(|_| err(Kind::Unavailable, "Locksmith could not save that choice."))?;
        self.on = Some(on);
        self.left = !on;
        self.checked.clear();
        if on {
            return Ok(());
        }
        self.forget_hooked();
        let failed = self.take_out(Instant::now());
        if failed.is_empty() {
            return Ok(());
        }
        let files: Vec<String> = failed
            .iter()
            .map(|f| format!("{}: {}", short(&f.path, &self.home), f.why))
            .collect();
        Err(err(
            Kind::Unavailable,
            format!(
                "Locksmith could not take its hook and MCP server out of these settings yet, and tries again. {}.",
                files.join("; ")
            ),
        ))
    }

    /// Takes all of ours out of every agent's settings, and says where it could not. That is tried again every [`CHECK`],
    /// also after a restart: the file may only have been in use.
    fn take_out(&mut self, at: Instant) -> Vec<Failure> {
        self.tried = Some(at);
        let failed: Vec<Failure> = ALL
            .into_iter()
            .flat_map(|a| computer::remove(&self.settings, a).failed)
            .collect();
        if failed.is_empty() {
            self.left = false;
            // Not kept, the next start looks once more and finds nothing.
            let _ = self.keep(false, false);
        }
        failed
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
        if self.left
            && self.wanted() == Some(false)
            && self.tried.is_none_or(|t| at.duration_since(t) >= CHECK)
        {
            self.take_out(at);
        }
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

    /// Brings the agent's settings up to date while the hooks are on: when it was just found, when it was started, and
    /// every [`CHECK`].
    fn set_up(&mut self, f: &Found, with: Option<&Programs>, now: u64, at: Instant) -> Report {
        let id = f.agent.id();
        let pids: Vec<u32> = f.running.iter().map(|r| r.pid).collect();
        let Some(programs) = with.filter(|_| self.wanted() == Some(true)) else {
            self.checked.insert(id, (at, pids, Report::default()));
            return Report::default();
        };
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
            memory.hooked = Some(now);
        }
        self.checked.insert(id, (at, pids, report.clone()));
        report
    }

    fn view(&mut self, f: &Found, report: &Report, usable: bool, now: u64) -> View {
        let off = self.wanted() == Some(false);
        let memory = self.memory.entry(f.agent.id().to_owned()).or_default();
        let since = f.running.iter().map(|r| r.started_at).min();
        if since.is_some() {
            memory.seen = Some(now);
            memory.folders = folders(f, &self.home);
        }
        // A hook whose program is gone lets everything through.
        let hook = usable && computer::has_hook(&self.settings, f.agent);
        View {
            id: f.agent.id(),
            name: f.agent.name(),
            protected: if !hook && off {
                Protected::Off
            } else {
                protected(f.agent, hook, &report.notes, memory.hooked, since)
            },
            folders: memory.folders.clone(),
            open: f.running.len(),
            since,
            seen: memory.seen.filter(|_| since.is_none()),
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

        /// With the hooks turned on.
        fn watch(&self) -> Watch {
            let choice = self.0.join("data/hooks.json");
            if !choice.exists() {
                fs::create_dir_all(self.0.join("data")).unwrap();
                fs::write(choice, r#"{"on":true}"#).unwrap();
            }
            self.untouched()
        }

        /// As the app starts, with whatever choice there is.
        fn untouched(&self) -> Watch {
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
    fn nothing_is_added_until_the_user_turns_it_on() {
        let dir = Folder::new();
        dir.programs("app", "one");
        let quiet = [found(CLAUDE, &[])];
        let mut watch = dir.untouched();
        let start = Instant::now();
        let v = watch.look(&quiet, 100, start);
        assert_eq!(v[0].protected, Protected::Off);
        assert!(!watch.hooks().unwrap().on);
        assert_eq!(fs::read_dir(dir.0.join("home")).unwrap().count(), 0);

        // Turned on, there is no wait for the next check, and it stays on after a restart.
        watch.turn(true).unwrap();
        let v = watch.look(&quiet, 101, start);
        assert_eq!(v[0].protected, Protected::Yes);
        assert!(dir.untouched().hooks().unwrap().on);
    }

    #[test]
    fn turned_off_all_of_it_goes_and_stays_away() {
        let dir = Folder::new();
        dir.programs("app", "one");
        fs::create_dir_all(dir.hooks().parent().unwrap()).unwrap();
        fs::write(dir.hooks(), r#"{"model": "mine"}"#).unwrap();
        let all = [found(CLAUDE, &[(7, "/x", 50)]), found(Agent::Cursor, &[])];
        let mut watch = dir.watch();
        let start = Instant::now();
        watch.look(&all, 100, start);
        let server = dir.0.join("home/.claude.json");
        assert!(
            fs::read_to_string(&server)
                .unwrap()
                .contains("locksmith-mcp")
        );

        watch.turn(false).unwrap();
        // Cursor is gone meanwhile, and its settings are cleaned too.
        for (watch, at) in [(&mut watch, start + CHECK), (&mut dir.untouched(), start)] {
            let v = watch.look(&all[..1], 200, at);
            assert_eq!(v[0].protected, Protected::Off);
            let settings = fs::read_to_string(dir.hooks()).unwrap();
            assert!(settings.contains("mine") && !settings.contains("smith"));
            assert!(
                !fs::read_to_string(&server)
                    .unwrap()
                    .contains("locksmith-mcp")
            );
            assert!(!computer::has_hook(&watch.settings, Agent::Cursor));
        }

        // On again: the agent that runs has to start again, as the first time.
        watch.turn(true).unwrap();
        let v = watch.look(&all, 300, start + 2 * CHECK);
        assert_eq!(v[0].protected, Protected::AfterRestart);
    }

    #[test]
    fn hooks_a_workspace_keeps_on_cannot_be_turned_off() {
        let dir = Folder::new();
        dir.programs("app", "one");
        let quiet = [found(CLAUDE, &[])];
        let acme = || Some("Acme".to_owned());
        let start = Instant::now();
        let mut watch = dir.untouched();
        // The user never turned them on.
        assert!(watch.keep_on(acme()));
        assert!(!watch.keep_on(acme()));
        assert_eq!(watch.look(&quiet, 100, start)[0].protected, Protected::Yes);
        let refused = watch.turn(false).unwrap_err();
        assert_eq!(refused.message, "Acme keeps agent hooks on.");

        // After a restart too, before the server answered; what was removed comes back.
        let mut watch = dir.untouched();
        let kept = Hooks {
            on: true,
            kept_by: acme(),
        };
        assert_eq!(watch.hooks().unwrap(), kept);
        assert!(watch.turn(false).is_err());
        fs::write(dir.hooks(), "{}").unwrap();
        assert_eq!(watch.look(&quiet, 200, start)[0].protected, Protected::Yes);

        // No longer kept on, the user's own choice counts: here it was off, so ours goes.
        assert!(watch.keep_on(None));
        assert!(!watch.hooks().unwrap().on);
        assert!(!computer::has_hook(&watch.settings, CLAUDE));
        assert_eq!(watch.look(&quiet, 300, start)[0].protected, Protected::Off);

        // Where the user had turned them on, they stay, and can be turned off again.
        watch.turn(true).unwrap();
        watch.keep_on(acme());
        watch.keep_on(None);
        assert_eq!(watch.look(&quiet, 400, start)[0].protected, Protected::Yes);
        watch.turn(false).unwrap();
        assert!(!dir.untouched().hooks().unwrap().on);
    }

    #[test]
    fn a_workspace_keeps_them_on_also_when_the_choice_cannot_be_read() {
        let dir = Folder::new();
        dir.programs("app", "one");
        fs::create_dir_all(dir.0.join("data")).unwrap();
        fs::write(dir.0.join("data/hooks.json"), "{").unwrap();
        let mut watch = dir.untouched();
        watch.keep_on(Some("Acme".into()));
        let v = watch.look(&[found(CLAUDE, &[])], 100, Instant::now());
        assert_eq!(v[0].protected, Protected::Yes);
        // Not known again: nothing is changed.
        watch.keep_on(None);
        assert!(watch.hooks().is_err());
        assert!(computer::has_hook(&watch.settings, CLAUDE));
    }

    #[test]
    fn hooks_of_an_app_from_before_there_was_a_choice_stay() {
        let dir = Folder::new();
        dir.programs("app", "one");
        dir.watch().look(&[found(CLAUDE, &[])], 100, Instant::now());
        let choice = dir.0.join("data/hooks.json");
        fs::remove_file(&choice).unwrap();
        assert!(dir.untouched().hooks().unwrap().on);
        assert!(choice.exists());
        // Where the user took them out, they stay out.
        fs::remove_file(&choice).unwrap();
        fs::write(dir.hooks(), "{}").unwrap();
        assert!(!dir.untouched().hooks().unwrap().on);
    }

    #[test]
    fn a_choice_that_cannot_be_read_changes_no_settings() {
        let dir = Folder::new();
        dir.programs("app", "one");
        let quiet = [found(CLAUDE, &[])];
        dir.watch().look(&quiet, 100, Instant::now());
        let hooks = fs::read_to_string(dir.hooks()).unwrap();
        fs::write(dir.0.join("data/hooks.json"), "{").unwrap();
        let mut watch = dir.untouched();
        assert!(watch.hooks().is_err());
        assert_eq!(
            watch.look(&quiet, 200, Instant::now())[0].protected,
            Protected::Yes
        );
        assert_eq!(fs::read_to_string(dir.hooks()).unwrap(), hooks);
        watch.turn(false).unwrap();
        assert!(!watch.hooks().unwrap().on);
    }

    #[test]
    fn a_change_that_fails_says_why() {
        let dir = Folder::new();
        // A build without the two programs has nothing to add.
        let e = dir.untouched().turn(true).unwrap_err();
        assert!(e.message.contains("came without its hook"), "{}", e.message);
        assert!(!dir.untouched().hooks().unwrap().on);

        dir.programs("app", "one");
        let mut watch = dir.watch();
        watch.look(&[found(CLAUDE, &[])], 100, Instant::now());
        let good = fs::read_to_string(dir.hooks()).unwrap();
        let server = dir.0.join("home/.claude.json");
        let good_server = fs::read_to_string(&server).unwrap();
        fs::write(dir.hooks(), good.clone() + "{ sk-private").unwrap();
        fs::write(&server, good_server.clone() + "{ sk-private").unwrap();
        let e = watch.turn(false).unwrap_err();
        // Every file, not only the first.
        for file in ["~/.claude/settings.json: ", "~/.claude.json: "] {
            assert!(e.message.contains(file), "{}", e.message);
        }
        assert!(!e.message.contains("private"));
        assert!(!watch.hooks().unwrap().on);

        // Once a file can be changed, ours goes by itself: while the app runs, and after a restart.
        let quiet = [found(CLAUDE, &[])];
        let later = Instant::now() + CHECK;
        fs::write(dir.hooks(), good).unwrap();
        watch.look(&quiet, 200, later);
        assert!(!computer::has_hook(&watch.settings, CLAUDE));
        fs::write(&server, good_server).unwrap();
        dir.untouched().look(&quiet, 300, later);
        let text = fs::read_to_string(&server).unwrap();
        assert!(!text.contains("locksmith-mcp"), "{text}");
        // Done: what is added by hand from here on is not ours to take.
        assert!(!dir.untouched().left);

        // A choice that cannot be kept changes nothing.
        let dir = Folder::new();
        fs::write(dir.0.join("data"), "a file").unwrap();
        assert!(dir.untouched().turn(false).is_err());
    }

    #[test]
    fn an_agent_is_protected_once_the_hooks_are_on() {
        let dir = Folder::new();
        dir.programs("app", "one");
        let mut watch = dir.watch();
        let start = Instant::now();
        // It ran before its hook was there.
        let v = watch.look(&[found(CLAUDE, &[(7, "/code/acme-api", 50)])], 100, start);
        assert_eq!(v[0].protected, Protected::AfterRestart);
        assert_eq!((v[0].since, v[0].seen), (Some(50), None));
        assert_eq!(v[0].folders, ["acme-api"]);
        assert_eq!(v[0].problem, None);
        let hook = fs::read_to_string(dir.hooks()).unwrap();
        assert!(hook.contains("data/bin/'smith hook claude-code"), "{hook}");
        // The user started it again.
        let v = watch.look(&[found(CLAUDE, &[(8, "/code/acme-api", 101)])], 102, start);
        assert_eq!(v[0].protected, Protected::Yes);
    }

    #[test]
    fn a_hook_that_was_removed_comes_back() {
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
        // Also when the app was not running meanwhile, and at once when an agent starts.
        fs::write(dir.hooks(), "{}").unwrap();
        let v = dir
            .watch()
            .look(&[found(CLAUDE, &[(9, "/", 199)])], 200, start);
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
        assert_eq!(v[0].protected, Protected::AfterRestart);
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
