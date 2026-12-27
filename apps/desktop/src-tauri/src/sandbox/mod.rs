//! Part of the app: the sandbox of the agents that have one, switched on with our list of secret files (`ls-agents`).
//! Off until the user turns it on. While it is on, an agent that is installed later gets it too, and what is removed is
//! put back; switched off, every agent's settings are as they were.
//!
//! A Tauri plugin; its commands are named in `commands.txt`. The window hears `sandbox` when something changed.

use crate::error::{Kind, Result, err};
use ls_agents::computer::sandbox::{self, Secrets};
use ls_agents::computer::{Home, Note, Report};
use ls_agents::{Agent, find};
use serde::{Deserialize, Serialize};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tauri::plugin::{Builder, TauriPlugin};
use tauri::{AppHandle, Emitter, Manager, State, Wry};

/// How often the settings are read again to see that ours are still there.
const CHECK: Duration = Duration::from_secs(30);

/// What the user chose. Kept in the app's own folder, beside what `ls-agents` keeps there.
#[derive(Serialize, Deserialize, Default, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(default)]
struct Choice {
    on: bool,
    /// Also the `.env` files of projects.
    env: bool,
}

/// What became of it in one agent.
#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Is {
    Off,
    /// In its settings. A running agent may have to start again first.
    On,
    /// The user switched the agent's sandbox off there.
    OffByUser,
    /// The user has sandbox settings that ours cannot go with.
    OwnSettings,
    /// Linux without the programs a sandbox is made with.
    NoTools,
    Failed,
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
struct Shown {
    id: &'static str,
    name: &'static str,
    state: Is,
    /// Settings that could not be changed, and why. Never holds text from the file.
    problem: Option<String>,
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
struct View {
    #[serde(flatten)]
    choice: Choice,
    /// The agents on this computer that have a sandbox.
    agents: Vec<Shown>,
}

struct Sandbox {
    settings: Home,
    dir: PathBuf,
    /// Held through a change, so that a look never puts back what the user just switched off.
    last: Mutex<Option<View>>,
}

impl Sandbox {
    fn new(settings: Home, dir: PathBuf) -> Self {
        Self {
            settings,
            dir,
            last: Mutex::new(None),
        }
    }

    /// Off when there is no choice yet. One that cannot be read is not "off": that would take the sandbox away.
    fn chosen(&self) -> Result<Choice> {
        let text = match std::fs::read(self.dir.join("choice.json")) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Choice::default()),
            read => read.ok(),
        };
        text.and_then(|t| serde_json::from_slice(&t).ok())
            .ok_or_else(|| {
                err(
                    Kind::Unavailable,
                    "Locksmith cannot read whether the agent sandbox is on.",
                )
            })
    }

    /// Changes the choice, if there is a new one, and brings the settings of the agents in line with it. Also says
    /// whether the window has something new to show.
    fn look(&self, new: Option<Choice>, here: &[Agent]) -> Result<(View, bool)> {
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        // A new choice also replaces one that cannot be read.
        let was = self.chosen();
        let choice = match new {
            Some(new) => new,
            None => was.clone()?,
        };
        if was != Ok(choice) {
            // First: were it lost after the change, nobody would take the change back.
            self.save(choice)
                .map_err(|_| err(Kind::Unavailable, "Locksmith could not save that choice."))?;
        }
        let secrets = choice.on.then_some(Secrets { env: choice.env });
        let agents = sandbox::agents()
            // Off is for every agent: one whose program is gone may still have its settings.
            .filter(|a| !choice.on || here.contains(a))
            .map(|a| (a, sandbox::set(&self.settings, a, secrets, &self.dir)))
            .filter(|(a, _)| here.contains(a))
            .map(|(a, report)| shown(a, choice, &report, self.settings.dir()))
            .collect();
        let view = View { choice, agents };
        let changed = last.as_ref() != Some(&view);
        *last = Some(view.clone());
        Ok((view, changed))
    }

    fn save(&self, choice: Choice) -> std::io::Result<()> {
        std::fs::create_dir_all(&self.dir)?;
        let new = self.dir.join("choice.new");
        std::fs::write(&new, serde_json::to_vec(&choice)?)?;
        std::fs::rename(new, self.dir.join("choice.json"))
    }
}

fn shown(a: Agent, choice: Choice, report: &Report, home: &Path) -> Shown {
    let said = |n: Note| report.notes.contains(&n);
    let state = if !report.failed.is_empty() {
        Is::Failed
    } else if !choice.on {
        Is::Off
    } else if said(Note::SandboxOff) {
        Is::OffByUser
    } else if said(Note::OtherSandbox) {
        Is::OwnSettings
    } else if said(Note::SandboxTools) {
        Is::NoTools
    } else {
        Is::On
    };
    Shown {
        id: a.id(),
        name: a.name(),
        state,
        problem: report
            .failed
            .first()
            .map(|f| format!("{}: {}", crate::agents::short(&f.path, home), f.why)),
    }
}

fn here(home: &Path) -> Vec<Agent> {
    find::agents(home).into_iter().map(|f| f.agent).collect()
}

type Shared<'a> = State<'a, Arc<Sandbox>>;

#[tauri::command]
async fn sandbox(state: Shared<'_>) -> Result<View> {
    let s = state.inner().clone();
    crate::blocking(move || Ok(s.look(None, &here(s.settings.dir()))?.0)).await
}

#[tauri::command]
async fn set_sandbox(state: Shared<'_>, on: bool, env: bool) -> Result<View> {
    let s = state.inner().clone();
    crate::blocking(move || Ok(s.look(Some(Choice { on, env }), &here(s.settings.dir()))?.0)).await
}

pub fn init() -> TauriPlugin<Wry> {
    Builder::new("sandbox")
        .invoke_handler(tauri::generate_handler![sandbox, set_sandbox])
        .setup(|app, _| {
            let home = Home::of_user().ok_or("no home folder")?;
            let dir = app.path().app_local_data_dir()?.join("sandbox");
            let sandbox = Arc::new(Sandbox::new(home, dir));
            app.manage(sandbox.clone());
            let app = app.clone();
            std::thread::Builder::new()
                .name("agent sandbox".into())
                .spawn(move || watch(&app, &sandbox))?;
            Ok(())
        })
        .build()
}

fn watch(app: &AppHandle, sandbox: &Sandbox) {
    loop {
        if sandbox.chosen().is_ok_and(|c| c.on)
            && let Ok((_, true)) = sandbox.look(None, &here(sandbox.settings.dir()))
        {
            let _ = app.emit("sandbox", ());
        }
        std::thread::sleep(CHECK);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::watch::tests::Folder;

    const CLAUDE: Agent = Agent::ClaudeCode;
    const ON: Choice = Choice {
        on: true,
        env: false,
    };

    fn part(dir: &Folder) -> Sandbox {
        Sandbox::new(Home::at(dir.0.join("home")), dir.0.join("data"))
    }

    fn settings(dir: &Folder) -> String {
        std::fs::read_to_string(dir.0.join("home/.claude/settings.json")).unwrap_or_default()
    }

    #[test]
    fn nothing_is_changed_until_the_user_turns_it_on() {
        let dir = Folder::new();
        let (view, _) = part(&dir).look(None, &[CLAUDE, Agent::Cursor]).unwrap();
        assert_eq!(view.choice, Choice::default());
        // Only agents that have a sandbox.
        assert_eq!(view.agents.len(), 1);
        assert_eq!(view.agents[0].state, Is::Off);
        assert_eq!(settings(&dir), "");
        assert!(!dir.0.join("data").exists());
    }

    #[test]
    fn it_stays_on_after_a_restart_and_goes_whole() {
        let dir = Folder::new();
        part(&dir).look(Some(ON), &[]).unwrap();
        assert_eq!(settings(&dir), "");
        // An agent installed later, and the app started again.
        let again = part(&dir);
        let (view, new) = again.look(None, &[CLAUDE]).unwrap();
        assert!(new && view.choice.on);
        assert!(matches!(view.agents[0].state, Is::On | Is::NoTools));
        assert!(settings(&dir).contains("Read(~/.ssh/**)"));
        assert!(!settings(&dir).contains(".env"));
        assert!(!again.look(None, &[CLAUDE]).unwrap().1);
        again
            .look(
                Some(Choice {
                    on: true,
                    env: true,
                }),
                &[CLAUDE],
            )
            .unwrap();
        assert!(settings(&dir).contains("Read(~/**/.env)"));
        // Off, also for an agent that is not found any more.
        let (view, _) = again.look(Some(Choice::default()), &[]).unwrap();
        assert!(view.agents.is_empty());
        assert!(!settings(&dir).contains("ssh"), "{}", settings(&dir));
    }

    #[test]
    fn it_says_where_it_could_not_be_switched_on() {
        let home = Path::new("/home/a");
        let with = |notes: &[Note]| Report {
            notes: notes.to_vec(),
            ..Report::default()
        };
        let state = |r: &Report| shown(CLAUDE, ON, r, home).state;
        assert_eq!(state(&with(&[])), Is::On);
        assert_eq!(state(&with(&[Note::SandboxTools])), Is::NoTools);
        let off = with(&[Note::SandboxOff, Note::SandboxTools]);
        assert_eq!(state(&off), Is::OffByUser);
        assert_eq!(state(&with(&[Note::OtherSandbox])), Is::OwnSettings);

        let dir = Folder::new();
        std::fs::create_dir_all(dir.0.join("home/.claude")).unwrap();
        std::fs::write(dir.0.join("home/.claude/settings.json"), "{ sk-private").unwrap();
        let (view, _) = part(&dir).look(Some(ON), &[CLAUDE]).unwrap();
        assert_eq!(view.agents[0].state, Is::Failed);
        let problem = view.agents[0].problem.clone().unwrap();
        assert!(
            problem.starts_with("~/.claude/settings.json: "),
            "{problem}"
        );
        assert!(!problem.contains("private"));
    }

    #[test]
    fn a_choice_that_cannot_be_read_leaves_the_sandbox_on() {
        let dir = Folder::new();
        let part = part(&dir);
        part.look(Some(ON), &[CLAUDE]).unwrap();
        let on = settings(&dir);
        std::fs::write(dir.0.join("data/choice.json"), "{").unwrap();
        assert!(part.look(None, &[CLAUDE]).is_err());
        assert_eq!(settings(&dir), on);
        // The user's next choice counts.
        part.look(Some(Choice::default()), &[CLAUDE]).unwrap();
        assert!(!settings(&dir).contains("ssh"));
        assert!(!part.look(None, &[CLAUDE]).unwrap().0.choice.on);
    }

    #[test]
    fn a_choice_that_cannot_be_kept_changes_nothing() {
        let dir = Folder::new();
        std::fs::write(dir.0.join("data"), "a file").unwrap();
        assert!(part(&dir).look(Some(ON), &[CLAUDE]).is_err());
        assert_eq!(settings(&dir), "");
    }

    #[test]
    fn the_window_gets_the_words_it_knows() {
        let dir = Folder::new();
        let (view, _) = part(&dir).look(None, &[CLAUDE]).unwrap();
        assert_eq!(
            serde_json::to_value(view).unwrap(),
            serde_json::json!({"on": false, "env": false, "agents": [
                {"id": "claude-code", "name": "Claude Code", "state": "off", "problem": null},
            ]})
        );
    }
}
