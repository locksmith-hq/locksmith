//! Part of the app: the agents on this computer. They are found by themselves; there is nothing to
//! register. Once the user turns agent hooks on, each gets Locksmith's hook and MCP server in its own settings, and what is
//! removed is put back; turned off, all of it is taken out again (`ls-agents`). A workspace can keep them on (`kept`).
//!
//! A Tauri plugin; its commands are named in `commands.txt`. The window hears `agents` when the list changed.

mod identity;
mod kept;
mod programs;
pub mod watch;

use crate::error::Result;
use crate::session::Session;
use ls_connector::identity::Identities;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tauri::plugin::{Builder, TauriPlugin};
use tauri::{AppHandle, Emitter, Listener, Manager, State, Wry};
pub use watch::short;
use watch::{Hooks, View, Watch};

/// A program that starts tells nobody without administrator rights, so the user's own processes are listed this often.
const EVERY: Duration = Duration::from_secs(5);
/// While an agent runs, how often its request for an identity is looked for. It waits 10 seconds for the answer.
const ANSWER: Duration = Duration::from_secs(1);
/// Whether a workspace keeps the hooks on is read when the server says that something changed, and this often in any case:
/// not every server says it.
const KEPT: Duration = Duration::from_secs(6 * 60 * 60);

/// The agents as the window shows them; none before the first look and while nobody is signed in.
#[derive(Default)]
struct Shown(Mutex<Option<Vec<View>>>);

impl Shown {
    fn get(&self) -> Option<Vec<View>> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Whether that changed anything.
    fn set(&self, new: Option<Vec<View>>) -> bool {
        let mut held = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let changed = *held != new;
        *held = new;
        changed
    }
}

#[tauri::command]
fn agents(shown: State<'_, Shown>) -> Option<Vec<View>> {
    shown.get()
}

type Shared = Arc<Mutex<Watch>>;

fn held(watch: &Shared) -> MutexGuard<'_, Watch> {
    watch.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Whether the hooks are on, and who keeps them on.
#[tauri::command]
async fn hooks(watch: State<'_, Shared>) -> Result<Hooks> {
    let watch = watch.inner().clone();
    crate::blocking(move || held(&watch).hooks()).await
}

#[tauri::command]
async fn set_hooks(app: AppHandle, watch: State<'_, Shared>, on: bool) -> Result<()> {
    let watch = watch.inner().clone();
    crate::blocking(move || {
        let done = held(&watch).turn(on);
        look(&app, &watch);
        // The choice can have changed without the list.
        let _ = app.emit("agents", ());
        done
    })
    .await
}

pub fn init() -> TauriPlugin<Wry> {
    Builder::new("agents")
        .invoke_handler(tauri::generate_handler![agents, hooks, set_hooks])
        .setup(|app, _| {
            app.manage(Shown::default());
            let home = std::env::home_dir().ok_or("no home folder")?;
            let watch: Shared = Arc::new(Mutex::new(Watch::new(
                home,
                app.path().app_local_data_dir()?,
            )));
            app.manage(watch.clone());
            let (asking, mine) = (app.clone(), watch.clone());
            let keeps = std::thread::Builder::new()
                .name("agent hooks".into())
                .spawn(move || {
                    loop {
                        ask(&asking, &mine);
                        std::thread::park_timeout(KEPT);
                    }
                })?;
            app.listen_any("live", move |e| {
                if kept::touches(e.payload()) {
                    keeps.thread().unpark();
                }
            });
            let looking = app.clone();
            std::thread::Builder::new()
                .name("agents".into())
                .spawn(move || {
                    loop {
                        look(&looking, &watch);
                        std::thread::sleep(EVERY);
                    }
                })?;
            let ended = Arc::new(AtomicBool::new(false));
            let (answering, over) = (app.clone(), ended.clone());
            // Apart from the looks: it waits for the server.
            let thread = std::thread::Builder::new()
                .name("agent identities".into())
                .spawn(move || answer(&answering, &over))?;
            app.listen_any("signed-out", move |_| {
                ended.store(true, Ordering::SeqCst);
                thread.thread().unpark();
            });
            Ok(())
        })
        .build()
}

/// Asks the server whether a workspace keeps the hooks on.
fn ask(app: &AppHandle, watch: &Shared) {
    // Not held while the server is asked.
    let by = app.try_state::<Arc<Session>>().and_then(|s| kept::by(&s));
    if by.is_some_and(|by| held(watch).keep_on(by)) {
        look(app, watch);
        let _ = app.emit("agents", ());
    }
}

fn look(app: &AppHandle, watch: &Shared) {
    // Held until the list is shown, so that an older look never replaces a newer one.
    let mut watch = held(watch);
    // Before the user signs in, nothing on the computer is changed.
    let signed_in = app
        .try_state::<Arc<Session>>()
        .and_then(|s| s.view().ok())
        .is_some_and(|v| v.signed_in);
    let new = signed_in.then(|| watch.round());
    if app.state::<Shown>().set(new) {
        let _ = app.emit("agents", ());
    }
}

/// Gives the agents that ask their identities, and drops them all when the user signs out or changes workspace.
fn answer(app: &AppHandle, ended: &AtomicBool) {
    let mut keeper = identity::Keeper::new(Identities::here());
    loop {
        if let Some(session) = app.try_state::<Arc<Session>>() {
            keeper.round(&session, ended.swap(false, Ordering::SeqCst));
        }
        let runs = app
            .state::<Shown>()
            .get()
            .is_some_and(|all| all.iter().any(|a| a.since.is_some()));
        std::thread::park_timeout(if runs { ANSWER } else { EVERY });
    }
}
