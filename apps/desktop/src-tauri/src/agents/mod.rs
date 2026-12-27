//! Part of the app: the agents on this computer. They are found by themselves, and each gets Locksmith's hook and MCP
//! server in its own settings; there is nothing to register, and what is removed is put back (`ls-agents`).
//!
//! A Tauri plugin; its commands are named in `commands.txt`. The window hears `agents` when the list changed.

mod identity;
mod programs;
pub mod watch;

use crate::session::Session;
use ls_connector::identity::Identities;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tauri::plugin::{Builder, TauriPlugin};
use tauri::{AppHandle, Emitter, Listener, Manager, State, Wry};
pub use watch::short;
use watch::{View, Watch};

/// A program that starts tells nobody without administrator rights, so the user's own processes are listed this often.
const EVERY: Duration = Duration::from_secs(5);
/// While an agent runs, how often its request for an identity is looked for. It waits 10 seconds for the answer.
const ANSWER: Duration = Duration::from_secs(1);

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

pub fn init() -> TauriPlugin<Wry> {
    Builder::new("agents")
        .invoke_handler(tauri::generate_handler![agents])
        .setup(|app, _| {
            app.manage(Shown::default());
            let looking = app.clone();
            std::thread::Builder::new()
                .name("agents".into())
                .spawn(move || look(&looking))?;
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

fn look(app: &AppHandle) {
    let (Some(home), Ok(data)) = (std::env::home_dir(), app.path().app_local_data_dir()) else {
        return;
    };
    let mut watch = Watch::new(home, data);
    loop {
        // Before the user signs in, nothing on the computer is changed.
        let signed_in = app
            .try_state::<Arc<Session>>()
            .and_then(|s| s.view().ok())
            .is_some_and(|v| v.signed_in);
        let new = signed_in.then(|| watch.round());
        if app.state::<Shown>().set(new) {
            let _ = app.emit("agents", ());
        }
        std::thread::sleep(EVERY);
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
