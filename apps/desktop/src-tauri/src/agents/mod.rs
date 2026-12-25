//! Part of the app: the agents that run on this computer, found without anyone registering them. A Tauri plugin; its commands are named in `commands.txt`.

use tauri::plugin::{Builder, TauriPlugin};

pub fn init() -> TauriPlugin<tauri::Wry> {
    Builder::new("agents").build()
}
