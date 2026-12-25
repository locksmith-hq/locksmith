//! Part of the app: starting at sign-in, notifications and updates. A Tauri plugin; its commands are named in `commands.txt`.

use tauri::plugin::{Builder, TauriPlugin};

pub fn init() -> TauriPlugin<tauri::Wry> {
    Builder::new("settings").build()
}
