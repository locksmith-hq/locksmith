//! Part of the app: proof that the user is there (Touch ID, Windows Hello, the Linux system prompt), and approving with it. A Tauri plugin; its commands are named in `commands.txt`.

use tauri::plugin::{Builder, TauriPlugin};

pub fn init() -> TauriPlugin<tauri::Wry> {
    Builder::new("presence").build()
}
