//! Part of the app: keys left in files on this computer, and moving them to the workspace. A Tauri plugin; its commands are named in `commands.txt`.

use tauri::plugin::{Builder, TauriPlugin};

pub fn init() -> TauriPlugin<tauri::Wry> {
    Builder::new("findings").build()
}
