//! Starting at login. The app is useful only while it runs, so it is on from the first run; the user's own choice is
//! never changed after that. A Tauri plugin; its commands are named in `commands.txt`.

use crate::error::{Kind, Result, err};
use std::path::Path;
use tauri::plugin::{Builder, TauriPlugin};
use tauri::{AppHandle, Manager, Wry};
use tauri_plugin_autostart::ManagerExt;

/// The argument of a start at login: the app stays in the menu bar.
pub const IN_MENU_BAR: &str = "--menu-bar";

/// The plugin that writes the login item. `main` registers it; the window has no permission to call it.
pub fn login_item() -> TauriPlugin<Wry> {
    tauri_plugin_autostart::Builder::new()
        .args([IN_MENU_BAR])
        .build()
}

pub fn init() -> TauriPlugin<Wry> {
    Builder::new("settings")
        .invoke_handler(tauri::generate_handler![
            starts_at_login,
            set_starts_at_login
        ])
        .build()
}

fn failed<E>(_: E) -> crate::error::Error {
    err(
        Kind::Unavailable,
        "The system did not let Locksmith change its login item.",
    )
}

#[tauri::command]
async fn starts_at_login(app: AppHandle) -> Result<bool> {
    app.autolaunch().is_enabled().map_err(failed)
}

#[tauri::command]
async fn set_starts_at_login(app: AppHandle, on: bool) -> Result<bool> {
    let item = app.autolaunch();
    if on { item.enable() } else { item.disable() }.map_err(failed)?;
    item.is_enabled().map_err(failed)
}

/// Turns the login item on at the first run of an installed app.
pub fn first_run(app: &AppHandle) {
    // A development build would leave a login item that points into the build folder.
    if cfg!(debug_assertions) {
        return;
    }
    if let Ok(dir) = app.path().app_config_dir()
        && is_first_run(&dir)
    {
        let _ = app.autolaunch().enable();
    }
}

/// True once per computer user: it leaves an empty file in `dir`. False when it cannot, so a choice is never undone.
fn is_first_run(dir: &Path) -> bool {
    std::fs::create_dir_all(dir).is_ok()
        && std::fs::File::create_new(dir.join("login-item-set")).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_run_comes_once_and_never_when_it_cannot_be_kept() {
        let dir = std::env::temp_dir().join(format!("locksmith-first-run-{}", std::process::id()));
        assert!(is_first_run(&dir));
        assert!(!is_first_run(&dir));
        assert!(!is_first_run(&dir.join("login-item-set")));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
