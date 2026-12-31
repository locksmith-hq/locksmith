//! Part of the app: quitting it. Agent Audit is a service of the system and goes on recording, which the first Quit says in
//! a small window of its own. The user can choose otherwise in Settings; then the recorder ends too
//! (`recordings/open.rs`).
//!
//! Only what the user does in the app's own menus, and in the Dock, is a Quit. When the computer shuts down, or another
//! program ends the app, it ends at once and says nothing: recording goes on, and the message waits for the next Quit.

#[cfg(target_os = "macos")]
mod mac;

use crate::{recordings, tray};
use std::path::Path;
use tauri::plugin::{Builder, TauriPlugin};
use tauri::{AppHandle, Manager, WebviewUrl, WebviewWindowBuilder, Wry};

const LABEL: &str = "quit";
const SIZE: (f64, f64) = (440.0, 184.0);
/// The item in the menus. `tray.rs` hears both.
pub const ITEM: &str = "quit";

/// `show_page` shows the window on a page, by its name.
pub fn init(show_page: fn(&AppHandle, &str)) -> TauriPlugin<Wry> {
    Builder::new("quit")
        .invoke_handler(tauri::generate_handler![leave, stay, open_settings])
        .setup(move |app, _| {
            app.manage(ShowPage(show_page));
            Ok(())
        })
        .build()
}

struct ShowPage(fn(&AppHandle, &str));

/// After the app started: macOS has a Quit in the app's menu and in the Dock too.
pub fn start(app: &AppHandle) -> tauri::Result<()> {
    #[cfg(target_os = "macos")]
    {
        use tauri::menu::{Menu, MenuItem};
        let menu = Menu::default(app)?;
        // The first one is the app's, and ends with the system's own Quit, which asks nobody.
        if let Some(own) = menu.items()?.first().and_then(|m| m.as_submenu()) {
            if let Some(last) = own.items()?.len().checked_sub(1) {
                own.remove_at(last)?;
            }
            let quit = MenuItem::with_id(app, ITEM, "Quit Locksmith", true, Some("Cmd+Q"))?;
            own.append(&quit)?;
        }
        app.set_menu(menu)?;
        mac::listen(app.clone());
    }
    let _ = app;
    Ok(())
}

/// The user quits.
pub fn asked(app: &AppHandle) {
    let app = app.clone();
    // The recorder is asked, which can take a moment, and menus are drawn on this thread.
    std::thread::spawn(move || {
        let folder = app.path().app_config_dir().ok();
        let on = recordings::after_quit().is_some_and(|a| a.on);
        if on && folder.is_some_and(|f| is_first(&f)) && show(&app).is_ok() {
            return;
        }
        go(&app);
    });
}

fn go(app: &AppHandle) {
    recordings::quits();
    app.exit(0);
}

/// True once for each user of the computer: it leaves an empty file in `folder`. False when it cannot, so nobody is held up
/// each time.
fn is_first(folder: &Path) -> bool {
    std::fs::create_dir_all(folder).is_ok()
        && std::fs::File::create_new(folder.join("quit-told")).is_ok()
}

fn show(app: &AppHandle) -> tauri::Result<()> {
    let window = WebviewWindowBuilder::new(app, LABEL, WebviewUrl::App("index.html?quit".into()))
        .title("Quit Locksmith")
        .inner_size(SIZE.0, SIZE.1)
        .resizable(false)
        .decorations(false)
        .always_on_top(true)
        .center()
        .visible(false)
        .build()?;
    // The system's window may be touched on the main thread only.
    let w = window.clone();
    app.run_on_main_thread(move || {
        let _ = tray::focus_when_shown(&w);
    })?;
    window.show()?;
    window.set_focus()
}

fn close(app: &AppHandle) {
    if let Some(w) = app.get_webview_window(LABEL) {
        let _ = w.destroy();
    }
}

/// "Quit Locksmith" in the message.
#[tauri::command]
async fn leave(app: AppHandle) {
    let _ = crate::blocking(move || {
        go(&app);
        Ok(())
    })
    .await;
}

#[tauri::command]
async fn stay(app: AppHandle) {
    close(&app);
}

#[tauri::command]
async fn open_settings(app: AppHandle) {
    (app.state::<ShowPage>().0)(&app, "settings");
    close(&app);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_first_quit_says_it_and_never_when_that_cannot_be_kept() {
        let folder = std::env::temp_dir().join(format!("ls-quit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        assert!(is_first(&folder));
        assert!(!is_first(&folder));
        assert!(!is_first(&folder.join("quit-told")));
        std::fs::remove_dir_all(folder).unwrap();
    }
}
