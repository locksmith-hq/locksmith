//! Starting at login. The app is useful only while it runs, so it is on from the first run; the user's own choice is
//! never changed after that. And the way to the workspace's bill, which is a page of the console: the app shows no price
//! and takes no payment. Also the computer's name, which stays in the window. A Tauri plugin; its commands are named in `commands.txt`.

use crate::error::{Kind, Result, err};
use crate::http::Http;
use crate::session::{Browser, Session, SystemBrowser};
use std::path::Path;
use std::sync::Arc;
use tauri::plugin::{Builder, TauriPlugin};
use tauri::{AppHandle, Manager, State, Wry};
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
            computer_name,
            managed_server,
            starts_at_login,
            set_starts_at_login,
            has_billing,
            open_billing
        ])
        .build()
}

fn failed<E>(_: E) -> crate::error::Error {
    err(
        Kind::Unavailable,
        "The system did not let Locksmith change its login item.",
    )
}

/// The server the company set for this computer, if it did.
#[tauri::command]
async fn managed_server() -> Result<Option<String>> {
    crate::blocking(crate::managed::server).await
}

/// The name the user knows this computer by; empty when the system tells none. Shown, never sent anywhere.
#[tauri::command]
async fn computer_name() -> Result<String> {
    crate::blocking(|| Ok(name_of_computer())).await
}

#[cfg(target_os = "macos")]
fn name_of_computer() -> String {
    // The name in System Settings, "Dana's MacBook Pro"; the host name would be "Danas-MacBook-Pro.local".
    std::process::Command::new("/usr/sbin/scutil")
        .args(["--get", "ComputerName"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_default()
}

#[cfg(not(target_os = "macos"))]
fn name_of_computer() -> String {
    let read = |path| std::fs::read_to_string(path).unwrap_or_default();
    linux_name(
        &read("/etc/machine-info"),
        &read("/proc/sys/kernel/hostname"),
    )
}

/// The name set in the desktop's settings (`PRETTY_HOSTNAME`), else the host name.
#[cfg(not(target_os = "macos"))]
fn linux_name(machine_info: &str, hostname: &str) -> String {
    machine_info
        .lines()
        .filter_map(|l| l.strip_prefix("PRETTY_HOSTNAME="))
        .map(|v| v.trim().trim_matches(['"', '\'']))
        .find(|v| !v.is_empty())
        .unwrap_or(hostname.trim())
        .to_owned()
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

/// Whether the workspace has a bill: a self-hosted install, which says so in its public settings, has none.
#[tauri::command]
async fn has_billing(session: State<'_, Arc<Session>>) -> Result<bool> {
    let session = session.inner().clone();
    crate::blocking(move || billed(&session)).await
}

fn billed(session: &Session) -> Result<bool> {
    let (console, _) = session.console()?;
    let settings = Http::new()?
        .get_json(&format!("{console}/config.json"))
        .ok()
        .flatten()
        .ok_or_else(|| {
            err(
                Kind::Unavailable,
                format!("Could not reach Locksmith at {console}."),
            )
        })?;
    Ok(settings.get("singleWorkspace").and_then(|v| v.as_str()) != Some("1"))
}

/// Opens the console's billing page in the browser, on the workspace the app shows, or with `plans` the plans to choose
/// from.
#[tauri::command]
async fn open_billing(session: State<'_, Arc<Session>>, plans: bool) -> Result<()> {
    let session = session.inner().clone();
    crate::blocking(move || open_bill(&session, &SystemBrowser, plans)).await
}

fn open_bill(session: &Session, browser: &dyn Browser, plans: bool) -> Result<()> {
    let (console, workspace) = session.console()?;
    let workspace = workspace.ok_or_else(|| err(Kind::BadRequest, "Choose a workspace first."))?;
    // The link names the workspace: the browser may have another one open.
    let page = if plans { "billing/plans" } else { "billing" };
    browser.open(&format!("{console}/#/workspace/{workspace}/{page}"))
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
    use crate::session::tests::{Mem, Server};
    use std::cell::RefCell;

    #[derive(Default)]
    struct Opened(RefCell<Vec<String>>);

    impl Browser for Opened {
        fn open(&self, url: &str) -> Result<()> {
            self.0.borrow_mut().push(url.to_owned());
            Ok(())
        }
    }

    #[test]
    fn the_bill_opens_in_the_console_on_the_workspace_shown() {
        let (api, console) = (Server::start(), Server::start());
        let session = console.signed_in_for(&api, "");
        let browser = Opened::default();
        // Never on whatever workspace the browser had open.
        let e = open_bill(&session, &browser, false).unwrap_err();
        assert_eq!(e.kind, Kind::BadRequest);
        session.choose_workspace("org_1").unwrap();
        open_bill(&session, &browser, false).unwrap();
        open_bill(&session, &browser, true).unwrap();
        let bill = format!("{}/#/workspace/org_1/billing", console.url);
        let plans = format!("{bill}/plans");
        assert_eq!(*browser.0.borrow(), [bill, plans]);

        let nobody = Session::new(Mem::default());
        let e = open_bill(&nobody, &browser, true).unwrap_err();
        assert_eq!(e.kind, Kind::SignedOut);
    }

    #[test]
    fn a_self_hosted_install_has_no_bill() {
        let server = Server::start();
        let session = server.signed_in();
        assert!(billed(&session).unwrap());
        // A public file: asked without the sign-in.
        assert!(!server.last("/config.json").contains("Bearer"));
        server.answer("/config.json", &[(200, r#"{"singleWorkspace":"1"}"#)]);
        assert!(!billed(&session).unwrap());
        server.answer("/config.json", &[(503, "busy")]);
        assert_eq!(billed(&session).unwrap_err().kind, Kind::Unavailable);
    }

    #[test]
    fn the_computer_has_the_name_its_user_gave_it() {
        assert!(!name_of_computer().is_empty());
        #[cfg(not(target_os = "macos"))]
        {
            let info = "CHASSIS=laptop\nPRETTY_HOSTNAME=\"Dana's laptop\"\n";
            assert_eq!(linux_name(info, "dana-1\n"), "Dana's laptop");
            assert_eq!(linux_name("PRETTY_HOSTNAME=\n", "dana-1\n"), "dana-1");
        }
    }

    #[test]
    fn the_first_run_comes_once_and_never_when_it_cannot_be_kept() {
        let dir = std::env::temp_dir().join(format!("locksmith-first-run-{}", std::process::id()));
        assert!(is_first_run(&dir));
        assert!(!is_first_run(&dir));
        assert!(!is_first_run(&dir.join("login-item-set")));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
