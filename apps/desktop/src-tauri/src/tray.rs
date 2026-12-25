//! The menu bar icon: whether agents wait for the user, and the way back to the window. [`model`] is pure; [`Tray`]
//! draws it.

use crate::live::Event;
use serde::Deserialize;
use std::sync::Mutex;
use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{TrayIcon, TrayIconBuilder};
use tauri::{AppHandle, Manager, Wry};

/// What the icon and its menu show.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum State {
    /// Nothing is known yet, or the server cannot be reached.
    #[default]
    Offline,
    SignedOut,
    /// Reachable, with this many approvals waiting.
    Online(Vec<Waiting>),
}

/// An approval that waits, as `GET /v1/agent-approvals` names it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Waiting {
    pub agent_name: String,
}

#[derive(Deserialize)]
struct Page {
    items: Vec<Waiting>,
}

/// The approvals in an answer of `GET /v1/agent-approvals?state=open`.
pub fn waiting(body: &str) -> Option<Vec<Waiting>> {
    serde_json::from_str::<Page>(body).ok().map(|p| p.items)
}

/// Whether an event means the approvals must be read again.
pub fn reads_again(event: &Event) -> bool {
    match event {
        Event::Open => true,
        Event::Changed(topics) => topics.iter().any(|t| t == "approvals"),
        Event::NoWorkspace | Event::Offline | Event::SignedOut => false,
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Item {
    /// A line that does nothing.
    Text(String),
    Action(&'static str, String),
    Line,
}

fn model(state: &State) -> Vec<Item> {
    let mut m = match state {
        State::Offline => vec![Item::Text("Cannot reach Locksmith".into())],
        State::SignedOut => vec![Item::Action("open", "Sign in".into())],
        State::Online(w) => match w.as_slice() {
            [] => vec![Item::Text("Nothing is waiting for you".into())],
            [one] => vec![Item::Action(
                "approvals",
                format!("{} is waiting for you", one.agent_name),
            )],
            many => vec![Item::Action(
                "approvals",
                format!("{} approvals are waiting for you", many.len()),
            )],
        },
    };
    m.push(Item::Line);
    if *state != State::SignedOut {
        m.push(Item::Action("open", "Open Locksmith".into()));
    }
    m.push(Item::Action("quit", "Quit Locksmith".into()));
    m
}

/// Black on transparent, 36 px (drawn at 18 pt): macOS tints it for the menu bar.
fn icon(state: &State) -> tauri::Result<Image<'static>> {
    Image::from_bytes(match state {
        State::Online(w) if w.is_empty() => include_bytes!("../icons/tray/idle.png"),
        State::Online(_) => include_bytes!("../icons/tray/waiting.png"),
        State::Offline | State::SignedOut => include_bytes!("../icons/tray/offline.png"),
    })
}

fn menu(app: &AppHandle, state: &State) -> tauri::Result<Menu<Wry>> {
    let menu = Menu::new(app)?;
    for item in model(state) {
        match item {
            Item::Text(t) => menu.append(&MenuItem::new(app, t, false, None::<&str>)?)?,
            Item::Action(id, t) => {
                menu.append(&MenuItem::with_id(app, id, t, true, None::<&str>)?)?;
            }
            Item::Line => menu.append(&PredefinedMenuItem::separator(app)?)?,
        }
    }
    Ok(menu)
}

pub fn show_window(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

pub struct Tray {
    icon: TrayIcon,
    shown: Mutex<State>,
}

impl Tray {
    /// `open_page` shows the window on a page, by its name.
    pub fn new(app: &AppHandle, open_page: fn(&AppHandle, &str)) -> tauri::Result<Self> {
        let state = State::default();
        let icon = TrayIconBuilder::with_id("main")
            .tooltip("Locksmith")
            .icon_templated(icon(&state)?)
            .menu(&menu(app, &state)?)
            .show_menu_on_left_click(true)
            .on_menu_event(move |app, e| match e.id().as_ref() {
                "open" => show_window(app),
                "quit" => app.exit(0),
                page => open_page(app, page),
            })
            .build(app)?;
        Ok(Self {
            icon,
            shown: Mutex::new(state),
        })
    }

    pub fn show(&self, state: State) -> tauri::Result<()> {
        let mut shown = self
            .shown
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *shown == state {
            return Ok(());
        }
        self.icon.set_icon_templated(Some(icon(&state)?))?;
        self.icon
            .set_menu(Some(menu(self.icon.app_handle(), &state)?))?;
        *shown = state;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn online(names: &[&str]) -> State {
        State::Online(
            names
                .iter()
                .map(|n| Waiting {
                    agent_name: (*n).into(),
                })
                .collect(),
        )
    }

    fn texts(s: &State) -> Vec<String> {
        model(s)
            .into_iter()
            .map(|i| match i {
                Item::Text(t) => t,
                Item::Action(id, t) => format!("[{id}] {t}"),
                Item::Line => "-".into(),
            })
            .collect()
    }

    #[test]
    fn the_menu_says_what_waits() {
        let end = ["-", "[open] Open Locksmith", "[quit] Quit Locksmith"];
        for (state, first) in [
            (State::Offline, "Cannot reach Locksmith"),
            (online(&[]), "Nothing is waiting for you"),
            (online(&["Codex"]), "[approvals] Codex is waiting for you"),
            (
                online(&["Codex", "Cursor"]),
                "[approvals] 2 approvals are waiting for you",
            ),
        ] {
            let got = texts(&state);
            assert_eq!(got[0], first);
            assert_eq!(got[1..], end);
        }
        assert_eq!(
            texts(&State::SignedOut),
            ["[open] Sign in", "-", "[quit] Quit Locksmith"]
        );
    }

    #[test]
    fn every_state_has_its_own_icon() {
        let px = |s| icon(&s).unwrap().rgba().to_vec();
        assert_ne!(px(online(&[])), px(online(&["Codex"])));
        assert_ne!(px(online(&[])), px(State::Offline));
    }

    #[test]
    fn approvals_are_read_again_only_when_they_may_have_changed() {
        assert!(reads_again(&Event::Open));
        assert!(reads_again(&Event::Changed(vec![
            "sessions".into(),
            "approvals".into()
        ])));
        assert!(!reads_again(&Event::Changed(vec!["syncs".into()])));
        assert!(!reads_again(&Event::Offline));
    }

    #[test]
    fn an_answer_is_read_by_the_names_it_holds() {
        let body = r#"{"items":[{"agent_name":"Codex","id":"apr_1"}],"next":null}"#;
        assert_eq!(State::Online(waiting(body).unwrap()), online(&["Codex"]));
        assert_eq!(waiting("<html>"), None);
    }
}
