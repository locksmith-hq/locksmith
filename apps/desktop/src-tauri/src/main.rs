//! The Locksmith desktop app: what agents do on this computer, and the user's answer when one asks.
//!
//! The window is a webview that holds no token and no secret. Everything it may do is a command below or in one of the
//! parts (`agents`, `findings`, `panel`, `presence`, `sandbox`, `settings`), each a Tauri plugin in its own folder. Nothing secret is
//! stored on this computer but the sign-in, in the OS keystore ([`session`]).

// No console window on Windows release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod agents;
mod api;
mod error;
mod findings;
mod http;
mod live;
mod managed;
mod panel;
mod presence;
mod sandbox;
mod session;
mod settings;
mod tray;

// Paid parts (the Agent Audit recordings) plug in here. `paid::plugins` adds a private build's own parts to the builder;
// in the open build it adds none (see `paid.rs` and `build.rs`).
mod paid;

use error::{Kind, Result, err};
use live::{Event, Live};
use session::{Session, View};
use std::sync::Arc;
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};

type Shared<'a> = State<'a, Arc<Session>>;

/// Requests block; keep them off the UI thread.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|_| err(Kind::Unavailable, "The app could not finish that."))?
}

/// Signs in to the Locksmith server at `server`, or to the one the company set, in the browser: the `way` the user chose.
#[tauri::command]
async fn sign_in(
    app: AppHandle,
    session: Shared<'_>,
    server: String,
    way: Option<session::Way>,
) -> Result<View> {
    let s = session.inner().clone();
    let view = blocking(move || {
        let server = managed::server()?.unwrap_or(server);
        s.sign_in(&server, way.as_ref(), &session::SystemBrowser)
    })
    .await?;
    tray::show_window(&app);
    listen(&app);
    Ok(view)
}

/// Stops a sign-in the user left in the browser.
#[tauri::command]
fn cancel_sign_in(session: Shared<'_>) {
    session.cancel_sign_in();
}

#[tauri::command]
async fn sign_out(app: AppHandle, session: Shared<'_>) -> Result<View> {
    let s = session.inner().clone();
    let view = blocking(move || s.sign_out()).await?;
    listen(&app);
    Ok(view)
}

#[tauri::command]
async fn session(session: Shared<'_>) -> Result<View> {
    let s = session.inner().clone();
    blocking(move || s.view()).await
}

#[tauri::command]
async fn choose_workspace(app: AppHandle, session: Shared<'_>, id: String) -> Result<View> {
    let s = session.inner().clone();
    let view = blocking(move || s.choose_workspace(&id)).await?;
    listen(&app);
    Ok(view)
}

/// One request to the API as the signed-in user ([`api::from_window`]).
#[tauri::command]
async fn api(
    app: AppHandle,
    session: Shared<'_>,
    method: String,
    path: String,
    body: Option<String>,
) -> Result<api::Answer> {
    let s = session.inner().clone();
    let answer = blocking(move || api::from_window(&s, &method, &path, body.as_deref())).await;
    if answer.as_ref().is_err_and(|e| e.kind == Kind::SignedOut) {
        // The sign-in ended just now: listening again says so to the window and the menu bar.
        listen(&app);
    }
    answer
}

/// Starts listening for changes, over again when the sign-in or the workspace changed. The window hears `live` with
/// the topics that changed (none: read everything), `offline` and `signed-out`.
fn listen(app: &AppHandle) {
    let session = app.state::<Arc<Session>>().inner().clone();
    let app = app.clone();
    let reader = session.clone();
    app.state::<Live>().restart(session, {
        let app = app.clone();
        move |event| {
            if tray::reads_again(&event) {
                let path = "/v1/agent-approvals?state=open";
                let read = api::send(&reader, "GET", path, None);
                let waiting = read.ok().and_then(|a| tray::waiting(&a.body));
                show(
                    &app,
                    waiting.map_or(tray::State::Offline, tray::State::Online),
                );
            }
            let _ = match event {
                Event::Open => app.emit("live", Vec::<String>::new()),
                Event::Changed(topics) => app.emit("live", topics),
                // The window reads its workspaces again and opens one the user still has.
                Event::NoWorkspace => {
                    show(&app, tray::State::Offline);
                    app.emit("live", Vec::<String>::new())
                }
                Event::Offline => {
                    show(&app, tray::State::Offline);
                    app.emit("offline", ())
                }
                Event::SignedOut => {
                    show(&app, tray::State::SignedOut);
                    app.emit("signed-out", ())
                }
            };
        }
    });
}

fn show(app: &AppHandle, state: tray::State) {
    let on_main = app.clone();
    // Menus are built on the main thread.
    let _ = app.run_on_main_thread(move || {
        let _ = on_main.state::<tray::Tray>().show(state);
    });
}

fn open_page(app: &AppHandle, page: &str) {
    tray::show_window(app);
    let _ = app.emit("open-page", page);
}

fn main() {
    let builder = tauri::Builder::default()
        // First: a second start only shows this app's window. Two apps would spend each other's refresh token.
        .plugin(tauri_plugin_single_instance::init(|app, _, _| {
            tray::show_window(app);
        }))
        .plugin(agents::init())
        .plugin(findings::init())
        .plugin(panel::init(open_page))
        .plugin(presence::init())
        .plugin(sandbox::init())
        .plugin(settings::init())
        .plugin(settings::login_item());
    // A private build adds its own parts here; the open build adds none.
    let builder = paid::plugins(builder);
    builder
        .manage(Arc::new(Session::new(session::Keystore(session::System))))
        .manage(Live::default())
        .invoke_handler(tauri::generate_handler![
            sign_in,
            cancel_sign_in,
            sign_out,
            session,
            choose_workspace,
            api
        ])
        .setup(|app| {
            let handle = app.handle();
            app.manage(tray::Tray::new(handle, open_page, panel::on_tray_event)?);
            panel::create(handle)?;
            if let Some(window) = app.get_webview_window("main") {
                tray::focus_when_shown(&window)?;
            }
            settings::first_run(handle);
            if !std::env::args().any(|a| a == settings::IN_MENU_BAR) {
                tray::show_window(handle);
            }
            listen(handle);
            Ok(())
        })
        // Closing the window leaves the app in the menu bar; "Quit Locksmith" is in its menu.
        .on_window_event(|w, e| {
            panel::on_window_event(w, e);
            if let WindowEvent::CloseRequested { api, .. } = e {
                let _ = w.hide();
                api.prevent_close();
            }
        })
        .run(tauri::generate_context!())
        .expect("error while running Locksmith");
}
