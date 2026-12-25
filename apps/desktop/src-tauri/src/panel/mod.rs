//! Part of the app: the small panel under the menu bar icon. It is a second webview, with less than the window may do
//! (`capabilities/panel.json`): it reads, denies, and asks for an approval, which still goes through the system
//! (`presence`).
//!
//! A click on the icon shows or hides it, and it hides when the user turns to something else. GNOME gives no single
//! click on a tray icon: there the icon's menu is what opens, and it leads to the window.

use crate::{presence, tray};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tauri::plugin::{Builder, TauriPlugin};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconEvent};
use tauri::{
    AppHandle, Emitter, LogicalSize, Manager, PhysicalPosition, PhysicalRect, PhysicalSize,
    WebviewUrl, WebviewWindow, WebviewWindowBuilder, Window, WindowEvent, Wry,
};

const LABEL: &str = "panel";
const SIZE: LogicalSize<f64> = LogicalSize::new(400.0, 600.0);
/// The space left between the panel and the edges of the screen.
const MARGIN: f64 = 8.0;
/// macOS turns away from the panel before it tells of the click on the icon that was meant to close it.
const SAME_CLICK: Duration = Duration::from_millis(250);

/// When the panel last hid because the user turned to something else.
#[derive(Default)]
struct TurnedAway(Mutex<Option<Instant>>);

impl TurnedAway {
    fn set(&self) {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Instant::now());
    }

    fn just_now(&self) -> bool {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some_and(|at| at.elapsed() < SAME_CLICK)
    }
}

/// `show_page` shows the window on a page, by its name.
pub fn init(show_page: fn(&AppHandle, &str)) -> TauriPlugin<Wry> {
    Builder::new("panel")
        .invoke_handler(tauri::generate_handler![close, open_window])
        .setup(move |app, _| {
            app.manage(TurnedAway::default());
            app.manage(ShowPage(show_page));
            Ok(())
        })
        .build()
}

struct ShowPage(fn(&AppHandle, &str));

#[tauri::command]
async fn close(app: AppHandle) {
    if let Some(panel) = app.get_webview_window(LABEL) {
        let _ = panel.hide();
    }
}

/// Leaves the panel for the window, on `page`.
#[tauri::command]
async fn open_window(app: AppHandle, page: String) {
    close(app.clone()).await;
    (app.state::<ShowPage>().0)(&app, &page);
}

/// Makes the panel, hidden, so that it is there at once when it is asked for.
pub fn create(app: &AppHandle) -> tauri::Result<()> {
    let panel = WebviewWindowBuilder::new(app, LABEL, WebviewUrl::App("index.html?panel".into()))
        .title("Locksmith")
        .inner_size(SIZE.width, SIZE.height)
        .visible(false)
        .resizable(false)
        .decorations(false)
        .skip_taskbar(true)
        .always_on_top(true)
        .visible_on_all_workspaces(true)
        .build()?;
    tray::focus_when_shown(&panel)
}

/// What the icon was clicked with. macOS opens menus as the button goes down; Linux tells only that it came up.
fn is_click(button: MouseButton, state: MouseButtonState) -> bool {
    let when = if cfg!(target_os = "macos") {
        MouseButtonState::Down
    } else {
        MouseButtonState::Up
    };
    button == MouseButton::Left && state == when
}

pub fn on_tray_event(app: &AppHandle, event: &TrayIconEvent) {
    let TrayIconEvent::Click {
        position,
        rect,
        button,
        button_state,
        ..
    } = event
    else {
        return;
    };
    let Some(panel) = app.get_webview_window(LABEL) else {
        return;
    };
    if !is_click(*button, *button_state) {
        return;
    }
    if panel.is_visible().unwrap_or(false) {
        let _ = panel.hide();
    } else if !app.state::<TurnedAway>().just_now() {
        let scale = panel.scale_factor().unwrap_or(1.0);
        let icon = PhysicalRect {
            position: rect.position.to_physical::<f64>(scale),
            size: rect.size.to_physical::<f64>(scale),
        };
        let _ = show(&panel, *position, icon);
    }
}

fn show(
    panel: &WebviewWindow,
    click: PhysicalPosition<f64>,
    icon: PhysicalRect<f64, f64>,
) -> tauri::Result<()> {
    // Linux gives no place for the icon, and Wayland none for the click either: then the panel goes to the top right,
    // where the icon usually is.
    let anchor = if icon.size.width > 0.0 {
        Some(icon)
    } else if click.x > 0.0 || click.y > 0.0 {
        Some(PhysicalRect {
            position: click,
            size: PhysicalSize::new(0.0, 0.0),
        })
    } else {
        None
    };
    let monitor = match &anchor {
        Some(a) => panel.monitor_from_point(a.position.x, a.position.y)?,
        None => None,
    };
    let monitor = match monitor {
        Some(m) => Some(m),
        None => panel.primary_monitor()?,
    };
    if let Some(m) = monitor {
        let scale = m.scale_factor();
        let area = m.work_area();
        let area = PhysicalRect {
            position: area.position.cast::<f64>(),
            size: area.size.cast::<f64>(),
        };
        let at = place(anchor, area, SIZE.to_physical(scale), MARGIN * scale);
        panel.set_position(at)?;
    }
    // Not the webview's own `focus`: that comes back after the system's question too.
    panel.emit_to(LABEL, "panel-opened", ())?;
    panel.show()?;
    panel.set_focus()
}

/// Where the panel goes: next to `anchor`, on the side with more room, and whole inside `area`. In the area's top right
/// corner when nothing says where the icon is.
fn place(
    anchor: Option<PhysicalRect<f64, f64>>,
    area: PhysicalRect<f64, f64>,
    size: PhysicalSize<f64>,
    margin: f64,
) -> PhysicalPosition<f64> {
    let inside = |at: f64, start: f64, room: f64, needs: f64| {
        at.min(start + room - needs - margin).max(start + margin)
    };
    let (x, y) = anchor.map_or((f64::MAX, f64::MIN), |a| {
        let below = a.position.y + a.size.height;
        let top_half = a.position.y < area.position.y + area.size.height / 2.0;
        (
            a.position.x + a.size.width / 2.0 - size.width / 2.0,
            if top_half {
                below
            } else {
                a.position.y - size.height
            },
        )
    });
    PhysicalPosition::new(
        inside(x, area.position.x, area.size.width, size.width),
        inside(y, area.position.y, area.size.height, size.height),
    )
}

/// Hides the panel when the user turns to something else, but not to the system's own question about a request of the
/// panel.
pub fn on_window_event(window: &Window, event: &WindowEvent) {
    if window.label() == LABEL
        && matches!(event, WindowEvent::Focused(false))
        && !presence::is_asking()
    {
        window.state::<TurnedAway>().set();
        let _ = window.hide();
    }
}

/// The system's question is answered: the panel, when it is still there, gets the keyboard back.
pub fn take_back_focus(app: &AppHandle) {
    if let Some(panel) = app.get_webview_window(LABEL)
        && panel.is_visible().unwrap_or(false)
    {
        let _ = panel.set_focus();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rect(x: f64, y: f64, width: f64, height: f64) -> PhysicalRect<f64, f64> {
        PhysicalRect {
            position: PhysicalPosition::new(x, y),
            size: PhysicalSize::new(width, height),
        }
    }

    fn placed(anchor: Option<PhysicalRect<f64, f64>>, area: PhysicalRect<f64, f64>) -> (f64, f64) {
        let at = place(anchor, area, PhysicalSize::new(400.0, 600.0), 8.0);
        (at.x, at.y)
    }

    #[test]
    fn the_panel_is_beside_the_icon_and_whole_on_its_screen() {
        // Under a menu bar 30 high, centred on the icon.
        let screen = rect(0.0, 30.0, 1440.0, 870.0);
        let icon = |x| Some(rect(x, 0.0, 30.0, 30.0));
        assert_eq!(placed(icon(900.0), screen), (715.0, 38.0));
        // At either edge it moves in.
        assert_eq!(placed(icon(1410.0), screen), (1032.0, 38.0));
        assert_eq!(placed(icon(0.0), screen), (8.0, 38.0));
        // Above a panel at the bottom, from the place of the click alone.
        let screen = rect(0.0, 0.0, 1920.0, 1040.0);
        assert_eq!(
            placed(Some(rect(1700.0, 1060.0, 0.0, 0.0)), screen),
            (1500.0, 432.0)
        );
        // On a second screen to the left.
        let left = rect(-1920.0, 0.0, 1920.0, 1080.0);
        assert_eq!(
            placed(Some(rect(-100.0, 0.0, 20.0, 20.0)), left),
            (-408.0, 20.0)
        );
        // Nothing known: the top right corner.
        assert_eq!(placed(None, screen), (1512.0, 8.0));
        // A screen smaller than the panel shows its start.
        assert_eq!(placed(None, rect(0.0, 0.0, 300.0, 300.0)), (8.0, 8.0));
    }

    #[test]
    fn only_a_left_click_opens_it_and_only_once() {
        let (down, up) = (MouseButtonState::Down, MouseButtonState::Up);
        assert_ne!(
            is_click(MouseButton::Left, down),
            is_click(MouseButton::Left, up)
        );
        for state in [down, up] {
            assert!(!is_click(MouseButton::Right, state));
            assert!(!is_click(MouseButton::Middle, state));
        }
    }

    #[test]
    fn the_click_that_closed_it_does_not_open_it_again() {
        let away = TurnedAway::default();
        assert!(!away.just_now());
        away.set();
        assert!(away.just_now());
        *away.0.lock().unwrap() = Instant::now().checked_sub(SAME_CLICK * 2);
        assert!(!away.just_now());
    }
}
