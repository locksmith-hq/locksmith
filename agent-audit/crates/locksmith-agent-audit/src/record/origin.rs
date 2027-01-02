//! Where a recording's agent was started, and what was found out about it.

use super::*;

/// The name of the account; empty when the system does not say.
pub(super) fn user_of(whose: Option<&safe::Account>) -> String {
    #[cfg(unix)]
    return whose.map(safe::Account::name).unwrap_or_default();
    #[cfg(windows)]
    {
        let _ = whose;
        String::new()
    }
}

/// The folder a program works in now; empty when the system does not say.
pub(super) fn folder_of(pid: u32) -> String {
    #[cfg(target_os = "linux")]
    let folder = std::fs::read_link(format!("/proc/{pid}/cwd")).ok();
    #[cfg(target_os = "macos")]
    let folder = crate::platform::folder_of(pid);
    #[cfg(windows)]
    let folder = crate::platform::folder_of(pid);
    folder.map_or_else(String::new, project)
}

/// An app that was opened from the desktop is in "/", which is no project.
pub(super) fn project(folder: PathBuf) -> String {
    if folder.parent().is_none() {
        return String::new();
    }
    folder.to_string_lossy().into_owned()
}

/// Where a program was started and by whom, when the system told that with its start. An agent can be over before its first
/// event is handled on a busy computer, and then there is nothing left to ask.
#[derive(Default)]
#[cfg_attr(target_os = "linux", allow(dead_code))]
pub struct Origin {
    pub folder: Option<PathBuf>,
    pub whose: Option<safe::Account>,
    /// The hash of its code, when it may be the Locksmith app.
    pub app: Option<String>,
}

/// Whether the program at this path, with code of this hash, is the Locksmith app.
pub(super) type IsApp = Box<dyn FnMut(&str, &str) -> bool>;

/// Only macOS says what a program is signed with.
pub(super) fn app() -> IsApp {
    #[cfg(target_os = "macos")]
    {
        let mut apps = crate::ours::Apps::default();
        Box::new(move |program, code| apps.is_app(program, code))
    }
    #[cfg(not(target_os = "macos"))]
    Box::new(|_, _| false)
}

impl Origin {
    /// Of a program that runs now.
    #[cfg_attr(target_os = "linux", allow(dead_code))]
    pub fn of(pid: u32) -> Self {
        Self {
            folder: Some(folder_of(pid).into()),
            whose: safe::Account::of(pid),
            app: None,
        }
    }
}

/// What only a program that runs can be asked, of one that was there before the recorder.
#[derive(Default)]
pub struct Found {
    /// When it started.
    pub(super) born: Option<u64>,
    /// The files it has open to write to.
    pub(super) writes: Vec<String>,
}

impl Found {
    pub fn of(pid: u32) -> Self {
        Self {
            born: platform::born(pid),
            writes: platform::writes_to(pid),
        }
    }
}
