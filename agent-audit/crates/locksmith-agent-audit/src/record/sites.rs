//! What belongs to the project, to a clone, or came from elsewhere.

use super::*;

/// Whether this address is another computer that may be sent something: not this one, and not a question for the address of
/// a name.
pub(super) fn is_site(to: &str, proto: &str) -> bool {
    let port = to.rsplit_once(':').map(|(_, p)| p);
    !here(to)
        && !proto.starts_with("unix")
        && !to.starts_with("address family")
        && !matches!(port, Some("53" | "853" | "5353"))
}

/// A file that the agent works on, which may look like a session, as test data does. Programs keep their own files in
/// a hidden folder or in the one the system has for them, and that can be below the folder the agent was started in.
pub(super) fn of_the_project(path: &str, folder: &Path) -> bool {
    let Ok(below) = Path::new(path).strip_prefix(folder) else {
        return false;
    };
    let own = |c: std::path::Component| {
        let c = c.as_os_str().to_string_lossy();
        c.starts_with('.') || c == "Library" || c == "AppData"
    };
    !folder.as_os_str().is_empty() && !below.components().any(own)
}

/// Whether this file is of a project that was cloned anywhere, such as into a temporary folder. Its code and its tests have
/// sessions and keys that are only examples.
pub(super) fn of_a_clone(path: &str) -> bool {
    let above = Path::new(path).ancestors().skip(1);
    above
        .filter(|folder| of_the_project(path, folder))
        .any(|folder| folder.join(".git").exists())
}

/// Whether one of these came from another file.
pub(super) fn from_elsewhere(secrets: &[Left]) -> bool {
    secrets.iter().any(|s| !s.from.is_empty())
}
