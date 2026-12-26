//! The server a company set for this computer. Its IT writes it where only an administrator can: a user then signs in
//! there and never types an address. With none, the user picks between Locksmith Cloud and an address of their own.

use crate::error::{Kind, Result, err};
use crate::session::address;
use std::io::ErrorKind;
use std::path::Path;

/// A profile from device management first, then what an administrator set by hand.
#[cfg(target_os = "macos")]
const FILES: &[&str] = &[
    "/Library/Managed Preferences/dev.locksmith.desktop.plist",
    "/Library/Preferences/dev.locksmith.desktop.plist",
];
#[cfg(not(target_os = "macos"))]
const FILES: &[&str] = &["/etc/locksmith/desktop.json"];

/// The address of the company's server. A setting that cannot be read is an error, never a sign-in somewhere else.
pub fn server() -> Result<Option<String>> {
    first(FILES.iter().map(Path::new))
}

fn first<'a>(files: impl Iterator<Item = &'a Path>) -> Result<Option<String>> {
    for file in files {
        if let Some(server) = in_file(file)? {
            return Ok(Some(server));
        }
    }
    Ok(None)
}

fn in_file(file: &Path) -> Result<Option<String>> {
    let bad = || {
        err(
            Kind::Unavailable,
            format!(
                "The Locksmith server your company set in {} can't be read. Ask your IT team.",
                file.display()
            ),
        )
    };
    let text = match read(file) {
        Ok(t) => t,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(bad()),
    };
    let doc: serde_json::Value = serde_json::from_slice(&text).map_err(|_| bad())?;
    match doc.get("server") {
        None => Ok(None),
        Some(v) => v
            .as_str()
            .and_then(|s| address(s).ok())
            .map(Some)
            .ok_or_else(bad),
    }
}

/// The file as JSON; a property list is often binary.
#[cfg(target_os = "macos")]
fn read(file: &Path) -> std::io::Result<Vec<u8>> {
    std::fs::metadata(file)?;
    let out = std::process::Command::new("/usr/bin/plutil")
        .args(["-convert", "json", "-o", "-"])
        .arg(file)
        .output()?;
    if out.status.success() {
        Ok(out.stdout)
    } else {
        Err(ErrorKind::InvalidData.into())
    }
}

#[cfg(not(target_os = "macos"))]
fn read(file: &Path) -> std::io::Result<Vec<u8>> {
    std::fs::read(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::watch::tests::Folder;

    fn write(at: &Folder, name: &str, text: &str) -> std::path::PathBuf {
        let file = at.0.join(name);
        std::fs::write(&file, text).unwrap();
        file
    }

    /// The setting as this system keeps it, with one key.
    fn setting(key: &str, value: &str) -> String {
        if cfg!(target_os = "macos") {
            format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>{key}</key><string>{value}</string></dict></plist>"
            )
        } else {
            format!("{{\"{key}\":\"{value}\"}}")
        }
    }

    #[test]
    fn the_first_file_with_a_server_counts() {
        let at = Folder::new();
        let none = at.0.join("none");
        let other = write(&at, "other", &setting("theme", "dark"));
        let set = write(&at, "set", &setting("server", "locksmith.acme.example"));
        let later = write(&at, "later", &setting("server", "https://other.example"));
        let files = [none, other, set, later];
        assert_eq!(
            first(files.iter().map(|f| f.as_path())).unwrap().as_deref(),
            Some("https://locksmith.acme.example")
        );
        assert_eq!(first(files[..2].iter().map(|f| f.as_path())).unwrap(), None);
    }

    #[test]
    fn a_setting_that_cannot_be_read_is_an_error() {
        let at = Folder::new();
        for (name, text) in [
            ("broken", "{ not a setting".to_owned()),
            ("empty", setting("server", "")),
            (
                "plain-http",
                setting("server", "http://locksmith.acme.example"),
            ),
        ] {
            let e = in_file(&write(&at, name, &text)).unwrap_err();
            assert_eq!(e.kind, Kind::Unavailable, "{name}");
        }
    }
}
