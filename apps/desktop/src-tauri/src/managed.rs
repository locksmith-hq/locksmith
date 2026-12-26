//! The server a company set for this computer. Its IT writes it where only an administrator can: a user then signs in
//! there and never types an address. With none, the user picks between Locksmith Cloud and an address of their own.

use crate::error::{Kind, Result, err};
use crate::session::address;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
const APP: &str = "dev.locksmith.desktop.plist";

/// Where the setting may be. A profile from device management first, for this computer and then for this user (macOS
/// writes that one in a folder with the user's name), then what an administrator set by hand.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn on_macos(user: &str) -> Vec<PathBuf> {
    let library = Path::new("/Library");
    let managed = library.join("Managed Preferences");
    let mut files = vec![managed.join(APP)];
    if !user.is_empty() {
        files.push(managed.join(user).join(APP));
    }
    files.push(library.join("Preferences").join(APP));
    files
}

#[cfg(target_os = "macos")]
fn files() -> Result<Vec<PathBuf>> {
    // Asked of the system: the environment may say another name.
    let out = std::process::Command::new("/usr/bin/id")
        .arg("-un")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .ok_or_else(|| err(Kind::Unavailable, "The system did not say who the user is."))?;
    Ok(on_macos(String::from_utf8_lossy(&out.stdout).trim()))
}

#[cfg(not(target_os = "macos"))]
fn files() -> Result<Vec<PathBuf>> {
    Ok(vec!["/etc/locksmith/desktop.json".into()])
}

/// The address of the company's server. A setting that cannot be read is an error, never a sign-in somewhere else.
pub fn server() -> Result<Option<String>> {
    first(files()?.iter().map(PathBuf::as_path))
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
    let text = match std::fs::read(file) {
        Ok(t) => t,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(bad()),
    };
    #[cfg(target_os = "macos")]
    let setting = in_plist(&text);
    #[cfg(not(target_os = "macos"))]
    let setting = in_json(&text);
    match setting.ok_or_else(bad)? {
        None => Ok(None),
        Some(raw) => address(&raw).map(Some).map_err(|_| bad()),
    }
}

/// The key `server` of a property list, XML or binary; the file's other keys may hold anything. The outer `None` is a
/// file that says nothing clear.
#[cfg(any(target_os = "macos", test))]
fn in_plist(text: &[u8]) -> Option<Option<String>> {
    let doc = plist::Value::from_reader(std::io::Cursor::new(text)).ok()?;
    match doc.as_dictionary()?.get("server") {
        None => Some(None),
        Some(v) => Some(Some(v.as_string()?.to_owned())),
    }
}

/// The same of a JSON object.
#[cfg(any(not(target_os = "macos"), test))]
fn in_json(text: &[u8]) -> Option<Option<String>> {
    let doc: serde_json::Value = serde_json::from_slice(text).ok()?;
    match doc.as_object()?.get("server") {
        None => Some(None),
        Some(v) => Some(Some(v.as_str()?.to_owned())),
    }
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
    fn a_profile_for_the_computer_or_the_user_comes_before_a_setting_by_hand() {
        assert_eq!(
            on_macos("dana"),
            [
                "/Library/Managed Preferences/dev.locksmith.desktop.plist",
                "/Library/Managed Preferences/dana/dev.locksmith.desktop.plist",
                "/Library/Preferences/dev.locksmith.desktop.plist",
            ]
            .map(PathBuf::from)
        );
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

    #[test]
    fn only_a_clear_server_or_none_is_read() {
        let list = |inner: &str| format!("<plist version=\"1.0\">{inner}</plist>").into_bytes();
        let date = "<key>since</key><date>2026-12-26T10:00:00Z</date>";
        let with_date = list(&format!(
            "<dict>{date}<key>server</key><string>a.example</string></dict>"
        ));
        assert_eq!(in_plist(&with_date), Some(Some("a.example".into())));
        assert_eq!(in_plist(&list(&format!("<dict>{date}</dict>"))), Some(None));
        assert_eq!(in_json(br#"{"theme":1}"#), Some(None));
        for unclear in [
            "<string>a.example</string>",
            "<dict><key>server</key><true/></dict>",
        ] {
            assert_eq!(in_plist(&list(unclear)), None, "{unclear}");
        }
        for unclear in [
            r#""a.example""#,
            r#"[{"server":"a.example"}]"#,
            r#"{"server":1}"#,
        ] {
            assert_eq!(in_json(unclear.as_bytes()), None, "{unclear}");
        }
    }
}
