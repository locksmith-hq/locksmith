//! One secret that an agent left in a file, by what the recorder told of it: a name, a kind of key and the file it was
//! copied from, never a value. Here it is looked for in the file as that is now, so that the user can have it taken out.

use super::{place, remove, scan};
use crate::error::{Kind, Result, err};
use std::ops::Range;
use std::path::Path;
use zeroize::Zeroizing;

/// Shorter ones, such as a port, stand in a file for many reasons.
const SHORT: usize = 8;

pub struct Secret<'a> {
    pub name: &'a str,
    pub kind: &'a str,
    pub from: &'a str,
}

enum Found {
    /// What to take out of the file. None when that could take more or less than the secret.
    Yes(Option<Vec<Range<usize>>>),
    No,
    /// More than one may be meant, or the file cannot be read.
    Unsure,
}

/// Whether it is in the file for sure.
pub fn is_in(path: &Path, secret: &Secret<'_>) -> bool {
    matches!(find(path, secret).1, Found::Yes(_))
}

/// Whether it is not in the file for sure, once [`is_in`] was true.
pub fn is_out(path: &Path, secret: &Secret<'_>) -> bool {
    matches!(find(path, secret).1, Found::No)
}

/// Takes it out of the file for good. All else in the file stays.
pub fn take_out(path: &Path, secret: &Secret<'_>) -> Result<()> {
    let by_hand = |why: &str| {
        err(
            Kind::BadRequest,
            format!("{why} Open the file to remove it yourself."),
        )
    };
    let (data, found) = find(path, secret);
    let cuts = match found {
        Found::Yes(Some(cuts)) => cuts,
        Found::Yes(None) => {
            return Err(by_hand("Taking this secret out could break the file."));
        }
        Found::No => return Err(by_hand("This secret was not found in the file.")),
        Found::Unsure => {
            return Err(by_hand(
                "It is not clear which part of the file is this secret.",
            ));
        }
    };
    remove(path, &data, cuts).map_err(|_| {
        err(
            Kind::Unavailable,
            "The file could not be changed. Open it to remove the secret yourself.",
        )
    })
}

fn find(path: &Path, secret: &Secret<'_>) -> (Zeroizing<Vec<u8>>, Found) {
    let Some(data) = scan::read(path) else {
        return (Zeroizing::default(), Found::Unsure);
    };
    let found = match std::str::from_utf8(&data) {
        Ok(text) => find_in(path, text, secret),
        Err(_) => Found::Unsure,
    };
    (data, found)
}

fn find_in(path: &Path, text: &str, secret: &Secret<'_>) -> Found {
    let mut unsure = false;
    // Its name says best which one it is.
    let named = named(text, secret.name);
    match one_value(text, &named) {
        Some(value) => return cuts(path, text, value),
        None => unsure |= !named.is_empty(),
    }
    // It has no name here, or another. The file it came from still has the value, as long as nobody changed it there.
    if !secret.name.is_empty()
        && let Some(source) = scan::read(Path::new(secret.from))
        && let Ok(source) = std::str::from_utf8(&source)
        && let Some(value) = one_value(source, &self::named(source, secret.name))
        && value.len() >= SHORT
        && text.contains(value)
    {
        return cuts(path, text, value);
    }
    if !secret.kind.is_empty() {
        let file = scan::File {
            path: path.to_owned(),
            root: path.parent().unwrap_or(path).into(),
        };
        let mut keys = scan::keys(&file, text.as_bytes());
        keys.retain(|k| k.rule == secret.kind);
        match &keys[..] {
            [] => {}
            [key] => return Found::Yes(key.cuts()),
            _ => unsure = true,
        }
    }
    if unsure || secret.name.is_empty() && secret.kind.is_empty() {
        Found::Unsure
    } else {
        Found::No
    }
}

/// Every place where `value` stands.
fn cuts(path: &Path, text: &str, value: &str) -> Found {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let cut = |(at, _): (usize, &str)| {
        let hit = at..at + value.len();
        // Within a longer word it is something else, or not all of the secret.
        let place = place::place(&name, text, &hit).filter(|p| p.value == hit);
        place
            .map(|p| p.cut)
            .or_else(|| place::only_key(&name, text, &hit))
    };
    Found::Yes(text.match_indices(value).map(cut).collect())
}

/// The value, when all of these are the same.
fn one_value<'a>(text: &'a str, all: &[Range<usize>]) -> Option<&'a str> {
    let first = &text[all.first()?.clone()];
    all.iter()
        .all(|r| &text[r.clone()] == first)
        .then_some(first)
}

/// The values that `name` has in the text: `NAME=value`, `"name": "value"`, `name: value`.
fn named(text: &str, name: &str) -> Vec<Range<usize>> {
    if name.is_empty() {
        return vec![];
    }
    let of_name = |c: char| c.is_alphanumeric() || c == '_' || c == '-';
    let value = |(at, _): (usize, &str)| {
        if text[..at].ends_with(of_name) {
            return None;
        }
        let blank = [' ', '\t'];
        let rest = text[at + name.len()..].trim_start_matches(['"', '\'']);
        let rest = rest.trim_start_matches(blank).strip_prefix(['=', ':'])?;
        let rest = rest.trim_start_matches(blank);
        let quote = rest.chars().next().filter(|c| matches!(c, '"' | '\''));
        let rest = quote.map_or(rest, |_| &rest[1..]);
        let line = rest.lines().next().unwrap_or_default();
        let len = match quote {
            Some(q) => line.find(q)?,
            None => line.find(char::is_whitespace).unwrap_or(line.len()),
        };
        // `$NAME` only says where to look for it.
        let from = text.len() - rest.len();
        (len > 0 && !line.starts_with('$')).then_some(from..from + len)
    };
    text.match_indices(name).filter_map(value).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALUE: &str = "Zt7kQ2mLw9Rb4XcV";
    const OTHER: &str = "Hq3nT8vYp5Wd1JsF";

    fn folder(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("ls-left-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// What is left of the file, or why it stays as it is.
    fn out(
        file: &Path,
        before: &str,
        name: &str,
        kind: &str,
        from: &Path,
    ) -> std::result::Result<String, String> {
        std::fs::write(file, before).unwrap();
        let from = from.to_str().unwrap();
        let secret = Secret { name, kind, from };
        let done = take_out(file, &secret);
        let now = std::fs::read_to_string(file).unwrap();
        match done {
            Ok(()) => {
                assert!(is_out(file, &secret), "{now}");
                Ok(now)
            }
            Err(e) => {
                assert_eq!(now, before);
                assert!(!e.message.contains(VALUE));
                Err(e.message)
            }
        }
    }

    #[test]
    fn a_secret_is_taken_out_by_its_name_and_the_rest_stays() {
        let d = folder("name");
        let none = Path::new("");
        for (file, before, after) in [
            (
                "a.env",
                format!("PORT=1\nDB_PASS={VALUE}\nMY_DB_PASS={OTHER}\n"),
                format!("PORT=1\nMY_DB_PASS={OTHER}\n"),
            ),
            // A name that says nothing of its form: only the value goes.
            (
                "tmp.x1",
                format!("export DB_PASS='{VALUE}'\nPORT=1\n"),
                "export DB_PASS=''\nPORT=1\n".into(),
            ),
            (
                "a.json",
                format!("{{\"DB_PASS\": \"{VALUE}\", \"port\": 1}}"),
                "{\"DB_PASS\": \"\", \"port\": 1}".into(),
            ),
            // Every place it stands in.
            (
                "run.txt",
                format!("DB_PASS={VALUE}\nlogin \"{VALUE}\"\n"),
                "DB_PASS=\nlogin \"\"\n".into(),
            ),
        ] {
            assert_eq!(
                out(&d.join(file), &before, "DB_PASS", "", none),
                Ok(after),
                "{file}"
            );
        }
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn one_without_a_name_here_is_known_by_the_file_it_came_from_or_by_its_kind() {
        let d = folder("source");
        let source = d.join(".env");
        std::fs::write(&source, format!("DB_PASS=\"{VALUE}\"\n")).unwrap();
        let file = d.join("tmp.x2");
        assert_eq!(
            out(&file, &format!("{VALUE}\n"), "DB_PASS", "", &source),
            Ok(String::new())
        );
        // The file it came from stays as it is.
        assert!(std::fs::read_to_string(&source).unwrap().contains(VALUE));

        let token = format!("sk_{}_{}", "live", "a1B2c3D4e5F6".repeat(2));
        let text = format!("{{\"login\": \"dana\", \"token\": \"{token}\"}}");
        let left = out(
            &d.join("pay.json"),
            &text,
            "",
            "stripe-live-key",
            Path::new(""),
        );
        assert_eq!(left, Ok("{\"login\": \"dana\", \"token\": \"\"}".into()));
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn what_is_not_sure_is_left_to_the_user() {
        let d = folder("unsure");
        let (file, none) = (d.join("a.txt"), Path::new(""));
        let why = |text: &str, name: &str| out(&file, text, name, "", none).unwrap_err();
        assert!(why("PORT=1\n", "DB_PASS").contains("not found"));
        assert!(why("DB_PASS=$OTHER\n", "DB_PASS").contains("not found"));
        assert!(
            why(&format!("DB_PASS={VALUE}\nDB_PASS={OTHER}\n"), "DB_PASS").contains("not clear")
        );
        assert!(why(&format!("{VALUE}\n"), "").contains("not clear"));
        // The value may go on behind the space.
        assert!(why(&format!("DB_PASS: {VALUE} more\n"), "DB_PASS").contains("break"));
        let secret = Secret {
            name: "DB_PASS",
            kind: "",
            from: "",
        };
        // A file that is gone or no text says nothing.
        std::fs::write(&file, b"DB_PASS=\0").unwrap();
        assert!(!is_in(&file, &secret) && !is_out(&file, &secret));
        std::fs::remove_file(&file).unwrap();
        assert!(!is_in(&file, &secret) && !is_out(&file, &secret));
        std::fs::remove_dir_all(d).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_link_to_another_file_is_not_followed() {
        let d = folder("link");
        let (real, link) = (d.join("real"), d.join("link"));
        let text = format!("DB_PASS={VALUE}\n");
        std::fs::write(&real, &text).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let secret = Secret {
            name: "DB_PASS",
            kind: "",
            from: "",
        };
        assert!(take_out(&link, &secret).is_err());
        assert_eq!(std::fs::read_to_string(&real).unwrap(), text);
        std::fs::remove_dir_all(d).unwrap();
    }
}
