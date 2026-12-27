//! Codex's sandbox: a permission profile of ours, chosen by default. Its name says that it is ours.
//!
//! Codex starts a folder nobody decided about as read-only. With a default profile it starts there as in a trusted
//! folder, and commands can write in it: a profile cannot say "the usual, without these files".

use super::{CONFIG, folder};
use crate::computer::sandbox::{ENV, Edited, Sandbox, Secrets};
use crate::computer::{Home, Note};
use serde_json::Value;
use toml_edit::{DocumentMut, Item, Table, value};

const PROFILE: &str = "locksmith";
const DEFAULT: &str = "default_permissions";
/// The settings from before profiles. Codex uses them and no profile where one of them is set.
const OLDER: [&str; 2] = ["sandbox_mode", "sandbox_workspace_write"];

pub(super) static SANDBOX: Sandbox = Sandbox {
    file: |home| folder(home).join(CONFIG),
    edit,
    // It brings its own `bwrap` for a computer without one.
    tools: &[],
};

fn edit(_: &Home, old: &str, secrets: Option<&Secrets>, _: &mut Vec<Value>) -> Edited {
    if secrets.is_none() && !old.contains("permissions") {
        return Ok((old.to_owned(), None));
    }
    let mut doc: DocumentMut = old.parse().map_err(|_| "is not valid TOML")?;
    let chosen = doc.get(DEFAULT).map(|d| d.as_str() == Some(PROFILE));
    let theirs = chosen == Some(false) || OLDER.iter().any(|k| doc.contains_key(k));
    let Some(secrets) = secrets.filter(|_| !theirs) else {
        if chosen == Some(true) {
            doc.remove(DEFAULT);
        }
        if let Some(all) = doc.get_mut("permissions").and_then(Item::as_table_like_mut)
            && all.remove(PROFILE).is_some()
            && all.is_empty()
        {
            doc.remove("permissions");
        }
        return Ok((doc.to_string(), secrets.map(|_| Note::OtherSandbox)));
    };
    if chosen.is_none() {
        doc.insert(DEFAULT, value(PROFILE));
    }
    let profile = table_in(table_in(doc.as_table_mut(), "permissions")?, PROFILE)?;
    if !profile.contains_key("extends") {
        profile.insert("extends", value(":workspace"));
    }
    let want = files(*secrets);
    // Compared as text without its place in the file: what the user added to our profile elsewhere stays.
    if profile.get("filesystem").map(plain) != Some(plain(&want)) {
        profile.insert("filesystem", want);
    }
    Ok((doc.to_string(), None))
}

fn table_in<'a>(t: &'a mut Table, key: &str) -> Result<&'a mut Table, String> {
    t.entry(key)
        .or_insert_with(|| {
            let mut t = Table::new();
            t.set_implicit(true);
            Item::Table(t)
        })
        .as_table_mut()
        .ok_or_else(|| format!("`{key}` is not a table"))
}

fn files(secrets: Secrets) -> Item {
    let mut all = Table::new();
    for (path, _) in secrets.places() {
        all.insert(&path, value("deny"));
    }
    if secrets.env {
        let mut project = Table::new();
        for name in ENV {
            project.insert(&format!("**/{name}"), value("deny"));
        }
        all.insert(":workspace_roots", Item::Table(project));
    }
    Item::Table(all)
}

/// Every path of a table with its value, in order.
fn plain(item: &Item) -> Vec<(String, String)> {
    let mut out = vec![];
    for (key, v) in item.as_table_like().into_iter().flat_map(|t| t.iter()) {
        match v.as_str() {
            Some(s) => out.push((key.to_owned(), s.to_owned())),
            None => out.extend(plain(v).into_iter().map(|(k, s)| (format!("{key}/{k}"), s))),
        }
    }
    out.sort();
    out
}
