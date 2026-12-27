//! Claude Code's sandbox (`/sandbox`). Its `Read` deny rules hold for its own file tools and for sandboxed commands, so
//! one list covers both.

use super::{servers, settings};
use crate::computer::jsonc::{input, object_in, parse};
use crate::computer::sandbox::{ENV, Edited, Sandbox, Secrets};
use crate::computer::{Home, Note, json_in};
use jsonc_parser::cst::CstObject;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

pub(super) static SANDBOX: Sandbox = Sandbox {
    file: settings,
    edit,
    tools: &["bwrap", "socat"],
};

const ON: Entry = Entry::is("sandbox.enabled");
const UNASKED: Entry = Entry::is("sandbox.autoAllowBashIfSandboxed");
const SITES: Entry = Entry::holds("sandbox.network.allowedDomains");
const DENY: Entry = Entry::holds("permissions.deny");
const ASK: Entry = Entry::holds("permissions.ask");

/// A place in the settings, and whether it is a list that ours is one item of.
#[derive(Clone, Copy)]
struct Entry {
    path: &'static str,
    list: bool,
}

impl Entry {
    const fn is(path: &'static str) -> Entry {
        Entry { path, list: false }
    }

    const fn holds(path: &'static str) -> Entry {
        Entry { path, list: true }
    }

    fn now(self, all: &Value) -> Option<&Value> {
        self.path.split('.').try_fold(all, |v, key| v.get(key))
    }

    fn has(self, all: &Value, value: &Value) -> bool {
        match self.now(all) {
            Some(Value::Array(items)) if self.list => items.contains(value),
            now => !self.list && now == Some(value),
        }
    }
}

fn edit(home: &Home, old: &str, secrets: Option<&Secrets>, ours: &mut Vec<Value>) -> Edited {
    if secrets.is_none() && ours.is_empty() {
        return Ok((old.to_owned(), None));
    }
    let (root, top) = parse(old)?;
    let now = root.to_serde_value().unwrap_or(Value::Null);
    let added = |e: Entry, v: &Value| ours.contains(&record(e, v)) && e.has(&now, v);
    let (yes, no, all) = (json!(true), json!(false), json!("*"));

    let mut want: Vec<(Entry, Value)> = vec![];
    let mut note = None;
    if let Some(secrets) = secrets {
        want.extend(rules(*secrets).map(|r| (DENY, r.into())));
        // Claude may run a command again without the sandbox. This makes it ask, in every mode.
        want.push((ASK, "Bash(dangerouslyDisableSandbox:true)".into()));
        match ON.now(&now) {
            Some(v) if !added(ON, &yes) => {
                note = (*v != yes).then_some(Note::SandboxOff);
            }
            _ => {
                want.push((ON, yes));
                // Before 2.1.324 a sandbox also stopped Claude Code from asking about most commands.
                if UNASKED.now(&now).is_none() || added(UNASKED, &no) {
                    want.push((UNASKED, no));
                }
                // The sandbox also asks for every new site, which is not what it was switched on for. Claude Code adds
                // the lists of all its files up, so ours would open a list that is anywhere.
                if (SITES.now(&now).is_none() || added(SITES, &all)) && !sandboxed_elsewhere(home) {
                    want.push((SITES, all));
                }
            }
        }
    }

    for (entry, value) in [ON, UNASKED, SITES, DENY, ASK]
        .into_iter()
        .flat_map(|e| ours.iter().filter_map(move |r| Some((e, value_of(e, r)?))))
    {
        if !want
            .iter()
            .any(|(e, v)| e.path == entry.path && *v == value)
        {
            take_out(&top, entry, &value);
        }
    }
    let mut new = vec![];
    for (entry, value) in want {
        let there = entry.has(&now, &value);
        if !there {
            put_in(&top, entry, &value)?;
        }
        let record = record(entry, &value);
        if !there || ours.contains(&record) {
            new.push(record);
        }
    }
    *ours = new;
    Ok((root.to_string(), note))
}

/// Whether the company, or a project Claude Code was used in, has sandbox settings.
fn sandboxed_elsewhere(home: &Home) -> bool {
    let company = [
        "/Library/Application Support/ClaudeCode/managed-settings.json",
        "/etc/claude-code/managed-settings.json",
    ];
    let known = json_in(&servers(home));
    let projects = known["projects"].as_object().into_iter().flatten();
    let theirs = projects.flat_map(|(folder, _)| {
        ["settings.json", "settings.local.json"]
            .map(|file| Path::new(folder).join(".claude").join(file))
    });
    // The home folder can be a project too, and then its file is the user's own, which was looked at already.
    let own = settings(home);
    company
        .into_iter()
        .map(PathBuf::from)
        .chain(theirs.filter(|f| *f != own))
        .any(|file| !json_in(&file)["sandbox"].is_null())
}

fn record(e: Entry, value: &Value) -> Value {
    json!([e.path, value])
}

fn value_of(e: Entry, record: &Value) -> Option<Value> {
    (record[0] == e.path).then(|| record[1].clone())
}

fn rules(secrets: Secrets) -> impl Iterator<Item = String> {
    let places = secrets.places().map(|(path, folder)| {
        let below = if folder { "/**" } else { "" };
        format!("Read({path}{below})")
    });
    // Only below the home folder: on Linux a pattern needs a folder to start in.
    let env = ENV.iter().map(|name| format!("Read(~/**/{name})"));
    places.chain(env.filter(move |_| secrets.env))
}

fn put_in(top: &CstObject, entry: Entry, value: &Value) -> Result<(), String> {
    let mut keys: Vec<&str> = entry.path.split('.').collect();
    let last = keys.pop().unwrap_or_default();
    let mut at = top.clone();
    for key in keys {
        at = object_in(&at, key)?;
    }
    if entry.list {
        at.array_value_or_create(last)
            .ok_or_else(|| format!("`{}` is not a list", entry.path))?
            .append(input(value));
    } else if let Some(prop) = at.get(last) {
        prop.set_value(input(value));
    } else {
        at.append(last, input(value));
    }
    Ok(())
}

/// Removes the entry, and what is empty without it.
fn take_out(top: &CstObject, entry: Entry, value: &Value) {
    let mut keys: Vec<&str> = entry.path.split('.').collect();
    let last = keys.pop().unwrap_or_default();
    let mut holders = vec![top.clone()];
    for key in &keys {
        match holders.last().and_then(|h| h.object_value(key)) {
            Some(o) => holders.push(o),
            None => return,
        }
    }
    let Some(prop) = holders.last().and_then(|h| h.get(last)) else {
        return;
    };
    if entry.list {
        let Some(list) = prop.value().and_then(|v| v.as_array()) else {
            return;
        };
        let ours = |n: &jsonc_parser::cst::CstNode| n.to_serde_value().as_ref() == Some(value);
        let Some(item) = list.elements().into_iter().find(ours) else {
            return;
        };
        item.remove();
        if !list.elements().is_empty() {
            return;
        }
    } else if prop.value().and_then(|v| v.to_serde_value()).as_ref() != Some(value) {
        return;
    }
    prop.remove();
    for (key, pair) in keys.iter().zip(holders.windows(2)).rev() {
        if !pair[1].properties().is_empty() {
            return;
        }
        if let Some(prop) = pair[0].get(key) {
            prop.remove();
        }
    }
}
