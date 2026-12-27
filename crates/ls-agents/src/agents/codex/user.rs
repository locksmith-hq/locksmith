//! Whether Codex runs our hook: the user has to approve it there.

use super::{CONFIG, SPEC, folder};
use crate::Agent;
use crate::computer::files::read;
use crate::computer::{Home, Note, json_in, mark};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub(super) fn note(home: &Home) -> Option<Note> {
    let on = config(home).and_then(|t| t.get("features")?.get("hooks")?.as_bool());
    if on == Some(false) {
        Some(Note::HooksOff)
    } else if !approved(home) {
        Some(Note::ReviewInAgent)
    } else {
        None
    }
}

fn config(home: &Home) -> Option<toml::Table> {
    toml::from_str(&read(&folder(home).join(CONFIG)).ok()??).ok()
}

/// Whether Codex has the user's approval of our hooks, as they are now, on record. Only the user
/// gives it, in Codex: we read the record and never write it.
fn approved(home: &Home) -> bool {
    let a = Agent::Codex;
    let file = (SPEC.user.hooks)(home);
    let hooks = json_in(&file);
    let config = config(home);
    let state = config
        .as_ref()
        .and_then(|t| t.get("hooks")?.get("state")?.as_table());
    a.events().iter().all(|event| {
        let groups = hooks["hooks"][event].as_array();
        let Some((at, group)) = groups.and_then(|g| {
            let mut all = g.iter().enumerate();
            all.find(|(_, x)| x.to_string().contains(&mark(a)))
        }) else {
            return false;
        };
        let snake = match *event {
            "PreToolUse" => "pre_tool_use",
            _ => "user_prompt_submit",
        };
        let key = format!("{}:{snake}:{at}:0", file.display());
        state
            .and_then(|s| s.get(&key)?.get("trusted_hash")?.as_str())
            .is_some_and(|h| h == hash(snake, group))
    })
}

/// The hash Codex records with an approval (seen in Codex 0.180): the SHA-256 of the group as
/// JSON with sorted keys, with the event's name and `async` added. Should Codex change it, we ask
/// the user to look in Codex, which is only a note too many.
pub(crate) fn hash(event: &str, group: &Value) -> String {
    use std::fmt::Write;
    let mut group = group.clone();
    group["event_name"] = event.into();
    for h in group["hooks"].as_array_mut().into_iter().flatten() {
        h["async"] = false.into();
    }
    // A `BTreeMap` sorts, whatever map serde_json was built with.
    fn sorted(v: &Value) -> String {
        match v {
            Value::Object(o) => {
                let o: std::collections::BTreeMap<_, _> = o.iter().collect();
                let all: Vec<String> = o
                    .iter()
                    .map(|(k, v)| format!("{}:{}", Value::from(k.as_str()), sorted(v)))
                    .collect();
                format!("{{{}}}", all.join(","))
            }
            Value::Array(a) => {
                format!("[{}]", a.iter().map(sorted).collect::<Vec<_>>().join(","))
            }
            v => v.to_string(),
        }
    }
    let mut out = "sha256:".to_owned();
    for b in Sha256::digest(sorted(&group)) {
        let _ = write!(out, "{b:02x}");
    }
    out
}
