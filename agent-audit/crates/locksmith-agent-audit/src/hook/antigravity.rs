//! What is different with Antigravity's hooks: the settings have a name for each set of them, and the input does not say
//! what the agent answered or whether a person asked, but it names the file that does.
use super::command;
use agent_audit_core::antigravity::{LINES, conversation};
use serde_json::{Map, Value, json};
use std::io::{Read, Seek, SeekFrom};

/// The name of our hooks in the settings.
const OURS: &str = super::NAME;
/// The last answer is in this much of a conversation's file, or it is too long to be kept anyway.
const LAST: u64 = 256 << 10;

/// The input with the last lines of the conversation, for the two events that need them.
pub(super) fn with_lines(event: &str, input: String) -> String {
    if !matches!(event, "PreInvocation" | "Stop") {
        return input;
    }
    let Ok(mut v) = serde_json::from_str::<Value>(&input) else {
        return input;
    };
    let lines = v["transcriptPath"].as_str().and_then(last);
    match (v.as_object_mut(), lines) {
        (Some(o), Some(lines)) => {
            o.insert(LINES.into(), lines.into());
            v.to_string()
        }
        _ => input,
    }
}

/// Only of a file that is one of these by its name: the input could name any other.
fn last(path: &str) -> Option<String> {
    conversation(path)?;
    // To open something else than a file could wait for ever.
    if !std::fs::metadata(path).ok()?.is_file() {
        return None;
    }
    let mut f = std::fs::File::open(path).ok()?;
    let long = f.metadata().ok()?.len();
    f.seek(SeekFrom::Start(long.saturating_sub(LAST))).ok()?;
    let mut all = vec![];
    f.take(LAST).read_to_end(&mut all).ok()?;
    Some(String::from_utf8_lossy(&all).into_owned())
}

/// Adds our set to the settings, next to those of others.
pub(super) fn add(top: &mut Map<String, Value>, events: &[&str], program: &str, windows: bool) {
    let mut set = Map::new();
    for e in events {
        let hook = json!({"type": "command", "command": command(program, "antigravity", e, windows), "timeout": 10});
        // Those of a tool say for which ones they are, here for all.
        let hook = if e.ends_with("ToolUse") {
            json!({"matcher": "", "hooks": [hook]})
        } else {
            hook
        };
        set.insert((*e).into(), json!([hook]));
    }
    top.insert(OURS.into(), set.into());
}

/// Whether this person uses Antigravity: one of the folders of its app, its editor and its command line.
#[cfg_attr(windows, allow(dead_code))]
pub(super) const FOLDERS: [&str; 3] = [
    ".gemini/antigravity",
    ".gemini/antigravity-ide",
    ".gemini/antigravity-cli",
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn the_last_lines_come_from_the_file_of_a_conversation_and_no_other() {
        let d = tempfile::tempdir().unwrap();
        let logs = d.path().join("brain/c1/.system_generated/logs");
        std::fs::create_dir_all(&logs).unwrap();
        let (good, other) = (logs.join("transcript_full.jsonl"), d.path().join("notes"));
        for f in [&good, &other] {
            std::fs::write(f, format!("{}\nlast", "x".repeat(300 << 10))).unwrap();
        }
        let input = |p: &Path| json!({"transcriptPath": p}).to_string();
        let lines = |event: &str, p: &Path| {
            let v: Value = serde_json::from_str(&with_lines(event, input(p))).unwrap();
            v[LINES].as_str().map(str::to_owned)
        };
        let got = lines("Stop", &good).unwrap();
        assert!(got.ends_with("\nlast") && got.len() as u64 == LAST);
        assert!(lines("PreInvocation", &good).is_some());
        for (event, p) in [
            ("PreToolUse", &good),
            ("Stop", &other),
            ("Stop", &logs.join("transcript.jsonl")),
        ] {
            assert_eq!(lines(event, p), None, "{event} {}", p.display());
        }
        assert_eq!(with_lines("Stop", "no json".into()), "no json");
    }

    #[test]
    fn our_set_stands_beside_those_of_others() {
        let mut top = json!({"mine": {"enabled": false}})
            .as_object()
            .unwrap()
            .clone();
        for _ in 0..2 {
            add(&mut top, &["PreToolUse", "Stop"], "p", false);
        }
        assert_eq!(top.len(), 2);
        assert_eq!(top["mine"], json!({"enabled": false}));
        let set = &top[OURS];
        assert_eq!(set["PreToolUse"][0]["matcher"], "");
        assert_eq!(set["PreToolUse"][0]["hooks"][0]["timeout"], 10);
        assert_eq!(set["Stop"][0]["type"], "command");
    }
}
