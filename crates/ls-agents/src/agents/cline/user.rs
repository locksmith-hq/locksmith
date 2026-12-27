//! The script in the user's own folder, in front of the one that was there.

use crate::Agent;
use crate::computer::files::{delete, edit, read, said, with_suffix};
use crate::computer::{Programs, mark};
use std::fs;
use std::path::Path;

/// Where the hook that was there before ours is kept.
const BEFORE: &str = ".before-locksmith";

/// Cline runs one script per event. One that is there already is kept beside ours, which runs it
/// after a call it lets through and passes on its answer.
fn script(p: &Programs) -> String {
    let command = p.hook(Agent::Cline, "PreToolUse");
    format!(
        r#"#!/bin/sh
# Added by Locksmith. The hook that was here before, if any, is in the file ending in {BEFORE}.
in=$(cat)
out=$(printf '%s' "$in" | sh -c {command})
case $out in
  '{{"cancel":false}}' | '{{}}') ;;
  *) printf '%s\n' "$out"; exit 0 ;;
esac
if [ -x "$0{BEFORE}" ]; then
  printf '%s' "$in" | "$0{BEFORE}"
else
  printf '%s\n' "$out"
fi
"#,
        command = quote(&command),
    )
}

pub(super) fn set_up(hook: &Path, p: &Programs) -> Result<bool, String> {
    let ours = mark(Agent::Cline);
    if let Some(old) = read(hook)?
        && !old.trim().is_empty()
        && !old.contains(&ours)
    {
        // Another tool may have put its script in front of ours, the same way. Then ours still
        // runs, and going in front again would never end.
        if behind(hook) {
            return Ok(false);
        }
        let kept = with_suffix(hook, BEFORE);
        if kept.symlink_metadata().is_ok() {
            return Err("two other hooks are in the way".into());
        }
        fs::rename(hook, &kept).map_err(|e| said("move the hook that was there", &e))?;
        let r = edit(hook, 0o700, |_| Ok(script(p)));
        if r.is_err() {
            let _ = fs::rename(&kept, hook);
        }
        return r;
    }
    edit(hook, 0o700, |_| Ok(script(p)))
}

pub(super) fn remove(hook: &Path) -> Result<bool, String> {
    if !read(hook)?.is_some_and(|t| t.contains(&mark(Agent::Cline))) {
        return Ok(false);
    }
    let kept = with_suffix(hook, BEFORE);
    if kept.symlink_metadata().is_ok() {
        fs::rename(&kept, hook).map_err(|e| said("put back the hook that was there", &e))?;
        return Ok(true);
    }
    delete(hook)
}

/// Whether a script another tool moved aside (`<event>.before-<tool>`) is ours.
pub(super) fn behind(hook: &Path) -> bool {
    let ours = mark(Agent::Cline);
    let (Some(dir), Some(name)) = (hook.parent(), hook.file_name().and_then(|n| n.to_str())) else {
        return false;
    };
    let start = format!("{name}.before-");
    fs::read_dir(dir).is_ok_and(|files| {
        files.flatten().any(|f| {
            f.file_name().to_string_lossy().starts_with(&start)
                && fs::read_to_string(f.path()).is_ok_and(|t| t.contains(&ours))
        })
    })
}

fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}
