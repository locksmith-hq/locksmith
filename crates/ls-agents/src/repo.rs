//! Our hooks in one repository.

use crate::agents::NAMES_CALLS;
use crate::servers::SERVER;
use crate::{ALL, Agent, parse_json, pretty};
use serde_json::json;
use std::path::{Path, PathBuf};

/// The text that is in every hook command of ours for this event.
pub(crate) fn marker(a: Agent, event: &str) -> String {
    format!("smith hook {} {event}", a.id())
}

/// The command the agent runs. It blocks visibly when `smith` is missing (design D5).
pub fn wrapper(a: Agent, event: &str) -> String {
    let run = marker(a, event);
    let test = "command -v smith >/dev/null 2>&1 ||";
    match a.spec().hooks.refusal {
        Some(refusal) => format!("{test} {{ echo '{}'; exit 0; }}; {run}", refusal(event)),
        None => format!("{test} {{ echo '{}' >&2; exit 2; }}; {run}", crate::MISSING),
    }
}

/// Agents the repo shows signs of using.
pub fn detect(repo: &Path) -> Vec<Agent> {
    ALL.into_iter()
        .filter(|a| {
            let signs = &a.spec().repo;
            signs.folders.iter().any(|f| repo.join(f).is_dir())
                || signs.files.iter().any(|f| repo.join(f).is_file())
        })
        .collect()
}

pub fn config_path(a: Agent, repo: &Path) -> PathBuf {
    repo.join(a.spec().repo.hooks)
}

pub fn installed(a: Agent, repo: &Path) -> bool {
    std::fs::read_to_string(config_path(a, repo))
        .is_ok_and(|t| a.events().iter().all(|e| t.contains(&marker(a, e))))
}

/// The repository's file has our hooks, in a set that is switched off: the agent does not run them.
pub fn switched_off(a: Agent, repo: &Path) -> bool {
    a == Agent::Antigravity
        && std::fs::read_to_string(config_path(a, repo))
            .ok()
            .and_then(|t| parse_json(Some(&t)).ok())
            .is_some_and(|v| v[a.spec().hooks.under]["enabled"] == false)
}

/// A user-level config that also applies to this agent but lives outside the repo, which
/// `smith init` never edits.
pub fn user_level_hint(a: Agent) -> Option<&'static str> {
    a.spec().repo.also_read
}

/// The first of the files that exists, else the first.
pub(crate) fn first_of(dir: &Path, files: &[&str]) -> Option<PathBuf> {
    let there = files.iter().find(|f| dir.join(f).is_file());
    there.or(files.first()).map(|f| dir.join(f))
}

/// Idempotent merge of our hooks into an agent config. Other settings and hooks are kept;
/// text is returned unchanged when everything is already present. Errors on unparsable input
/// rather than overwriting it. (JSON key order may change; TOML is appended to, so comments stay.)
pub fn merge_hooks(a: Agent, existing: Option<&str>) -> Result<String, String> {
    (a.spec().repo.merge)(a, existing)
}

/// [`merge_hooks`] for JSON settings with a list per event.
pub(crate) fn merge_settings(a: Agent, existing: Option<&str>) -> Result<String, String> {
    let spec = &a.spec().hooks;
    let mut root = parse_json(existing)?;
    let obj = root
        .as_object_mut()
        .ok_or("existing config is not a JSON object")?;
    if spec.versioned {
        obj.entry("version").or_insert(json!(1));
    }
    let hooks = if spec.bare {
        obj
    } else {
        obj.entry(spec.under)
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or_else(|| format!("`{}` is not an object", spec.under))?
    };
    let mut changed = false;
    for e in a.events() {
        let list = hooks
            .entry(e.to_string())
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .ok_or_else(|| format!("`{}.{e}` is not an array", spec.under))?;
        let want = (spec.entry)(e, &wrapper(a, e));
        if let Some(older) = spec.older
            && let Some(old) = list.iter_mut().find(|x| **x == older(&want))
        {
            *old = want;
            changed = true;
        } else if !list.iter().any(|x| x.to_string().contains(&marker(a, e))) {
            list.push(want);
            changed = true;
        }
    }
    if let Some(names_calls) = spec.names_calls
        && let Some(list) = hooks.get_mut("PreToolUse").and_then(|l| l.as_array_mut())
        && !list.iter().any(|x| x.to_string().contains(NAMES_CALLS))
    {
        list.push(names_calls(SERVER));
        changed = true;
    }
    match existing {
        Some(t) if !changed => Ok(t.to_string()),
        _ => pretty(&root),
    }
}
