//! Conversations: the list, their names, and which are at work.

use super::*;

/// The newest recordings that match, up to `most`. `before`: only older ones than this one. `computer`: what the server
/// calls this one.
pub fn list(
    computer: &str,
    before: Option<&str>,
    most: usize,
    looking: &Looking,
) -> Result<Vec<Value>> {
    let kept = match looking.only_conversation() {
        Some(talk) => {
            if let Some(before) = before {
                good_id(before)?;
            }
            mirror::with(|m| m.list(before, most, talk))?
        }
        // A search is the index's.
        None => None,
    };
    let mut rows = match kept {
        Some(mut rows) => {
            rows.iter_mut()
                .for_each(|r| r["computer_id"] = computer.into());
            rows
        }
        None => list_at(Path::new(SOCKET), &ALL, computer, before, most, looking)?,
    };
    say(&mut rows, &at_work());
    Ok(rows)
}

pub(super) fn list_at(
    at: &Path,
    all: &Kept,
    computer: &str,
    before: Option<&str>,
    most: usize,
    looking: &Looking,
) -> Result<Vec<Value>> {
    let wanted = Wanted::new(looking)?;
    if let Some(before) = before {
        good_id(before)?;
    }
    let mut about = serde_json::to_value(looking).map_err(|_| unread())?;
    (about["before"], about["most"]) = (before.into(), most.into());
    if let Some(mut rows) = asked(at, "recordings", &about)? {
        for r in &mut rows {
            r["computer_id"] = computer.into();
        }
        return Ok(rows);
    }
    // Only here: one slow answer of the index must not hold up the others.
    let mut all = all.lock().unwrap_or_else(PoisonError::into_inner);
    let all = all.get_or_insert_default();
    // Without a recorder there is nothing to show. The page says what it needs.
    let Some(files) = files_at(at, all)? else {
        return Ok(vec![]);
    };
    // Each is read before the first is told: what a conversation changed is counted over all its recordings.
    let files = read_at(at, all, files)?;
    let titles = titles(all);
    let mut out = vec![];
    // A long conversation is in many recordings, and each has a row.
    let mut changed: HashMap<&str, Changed<'_>> = HashMap::new();
    for id in &files {
        if out.len() >= most {
            break;
        }
        let id = id.as_str();
        if before.is_some_and(|b| id >= b) {
            continue;
        }
        let known = &all[id];
        for part in &known.parts {
            let title = titles
                .get(part.conversation.as_str())
                .map(|(_, name)| *name);
            if let Some(matches) = wanted.matches(known, part, title) {
                let of = Of {
                    id,
                    computer,
                    known,
                    part,
                    title,
                };
                let conversation = part.conversation.as_str();
                let changed = if conversation.is_empty() {
                    Changed::of(&[part])
                } else {
                    changed
                        .entry(conversation)
                        .or_insert_with(|| {
                            let parts = all.values().flat_map(|k| &k.parts);
                            let parts = parts.filter(|p| p.conversation == conversation);
                            Changed::of(&parts.collect::<Vec<_>>())
                        })
                        .clone()
                };
                let row = of.row(changed, matches);
                out.push(serde_json::to_value(row).map_err(|_| unread())?);
            }
        }
    }
    Ok(out)
}

/// The newest name of each conversation, whichever recording has it.
pub fn titles(all: &All) -> HashMap<&str, (u64, &str)> {
    let mut newest: HashMap<&str, (u64, &str)> = HashMap::new();
    for (id, (t, name)) in all.values().flat_map(|k| &k.titles) {
        let had = newest.entry(id).or_insert((*t, name));
        if *t > had.0 {
            *had = (*t, name);
        }
    }
    newest
}

/// The files of all recordings here, also of those that a search does not find.
pub fn names() -> Result<HashSet<String>> {
    if let Some(names) = mirror::with(|m| m.names.clone())? {
        return Ok(names);
    }
    let Some(answer) = ask(Path::new(SOCKET), "list")? else {
        return Ok(HashSet::new());
    };
    Ok(files_of(answer)?.into_iter().map(|f| f.name).collect())
}

/// The recordings that are not over, in the words of the list. None when nothing records here.
pub fn working() -> Result<Option<Vec<Value>>> {
    let mut rows = match mirror::with(|m| m.working())? {
        Some(rows) => Some(rows),
        None => working_at(Path::new(SOCKET), &ALL)?,
    };
    if let Some(rows) = &mut rows {
        let said = at_work();
        let new = unheard(rows, &said).into_iter().filter(AtWork::runs);
        let new: Vec<_> = new.map(|a| new_one(&a)).collect();
        say(rows, &said);
        rows.extend(new);
    }
    Ok(rows)
}

/// The agent of the recorder that says itself whether it works.
pub(super) const SAYS: &str = "Claude Code";

pub(super) fn at_work() -> Vec<AtWork> {
    std::env::home_dir().map_or_else(Vec::new, |home| ls_agents::at_work::claude_code(&home))
}

/// The process of a recording: the end of its name.
fn process_of(row: &Value) -> Option<u32> {
    let name = row["name"].as_str()?;
    let name = name.strip_suffix(END).unwrap_or(name);
    name.rsplit_once('-')?.1.parse().ok()
}

/// On a busy Mac the recorder hears minutes later what an agent does. What Claude Code says itself is of now. Without a task
/// it can still wait for something it started, which only the recorder knows. While it asks the user, the recorder sees a tool
/// call without an end and takes it for work.
pub(super) fn say(rows: &mut [Value], said: &[AtWork]) {
    for r in rows {
        if r["agent"] != SAYS || r["open"] != true {
            continue;
        }
        let pid = process_of(r);
        if let Some(a) = said.iter().find(|a| Some(a.pid) == pid) {
            r["working"] = match a.doing {
                Doing::Works => true.into(),
                Doing::Rests => (r["working"] == true).into(),
                Doing::Asks => false.into(),
            };
            // It began to after the last thing that the recorder heard of, which can be long ago.
            let since = stamp(a.since * 1_000_000);
            if a.doing == Doing::Works
                && r["last_at"]
                    .as_str()
                    .is_some_and(|last| last < since.as_str())
            {
                r["last_at"] = since.into();
            }
        }
    }
}

/// Those that the recorder has not heard of yet.
pub(super) fn unheard(rows: &[Value], said: &[AtWork]) -> Vec<AtWork> {
    let known: Vec<_> = rows.iter().map(process_of).collect();
    // A recorder from before it told their names.
    if known.contains(&None) {
        return vec![];
    }
    let new = said.iter().filter(|a| !known.contains(&Some(a.pid)));
    new.copied().collect()
}

pub(super) fn new_one(a: &AtWork) -> Value {
    serde_json::json!({
        "agent": SAYS,
        "ended": false,
        "changed_at": null,
        "cut_at": null,
        "last_at": stamp(a.since * 1_000_000),
        "open": true,
        "working": a.doing == Doing::Works,
    })
}

pub(super) fn working_at(at: &Path, all: &Kept) -> Result<Option<Vec<Value>>> {
    if let Some(rows) = asked(at, "working", &Value::Null)? {
        return Ok(Some(rows));
    }
    let mut all = all.lock().unwrap_or_else(PoisonError::into_inner);
    let all = all.get_or_insert_default();
    let Some(files) = files_at(at, all)? else {
        return Ok(None);
    };
    let ids = read_at(at, all, files)?;
    let known = ids.iter().map(|id| &all[id]);
    let row = |k: &Known| {
        let part = k.parts.get(k.now).filter(|_| !k.ended)?;
        Some(serde_json::json!({
            "agent": k.agent,
            "ended": false,
            "changed_at": null,
            "cut_at": null,
            "last_at": stamp(part.last),
            "open": k.open,
            "working": part.turn.working(),
        }))
    };
    Ok(Some(known.filter_map(row).collect()))
}

/// What every recording says of its agent and of secrets, the newest first. None when nothing records here.
pub fn recorded() -> Result<Option<Vec<Value>>> {
    recorded_at(Path::new(SOCKET), &ALL)
}

pub(super) fn recorded_at(at: &Path, all: &Kept) -> Result<Option<Vec<Value>>> {
    if let Some(rows) = asked(at, "secrets", &Value::Null)? {
        return Ok(Some(rows));
    }
    let mut all = all.lock().unwrap_or_else(PoisonError::into_inner);
    let all = all.get_or_insert_default();
    let Some(files) = files_at(at, all)? else {
        return Ok(None);
    };
    let mut out = vec![];
    for id in read_at(at, all, files)? {
        let known = &all[&id];
        for part in &known.parts {
            let said = !part.conversation.is_empty();
            let one = Recorded {
                id: if said { &part.conversation } else { &id },
                agent: &known.agent,
                folder: &known.folder,
                began: part.began / 1_000_000,
                last: part.last / 1_000_000,
                secrets: &part.deeds,
            };
            out.push(serde_json::to_value(one).map_err(|_| unread())?);
        }
    }
    Ok(Some(out))
}
