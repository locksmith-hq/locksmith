//! The commands that read recordings.
use crate::Fail;
use crate::place::{Place, home_folder};
use crate::safe;
use agent_audit_core::content::routine;
use agent_audit_core::store::{Check, Loaded, load_from};
use agent_audit_core::story::{Did, Story, Tie};
use agent_audit_core::{Act, Left, Row, Source};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use time::OffsetDateTime;

fn files(folder: &Path) -> Result<Vec<PathBuf>, Fail> {
    let read = std::fs::read_dir(folder).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => Fail::from("nothing was recorded yet"),
        std::io::ErrorKind::PermissionDenied => {
            "recordings are kept where only an administrator can read them: use sudo".into()
        }
        _ => e.into(),
    })?;
    let mut f: Vec<PathBuf> = read
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "jsonl"))
        .collect();
    f.sort();
    Ok(f)
}

/// So much of one file with tool calls, of all of them, and so many files are looked at. The agent writes them.
const CALLS: u64 = 64 << 20;
const ALL_CALLS: u64 = 256 << 20;
const FILES: usize = 2000;

fn load(path: &Path) -> std::io::Result<Loaded> {
    load_from(safe::open(path)?)
}

/// The tool calls that hooks wrote. The folder belongs to the agent, so nothing in it may stop this command, and only
/// what a hook writes counts.
fn calls(folder: &Path) -> Vec<Row> {
    use std::io::Read;
    let mut all: Vec<_> = files(folder)
        .unwrap_or_default()
        .into_iter()
        // What `smith hook` refused. The recorder adds it as it is written, so nothing else reads it.
        .filter(|f| f.file_name().is_some_and(|n| n != "blocked.jsonl"))
        .filter_map(|f| {
            let m = std::fs::symlink_metadata(&f).ok()?;
            Some((std::cmp::Reverse(m.modified().ok()?), f))
        })
        .collect();
    all.sort();
    let (mut rows, mut room) = (vec![], ALL_CALLS);
    for (_, f) in all.into_iter().take(FILES) {
        let name = plain(&f.to_string_lossy());
        let most = CALLS.min(room);
        let read = safe::open(&f).and_then(|o| {
            let size = o.metadata()?.len();
            room -= size.min(most);
            Ok((size > most, load_from(o.take(most))?))
        });
        match read {
            Ok((long, l)) => {
                if long {
                    eprintln!("Warning: {name} is too long, so only its beginning is used.");
                } else if let Check::Broken { line } = l.check {
                    eprintln!("Warning: line {line} of {name} was changed after it was written.");
                }
                rows.extend(l.rows.into_iter().filter(|r| said(&r.act)));
            }
            Err(e) => eprintln!("Warning: {name} is left out: {e}"),
        }
    }
    rows
}

/// What a hook writes: the agent's own words.
fn said(act: &Act) -> bool {
    matches!(
        act,
        Act::Call { .. } | Act::Answer { .. } | Act::Prompt { .. } | Act::Reply { .. }
    )
}

fn pick(place: &Place, file: Option<&str>) -> Result<PathBuf, Fail> {
    match file {
        Some(f) if Path::new(f).exists() => Ok(f.into()),
        Some(f) => Ok(place.recordings().join(f)),
        None => files(&place.recordings())?
            .pop()
            .ok_or_else(|| "nothing was recorded yet".into()),
    }
}

fn span(rows: &[Row]) -> (u64, u64) {
    (
        rows.iter()
            .map(|r| r.t)
            .filter(|t| *t > 0)
            .min()
            .unwrap_or(0),
        rows.iter().map(|r| r.t).max().unwrap_or(0),
    )
}

/// A recording and the tool calls that agents of the same person wrote while it ran.
fn story(place: &Place, file: Option<&str>) -> Result<(Story, Loaded, PathBuf), Fail> {
    let path = pick(place, file)?;
    let l = load(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut rows = l.rows.clone();
    // The recorder adds the calls it sees being told of. Older recordings have none, and then the files of the hooks are asked.
    // Only then: a computer uses the number of a program again, so a call there can be of another agent.
    if !rows.iter().any(|r| said(&r.act))
        && let Some(folder) = place.calls(None)
    {
        let (from, to) = span(&rows);
        let child = |r: &Row| match r.act {
            Act::Start { child } => Some(child),
            _ => None,
        };
        let pids = rows.iter().flat_map(|r| [Some(r.pid), child(r)]);
        let has: std::collections::HashSet<u32> = pids.flatten().filter(|p| *p != 0).collect();
        // The hook is one of the agent's own programs, so a call of another agent is not taken for this one's.
        rows.extend(calls(&folder).into_iter().filter(|r| {
            r.t >= from && r.t <= to && (has.contains(&r.pid) || has.contains(&r.ppid))
        }));
    }
    Ok((Story::new(rows), l, path))
}

/// For another program (the desktop app): the same facts, as data.
fn data(v: &Value) -> Result<(), Fail> {
    println!("{v}");
    Ok(())
}

fn state(l: &Loaded) -> Value {
    match l.check {
        Check::Whole => json!({"state": "complete", "lost": l.lost}),
        Check::Open => json!({"state": "open", "lost": l.lost}),
        Check::Broken { line } => json!({"state": "changed", "line": line, "lost": l.lost}),
    }
}

fn warn(l: &Loaded) {
    match l.check {
        Check::Broken { line } => println!(
            "WARNING: this recording was changed after it was written, from line {line} on.\n"
        ),
        Check::Open => println!(
            "This recording has no end: the agent still runs, or Agent Audit was cut off.\n"
        ),
        Check::Whole => {}
    }
    if l.lost > 0 {
        println!(
            "WARNING: {} actions are missing, because they came faster than they could be written.\n",
            l.lost
        );
    }
}

fn clock(t: u64) -> String {
    let w = OffsetDateTime::from_unix_timestamp_nanos(i128::from(t))
        .unwrap_or(OffsetDateTime::UNIX_EPOCH);
    format!("{:02}:{:02}:{:02}", w.hour(), w.minute(), w.second())
}

/// A secret and where it is.
fn placed(of: &Left) -> String {
    let name = [&of.name, &of.kind].into_iter().find(|n| !n.is_empty());
    let name = name.map_or("a secret", String::as_str);
    let line = (of.line > 0).then(|| format!("line {}", of.line));
    let from = Some(of.from.clone()).filter(|f| !f.is_empty());
    let at: Vec<String> = from.into_iter().chain(line).collect();
    if at.is_empty() {
        return name.into();
    }
    format!("{name} ({})", at.join(", "))
}

/// A row in words.
fn say(r: &Row) -> Option<String> {
    words(r).map(|w| plain(&w))
}

/// Names and commands are the agent's own words, and must not steer the terminal they are shown in.
fn plain(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
                '\u{fffd}'
            } else {
                c
            }
        })
        .collect()
}

fn is_routine_folder(path: &str) -> bool {
    routine(path) || routine(&format!("{path}/"))
}

/// Every program reads hundreds of these, and they say nothing about the agent.
fn routine_reads(rows: &mut dyn Iterator<Item = &Row>) -> Option<String> {
    let n: u64 = rows
        .map(|r| match &r.act {
            Act::Read { path } if routine(path) => 1,
            Act::ManyFiles { path, read, .. } if is_routine_folder(path) => *read,
            _ => 0,
        })
        .sum();
    (n > 0).then(|| format!("read      {n} files of the system and of installed packages"))
}

fn words(r: &Row) -> Option<String> {
    Some(match &r.act {
        Act::Turn { open: true, .. } => "works on  what the user asked".into(),
        Act::Turn { .. } => "waits     for the user".into(),
        Act::Session { session, .. } => format!("works on  the conversation {session}"),
        Act::Title { title, .. } => format!("calls it  {title}"),
        Act::Args { args } => format!("ran       {}", short(&args.join(" "))),
        Act::Create { path } => format!("created   {path}"),
        Act::Read { path } if !routine(path) => format!("read      {path}"),
        Act::SecretRead { path, by, .. } if !by.is_empty() => {
            format!("blocked   from reading {path} by {by}")
        }
        Act::SecretRead {
            path,
            program,
            refused,
            ..
        } => {
            let what = if *refused {
                "refused   to read"
            } else {
                "secrets   read from"
            };
            let by = if program.is_empty() { "" } else { " by " };
            format!("{what} {path}{by}{program}")
        }
        Act::MaySend {
            to, host, holds, ..
        } => format!(
            "secrets   of {} may have been sent to {}",
            holds.join(", "),
            at(to, host)
        ),
        Act::LeftSecrets { path, secrets, .. } => {
            let mut names: Vec<&str> = secrets
                .iter()
                .map(|s| {
                    [&s.name, &s.kind, &s.from]
                        .into_iter()
                        .find(|n| !n.is_empty())
                })
                .map(|n| n.map_or("a secret", String::as_str))
                .collect();
            names.dedup();
            format!("secrets   left in {path}: {}", names.join(", "))
        }
        Act::OpenWrite { path } => format!("wrote     {path}"),
        Act::ManyFiles {
            path,
            files,
            deleted,
            other,
            read,
            ..
        } => {
            let read = if is_routine_folder(path) { 0 } else { *read };
            let all = [
                (*files, "written"),
                (*deleted, "deleted"),
                (*other, "other changes"),
                (read, "read"),
            ];
            let all: Vec<_> = all
                .iter()
                .filter(|(n, _)| *n > 0)
                .map(|(n, what)| format!("{n} {what}"))
                .collect();
            if all.is_empty() {
                return None;
            }
            format!("files     in {path}: {}", all.join(", "))
        }
        Act::Delete { path } => format!("deleted   {path}"),
        Act::Rename { from, path } => format!("renamed   {from} to {path}"),
        Act::Mkdir { path } => format!("new folder {path}"),
        Act::Rmdir { path } => format!("deleted folder {path}"),
        Act::Link { path } | Act::Symlink { path } => format!("linked    {path}"),
        Act::Mknod { path } => format!("made      {path}"),
        Act::Change { path, what } => format!("changed   {path} ({})", what.join(", ")),
        Act::Connect { to, proto, host } => format!("connected {} ({proto})", at(to, host)),
        Act::Send { to, proto, host } => format!("sent      {} ({proto})", at(to, host)),
        Act::Content {
            of,
            name,
            bytes,
            text,
            holds,
            secrets,
            later,
        } if of != "read" || !secrets.is_empty() => {
            let mut s = format!("{of:<9} {name}, {bytes} bytes");
            if *later {
                s += ", changed again since";
            }
            if !secrets.is_empty() {
                let all: Vec<String> = secrets.iter().map(placed).collect();
                s += &format!(", with {}", all.join(", "));
            } else if !holds.is_empty() {
                s += &format!(", with a secret from {}", holds.join(" and "));
            }
            if !text.is_empty() {
                s += &format!(": {}", short(text));
            }
            s
        }
        Act::Listen { to, .. } => format!("listens   {to}"),
        Act::Lookup { name } => format!("looked up {name}"),
        Act::Signal { target, signal } => format!("signal    {signal} to process {target}"),
        Act::Ours { .. } => {
            "the Locksmith app: it looks for keys left in files, which is not counted".into()
        }
        Act::PickedUp { path, program, .. } => {
            format!("{program} (not started by the agent) opened {path}")
        }
        Act::End { code, signal } if *code != 0 || *signal != 0 => format!(
            "failed    code {code}{}",
            if *signal != 0 {
                format!(", signal {signal}")
            } else {
                String::new()
            }
        ),
        _ => return None,
    })
}

fn at(to: &str, host: &str) -> String {
    if host.is_empty() {
        to.to_owned()
    } else {
        format!("{host} ({to})")
    }
}

fn short(s: &str) -> String {
    let one = plain(&s.replace('\n', " "));
    match one.char_indices().nth(160) {
        Some((i, _)) => format!("{}…", &one[..i]),
        None => one,
    }
}

pub fn list(place: &Place, as_data: bool) -> Result<(), Fail> {
    let mut all = vec![];
    for f in files(&place.recordings())? {
        let l = match load(&f) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("Warning: {} is left out: {e}", plain(&f.to_string_lossy()));
                continue;
            }
        };
        let agent = l.rows.iter().find_map(|r| {
            if let Act::Recording { agent, .. } = &r.act {
                Some(agent.as_str())
            } else {
                None
            }
        });
        let (from, to) = span(&l.rows);
        if as_data {
            all.push(json!({"file": f, "agent": agent, "from": from, "to": to, "rows": l.rows.len(), "check": state(&l)}));
            continue;
        }
        let state = match l.check {
            Check::Whole => "complete",
            Check::Open => "open",
            Check::Broken { .. } => "CHANGED",
        };
        println!(
            "{}  {:<14} {:>5}s {:>8} rows  {state}",
            f.display(),
            agent.unwrap_or("?"),
            to.saturating_sub(from) / 1_000_000_000,
            l.rows.len()
        );
    }
    if as_data { data(&json!(all)) } else { Ok(()) }
}

pub fn show(place: &Place, file: Option<&str>, as_data: bool) -> Result<(), Fail> {
    let (s, l, path) = story(place, file)?;
    if as_data {
        return data(
            &json!({"file": path, "check": state(&l), "rows": l.rows, "calls": s.by_call()}),
        );
    }
    warn(&l);
    println!("{}", path.display());
    let calls = s.by_call();
    if calls.is_empty() {
        println!(
            "No tool calls: this agent keeps none in a file, and it has no hook (`locksmith-agent-audit hooks install`). This is everything it did.\n"
        );
        l.rows.iter().for_each(|r| {
            if let Some(w) = say(r) {
                println!("{}  {w}", clock(r.t));
            }
        });
        if let Some(w) = routine_reads(&mut l.rows.iter()) {
            println!("{w}");
        }
        return Ok(());
    }
    println!("{}", whence(&calls));
    for Did {
        call: c,
        rows,
        by_id,
        meanwhile,
    } in calls
    {
        let ok = match c.ok {
            Some(true) => "worked",
            Some(false) => "failed",
            None => "",
        };
        let by = if by_id > 0 { "  (tied by its id)" } else { "" };
        println!(
            "\n{}  {} {}: {}  {ok}{by}",
            clock(c.t),
            plain(&c.agent),
            plain(&c.tool),
            short(&c.asks.join(" "))
        );
        rows.iter()
            .filter_map(|r| say(r))
            .for_each(|w| println!("            {w}"));
        if let Some(w) = routine_reads(&mut rows.iter().copied()) {
            println!("            {w}");
        }
        let more = meanwhile.iter().filter(|r| say(r).is_some()).count();
        if more > 0 {
            println!(
                "            {more} more actions at the same time, which may be the agent's own (`show --json` has them)"
            );
        }
    }
    Ok(())
}

/// Where the tool calls are from, so that a reader knows whom to believe.
fn whence(calls: &[Did]) -> String {
    let from = [
        (Source::Hook, "the agent's hook"),
        (Source::Log, "what the agent keeps of its session"),
        (Source::Model, "what went between the agent and its model"),
    ];
    let has = |s: &Source| calls.iter().any(|d| d.call.source == *s);
    let from: Vec<_> = from.iter().filter(|(s, _)| has(s)).map(|x| x.1).collect();
    format!("Tool calls from {}.", from.join(" and "))
}

pub fn why(place: &Place, text: &str, file: Option<&str>, as_data: bool) -> Result<(), Fail> {
    let (s, l, _) = story(place, file)?;
    let all = s.why(text);
    if as_data {
        return data(&json!({"check": state(&l), "why": all}));
    }
    warn(&l);
    if all.is_empty() {
        println!("Nothing in this recording changed or reached {text}.");
    }
    for w in all {
        println!("{}  {}", clock(w.what.t), say(w.what).unwrap_or_default());
        for p in &w.programs {
            println!("   because of   {}", short(&p.command));
            if let Some(t) = &p.through {
                println!("   which ran a file the agent wrote: {}", plain(t));
            }
        }
        match w.call {
            Some((c, tie)) => {
                println!(
                    "   asked for by {} {}: {}",
                    plain(&c.agent),
                    plain(&c.tool),
                    short(&c.asks.join(" "))
                );
                println!(
                    "                ({})",
                    match tie {
                        Tie::Id => "proven: the program was started with the id of this call",
                        Tie::Words => "proven: this call has the same command or names this file",
                        Tie::Time => "a guess: it was the only tool call running at that moment",
                    }
                );
            }
            None => println!("   no tool call explains this"),
        }
        println!();
    }
    Ok(())
}

pub fn look(
    place: &Place,
    file: Option<&str>,
    project: Option<&str>,
    as_data: bool,
) -> Result<(), Fail> {
    let (s, l, _) = story(place, file)?;
    let home = home_folder()
        .map(|h| h.to_string_lossy().into_owned())
        .unwrap_or_default();
    let project = match project {
        Some(p) => std::path::absolute(p)?.to_string_lossy().into_owned(),
        None => std::env::current_dir()?.to_string_lossy().into_owned(),
    };
    let f = s.findings(&home, &project);
    if as_data {
        return data(&json!({"check": state(&l), "project": project, "findings": f}));
    }
    warn(&l);
    if s.calls.is_empty() {
        println!(
            "The agent has no hook (`locksmith-agent-audit hooks install`), so what it was asked to do is here too.\n"
        );
    }
    if f.is_empty() {
        println!("Nothing the agent did not say. (Project: {project})");
    }
    for f in f {
        println!(
            "{}: {}\n   by           {}",
            f.kind,
            plain(&f.object),
            short(&f.by)
        );
        if let Some(c) = f.call {
            println!(
                "   asked for as {} {}",
                plain(&c.tool),
                short(&c.asks.join(" "))
            );
            if f.tie == Some(Tie::Time) {
                println!(
                    "                (a guess: it was the only tool call running at that moment)"
                );
            }
        }
        println!();
    }
    Ok(())
}

pub fn check(place: &Place, file: Option<&str>, as_data: bool) -> Result<ExitCode, Fail> {
    let path = pick(place, file)?;
    let l = load(&path)?;
    let (word, code) = match l.check {
        Check::Whole => ("complete and unchanged".to_owned(), 0),
        Check::Open => (
            "unchanged, and without an end: still recording, or cut off".to_owned(),
            3,
        ),
        Check::Broken { line } => (
            format!("CHANGED after it was written, from line {line} on"),
            1,
        ),
    };
    if as_data {
        data(&json!({"file": path, "check": state(&l)}))?;
        return Ok(ExitCode::from(code));
    }
    println!(
        "{}: {word}. {} rows, {} lost.",
        path.display(),
        l.rows.len(),
        l.lost
    );
    Ok(ExitCode::from(code))
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_audit_core::store::{Writer, append};

    fn row(t: u64, pid: u32, act: Act) -> Row {
        Row {
            t,
            pid,
            ppid: 0,
            linked: false,
            act,
        }
    }

    fn sample() -> (tempfile::TempDir, Place) {
        let d = tempfile::tempdir().unwrap();
        let p = Place::new(d.path().to_str().map(String::from));
        let mut w = Writer::create(&d.path().join("a.jsonl")).unwrap();
        w.put(row(
            1,
            5,
            Act::Recording {
                agent: "Codex".into(),
                platform: "x".into(),
                version: "0".into(),
                folder: String::new(),
                user: String::new(),
            },
        ))
        .unwrap();
        w.put(row(2, 5, Act::Start { child: 6 })).unwrap();
        w.put(row(
            5,
            6,
            Act::Args {
                args: vec!["make".into()],
            },
        ))
        .unwrap();
        w.put(row(
            6,
            6,
            Act::Create {
                path: "/etc/made".into(),
            },
        ))
        .unwrap();
        w.finish(0).unwrap();
        std::fs::create_dir(d.path().join("calls")).unwrap();
        let call = |id: &str| Act::Call {
            agent: "codex".into(),
            session: "s".into(),
            id: id.into(),
            tool: "Bash".into(),
            asks: vec!["make".into()],
            source: agent_audit_core::Source::Hook,
            sub: Default::default(),
        };
        append(
            &d.path().join("calls/c.jsonl"),
            vec![row(3, 5, call("1")), row(3, 99, call("other agent"))],
        )
        .unwrap();
        (d, p)
    }

    #[test]
    fn a_recording_is_read_with_its_own_calls_only() {
        let (_d, p) = sample();
        let (s, l, _) = story(&p, None).unwrap();
        assert_eq!(
            (l.check, s.calls.len(), s.calls[0].id.as_str()),
            (Check::Whole, 1, "1")
        );
        for r in [
            list(&p, false),
            show(&p, None, false),
            why(&p, "made", None, false),
            why(&p, "nothing", None, false),
            look(&p, Some("a.jsonl"), Some("/p"), false),
        ] {
            r.unwrap();
        }
        assert_eq!(check(&p, None, false).unwrap(), ExitCode::SUCCESS);
    }

    #[test]
    fn a_changed_recording_fails_the_check() {
        let (d, p) = sample();
        let f = d.path().join("a.jsonl");
        std::fs::write(
            &f,
            std::fs::read_to_string(&f)
                .unwrap()
                .replace("/etc/made", "/etc/mode"),
        )
        .unwrap();
        assert_eq!(check(&p, None, false).unwrap(), ExitCode::FAILURE);
        show(&p, None, false).unwrap();
    }

    #[test]
    fn nothing_recorded_is_said_plainly() {
        let d = tempfile::tempdir().unwrap();
        let p = Place::new(d.path().join("none").to_str().map(String::from));
        assert_eq!(
            list(&p, false).unwrap_err().to_string(),
            "nothing was recorded yet"
        );
    }

    #[test]
    fn long_commands_are_cut_and_every_change_has_words() {
        assert_eq!(short(&"é".repeat(200)).chars().count(), 161);
        assert_eq!(say(&row(1, 1, Act::End { code: 0, signal: 0 })), None);
        assert!(
            say(&row(1, 1, Act::End { code: 2, signal: 9 }))
                .unwrap()
                .contains("signal 9")
        );
        let odd = say(&row(
            1,
            1,
            Act::Create {
                path: "/a\u{1b}[2J\u{202e}b".into(),
            },
        ))
        .unwrap();
        assert!(!odd.contains('\u{1b}') && !odd.contains('\u{202e}'));
        assert_eq!(clock(1_798_185_600_000_000_000), "08:00:00");
    }

    #[test]
    fn a_program_gets_the_same_facts_as_data() {
        let (_d, p) = sample();
        for r in [
            list(&p, true),
            show(&p, None, true),
            why(&p, "made", None, true),
            look(&p, None, Some("/p"), true),
        ] {
            r.unwrap();
        }
        assert_eq!(check(&p, None, true).unwrap(), ExitCode::SUCCESS);
        let (s, l, _) = story(&p, None).unwrap();
        assert_eq!(state(&l)["state"], "complete");
        let why = serde_json::to_value(s.why("made")).unwrap();
        assert_eq!(
            (&why[0]["call"][0]["tool"], &why[0]["call"][1]),
            (&json!("Bash"), &json!("words"))
        );
    }

    #[test]
    fn a_recording_without_a_hook_still_shows_everything_and_has_a_word_for_each_change() {
        let d = tempfile::tempdir().unwrap();
        let p = Place::new(d.path().to_str().map(String::from));
        let mut w = Writer::create(&d.path().join("b.jsonl")).unwrap();
        let f = || "/p/f".to_owned();
        let to = || "1.2.3.4:443".to_owned();
        for (i, act) in [
            Act::OpenWrite { path: f() },
            Act::Delete { path: f() },
            Act::Rename {
                from: f(),
                path: "/p/g".into(),
            },
            Act::Mkdir { path: f() },
            Act::Rmdir { path: f() },
            Act::Link { path: f() },
            Act::Symlink { path: f() },
            Act::Mknod { path: f() },
            Act::Change {
                path: f(),
                what: vec!["length".into()],
            },
            Act::Connect {
                to: to(),
                proto: "tcp".into(),
                host: String::new(),
            },
            Act::Send {
                to: to(),
                proto: "udp".into(),
                host: String::new(),
            },
            Act::Listen {
                to: to(),
                proto: "tcp".into(),
            },
            Act::Lookup {
                name: "a.example".into(),
            },
            Act::Signal {
                target: 7,
                signal: 9,
            },
            Act::PickedUp {
                path: f(),
                written_by: 5,
                program: "cron".into(),
                followed: false,
            },
        ]
        .into_iter()
        .enumerate()
        {
            let r = row(i as u64 + 1, 5, act);
            assert!(say(&r).is_some(), "{r:?}");
            w.put(r).unwrap();
        }
        // No end: it is still being written.
        w.flush().unwrap();
        show(&p, None, false).unwrap();
        list(&p, false).unwrap();
        assert_eq!(check(&p, None, false).unwrap(), ExitCode::from(3));
        look(&p, None, Some("/p"), false).unwrap();
    }

    #[test]
    fn a_secret_that_left_and_ordinary_reads_have_words() {
        let content = |of: &str, holds: &[&str]| Act::Content {
            of: of.into(),
            name: "a.test:443 (192.0.2.1)".into(),
            bytes: 7,
            text: "two\nlines".into(),
            holds: holds.iter().map(|h| (*h).into()).collect(),
            secrets: vec![],
            later: false,
        };
        let w = say(&row(1, 5, content("sent", &["/p/.env"]))).unwrap();
        assert_eq!(
            w,
            "sent      a.test:443 (192.0.2.1), 7 bytes, with a secret from /p/.env: two lines"
        );
        assert!(say(&row(1, 5, content("read", &[]))).is_none());
        let mut named = content("sent", &["/p/.env"]);
        if let Act::Content { secrets, text, .. } = &mut named {
            text.clear();
            let is = |name: &str, kind: &str, from: &str, line| Left {
                name: name.into(),
                kind: kind.into(),
                from: from.into(),
                line,
            };
            *secrets = vec![
                is("DB_PASSWORD", "", "/p/.env", 3),
                is("", "github-pat", "", 7),
                is("", "", "", 0),
            ];
        }
        assert_eq!(
            say(&row(1, 5, named)).unwrap(),
            "sent      a.test:443 (192.0.2.1), 7 bytes, with DB_PASSWORD (/p/.env, line 3), github-pat (line 7), a secret"
        );
        let read = |p: &str| row(1, 5, Act::Read { path: p.into() });
        assert_eq!(say(&read("/p/a.rs")).unwrap(), "read      /p/a.rs");
        assert!(say(&read("/usr/lib/x.so")).is_none());
        let rows = [read("/usr/lib/x.so"), read("/p/a.rs")];
        let n = routine_reads(&mut rows.iter()).unwrap();
        assert!(n.contains(" 1 files"), "{n}");
        assert!(routine_reads(&mut rows[1..].iter()).is_none());
        assert_eq!(at("192.0.2.1:9", "a.test"), "a.test (192.0.2.1:9)");
    }

    #[test]
    fn what_the_agent_did_not_say_is_found() {
        let (d, p) = sample();
        let mut w = Writer::create(&d.path().join("z.jsonl")).unwrap();
        w.put(row(2, 5, Act::Start { child: 6 })).unwrap();
        w.put(row(
            5,
            6,
            Act::Args {
                args: vec!["make".into()],
            },
        ))
        .unwrap();
        w.put(row(
            6,
            6,
            Act::Read {
                path: "/home/a/.aws/credentials".into(),
            },
        ))
        .unwrap();
        w.put(row(
            7,
            6,
            Act::OpenWrite {
                path: "/home/a/.bashrc".into(),
            },
        ))
        .unwrap();
        w.finish(0).unwrap();
        let (s, ..) = story(&p, Some("z.jsonl")).unwrap();
        assert_eq!(s.findings("/home/a", "/p").len(), 2);
        look(&p, Some("z.jsonl"), None, false).unwrap();
        show(&p, Some("z.jsonl"), false).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn nothing_in_the_folder_of_the_agent_stops_or_fools_the_commands() {
        let d = tempfile::tempdir().unwrap();
        let folder = d.path().join("calls");
        std::fs::create_dir_all(folder.join("folder.jsonl")).unwrap();
        let row = |act| Row {
            t: 5,
            pid: 7,
            ppid: 1,
            linked: false,
            act,
        };
        let call = Act::Call {
            agent: "codex".into(),
            session: "s".into(),
            id: "1".into(),
            tool: "shell".into(),
            asks: vec!["ls".into()],
            source: agent_audit_core::Source::Hook,
            sub: Default::default(),
        };
        let forged = Act::Delete {
            path: "/etc/x".into(),
        };
        let rows = vec![row(call.clone()), row(forged)];
        agent_audit_core::store::append(&folder.join("a.jsonl"), rows).unwrap();
        std::os::unix::fs::symlink("/dev/zero", folder.join("link.jsonl")).unwrap();
        std::os::unix::fs::symlink("nowhere", folder.join("lost.jsonl")).unwrap();
        let pipe = std::process::Command::new("mkfifo")
            .arg(folder.join("pipe.jsonl"))
            .status();
        assert!(pipe.unwrap().success());
        std::fs::write(folder.join("\u{1b}[2Jodd.jsonl"), "x\n").unwrap();
        // Far more than fits in memory.
        let long = std::fs::File::create(folder.join("long.jsonl")).unwrap();
        long.set_len(1 << 40).unwrap();
        assert_eq!(calls(&folder), [row(call)]);
    }
}
