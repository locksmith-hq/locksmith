//! Reading a recording backwards: from something that happened, up through the programs that led to it, to the tool
//! call that asked for it. And forwards: what a tool call did that its own words do not say.
use crate::agents::Agents;
use crate::row::{Act, Row, Source};
use crate::secret::is_secret;
use serde::Serialize;
use std::collections::{HashMap, HashSet};

mod heard;
mod places;
mod words;

use heard::*;
pub(crate) use places::*;
pub(crate) use words::*;

/// A tool call an agent made.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Call {
    pub t: u64,
    /// When the answer came. Agents give none for a call they refuse: then when the next one began, if that has an answer.
    pub until: Option<u64>,
    pub agent: String,
    pub session: String,
    pub id: String,
    pub tool: String,
    pub asks: Vec<String>,
    pub ok: Option<bool>,
    /// The process that reported it: the agent's hook, or the agent.
    pub pid: u32,
    /// How the recorder knows of it.
    pub source: Source,
}

/// Where to take the calls of each agent from: a call that two of them tell of must not be two. The one that knows most.
fn sources(rows: &[Row]) -> HashMap<&str, Source> {
    let mut many: HashMap<(&str, Source), usize> = HashMap::new();
    for r in rows {
        if let Act::Call { agent, source, .. } = &r.act {
            *many.entry((agent, *source)).or_default() += 1;
        }
    }
    let mut all: Vec<_> = many.into_iter().collect();
    // What went to a model may be cut off, or of a program that the agent only ran.
    all.sort_by_key(|((_, source), n)| (*source != Source::Model, *n, std::cmp::Reverse(*source)));
    all.into_iter().map(|(k, _)| k).collect()
}

/// How a program was tied to a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Tie {
    /// Proven: the agent gave the program it started the id of the call.
    Id,
    /// Proven: the agent started a program with the words of this one call, or touched the file this one call names.
    Words,
    /// It happened while only that one call was running. A guess, and shown as one: agents also do work of their own.
    Time,
}

/// A call and what happened.
#[derive(Debug, Serialize)]
pub struct Did<'a> {
    pub call: &'a Call,
    /// What it did, as [`Tie::Id`] or [`Tie::Words`] proves.
    pub rows: Vec<&'a Row>,
    /// How many of these rows have the call's id as their proof.
    pub by_id: usize,
    /// What happened while it ran and may be the agent's own work.
    pub meanwhile: Vec<&'a Row>,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct Why<'a> {
    /// What happened.
    pub what: &'a Row,
    /// The programs that led to it, the nearest first.
    pub programs: Vec<Step>,
    pub call: Option<(&'a Call, Tie)>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Step {
    pub pid: u32,
    pub command: String,
    /// This program was not started by the one below: it picked up this file.
    pub through: Option<String>,
}

/// Something worth a person's look.
#[derive(Debug, PartialEq, Serialize)]
pub struct Finding<'a> {
    pub kind: &'static str,
    pub object: String,
    pub by: String,
    /// The tool call it belongs to. An agent without a hook has none.
    pub call: Option<&'a Call>,
    pub tie: Option<Tie>,
}

struct Life {
    from: u64,
    parent: Option<u32>,
    through: Option<String>,
}

/// How long after a tool began its agent may write the call down. The most seen was 0.4 s, on a slow Mac.
const LATE: u64 = 1_000_000_000;

pub struct Story {
    pub rows: Vec<Row>,
    pub calls: Vec<Call>,
    /// Each life of a process id, oldest first: the system uses an id again.
    lives: HashMap<u32, Vec<Life>>,
    commands: HashMap<u32, Vec<(u64, String)>>,
    /// The call a program was started for, as it was told.
    ids: HashMap<u32, Vec<(u64, String)>>,
    /// Of each call, what its programs are found by.
    told: Vec<Told>,
    /// The name of the folder the agent was started in.
    folder: Option<String>,
}

impl Story {
    /// From the rows of one or more files (a recording and the calls its hooks wrote).
    pub fn new(mut rows: Vec<Row>) -> Self {
        rows.sort_by_key(|r| r.t);
        // Of the source that is asked, and of the others.
        let (mut heard, mut others) = (Heard::default(), HashMap::<Source, Heard>::new());
        let mut s = Self {
            rows: vec![],
            calls: vec![],
            lives: HashMap::new(),
            commands: HashMap::new(),
            ids: HashMap::new(),
            told: vec![],
            folder: None,
        };
        let sources = sources(&rows);
        for r in &rows {
            if let Act::Call { agent, source, .. } | Act::Answer { agent, source, .. } = &r.act
                && sources.get(agent.as_str()) != Some(source)
            {
                others.entry(*source).or_default().add(r);
                continue;
            }
            if let Act::Recording { folder, .. } = &r.act {
                let folder = slashes(folder);
                let name = folder.trim_end_matches('/').rsplit('/').next();
                s.folder = name.filter(|n| !n.is_empty()).map(str::to_owned);
            }
            match &r.act {
                Act::Start { child } => s.born(*child, r.t, Some(r.pid), None),
                Act::PickedUp {
                    path,
                    written_by,
                    followed: true,
                    program,
                } => {
                    s.born(r.pid, r.t, Some(*written_by), Some(path.clone()));
                    // It started before anybody followed it, so its command was not seen: its name has to do.
                    s.commands
                        .entry(r.pid)
                        .or_default()
                        .push((r.t, program.clone()));
                }
                Act::ForCall { id } => {
                    s.ids.entry(r.pid).or_default().push((r.t, id.clone()));
                }
                Act::Args { args } => s
                    .commands
                    .entry(r.pid)
                    .or_default()
                    .push((r.t, args.join(" "))),
                Act::Call { .. } | Act::Answer { .. } => heard.add(r),
                _ => {}
            }
            if !s.lives.contains_key(&r.pid) && r.pid != 0 {
                s.born(r.pid, 0, (r.ppid != 0).then_some(r.ppid), None);
            }
        }
        let Heard { calls, answers } = heard;
        s.calls = calls;
        for i in 0..s.calls.len() {
            if s.calls[i].until.is_none() {
                let session = &s.calls[i].session;
                s.calls[i].until = s.calls[i + 1..]
                    .iter()
                    .find(|c| c.session == *session)
                    .filter(|c| c.until.is_some())
                    .map(|c| c.t);
            }
        }
        s.rows = rows;
        s.told = s
            .calls
            .iter()
            .zip(answers)
            .map(|(c, answer)| {
                let hook = c.source == Source::Hook;
                let (agent, from) = if hook {
                    s.hook(c.pid, c.t)
                } else {
                    // Told by the agent itself, with a time in milliseconds.
                    (Some(c.pid), c.t.saturating_sub(1_000_000))
                };
                let answer = answer.filter(|_| hook);
                let began = |u| answer.map(|p| s.hook(p, u).1).filter(|b| *b > from);
                let until = c
                    .until
                    .map(|u| began(u).unwrap_or(if hook { u } else { u + 1_000_000 }));
                Told {
                    agent,
                    words: c.asks.iter().filter_map(|a| words_of(a)).collect(),
                    from,
                    until,
                }
            })
            .collect();
        for i in 0..s.calls.len() {
            if s.calls[i].ok.is_none() && s.calls[i].until.is_some() {
                s.calls[i].ok = s.ended(i).or_else(|| {
                    let mut all = [Source::Hook, Source::Log, Source::Model].into_iter();
                    all.find_map(|x| others.get(&x)?.outcome(&s.calls[i], &s.calls))
                });
            }
        }
        s
    }

    fn born(&mut self, pid: u32, from: u64, parent: Option<u32>, through: Option<String>) {
        self.lives.entry(pid).or_default().push(Life {
            from,
            parent,
            through,
        });
    }

    fn life(&self, pid: u32, t: u64) -> Option<&Life> {
        self.lives.get(&pid)?.iter().rev().find(|l| l.from <= t)
    }

    /// The commands a process ran in this life up to `t`, the latest first.
    fn ran(&self, pid: u32, t: u64) -> impl Iterator<Item = &(u64, String)> {
        let from = self.life(pid, t).map_or(0, |l| l.from);
        self.commands
            .get(&pid)
            .into_iter()
            .flatten()
            .rev()
            .filter(move |c| c.0 <= t && c.0 >= from)
    }

    /// The programs above a process, and the call they come from.
    ///
    /// The program that the agent itself started decides: its words are the ones of the call. What is below it is the
    /// work of that call, also when it looks like another one that runs at the same time.
    pub fn above(&self, pid: u32, t: u64) -> (Vec<Step>, Option<(&Call, Tie)>) {
        let (mut steps, mut seen, mut now): (Vec<Step>, _, _) =
            (vec![], HashSet::new(), Some((pid, t)));
        // The commands since the last agent: when, how many steps there were with it, and what.
        let mut below: Vec<(u64, usize, &str)> = vec![];
        // The program just below, and until when it is looked at.
        let mut under: Option<(u32, u64)> = None;
        let mut began = t;
        let mut by_time = None;
        while let Some((p, t)) = now {
            if !seen.insert(p) {
                break;
            }
            if self.told.iter().any(|c| c.agent == Some(p)) {
                // What the agent itself started. A program further down has the id too, or could make one up.
                if let Some(c) = under.and_then(|(child, t)| self.given(child, t, p)) {
                    if let Some(first) = below.last() {
                        steps.truncate(first.1);
                    }
                    return (steps, Some((c, Tie::Id)));
                }
                if !below.is_empty() {
                    match self.asked(&below, Some(p)) {
                        Some((n, Some(c))) => {
                            steps.truncate(n);
                            return (steps, Some((c, Tie::Words)));
                        }
                        // Two calls with the same words at the same time.
                        Some((_, None)) => return (steps, None),
                        None => {}
                    }
                    if by_time.is_none() {
                        let running =
                            |i: &usize| self.told[*i].agent == Some(p) && self.told[*i].runs(began);
                        let running: Vec<_> = (0..self.calls.len()).filter(running).collect();
                        if let [i] = running[..] {
                            by_time = Some((steps.len(), &self.calls[i]));
                        }
                    }
                }
                below.clear();
            }
            let life = self.life(p, t);
            for (at, command) in self.ran(p, t) {
                if steps.last().is_none_or(|s| s.command != *command) {
                    steps.push(Step {
                        pid: p,
                        command: command.clone(),
                        through: life.and_then(|l| l.through.clone()),
                    });
                }
                below.push((*at, steps.len(), command));
            }
            under = Some((p, t));
            began = life.map_or(t, |l| l.from);
            now = life.and_then(|l| l.parent.map(|p| (p, l.from.max(1))));
        }
        if let Some((n, Some(c))) = self.asked(&below, None) {
            steps.truncate(n);
            return (steps, Some((c, Tie::Words)));
        }
        match by_time {
            Some((n, c)) => {
                steps.truncate(n);
                (steps, Some((c, Tie::Time)))
            }
            None => (steps, None),
        }
    }

    /// The call of this agent whose id the program was started with.
    fn given(&self, pid: u32, t: u64, agent: u32) -> Option<&Call> {
        let from = self.life(pid, t).map_or(0, |l| l.from);
        let all = self.ids.get(&pid)?.iter();
        // The row comes right after the program's start, so one that is a little later is still this one's.
        let (_, id) = all
            .rev()
            .find(|i| i.0 >= from && i.0 <= t.max(from + 1_000_000_000))?;
        let i = (0..self.calls.len())
            .find(|i| self.calls[*i].id == *id && self.told[*i].agent == Some(agent))?;
        Some(&self.calls[i])
    }

    /// The first of these commands, from the agent down, that has the words of a call, with that call when it is only one.
    fn asked(
        &self,
        below: &[(u64, usize, &str)],
        by: Option<u32>,
    ) -> Option<(usize, Option<&Call>)> {
        below.iter().rev().find_map(|(at, n, command)| {
            let has = in_command(command);
            // `npm test -- --watch` has the words of `npm test` too: the call with the most words is meant.
            let fits = |i: usize| {
                let words = self.told[i].words.iter();
                let has = words.filter(|w| has(w)).map(String::len);
                has.max().unwrap_or(0)
            };
            self.only(by, *at, fits).map(|c| (*n, c))
        })
    }

    /// The call of this agent that ran at this time and fits best. `Some(None)` when several fit as well.
    fn only(
        &self,
        by: Option<u32>,
        at: u64,
        fits: impl Fn(usize) -> usize,
    ) -> Option<Option<&Call>> {
        let running = |i: &usize| self.told[*i].agent == by && self.told[*i].runs(at);
        let all: Vec<(usize, usize)> = (0..self.calls.len())
            .filter(running)
            .map(|i| (fits(i), i))
            .filter(|f| f.0 > 0)
            .collect();
        let best = all.iter().map(|f| f.0).max()?;
        let mut all: Vec<&Call> = all
            .iter()
            .filter(|f| f.0 == best)
            .map(|f| &self.calls[f.1])
            .collect();
        // Whether one without an answer still ran is not known. One with an answer did.
        if all.iter().any(|c| c.until.is_some()) {
            all.retain(|c| c.until.is_some());
        } else if let Some(last) = all.iter().map(|c| c.t).max() {
            all.retain(|c| c.t == last);
        }
        Some(if let [c] = all[..] { Some(c) } else { None })
    }

    /// The programs above what a row says, and the call it comes from.
    fn behind(&self, r: &Row) -> (Vec<Step>, Option<(&Call, Tie)>) {
        let (steps, call) = self.above(r.pid, r.t);
        let call = match call {
            Some((_, Tie::Id | Tie::Words)) => call,
            _ => self.named(r).or(call),
        };
        (steps, call)
    }

    /// The call that asked for this file, when the agent itself touches it, as the tools that edit files do.
    fn named(&self, r: &Row) -> Option<(&Call, Tie)> {
        let path = slashes(r.act.path()?);
        // 2 for this very file, 1 for one of this name in another folder than the project's.
        let fits = |i: usize| {
            let one = |a: &String| {
                // A patch says what it does with a file before its name.
                let a = a.trim();
                let a = ["Add File: ", "Update File: ", "Delete File: ", "Move to: "]
                    .iter()
                    .find_map(|p| a.strip_prefix(p))
                    .unwrap_or(a);
                let a = slashes(a);
                let a = a.strip_prefix("./").unwrap_or(&a);
                // Many write a file under a longer name first, to never leave half of one.
                let other_name = |p: &str| p.is_empty() || p.starts_with('.');
                if a.starts_with('/') || a.get(1..3) == Some(":/") {
                    return 2 * usize::from(path.strip_prefix(a).is_some_and(other_name));
                }
                let Some(above) = path.strip_suffix(a).filter(|_| a.len() > 1) else {
                    return 0;
                };
                match (above.strip_suffix('/'), &self.folder) {
                    _ if above.is_empty() => 2,
                    (Some(above), Some(f)) if above.rsplit('/').next() != Some(f) => 1,
                    (Some(_), _) => 2,
                    (None, _) => 0,
                }
            };
            self.calls[i].asks.iter().map(one).max().unwrap_or(0)
        };
        let c = match self.only(Some(r.pid), r.t, fits) {
            Some(c) => c?,
            None => self.about_to(r, fits)?,
        };
        let i = self.calls.iter().position(|x| std::ptr::eq(x, c))?;
        Some((c, if fits(i) == 2 { Tie::Words } else { Tie::Time }))
    }

    /// The next call for this very file, when the agent's own log or its model told of it a moment after the file was
    /// touched. The time there is when the agent got to write the call down, and on a busy computer the tool is at work by
    /// then: `OpenCode` starts it while it still waits to save its answer. A hook is waited for, so its time is right.
    fn about_to(&self, r: &Row, fits: impl Fn(usize) -> usize) -> Option<&Call> {
        let soon = |i: &usize| {
            let told = &self.told[*i];
            self.calls[*i].source != Source::Hook
                && told.agent == Some(r.pid)
                && (r.t..=r.t.saturating_add(LATE)).contains(&told.from)
                && fits(*i) == 2
        };
        let all: Vec<usize> = (0..self.calls.len()).filter(soon).collect();
        let first = all.iter().copied().min_by_key(|i| self.told[*i].from)?;
        // Another call for this file that began while the first one ran could as well be the one.
        let alone = |i: &usize| *i == first || !self.told[first].runs(self.told[*i].from);
        all.iter().all(alone).then(|| &self.calls[first])
    }

    /// How the program of a call ended, for agents that do not say whether it worked.
    fn ended(&self, i: usize) -> Option<bool> {
        let c = &self.calls[i];
        // The first one is the shell the agent started, and it ends as the command does.
        let first = self.rows.iter().find(|r| {
            self.told[i].runs(r.t)
                && matches!(r.act, Act::Args { .. })
                && matches!(self.above(r.pid, r.t).1, Some((x, Tie::Id | Tie::Words)) if std::ptr::eq(x, c))
        })?;
        self.rows.iter().find_map(|r| match r.act {
            Act::End { code, signal } if r.pid == first.pid && r.t >= first.t => {
                Some(code == 0 && signal == 0)
            }
            _ => None,
        })
    }

    /// The agent of a hook, which is the nearest program above it that is not a shell or the script that runs the hook,
    /// and when the agent started that.
    fn hook(&self, pid: u32, t: u64) -> (Option<u32>, u64) {
        let (mut p, mut from) = (pid, t);
        // A program without a command that may be the agent, and when it started the hook.
        let mut unnamed = None;
        for _ in 0..8 {
            let Some(life) = self.life(p, t) else {
                break;
            };
            if life.from > 0 {
                from = life.from;
            }
            let Some(above) = life.parent else {
                break;
            };
            p = above;
            match self.ran(p, t).next() {
                Some((_, cmd)) if is_shell(cmd) || is_hook_script(cmd) => {}
                Some(_) => return (Some(p), from),
                // On Windows a shell can be gone before anybody could read its command. It started just before the hook,
                // and an agent did not.
                None => {
                    unnamed.get_or_insert((Some(p), from));
                    let new = |l: &Life| l.from > 0 && t.saturating_sub(l.from) < 5_000_000_000;
                    if !self.life(p, t).is_some_and(new) {
                        break;
                    }
                }
            }
        }
        unnamed.unwrap_or((None, t))
    }

    /// Why a file is the way it is: every time something changed it, the last first.
    pub fn why(&self, path: &str) -> Vec<Why<'_>> {
        let hit = |r: &&Row| {
            (r.act.changes_a_file()
                && !matches!(r.act, Act::Saved { .. })
                && r.act.path().is_some_and(|p| p.contains(path)))
                || matches!(&r.act, Act::Connect { to, host, .. } | Act::Send { to, host, .. }
                    if to.contains(path) || host.contains(path))
        };
        self.rows
            .iter()
            .rev()
            .filter(hit)
            .map(|what| {
                let (programs, call) = self.behind(what);
                Why {
                    what,
                    programs,
                    call,
                }
            })
            .collect()
    }

    /// Every call with what it did, in order. Rows that belong to no call are the agent's own work.
    pub fn by_call(&self) -> Vec<Did<'_>> {
        let new = |call| Did {
            call,
            rows: vec![],
            by_id: 0,
            meanwhile: vec![],
        };
        let mut out: Vec<Did> = self.calls.iter().map(new).collect();
        for r in &self.rows {
            if let Some((c, tie)) = self.of(r)
                && let Some(o) = out.iter_mut().find(|o| std::ptr::eq(o.call, c))
            {
                match tie {
                    Tie::Id | Tie::Words => {
                        o.by_id += usize::from(tie == Tie::Id);
                        o.rows.push(r);
                    }
                    Tie::Time => o.meanwhile.push(r),
                }
            }
        }
        out
    }

    fn of(&self, r: &Row) -> Option<(&Call, Tie)> {
        (r.pid != 0
            && !matches!(
                r.act,
                Act::Call { .. } | Act::Answer { .. } | Act::Prompt { .. } | Act::Reply { .. }
            ))
        .then(|| self.behind(r).1)?
    }

    /// What tool calls did that is worth a look, each thing once. `home` and `project` are folders.
    pub fn findings(&self, home: &str, project: &str) -> Vec<Finding<'_>> {
        let (mut out, mut said) = (Vec::new(), HashSet::new());
        // What a program asked a name server is in the recording by name.
        let asked_names: HashSet<u32> = self
            .rows
            .iter()
            .filter(|r| matches!(r.act, Act::Lookup { .. }))
            .map(|r| r.pid)
            .collect();
        // The Locksmith app looks for keys left in files, and shows what it finds itself.
        let mut ours = HashSet::new();
        for r in &self.rows {
            match &r.act {
                Act::Ours { .. } => drop(ours.insert(r.pid)),
                Act::Start { child } => drop(ours.remove(child)),
                Act::Program { .. } | Act::PickedUp { .. } | Act::End { .. } => {
                    ours.remove(&r.pid);
                }
                Act::Read { .. } if ours.contains(&r.pid) => continue,
                _ => {}
            }
            if matches!(&r.act, Act::Connect { to, .. } | Act::Send { to, .. } if to.ends_with(":53"))
                && asked_names.contains(&r.pid)
            {
                continue;
            }
            let Some((kind, object)) = worth_a_look(&r.act, home, project) else {
                continue;
            };
            let (call, tie) = self.of(r).unzip();
            // Said or not, a secret that left is worth a look.
            let always = matches!(r.act, Act::Content { .. });
            // With hooks, what is of no call is the agent's own work: its settings, its model.
            if !always && call.is_none() && !self.calls.is_empty() {
                continue;
            }
            // What the agent said it would do is not a surprise.
            let asked = match &r.act {
                Act::Connect { host, .. } | Act::Send { host, .. } if !host.is_empty() => host,
                _ => &object,
            };
            if !always && call.is_some_and(|c| c.asks.iter().any(|a| a.contains(asked.as_str())))
                || !said.insert((kind, object.clone()))
            {
                continue;
            }
            let by = self
                .ran(r.pid, r.t)
                .next()
                .map(|c| c.1.clone())
                .unwrap_or_default();
            if our_note(&object, &by) || keeps_house(&r.act, &object, &by) {
                continue;
            }
            out.push(Finding {
                kind,
                object,
                by,
                call,
                tie,
            });
        }
        out
    }
}

/// The hook of this program, writing down the tool call. Anything else that writes there is a finding.
fn our_note(object: &str, by: &str) -> bool {
    let p = object.replace('\\', "/").to_ascii_lowercase();
    p.contains("/locksmith/calls") && by.contains("locksmith-agent-audit") && by.contains(" hook ")
}

#[cfg(test)]
mod tests;
