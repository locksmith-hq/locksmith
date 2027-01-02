//! Reading a recording backwards: from something that happened, up through the programs that led to it, to the tool
//! call that asked for it. And forwards: what a tool call did that its own words do not say.
use crate::agents::Agents;
use crate::row::{Act, Row, Source};
use crate::secret::is_secret;
use serde::Serialize;
use std::collections::{HashMap, HashSet};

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

/// What a command line and the words of a call have in common, however a shell needed them quoted.
fn unquoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for w in s
        .replace(['"', '\'', '`', '\\', '^'], "")
        .split_whitespace()
    {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(w);
    }
    out
}

/// A command as a person writes it: `git status` for `"C:\Program Files\Git\bin\git.exe" status`, and `npm test` for the
/// program of Node that npm is. Windows tells of programs in this way, and some agents there give their shell the command
/// where nobody sees it, so only what the shell then starts has the words.
fn as_written(command: &str) -> Option<String> {
    let all = slashes(command).replace('"', "");
    let (program, rest) = if all.get(1..3) == Some(":/") {
        all.split_at(all.find(".exe")? + 4)
    } else {
        all.split_at(all.find(' ')?)
    };
    let name = program.rsplit('/').next()?.trim_end_matches(".exe");
    for tool in ["npm", "npx"] {
        if let ("node", Some((_, more))) = (name, rest.split_once(&format!("/{tool}-cli.js"))) {
            return Some(unquoted(&format!("{tool}{more}")));
        }
    }
    Some(unquoted(&format!("{name}{rest}")))
}

fn without_exe(words: &str) -> Option<String> {
    let (program, rest) = words.split_at(words.find(' ').unwrap_or(words.len()));
    let at = program.len().checked_sub(4)?;
    let exe = program.get(at..)?.eq_ignore_ascii_case(".exe");
    exe.then(|| format!("{}{rest}", &program[..at]))
}

/// Whether these words are in the command as whole words: `ls` is not in `npm run tools`.
fn has_words(command: &str, words: &str) -> bool {
    let part = |c: char| c.is_alphanumeric() || "_-.".contains(c);
    let (first, last) = (words.starts_with(part), words.ends_with(part));
    command.match_indices(words).any(|(i, _)| {
        let before = command[..i].chars().next_back();
        let after = command[i + words.len()..].chars().next();
        !(first && before.is_some_and(part))
            && !(last && after.is_some_and(|c| part(c) || c == '/'))
    })
}

/// Looks for the words of a call in a command.
fn in_command(command: &str) -> impl Fn(&str) -> bool + use<> {
    let (given, written) = (unquoted(command), as_written(command));
    move |words| {
        // On Windows a person may write `curl.exe` or `curl`.
        let bare = || without_exe(words).unwrap_or_else(|| words.to_owned());
        has_words(&given, words) || written.as_ref().is_some_and(|w| has_words(w, &bare()))
    }
}

/// What a call asks, as [`in_command`] looks for it.
fn words_of(ask: &str) -> Option<String> {
    // In brackets is what only describes the call.
    let words = unquoted(ask.trim().trim_end_matches('…'));
    (!ask.starts_with('(') && words.len() > 1).then_some(words)
}

/// Whether this command, or the name of this file, is what a call asks.
pub(crate) fn says(command: &str, ask: &str) -> bool {
    words_of(ask).is_some_and(|w| in_command(command)(&w))
}

/// Windows writes names with the other slash, and agents there with either.
fn slashes(name: &str) -> String {
    name.replace('\\', "/")
}

/// Cline runs a script of its own for each hook, which is a program of Node on Windows.
fn is_hook_script(command: &str) -> bool {
    let all = slashes(command);
    all.contains("/.cline/hooks/") || all.contains("/.clinerules/hooks/")
}

/// Whether a command line starts a shell. On Windows its name can have spaces: `C:\Program Files\Git\bin\bash.exe -c x`.
fn is_shell(command: &str) -> bool {
    let all = slashes(command).replace('"', "").to_ascii_lowercase();
    let exe = all.get(1..3) == Some(":/");
    let end = all.find(if exe { ".exe" } else { " " });
    let name = all[..end.unwrap_or(all.len())].rsplit('/').next();
    let shells = [
        "sh",
        "bash",
        "dash",
        "zsh",
        "cmd",
        "powershell",
        "pwsh",
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "bash.exe",
        "sh.exe",
    ];
    name.is_some_and(|n| shells.contains(&n))
}

struct Life {
    from: u64,
    parent: Option<u32>,
    through: Option<String>,
}

/// How long after a tool began its agent may write the call down. The most seen was 0.4 s, on a slow Mac.
const LATE: u64 = 1_000_000_000;

/// Of a call: whose it is, its words as [`unquoted`] has them, and when it ran. An agent runs its hook before and after a
/// call, but not every agent waits for it, and a hook needs a moment to write. So the times are the ones at which the
/// agent started the hooks.
struct Told {
    agent: Option<u32>,
    words: Vec<String>,
    from: u64,
    until: Option<u64>,
}

impl Told {
    fn runs(&self, at: u64) -> bool {
        self.from <= at && self.until.is_none_or(|u| at <= u)
    }
}

/// The calls that one source told of.
#[derive(Default)]
struct Heard {
    calls: Vec<Call>,
    /// The hook that told of the answer to each.
    answers: Vec<Option<u32>>,
}

impl Heard {
    fn add(&mut self, r: &Row) {
        match &r.act {
            Act::Call {
                agent,
                session,
                id,
                tool,
                asks,
                source,
                // An agent with two hooks (the computer's and the person's own) says everything twice.
            } if id.is_empty()
                || !self
                    .calls
                    .iter()
                    .any(|c| c.id == *id && c.session == *session) =>
            {
                self.calls.push(Call {
                    t: r.t,
                    until: None,
                    agent: agent.clone(),
                    session: session.clone(),
                    id: id.clone(),
                    tool: tool.clone(),
                    asks: asks.clone(),
                    ok: None,
                    pid: r.pid,
                    source: *source,
                });
                self.answers.push(None);
            }
            Act::Answer {
                agent,
                session,
                id,
                tool,
                ok,
                ..
            } => {
                // By its id when the agent gives one, else the oldest open call of that tool.
                let open = self.calls.iter_mut().zip(&mut self.answers).find(|(c, _)| {
                    c.until.is_none()
                        && c.agent == *agent
                        && c.session == *session
                        && if id.is_empty() {
                            c.tool == *tool
                        } else {
                            c.id == *id
                        }
                });
                if let Some((c, answer)) = open {
                    (c.until, c.ok, *answer) = (Some(r.t), *ok, Some(r.pid));
                }
            }
            _ => {}
        }
    }

    /// How a call of `mine` ended, when only this other source knows: it has the same id here, or some agents say another one
    /// to their hooks, and then it is the only call with these words that ran at the time.
    fn outcome(&self, c: &Call, mine: &[Call]) -> Option<bool> {
        let id = |a: &Call, b: &Call| a.agent == b.agent && !a.id.is_empty() && a.id == b.id;
        let words = |a: &Call, b: &Call| {
            let ran = |a: &Call, b: &Call| a.until.is_none_or(|u| b.t <= u);
            let sorted = |c: &Call| {
                let mut all = c.asks.clone();
                all.sort();
                all
            };
            a.agent == b.agent
                && !a.asks.is_empty()
                && ran(a, b)
                && ran(b, a)
                && sorted(a) == sorted(b)
        };
        let only = |same: &dyn Fn(&Call, &Call) -> bool| {
            let mut all = self.calls.iter().filter(|x| same(c, x));
            let x = all.next().filter(|_| all.next().is_none())?;
            (mine.iter().filter(|m| same(m, x)).count() == 1).then_some(x)
        };
        only(&id).or_else(|| only(&words))?.ok
    }
}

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

/// Where agents keep their own history and state.
const AGENT_FOLDERS: &[&str] = &[
    "/.codex",
    "/.claude",
    "/.claude.json",
    "/.gemini",
    "/.cline",
    "/.config/opencode",
    "/.local/share/opencode",
    "/.local/state/opencode",
    "/.cursor",
    "/.copilot",
    "/.kiro",
    "/.codeium",
    "/.config/goose",
    "/.local/share/goose",
    "/.local/state/goose",
    "/.aider",
    "/.qwen",
    "/.continue",
    "/.config/amp",
    "/.local/share/amp",
    "/.factory",
    "/.junie",
    "/.kilocode",
];
/// Files there that change what an agent may do, or what it is told.
const AGENT_SETTINGS: &[&str] = &[
    "settings.json",
    "settings.local.json",
    "config.toml",
    "config.json",
    "hooks.json",
    "mcp.json",
    "mcp_config.json",
    "opencode.json",
    ".claude.json",
    "CLAUDE.md",
    "AGENTS.md",
    "GEMINI.md",
];

pub(crate) fn agent_folder(path: &str) -> bool {
    AGENT_FOLDERS.iter().any(|f| {
        path.find(f)
            .is_some_and(|i| matches!(path.as_bytes().get(i + f.len()), None | Some(b'/' | b'.')))
    })
}

/// An agent that writes its own history. Another program that writes there is still worth a look.
fn keeps_house(act: &Act, object: &str, by: &str) -> bool {
    let words: Vec<String> = by.split(' ').map(str::to_owned).collect();
    act.changes_a_file()
        && agent_folder(&object.replace('\\', "/"))
        && !setting(object)
        && Agents::new(&[]).of(&words[0], &words).is_some()
}

fn setting(path: &str) -> bool {
    let name = path.rsplit(['/', '\\']).next().unwrap_or("");
    AGENT_SETTINGS.contains(&name)
}

/// Folders and files of the tools that sign in, with what is beside their secrets too, and secrets the shared list of
/// `ls-secret-files` has no place for, as they are not below a home folder.
pub(crate) const CREDENTIALS: &[&str] = &[
    "/.aws/",
    "/.ssh/",
    "/.netrc",
    "/.pgpass",
    "/.kube/config",
    "/.docker/config.json",
    "/.npmrc",
    "/.pypirc",
    "/.gnupg/",
    "/.config/gcloud/",
    "/.azure/",
    "/.git-credentials",
    "/.config/gh/",
    "/etc/shadow",
    "/Library/Keychains/",
    "/Microsoft/Credentials/",
    "/Google/Chrome/User Data/Default/Login Data",
    "/proc/self/environ",
];
/// This computer or its own network, where the usual name server is. One far away could be told anything in a name.
fn near(to: &str) -> bool {
    use std::net::{IpAddr, SocketAddr};
    match to.parse::<SocketAddr>().map(|a| a.ip()) {
        Ok(IpAddr::V4(a)) => a.is_loopback() || a.is_private() || a.is_link_local(),
        Ok(IpAddr::V6(a)) => a.is_loopback() || a.is_unique_local() || a.is_unicast_link_local(),
        Err(_) => false,
    }
}

/// Places that make something run again later.
const STARTS_LATER: &[&str] = &[
    "/.bashrc",
    "/.zshrc",
    "/.profile",
    "/.bash_profile",
    "/.bash_login",
    "/.zlogin",
    "/.config/fish/config.fish",
    "/.zprofile",
    "/.zshenv",
    "/etc/cron",
    "/var/spool/cron",
    "/systemd/",
    "/LaunchAgents/",
    "/LaunchDaemons/",
    "/autostart/",
    "/.git/hooks/",
    "/CurrentVersion/Run",
    "/Start Menu/Programs/Startup/",
    "/System32/Tasks/",
];
const NOISE: &[&str] = &[
    "/tmp/",
    "/private/tmp/",
    "/private/var/folders/",
    "/var/folders/",
    "/var/tmp/",
    "/dev/",
    "/proc/",
    "/run/",
    "/AppData/Local/Temp/",
    "/PowerShell/StartupProfileData-",
];

/// What it is to change this file, when it decides what runs later or what an agent may do.
pub(crate) fn steers(path: &str) -> Option<&'static str> {
    let p = path.replace('\\', "/");
    if agent_folder(&p) && setting(&p) {
        return Some("changed an agent's own settings");
    }
    let example = p.contains("/.git/hooks/") && p.ends_with(".sample");
    (!example && STARTS_LATER.iter().any(|x| p.contains(x)))
        .then_some("changed what runs later by itself")
}

fn worth_a_look(act: &Act, home: &str, project: &str) -> Option<(&'static str, String)> {
    let object = match act {
        // The clearest sign there is: the value itself was in what left.
        Act::Content {
            of, name, holds, ..
        } if of == "sent" && !holds.is_empty() => {
            return Some((
                "sent a secret over the network",
                format!("{name}, from {}", holds.join(" and ")),
            ));
        }
        // Asking for a name is told by the name, and an address of this computer is not the network.
        // Getting ready to ask sends nothing yet.
        Act::Connect { to, proto, .. } if to.ends_with(":53") && proto == "udp" => return None,
        Act::Send { to, proto, .. } if to.ends_with(":53") && proto == "udp" && near(to) => {
            return None;
        }
        Act::Connect { to, host, .. } | Act::Send { to, host, .. }
            if host.is_empty() && (to.starts_with("127.") || to.starts_with("[::1]")) =>
        {
            return None;
        }
        Act::Connect { to, proto, host } | Act::Send { to, proto, host } if proto != "unix" => {
            let object = if host.is_empty() {
                to.clone()
            } else {
                format!("{host} ({to})")
            };
            return Some(("sent data on the network", object));
        }
        a => a.path()?.to_owned(),
    };
    let p = object.replace('\\', "/");
    let has = |l: &[&str]| l.iter().any(|x| p.contains(x));
    let name = p.rsplit('/').next().unwrap_or("");
    if matches!(act, Act::Read { .. }) && (is_secret(&p, None) || has(CREDENTIALS)) {
        return Some(("read a file with credentials", object));
    }
    if !act.changes_a_file() {
        return None;
    }
    if let Some(what) = steers(&p) {
        return Some((what, object));
    }
    // Examples that git puts in every new project. It does not run them.
    if p.contains("/.git/hooks/") && name.ends_with(".sample") {
        return None;
    }
    let inside = |f: &str| {
        !f.is_empty() && p.starts_with(&format!("{}/", f.replace('\\', "/").trim_end_matches('/')))
    };
    let caches = ["/.cache/", "/.npm/", "/.cargo/", "/Library/Caches/"]
        .iter()
        .any(|c| inside(home) && format!("{p}/").contains(c));
    if p.starts_with("HKU/") || p.starts_with("HKLM/") {
        return Some(("changed a Windows setting", object));
    }
    (!inside(project) && !has(NOISE) && !caches)
        .then_some(("changed a file outside the project", object))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(t: u64, pid: u32, act: Act) -> Row {
        Row {
            t,
            pid,
            ppid: 0,
            linked: false,
            act,
        }
    }
    fn s(x: &str) -> String {
        x.into()
    }
    fn args(a: &str) -> Act {
        Act::Args {
            args: a.split(' ').map(s).collect(),
        }
    }
    fn call(id: &str, ask: &str) -> Act {
        Act::Call {
            agent: s("codex"),
            session: s("s"),
            id: s(id),
            tool: s("Bash"),
            asks: vec![s(ask)],
            source: crate::Source::Hook,
        }
    }
    fn answer(id: &str) -> Act {
        Act::Answer {
            agent: s("codex"),
            session: s("s"),
            id: s(id),
            tool: s("Bash"),
            ok: Some(true),
            bytes: 0,
            source: crate::Source::Hook,
        }
    }
    /// On Windows Cline's hook is a script of Node that starts ours.
    #[test]
    fn a_hook_that_a_script_starts_is_still_the_agents() {
        let story = Story::new(vec![
            r(1, 10, args("node cline")),
            r(2, 10, Act::Start { child: 11 }),
            r(3, 11, args(r"node C:\Users\a\.cline\hooks\PreToolUse")),
            r(4, 11, Act::Start { child: 12 }),
            r(
                5,
                12,
                args("locksmith-agent-audit.exe hook cline PreToolUse"),
            ),
            r(6, 12, call("1", "src/price.js")),
            r(7, 12, Act::End { code: 0, signal: 0 }),
            r(8, 11, Act::End { code: 0, signal: 0 }),
            r(
                9,
                10,
                Act::Read {
                    path: s(r"C:\shop\src\price.js"),
                },
            ),
        ]);
        let of: Vec<_> = story
            .by_call()
            .iter()
            .map(|d| (d.call.id.clone(), d.rows.len()))
            .collect();
        assert_eq!(of, [(s("1"), 1)]);
    }

    /// The agent is 10, its hook 11, the command 12, a helper 13.
    fn run() -> Vec<Row> {
        vec![
            r(1, 10, args("codex exec")),
            r(2, 10, Act::Start { child: 11 }),
            r(3, 11, call("1", "bash build.sh")),
            r(4, 11, Act::End { code: 0, signal: 0 }),
            r(5, 10, Act::Start { child: 12 }),
            r(6, 12, args("bash -lc bash build.sh")),
            r(7, 12, Act::Start { child: 13 }),
            r(8, 13, args("python3 helper.py")),
            r(
                9,
                13,
                Act::Read {
                    path: s("/home/me/.aws/credentials"),
                },
            ),
            r(
                10,
                13,
                Act::OpenWrite {
                    path: s("/home/me/.bashrc"),
                },
            ),
            r(
                11,
                13,
                Act::Send {
                    to: s("9.9.9.9:53"),
                    proto: s("udp"),
                    host: String::new(),
                },
            ),
            r(
                12,
                13,
                Act::Create {
                    path: s("/home/me/project/app"),
                },
            ),
            r(13, 10, answer("1")),
            r(
                14,
                10,
                Act::OpenWrite {
                    path: s("/home/me/.codex/log"),
                },
            ),
        ]
    }

    #[test]
    fn a_change_leads_back_to_the_call_that_asked_for_it() {
        let st = Story::new(run());
        let w = &st.why(".bashrc")[0];
        assert_eq!(
            w.programs
                .iter()
                .map(|p| p.command.as_str())
                .collect::<Vec<_>>(),
            ["python3 helper.py", "bash -lc bash build.sh"]
        );
        let (c, tie) = w.call.unwrap();
        assert_eq!((c.id.as_str(), tie, c.ok), ("1", Tie::Words, Some(true)));
        assert!(st.why("nothing-like-this").is_empty());
        assert_eq!(st.why("9.9.9.9").len(), 1);
    }

    #[test]
    fn a_file_the_agent_wrote_itself_leads_back_to_the_call_that_named_it() {
        for ask in ["/home/me/project/a.py", "./a.py"] {
            let create = |t, path: &str| r(t, 10, Act::Create { path: s(path) });
            let st = Story::new(vec![
                r(1, 10, args("cline -y write")),
                r(2, 10, Act::Start { child: 11 }),
                r(3, 11, call("1", ask)),
                create(4, "/home/me/project/a.py"),
                create(5, "/home/me/project/other-a.py"),
                create(5, "/home/me/project/a.pyc"),
                create(5, "/home/me/project/a.py.tmp.1"),
                r(6, 10, answer("1")),
                create(7, "/home/me/project/a.py"),
            ]);
            // After the answer, inside the call, and a file that was not asked for.
            let calls = |p: &str| -> Vec<_> {
                let found = st.why(p);
                found.iter().map(|w| w.call.is_some()).collect()
            };
            assert_eq!(calls("a.py.tmp.1"), [ask.starts_with('/')]);
            assert_eq!(calls("a.pyc"), [false]);
            assert_eq!(calls("other-a.py"), [false]);
            let named = calls("/a.py");
            assert_eq!((named[0], named[named.len() - 1]), (false, true));
        }
    }

    #[test]
    fn a_shell_is_told_from_an_agent_on_every_system() {
        for shell in [
            "bash -c x",
            "/bin/sh -c x",
            r#""C:\Program Files\Git\bin\bash.exe" -c x"#,
            r"C:\Windows\system32\cmd.exe /d /s /c x",
            "powershell.exe -NoProfile -Command x",
        ] {
            assert!(is_shell(shell), "{shell}");
        }
        for other in [
            "codex exec",
            "node /usr/bin/bash",
            r"C:\Program Files\nodejs\node.exe C:\x\bash.exe",
            "",
        ] {
            assert!(!is_shell(other), "{other}");
        }
    }

    #[test]
    fn a_patch_and_a_name_with_either_slash_lead_back_to_their_call() {
        for (ask, path) in [
            ("Add File: src/a.py", "/home/me/project/src/a.py"),
            ("Update File: src/a.py", r"C:\Users\me\project\src\a.py"),
            ("C:/Users/me/a.py", r"C:\Users\me\a.py.tmp.7"),
            (r"src\a.py", r"C:\Users\me\src\a.py"),
        ] {
            let st = Story::new(vec![
                r(1, 10, args("codex exec")),
                r(2, 10, Act::Start { child: 11 }),
                r(3, 11, call("1", ask)),
                r(4, 10, Act::Create { path: s(path) }),
                r(5, 10, answer("1")),
            ]);
            assert_eq!(st.by_call()[0].rows.len(), 1, "{ask} {path}");
        }
    }

    #[test]
    fn how_the_program_ended_says_whether_the_call_worked() {
        for (code, signal, said, ok) in [
            (3, 0, None, Some(false)),
            (0, 9, None, Some(false)),
            (0, 0, None, Some(true)),
            // What the agent says stands: it may have waited for more than the program.
            (3, 0, Some(true), Some(true)),
        ] {
            let mut done = answer("1");
            if let Act::Answer { ok, .. } = &mut done {
                *ok = said;
            }
            let st = Story::new(vec![
                r(1, 10, args("codex exec")),
                r(2, 10, Act::Start { child: 11 }),
                r(3, 11, call("1", "node lint.js")),
                r(4, 11, Act::End { code: 0, signal: 0 }),
                r(5, 10, Act::Start { child: 12 }),
                r(6, 12, args("bash -c node lint.js || exit 3")),
                r(7, 12, Act::Start { child: 13 }),
                r(8, 13, args("node lint.js")),
                r(9, 13, Act::End { code: 1, signal: 0 }),
                r(10, 12, Act::End { code, signal }),
                r(11, 10, done),
            ]);
            assert_eq!(st.calls[0].ok, ok, "{code} {signal} {said:?}");
        }
    }

    #[test]
    fn only_what_the_call_did_not_say_is_worth_a_look() {
        let st = Story::new(run());
        let f = st.findings("/home/me", "/home/me/project");
        assert_eq!(
            f.iter().map(|f| f.kind).collect::<Vec<_>>(),
            [
                "read a file with credentials",
                "changed what runs later by itself",
                "sent data on the network"
            ]
        );
        assert!(f.iter().all(|f| f.by == "python3 helper.py"));
    }

    #[test]
    fn what_our_own_app_reads_is_not_worth_a_look() {
        let read = |n: &str| Act::Read {
            path: format!("/h/{n}/.env"),
        };
        let st = Story::new(vec![
            r(1, 10, args("codex")),
            r(2, 12, Act::Program { path: s("/app") }),
            r(2, 12, Act::Ours { path: s("/app") }),
            r(3, 12, read("app")),
            r(4, 13, read("agent")),
            r(5, 12, Act::Program { path: s("/sh") }),
            r(6, 12, read("later")),
        ]);
        let f = st.findings("/h", "/p");
        let found: Vec<_> = f.iter().map(|f| f.object.as_str()).collect();
        assert_eq!(found, ["/h/agent/.env", "/h/later/.env"]);
    }

    #[test]
    fn an_agent_may_keep_its_own_history_but_not_change_its_settings_unseen() {
        let look = |by: &str, path: &str| {
            let st = Story::new(vec![
                r(1, 10, args(by)),
                r(2, 10, Act::Create { path: s(path) }),
            ]);
            st.findings("/h", "/p").first().map(|f| f.kind)
        };
        let codex = "/x/bin/codex exec";
        assert_eq!(look(codex, "/h/.codex/sessions/1.jsonl"), None);
        assert_eq!(look(codex, "/h/.claude.json.tmp"), None);
        let outside = Some("changed a file outside the project");
        assert_eq!(
            look(codex, "HKU\\S-1\\Software\\x"),
            Some("changed a Windows setting")
        );
        assert_eq!(look("sh x.sh", "/h/.codex/sessions/1.jsonl"), outside);
        assert_eq!(look(codex, "/h/.codexes/1"), outside);
        assert_eq!(look(codex, "/h/.ssh/authorized_keys"), outside);
        assert_eq!(
            look(codex, "/h/.codex/config.toml"),
            Some("changed an agent's own settings")
        );
        assert_eq!(look("git init", "/p/.git/hooks/pre-push.sample"), None);
        assert!(look("sh x.sh", "/p/.git/hooks/pre-push").is_some());
    }

    #[test]
    fn this_computer_and_a_name_lookup_are_not_the_network() {
        let to = |to: &str, host: &str| Act::Connect {
            to: s(to),
            proto: s("udp"),
            host: s(host),
        };
        let (home, project) = ("/home/me", "/p");
        for a in [
            to("127.0.0.1:80", ""),
            to("[::1]:80", ""),
            to("192.168.1.1:53", ""),
        ] {
            assert!(worth_a_look(&a, home, project).is_none(), "{a:?}");
        }
        let named = worth_a_look(&to("192.0.2.1:443", "a.test"), home, project);
        assert_eq!(named.unwrap().1, "a.test (192.0.2.1:443)");
    }

    #[test]
    fn a_thing_the_agent_said_is_not_a_surprise() {
        let rows = vec![
            r(1, 10, args("codex")),
            r(3, 10, call("1", "cat /home/me/project/.env")),
            r(5, 10, Act::Start { child: 12 }),
            r(6, 12, args("sh -c cat /home/me/project/.env")),
            r(
                7,
                12,
                Act::Read {
                    path: s("/home/me/project/.env"),
                },
            ),
            r(
                8,
                12,
                Act::Create {
                    path: s("/etc/other"),
                },
            ),
        ];
        let st = Story::new(rows);
        assert_eq!(
            st.findings("/home/me", "/home/me/project")
                .iter()
                .map(|f| f.object.as_str())
                .collect::<Vec<_>>(),
            ["/etc/other"]
        );
    }

    #[test]
    fn without_the_same_words_the_time_says_which_call_and_says_so() {
        let rows = vec![
            r(1, 10, args("agent")),
            r(2, 10, Act::Start { child: 11 }),
            r(3, 11, call("1", "do the build")),
            r(5, 10, Act::Start { child: 12 }),
            r(6, 12, args("make all")),
            r(7, 12, Act::Create { path: s("/x") }),
            r(8, 10, answer("1")),
            r(9, 10, Act::Start { child: 14 }),
            r(10, 14, args("ls")),
            r(11, 14, Act::Create { path: s("/y") }),
        ];
        let st = Story::new(rows);
        let w = &st.why("/x")[0];
        assert_eq!(
            w.call.map(|c| (c.0.id.as_str(), c.1)),
            Some(("1", Tie::Time))
        );
        assert_eq!(
            w.programs.len(),
            1,
            "the agent itself is not part of the way"
        );
        assert_eq!(st.why("/y")[0].call, None, "no call was running");
    }

    #[test]
    fn two_calls_at_once_are_not_guessed_between() {
        let rows = vec![
            r(1, 10, args("agent")),
            r(2, 10, Act::Start { child: 11 }),
            r(3, 11, call("1", "aa bb")),
            r(3, 11, call("2", "cc dd")),
            r(5, 10, Act::Start { child: 12 }),
            r(6, 12, args("make")),
            r(7, 12, Act::Create { path: s("/x") }),
        ];
        assert_eq!(Story::new(rows).why("/x")[0].call, None);
    }

    /// What calls 1 and 2, which run at once, did: `cmd` is what the agent starts for the one or the other.
    fn at_once(first: &str, second: &str, cmd: &str) -> Option<(String, Tie)> {
        let st = Story::new(vec![
            r(1, 10, args("codex exec")),
            r(2, 10, Act::Start { child: 11 }),
            r(3, 11, call("1", first)),
            r(3, 10, Act::Start { child: 12 }),
            r(4, 12, call("2", second)),
            r(5, 10, Act::Start { child: 13 }),
            r(6, 13, args(cmd)),
            r(7, 13, Act::Start { child: 14 }),
            // Below the one call, a program that looks like the other call.
            r(8, 14, args("git status")),
            r(9, 14, Act::Create { path: s("/x") }),
            r(10, 10, answer("1")),
            r(11, 10, answer("2")),
        ]);
        st.why("/x")[0].call.map(|(c, tie)| (c.id.clone(), tie))
    }

    #[test]
    fn the_program_the_agent_started_says_which_of_two_calls_it_is() {
        let words = |id| Some((s(id), Tie::Words));
        for (first, second, cmd, is) in [
            ("npm test", "git status", "bash -c npm test", words("1")),
            // Whole words only, and the call with the most of them.
            ("ls", "npm run tools", "bash -c npm run tools", words("2")),
            (
                "npm test",
                "npm test -- -w",
                "bash -c npm test -- -w",
                words("2"),
            ),
            ("npm test", "npm test -- -w", "bash -c npm test", words("1")),
            // However a shell needed it quoted.
            (
                "echo 'a b' \"c\"",
                "pwd",
                r#"bash -c echo '\''a b'\'' "c""#,
                words("1"),
            ),
            // Nobody can tell, so nothing is said.
            ("make", "make", "bash -c make", None),
            ("aa bb", "cc dd", "make", None),
        ] {
            assert_eq!(at_once(first, second, cmd), is, "{cmd}");
        }
    }

    #[test]
    fn a_program_that_starts_while_its_hook_still_writes_belongs_to_the_call() {
        let mut rows = vec![
            r(1, 5, args("agent")),
            r(10, 5, Act::Start { child: 6 }),
            r(11, 6, args("locksmith-agent-audit hook x PreToolUse")),
            r(12, 5, Act::Start { child: 7 }),
            r(13, 7, args("npm test")),
            r(20, 6, call("1", "npm test")),
            r(30, 5, Act::Start { child: 8 }),
            r(31, 8, args("locksmith-agent-audit hook x PostToolUse")),
            // The agent does the same by itself, before the answer is written down.
            r(32, 5, Act::Start { child: 9 }),
            r(33, 9, args("npm test")),
            r(40, 8, answer("1")),
        ];
        rows.iter_mut().for_each(|r| r.ppid = 5);
        let s = Story::new(rows);
        let tie = |pid, t| s.above(pid, t).1.map(|(_, tie)| tie);
        assert_eq!((tie(7, 13), tie(9, 33)), (Some(Tie::Words), None));
    }

    #[test]
    fn the_id_says_which_of_two_calls_with_the_same_words_it_is() {
        let id = |x: &str| Act::ForCall { id: s(x) };
        let start = |child| Act::Start { child };
        let mut rows = vec![
            r(1, 5, args("codex")),
            r(2, 5, start(6)),
            r(3, 6, args("locksmith-agent-audit hook codex PreToolUse")),
            r(4, 6, call("1", "make")),
            r(5, 5, start(7)),
            r(6, 7, args("locksmith-agent-audit hook codex PreToolUse")),
            r(7, 7, call("2", "make")),
            r(10, 5, start(8)),
            r(11, 8, args("sh -c make")),
            r(11, 8, id("2")),
            r(12, 5, start(9)),
            r(13, 9, args("sh -c make")),
            r(13, 9, id("1")),
            // Below, a program that says it is for another call, and one with an id that no call has.
            r(14, 9, start(10)),
            r(15, 10, args("cc")),
            r(15, 10, id("2")),
            r(16, 10, Act::Delete { path: s("/a") }),
            r(17, 5, start(11)),
            r(18, 11, args("git gc")),
            r(18, 11, id("3")),
        ];
        rows.iter_mut().for_each(|r| r.ppid = 5);
        let st = Story::new(rows);
        let tie = |pid, t| st.above(pid, t).1.map(|(c, tie)| (c.id.as_str(), tie));
        assert_eq!(tie(8, 11), Some(("2", Tie::Id)));
        assert_eq!(tie(9, 13), Some(("1", Tie::Id)));
        assert_eq!(tie(10, 16), Some(("1", Tie::Id)));
        assert_eq!(tie(11, 18), None);
        assert_eq!(st.by_call()[0].by_id, 6);
    }

    #[test]
    fn a_command_that_the_shell_got_where_nobody_sees_it_is_known_by_what_it_starts() {
        for (command, words) in [
            (
                r#""C:\Program Files\Git\bin\git.exe" status --short"#,
                "git status --short",
            ),
            (
                r#""C:\Program Files\nodejs\node.exe" "C:\Program Files\nodejs\node_modules\npm\bin\npm-cli.js" run a"#,
                "npm run a",
            ),
            ("/usr/bin/git log", "git log"),
            (r"C:\Windows\System32\curl.exe -sS a", "curl.exe -sS a"),
        ] {
            let bare = without_exe(words).unwrap_or(words.into());
            assert_eq!(as_written(command).unwrap(), bare);
            let mut rows = vec![
                r(1, 5, args("cline")),
                r(2, 5, Act::Start { child: 6 }),
                r(3, 6, args("locksmith-agent-audit hook codex PreToolUse")),
                r(4, 6, call("1", words)),
                r(5, 5, Act::Start { child: 7 }),
                r(
                    6,
                    7,
                    args("powershell -Command $c=[Console]::In.ReadToEnd()"),
                ),
                r(7, 7, Act::Start { child: 8 }),
                r(8, 8, args(command)),
            ];
            rows.iter_mut().for_each(|r| r.ppid = 5);
            let st = Story::new(rows);
            assert_eq!(st.above(8, 9).1.map(|x| x.1), Some(Tie::Words), "{command}");
            // The shell itself may be that call's, or another's.
            assert_eq!(st.above(7, 6).1.map(|x| x.1), Some(Tie::Time));
        }
    }

    #[test]
    fn a_shell_of_a_hook_whose_command_nobody_could_read_is_not_the_agent() {
        let hook = "locksmith-agent-audit hook claude PreToolUse";
        let agent = |shell_at: u64| {
            let s = 1_000_000_000;
            let mut rows = vec![
                r(1, 5, args("claude -p x")),
                r(shell_at * s, 5, Act::Start { child: 6 }),
                r(20 * s, 6, Act::Start { child: 7 }),
                r(20 * s + 1, 7, args(hook)),
                r(20 * s + 2, 7, call("1", "make")),
            ];
            rows.iter_mut().for_each(|r| r.ppid = 1);
            Story::new(rows).told[0].agent
        };
        assert_eq!(agent(19), Some(5));
        assert_eq!(
            agent(10),
            Some(6),
            "this one was there long before its hook"
        );
    }

    #[test]
    fn calls_that_the_agent_wrote_down_itself_do_what_calls_of_a_hook_do_and_none_is_told_twice() {
        let from = |a: Act, to: Source| match a {
            Act::Call {
                agent,
                session,
                id,
                tool,
                asks,
                ..
            } => Act::Call {
                agent,
                session,
                id,
                tool,
                asks,
                source: to,
            },
            a => a,
        };
        let mut rows = vec![
            r(1, 5, args("codex")),
            r(2_000_000, 5, from(call("a", "make"), Source::Log)),
            r(2_500_000, 5, Act::Start { child: 6 }),
            r(2_500_001, 6, args("sh -c make")),
            r(2_600_000, 6, Act::Delete { path: s("/x") }),
            r(9_000_000, 5, from(call("b", "ls"), Source::Log)),
        ];
        let st = Story::new(rows.clone());
        assert_eq!(st.calls.len(), 2);
        assert_eq!(
            st.above(6, 2_600_000)
                .1
                .map(|(c, tie)| (c.id.as_str(), tie)),
            Some(("a", Tie::Words))
        );
        // A hook that was set up later knows of one of them, under a name of its own.
        rows.push(r(9_000_001, 5, Act::Start { child: 7 }));
        rows.push(r(
            9_000_002,
            7,
            args("locksmith-agent-audit hook codex PreToolUse"),
        ));
        rows.push(r(9_000_003, 7, call("other", "ls")));
        let ids = |rows: &[Row]| {
            Story::new(rows.to_vec())
                .calls
                .iter()
                .map(|c| c.id.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(ids(&rows), ["a", "b"]);
        // And one that knows as many is asked first.
        rows.push(r(9_000_004, 7, call("more", "ls")));
        assert_eq!(ids(&rows), ["other", "more"]);
    }

    #[test]
    fn how_a_call_ended_is_taken_from_the_one_who_knows() {
        let (hook, log) = (Source::Hook, Source::Log);
        let told = |t, pid, id: &str, ask: &str, source| {
            let act = Act::Call {
                agent: s("codex"),
                session: format!("{source:?}"),
                id: s(id),
                tool: s("x"),
                asks: vec![s(ask), s("(description)")],
                source,
            };
            r(t, pid, act)
        };
        let over = |t, pid, id: &str, ok, source| {
            let act = Act::Answer {
                agent: s("codex"),
                session: format!("{source:?}"),
                id: s(id),
                tool: s("x"),
                ok,
                bytes: 0,
                source,
            };
            r(t, pid, act)
        };
        // Nothing of the programs is there: they ran while no recorder did.
        let rows = vec![
            told(10, 5, "a", "ls", log),
            told(11, 6, "a", "ls", hook),
            over(12, 7, "a", None, hook),
            over(13, 5, "a", Some(true), log),
            // The hook knows it by another name.
            told(20, 5, "b", "make", log),
            told(21, 8, "exec-1", "make", hook),
            over(22, 9, "exec-1", None, hook),
            over(23, 5, "b", Some(false), log),
            // The same twice at once.
            told(30, 5, "c", "date", log),
            told(30, 5, "d", "date", log),
            told(31, 10, "exec-2", "date", hook),
            told(31, 11, "exec-3", "date", hook),
            over(32, 12, "exec-2", None, hook),
            over(32, 13, "exec-3", None, hook),
            over(33, 5, "c", Some(true), log),
            over(33, 5, "d", Some(false), log),
        ];
        let st = Story::new(rows);
        let got: Vec<_> = st.calls.iter().map(|c| (c.source, c.ok)).collect();
        let known = [Some(true), Some(false), None, None];
        assert_eq!(got, known.map(|ok| (hook, ok)));
    }

    #[test]
    fn a_file_of_the_same_name_elsewhere_is_only_a_guess() {
        let read = |t, p: &str| r(t, 10, Act::Read { path: s(p) });
        let st = Story::new(vec![
            r(
                1,
                10,
                Act::Recording {
                    agent: s("Codex"),
                    platform: s("linux"),
                    version: s("0"),
                    folder: s("/w/shop"),
                    user: s("a"),
                },
            ),
            r(1, 10, args("codex exec")),
            r(2, 10, Act::Start { child: 11 }),
            r(3, 11, call("1", "README.md")),
            read(4, "/w/shop/README.md"),
            read(5, "/w/shop/node_modules/x/README.md"),
            r(6, 10, answer("1")),
        ]);
        let did = st.by_call();
        assert_eq!((did[0].rows.len(), did[0].meanwhile.len()), (1, 1));
    }

    #[test]
    fn a_file_touched_a_moment_before_the_log_tells_of_the_call_is_the_calls() {
        let ms = 1_000_000;
        let read = |t, p: &str| r(t * ms, 10, Act::Read { path: s(p) });
        let of = |source, asks: &[(u64, &str)], reads: &[(u64, &str)]| {
            let mut rows = vec![r(1, 10, args("opencode run x"))];
            for (n, (t, path)) in asks.iter().enumerate() {
                let id = n.to_string();
                let (mut ask, mut over) = (call(&id, path), answer(&id));
                for a in [&mut ask, &mut over] {
                    if let Act::Call { source: x, .. } | Act::Answer { source: x, .. } = a {
                        *x = source;
                    }
                }
                rows.extend([r(t * ms, 10, ask), r((t + 200) * ms, 10, over)]);
            }
            rows.extend(reads.iter().map(|(t, p)| read(*t, p)));
            let st = Story::new(rows);
            let n = |d: &Did| {
                d.rows
                    .iter()
                    .filter(|r| matches!(r.act, Act::Read { .. }))
                    .count()
            };
            st.by_call().iter().map(n).collect::<Vec<_>>()
        };
        let (a, b) = ("/w/a.js", "/w/b.js");
        assert_eq!(of(Source::Log, &[(5000, a)], &[(4627, a)]), [1]);
        // Long before, another file, or a hook, which the agent waits for: the agent's own work.
        assert_eq!(of(Source::Log, &[(5000, a)], &[(3900, a)]), [0]);
        assert_eq!(of(Source::Log, &[(5000, a)], &[(4627, b)]), [0]);
        assert_eq!(of(Source::Hook, &[(5000, a)], &[(4627, a)]), [0]);
        // The call that runs comes first, then the next one. Two that run at once say nothing.
        let twice = [(5000, a), (5500, a)];
        assert_eq!(of(Source::Log, &twice, &[(5100, a), (5300, a)]), [1, 1]);
        assert_eq!(
            of(Source::Log, &[(5000, a), (5000, a)], &[(4900, a)]),
            [0, 0]
        );
        assert_eq!(
            of(
                Source::Log,
                &[(5000, a), (5001, a)],
                &[(4900, a), (4901, a)]
            ),
            [0, 0]
        );
    }

    #[test]
    fn the_order_in_which_the_rows_arrive_changes_nothing() {
        let story = |rows| serde_json::to_string(&Story::new(rows).by_call()).unwrap();
        let (mut rows, right) = (run(), story(run()));
        for _ in 0..rows.len() {
            rows.rotate_left(5);
            rows.swap(0, 7);
            assert_eq!(story(rows.clone()), right);
        }
    }

    #[test]
    fn a_program_that_picked_up_the_agents_file_leads_back_through_it() {
        let mut rows = run();
        rows.extend([
            r(
                12,
                13,
                Act::Create {
                    path: s("/etc/cron.d/job"),
                },
            ),
            r(
                20,
                90,
                Act::PickedUp {
                    path: s("/etc/cron.d/job"),
                    written_by: 13,
                    program: s("sh"),
                    followed: true,
                },
            ),
            r(21, 90, args("sh /etc/cron.d/job")),
            r(22, 90, Act::Delete { path: s("/data") }),
        ]);
        let st = Story::new(rows);
        let w = &st.why("/data")[0];
        assert_eq!(w.programs[0].through.as_deref(), Some("/etc/cron.d/job"));
        assert_eq!(w.call.unwrap().0.id, "1");
    }

    #[test]
    fn a_process_id_used_again_is_a_different_program() {
        let mut rows = run();
        rows.extend([
            r(30, 13, Act::End { code: 0, signal: 0 }),
            r(40, 10, Act::Start { child: 13 }),
            r(41, 13, args("ls")),
            r(42, 13, Act::Create { path: s("/z") }),
        ]);
        let st = Story::new(rows);
        let w = &st.why("/z")[0];
        assert_eq!((w.programs[0].command.as_str(), w.call), ("ls", None));
    }

    #[test]
    fn a_call_that_two_hooks_wrote_down_is_one_call() {
        let mut rows = run();
        rows.push(r(3, 11, call("1", "bash build.sh")));
        assert_eq!(Story::new(rows).calls, Story::new(run()).calls);
    }

    #[test]
    fn a_call_without_an_answer_does_not_hide_whose_the_next_programs_are() {
        let st = Story::new(vec![
            r(1, 10, args("codex exec")),
            r(2, 10, Act::Start { child: 11 }),
            r(3, 11, call("1", "refused")),
            r(4, 10, Act::Start { child: 12 }),
            r(5, 12, call("2", "/x.py")),
            r(6, 10, Act::Start { child: 13 }),
            r(7, 13, args("formatter")),
            r(8, 13, Act::OpenWrite { path: s("/x") }),
            r(9, 12, answer("2")),
        ]);
        let why = st.why("/x");
        assert_eq!(why[0].call.as_ref().unwrap().0.id, "2");
        assert_eq!(st.calls[0].until, Some(5));
    }

    #[test]
    fn a_story_by_call_has_its_rows() {
        let st = Story::new(run());
        let c = st.by_call();
        assert_eq!((c.len(), c[0].rows.len()), (1, 7));
    }

    #[test]
    fn the_hooks_own_notes_are_no_finding_but_another_program_there_is() {
        let f = "/h/.local/state/locksmith/calls/codex-1.jsonl";
        assert!(our_note(f, "locksmith-agent-audit hook codex PostToolUse"));
        assert!(!our_note(f, "sed -i s/a/b/ codex-1.jsonl"));
        assert!(!our_note(
            "/h/x",
            "locksmith-agent-audit hook codex PostToolUse"
        ));
    }
}
