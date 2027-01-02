//! Tool calls from what an agent keeps of its session. Agents write down every call with its id and its answer, for
//! themselves: nobody has to set anything up. Which agent it is, or in which folder it does that, does not matter here: a
//! call is known by the shape that the model's API gives it, which agents keep.
use crate::antigravity;
use crate::hooks::{AGENTS, asks};
use crate::row::{Act, Source, Sub};
use crate::sqlite;
use crate::sub::{self, Whose};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek};
use zeroize::Zeroizing;

mod read;

pub use read::*;

/// How a file is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shape {
    /// A line for each thing, and new ones at the end.
    Lines,
    /// One text that is written again each time.
    Whole,
    /// A file of `SQLite`.
    Database,
    /// Nothing of the session, only what one or more conversations are called. It is written again each time.
    Names,
}

/// Where in a home folder the Claude app keeps a file for each conversation, two folders down. It gives conversations names
/// that Claude Code does not always write in its own session file.
pub const APP: &str = "Library/Application Support/Claude/claude-code-sessions";

/// Whether this is such a file.
pub fn is_apps(path: &str) -> bool {
    let mut parts = path.rsplit('/');
    let name = parts.next().unwrap_or("");
    name.starts_with("local_")
        && name.ends_with(".json")
        && parts.nth(2) == Some("claude-code-sessions")
}

/// What is read of it. The rest, such as the settings of connectors, is skipped and never kept in memory.
#[derive(Deserialize)]
struct InApp {
    #[serde(rename = "cliSessionId")]
    session: String,
    title: Option<String>,
}

/// Whether an agent may keep its session in a file with this name.
pub fn shape(path: &str) -> Option<Shape> {
    let low = path.replace('\\', "/").to_ascii_lowercase();
    let mut parts = low.rsplit('/');
    let name = parts.next()?;
    let (folder, above) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    // Codex has one list for all its conversations, Copilot and Cline a file in the folder of each.
    if is_apps(path)
        || name == "session_index.jsonl"
        || name == "workspace.yaml" && above == "session-state"
        || above == "sessions" && name.strip_suffix(".json") == Some(folder)
    {
        return Some(Shape::Names);
    }
    let about = ["message", "session", "chat", "history", "conversation"];
    if name.ends_with(".jsonl") {
        Some(Shape::Lines)
    } else if name.ends_with(".json") && about.iter().any(|w| name.contains(w)) {
        Some(Shape::Whole)
    } else if name.ends_with(".db") || name.ends_with(".sqlite") {
        Some(Shape::Database)
    } else {
        None
    }
}

/// The file that an agent keeps its session in, when it writes this one. What is new in a database is first written to a file
/// next to it, and often for as long as the agent runs.
pub fn kept_in(path: &str) -> &str {
    let next_to = ["-wal", "-journal"]
        .iter()
        .find_map(|w| path.strip_suffix(w));
    next_to
        .filter(|db| shape(db) == Some(Shape::Database))
        .unwrap_or(path)
}

/// One thing that was found: the time next to it, if there is one, and what it says.
#[derive(Debug, PartialEq)]
pub struct Found {
    pub t: Option<u64>,
    pub id: String,
    pub what: What,
}

#[derive(Debug, PartialEq)]
pub enum What {
    Call {
        tool: String,
        asks: Vec<String>,
        /// The name of the sub-agent that it starts.
        starts: String,
    },
    Answer {
        ok: Option<bool>,
        bytes: u64,
    },
}

/// The calls that one file told of. That Cursor gives a call no id and no time, that a session of Codex can begin with a
/// copy of another one, and the tests of both are after `parser.rs` of AgentSight (MIT, see `THIRD_PARTY.md`).
pub struct Log {
    agent: String,
    /// The agent's own id of the conversation, or until that is known a name that only tells this file from others.
    session: String,
    known: bool,
    /// The conversations that others were begun from, for a helper of the agent.
    parents: HashMap<String, String>,
    /// The conversation whose steps are in this file of Antigravity, whoever started it, and whether that is the
    /// shorter one of its two files.
    steps: Option<(String, bool)>,
    /// The sub-agent whose work this is, or nothing for the agent itself.
    sub: Sub,
    /// The same by conversation, where one file has many of them.
    subs: HashMap<String, Sub>,
    /// The name of the folder that the file is in.
    folder: String,
    /// What is older was in another recording.
    since: u64,
    source: Source,
    /// Each call and each answer once: many agents write a call again with its answer.
    said: HashSet<(String, bool)>,
    /// The tool and the conversation of a call, for its answer.
    tools: Vec<(String, String, String)>,
    /// How many calls without an id there were in this file so far: the place of one names it.
    nth: usize,
    /// What is read now may have been there before the recording.
    before: bool,
    /// When the last question of the person was, where only those have a time. To the minute.
    clock: Option<u64>,
    /// A copy of another session is being read, up to the first turn after this moment.
    copied: Option<u64>,
    /// This session is of a helper of the agent, whose turns are not those of the conversation.
    helper: bool,
    /// Whether the agent works on what the person asked, as was last told.
    turn: Option<bool>,
    /// The same by its answers alone. With the last one given, something that it started can still be at work.
    answers: Option<bool>,
    /// What the agent started and did not wait for, by its id. A command has the time it began, a helper none.
    behind: HashMap<String, Option<u64>>,
    /// When the program started, if that was before `since`.
    up: Option<u64>,
    /// The same from its lines between those two, until it is told.
    earlier: Option<bool>,
    /// What each conversation is called here, by its id, and whether the user chose that. As it is in the file: secrets
    /// are taken out where it is told, and it is kept in memory only.
    names: HashMap<String, (Zeroizing<String>, bool)>,
}

/// A value of YAML on one line, without its quotes.
fn plain(value: &str) -> String {
    let v = value.trim();
    if v.starts_with('"') {
        return serde_json::from_str(v).unwrap_or_default();
    }
    match v.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')) {
        Some(v) => v.replace("''", "'"),
        // The text is on the lines below.
        None if v.starts_with(['|', '>']) => String::new(),
        None => v.to_owned(),
    }
}

impl Log {
    pub fn new(agent: &str, session: &str, since: u64, source: Source) -> Self {
        Self {
            // As its hook would call it.
            agent: hook_name(agent),
            session: session.into(),
            known: false,
            parents: HashMap::new(),
            steps: None,
            sub: Sub::default(),
            subs: HashMap::new(),
            folder: String::new(),
            since,
            source,
            said: HashSet::new(),
            tools: vec![],
            nth: 0,
            before: false,
            clock: None,
            copied: None,
            helper: false,
            turn: None,
            answers: None,
            behind: HashMap::new(),
            up: None,
            earlier: None,
            names: HashMap::new(),
        }
    }

    /// The file is in a folder with this name. Gemini CLI calls it after the conversation that a sub-agent was started from.
    pub fn is_in(&mut self, folder: &str) {
        folder.clone_into(&mut self.folder);
    }

    /// The file is at this path, which for Antigravity is all that says what conversation it is of.
    pub fn is_at(&mut self, path: &str) {
        if let Some(own) = antigravity::conversation(path) {
            self.steps = Some((own.into(), antigravity::is_short(path)));
            self.is_of(own);
        }
    }

    /// The helper whose own conversation is in this file, and the conversation that it was started from, which can be of a
    /// helper too.
    pub fn helper_of(&self) -> Option<(&str, &str)> {
        let (own, _) = self.steps.as_ref()?;
        (own != &self.session).then_some((own, &self.session))
    }

    /// A line of Antigravity's file of a conversation.
    fn step(&mut self, v: &Value, now: u64) -> Vec<(u64, Act)> {
        let Some((own, short)) = self.steps.clone() else {
            return vec![];
        };
        if let Some(by) = antigravity::started_by(v) {
            self.is_of(by);
            self.helper = true;
            self.sub = Sub {
                id: own.clone(),
                ..Sub::default()
            };
        }
        let mut found = antigravity::step(&own, short, v, now);
        for t in found.iter_mut().filter_map(|f| f.t.as_mut()) {
            // Its times have no fractions: one of the recording's first second looks like one of before.
            if *t < self.since && self.since - *t < 1_000_000_000 {
                *t = self.since;
            }
        }
        self.tell(found, now)
    }

    /// The program ran before the recorder did, from this moment on: what it was in the middle of is told too.
    pub fn up_since(&mut self, t: u64) {
        self.up = Some(t);
    }

    /// What is told from here on is of this conversation.
    pub fn is_of(&mut self, session: &str) {
        self.known = true;
        if self.session != session {
            session.clone_into(&mut self.session);
        }
    }

    /// What is told from here on is of a conversation without a known id.
    pub fn is_of_nobody(&mut self, name: String) {
        (self.known, self.session) = (false, name);
    }

    /// The conversation, by the agent's own id.
    pub fn session(&self) -> Option<&str> {
        self.known.then_some(self.session.as_str())
    }

    /// That of the user, when `session` is of a helper that was begun from it.
    pub fn main<'a>(&'a self, session: &'a str) -> &'a str {
        let mut at = session;
        // A loop in the file ends.
        for _ in 0..10 {
            let Some(up) = self.parents.get(at).filter(|p| !p.is_empty()) else {
                break;
            };
            at = up;
        }
        at
    }

    /// What the conversations in this file are called.
    pub fn names(&self) -> impl Iterator<Item = (&str, &str)> {
        self.names
            .iter()
            .map(|(id, (title, _))| (id.as_str(), title.as_str()))
    }

    /// The agent's name for it, as its hook has it.
    pub fn agent(&self) -> &str {
        &self.agent
    }

    fn called(&mut self, session: &str, title: &str, by_user: bool) {
        let had = self.names.get(session);
        if title.trim().is_empty()
            || is_no_name(title)
            || !is_id(session)
            // The agent goes on finding names of its own after the user chose one.
            || had.is_some_and(|h| h.1 && !by_user)
            || had.is_none() && self.names.len() >= MOST_NAMES
        {
            return;
        }
        let title: String = title.chars().take(LONGEST_NAME).collect();
        self.names
            .insert(session.to_owned(), (Zeroizing::new(title), by_user));
    }

    /// A line with which the agent writes down what a conversation is called.
    fn name_in(&mut self, v: &Value) {
        let id = |k: &str| v.get(k).and_then(Value::as_str);
        // Claude Code: its own name for it, and the one of `/rename`.
        let said = match id("type") {
            Some("ai-title") => text(v, &["aiTitle"]).map(|t| (t, false)),
            Some("custom-title") => text(v, &["customTitle"]).map(|t| (t, true)),
            _ => None,
        };
        if let (Some((title, by_user)), Some(of)) = (said, named(v)) {
            return self.called(of, title, by_user);
        }
        // Codex. The last line of a conversation counts.
        if let (Some(of), Some(title)) = (id("id"), text(v, &["thread_name"])) {
            return self.called(of, title, true);
        }
        // Cline.
        if let (Some(of), Some(m)) = (id("session_id"), v.get("metadata"))
            && let Some(title) = text(m, &["title"])
        {
            return self.called(of, title, true);
        }
        // Gemini CLI finds a name when it is started the next time, and writes it into the file of the session before.
        let head = v.get("projectHash").map(|_| v);
        if let Some(title) = v.get("$set").or(head).and_then(|x| text(x, &["summary"]))
            && let Some(of) = self.session().map(str::to_owned)
        {
            self.called(&of, title, true);
        }
    }

    /// A file that only says what conversations are called.
    pub fn list(&mut self, all: &str) {
        if let Ok(InApp { session, title }) = serde_json::from_str(all) {
            return self.called(&session, &title.unwrap_or_default(), false);
        }
        let mut each = serde_json::from_str::<Value>(all).into_iter().peekable();
        if each.peek().is_some() {
            each.for_each(|v| self.name_in(&v));
            return;
        }
        let (mut id, mut title) = (None, None);
        for l in all.lines() {
            if let Ok(v @ Value::Object(_)) = serde_json::from_str(l) {
                self.name_in(&v);
            } else if let Some((key, value)) = l.split_once(": ") {
                // Copilot: YAML, of which these two are always one line.
                match key {
                    "id" => id = Some(plain(value)),
                    "name" => title = Some(plain(value)),
                    _ => {}
                }
            }
        }
        if let (Some(id), Some(title)) = (id, title) {
            self.called(&id, &title, true);
        }
    }

    /// The row that says which conversation the agent works on.
    pub fn says(&self) -> Option<Act> {
        Some(Act::Session {
            agent: self.agent.clone(),
            session: self.session()?.into(),
        })
    }

    /// The file was there already, so what the first look at it finds without a time may be of before.
    pub fn was_there(&mut self) {
        self.before = true;
    }

    /// Whether what is read now may be of before.
    pub fn is_old(&self) -> bool {
        self.before
    }

    /// The first look is over.
    pub fn looked(&mut self) {
        self.before = false;
    }

    /// The file is read from its beginning again.
    pub fn again(&mut self) {
        self.nth = 0;
        self.copied = None;
    }

    /// Whether this line is of another session that this one was made from: its calls were made there.
    fn copy(&mut self, v: &Value) -> bool {
        let of = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_owned();
        let Some(said) = v.get("payload") else {
            return false;
        };
        if of(v, "type") == "session_meta" {
            // Those of the copied sessions come after its own. A helper has the `session_id` of who began it.
            if !self.known
                && let Some(id) = named(said).or_else(|| said.get("id")?.as_str())
            {
                self.is_of(id);
            }
            if self.copied.is_none() {
                let spawned = said.pointer("/source/subagent/thread_spawn");
                let from = ["parent_thread_id", "forked_from_id"].iter().any(|k| {
                    !of(said, k).is_empty() || spawned.is_some_and(|s| !of(s, k).is_empty())
                });
                let began = ["payload/timestamp", "timestamp"]
                    .iter()
                    .find_map(|k| moment(v.pointer(&format!("/{k}"))?));
                self.copied = from.then(|| began.unwrap_or(0));
                self.helper |= spawned.is_some() || !of(said, "parent_thread_id").is_empty();
            }
            return true;
        }
        let Some(began) = self.copied else {
            return false;
        };
        if of(said, "type") == "task_started" {
            // In seconds, as is what it is compared with.
            let at = said
                .get("started_at")
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            if at as u64 >= began / 1_000_000_000 {
                self.copied = None;
            }
        }
        true
    }

    /// What is new in these: each with its time. `now` is for what has none.
    pub fn tell(&mut self, found: Vec<Found>, now: u64) -> Vec<(u64, Act)> {
        let mut out = vec![];
        for mut f in found {
            if f.id.is_empty() {
                self.nth += 1;
                f.id = format!("{}:{}", self.session, self.nth);
            }
            let answer = matches!(f.what, What::Answer { .. });
            if !self.said.insert((f.id.clone(), answer)) {
                continue;
            }
            let t = match f.t {
                Some(t) => t,
                None if !self.before => now,
                // Not known to be new is left out.
                None => match self.clock {
                    Some(c) if c + MINUTE > self.since => now,
                    _ => continue,
                },
            };
            if t < self.since {
                continue;
            }
            let (agent, session, id) = (self.agent.clone(), self.session.clone(), f.id);
            let source = self.source;
            out.push((
                t,
                match f.what {
                    What::Call { tool, asks, starts } => {
                        let sub = self.subs.get(&session).unwrap_or(&self.sub);
                        let sub = Sub {
                            starts,
                            ..sub.clone()
                        };
                        self.tools.push((id.clone(), tool.clone(), session.clone()));
                        Act::Call {
                            agent,
                            session,
                            id,
                            tool,
                            asks,
                            source,
                            sub,
                        }
                    }
                    What::Answer { ok, bytes } => {
                        // Without its call it says nothing.
                        let Some(i) = self.tools.iter().position(|x| x.0 == id) else {
                            continue;
                        };
                        let (_, tool, session) = self.tools.swap_remove(i);
                        Act::Answer {
                            agent,
                            session,
                            id,
                            tool,
                            ok,
                            bytes,
                            source,
                        }
                    }
                },
            ));
        }
        out
    }

    /// Whole lines, each of them JSON, or one text of JSON.
    pub fn json(&mut self, text: &str, now: u64) -> Vec<(u64, Act)> {
        let mut out = vec![];
        let whole = serde_json::from_str::<Value>(text).ok();
        let lines = if whole.is_none() { text } else { "" }.lines();
        // Most lines hold no call: those are not taken apart.
        let marks = [
            "all",
            "tool",
            "<timestamp>",
            "\"session_meta\"",
            "\"task_started\"",
            "\"task_complete\"",
            "\"turn_aborted\"",
            "\"stop_reason\"",
            "<task-id>",
            "\"type\":\"user\"",
            "-title\"",
            "\"$set\"",
            "\"projectHash\"",
            "\"step_index\"",
        ];
        let mut whole = whole;
        for l in lines.map(Some).chain([None]) {
            let v = match l {
                Some(l) => {
                    let id = !self.known && NAMES.iter().any(|n| l.contains(n));
                    if !id && !marks.iter().any(|m| l.contains(m)) {
                        continue;
                    }
                    serde_json::from_str::<Value>(l).ok()
                }
                None => whole.take(),
            };
            let Some(v) = v else { continue };
            if self.steps.is_some() {
                out.extend(self.step(&v, now));
                continue;
            }
            let of = self.whose(&v);
            if self.copy(&v) {
                continue;
            }
            // Copilot has it inside, when a session begins or goes on.
            let begins = matches!(v["type"].as_str(), Some("session.start" | "session.resume"));
            let inside = v.get("data").filter(|_| begins).and_then(named);
            if let Some(id) = of.as_deref().or(named(&v)).or(inside) {
                self.is_of(id);
            }
            if !self.helper {
                self.name_in(&v);
            }
            self.clock = clock(&v).or(self.clock);
            let mut found = vec![];
            find(&v, None, 0, &mut found);
            out.extend(self.tell(found, now));
            out.extend(self.goes_behind(&v));
            out.extend(self.turned(&v));
        }
        out.extend(self.caught_up());
        out
    }

    /// Notes whose work it is, as this line says it. Gives the conversation that a sub-agent was started from, where its file
    /// has another id of its own.
    fn whose(&mut self, v: &Value) -> Option<String> {
        match sub::of_line(v)? {
            Whose::Main => self.sub = Sub::default(),
            // What comes after the first line of Codex can be copied from the one that started it.
            Whose::Sub { .. } if self.copied.is_some() => {}
            Whose::Sub { sub, of } => {
                // "chats" is where Gemini CLI has all of them: then nothing says who started this one.
                let own = named(v) == Some(&sub.id) && self.folder != "chats";
                let of = of.or_else(|| (own && is_id(&self.folder)).then(|| self.folder.clone()));
                // Its turns and its name are not those of the conversation.
                self.helper |= of.is_some();
                self.sub = sub;
                return of;
            }
        }
        None
    }

    /// Whether the agent works on a message or waits for one, for a recording that goes on from here.
    pub fn now(&self) -> Option<Act> {
        self.turn.map(|open| Act::Turn {
            agent: self.agent.clone(),
            session: self.session.clone(),
            open,
        })
    }

    /// The row for a line with which the agent begins to work, or is done, when that was not told yet.
    fn turned(&mut self, v: &Value) -> Vec<(u64, Act)> {
        let open = turn(v).filter(|_| !self.helper);
        // Without a time nobody knows what came first.
        let (Some(open), Some(t)) = (open, v.get("timestamp").and_then(moment)) else {
            return vec![];
        };
        if t < self.since {
            if self.up.is_some_and(|up| t >= up) {
                self.earlier = Some(open);
            }
            return vec![];
        }
        let mut out = Vec::from_iter(self.caught_up());
        out.extend(self.goes_to(t, open));
        out
    }

    /// The row for a line with which the last thing ends that the agent did not wait for.
    fn goes_behind(&mut self, v: &Value) -> Option<(u64, Act)> {
        let what = behind(v).filter(|_| !self.helper)?;
        let t = v.get("timestamp").and_then(moment)?;
        // What an earlier run of the agent started ended with it.
        if t < self.up.unwrap_or(self.since) {
            return None;
        }
        match what {
            Behind::Command(id) => self.behind.insert(id, Some(t)),
            Behind::Helper(id) => self.behind.insert(id, None),
            Behind::Over(id) => self.behind.remove(&id),
        };
        // What is before the recording is told with the first line after it.
        let open = self.answers.filter(|_| t >= self.since)?;
        self.goes_to(t, open)
    }

    /// The row for when it is `now` too long ago that the agent started what is still at work.
    pub fn waited(&mut self, now: u64) -> Option<(u64, Act)> {
        let had = self.behind.len();
        self.behind
            .retain(|_, began| began.is_none_or(|t| now.saturating_sub(t) < LONGEST_BEHIND));
        let open = self.answers.filter(|_| self.behind.len() < had)?;
        self.goes_to(now, open)
    }

    /// The last of what came before the recorder did.
    fn caught_up(&mut self) -> Option<(u64, Act)> {
        let open = self.earlier.take()?;
        self.goes_to(self.since, open)
    }

    fn goes_to(&mut self, t: u64, open: bool) -> Option<(u64, Act)> {
        self.answers = Some(open);
        let open = open || !self.behind.is_empty();
        let new = self.turn.replace(open) != Some(open);
        new.then(|| self.now().map(|act| (t, act))).flatten()
    }

    /// Antigravity has one file with the names of all its conversations, and nothing else of them that is read here.
    fn named_by_antigravity<D: Read + Seek, W: Read + Seek>(
        &mut self,
        db: &mut D,
        mut wal: Option<&mut W>,
    ) {
        const TABLE: &str = "conversation_summaries";
        let columns = sqlite::columns(&mut *db, wal.as_deref_mut(), TABLE).unwrap_or_default();
        let at = |name| columns.iter().position(|c| c == name);
        let (Some(id), Some(title)) = (at("conversation_id"), at("title")) else {
            return;
        };
        let mut left = NEWEST;
        sqlite::newest(db, wal, TABLE, |row| {
            if let (Some(sqlite::Value::Text(id)), Some(sqlite::Value::Text(title))) =
                (row.get(id), row.get(title))
            {
                self.called(id, title, true);
            }
            left -= 1;
            left > 0
        });
    }

    /// The newest rows of the table where `OpenCode` keeps the parts of a session.
    pub fn database<D: Read + Seek, W: Read + Seek>(
        &mut self,
        mut db: D,
        mut wal: Option<W>,
        now: u64,
    ) -> Vec<(u64, Act)> {
        let mut found: Vec<(Option<String>, Vec<Found>)> = vec![];
        let since = i64::try_from(self.since / 1_000_000).unwrap_or(i64::MAX);
        let read = sqlite::newest(&mut db, wal.as_mut(), "part", |row| {
            let made = row.iter().find_map(|v| match v {
                sqlite::Value::Int(n) if *n > 1_000_000_000_000 => Some(*n),
                _ => None,
            });
            if made.is_some_and(|m| m < since) {
                return false;
            }
            for v in row {
                if let sqlite::Value::Text(s) = v
                    && s.contains("callID")
                    && let Ok(v) = serde_json::from_str::<Value>(s)
                {
                    let mut one = vec![];
                    find(&v, None, 0, &mut one);
                    // OpenCode says that a tool starts when it gets to it, and the tool can be at work by then. The row is
                    // made when it reads that the model asks for the tool, which is before that, but not always before the
                    // tool is at work: `Story` allows for the rest.
                    let made = made.and_then(|m| u64::try_from(m).ok()?.checked_mul(1_000_000));
                    for f in &mut one {
                        if let (What::Call { .. }, Some(m)) = (&f.what, made) {
                            f.t = Some(f.t.map_or(m, |t| t.min(m)));
                        }
                    }
                    let session = row.iter().find_map(|v| match v {
                        sqlite::Value::Text(s) if s.starts_with("ses") => Some(s.clone()),
                        _ => None,
                    });
                    found.push((session, one));
                }
            }
            true
        });
        if read.is_none() {
            self.named_by_antigravity(&mut db, wal.as_mut());
            return vec![];
        }
        if let Some(columns) = sqlite::columns(&mut db, wal.as_mut(), "session") {
            let at = |name| columns.iter().position(|c| c == name);
            let (parent, kind) = (at("parent_id"), at("agent"));
            if let (Some(id), Some(title)) = (at("id"), at("title")) {
                let mut left = NEWEST;
                sqlite::newest(&mut db, wal.as_mut(), "session", |row| {
                    if let (Some(sqlite::Value::Text(id)), Some(sqlite::Value::Text(title))) =
                        (row.get(id), row.get(title))
                    {
                        self.called(id, title, true);
                        let text = |at: Option<usize>| match row.get(at?) {
                            Some(sqlite::Value::Text(s)) if is_id(s) => Some(s.clone()),
                            _ => None,
                        };
                        if text(parent).is_some() {
                            let sub = Sub {
                                id: id.clone(),
                                kind: text(kind).unwrap_or_default(),
                                ..Sub::default()
                            };
                            self.subs.insert(id.clone(), sub);
                        }
                    }
                    left -= 1;
                    left > 0
                });
            }
        }
        let new = |s: &&String| !self.parents.contains_key(*s);
        if found.iter().filter_map(|f| f.0.as_ref()).any(|s| new(&s)) {
            // It says no by itself what a row's columns are: its id comes first, and that of its parent is of the same kind.
            sqlite::newest(db, wal, "session", |row| {
                let mut ids = row.iter().filter_map(|v| match v {
                    sqlite::Value::Text(s) if s.starts_with("ses_") => Some(s.clone()),
                    _ => None,
                });
                if let Some(id) = ids.next() {
                    self.parents.insert(id, ids.next().unwrap_or_default());
                }
                true
            });
        }
        let mut out = vec![];
        // They came from the newest back.
        for (session, one) in found.into_iter().rev() {
            if let Some(session) = session {
                self.is_of(&session);
            }
            out.append(&mut self.tell(one, now));
        }
        out
    }
}

#[cfg(test)]
mod tests;
