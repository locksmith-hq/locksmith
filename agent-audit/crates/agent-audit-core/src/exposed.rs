//! Which lines of a recording a server gets: the ones about a secret that an agent read, sent, or may have sent, and how it
//! came to that. All the others stay on the computer.
//!
//! What goes with such a line:
//! - the programs from the one that did it up to the agent, and how they ended;
//! - the tool call that asked for it, and its answer;
//! - when it was sent: where each secret had been read, and the connection;
//! - what names the recording: its first line, its conversations and their titles, lost rows, and its last line.
//!
//! The same read by the same program, or the same secrets sent to the same site, go once in a conversation.
//!
//! The server still sees when a line that it has was changed. Each line carries a hash over itself and the line before, and in
//! the place of the lines that stay goes one that says how many they are, the hash before them and the hash of the last
//! ([`STAYS`]). So the server knows that a part follows what it has without knowing what is between. It cannot check
//! the lines that stay: that is for who has the computer, with `check`.
//!
//! What led to a secret can come before lines that the server was told of as staying, such as the start of a server that reads
//! a key an hour later. Such a line is told again, with its number ([`AGAIN`]) and the hash of the newest line that went.
use crate::names::{SENT, names_of};
use crate::row::{Act, Row};
use crate::store::{LINE, MARK, link};
use crate::story::says;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::{self, Read, Seek, SeekFrom};
use std::sync::Arc;

/// How the line begins that stands for the ones that stay.
pub const STAYS: &str = "{\"do\":\"stays\",\"lines\":";
/// What a line that is told again says before its hash.
pub const AGAIN: &str = ",\"again\":";
/// How far up from a program its parents are told.
const DEEP: usize = 32;
/// Lines of one program: an agent's shell becomes another program a few times at most.
const OF_ONE: usize = 12;
/// How many things of one kind are remembered.
const MOST: usize = 10_000;
/// Secrets whose tool call is not told of yet. Some agents write their calls down late.
const WAITING: usize = 100;

/// Where a line is.
#[derive(Debug)]
struct Line {
    number: u64,
    at: u64,
    len: usize,
    /// The hash of the line before, when that one was written, and its own hash.
    before: String,
    t_before: u64,
    chain: String,
}

#[derive(Default)]
struct Program {
    parent: u32,
    lines: Vec<Arc<Line>>,
    command: String,
    call: Option<String>,
}

/// What led to something, as far as it is known.
struct Cause {
    path: Option<String>,
    commands: Vec<String>,
}

impl Cause {
    fn asked_by(&self, asks: &[String]) -> bool {
        asks.iter().any(|a| {
            self.commands.iter().any(|c| says(c, a))
                || self.path.as_ref().is_some_and(|p| a.contains(p.as_str()))
        })
    }
}

/// A line that is not one of this recording.
#[derive(Debug, PartialEq, Eq)]
pub struct Broken;

/// Goes through a recording once, from its first line on.
#[derive(Default)]
pub struct Picker {
    /// How many lines were looked at, and the hash and time of the last.
    lines: u64,
    chain: String,
    t: u64,
    /// How many the server has or was told of, and the hash it has.
    had: u64,
    head: String,
    ended: bool,
    conversation: String,
    need: BTreeMap<u64, Arc<Line>>,
    /// Every line that was ever needed.
    told: HashSet<u64>,
    /// What goes along with the next one that is needed.
    along: Vec<Arc<Line>>,
    programs: HashMap<u32, Program>,
    /// Calls without an answer: the line and what they ask.
    open: HashMap<String, (Arc<Line>, Vec<String>)>,
    waiting: VecDeque<Cause>,
    /// Calls and programs of which the end is told too.
    answers: HashSet<String>,
    ends: HashSet<u32>,
    /// How each file with secrets was last read.
    reads: HashMap<String, Vec<Arc<Line>>>,
    connects: HashMap<(u32, String), Arc<Line>>,
    /// What a program found in a file with secrets, until it is known that this is told, and the other way round.
    texts: HashMap<(u32, String), Arc<Line>>,
    files: HashSet<(u32, String)>,
    /// What was told in this conversation.
    once: HashSet<(String, String)>,
}

impl Picker {
    /// `had`: how many lines the server has or was told of. `head`: the hash of the last of them, or nothing when that is
    /// not known.
    #[must_use]
    pub fn new(had: u64, head: &str) -> Self {
        Self {
            had,
            head: head.to_owned(),
            ..Self::default()
        }
    }

    /// How many lines were looked at.
    #[must_use]
    pub fn lines(&self) -> u64 {
        self.lines
    }

    /// Whether something is to be sent.
    #[must_use]
    pub fn wants(&self) -> bool {
        !self.need.is_empty()
    }

    /// Whether its last line came.
    #[must_use]
    pub fn ended(&self) -> bool {
        self.ended
    }

    /// The next line, without its end, which begins at this place in the file.
    pub fn feed(&mut self, text: &str, at: u64) -> Result<(), Broken> {
        let mark = text.rfind(MARK).ok_or(Broken)?;
        let chain = text[mark + MARK.len()..]
            .strip_suffix("\"}")
            .ok_or(Broken)?;
        if self.ended || link(&self.chain, [&text.as_bytes()[..mark], b"}"].concat()) != chain {
            return Err(Broken);
        }
        let line = Arc::new(Line {
            number: self.lines,
            at,
            len: text.len(),
            before: std::mem::replace(&mut self.chain, chain.to_owned()),
            t_before: self.t,
            chain: chain.to_owned(),
        });
        self.lines += 1;
        if self.lines == self.had {
            if !self.head.is_empty() && self.head != self.chain {
                return Err(Broken);
            }
            self.head.clone_from(&self.chain);
        }
        // Most lines are about files that are no secret, and taking each one apart takes long.
        let kind = text
            .split_once("\"do\":\"")
            .and_then(|(_, k)| k.split('"').next());
        let matters = match kind.ok_or(Broken)? {
            "content" => text.contains("\"holds\":[") || text.contains("\"secrets\":["),
            "recording" | "session" | "title" | "gap" | "summary" | "start" | "program"
            | "args" | "for_call" | "end" | "call" | "answer" | "secret_read" | "left_secrets"
            | "may_send" | "connect" => true,
            _ => false,
        };
        if matters {
            // One of a newer recorder stays.
            if let Ok(row) = serde_json::from_str::<Row>(text) {
                self.t = row.t;
                self.row(row, &line, text);
            }
        }
        if self.lines <= self.had {
            // That was told when it came.
            self.need.clear();
        }
        Ok(())
    }

    fn row(&mut self, row: Row, line: &Arc<Line>, text: &str) {
        let pid = row.pid;
        match row.act {
            Act::Session { session, .. } => {
                if session != self.conversation {
                    self.conversation = session;
                    self.once.clear();
                }
                self.along.push(line.clone());
            }
            Act::Recording { .. } | Act::Title { .. } | Act::Gap { .. } => {
                self.along.push(line.clone());
            }
            Act::Summary { .. } => {
                self.ended = true;
                if !self.told.is_empty() || self.had > 0 {
                    self.want(line);
                }
                // Nothing follows it.
                *self = Self {
                    lines: self.lines,
                    chain: std::mem::take(&mut self.chain),
                    had: self.had,
                    head: std::mem::take(&mut self.head),
                    ended: true,
                    need: std::mem::take(&mut self.need),
                    along: std::mem::take(&mut self.along),
                    ..Self::default()
                };
            }
            Act::Start { child } => {
                let new = Program {
                    parent: pid,
                    lines: vec![line.clone()],
                    ..Program::default()
                };
                self.programs.insert(child, new);
            }
            Act::Program { .. } => self.of(pid, line),
            Act::Args { args } => {
                self.of(pid, line);
                self.programs.entry(pid).or_default().command = args.join(" ");
            }
            Act::ForCall { id } => {
                self.of(pid, line);
                self.programs.entry(pid).or_default().call = Some(id);
            }
            Act::End { .. } => {
                if self.ends.remove(&pid) {
                    self.want(line);
                }
                self.programs.remove(&pid);
                self.texts.retain(|(p, _), _| *p != pid);
                self.files.retain(|(p, _)| *p != pid);
                self.connects.retain(|(p, _), _| *p != pid);
            }
            Act::Call { id, asks, .. } => {
                let due = self.waiting.iter().position(|c| c.asked_by(&asks));
                if let Some(at) = due {
                    self.waiting.remove(at);
                    self.want(line);
                    self.answers.insert(id.clone());
                }
                if self.open.len() < MOST {
                    self.open.insert(id, (line.clone(), asks));
                }
            }
            Act::Answer { id, .. } => {
                self.open.remove(&id);
                if self.answers.remove(&id) {
                    self.want(line);
                }
            }
            Act::SecretRead {
                path,
                program,
                refused: false,
                ..
            } => {
                if self.once("read", &path, &program) {
                    let mut story = self.led_to(pid, Some(&path));
                    story.push(line.clone());
                    self.all(&story);
                    self.ends.insert(pid);
                    let of = (pid, path.clone());
                    match self.texts.remove(&of) {
                        Some(text) => self.want(&text),
                        None => drop(self.files.insert(of)),
                    }
                    keep(&mut self.reads, path, story);
                } else if self.reads.contains_key(&path) {
                    // By another program than last time, maybe: if it sends this, that is how it got it.
                    let mut story = self.programs_of(pid).0;
                    story.push(line.clone());
                    keep(&mut self.reads, path, story);
                }
            }
            Act::LeftSecrets { path, program, .. } => {
                if self.once("left", &path, &program) {
                    let story = self.led_to(pid, Some(&path));
                    self.all(&story);
                    self.want(line);
                }
            }
            Act::Connect { to, .. } => keep(&mut self.connects, (pid, to), line.clone()),
            Act::MaySend {
                to, holds, secrets, ..
            } => {
                let from = secrets.into_iter().map(|s| s.from);
                self.sent(pid, line, Some(to), holds.into_iter().chain(from));
            }
            Act::Content {
                of,
                name,
                holds,
                secrets,
                ..
            } => {
                let value = serde_json::from_str(text).unwrap_or_default();
                if let Some((_, site)) = names_of(&value).into_iter().find(|n| n.0 == SENT) {
                    let mut files: Vec<_> = holds
                        .into_iter()
                        .chain(secrets.into_iter().map(|s| s.from))
                        .collect();
                    files.sort();
                    files.dedup();
                    // A model is sent the whole conversation each time, with the secret in it.
                    if self.once("sent", &site, &files.join("\n")) {
                        let to = name
                            .rsplit_once(" (")
                            .map_or(&*name, |(_, a)| a.trim_end_matches(')'));
                        self.sent(pid, line, Some(to.to_owned()), files);
                    }
                } else if of == "read" {
                    let of = (pid, name);
                    if self.files.remove(&of) {
                        self.want(line);
                    } else {
                        keep(&mut self.texts, of, line.clone());
                    }
                }
            }
            _ => {}
        }
    }

    /// A secret left in this line, or may have.
    fn sent(
        &mut self,
        pid: u32,
        line: &Arc<Line>,
        to: Option<String>,
        files: impl IntoIterator<Item = String>,
    ) {
        for f in files {
            if let Some(read) = self.reads.get(&f).cloned() {
                self.all(&read);
            }
        }
        let story = self.led_to(pid, None);
        self.all(&story);
        self.ends.insert(pid);
        if let Some(c) = to.and_then(|to| self.connects.get(&(pid, to)).cloned()) {
            self.want(&c);
        }
        self.want(line);
    }

    /// Whether this was not told in this conversation yet.
    fn once(&mut self, what: &str, of: &str, by: &str) -> bool {
        // So many are no agent's own doing. It is better to tell one twice than never.
        if self.once.len() >= MOST {
            self.once.clear();
        }
        self.once.insert((format!("{what} {of}"), by.to_owned()))
    }

    fn of(&mut self, pid: u32, line: &Arc<Line>) {
        let lines = &mut self.programs.entry(pid).or_default().lines;
        if lines.len() < OF_ONE {
            lines.push(line.clone());
        }
    }

    /// The lines of a program and those above it, their commands, and the call one of them was started for.
    fn programs_of(&self, pid: u32) -> (Vec<Arc<Line>>, Vec<String>, Option<String>) {
        let (mut lines, mut commands, mut call, mut at) = (vec![], vec![], None, pid);
        for _ in 0..DEEP {
            let Some(p) = self.programs.get(&at) else {
                break;
            };
            lines.extend(p.lines.iter().cloned());
            if !p.command.is_empty() {
                commands.push(p.command.clone());
            }
            call = call.or_else(|| p.call.clone());
            if p.parent == at {
                break;
            }
            at = p.parent;
        }
        (lines, commands, call)
    }

    /// The same with the tool call that asked for it, whose answer is then told too.
    fn led_to(&mut self, pid: u32, path: Option<&str>) -> Vec<Arc<Line>> {
        let (mut lines, commands, call) = self.programs_of(pid);
        let cause = Cause {
            path: path.map(str::to_owned),
            commands,
        };
        let by = call.filter(|id| self.open.contains_key(id)).or_else(|| {
            let mut asked = self.open.iter().filter(|(_, (_, a))| cause.asked_by(a));
            asked.next().map(|(id, _)| id.clone())
        });
        // While only one runs, it is that one.
        let by = by.or_else(|| {
            let only = self.open.len() == 1;
            self.open.keys().next().filter(|_| only).cloned()
        });
        if let Some(id) = by {
            lines.push(self.open[&id].0.clone());
            self.answers.insert(id);
        } else {
            if self.waiting.len() == WAITING {
                self.waiting.pop_front();
            }
            self.waiting.push_back(cause);
        }
        lines
    }

    fn all(&mut self, lines: &[Arc<Line>]) {
        for l in lines {
            self.want(l);
        }
    }

    fn want(&mut self, line: &Arc<Line>) {
        if self.told.insert(line.number) {
            self.need.insert(line.number, line.clone());
        }
        self.along.retain(|l| l.number >= self.had);
    }

    /// What to send next, about `most` bytes of whole lines. Nothing when nothing is needed. An error of the kind
    /// `InvalidData` when the file is no longer what was looked at.
    pub fn part(&mut self, file: &mut (impl Read + Seek), most: usize) -> io::Result<String> {
        let Some((&last, _)) = self.need.last_key_value() else {
            return Ok(String::new());
        };
        for l in std::mem::take(&mut self.along) {
            if l.number > last {
                self.along.push(l);
            } else if l.number >= self.had {
                self.told.insert(l.number);
                self.need.insert(l.number, l);
            }
        }
        let (mut out, mut next, mut again) = (String::new(), self.had, 0);
        for l in self.need.values() {
            if next > self.had && out.len() >= most {
                break;
            }
            file.seek(SeekFrom::Start(l.at))?;
            let mut text = vec![0; l.len];
            file.read_exact(&mut text)?;
            let text = String::from_utf8(text).map_err(|_| io::ErrorKind::InvalidData)?;
            let (row, chain) = text.rsplit_once(MARK).ok_or(io::ErrorKind::InvalidData)?;
            if chain.strip_suffix("\"}") != Some(&l.chain)
                || link(&l.before, [row.as_bytes(), b"}"].concat()) != l.chain
            {
                return Err(io::ErrorKind::InvalidData.into());
            }
            if l.number < self.had {
                // All of them go before the next line, in one request.
                if again + text.len() <= LINE {
                    again += text.len();
                    out += &format!("{row}{AGAIN}{}{MARK}{}\"}}\n", l.number, self.head);
                }
                continue;
            }
            if l.number > next {
                out += &format!(
                    "{STAYS}{},\"after\":\"{}\",\"t\":{},\"pid\":0{MARK}{}\"}}\n",
                    l.number - next,
                    if next == self.had {
                        &self.head
                    } else {
                        last_hash(&out)
                    },
                    l.t_before,
                    l.before
                );
            }
            out += &text;
            out.push('\n');
            next = l.number + 1;
        }
        Ok(out)
    }

    /// The server took these lines of a [`Picker::part`].
    pub fn took(&mut self, part: &str) {
        let n = counted(part);
        if n > 0 {
            self.had += n;
            last_hash(part).clone_into(&mut self.head);
            self.need = self.need.split_off(&self.had);
        }
    }
}

/// Remembers one more. So many of a kind are no agent's own doing, and then the older ones are forgotten.
fn keep<K: std::hash::Hash + Eq, V>(all: &mut HashMap<K, V>, key: K, value: V) {
    if all.len() >= MOST {
        all.clear();
    }
    all.insert(key, value);
}

fn last_hash(lines: &str) -> &str {
    let end = lines.trim_end().rsplit_once(MARK);
    end.map_or("", |(_, h)| h.trim_end_matches("\"}"))
}

/// How many lines of the recording this line stands for.
#[must_use]
pub fn stands_for(line: &str) -> u64 {
    if let Some(rest) = line.strip_prefix(STAYS) {
        return rest
            .split(',')
            .next()
            .and_then(|n| n.parse().ok())
            .unwrap_or(0);
    }
    let row = line.rsplit_once(MARK).map_or(line, |(row, _)| row);
    let again = row
        .rsplit_once(AGAIN)
        .is_some_and(|(_, n)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    u64::from(!again)
}

/// The same of some lines.
#[must_use]
pub fn counted(lines: &str) -> u64 {
    lines.lines().map(stands_for).sum()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Writer;
    use serde_json::{Value, json};
    use std::io::Cursor;

    /// A recording with these rows.
    fn recording(rows: &Value) -> String {
        let mut out = vec![];
        let mut w = Writer::new(&mut out);
        for (t, r) in rows.as_array().unwrap().iter().enumerate() {
            let mut r = r.clone();
            r["t"] = json!(t as u64 + 1_798_700_000_000_000_000);
            w.put(serde_json::from_value(r).unwrap()).unwrap();
        }
        w.flush().unwrap();
        String::from_utf8(out).unwrap()
    }

    fn look(p: &mut Picker, text: &str, from: usize, to: usize) {
        let mut at = 0;
        for (n, l) in text.lines().enumerate() {
            if (from..to).contains(&n) {
                p.feed(l, at).unwrap();
            }
            at += l.len() as u64 + 1;
        }
    }

    fn take(p: &mut Picker, text: &str) -> String {
        let part = p.part(&mut Cursor::new(text.as_bytes()), 1 << 20).unwrap();
        p.took(&part);
        part
    }

    /// The numbers of the lines that go, when each is sent as soon as it is known.
    fn goes(text: &str) -> Vec<usize> {
        let (mut p, mut out) = (Picker::new(0, ""), String::new());
        for n in 0..text.lines().count() {
            look(&mut p, text, n, n + 1);
            out += &take(&mut p, text);
        }
        follows(&out);
        numbers(text, &out)
    }

    fn numbers(text: &str, sent: &str) -> Vec<usize> {
        let of = |l: &str| match l.rsplit_once(AGAIN) {
            Some((_, n)) => n.split(',').next().unwrap().parse().unwrap(),
            None => text.lines().position(|t| t == l).unwrap(),
        };
        let real = sent.lines().filter(|l| !l.starts_with(STAYS));
        real.map(of).collect()
    }

    /// As the server checks it.
    fn follows(sent: &str) {
        let (mut head, mut lines) = (String::new(), 0);
        for l in sent.lines() {
            let (row, chain) = l.rsplit_once(MARK).unwrap();
            let chain = chain.strip_suffix("\"}").unwrap();
            let v: Value = serde_json::from_str(l).unwrap();
            if v["do"] == "stays" {
                assert_eq!(v["after"], *head);
            } else if v["again"].is_u64() {
                assert!(chain == head && v["again"].as_u64().unwrap() < lines);
                continue;
            } else {
                assert_eq!(link(&head, format!("{row}}}")), chain);
            }
            lines += stands_for(l);
            chain.clone_into(&mut head);
        }
    }

    fn base(more: Value) -> String {
        let mut all = json!([
            { "pid": 1, "do": "recording", "agent": "codex", "platform": "linux", "version": "1" },
            { "pid": 1, "do": "args", "args": ["codex"] },
            { "pid": 1, "do": "session", "agent": "codex", "session": "a" },
            { "pid": 1, "do": "read", "path": "/p/a.rs" },
        ]);
        all.as_array_mut()
            .unwrap()
            .extend(more.as_array().unwrap().iter().cloned());
        recording(&all)
    }

    #[test]
    fn a_read_goes_with_its_programs_and_the_call_that_asked_for_it() {
        let text = base(json!([
            { "pid": 1, "do": "call", "agent": "codex", "session": "a", "id": "c1", "tool": "Bash", "asks": ["cat .env"] },
            { "pid": 1, "do": "call", "agent": "codex", "session": "a", "id": "c2", "tool": "Bash", "asks": ["npm test"] },
            { "pid": 1, "do": "start", "child": 2 },
            { "pid": 1, "do": "start", "child": 3 },
            { "pid": 2, "do": "args", "args": ["cat", ".env"] },
            { "pid": 3, "do": "args", "args": ["npm", "test"] },
            { "pid": 2, "do": "secret_read", "path": "/p/.env", "program": "cat" },
            { "pid": 2, "do": "content", "of": "read", "name": "/p/.env", "bytes": 9, "text": "K=[REDACTED]", "secrets": [{ "name": "K", "line": 1 }] },
            { "pid": 3, "do": "end", "code": 0 },
            { "pid": 2, "do": "end", "code": 0 },
            { "pid": 1, "do": "answer", "agent": "codex", "session": "a", "id": "c2", "tool": "Bash", "ok": true, "bytes": 1 },
            { "pid": 1, "do": "answer", "agent": "codex", "session": "a", "id": "c1", "tool": "Bash", "ok": true, "bytes": 1 },
        ]));
        assert_eq!(goes(&text), [0, 1, 2, 4, 6, 8, 10, 11, 13, 15]);
    }

    #[test]
    fn a_secret_that_was_refused_or_read_the_same_way_before_stays() {
        let read = |program: &str| json!({ "pid": 1, "do": "secret_read", "path": "/p/.env", "program": program });
        let text = base(json!([
            { "pid": 1, "do": "secret_read", "path": "/p/.env", "program": "cat", "refused": true },
        ]));
        assert_eq!(goes(&text), [0_usize; 0]);
        let text = base(json!([
            read("cat"), read("cat"), read("node"),
            { "pid": 1, "do": "session", "agent": "codex", "session": "b" },
            read("cat"),
        ]));
        // In another conversation it goes again.
        assert_eq!(goes(&text), [0, 1, 2, 4, 6, 7, 8]);
    }

    #[test]
    fn what_was_sent_goes_with_where_it_was_read_and_the_connection() {
        let sent = json!({ "pid": 3, "do": "content", "of": "sent", "name": "a.test (192.0.2.1:443)", "bytes": 9, "text": "x", "holds": ["/p/.env"] });
        let text = base(json!([
            { "pid": 1, "do": "start", "child": 2 },
            { "pid": 2, "do": "args", "args": ["cat", ".env"] },
            { "pid": 2, "do": "secret_read", "path": "/p/.env", "program": "cat" },
            { "pid": 1, "do": "start", "child": 3 },
            { "pid": 3, "do": "args", "args": ["curl", "a.test"] },
            { "pid": 3, "do": "connect", "to": "192.0.2.1:443", "proto": "tcp", "host": "a.test" },
            { "pid": 3, "do": "connect", "to": "192.0.2.9:443", "proto": "tcp", "host": "b.test" },
            sent, sent,
            { "pid": 3, "do": "may_send", "to": "192.0.2.9:443", "host": "b.test", "holds": ["/p/.env"] },
        ]));
        // What a request with the same secrets held goes once.
        assert_eq!(goes(&text), [0, 1, 2, 4, 5, 6, 7, 8, 9, 11, 10, 13]);
        // To this computer itself is not out.
        let near = base(
            json!([{ "pid": 1, "do": "content", "of": "sent", "name": "127.0.0.1:80", "bytes": 9, "text": "x", "holds": ["/p/.env"] }]),
        );
        assert_eq!(goes(&near), [0_usize; 0]);
    }

    #[test]
    fn what_led_to_it_is_told_again_when_the_server_was_told_that_it_stays() {
        let text = base(json!([
            { "pid": 1, "do": "start", "child": 2 },
            { "pid": 2, "do": "args", "args": ["node", "server.js"] },
            { "pid": 1, "do": "secret_read", "path": "/p/.env", "program": "codex" },
            { "pid": 2, "do": "secret_read", "path": "/p/key.pem", "program": "node" },
        ]));
        assert_eq!(goes(&text), [0, 1, 2, 6, 4, 5, 7]);
        // When both are known before one is sent, it goes in its place.
        let mut p = Picker::new(0, "");
        look(&mut p, &text, 0, 8);
        let sent = take(&mut p, &text);
        follows(&sent);
        assert_eq!(numbers(&text, &sent), [0, 1, 2, 4, 5, 6, 7]);
        assert_eq!(counted(&sent), 8);
    }

    #[test]
    fn a_call_that_the_agent_writes_down_late_goes_too() {
        let text = base(json!([
            { "pid": 1, "do": "start", "child": 2 },
            { "pid": 2, "do": "args", "args": ["cat", ".env"] },
            { "pid": 2, "do": "secret_read", "path": "/p/.env", "program": "cat" },
            { "pid": 1, "do": "call", "agent": "codex", "session": "a", "id": "c0", "tool": "Bash", "asks": ["npm test"] },
            { "pid": 1, "do": "call", "agent": "codex", "session": "a", "id": "c1", "tool": "Bash", "asks": ["cat .env"] },
            { "pid": 1, "do": "answer", "agent": "codex", "session": "a", "id": "c1", "tool": "Bash", "ok": true, "bytes": 1 },
        ]));
        assert_eq!(goes(&text), [0, 1, 2, 4, 5, 6, 8, 9]);
    }

    #[test]
    fn what_the_person_and_the_agent_wrote_never_goes() {
        let says = |kind: &str| json!({ "pid": 2, "do": kind, "agent": "codex", "session": "a", "chars": 9, "text": "our words" });
        let text = base(json!([
            says("prompt"),
            { "pid": 1, "do": "call", "agent": "codex", "session": "a", "id": "c1", "tool": "Bash", "asks": ["cat .env"] },
            { "pid": 1, "do": "secret_read", "path": "/p/.env", "program": "cat" },
            says("reply"),
            { "pid": 1, "do": "may_send", "to": "192.0.2.9:443", "host": "b.test", "holds": ["/p/.env"] },
            { "pid": 1, "do": "summary", "rows": 9, "lost": 0, "still_running": 0 },
        ]));
        assert_eq!(goes(&text), [0, 1, 2, 5, 6, 8, 9]);
        let mut p = Picker::new(0, "");
        look(&mut p, &text, 0, 10);
        let sent = take(&mut p, &text);
        assert!(text.contains("our words") && !sent.contains("our words"));
    }

    #[test]
    fn a_secret_in_a_temporary_file_and_the_last_line_go() {
        let text = base(json!([
            { "pid": 1, "do": "left_secrets", "path": "/tmp/x", "program": "cp", "secrets": [{ "name": "K" }] },
            { "pid": 1, "do": "title", "agent": "codex", "session": "a", "title": "Fix it" },
            { "pid": 1, "do": "read", "path": "/p/b.rs" },
            { "pid": 1, "do": "summary", "rows": 7, "lost": 0, "still_running": 0 },
        ]));
        assert_eq!(goes(&text), [0, 1, 2, 4, 5, 7]);
    }

    #[test]
    fn it_goes_on_where_the_server_is_and_sees_what_was_changed() {
        let text = base(json!([
            { "pid": 1, "do": "secret_read", "path": "/p/.env", "program": "cat" },
            { "pid": 1, "do": "read", "path": "/p/c.rs" },
            { "pid": 1, "do": "secret_read", "path": "/p/.env", "program": "node" },
        ]));
        let mut p = Picker::new(0, "");
        look(&mut p, &text, 0, 5);
        let first = take(&mut p, &text);
        let mut p = Picker::new(counted(&first), last_hash(&first));
        look(&mut p, &text, 0, 7);
        let rest = take(&mut p, &text);
        follows(&(first.clone() + &rest));
        assert_eq!(numbers(&text, &rest), [6]);
        // The server has another line there, so what it has was written again, with every hash right.
        let other = base(json!([
            { "pid": 1, "do": "secret_read", "path": "/p/.env.local", "program": "cat" },
            { "pid": 1, "do": "read", "path": "/p/c.rs" },
        ]));
        let mut p = Picker::new(counted(&first), last_hash(&first));
        let broken = other.lines().position(|l| p.feed(l, 0).is_err());
        assert_eq!(broken, Some(4));
        // A line that is another one now, before and after it was looked at.
        let forged = text.replace("/p/c.rs", "/p/d.rs");
        let mut p = Picker::new(0, "");
        let broken = forged.lines().map(|l| p.feed(l, 0)).find(Result::is_err);
        assert_eq!(broken, Some(Err(Broken)));
        let mut p = Picker::new(0, "");
        look(&mut p, &text, 0, 7);
        let forged = text.replace("\"node\"", "\"nope\"");
        let e = p
            .part(&mut Cursor::new(forged.as_bytes()), 1 << 20)
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        for bad in ["", "{}", "{\"do\":\"read\",\"chain\":\"x\"}"] {
            assert_eq!(Picker::new(0, "").feed(bad, 0), Err(Broken));
        }
    }
}
