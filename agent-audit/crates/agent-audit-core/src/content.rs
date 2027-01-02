//! What was in the files an agent read or saved, and in what it sent and received. Secrets are taken out before a text
//! leaves this module. The values of secrets stay in memory while the agent runs, for one purpose: to say that what was
//! sent held a secret from a file that was read. They are never written.
use crate::clean::{Cleaner, GONE, each_text, wipe};
use crate::hooks::ends;
use crate::kinds::{KINDS, PRIVATE_KEY, is_printed};
use crate::model;
use crate::names::here;
pub use crate::names::routine;
pub(crate) use crate::names::telling;
use crate::row::{Act, Left};
use crate::secret::{is_temporary, its_own};
use aho_corasick::AhoCorasick;
use regex::Regex;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::ops::Range;
use std::sync::LazyLock;
use zeroize::{Zeroize, Zeroizing};

mod file;
mod secret;
mod words;

use secret::*;
use words::*;

/// How much of a file or a connection is looked at.
pub const LOOK: usize = 64 * 1024;
/// How much of a file is looked at. Nearly every file that a person or an agent writes is shorter.
pub const FILE: usize = 256 * 1024;
/// How much text a row keeps.
const KEEP: usize = 2000;
/// How long the name of a conversation can be, in characters.
const TITLE: usize = 120;
/// Shorter values are in too many texts by chance.
const SHORT: usize = 8;
/// Longer ones are looked for by nothing: they are no keys, and each would be kept many times over.
const LONG: usize = 8 * 1024;
/// So many secrets are known at once, and so many of one file: whoever makes up more must not slow the recorder down.
const MOST: usize = 2000;
const OF_ONE_FILE: usize = 100;
/// So many are looked for one by one before a search for all of them is built.
const FRESH: usize = 8;

/// So many secrets of one temporary file are told.
const MOST_LEFT: usize = 50;

fn kind_of(value: &str) -> &'static str {
    if !SURE.is_match(value) {
        return "";
    }
    let kind = EACH.iter().find(|(_, form)| form.is_match(value));
    kind.map_or("", |k| k.0)
}

/// The contents one agent handled.
#[derive(Default)]
pub struct Contents {
    clean: Cleaner,
    secrets: Vec<Secret>,
    /// Each knows those after the one before it. The ones after the last are looked for one by one.
    finders: Vec<Finder>,
    begins: Begins,
    /// The length of the longest of their looks.
    longest: usize,
    /// Hashes of the values.
    known: HashSet<[u8; 32]>,
    /// The files a secret was found in, the short ones that are not looked for later included.
    with: HashSet<String>,
    /// The temporary files whose text surely has one, and which.
    sure: HashMap<String, Vec<Left>>,
    /// The files the agent keeps its session in, wherever that is.
    sessions: HashSet<String>,
    /// The same file with the same text is one row.
    seen: HashMap<String, u64>,
}

/// Files with secrets in them. Their values are never shown, whatever they look like.
pub fn holds_secrets(path: &str) -> bool {
    let p = path.replace('\\', "/");
    ls_secret_files::find(&p).is_some()
        || crate::story::CREDENTIALS.iter().any(|x| p.contains(x))
        || named_as_secret(&p)
}

/// Text as it is, or the readable parts of something else (a compressed or binary protocol has text inside).
pub fn readable(b: &[u8]) -> String {
    match std::str::from_utf8(b) {
        Ok(s) if !s.contains('\0') => return s.to_owned(),
        // Cut in the middle of a letter.
        Err(e) if e.error_len().is_none() && !b.contains(&0) => {
            return String::from_utf8_lossy(&b[..e.valid_up_to()]).into_owned();
        }
        _ => {}
    }
    let mut out = String::with_capacity(b.len() + 1);
    for run in b.split(|c| !(0x20..0x7f).contains(c) && *c != b'\n' && *c != b'\t') {
        if run.len() >= 6 {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(&String::from_utf8_lossy(run));
        }
    }
    out
}

impl Contents {
    /// Any row: a secret that was read can be in a later command, a file's name or a tool call.
    pub fn row(&mut self, act: &mut Act) {
        if self.secrets.is_empty() {
            return;
        }
        // What a row is about must stay findable, so only what looks like chance goes from there. So it is with the file
        // that a text is of, and the text itself was cleaned of all when the row was made.
        let names = !matches!(
            act,
            Act::Args { .. }
                | Act::Call { .. }
                | Act::Answer { .. }
                | Act::Prompt { .. }
                | Act::Reply { .. }
        );
        each_text(act, &mut |s| self.known(s, names));
        if let Act::Prompt { text, .. } | Act::Reply { text, .. } = act {
            self.begun(text);
        }
    }

    /// A hook cuts a long text between two words, and a secret can have several: how one begins goes from there too.
    fn begun(&self, s: &mut String) {
        let Some(kept) = s.strip_suffix('…') else {
            return;
        };
        let looks = self.secrets.iter().flat_map(|x| &x.looks);
        let begins = looks.flat_map(|v| ends(v).map(|end| v[..end].trim_end()));
        let most = begins
            .filter(|b| !b.is_empty() && kept.ends_with(b))
            .map(str::len)
            .max();
        if let Some(most) = most {
            let without = format!("{}{GONE}…", &kept[..kept.len() - most]);
            std::mem::replace(s, without).zeroize();
        }
    }

    fn indexed(&self) -> usize {
        self.finders.last().map_or(0, |f| f.knows.end)
    }

    /// Builds a search once enough was learned. To build one for all of them each time would take longer than looking, so
    /// the new ones get their own, and those that are not much larger are put together with it.
    fn ready(&mut self) {
        let mut from = self.indexed();
        let to = self.secrets.len();
        if to - from < FRESH {
            return;
        }
        while let Some(f) = self.finders.pop_if(|f| f.knows.len() < 4 * (to - from)) {
            from = f.knows.start;
        }
        let (mut looks, mut of) = (vec![], vec![]);
        for (i, x) in self.secrets.iter().enumerate().skip(from) {
            looks.extend(x.looks.iter().map(|v| v.as_str()));
            of.resize(looks.len(), i);
        }
        // Without it these are looked for one by one.
        if let Ok(all) = AhoCorasick::new(looks) {
            let knows = from..to;
            self.finders.push(Finder { all, of, knows });
        }
    }

    /// The secrets that are in a text.
    fn in_text(&mut self, s: &str) -> BTreeSet<usize> {
        let mut found = BTreeSet::new();
        if !self.begins.may_be_in(s) {
            return found;
        }
        self.ready();
        for f in &self.finders {
            let all = f.all.find_overlapping_iter(s);
            found.extend(all.map(|m| f.of[m.pattern().as_usize()]));
        }
        for (i, x) in self.secrets.iter().enumerate().skip(self.indexed()) {
            if x.looks.iter().any(|v| s.contains(v.as_str())) {
                found.insert(i);
            }
        }
        found
    }

    /// The secrets that are in these texts, by name and file.
    pub fn told_in(&mut self, texts: &[String]) -> Vec<Left> {
        if self.secrets.is_empty() {
            return vec![];
        }
        let mut found = BTreeSet::new();
        for t in texts {
            found.extend(self.in_text(t));
        }
        few(found.iter().map(|i| self.told_of(*i)).collect())
    }

    /// The secrets that this file has.
    pub fn told_from(&self, path: &str) -> Vec<Left> {
        let of = |i: &usize| self.secrets[*i].from == path;
        let all = (0..self.secrets.len()).filter(of);
        few(all.map(|i| self.told_of(i)).collect())
    }

    fn told_of(&self, i: usize) -> Left {
        let x = &self.secrets[i];
        x.told(x.from.clone(), x.line)
    }

    fn known(&mut self, s: &mut String, only_random: bool) {
        for i in self.in_text(s) {
            let x = &self.secrets[i];
            if only_random && !x.random {
                continue;
            }
            let Some((value, also)) = x.looks.split_first() else {
                continue;
            };
            if s.contains(value.as_str()) {
                let without = s.replace(value.as_str(), GONE);
                std::mem::replace(s, without).zeroize();
            }
            for v in also {
                while let Some(at) = s.find(v.as_str()) {
                    // In base64 the letters beside it hold the value's first and last bytes.
                    let near = |c: &char| c.is_ascii_alphanumeric() || "+/=".contains(*c);
                    let before = s[..at].chars().rev().take(4).take_while(near).count();
                    let end = at + v.len();
                    let after = s[end..].chars().take(4).take_while(near).count();
                    s.replace_range(at - before..end + after, GONE);
                }
            }
        }
    }

    /// Whether the text of this file had secrets in it; `None` when it was not looked at.
    pub fn found_in(&self, path: &str) -> Option<bool> {
        self.seen
            .contains_key(path)
            .then(|| self.with.contains(path))
    }

    /// Whether this temporary file surely held a secret when it was looked at.
    pub fn surely(&self, path: &str) -> bool {
        self.sure.contains_key(path)
    }

    /// The secrets of a temporary file. `from`: the files that were copied into it, as far as that was seen.
    pub fn left_in(&self, path: &str, from: &[String]) -> Vec<Left> {
        let mut all = self.sure.get(path).cloned().unwrap_or_default();
        if all.is_empty() {
            for file in from {
                let of: Vec<_> = self.of_file(file).collect();
                all.extend(if of.is_empty() {
                    vec![Left {
                        from: file.clone(),
                        ..Left::default()
                    }]
                } else {
                    of
                });
            }
        }
        // By its own name a file for secrets: they are its own when they came from nowhere else.
        if all.is_empty() && self.with.contains(path) && holds_secrets(path) {
            all = self.of_file(path).collect();
            all.iter_mut().for_each(|l| l.from.clear());
            if all.is_empty() {
                all.push(Left::default());
            }
        }
        few(all)
    }

    fn of_file(&self, file: &str) -> impl Iterator<Item = Left> {
        self.secrets
            .iter()
            .filter(move |x| x.from == file)
            .map(|x| x.told(x.from.clone(), x.line))
    }

    /// A temporary file is no more: the next one of its name can be anything.
    pub fn gone(&mut self, path: &str) {
        if is_temporary(path) {
            self.sure.remove(path);
            self.seen.remove(path);
            self.with.remove(path);
        }
    }

    /// The text of this file was not put in the recording, so the same text is still to be told.
    pub fn untold(&mut self, path: &str) {
        self.seen.remove(path);
    }

    /// A temporary file has another name now.
    pub fn renamed(&mut self, from: &str, path: &str) {
        self.gone(path);
        let had = self.sure.remove(from);
        self.gone(from);
        if let Some(had) = had
            && is_temporary(path)
        {
            self.sure.insert(path.to_owned(), had);
        }
    }

    /// What has the format of one kind of key in this text, and the secrets of other files. What only looks like chance
    /// beside a word such as `key` is in many files that nobody would call secret. In a `copy` of a file with secrets
    /// they need not look like chance.
    fn surely_in(&mut self, path: &str, text: &str, copy: bool) -> Vec<Left> {
        let found: Vec<&Secret> = self
            .in_text(text)
            .into_iter()
            .map(|i| &self.secrets[i])
            .filter(|x| x.from != path && (copy || x.random) && holds_secrets(&x.from))
            .filter(|x| !is_printed(&x.looks[0]))
            .collect();
        let mut all: Vec<Left> = found
            .iter()
            .map(|x| x.told(x.from.clone(), x.line))
            .collect();
        if SURE.is_match(text) {
            for (kind, form) in EACH.iter() {
                let real = form.find_iter(text).filter(|m| !is_printed(m.as_str()));
                for m in real.take(MOST_LEFT) {
                    let told = found.iter().any(|x| {
                        x.kind == *kind && (*kind == PRIVATE_KEY || x.looks[0].contains(m.as_str()))
                    });
                    if told {
                        continue;
                    }
                    all.push(Left {
                        name: name_before(text, m.start()),
                        kind: (*kind).into(),
                        line: line_at(text, m.start()),
                        ..Left::default()
                    });
                }
            }
        }
        all
    }
}

/// Each once, by where they are. A private key is known by each of its lines, and is one secret.
fn few(mut all: Vec<Left>) -> Vec<Left> {
    all.sort_by(|a, b| (&a.from, a.line).cmp(&(&b.from, b.line)));
    let mut seen = HashSet::new();
    all.retain(|l| {
        let line = if l.kind == PRIVATE_KEY { 0 } else { l.line };
        seen.insert((l.name.clone(), l.kind.clone(), l.from.clone(), line))
    });
    all.truncate(MOST_LEFT);
    all
}

/// The line of this place, from 1.
fn line_at(text: &str, at: usize) -> u32 {
    text[..at].matches('\n').count() as u32 + 1
}

#[cfg(test)]
mod tests;
