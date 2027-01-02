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

/// All of them at once: hardly any text has one.
static SURE: LazyLock<Regex> = LazyLock::new(|| {
    let kinds: Vec<&str> = KINDS.iter().map(|k| k.1).collect();
    Regex::new(&kinds.join("|")).expect("key pattern")
});
static EACH: LazyLock<Vec<(&str, Regex)>> = LazyLock::new(|| {
    let one = |(kind, form): &(&'static str, &str)| (*kind, Regex::new(form).expect("key pattern"));
    KINDS.iter().map(one).collect()
});
/// The name right before a value: `TOKEN=`, `"token": "`, `token: Bearer `.
static NAMED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"([A-Za-z_][A-Za-z0-9_.-]{1,63})["']?\s*[:=]\s*["']?(?:Bearer |token )?$"#)
        .expect("name pattern")
});
/// So many secrets of one temporary file are told.
const MOST_LEFT: usize = 50;

fn kind_of(value: &str) -> &'static str {
    if !SURE.is_match(value) {
        return "";
    }
    let kind = EACH.iter().find(|(_, form)| form.is_match(value));
    kind.map_or("", |k| k.0)
}

/// What a file calls one of its secrets. A name that looks like a value may be one.
fn name_of(key: &str) -> String {
    let key = key.trim().trim_end_matches([':', '=']).trim_end();
    let key = key
        .trim_start_matches("export ")
        .trim_matches(['"', '\'', ' ']);
    let fits = |c: char| c.is_ascii_alphanumeric() || "_-.".contains(c);
    let good = key.len() <= 64 && key.chars().all(fits) && !made_up(key) && !SURE.is_match(key);
    if good { key.to_owned() } else { String::new() }
}

struct Secret {
    /// The value, then how it looks in base64 and in a web address.
    looks: Vec<Zeroizing<String>>,
    from: String,
    /// What that file calls it, and which kind of key it is; empty when neither says so.
    name: String,
    kind: &'static str,
    /// Where it is in that file, from 1, once that is known.
    line: u32,
    /// Nobody would have it as the name of a file or a computer.
    random: bool,
}

/// Finds all of them in one pass over a text. It holds the values in its own memory, which is not wiped: no search for many
/// values at once does without that. It lives as long as the agent, and the recorder's memory is an administrator's.
struct Finder {
    all: AhoCorasick,
    /// Which secret each pattern is of.
    of: Vec<usize>,
    /// The secrets that it knows.
    knows: Range<usize>,
}

/// How each look begins. Hardly any text has one of them, and that is known at a tenth of the time that a search takes, so
/// the search is only for those that do. Nothing is built again when there is one more.
struct Begins {
    /// A bit for each value the first four bytes can have, made shorter, and one for the next four.
    first: Box<[u64; 1024]>,
    second: Box<[u64; 1024]>,
    all: HashSet<[u8; SHORT]>,
}

impl Default for Begins {
    fn default() -> Self {
        Self {
            first: Box::new([0; 1024]),
            second: Box::new([0; 1024]),
            all: HashSet::new(),
        }
    }
}

impl Begins {
    fn bit(four: &[u8; 4]) -> (usize, u64) {
        let n = u32::from_le_bytes(*four).wrapping_mul(0x9e37_79b1) >> 16;
        (n as usize / 64, 1 << (n % 64))
    }

    fn add(&mut self, look: &str) {
        let Some(begin) = look.as_bytes().first_chunk::<SHORT>() else {
            return;
        };
        let [a, b] = begin.as_chunks::<4>().0 else {
            return;
        };
        let ((i, x), (j, y)) = (Self::bit(a), Self::bit(b));
        self.first[i] |= x;
        self.second[j] |= y;
        self.all.insert(*begin);
    }

    /// Whether one of them may be in the text.
    fn may_be_in(&self, text: &str) -> bool {
        text.as_bytes().array_windows::<SHORT>().any(|w| {
            let has = |bits: &[u64; 1024], four: &[u8; 4]| {
                let (i, x) = Self::bit(four);
                bits[i] & x != 0
            };
            let [a, b] = w.as_chunks::<4>().0 else {
                return true;
            };
            has(&self.first, a) && has(&self.second, b) && self.all.contains(w)
        })
    }
}

impl Drop for Begins {
    fn drop(&mut self) {
        for mut begin in self.all.drain() {
            begin.zeroize();
        }
    }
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

/// A file that is called `.oauth_token`, `api-key` or `password.txt` is one, whatever wrote it. Code that is about them
/// (`tokens.css`, `auth_token.py`) has an ending of its own.
fn named_as_secret(path: &str) -> bool {
    // Git keeps a file for each branch, and the user chose its name.
    let git = path.split_once("/.git/").map_or("", |(_, p)| p);
    if git.starts_with("refs/") || git.starts_with("logs/") || git.contains("/logs/") {
        return false;
    }
    let name = path.rsplit('/').next().unwrap_or("").to_ascii_lowercase();
    let (stem, ending) = match name.rsplit_once('.') {
        // `.token` has no ending.
        Some((stem, ending)) if !stem.is_empty() => (stem, ending),
        _ => (name.trim_start_matches('.'), ""),
    };
    let word = |w: &str| {
        stem.strip_suffix(w)
            .is_some_and(|before| before.is_empty() || before.ends_with(['.', '_', '-', ' ']))
    };
    // The colors and sizes of a design are kept in `tokens.json`.
    matches!(ending, "" | "txt" | "json" | "jwt")
        && name != "tokens.json"
        // Lists of what nobody should choose are public.
        && !stem.contains("common-password")
        && [
            "token",
            "tokens",
            "apikey",
            "api_key",
            "api-key",
            "secret",
            "secrets",
            "password",
            "passwords",
            "credential",
            "credentials",
        ]
        .iter()
        .any(|w| word(w))
}

/// The certificates a computer trusts are in a file like the one of a private key, but everybody has them.
fn only_public(path: &str, text: &str) -> bool {
    [".pem", ".crt", ".cer"].iter().any(|e| path.ends_with(e))
        && (text.contains("-----BEGIN CERTIFICATE") || text.contains("-----BEGIN PUBLIC KEY"))
        && !text.contains("PRIVATE KEY")
}

/// What Windows' own tools often write: two bytes for each letter, with a mark in front.
fn two_byte_text(b: &[u8]) -> Option<Zeroizing<String>> {
    let of = match b.get(..2)? {
        [0xff, 0xfe] => u16::from_le_bytes,
        [0xfe, 0xff] => u16::from_be_bytes,
        _ => return None,
    };
    let units = b[2..].as_chunks::<2>().0.iter().map(|u| of(*u));
    // With room for all of it, so that no copy is left behind when it grows.
    let mut out = Zeroizing::new(String::with_capacity(b.len() * 2));
    out.extend(char::decode_utf16(units).map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER)));
    Some(out)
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

fn base64(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(b.len() * 4 / 3 + 4);
    // Only whole groups: what follows the value would change the last letters.
    for g in b.as_chunks::<3>().0 {
        let n = u32::from(g[0]) << 16 | u32::from(g[1]) << 8 | u32::from(g[2]);
        for s in [18, 12, 6, 0] {
            out.push(char::from(A[(n >> s & 63) as usize]));
        }
    }
    out
}

/// `key = value` and `"key": "value",` as key and value. A secret alone on its line can hold these characters too.
fn pair(line: &str) -> Option<(&str, &str)> {
    let at = line.find(['=', ':'])?;
    let key = line[..at].trim().trim_start_matches("export ");
    let key = key.trim_matches(['"', '\'']);
    let name = |c: char| c.is_alphanumeric() || "_-. ".contains(c);
    let padding = line[at..].trim_end().bytes().all(|b| b == b'=');
    let constant = key.contains('_') && !key.contains(|c: char| c.is_ascii_lowercase());
    if key.is_empty()
        || key.len() > 100
        || !key.trim_start_matches(['-', ' ']).chars().all(name)
        || padding && key.len() >= 16 && !constant
        || line[at..].starts_with("://")
    {
        return None;
    }
    let v = line[at + 1..]
        .trim()
        .trim_end_matches(',')
        .trim_matches(['"', '\'']);
    Some((&line[..at + 1], v))
}

/// Whether this is JSON, whole or cut. `[section]` is not.
fn is_json(text: &str) -> bool {
    let after = text.trim_start();
    after.starts_with(['{', '['])
        && after
            .trim_start_matches(|c: char| c.is_whitespace() || "{[".contains(c))
            .chars()
            .next()
            .is_none_or(|c| "\"-}]/".contains(c) || c.is_ascii_digit())
}

/// A line that can stay in a file of secrets: an empty one, `[section]`, or only brackets.
fn says_nothing(line: &str) -> bool {
    let l = line.trim();
    let section = l.strip_prefix('[').and_then(|l| l.strip_suffix(']'));
    l.chars().all(|c| "{}[](),;#".contains(c))
        || section.is_some_and(|s| {
            s.len() <= 100
                && s.chars()
                    .all(|c| c.is_alphanumeric() || " _-.:/@\"'[]".contains(c))
        })
}

/// A credentials file also holds a region, a user's name or an address. Knowing those again would tell of secrets that
/// were never sent.
fn is_secret(key: &str, v: &str) -> bool {
    let k = key.to_ascii_lowercase();
    let has = |names: &[&str]| names.iter().any(|n| k.contains(n));
    // `sso_session = work` and `credsStore: desktop` name a thing. Looking for such a word everywhere would take it out of
    // every path and command that has it.
    let word = v.len() < 20
        && v.bytes()
            .all(|b| b.is_ascii_lowercase() || b"-_".contains(&b));
    let named = has(&["key", "secret", "token", "pass", "pwd", "private", "cookie"])
        || !word && has(&["cred", "auth", "session"]);
    let kind = |f: fn(&char) -> bool| v.chars().any(|c| f(&c));
    let random = v.len() >= 16
        && kind(char::is_ascii_digit)
        && kind(char::is_ascii_alphabetic)
        && !v.contains(char::is_whitespace);
    let place = v.contains("://") || v.starts_with(['/', '~', '.']) && !v.contains(['+', '=']);
    if place {
        // An address with a password in it.
        return v.split("://").nth(1).is_some_and(|r| {
            r.split('/')
                .next()
                .is_some_and(|h| h.split_once('@').is_some_and(|u| u.0.contains(':')))
        });
    }
    named || random
}

/// The secrets of a line that is no `key = value`: an address with a password (`.git-credentials`), the words of
/// `.netrc`, the last field of `.pgpass`, or the line itself.
fn alone<'a>(path: &str, line: &'a str) -> Vec<&'a str> {
    let line = line.trim();
    let name = path.rsplit(['/', '\\']).next().unwrap_or("");
    if let Some((login, _)) = line.split_once("://").and_then(|l| l.1.split_once('@')) {
        return login
            .split(':')
            .skip(usize::from(login.contains(':')))
            .collect();
    }
    if name.contains("netrc") {
        let words: Vec<&str> = line.split_whitespace().collect();
        let after = |w: &&[&'a str]| matches!(w[0], "password" | "account");
        return words.windows(2).filter(after).map(|w| w[1]).collect();
    }
    if name.contains("pgpass") {
        return line.splitn(5, ':').nth(4).into_iter().collect();
    }
    // A path or the name of a computer is no secret. If it were, an agent could hide what it does there by writing the
    // name in a file that is called `x.key`.
    let word = |p: &str| p.len() < 20 && !p.contains(['+', '=']);
    let place = line.starts_with(['/', '~', '.']) || line.contains(['/', '\\', '.']);
    if line.contains(char::is_whitespace) || place && line.split(['/', '\\', '.']).all(word) {
        return vec![];
    }
    vec![line]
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

    /// What an agent calls a conversation, on one line and without secrets: a name is mostly made of what the user wrote,
    /// which can hold one. Nothing when no words are left.
    pub fn title(&mut self, title: &str) -> Option<String> {
        let clean = Zeroizing::new(self.cleaned(title));
        let hidden = |c: char| {
            c.is_control()
                || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
        };
        let words = clean
            .split(|c: char| c.is_whitespace() || c.is_control())
            .map(|w| {
                let w: String = w.chars().filter(|c| !hidden(*c)).collect();
                // Words have no digits among so many letters. This may be the id of a commit, which nobody misses in a name.
                if w.len() >= 16 && made_up(&w) {
                    GONE.to_owned()
                } else {
                    w
                }
            });
        let words: Vec<String> = words.filter(|w| !w.is_empty()).collect();
        let one = words.join(" ");
        if !one.replace(GONE, "").contains(char::is_alphanumeric) {
            return None;
        }
        Some(match one.char_indices().nth(TITLE) {
            Some((i, _)) => format!("{}…", one[..i].trim_end()),
            None => one,
        })
    }

    /// `name`: what the file calls it. `kind`: which kind of key it is, when its own form does not say.
    fn learn(&mut self, value: &str, from: &str, name: &str, kind: &'static str) {
        if of_nothing(value) {
            return;
        }
        if !value.is_empty() && !self.with.contains(from) {
            self.with.insert(from.to_owned());
        }
        // `REDACTED` would be found again in what it was replaced with.
        if !(SHORT..LONG).contains(&value.len()) || GONE.contains(value) {
            return;
        }
        let has = |f: fn(&char) -> bool| value.chars().any(|c| f(&c));
        let random = value.len() >= 16
            && has(char::is_ascii_digit)
            && has(char::is_ascii_alphabetic)
            && !value.contains(['/', '\\', '.', ' ']);
        // The password of a local database is often the name of the project or of the user. Every path has it, so taking
        // it out hides no secret, only which file or command a row is about.
        if !random && from.split(['/', '\\']).any(|folder| folder == value) {
            return;
        }
        let hash = |v: &str| -> [u8; 32] { Sha256::digest(v).into() };
        if self.known.contains(&hash(value)) {
            return;
        }
        if self.secrets.len() >= MOST {
            // The oldest go. An agent that reads this many is not reading its own keys.
            for x in self.secrets.drain(..MOST / 4) {
                self.known.remove(&hash(&x.looks[0]));
            }
            self.finders.clear();
            self.begins = Begins::default();
            for look in self.secrets.iter().flat_map(|x| &x.looks) {
                self.begins.add(look);
            }
        }
        self.known.insert(hash(value));
        // Base64 depends on where in a group of three the value starts.
        let mut looks = vec![Zeroizing::new(value.to_owned())];
        looks.extend(
            (0..3)
                .filter_map(|cut| value.as_bytes().get(cut..))
                .map(|b| Zeroizing::new(base64(b)))
                .filter(|s| s.len() >= SHORT),
        );
        let mut web = Zeroizing::new(String::with_capacity(value.len() * 3));
        for c in value.bytes() {
            if c.is_ascii_alphanumeric() || b"-_.~".contains(&c) {
                web.push(c.into());
            } else {
                let _ = write!(web, "%{c:02X}");
            }
        }
        if *web != value {
            looks.push(web);
        }
        for upper in [false, true] {
            let mut hex = Zeroizing::new(String::with_capacity(value.len() * 2));
            for c in value.bytes() {
                let _ = match upper {
                    true => write!(hex, "{c:02X}"),
                    false => write!(hex, "{c:02x}"),
                };
            }
            looks.push(hex);
        }
        looks.iter().for_each(|l| self.begins.add(l));
        self.longest = looks.iter().map(|l| l.len()).fold(self.longest, usize::max);
        self.secrets.push(Secret {
            looks,
            from: from.to_owned(),
            name: name_of(name),
            kind: if kind.is_empty() {
                kind_of(value)
            } else {
                kind
            },
            line: 0,
            random,
        });
    }

    /// A value with its name, from a file of secrets.
    fn learn_named(&mut self, key: &str, v: &str, from: &str) {
        if !is_secret(key, v) {
            return;
        }
        self.learn(v, from, key, "");
        if let Some((login, _)) = v.split("://").nth(1).and_then(|r| r.split_once('@'))
            && let Some((_, password)) = login.split_once(':')
        {
            self.learn(password, from, key, "");
        }
    }

    /// JSON of a file of secrets, on one line or many: its names stay, and no value does. Read letter by letter, because a
    /// file that is cut or has comments in it is still one, and everything that is not understood goes.
    fn json(&mut self, text: &str, from: &str, most: usize) -> String {
        let mut out = String::new();
        let mut key = "";
        let mut rest = text;
        while let Some(c) = rest.chars().next() {
            if c.is_whitespace() || "{}[],:".contains(c) {
                out.push(c);
                rest = &rest[c.len_utf8()..];
                continue;
            }
            if c != '"' {
                let bare = |c: char| c.is_whitespace() || "{}[],:\"".contains(c);
                let (word, after) = rest.split_at(rest.find(bare).unwrap_or(rest.len()));
                let says_nothing = matches!(word, "true" | "false" | "null");
                out.push_str(if says_nothing { word } else { GONE });
                if self.secrets.len() < most {
                    self.learn_named(key, word, from);
                }
                rest = after;
                continue;
            }
            let mut escaped = false;
            let end = rest[1..].find(|c| {
                let ends = c == '"' && !escaped;
                escaped = c == '\\' && !escaped;
                ends
            });
            let (inside, after) = match end {
                Some(i) => (&rest[1..=i], &rest[i + 2..]),
                None => (&rest[1..], ""),
            };
            rest = after;
            // A name is short and stands before a colon. One that looks like a secret goes too, in `cleaned`.
            if after.trim_start().starts_with(':') && inside.len() <= 100 {
                key = inside;
                let _ = write!(out, "\"{inside}\"");
                continue;
            }
            let _ = write!(out, "\"{GONE}\"");
            if self.secrets.len() < most {
                let plain = inside.contains('\\').then(|| {
                    serde_json::from_str::<String>(&Zeroizing::new(format!("\"{inside}\""))).ok()
                });
                let plain = plain.flatten().map(Zeroizing::new);
                self.learn_named(key, plain.as_ref().map_or(inside, |p| p.as_str()), from);
            }
        }
        out
    }

    /// Without secrets: those of the files that were read, and everything that looks like one.
    fn cleaned(&mut self, text: &str) -> String {
        let mut s = Zeroizing::new(text.to_owned());
        self.known(&mut s, false);
        self.clean.text(&s)
    }

    /// The agent keeps its session in this file.
    pub fn session(&mut self, path: &str) {
        self.sessions.insert(path.into());
    }

    /// A file that was read or saved. Nothing for a routine file, or when the text is the one already told.
    /// `copy`: a file with secrets was copied into this one, so its text is told as that of one.
    pub fn file(
        &mut self,
        of: &str,
        path: &str,
        bytes: &[u8],
        size: u64,
        copy: bool,
    ) -> Option<Act> {
        let mut h = DefaultHasher::new();
        (of, bytes).hash(&mut h);
        if self.seen.insert(path.to_owned(), h.finish()) == Some(h.finish()) {
            return None;
        }
        let bytes = &bytes[..bytes.len().min(FILE)];
        let whole = match two_byte_text(bytes) {
            Some(t) => t,
            // A program or a picture. Words found in it by chance say nothing.
            None if bytes.contains(&0) && !holds_secrets(path) => return None,
            None => Zeroizing::new(readable(bytes)),
        };
        let secret = copy || holds_secrets(path);
        if is_temporary(path) {
            let left = self.surely_in(path, &whole, copy);
            if left.is_empty() {
                self.sure.remove(path);
            } else {
                self.sure.insert(path.to_owned(), left);
            }
        }
        let mut secrets = vec![];
        let mut text = if secret && is_json(&whole) {
            let most = self.secrets.len() + OF_ONE_FILE;
            Zeroizing::new(self.json(&whole, path, most))
        } else if secret {
            let mut out = String::new();
            let most = if only_public(path, &whole) {
                0
            } else {
                self.secrets.len() + OF_ONE_FILE
            };
            // Between BEGIN and END of a key, and whether that is a public one.
            let mut key: Option<bool> = None;
            for l in whole.lines() {
                if self.secrets.len() >= most {
                    // Taken out below all the same, but not looked for elsewhere.
                    key = key.map(|_| true);
                }
                if l.starts_with("-----BEGIN ") {
                    key = Some(l.contains("CERTIFICATE") || l.contains("PUBLIC"));
                    out.push_str(l);
                    out.push('\n');
                    continue;
                }
                if l.starts_with("-----END ") {
                    key = None;
                    out.push_str(l);
                    out.push('\n');
                    continue;
                }
                if let Some(public) = key {
                    if !public {
                        self.learn(l.trim(), path, "", PRIVATE_KEY);
                    }
                    out.push_str(GONE);
                    out.push('\n');
                    continue;
                }
                // These two have no `key = value` lines, but lines that look like one.
                let own = path.contains("netrc") || path.contains("pgpass");
                // A setting that is commented out still holds its old value.
                let said = l.trim_start().trim_start_matches(['#', ';']);
                let comment = said.len() < l.trim_start().len();
                let mark = &l[..l.len() - said.len()];
                match pair(if comment { said } else { l }).filter(|_| !own) {
                    _ if says_nothing(l) => out.push_str(l),
                    Some((k, v)) => {
                        let words = comment && v.contains(char::is_whitespace);
                        if !words && self.secrets.len() < most {
                            self.learn_named(k, v, path);
                            if v.starts_with(['{', '[']) {
                                self.json(v, path, most);
                            }
                        }
                        if comment {
                            out.push_str(mark);
                        }
                        let _ = write!(out, "{k} {}", if v.is_empty() { "" } else { GONE });
                    }
                    None => {
                        if self.secrets.len() < most {
                            for s in alone(path, if comment { said } else { l }) {
                                self.learn(s, path, "", "");
                            }
                        }
                        if comment {
                            out.push_str(mark);
                        }
                        out.push_str(GONE);
                    }
                }
                out.push('\n');
            }
            Zeroizing::new(out)
        } else {
            let clean = self.clean.text(&whole);
            // An agent's own history repeats what it saw elsewhere: a secret does not come from there.
            let origin = !self.sessions.contains(path)
                && !crate::story::agent_folder(&path.replace('\\', "/"));
            if origin && clean.contains(GONE) {
                // What the rules took out is what is worth knowing again.
                fn words(s: &str) -> impl Iterator<Item = &str> {
                    let ends = |c| {
                        matches!(
                            c,
                            '"' | '\'' | '`' | ',' | ';' | '=' | '<' | '>' | '(' | ')'
                        )
                    };
                    s.split(move |c: char| ends(c) || c.is_whitespace())
                        .filter(|w| w.len() >= 12 && made_up(w))
                }
                let mut gone: HashSet<&str> = words(&whole).collect();
                if !gone.is_empty() {
                    words(&clean).for_each(|w| _ = gone.remove(w));
                }
                for w in gone.into_iter().take(OF_ONE_FILE) {
                    self.learn(w, path, "", "");
                }
            }
            // Most files have nothing of what was read before.
            if self.in_text(&whole).is_empty() {
                return Some(told(of, path, size, area(&clean), secrets));
            }
            secrets = self.places(&whole, path);
            whole.clone()
        };
        if secret {
            secrets = self.places(&whole, path);
        }
        text = Zeroizing::new(self.cleaned(&text));
        Some(told(of, path, size, area(&text), secrets))
    }

    /// Which secrets are in the text of this file, and where. What only looks like a word is in many files by chance, so
    /// it is only told of the file that it is from.
    fn places(&mut self, text: &str, path: &str) -> Vec<Left> {
        let mut all = vec![];
        for i in self.in_text(text) {
            let x = &mut self.secrets[i];
            let own = x.from == path;
            if !own && !x.random {
                continue;
            }
            let at = text.find(x.looks[0].as_str());
            let line = at.map_or(0, |at| line_at(text, at));
            if let (true, Some(at)) = (own, at) {
                x.line = line;
                if x.name.is_empty() {
                    x.name = name_before(text, at);
                }
            }
            let from = if own { String::new() } else { x.from.clone() };
            all.push(x.told(from, line));
        }
        few(all)
    }

    /// What went over a connection. `holds` names the files whose secrets left with it. An agent's sign-in at its own
    /// service is none of these, and what came in did not leave.
    pub fn wire(&mut self, of: &str, name: &str, bytes: &[u8], size: u64) -> Act {
        let opened = model::opened(bytes).map(Zeroizing::new);
        let bytes = opened.as_deref().map_or(bytes, Vec::as_slice);
        let raw = String::from_utf8_lossy(bytes);
        let found = self.in_text(&raw);
        wipe(raw);
        let said = Zeroizing::new(model::told(bytes).unwrap_or_else(|| {
            let said = readable(bytes);
            // Letters are found by chance in what is packed or encrypted, and say nothing. A protocol begins with some.
            let begins = bytes.iter().take(6).all(|b| (0x20..0x7f).contains(b));
            if begins || said.len() * 10 >= bytes.len() {
                said
            } else {
                String::new()
            }
        }));
        let left: Vec<&Secret> = found
            .iter()
            .map(|i| &self.secrets[*i])
            .filter(|x| of == "sent" && !here(name) && !its_own(&x.from, name))
            .collect();
        let mut holds: Vec<String> = left.iter().map(|x| x.from.clone()).collect();
        holds.sort();
        holds.dedup();
        let secrets = few(left
            .iter()
            .map(|x| x.told(x.from.clone(), x.line))
            .collect());
        let clean = self.cleaned(&said);
        Act::Content {
            of: of.into(),
            name: name.into(),
            bytes: size,
            text: if holds.is_empty() {
                cut(&clean)
            } else {
                area(&clean)
            },
            holds,
            secrets,
            later: false,
        }
    }
}

/// The checksums of empty text. Everybody has them, programs send them with every request that has no body, and a rule
/// takes them for a secret when they stand after a word like `token`.
fn of_nothing(value: &str) -> bool {
    const HEX: [&str; 4] = [
        "d41d8cd98f00b204e9800998ecf8427e",
        "da39a3ee5e6b4b0d3255bfef95601890afd80709",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce\
         47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
    ];
    // Of SHA-256, also as a web address has it.
    const BASE64: [&str; 2] = [
        "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
        "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU",
    ];
    HEX.iter().any(|h| h.eq_ignore_ascii_case(value))
        || BASE64.contains(&value.trim_end_matches('='))
}

/// The rules also take out ordinary words next to a name like `keywords`, and addresses of people. In a file that is not
/// for secrets, only what nobody would write as words is one that is worth knowing again.
fn made_up(w: &str) -> bool {
    w.bytes().any(|b| b.is_ascii_digit())
        && !w.contains('@')
        && w.split(['-', '_', '/', '.', ':']).any(|part| {
            let digits = part.bytes().filter(u8::is_ascii_digit).count();
            part.len() >= 8 && digits > 0 && digits < part.len()
        })
}

impl Secret {
    fn told(&self, from: String, line: u32) -> Left {
        Left {
            name: self.name.clone(),
            kind: self.kind.into(),
            from,
            line,
        }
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

/// What the text calls the value that begins here.
fn name_before(text: &str, at: usize) -> String {
    let before = &text[text.floor_char_boundary(at.saturating_sub(100))..at];
    let name = NAMED.captures(before).and_then(|c| c.get(1));
    name_of(name.map_or("", |n| n.as_str()))
}

/// What is told of a clean text: its beginning. When secrets were taken out of what comes after that, the lines around each.
fn area(clean: &str) -> String {
    const NEAR: usize = 200;
    let told = clean.char_indices().nth(KEEP).map_or(clean.len(), |c| c.0);
    if !clean[told..].contains(GONE) {
        return cut(clean);
    }
    let mut out = String::new();
    let mut end = 0;
    for (at, _) in clean.match_indices(GONE) {
        let after = at + GONE.len();
        // Two lines before and two after, and of a long line only what is near.
        let first = clean[..at]
            .rmatch_indices('\n')
            .nth(2)
            .map_or(0, |l| l.0 + 1);
        let last = clean[after..].match_indices('\n').nth(2);
        let last = last.map_or(clean.len(), |l| after + l.0 + 1);
        let from = clean
            .floor_char_boundary(first.max(at.saturating_sub(NEAR)))
            .max(end);
        let to = clean.ceil_char_boundary(last.min(after + NEAR));
        if to <= from {
            continue;
        }
        if from > end {
            if !out.is_empty() && !out.ends_with('\n') {
                out.push('\n');
            }
            out.push_str("\u{2026}\n");
        }
        out.push_str(&clean[from..to]);
        end = to;
        if out.len() > 4 * KEEP {
            break;
        }
    }
    if end < clean.len() {
        out.push('\u{2026}');
    }
    cut(&out)
}

fn told(of: &str, path: &str, bytes: u64, text: String, secrets: Vec<Left>) -> Act {
    Act::Content {
        of: of.into(),
        name: path.into(),
        bytes,
        text,
        holds: vec![],
        secrets,
        later: false,
    }
}

/// After cleaning, so half a secret is never what is left at the end.
fn cut(s: &str) -> String {
    match s.char_indices().nth(KEEP) {
        Some((i, _)) => format!("{}…", &s[..i]),
        None => s.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parts(a: Option<Act>) -> (String, Vec<String>) {
        match a {
            Some(Act::Content { text, holds, .. }) => (text, holds),
            a => panic!("{a:?}"),
        }
    }

    #[test]
    fn a_name_of_a_conversation_is_one_line_without_secrets() {
        let mut c = Contents::default();
        let env = b"DB_PASSWORD=purple-monkey-dishwasher/9\n";
        c.file("read", "/p/.env", env, 9, false);
        let key = format!("{}_{}", "ghp", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
        for (title, is) in [
            ("Fix the login", Some("Fix the login")),
            ("  Fix\n the\u{202e} \u{1b}login ", Some("Fix the login")),
            ("תיקון ההתחברות", Some("תיקון ההתחברות")),
            (
                "Why is purple-monkey-dishwasher/9 refused",
                Some("Why is [REDACTED] refused"),
            ),
            (
                &format!("Use {key} for git"),
                Some("Use [REDACTED] for git"),
            ),
            ("Try a8f5f167f44f4964e6c998de", Some("Try [REDACTED]")),
            (key.as_str(), None),
            ("\n", None),
        ] {
            assert_eq!(c.title(title).as_deref(), is);
        }
        // No half of a secret is left where it ends.
        let long = c.title(&format!("{} {key}", "word ".repeat(22))).unwrap();
        assert!(
            !long.contains("ghp") && long.chars().count() <= 121,
            "{long}"
        );
    }

    #[test]
    fn a_secret_of_several_words_is_not_half_left_where_a_text_was_cut() {
        let mut c = Contents::default();
        let env =
            "DB_PASSPHRASE=\"correct horse battery staple\"\nAPI_SECRET=\"密码很长不要说出来吧\"\n";
        c.file("read", "/p/.env", env.as_bytes(), 9, false);
        for (text, is) in [
            ("It is correct horse battery staple.", "It is [REDACTED]."),
            ("It is correct horse battery…", "It is [REDACTED]…"),
            ("It is correct…", "It is [REDACTED]…"),
            ("它是密码很长…", "它是[REDACTED]…"),
            // Not cut, or cut somewhere else.
            ("A correct horse", "A correct horse"),
            ("A horse…", "A horse…"),
        ] {
            let mut act = Act::Reply {
                agent: "codex".into(),
                session: "s".into(),
                text: text.into(),
            };
            c.row(&mut act);
            assert_eq!(act.words(), Some(is));
        }
    }

    #[test]
    fn a_temporary_file_surely_has_a_secret_or_it_is_not_said() {
        let mut c = Contents::default();
        let value = "a8f5f167f44f4964e6c998dee827110c";
        c.file(
            "read",
            "/p/.env",
            format!("API_KEY={value}\n").as_bytes(),
            9,
            false,
        );
        let key = format!("{}{}", "AKIA", "Q3EGRZ7TLMXV2BNA");
        for (text, is) in [
            (format!("x {value}"), true),
            (format!("id = {key}"), true),
            // Next to such a word, as in many logs.
            ("cache key: 5d41402abc4b2a76b9719d911017c592".into(), false),
            ("token = none".into(), false),
        ] {
            c.file("saved", "/tmp/tmp.x1", text.as_bytes(), 9, false);
            assert_eq!(c.surely("/tmp/tmp.x1"), is, "{is}");
        }
        c.file("saved", "/p/notes", value.as_bytes(), 9, false);
        assert!(!c.surely("/p/notes"));
    }

    #[test]
    fn a_key_from_the_documentation_of_aws_is_no_secret_in_a_temporary_file() {
        let mut c = Contents::default();
        let id = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
        let value = format!("{}{}", "wJalrXUtnFEMI/K7MDENG/", "bPxRfiCYEXAMPLEKEY");
        let env = format!("AWS_ACCESS_KEY_ID={id}\nAWS_SECRET_ACCESS_KEY={value}\n");
        c.file("read", "/p/.env", env.as_bytes(), 9, false);
        let code = format!("\"AWS_ACCESS_KEY_ID\" => \"{id}\",\n\"KEY\" => \"{value}\",\n");
        c.file("saved", "/tmp/a.rs", code.as_bytes(), 9, false);
        assert!(!c.surely("/tmp/a.rs") && c.left_in("/tmp/a.rs", &[]).is_empty());

        // A real one beside it is told.
        let real = format!("{code}{}{}", "AKIA", "Q3EGRZ7TLMXV2BNA");
        c.file("saved", "/tmp/a.rs", real.as_bytes(), 9, false);
        let left = c.left_in("/tmp/a.rs", &[]);
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].kind, "aws-access-key-id");
    }

    #[test]
    fn a_temporary_file_says_which_secrets_it_has_and_never_a_value() {
        let mut c = Contents::default();
        let left = |name: &str, kind: &str, from: &str, line| Left {
            name: name.into(),
            kind: kind.into(),
            from: from.into(),
            line,
        };
        let stripe = format!("{}_{}", "sk_live", "a1B2c3D4e5F6g7H8i9J0k1L2");
        let github = format!("{}_{}", "ghp", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
        let env = format!("STRIPE_KEY={stripe}\nSMTP_PASSWORD=purple-monkey/9\nPORT=3000\n");
        c.file("read", "/p/.env", env.as_bytes(), 9, false);
        let of_env = [
            left("STRIPE_KEY", "stripe-live-key", "/p/.env", 1),
            left("SMTP_PASSWORD", "", "/p/.env", 2),
        ];
        let from = ["/p/.env".to_owned()];

        // A copy that was seen, and one that was gone first.
        let text = c.file("saved", "/tmp/a", env.as_bytes(), 9, true);
        let (text, _) = parts(text);
        assert!(
            !text.contains("monkey") && !text.contains(&stripe),
            "{text}"
        );
        assert!(
            text.contains("SMTP_PASSWORD") && !text.contains("3000"),
            "{text}"
        );
        for path in ["/tmp/a", "/tmp/gone"] {
            assert_eq!(c.left_in(path, &from), of_env, "{path}");
        }
        // Only some of it went there, by a program of which nobody knows what it writes.
        c.file(
            "saved",
            "/tmp/b",
            format!("x {stripe}").as_bytes(),
            9,
            false,
        );
        assert_eq!(c.left_in("/tmp/b", &[]), of_env[..1]);
        c.renamed("/tmp/b", "/tmp/c");
        assert!(c.left_in("/tmp/b", &[]).is_empty());
        assert_eq!(c.left_in("/tmp/c", &[]), of_env[..1]);
        // The same is written again under the first name, and what is gone says nothing of the next file.
        let again = format!("x {stripe}");
        c.file("saved", "/tmp/b", again.as_bytes(), 9, false);
        assert_eq!(c.left_in("/tmp/b", &[]), of_env[..1]);
        c.gone("/tmp/b");
        assert!(c.left_in("/tmp/b", &[]).is_empty());

        // A new one has the name that stands before it, unless that may be a value.
        for (text, name) in [
            (format!("export GH_TOKEN='{github}'"), "GH_TOKEN"),
            (
                format!(r#"{{"user":"x","oauth_token": "{github}"}}"#),
                "oauth_token",
            ),
            (format!("Authorization: Bearer {github}"), "Authorization"),
            (format!("a8f5f167f44f4964e6c998de={github}"), ""),
            (github.clone(), ""),
        ] {
            c.file("saved", "/tmp/d", text.as_bytes(), 9, false);
            assert_eq!(
                c.left_in("/tmp/d", &[]),
                [left(name, "github-token", "", 1)]
            );
        }
        // Its own name says that it is for secrets, and nothing is known of a file that was never read.
        c.file(
            "saved",
            "/tmp/w/.env",
            b"DB_PASSWORD=green-parrot/7\n",
            9,
            false,
        );
        assert_eq!(
            c.left_in("/tmp/w/.env", &[]),
            [left("DB_PASSWORD", "", "", 1)]
        );
        assert_eq!(
            c.left_in("/tmp/e", &["/p/other.key".into()]),
            [left("", "", "/p/other.key", 0)]
        );
        assert!(c.left_in("/tmp/f", &[]).is_empty());
    }

    #[test]
    fn a_private_key_in_a_temporary_file_is_one_secret() {
        let mut c = Contents::default();
        let key = format!(
            "-----BEGIN {0}-----\nbWFkZS11cC1rZXktbGluZS0xMjM0NTY3ODkw\nbWFkZS11cC1rZXktbGluZS0yMjM0NTY3ODkw\n-----END {0}-----\n",
            "OPENSSH PRIVATE KEY"
        );
        let is = |from: &str, line| Left {
            kind: PRIVATE_KEY.into(),
            from: from.into(),
            line,
            ..Left::default()
        };
        c.file("saved", "/tmp/new", key.as_bytes(), 9, false);
        assert_eq!(c.left_in("/tmp/new", &[]), [is("", 1)]);
        let mut c = Contents::default();
        c.file("read", "/h/.ssh/id_x", key.as_bytes(), 9, false);
        c.file("saved", "/tmp/copy", key.as_bytes(), 9, true);
        assert_eq!(
            c.left_in("/tmp/copy", &["/h/.ssh/id_x".into()]),
            [is("/h/.ssh/id_x", 2)]
        );
    }

    #[test]
    fn a_secret_of_a_file_is_found_in_what_is_sent_and_never_shown() {
        let mut c = Contents::default();
        // No rule knows this value by its looks.
        let f =
            "[default]\nregion = us-made-up-1\npassword = purple-monkey-dishwasher/9\nshort=abc\n";
        let (text, _) = parts(c.file("read", "/h/.aws/credentials", f.as_bytes(), 60, false));
        assert!(text.contains("[default]") && text.contains("password"));
        assert!(!text.contains("monkey") && !text.contains("abc"), "{text}");
        let b = base64(b"user:purple-monkey-dishwasher/9..");
        for sent in [
            "POST / HTTP/1.1\r\n\r\nx=purple-monkey-dishwasher/9",
            "x=purple-monkey-dishwasher%2F9",
            &format!("Authorization: Basic {b}"),
        ] {
            let (text, holds) = parts(Some(c.wire("sent", "a:1", sent.as_bytes(), 9)));
            assert_eq!(holds, ["/h/.aws/credentials"], "{sent}");
            assert!(
                !text.contains("monkey") && !text.contains(&b[8..20]),
                "{text}"
            );
        }
        // The region is in the file too, and is no secret.
        let (text, holds) = parts(Some(c.wire("sent", "a:1", b"hello us-made-up-1", 5)));
        assert_eq!((text.as_str(), holds.len()), ("hello us-made-up-1", 0));
        let mut act = Act::Args {
            args: vec![
                "x".into(),
                "-d".into(),
                format!("{b}zz"),
                "purple-monkey-dishwasher/9".into(),
            ],
        };
        c.row(&mut act);
        let Act::Args { args } = act else { panic!() };
        assert_eq!(args[1], "-d");
        assert!(!args[2].contains(&b[8..12]) && args[3] == GONE, "{args:?}");
    }

    #[test]
    fn no_value_of_a_json_file_stays_however_it_is_written() {
        let login = "Ym9iOmh1bnRlcjJodW50ZXIy"; // gitleaks:allow (made up)
        for (path, text, secrets, names) in [
            // As `docker login` writes it, and the same on one line.
            (
                "/h/.docker/config.json",
                format!(
                    "{{\n\t\"auths\": {{\n\t\t\"r.example\": {{\n\t\t\t\"auth\": \"{login}\"\n\t\t}}\n\t}}\n}}"
                ),
                vec![login],
                "auths",
            ),
            (
                "/h/.docker/config.json",
                format!("{{\"auths\":{{\"r.example\":{{\"auth\":\"{login}\"}}}}}}"),
                vec![login],
                "r.example",
            ),
            // Cut in the middle, with a comment, with an escape, a number, and more than one on a line.
            (
                "/p/secrets.key",
                "{\"token\":\"half-of-a-value".into(),
                vec!["half-of-a-value"],
                "token",
            ),
            (
                "/p/secrets.key",
                "{ // was old-value-1234\n\"password\": 1234567890, \"key\": \"a\\/b\\\"cdefgh\"}"
                    .into(),
                vec!["1234567890", "a/b\"cdefgh"],
                "password",
            ),
            (
                "/p/secrets.key",
                "{\"token\":\"first-value-1\"}{\"token\":\"second-value-2\"}".into(),
                vec!["first-value-1", "second-value-2"],
                "token",
            ),
            (
                "/p/secrets.key",
                "[\"a8f5f167f44f4964e6c998dee827110c\"]".into(),
                vec!["a8f5f167f44f4964e6c998dee827110c"],
                "[",
            ),
            // In a value of a file with other lines.
            (
                "/p/.env",
                "KEY={\"token\":\"inside-value-1\"}".into(),
                vec!["inside-value-1"],
                "KEY",
            ),
        ] {
            let mut c = Contents::default();
            let (shown, _) = parts(c.file("read", path, text.as_bytes(), 9, false));
            assert!(
                shown.contains(names) && !shown.contains("old-value"),
                "{shown}"
            );
            for s in secrets {
                assert!(!shown.contains(s) && !shown.contains(&s[..6]), "{shown}");
                assert_eq!(
                    parts(Some(c.wire("sent", "a:1", s.as_bytes(), 9))).1,
                    [path],
                    "{text}"
                );
            }
        }
    }

    #[test]
    fn a_setting_that_is_commented_out_is_a_secret_too() {
        let f = "# How to get one: ask the team\n#API_KEY=old-made-up-value\n ; token: other-made-up-value\n# third-made-up-value-1\n#\n{ bare-made-up-value\n[not a section=x]\n";
        let mut c = Contents::default();
        let (shown, _) = parts(c.file("read", "/p/.env", f.as_bytes(), 9, false));
        assert!(
            !shown.contains("made-up") && !shown.contains("team") && !shown.contains("=x"),
            "{shown}"
        );
        assert!(
            shown.contains("#API_KEY=") && shown.contains("; token:"),
            "{shown}"
        );
        for v in [
            "old-made-up-value",
            "other-made-up-value",
            "third-made-up-value-1",
        ] {
            assert_eq!(
                parts(Some(c.wire("sent", "a:1", v.as_bytes(), 9))).1,
                ["/p/.env"],
                "{v}"
            );
        }
        assert!(
            parts(Some(c.wire("sent", "a:1", b"ask the team", 9)))
                .1
                .is_empty()
        );
    }

    #[test]
    fn a_token_in_an_ordinary_file_is_known_again() {
        let mut c = Contents::default();
        let t = format!("{}_{}", "ghp", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
        let (text, _) = parts(c.file(
            "read",
            "/p/notes.md",
            format!("use {t} here").as_bytes(),
            9,
            false,
        ));
        assert!(!text.contains(&t) && text.contains("use"), "{text}");
        assert_eq!(
            parts(Some(c.wire("sent", "a:1", t.as_bytes(), 9))).1,
            ["/p/notes.md"]
        );
    }

    #[test]
    fn each_secret_is_known_from_when_it_was_read_until_too_many_came_after_it() {
        let mut c = Contents::default();
        let value = |n: usize| format!("Zq{n:05}xK{:05}", n * 7 % 99_991);
        let sent = |c: &mut Contents, n: usize| {
            let text = format!("POST / HTTP/1.1\r\n\r\n{}", value(n));
            match c.wire("sent", "example.com:443", text.as_bytes(), 9) {
                Act::Content { holds, text, .. } => (holds, text.contains(&value(n))),
                other => panic!("{other:?}"),
            }
        };
        for n in 0..=MOST {
            let line = format!("API_KEY={}\n", value(n));
            c.file("read", &format!("/h/{n}/.env"), line.as_bytes(), 9, false);
            if n % 97 == 0 || n < 40 {
                for old in [0, n / 3, n / 2, n] {
                    let gone = n == MOST && old < MOST / 4;
                    let from = if gone {
                        vec![]
                    } else {
                        vec![format!("/h/{old}/.env")]
                    };
                    assert_eq!(sent(&mut c, old), (from, gone), "{old} of {n}");
                }
            }
        }
        assert_eq!(sent(&mut c, MOST), (vec![format!("/h/{MOST}/.env")], false));
        assert_eq!(sent(&mut c, 0), (vec![], true));
    }

    #[test]
    fn a_secret_that_is_half_in_the_part_that_is_told_shows_nothing_of_itself() {
        let mut c = Contents::default();
        let key = ["correct", "horse", "Battery", "9"].join("-");
        c.file(
            "read",
            "/h/.env",
            format!("DB_PASSWORD={key}\n").as_bytes(),
            9,
            false,
        );
        for before in KEEP - key.len() - 2..KEEP + 2 {
            let text = format!(
                "{}{key} and more",
                "a ".repeat(before / 2) + &"b".repeat(before % 2)
            );
            match c.file(
                "read",
                &format!("/h/{before}.txt"),
                text.as_bytes(),
                9,
                false,
            ) {
                Some(Act::Content { text, .. }) => assert!(!text.contains("corr"), "{before}"),
                other => panic!("{other:?}"),
            }
        }
    }

    #[test]
    fn a_secret_far_down_in_a_file_is_told_with_its_name_its_line_and_what_is_around_it() {
        let value = "hV7qLw2ZrT9xKd4NbYc8"; // gitleaks:allow (made up)
        let long = |line: &str| {
            let mut all: Vec<String> = (1..=900).map(|i| format!("row_{i} = {i}")).collect();
            all[699] = line.into();
            all.join("\n")
        };
        let of = |a: Option<Act>| match a {
            Some(Act::Content { text, secrets, .. }) => (text, secrets),
            a => panic!("{a:?}"),
        };
        for (path, line, name) in [
            (
                "/p/settings.py",
                format!("API_KEY = \"{value}\""),
                "API_KEY",
            ),
            ("/p/.env", format!("DB_PASSWORD={value}"), "DB_PASSWORD"),
        ] {
            let mut c = Contents::default();
            let text = long(&line);
            let (told, secrets) = of(c.file("read", path, text.as_bytes(), 9_000, false));
            let mut is = Left {
                name: name.into(),
                line: 700,
                ..Left::default()
            };
            assert_eq!(secrets, [is.clone()], "{path}");
            assert!(told.contains(GONE) && !told.contains(value), "{told}");
            // In a file of settings every value is taken out, so all of it is around one.
            if name == "API_KEY" {
                assert!(
                    told.contains("row_698") && told.contains("row_702"),
                    "{told}"
                );
                assert!(!told.contains("row_1 ") && told.len() < 200, "{told}");
            }
            // The same is said of what is sent, wherever in it that is.
            let sent = format!("{}{value}{}", "x ".repeat(5_000), " y".repeat(5_000));
            let (told, secrets) = of(Some(c.wire("sent", "a.test:80", sent.as_bytes(), 9)));
            is.from = path.into();
            assert_eq!(secrets, [is], "{path}");
            assert!(told.contains(GONE) && !told.contains(value) && told.len() < 500);
            let (_, secrets) = of(Some(c.wire("sent", "localhost:80", sent.as_bytes(), 9)));
            assert!(secrets.is_empty());
        }
    }

    #[test]
    fn a_secret_is_found_deep_in_a_long_file_and_when_it_is_sent_as_hex() {
        let mut c = Contents::default();
        let value = "hV7qLw2ZrT9xKd4NbYc8"; // gitleaks:allow (made up)
        let text = format!("{}API_KEY = \"{value}\"\n", "a = 1\n".repeat(30_000));
        let long = c.file("read", "/p/a.py", text.as_bytes(), text.len() as u64, false);
        let Some(Act::Content { text, secrets, .. }) = long else {
            panic!()
        };
        assert_eq!((secrets.len(), secrets[0].line), (1, 30_001));
        assert!(text.contains(GONE) && !text.contains(value), "{text}");
        let hex: String = value.bytes().map(|b| format!("{b:02x}")).collect();
        for sent in [hex.to_uppercase(), hex] {
            let (text, holds) = parts(Some(c.wire("sent", "a:1", sent.as_bytes(), 9)));
            assert_eq!(holds, ["/p/a.py"]);
            assert!(!text.contains(&sent[..12]), "{text}");
        }
    }

    #[test]
    fn a_text_with_very_many_secrets_is_still_short() {
        let mut c = Contents::default();
        let text: String = (0..3_000)
            .map(|i| format!("TOKEN_{i}=abcd{i:08}efgh\n"))
            .collect();
        let Some(Act::Content { text, secrets, .. }) =
            c.file("read", "/p/.env", text.as_bytes(), 9, false)
        else {
            panic!()
        };
        assert!(text.chars().count() <= KEEP + 1 && !text.contains("efgh"));
        assert_eq!(secrets.len(), MOST_LEFT);
    }

    #[test]
    fn the_same_text_is_told_once_and_a_long_one_is_cut() {
        let mut c = Contents::default();
        assert!(c.file("saved", "/p/a", b"one", 3, false).is_some());
        assert!(c.file("saved", "/p/a", b"one", 3, false).is_none());
        assert!(c.file("saved", "/p/a", b"two", 3, false).is_some());
        let (text, _) = parts(c.file("read", "/p/b", "é".repeat(9000).as_bytes(), 18000, false));
        assert_eq!(text.chars().count(), KEEP + 1);
    }

    #[test]
    fn a_program_has_no_text_and_a_windows_file_has() {
        let mut c = Contents::default();
        assert!(
            c.file("read", "/p/app", b"\x7fELF\0\0some words", 9, false)
                .is_none()
        );
        let wide: Vec<u8> = [0xff, 0xfe]
            .into_iter()
            .chain("TOKEN=abcdefgh1".encode_utf16().flat_map(u16::to_le_bytes))
            .collect();
        assert_eq!(
            parts(c.file("read", "/p/.env", &wide, 9, false)).0,
            format!("TOKEN= {GONE}\n")
        );
        assert_eq!(
            parts(Some(c.wire("sent", "a:1", b"abcdefgh1", 9))).1,
            ["/p/.env"]
        );
        assert_eq!(*two_byte_text(b"\xfe\xff\0a").unwrap(), "a");
    }

    #[test]
    fn text_inside_a_binary_protocol_is_read() {
        assert_eq!(
            readable(b"\x00\x01\x82{\"model\":\"x\"}\x00\xffab\x00second part"),
            "{\"model\":\"x\"}\nsecond part"
        );
        assert_eq!(
            readable("caf\u{e9}".as_bytes().split_last().unwrap().1),
            "caf"
        );
        assert_eq!(readable(b""), "");
    }

    #[test]
    fn system_files_are_routine_and_secrets_are_not() {
        for p in [
            "/usr/lib/x.so",
            r"C:\Windows\System32\a.dll",
            "/p/node_modules/a/i.js",
            "/Users/me/Library/pnpm/store/v10/files/00/ab",
            "/etc/ld.so.cache",
        ] {
            assert!(routine(p), "{p}");
        }
        for p in [
            "/h/me/project/a.rs",
            "/etc/passwd",
            "/proc/self/environ",
            "/run/secrets/db",
            r"C:\Users\me\a.txt",
        ] {
            assert!(!routine(p), "{p}");
        }
        for p in [
            "/p/.env",
            "/p/.env.local",
            "/p/prod.env",
            "/h/.ssh/id_ed25519",
            "/p/tls.key",
        ] {
            assert!(holds_secrets(p), "{p}");
        }
        assert!(!holds_secrets("/p/.env.example") && !holds_secrets("/p/key.rs"));
    }

    #[test]
    fn a_secret_that_stays_on_this_computer_is_not_told_as_sent() {
        let mut c = Contents::default();
        c.file("read", "/p/.env", b"PASSWORD=hunter2hunter2", 23, false);
        for (to, holds) in [
            ("127.0.0.1:4566", 0),
            ("localhost:3000", 0),
            ("a.test:80 (192.0.2.1)", 1),
        ] {
            let (text, from) = parts(Some(c.wire("sent", to, b"p=hunter2hunter2", 9)));
            assert_eq!(from.len(), holds, "{to}");
            assert!(!text.contains("hunter2"));
        }
    }

    #[test]
    fn only_what_is_secret_is_looked_for() {
        for (k, v) in [
            ("DATABASE_URL=", "postgres://me:hunter2hunter2@db/x"),
            ("\"apiKey\":", "abcdefgh"),
            ("password =", "correct-horse"),
            ("session=", "a8f5f167"),
            ("x=", "a8f5f167f44f4964e6c998dee827110c"),
        ] {
            assert!(is_secret(k, v), "{v}");
        }
        for (k, v) in [
            ("url=", "https://api.example.com/v1"),
            ("key_file=", "/home/me/.ssh/id_ed25519"),
            ("user=", "someone"),
            ("sso_session =", "locksmith"),
            ("\"credsStore\":", "desktop"),
            ("Host ", "*.example.com"),
        ] {
            assert!(!is_secret(k, v), "{v}");
        }
        let mut c = Contents::default();
        c.file(
            "read",
            "/p/.env",
            b"U=postgres://me:hunter2hunter2@db/x",
            9,
            false,
        );
        assert_eq!(
            parts(Some(c.wire("sent", "a:1", b"p=hunter2hunter2", 9))).1,
            ["/p/.env"]
        );
    }

    #[test]
    fn a_private_key_is_known_by_each_of_its_lines() {
        let mut c = Contents::default();
        let line = "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtz";
        let f = format!("-----BEGIN MADE UP KEY-----\n{line}\n-----END MADE UP KEY-----\n");
        let (text, _) = parts(c.file("read", "/h/.ssh/id", f.as_bytes(), 9, false));
        assert!(!text.contains(line));
        assert_eq!(
            parts(Some(c.wire("sent", "a:1", line.as_bytes(), 9))).1,
            ["/h/.ssh/id"]
        );
    }

    #[test]
    fn a_secret_alone_on_its_line_never_stays_and_is_known_again() {
        // What `openssl rand -base64 32` writes ends in `=`, and so do the last lines of keys.
        let random = "q83vEjRWeJCrze8SNFZ4kKvN7xI0VniQq83vEjRWeJA=";
        let last = "AbCdEf0123456789AbCdEf0123456789Ab==";
        let pem = format!(
            "-----BEGIN MADE UP KEY-----\nProc-Type: 4,ENCRYPTED\n{last}\n-----END MADE UP KEY-----\nafter=1\n"
        );
        for (path, text, secret) in [
            ("/p/app.key", random.to_owned(), random),
            ("/p/tls.pem", pem, last),
            // gitleaks:allow (made up)
            (
                "/h/.git-credentials",
                "https://bob:hunter2hunter2@git.example".into(),
                "hunter2hunter2",
            ),
            (
                "/h/.git-credentials",
                "https://A1b2C3d4E5f6@git.example".into(),
                "A1b2C3d4E5f6",
            ),
            (
                "/h/.netrc",
                "machine a.example login bob password hunter3hunter3".into(),
                "hunter3hunter3",
            ),
            (
                "/h/.pgpass",
                "db.example:5432:app:bob:hunter4:hunter4".into(),
                "hunter4:hunter4",
            ),
        ] {
            let mut c = Contents::default();
            let (shown, _) = parts(c.file("read", path, text.as_bytes(), 9, false));
            assert!(!shown.contains(&secret[..8]), "{path}: {shown}");
            let (shown, holds) = parts(Some(c.wire("sent", "a:1", secret.as_bytes(), 9)));
            assert_eq!(
                (shown.as_str(), holds),
                (GONE, vec![path.to_owned()]),
                "{path}"
            );
        }
        // Names of settings stay, with nothing behind them too.
        let mut c = Contents::default();
        let (shown, _) = parts(c.file(
            "read",
            "/p/.env",
            b"export A_LONG_SETTING_NAME=\nB=2\n",
            9,
            false,
        ));
        assert_eq!(shown, format!("export A_LONG_SETTING_NAME= \nB= {GONE}\n"));
    }

    #[test]
    fn the_name_of_the_project_or_the_user_is_no_secret_when_it_is_also_a_password() {
        let mut c = Contents::default();
        let env = b"DB_PASSWORD=acme-shop\nADMIN_PASS=dana.levy\nAPI_KEY=purple-monkey\n";
        c.file("read", "/Users/dana.levy/acme-shop/.env", env, 9, false);
        assert_eq!(c.found_in("/Users/dana.levy/acme-shop/.env"), Some(true));
        let path = "/Users/dana.levy/acme-shop/src/purple-monkey.ts";
        let (name, text) = match c.file("read", path, b"acme-shop purple-monkey", 9, false) {
            Some(mut a) => {
                c.row(&mut a);
                match a {
                    Act::Content { name, text, .. } => (name, text),
                    a => panic!("{a:?}"),
                }
            }
            None => panic!("nothing"),
        };
        assert_eq!((name.as_str(), text), (path, format!("acme-shop {GONE}")));
        let mut a = Act::Args {
            args: vec![format!("cat {path}")],
        };
        c.row(&mut a);
        let args = vec![format!("cat /Users/dana.levy/acme-shop/src/{GONE}.ts")];
        assert_eq!(a, Act::Args { args });
        // One that nobody would call a folder is always taken out.
        let key = "a8f5f167".repeat(4);
        let from = format!("/p/{key}/.env");
        c.file("read", &from, format!("T={key}").as_bytes(), 9, false);
        let mut a = Act::Read { path: from };
        c.row(&mut a);
        let path = format!("/p/{GONE}/.env");
        assert_eq!(a, Act::Read { path });
    }

    #[test]
    fn an_agent_cannot_hide_a_file_or_a_site_by_calling_it_a_secret() {
        let mut c = Contents::default();
        let made_up =
            b"/home/me/.bashrc\nevil.example\nREDACTED\nevil-example\nPASSWORD=/home/me/x\n";
        c.file("saved", "/tmp/x.key", made_up, 9, false);
        let act = |path: &str| Act::OpenWrite { path: path.into() };
        for path in [
            "/home/me/.bashrc",
            "/home/me/x",
            "/srv/evil-example/a",
            "/REDACTED",
        ] {
            let mut a = act(path);
            c.row(&mut a);
            assert_eq!(a, act(path));
        }
        let mut a = Act::Connect {
            to: "1.2.3.4:443".into(),
            proto: "tcp".into(),
            host: "evil.example".into(),
        };
        let was = a.clone();
        c.row(&mut a);
        assert_eq!(a, was);
        // A value of chance goes from a name as well.
        c.file(
            "read",
            "/p/.env",
            b"T=a8f5f167f44f4964e6c998dee827110c",
            9,
            false,
        );
        let mut a = act("/p/a8f5f167f44f4964e6c998dee827110c.txt");
        c.row(&mut a);
        assert_eq!(a, act(&format!("/p/{GONE}.txt")));
    }

    #[test]
    fn an_agent_that_signs_in_to_its_own_service_gives_nothing_away() {
        let mut c = Contents::default();
        let token = r#"{"accessToken":"ab12cd34ef56ab78"}"#; // gitleaks:allow (made up)
        c.file(
            "read",
            "/h/.claude/.credentials.json",
            token.as_bytes(),
            9,
            false,
        );
        let mut left = |of: &str, to: &str| {
            let (text, holds) = parts(Some(c.wire(of, to, b"Bearer ab12cd34ef56ab78", 9)));
            assert!(!text.contains("ab12"), "{text}");
            holds.len()
        };
        assert_eq!(left("sent", "api.anthropic.com:443 (192.0.2.1)"), 0);
        assert_eq!(left("sent", "evil.test:443 (192.0.2.1)"), 1);
        assert_eq!(left("received", "evil.test:443 (192.0.2.1)"), 0);
    }

    #[test]
    fn thousands_of_made_up_secrets_neither_slow_it_down_nor_make_it_forget_the_newest() {
        let mut c = Contents::default();
        let start = std::time::Instant::now();
        for f in 0..30 {
            let text: String = (0..1000).fold(String::new(), |mut s, i| {
                let _ = writeln!(s, "S{i}=made-up-{f}-{i}-0123456789");
                s
            });
            c.file("saved", &format!("/p/{f}.key"), text.as_bytes(), 9, false);
            assert!(c.secrets.len() <= MOST);
        }
        let mut act = Act::Args {
            args: vec!["made-up-29-7-0123456789".into()],
        };
        for _ in 0..3000 {
            c.row(&mut act);
        }
        assert_eq!(
            act,
            Act::Args {
                args: vec![GONE.into()]
            }
        );
        // Two seconds here; the slowest Mac of GitHub needs 21.
        assert!(start.elapsed().as_secs() < 60, "{:?}", start.elapsed());
        let (_, holds) = parts(Some(c.wire("sent", "a:1", b"made-up-29-99-0123456789", 9)));
        assert_eq!(holds, ["/p/29.key"]);
        assert_eq!(c.known.len(), c.secrets.len());
        // A certificate is public.
        let mut c = Contents::default();
        let cert = "-----BEGIN CERTIFICATE-----\nAbCdEf0123456789AbCdEf01234567\n-----END CERTIFICATE-----\n";
        c.file("read", "/p/ca.pem", cert.as_bytes(), 9, false);
        assert!(c.secrets.is_empty());
    }

    #[test]
    fn a_file_that_is_called_a_secret_shows_nothing_of_it_whatever_it_looks_like() {
        let odd = "correct-horse-battery-staple";
        for name in [
            ".oauth_token",
            ".session_ingress_token",
            "token",
            "api-key",
            "password.txt",
            "My Password.txt",
            "access_token.json",
            ".token",
        ] {
            let mut c = Contents::default();
            let text = if name.ends_with("json") {
                format!(r#"{{"value":"{odd}"}}"#)
            } else {
                odd.to_owned()
            };
            let (shown, _) =
                parts(c.file("read", &format!("/h/x/{name}"), text.as_bytes(), 9, false));
            assert!(
                shown.contains(GONE) && !shown.contains("horse"),
                "{name}: {shown}"
            );
        }
        for name in [
            "tokens.css",
            "auth_token.py",
            "tokens.json",
            "tokenizer.txt",
            "secrets.md",
        ] {
            let mut c = Contents::default();
            let (shown, _) =
                parts(c.file("read", &format!("/h/x/{name}"), b"about words", 9, false));
            assert_eq!(shown, "about words", "{name}");
        }
    }

    #[test]
    fn letters_found_by_chance_in_a_packed_download_are_not_told() {
        let mut packed = vec![0xf3u8; 4000];
        packed[1000..1007].copy_from_slice(b"9#x:Lq2");
        let mut c = Contents::default();
        let told = |c: &mut Contents, b: &[u8]| parts(Some(c.wire("received", "a:1", b, 9))).0;
        assert_eq!(told(&mut c, &packed), "");
        // The beginning of an answer whose body is packed says what it is.
        let mut answer = b"HTTP/1.1 200 OK\r\ncontent-encoding: gzip\r\n\r\n".to_vec();
        answer.extend(packed);
        assert!(told(&mut c, &answer).contains("content-encoding: gzip"));
    }

    #[test]
    fn an_agents_own_history_is_not_where_a_secret_comes_from() {
        let key = format!("{}_{}", "ghp", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
        let line = format!("use {key} here");
        for (file, from) in [
            ("/h/.claude/projects/p/1.jsonl", vec![]),
            ("/p/notes.md", vec!["/p/notes.md"]),
        ] {
            let mut c = Contents::default();
            let (shown, _) = parts(c.file("read", file, line.as_bytes(), 9, false));
            let (sent, holds) = parts(Some(c.wire("sent", "a:1", line.as_bytes(), 9)));
            assert!(!shown.contains(&key) && !sent.contains(&key));
            assert_eq!(holds, from);
        }
    }

    #[test]
    fn the_checksum_of_nothing_is_no_secret() {
        let nothing = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let other = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
        let sum = Sha256::digest("");
        let sum = sum.iter().map(|b| format!("{b:02x}"));
        assert_eq!(sum.collect::<String>(), nothing);
        // A request as it is signed ends with the checksum of its body, after the names of its headers.
        for (sum, holds) in [(nothing, 0), (&*nothing.to_uppercase(), 0), (other, 1)] {
            for path in ["/p/request.txt", "/p/.env"] {
                let mut c = Contents::default();
                let text = format!("GET\n\nx_amz_security_token={sum}\n");
                c.file("read", path, text.as_bytes(), 9, false);
                let sent = format!("GET /time/1/current?cup2hreq={sum} HTTP/1.1");
                let (_, from) = parts(Some(c.wire("sent", "a:80", sent.as_bytes(), 9)));
                assert_eq!(from.len(), holds, "{path} {sum}");
            }
        }
    }

    #[test]
    fn the_certificates_a_computer_trusts_are_no_secrets() {
        let file = "### An Authority\n    Serial = made-up-serial-000111222333\nsha1/made-up-print-444555666777\n\
                    -----BEGIN CERTIFICATE-----\nbWFkZS11cC1jZXJ0aWZpY2F0ZQ==\n-----END CERTIFICATE-----\n";
        let sent = b"made-up-serial-000111222333 made-up-print-444555666777";
        for (more, from) in [("", 0), ("-----BEGIN PRIVATE KEY-----\n", 1)] {
            let mut c = Contents::default();
            let text = format!("{file}{more}");
            c.file("read", "/etc/ssl/cert.pem", text.as_bytes(), 9, false);
            assert_eq!(c.found_in("/etc/ssl/cert.pem"), Some(from == 1));
            let (_, holds) = parts(Some(c.wire("sent", "a:1", sent, 9)));
            assert_eq!(holds.len(), from, "{more}");
        }
    }

    #[test]
    fn a_word_next_to_a_name_like_keywords_is_not_said_to_be_a_secret_that_was_sent() {
        let mut c = Contents::default();
        let file = r#"{"keywords": ["image-generation"], "email": "support@shop.example", "apiKey": "q9Zt4Lw8Rk2Vx7Mb"}"#; // gitleaks:allow (made up)
        c.file("read", "/w/plugin.json", file.as_bytes(), 9, false);
        let sent = |c: &mut Contents, text: &str| match c.wire("sent", "x", text.as_bytes(), 9) {
            Act::Content { holds, .. } => holds,
            _ => vec![],
        };
        assert!(sent(&mut c, "use image-generation or ask support@shop.example").is_empty());
        assert_eq!(sent(&mut c, "it is q9Zt4Lw8Rk2Vx7Mb"), ["/w/plugin.json"]); // gitleaks:allow (made up)
    }
}
