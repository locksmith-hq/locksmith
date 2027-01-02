//! Reading a file or a piece of text for the secrets in it.

use super::*;

impl Contents {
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
