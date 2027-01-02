//! What is known of a recording's secrets and files.

use super::*;

impl Known {
    /// The conversation of one of its parts; empty when the agent did not say.
    pub fn conversation(&self, part: usize) -> &str {
        self.parts.get(part).map_or("", |p| &p.conversation)
    }

    /// Goes on with these lines, the same way as the server's `follow`.
    pub(super) fn follow(&mut self, mut lines: impl BufRead) -> std::io::Result<()> {
        let mut line = vec![];
        loop {
            line.clear();
            let size = lines.read_until(b'\n', &mut line)?;
            if line.last() != Some(&b'\n') {
                return Ok(());
            }
            self.read += size as u64;
            self.lines += 1;
            let line = String::from_utf8_lossy(&line);
            let told = telling(&line);
            // The first line of another conversation is of that one.
            if told
                && let Ok(row) = serde_json::from_str::<Value>(&line)
                && row["do"] == "session"
            {
                self.goes_on(row["session"].as_str().unwrap_or_default());
            }
            let part = self.part();
            if let Some(t) = time_of(&line) {
                // A recording that goes on in a new file begins with what the recorder had not written yet.
                if part.began == 0 || t < part.began {
                    part.began = t;
                }
                part.last = part.last.max(t);
            }
            if told {
                self.row_of(&line);
            }
            if reads(&line)
                && let Ok(row) = serde_json::from_str::<Value>(&line)
                && let Some(path) = was_read(&row)
            {
                self.part().read.insert(number(&path));
            }
        }
    }

    /// The conversation that the lines are of now.
    fn part(&mut self) -> &mut Part {
        if self.parts.is_empty() {
            self.parts.push(Part::default());
        }
        &mut self.parts[self.now]
    }

    fn goes_on(&mut self, conversation: &str) {
        if conversation.is_empty() {
            return;
        }
        let first = self.part();
        if first.conversation.is_empty() {
            // What the recording has so far is of this one.
            conversation.clone_into(&mut first.conversation);
        } else if let Some(at) = self
            .parts
            .iter()
            .position(|p| p.conversation == conversation)
        {
            self.now = at;
        } else if self.parts.len() < MOST_CONVERSATIONS {
            self.now = self.parts.len();
            self.parts.push(Part {
                conversation: conversation.to_owned(),
                ..Part::default()
            });
        }
    }

    /// The name of the program, when it is one that the agent did not start.
    fn other(&mut self, row: &Value) -> Option<String> {
        if row["linked"] != true {
            return None;
        }
        let pid = row["pid"].as_u64().unwrap_or_default();
        match row["do"].as_str() {
            Some("picked_up") => {
                let name = called(row["path"].as_str().unwrap_or_default());
                self.others.insert(pid, name);
            }
            Some("start") => {
                if let (Some(name), Some(child)) =
                    (self.others.get(&pid).cloned(), row["child"].as_u64())
                {
                    self.others.insert(child, name);
                }
            }
            _ => {}
        }
        let unknown = || row["program"].as_str().unwrap_or("a program").to_owned();
        Some(self.others.get(&pid).cloned().unwrap_or_else(unknown))
    }

    fn row_of(&mut self, line: &str) {
        let part = self.part();
        for (name, times) in found(line) {
            if name.0 == FILE {
                part.changed.insert(number(&name.1));
            }
            if part.finds.len() < MOST_NAMES || part.finds.contains_key(&name) {
                *part.finds.entry(name).or_default() += times;
            }
        }
        // The rows of these kinds are short.
        let Ok(row) = serde_json::from_str::<Value>(line) else {
            return;
        };
        let text = |key: &str| row[key].as_str().unwrap_or_default().to_owned();
        let other = self.other(&row);
        // What the agent did not start is not of the agent.
        self.temporary.follow(&row, self.now, other.is_none());
        let part = self.part();
        part.turn.follow(&row);
        match row["do"].as_str() {
            Some("recording") => {
                (self.agent, self.folder, self.account) =
                    (text("agent"), text("folder"), text("user"));
            }
            Some("secret_read") => {
                let refused = row["refused"].as_bool().unwrap_or(false);
                let agents = other.is_none();
                let (reads, tries, blocks) = match other {
                    None => (&mut part.reads, &mut part.tries, &mut part.blocks),
                    Some(by) => {
                        let at = part.others.iter().position(|o| o.by == by);
                        let at = at.unwrap_or_else(|| {
                            part.others.push(Others {
                                by,
                                ..Others::default()
                            });
                            part.others.len() - 1
                        });
                        let o = &mut part.others[at];
                        (&mut o.reads, &mut o.tries, &mut o.blocks)
                    }
                };
                let all = match (refused, text("by").is_empty()) {
                    (false, _) => reads,
                    (true, true) => tries,
                    (true, false) => blocks,
                };
                let path = text("path");
                let outcome = match (refused, text("by").is_empty()) {
                    (false, _) => Some("read"),
                    (true, true) => None,
                    (true, false) => Some("blocked"),
                };
                add(all, &path);
                if agents && !refused && row["temporary"] == true {
                    add(&mut part.temporary, &path);
                }
                // Home tells what the agents did.
                if let Some(outcome) = outcome.filter(|_| agents) {
                    part.deed(&row, outcome, path, vec![]);
                }
            }
            // Only what was sent with a secret in it gets here (`telling`).
            Some("content") => {
                let from = row["holds"].as_array().into_iter().flatten();
                let from: Vec<String> =
                    from.filter_map(|f| f.as_str().map(str::to_owned)).collect();
                for ((kind, site), _) in found(line) {
                    if kind == SENT {
                        for f in &from {
                            part.sent(f, &site);
                        }
                        part.deed(&row, "sent", site, from.clone());
                    }
                }
            }
            Some("delete") => {
                part.deleted.insert(number(&text("path")));
            }
            Some("title") if !text("title").is_empty() => {
                let t = row["t"].as_u64().unwrap_or_default();
                self.titles.insert(text("session"), (t, text("title")));
            }
            Some("call") => {
                part.calls += 1;
                part.called.follow(&row);
            }
            Some("prompt") => part.calls += 1,
            Some("gap") => part.lost += row["lost"].as_u64().unwrap_or_default(),
            Some("summary") => self.ended = true,
            _ => {}
        }
    }
}

impl Part {
    fn sent(&mut self, from: &str, site: &str) {
        if let Some(s) = self.sent.iter_mut().find(|s| s.from == from) {
            if s.to.len() < MOST_SENT && !s.to.iter().any(|to| to == site) {
                s.to.push(site.to_owned());
            }
        } else if self.sent.len() < MOST_SECRETS {
            self.sent.push(Sent {
                from: from.to_owned(),
                to: vec![site.to_owned()],
            });
        }
    }

    fn deed(&mut self, row: &Value, outcome: &'static str, what: String, from: Vec<String>) {
        let t = row["t"].as_u64().unwrap_or_default();
        let at = t / 1_000_000;
        let same = |d: &&mut Deed| {
            d.outcome == outcome && d.what == what && d.at / (QUARTER / 1_000_000) == t / QUARTER
        };
        if let Some(d) = self.deeds.iter_mut().rev().find(same) {
            d.at = d.at.max(at);
            for f in from {
                if !d.from.contains(&f) {
                    d.from.push(f);
                }
            }
            return;
        }
        // The newest say more than the oldest.
        if self.deeds.len() == MOST_DEEDS {
            self.deeds.remove(0);
        }
        self.deeds.push(Deed {
            outcome,
            what,
            from,
            at,
        });
    }

    fn gone(&self) -> impl Iterator<Item = &str> {
        let gone = |path: &&String| self.deleted.contains(&number(path));
        self.temporary.iter().filter(gone).map(String::as_str)
    }

    pub(super) fn of(&self, kind: &'static str) -> impl Iterator<Item = &str> {
        self.finds
            .keys()
            .filter(move |(k, _)| *k == kind)
            .map(|(_, name)| name.as_str())
    }
}

/// How many commands and files and which sites a conversation has over all its recordings.
#[derive(Clone)]
pub(super) struct Changed<'a> {
    commands: Option<usize>,
    files: usize,
    read: usize,
    sites: usize,
    site_names: Vec<&'a str>,
}

impl<'a> Changed<'a> {
    pub(super) fn of(parts: &[&'a Part]) -> Self {
        let files: HashSet<&u64> = parts.iter().flat_map(|p| &p.changed).collect();
        let read: HashSet<&u64> = parts.iter().flat_map(|p| &p.read).collect();
        let mut times: HashMap<&str, i64> = HashMap::new();
        for ((_, name), n) in parts
            .iter()
            .flat_map(|p| &p.finds)
            .filter(|((kind, _), _)| *kind == SITE)
        {
            *times.entry(name).or_default() += n;
        }
        let mut sites: Vec<_> = times.into_iter().collect();
        sites.sort_by(|(a, m), (b, n)| n.cmp(m).then(a.cmp(b)));
        Self {
            commands: Called::count(&parts.iter().map(|p| &p.called).collect::<Vec<_>>()),
            files: files.len(),
            read: read.len(),
            sites: sites.len(),
            site_names: sites
                .into_iter()
                .take(MOST_SITES)
                .map(|(name, _)| name)
                .collect(),
        }
    }
}

/// A row of the list, before it is told.
pub(super) struct Of<'a> {
    pub(super) id: &'a str,
    pub(super) computer: &'a str,
    pub(super) known: &'a Known,
    pub(super) part: &'a Part,
    pub(super) title: Option<&'a str>,
}

impl<'a> Of<'a> {
    pub(super) fn row(&self, changed: Changed<'a>, matches: Vec<Match<'a>>) -> Recording<'a> {
        let (known, part) = (self.known, self.part);
        let id = part.conversation.as_str();
        let said = !id.is_empty();
        // The agent of a recording works on one conversation at a time, and is done with those before.
        let left = !known
            .parts
            .get(known.now)
            .is_some_and(|p| std::ptr::eq(p, part));
        Recording {
            id: self.id,
            name: format!("{}{END}", self.id),
            agent: &known.agent,
            folder: &known.folder,
            computer: "this computer",
            computer_id: self.computer,
            conversation: said.then_some(Conversation {
                body: id,
                count: known.parts.len(),
            }),
            title: self.title,
            account: &known.account,
            secret_reads: &part.reads,
            secret_tries: &part.tries,
            secret_blocks: &part.blocks,
            secret_sent_to: part.of(SENT).take(MOST_SENT).collect(),
            secret_temporary: part.gone().collect(),
            secret_sent: &part.sent,
            secret_others: &part.others,
            calls: part.calls,
            lost: part.lost,
            lines: known.lines,
            ended: known.ended || left,
            open: known.open.map(|open| open && !left),
            working: part.turn.working(),
            changed_at: None,
            cut_at: None,
            began_at: stamp(part.began),
            last_at: stamp(part.last),
            commands: changed.commands,
            files: changed.files,
            files_read: changed.read,
            sites: changed.sites,
            site_names: changed.site_names,
            matches,
        }
    }
}

/// Whether a line says something for the list or a search. Most of a recording is what files and connections held, and
/// reading all of that as JSON would take seconds.
fn telling(line: &str) -> bool {
    let Some((head, rest)) = line.split_once("\"do\":\"") else {
        return false;
    };
    match rest.split('"').next().unwrap_or_default() {
        "content" => rest.contains("\"of\":\"sent\"") && rest.contains("\"holds\":["),
        // Whose process it is matters only for a program that the agent did not start.
        "start" => head.contains("\"linked\":true"),
        "read" | "saved" | "lookup" => false,
        _ => true,
    }
}

/// Whether a line says that a file was read, by the agent or what it started. An app that it only installed reads for
/// itself: ours looks through the whole computer.
pub(super) fn reads(line: &str) -> bool {
    line.split_once("\"do\":\"").is_some_and(|(head, rest)| {
        (rest.starts_with("read\"") || rest.starts_with("secret_read\""))
            && !head.contains("\"linked\":true")
    })
}

fn add(all: &mut Vec<String>, name: &str) {
    if all.len() < MOST_SECRETS && !all.iter().any(|n| n == name) {
        all.push(name.to_owned());
    }
}

pub(super) fn number(name: &(impl Hash + ?Sized)) -> u64 {
    let mut h = DefaultHasher::new();
    name.hash(&mut h);
    h.finish()
}

/// What a user calls a program: an app by its name, anything else by its file. The window does the same (`calledBy`).
pub(super) fn called(path: &str) -> String {
    let app = path.split('/').find_map(|p| p.strip_suffix(".app"));
    let file = || path.rsplit('/').next().unwrap_or(path);
    app.unwrap_or_else(file).to_owned()
}

fn time_of(line: &str) -> Option<u64> {
    let digits = line.strip_prefix("{\"t\":")?;
    let end = digits.find(|c: char| !c.is_ascii_digit())?;
    digits[..end].parse().ok()
}

/// Nanoseconds since 1970 as `2026-12-27T07:18:25.000Z`, the form the window writes too, so two compare as text.
pub(super) fn stamp(nanos: u64) -> String {
    let ms = nanos / 1_000_000;
    let (days, of_day) = (ms / 86_400_000, ms % 86_400_000);
    // The calendar in years that begin in March: 400 of them have 146,097 days.
    let z = days + 719_468;
    let (era, doe) = (z / 146_097, z % 146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    let (s, ms) = (of_day / 1000, of_day % 1000);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{ms:03}Z",
        s / 3600,
        s / 60 % 60,
        s % 60
    )
}
