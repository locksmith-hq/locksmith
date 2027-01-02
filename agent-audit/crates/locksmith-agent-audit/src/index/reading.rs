//! One reading of the recordings into the index.

use super::*;

/// One recording while its lines are put in.
pub(super) struct Reading<'a> {
    pub(super) db: &'a Connection,
    pub(super) id: i64,
    pub(super) part: i64,
    /// The `talk` of `part`, and every one that something was added to.
    pub(super) talk: i64,
    pub(super) touched: BTreeSet<i64>,
    pub(super) read: u64,
    /// Where the line begins that is put in now.
    pub(super) begins: u64,
    pub(super) lines: u64,
    /// The first and the last time of `part` in the lines since it was written down.
    pub(super) times: Option<(u64, u64)>,
}

impl Reading<'_> {
    fn run(&self, sql: &str, with: impl rusqlite::Params) -> rusqlite::Result<usize> {
        self.db.prepare_cached(sql)?.execute(with)
    }

    pub(super) fn line(&mut self, line: &str) -> rusqlite::Result<()> {
        if self.part == 0 {
            self.part = self.new_part("")?;
            self.at_talk()?;
        }
        let told = telling(line);
        let step = is_step(line);
        // Most lines say only when it was.
        let row = (told || step || reads(line)).then(|| serde_json::from_str::<Value>(line).ok());
        let row = row.flatten();
        // The first line of another conversation is of that one.
        if let Some(row) = row.as_ref().filter(|r| r["do"] == "session") {
            self.goes_on(row["session"].as_str().unwrap_or_default())?;
        }
        if let Some(t) = time_of(line) {
            let (first, last) = self.times.unwrap_or((t, t));
            // A recording that goes on in a new file begins with what the recorder had not written yet.
            self.times = Some((first.min(t), last.max(t)));
        }
        let Some(row) = row else { return Ok(()) };
        if step {
            // Before the file goes or gets its other name below.
            self.story(&row)?;
        }
        if told {
            self.row(&row)?;
        }
        if reads(line)
            && let Some(path) = was_read(&row)
        {
            self.seen("read", &path)?;
        }
        Ok(())
    }

    fn new_part(&self, conversation: &str) -> rusqlite::Result<i64> {
        let new = "INSERT INTO part (recording, conversation) VALUES (?, ?)";
        let part = self
            .db
            .prepare_cached(new)?
            .insert(params![self.id, conversation])?;
        self.belongs(part)?;
        Ok(part)
    }

    /// Puts a part among the others of its conversation and account, once these are known.
    fn belongs(&self, part: i64) -> rusqlite::Result<()> {
        let (user, conversation, had): (String, String, i64) = self
            .db
            .prepare_cached(
                "SELECT r.user, p.conversation, p.talk FROM part p JOIN recording r ON r.id = p.recording WHERE p.id = ?",
            )?
            .query_row([part], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        let of = "SELECT id FROM talk WHERE user = ? AND conversation = ? AND conversation <> ''";
        let there: Option<i64> = self
            .db
            .prepare_cached(of)?
            .query_row(params![user, conversation], |r| r.get(0))
            .optional()?;
        if there == Some(had) {
            return Ok(());
        }
        let alone = "SELECT count(*) = 1 FROM part WHERE talk = ?";
        let alone = |talk: i64| -> rusqlite::Result<bool> {
            self.db
                .prepare_cached(alone)?
                .query_row([talk], |r| r.get(0))
        };
        if there.is_none() && had != 0 && alone(had)? {
            self.run(
                "UPDATE talk SET user = ?, conversation = ? WHERE id = ?",
                params![user, conversation, had],
            )?;
            return Ok(());
        }
        let talk = match there {
            Some(talk) => talk,
            None => self
                .db
                .prepare_cached("INSERT INTO talk (user, conversation) VALUES (?, ?)")?
                .insert(params![user, conversation])?,
        };
        self.run("UPDATE part SET talk = ? WHERE id = ?", [talk, part])?;
        if had != 0 {
            if !without_parts(self.db, had)? {
                self.run(COUNT, [had])?;
            }
            self.run(COUNT, [talk])?;
        }
        Ok(())
    }

    /// After `part` is another one, or belongs elsewhere.
    pub(super) fn at_talk(&mut self) -> rusqlite::Result<()> {
        let of = "SELECT talk FROM part WHERE id = ?";
        self.talk = self
            .db
            .prepare_cached(of)?
            .query_row([self.part], |r| r.get(0))
            .optional()?
            .unwrap_or_default();
        self.touched.insert(self.talk);
        Ok(())
    }

    pub(super) fn keep_times(&mut self) -> rusqlite::Result<()> {
        let Some((first, last)) = self.times.take() else {
            return Ok(());
        };
        self.run(
            "UPDATE part SET began = iif(began = 0, ?1, min(began, ?1)), last = max(last, ?2) WHERE id = ?3",
            params![first, last, self.part],
        )?;
        Ok(())
    }

    fn goes_on(&mut self, conversation: &str) -> rusqlite::Result<()> {
        if conversation.is_empty() {
            return Ok(());
        }
        self.keep_times()?;
        let named = "UPDATE part SET conversation = ? WHERE recording = ? AND conversation = ''";
        // What the recording has so far is of this one.
        if self.run(named, params![conversation, self.id])? > 0 {
            self.belongs(self.part)?;
            return self.at_talk();
        }
        let had = "SELECT id FROM part WHERE recording = ? AND conversation = ?";
        let had = self
            .db
            .prepare_cached(had)?
            .query_row(params![self.id, conversation], |r| r.get(0))
            .optional()?;
        self.part = match had {
            Some(part) => part,
            None => self.new_part(conversation)?,
        };
        self.at_talk()
    }

    fn seen(&self, kind: &str, name: &str) -> rusqlite::Result<()> {
        let new = "INSERT INTO seen (part, kind, name) VALUES (?, ?, ?) ON CONFLICT DO NOTHING";
        if self.run(new, params![self.part, kind, name])? == 0 {
            self.run(
                "UPDATE seen SET times = times + 1 WHERE part = ? AND kind = ? AND name = ?",
                params![self.part, kind, name],
            )?;
            return Ok(());
        }
        let count = match kind {
            FILE => "UPDATE talk SET files = files + 1 WHERE id = ?",
            "read" => "UPDATE talk SET files_read = files_read + 1 WHERE id = ?",
            SITE => "UPDATE talk SET sites = sites + 1 WHERE id = ?",
            _ => return Ok(()),
        };
        // Another recording of this conversation may have it.
        let had = "SELECT EXISTS (SELECT 1 FROM part p JOIN seen s ON s.part = p.id AND s.kind = ? AND s.name = ?
            WHERE p.talk = ? AND p.id <> ?)";
        let had: bool = self
            .db
            .prepare_cached(had)?
            .query_row(params![kind, name, self.talk, self.part], |r| r.get(0))?;
        if !had {
            self.run(count, [self.talk])?;
        }
        Ok(())
    }

    /// The name of the program, when it is one that the agent did not start.
    fn other(&self, row: &Value) -> rusqlite::Result<Option<String>> {
        if row["linked"] != true {
            return Ok(None);
        }
        let pid = row["pid"].as_u64().unwrap_or_default();
        let is = "INSERT OR REPLACE INTO program (recording, pid, name) VALUES (?, ?, ?)";
        let name = "SELECT name FROM program WHERE recording = ? AND pid = ?";
        let name = |pid: u64| {
            let mut name = self.db.prepare_cached(name)?;
            name.query_row(params![self.id, pid], |r| r.get::<_, String>(0))
                .optional()
        };
        match row["do"].as_str() {
            Some("picked_up") => {
                let name = called(row["path"].as_str().unwrap_or_default());
                self.run(is, params![self.id, pid, name])?;
            }
            Some("start") => {
                if let (Some(name), Some(child)) = (name(pid)?, row["child"].as_u64()) {
                    self.run(is, params![self.id, child, name])?;
                }
            }
            _ => {}
        }
        let unknown = || row["program"].as_str().unwrap_or("a program").to_owned();
        Ok(Some(name(pid)?.unwrap_or_else(unknown)))
    }

    fn row(&mut self, row: &Value) -> rusqlite::Result<()> {
        let text = |key: &str| row[key].as_str().unwrap_or_default();
        let t = row["t"].as_u64().unwrap_or_default();
        let names = names_of(row);
        for (kind, name) in &names {
            self.seen(kind, name)?;
        }
        let other = self.other(row)?;
        // What the agent did not start is not of the agent.
        self.temporary(row, t, other.is_none())?;
        match text("do") {
            "recording" => {
                self.run(
                    "UPDATE recording SET agent = ?, folder = ?, user = ? WHERE id = ?",
                    params![text("agent"), text("folder"), text("user"), self.id],
                )?;
                let parts: Vec<i64> = self
                    .db
                    .prepare_cached("SELECT id FROM part WHERE recording = ?")?
                    .query_map([self.id], |r| r.get(0))?
                    .collect::<rusqlite::Result<_>>()?;
                for part in parts {
                    self.belongs(part)?;
                }
                self.at_talk()?;
            }
            "secret_read" => {
                let kind = match (row["refused"] == true, text("by").is_empty()) {
                    (false, _) => "read",
                    (true, true) => "denied",
                    (true, false) => "blocked",
                };
                let temporary = row["temporary"] == true;
                let by = other.as_deref().unwrap_or_default();
                self.secret(kind, by, text("path"), t, temporary)?;
            }
            // Only what was sent with a secret in it gets here (`telling`).
            "content" => {
                for (_, site) in names.iter().filter(|(kind, _)| *kind == SENT) {
                    self.secret("sent", "", site, t, false)?;
                    let from = row["holds"].as_array().into_iter().flatten();
                    for from in from.filter_map(Value::as_str) {
                        self.run(
                            "INSERT INTO sent (part, source, site, quarter) VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING",
                            params![self.part, from, site, t / QUARTER],
                        )?;
                    }
                }
            }
            "may_send" => {
                let to = [text("host"), text("to")];
                let to = to.iter().find(|x| !x.is_empty()).unwrap_or(&"");
                self.secret("maybe", "", &site(to), t, false)?;
            }
            "many_files" if !text("names").is_empty() => {
                self.run(
                    "INSERT INTO listed (part, names) VALUES (?, ?)",
                    params![self.part, text("names")],
                )?;
            }
            "delete" if is_temporary(text("path")) => self.seen("deleted", text("path"))?,
            "title" if !text("title").is_empty() => {
                self.run(
                    "INSERT OR REPLACE INTO title (recording, session, t, title) VALUES (?, ?, ?, ?)",
                    params![self.id, text("session"), t, text("title")],
                )?;
                let named = "SELECT DISTINCT talk FROM part WHERE conversation = ?";
                let named = self
                    .db
                    .prepare_cached(named)?
                    .query_map([text("session")], |r| r.get(0))?
                    .collect::<rusqlite::Result<Vec<i64>>>()?;
                self.touched.extend(named);
            }
            "call" => self.call(row, t)?,
            "answer" => {
                self.run(
                    "UPDATE call SET waits = 0 WHERE part = ? AND id = ?",
                    params![self.part, text("id")],
                )?;
                self.run(
                    "INSERT INTO call (part, id, source, command, waits) VALUES (?, ?, 'answer', 0, 0) ON CONFLICT DO NOTHING",
                    params![self.part, text("id")],
                )?;
            }
            "prompt" => {
                self.run(
                    "UPDATE part SET asked = asked + 1 WHERE id = ?",
                    [self.part],
                )?;
                // What it still waited for was given up.
                self.forget()?;
                self.turned(t, true)?;
            }
            "reply" => self.turned(t, false)?,
            "turn" => {
                let newer = self.run(
                    "UPDATE part SET told = ?1, turn = ?2 WHERE id = ?3 AND (told IS NULL OR told <= ?1)",
                    params![t, row["open"] == true, self.part],
                )?;
                if newer > 0 {
                    self.forget()?;
                }
            }
            "gap" => {
                let lost = row["lost"].as_u64().unwrap_or_default();
                self.run(
                    "UPDATE part SET lost = lost + ? WHERE id = ?",
                    params![lost, self.part],
                )?;
            }
            "summary" => {
                self.run("UPDATE recording SET ended = 1 WHERE id = ?", [self.id])?;
                self.run("DELETE FROM process WHERE recording = ?", [self.id])?;
                self.run(
                    "DELETE FROM step WHERE recording = ? AND path IS NOT NULL AND file IS NULL",
                    [self.id],
                )?;
            }
            _ => {}
        }
        Ok(())
    }

    /// An agent of `BUSY` does not say when it begins and is done, but its first and last words of a turn do.
    fn turned(&self, t: u64, open: bool) -> rusqlite::Result<()> {
        self.run(
            "UPDATE part SET told = ?1, turn = ?2 WHERE id = ?3 AND (told IS NULL OR told <= ?1)
                AND EXISTS (SELECT 1 FROM recording WHERE id = ?4 AND agent = ?5)",
            params![t, open, self.part, self.id, BUSY],
        )?;
        Ok(())
    }

    fn forget(&self) -> rusqlite::Result<usize> {
        self.run(
            "UPDATE call SET waits = 0 WHERE part = ? AND waits",
            [self.part],
        )
    }

    /// The agent's hook and its session file both tell of a call, one of them late.
    fn call(&self, row: &Value, t: u64) -> rusqlite::Result<()> {
        let text = |key: &str| row[key].as_str().unwrap_or_default();
        self.run(
            "UPDATE part SET asked = asked + 1 WHERE id = ?",
            [self.part],
        )?;
        // A helper or a command that is done can wake the agent after its answer, without a new prompt.
        self.turned(t, true)?;
        // Without an id, its moment tells it from the others, and nobody can say when it is answered.
        let (id, waits) = match text("id") {
            "" => (t.to_string(), false),
            id => (id.to_owned(), true),
        };
        let source = match text("source") {
            "" => "hook",
            source => source,
        };
        let command = runs_commands(text("tool"));
        let new = self.run(
            "INSERT INTO call (part, id, source, command, waits) SELECT ?1, ?2, ?3, ?4,
                ?5 AND NOT EXISTS (SELECT 1 FROM call WHERE part = ?1 AND id = ?2 AND source = 'answer')
                AND NOT EXISTS (SELECT 1 FROM part WHERE id = ?1 AND NOT turn AND told >= ?6)
             ON CONFLICT DO NOTHING",
            params![self.part, id, source, command, waits, t],
        )?;
        if new == 0 || source == "answer" {
            return Ok(());
        }
        self.run(
            "UPDATE talk SET calls = calls + 1 WHERE id = ?",
            [self.talk],
        )?;
        if !command {
            return Ok(());
        }
        let (count, like) = match source {
            "log" => (
                "UPDATE talk SET by_log = by_log + 1 WHERE id = ?",
                "c.source = 'log'",
            ),
            "model" => (
                "UPDATE talk SET by_model = by_model + 1 WHERE id = ?",
                "c.source = 'model'",
            ),
            _ => (
                "UPDATE talk SET by_hook = by_hook + 1 WHERE id = ?",
                "c.source NOT IN ('log', 'model')",
            ),
        };
        let had = format!(
            "SELECT EXISTS (SELECT 1 FROM part p JOIN call c ON c.part = p.id AND c.id = ?1
             WHERE p.talk = ?2 AND c.command AND {like} AND (p.id <> ?3 OR c.source <> ?4))"
        );
        let had: bool = self
            .db
            .prepare_cached(&had)?
            .query_row(params![id, self.talk, self.part, source], |r| r.get(0))?;
        if !had {
            self.run(count, [self.talk])?;
        }
        Ok(())
    }

    fn secret(
        &self,
        kind: &str,
        by: &str,
        what: &str,
        t: u64,
        temporary: bool,
    ) -> rusqlite::Result<()> {
        self.run(
            "INSERT INTO secret (part, kind, by, what, quarter, at, place, temporary) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT DO UPDATE SET at = max(at, excluded.at), place = excluded.place,
                temporary = max(temporary, excluded.temporary)",
            params![self.part, kind, by, what, t / QUARTER, t, self.read, temporary],
        )?;
        Ok(())
    }

    /// Follows the secrets that the agent left in temporary files. `agents`: the agent did this, or what it started.
    fn temporary(&self, row: &Value, t: u64, agents: bool) -> rusqlite::Result<()> {
        let text = |key: &str| row[key].as_str().unwrap_or_default();
        let path = text("path");
        let make = "INSERT OR IGNORE INTO made (recording, path) VALUES (?, ?)";
        let made = "DELETE FROM made WHERE recording = ? AND path = ?";
        let gone = "UPDATE file SET over = ?1, moved_to = ?2 WHERE recording = ?3 AND path = ?4 AND over IS NULL";
        match text("do") {
            "create" | "open_write" if agents && is_temporary(path) => {
                self.run(make, params![self.id, path])?;
            }
            "left_secrets" if agents => {
                let file = self.file(path, text("program"))?;
                // Now it is known which.
                self.run(
                    "DELETE FROM file_secret WHERE file = ? AND name = '' AND kind = '' AND source = ''",
                    [file],
                )?;
                for s in row["secrets"].as_array().into_iter().flatten() {
                    let text = |key: &str| s[key].as_str().unwrap_or_default();
                    self.left(file, [text("name"), text("kind"), text("from")], t)?;
                }
            }
            // A recorder from before it told their names says only that there were some.
            "secret_read" if agents && row["temporary"] == true && row["refused"] != true => {
                let is = "SELECT EXISTS (SELECT 1 FROM made WHERE recording = ? AND path = ?)";
                let mut is = self.db.prepare_cached(is)?;
                if is.query_row(params![self.id, path], |r| r.get(0))?
                    && self.there(path)?.is_none()
                {
                    let file = self.file(path, text("program"))?;
                    self.left(file, [""; 3], t)?;
                }
            }
            "delete" => {
                self.run(made, params![self.id, path])?;
                self.run(gone, params![t, None::<&str>, self.id, path])?;
            }
            "rename" => {
                let from = text("from");
                let stays = is_temporary(path);
                if self.run(made, params![self.id, from])? > 0 && stays {
                    self.run(make, params![self.id, path])?;
                }
                if stays {
                    self.run(
                        "UPDATE file SET path = ?1, names = json_insert(names, '$[#]', ?1)
                         WHERE recording = ?2 AND path = ?3 AND over IS NULL",
                        params![path, self.id, from],
                    )?;
                } else {
                    self.run(gone, params![t, path, self.id, from])?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn there(&self, path: &str) -> rusqlite::Result<Option<i64>> {
        let there = "SELECT id FROM file WHERE recording = ? AND path = ? AND over IS NULL";
        let mut there = self.db.prepare_cached(there)?;
        there
            .query_row(params![self.id, path], |r| r.get(0))
            .optional()
    }

    /// The temporary file with this name, as it is now.
    fn file(&self, path: &str, program: &str) -> rusqlite::Result<i64> {
        if let Some(file) = self.there(path)? {
            return Ok(file);
        }
        let new = "INSERT INTO file (recording, part, first, names, path, program)
                   VALUES (?1, ?2, ?3, json_array(?3), ?3, ?4)";
        let file = self
            .db
            .prepare_cached(new)?
            .insert(params![self.id, self.part, path, program])?;
        // What was done with it before it was known to have a secret.
        self.run(
            "UPDATE step SET file = ? WHERE recording = ? AND path = ? AND file IS NULL",
            params![file, self.id, path],
        )?;
        Ok(file)
    }

    /// Follows what each process runs, and what was done with each temporary file: one can get a secret at any time, and then
    /// the user asks for all of it.
    fn story(&self, row: &Value) -> rusqlite::Result<()> {
        let text = |key: &str| row[key].as_str().unwrap_or_default();
        let pid = row["pid"].as_u64().unwrap_or_default();
        let path = text("path");
        match text("do") {
            "start" => {
                self.run(
                    "INSERT OR REPLACE INTO process SELECT recording, ?, name, command FROM process
                     WHERE recording = ? AND pid = ?",
                    params![row["child"].as_u64().unwrap_or_default(), self.id, pid],
                )?;
            }
            "program" => {
                let name = path.rsplit('/').next().unwrap_or_default();
                self.run(
                    "INSERT OR REPLACE INTO process (recording, pid, name) VALUES (?, ?, ?)",
                    params![self.id, pid, name],
                )?;
            }
            "args" => {
                let args = row["args"].as_array().into_iter().flatten();
                let args: Vec<&str> = args.filter_map(Value::as_str).collect();
                let mut command = args.join(" ");
                if let Some((end, _)) = command.char_indices().nth(MOST_COMMAND) {
                    command.truncate(end);
                    command.push('…');
                }
                self.run(
                    "INSERT INTO process (recording, pid, name, command) VALUES (?, ?, '', ?)
                     ON CONFLICT DO UPDATE SET command = excluded.command",
                    params![self.id, pid, command],
                )?;
            }
            "end" => {
                self.run(
                    "DELETE FROM process WHERE recording = ? AND pid = ?",
                    params![self.id, pid],
                )?;
            }
            "create" => self.step(row, path, "created", None)?,
            "open_write" | "saved" => self.step(row, path, "written", None)?,
            "read" => self.step(row, path, "read", None)?,
            "content" => {
                let place = (!text("text").is_empty()).then_some(self.begins);
                self.held(row, text("name"), row["bytes"].as_u64(), place)?;
            }
            "delete" => {
                self.step(row, path, "deleted", None)?;
                self.closed(path)?;
            }
            "rename" => {
                let from = text("from");
                // What had this name before is no more.
                self.step(row, path, "deleted", None)?;
                self.closed(path)?;
                self.run(
                    "UPDATE file SET over = ? WHERE recording = ? AND path = ? AND over IS NULL",
                    params![row["t"].as_u64().unwrap_or_default(), self.id, path],
                )?;
                if is_temporary(from) {
                    self.step(row, from, "renamed", Some(path))?;
                } else {
                    self.step(row, path, "renamed", Some(path))?;
                }
                if is_temporary(path) {
                    self.run(
                        "UPDATE step SET path = ? WHERE recording = ? AND path = ?",
                        params![path, self.id, from],
                    )?;
                } else {
                    self.closed(from)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn step(
        &self,
        row: &Value,
        path: &str,
        did: &str,
        other: Option<&str>,
    ) -> rusqlite::Result<()> {
        if !is_temporary(path) {
            return Ok(());
        }
        let pid = row["pid"].as_u64().unwrap_or_default();
        let size = row["size"].as_u64();
        let last = "SELECT did, pid FROM step WHERE recording = ? AND path = ? AND did <> 'content' ORDER BY id DESC LIMIT 1";
        let last: Option<(String, u64)> = self
            .db
            .prepare_cached(last)?
            .query_row(params![self.id, path], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        // Of a file that nothing is known of, its end is nothing to tell.
        if did == "deleted" && last.is_none() && self.there(path)?.is_none() {
            return Ok(());
        }
        if size.is_some() {
            self.held(row, path, size, None)?;
        }
        // What is told in several rows is one thing: created, opened to write and saved.
        let same = last.is_some_and(|(was, by)| {
            by == pid && did != "renamed" && (was == did || was == "created" && did == "written")
        });
        if same {
            return Ok(());
        }
        let many = "SELECT count(*) FROM step WHERE recording = ? AND path = ?";
        let many: u64 = self
            .db
            .prepare_cached(many)?
            .query_row(params![self.id, path], |r| r.get(0))?;
        if many >= MOST_STEPS && did != "deleted" {
            return Ok(());
        }
        self.run(
            "INSERT INTO step (recording, file, path, did, at, pid, other, program, command)
             SELECT ?1, (SELECT id FROM file WHERE recording = ?1 AND path = ?2 AND over IS NULL), ?2, ?3, ?4, ?5, ?6,
                coalesce(max(name), ''), coalesce(max(command), '') FROM process WHERE recording = ?1 AND pid = ?5",
            params![self.id, path, did, row["t"].as_u64().unwrap_or_default(), pid, other],
        )?;
        Ok(())
    }

    /// How large a temporary file is now, and where its text is told, when it is.
    fn held(
        &self,
        row: &Value,
        path: &str,
        size: Option<u64>,
        place: Option<u64>,
    ) -> rusqlite::Result<()> {
        if !is_temporary(path) {
            return Ok(());
        }
        let new = "UPDATE step SET size = coalesce(?, size), place = coalesce(?, place)
                   WHERE recording = ? AND path = ? AND did = 'content'";
        if self.run(new, params![size, place, self.id, path])? == 0 {
            self.run(
                "INSERT INTO step (recording, file, path, did, at, pid, size, place)
                 SELECT ?1, (SELECT id FROM file WHERE recording = ?1 AND path = ?2 AND over IS NULL), ?2, 'content', ?3, 0, ?4, ?5",
                params![self.id, path, row["t"].as_u64().unwrap_or_default(), size, place],
            )?;
        }
        Ok(())
    }

    /// No file has this name any more, and the next one that gets it is another.
    fn closed(&self, path: &str) -> rusqlite::Result<()> {
        let with = params![self.id, path];
        self.run(
            "DELETE FROM step WHERE recording = ? AND path = ? AND file IS NULL",
            with,
        )?;
        self.run(
            "UPDATE step SET path = NULL WHERE recording = ? AND path = ?",
            with,
        )?;
        Ok(())
    }

    fn left(&self, file: i64, [name, kind, from]: [&str; 3], t: u64) -> rusqlite::Result<()> {
        self.run(
            "INSERT INTO file_secret (file, name, kind, source, at) VALUES (?, ?, ?, ?, ?)",
            params![file, name, kind, from, t],
        )?;
        Ok(())
    }
}

/// Takes out a conversation that no recording has any more. True when it did.
pub(super) fn without_parts(db: &Connection, talk: i64) -> rusqlite::Result<bool> {
    let none = "DELETE FROM talk WHERE id = ?1 AND NOT EXISTS (SELECT 1 FROM part WHERE talk = ?1)";
    Ok(db.prepare_cached(none)?.execute([talk])? > 0)
}

/// Notes that the rows of this recording's parts and of those in these conversations are others now.
pub(super) fn changed(
    db: &Connection,
    recording: i64,
    talks: impl IntoIterator<Item = i64>,
) -> rusqlite::Result<()> {
    let next = "UPDATE state SET revision = revision + 1 RETURNING revision";
    let now: i64 = db.prepare_cached(next)?.query_row([], |r| r.get(0))?;
    db.prepare_cached("UPDATE part SET changed = ? WHERE recording = ?")?
        .execute([now, recording])?;
    for talk in talks {
        db.prepare_cached("UPDATE part SET changed = ? WHERE talk = ?")?
            .execute([now, talk])?;
    }
    Ok(())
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

/// Whether a line says what a process runs, or what was done with a temporary file. The name is looked at before the line is
/// read as JSON, because most files are none.
fn is_step(line: &str) -> bool {
    let Some((_, rest)) = line.split_once("\"do\":\"") else {
        return false;
    };
    // Within a text its quotes are escaped, so this is only found as a key.
    let of = |key: &str| {
        let name = rest.split_once(key).map_or("", |(_, name)| name);
        is_temporary(name.split('"').next().unwrap_or_default())
    };
    match rest.split('"').next().unwrap_or_default() {
        "start" | "program" | "args" | "end" => true,
        "create" | "open_write" | "saved" | "read" | "delete" => of("\"path\":\""),
        "rename" => of("\"path\":\"") || of("\"from\":\""),
        "content" => of("\"name\":\""),
        _ => false,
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

fn time_of(line: &str) -> Option<u64> {
    let digits = line.strip_prefix("{\"t\":")?;
    let end = digits.find(|c: char| !c.is_ascii_digit())?;
    digits[..end].parse().ok()
}

/// What a user calls a program: an app by its name, anything else by its file. The app's window does the same (`calledBy`).
fn called(path: &str) -> String {
    let app = path.split('/').find_map(|p| p.strip_suffix(".app"));
    let file = || path.rsplit('/').next().unwrap_or(path);
    app.unwrap_or_else(file).to_owned()
}

/// Whether an agent calls its tool that runs a command this: `Bash`, `run_shell_command`, `exec_command`.
fn runs_commands(tool: &str) -> bool {
    const TOOLS: [&str; 15] = [
        "bash",
        "exec",
        "execcommand",
        "executebash",
        "executecommand",
        "localshell",
        "powershell",
        "runcommand",
        "runcommands",
        "runinterminal",
        "runshellcommand",
        "runterminalcmd",
        "runterminalcommand",
        "shell",
        "shellcommand",
    ];
    let name = tool.replace('_', "").to_ascii_lowercase();
    TOOLS.contains(&name.as_str())
}
