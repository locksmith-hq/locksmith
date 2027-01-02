//! What the app asks about the recordings of its user, answered from the index ([`crate::index`]) in the words of a server
//! that keeps recordings. The account is the one the system says that asks, so every question begins with the recordings
//! of that one.
//!
//! An answer is `ok LEFT`, how many recordings are not in the index to their end yet, and then a line of JSON for each thing.
//! `no` is said when there is no index, as in a recorder from before it.
use crate::index::{self, BUSY, handled_to, left, reader};
use agent_audit_core::listed;
use agent_audit_core::names::{FAILED, FILE, KINDS, SENT, SITE};
use agent_audit_core::store::in_use;
use rusqlite::functions::FunctionFlags;
use rusqlite::{Connection, OptionalExtension as _, Row, params};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap};
use std::io::{BufRead as _, BufReader, Seek as _, SeekFrom};
use std::path::Path;
use time::OffsetDateTime;

const END: &str = ".jsonl";
/// More than one scan of a computer finds, so that the list and the opened recording say the same number.
const MOST_SECRETS: usize = 2_000;
const MOST_SENT: usize = 20;
/// Sites that a row names. The page says how many more there are.
const MOST_SITES: usize = 200;
const MOST_MATCHES: usize = 3;
const MOST_WORDS: usize = 200;
const MOST_ROWS: usize = 1_000;

/// `recordings`: the newest that match, only older ones than `before`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wanted {
    before: Option<String>,
    most: usize,
    /// Words in the name of a site, a changed file, a command, the project or the conversation.
    q: Option<String>,
    /// What was done, with commas.
    did: Option<String>,
    /// One on each line, as `project`.
    agent: Option<String>,
    project: Option<String>,
    since: Option<String>,
    /// `true`: only the ones that have to do with secrets.
    secrets: Option<String>,
    conversation: Option<String>,
}

/// `changes`: what the `recordings` that match nothing in particular have that is new since an answer of this. The first
/// line is `{"token":…,"all":…,"names":[…]}`: the `after` of the next question, whether the rows are all there are, and
/// the files that are there. Rows of others are gone. Those that are open are always told again, because it is not written
/// down when an agent is killed.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Since {
    after: Option<String>,
}

/// `place`: where the last line ends that tells of this secret.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Place {
    /// The recording's.
    id: String,
    conversation: Option<String>,
    /// `read`, `denied`, `blocked` or `sent`.
    kind: String,
    /// The program, when the agent did not start it.
    by: Option<String>,
    what: String,
}

/// `story`: what was done with a temporary file, by its `file` in an answer to `temporary`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Story {
    file: i64,
}

type Answer = rusqlite::Result<Vec<Value>>;

/// None when this is no question for the index. An answer that is None is `no`.
pub fn answer(folder: &Path, who: &str, what: &str, about: &str) -> Option<Option<String>> {
    let rows = |all: &dyn Fn(&Connection) -> Answer| {
        // Those that began before there was an account to tell are nobody's.
        if who.is_empty() {
            return None;
        }
        let db = reader(folder).ok()?;
        // Everything is told as of one moment.
        let db = db.unchecked_transaction().ok()?;
        let rows = all(&db)
            .inspect_err(|e| eprintln!("The index did not answer {what}: {e}"))
            .ok()?;
        let mut out = format!("ok {}\n", left());
        for r in rows {
            out += &r.to_string();
            out.push('\n');
        }
        Some(out)
    };
    if matches!(what, "changes" | "recordings") {
        index::asked();
    }
    Some(match what {
        "recordings" => serde_json::from_str::<Wanted>(about)
            .ok()
            .filter(Wanted::good)
            .and_then(|w| rows(&|db| recordings(db, folder, who, &w))),
        "changes" => serde_json::from_str::<Since>(about)
            .ok()
            .and_then(|s| rows(&|db| changes(db, folder, who, s.after.as_deref()))),
        "place" => serde_json::from_str::<Place>(about)
            .ok()
            .and_then(|p| rows(&|db| place(db, who, &p))),
        "story" => serde_json::from_str::<Story>(about)
            .ok()
            .and_then(|s| rows(&|db| story(db, folder, who, s.file))),
        "working" => rows(&|db| working(db, folder, who)),
        "secrets" => rows(&|db| secrets(db, who)),
        "temporary" => rows(&|db| temporary(db, who)),
        _ => return None,
    })
}

/// A part of a recording: what it has of one conversation.
struct Part {
    id: i64,
    name: String,
    agent: String,
    folder: String,
    lines: u64,
    ended: bool,
    /// The recording is at this part now. The agent of a recording works on one conversation at a time, and is done with
    /// those before.
    now: bool,
    conversation: String,
    began: u64,
    last: u64,
    asked: u64,
    lost: u64,
    title: Option<String>,
    parts: usize,
    working: Option<bool>,
    talk: i64,
    counts: Counts,
}

/// Of the whole conversation, over all its recordings.
struct Counts {
    files: u64,
    files_read: u64,
    sites: u64,
    /// The one that knows most counts, and what went to a model only when there is nothing else (`sources` in the window).
    /// None when nothing says which tools the agent calls.
    commands: Option<u64>,
}

/// Every part of the account's recordings, the newest recording first. What an agent calls a conversation can be told in
/// the recording of another one, and the newest name counts.
const PARTS: &str = "
SELECT p.id, r.name, r.agent, r.folder, r.lines, r.ended, p.id = r.now, p.conversation, p.began, p.last, p.asked, p.lost,
    (SELECT t.title FROM title t JOIN recording o ON o.id = t.recording
     WHERE t.session = p.conversation AND o.user = r.user ORDER BY t.t DESC LIMIT 1),
    (SELECT count(*) FROM part a WHERE a.recording = r.id),
    iif(EXISTS (SELECT 1 FROM call c WHERE c.part = p.id AND c.waits), 1, p.turn),
    k.id, k.files, k.files_read, k.sites,
    iif(k.calls = 0, NULL, iif(max(k.by_hook, k.by_log) > 0, max(k.by_hook, k.by_log), k.by_model))
FROM recording r JOIN part p ON p.recording = r.id JOIN talk k ON k.id = p.talk WHERE r.user = ?1";

/// Of `PARTS`: those that changed since, and those that may be at work now, of which also time is told. Asked so, and not
/// with an `OR`, only these are looked at, however many recordings there are.
const CHANGED: &str = "p.id IN (SELECT id FROM part WHERE changed > ?2 UNION ALL SELECT now FROM recording WHERE NOT ended)";

impl Part {
    fn of(r: &Row<'_>) -> rusqlite::Result<Self> {
        let agent: String = r.get(2)?;
        let asked = r.get(10)?;
        // Nobody asked it anything yet, so it waits for that, whatever its app does.
        let waits = agent == BUSY && asked == 0;
        Ok(Self {
            id: r.get(0)?,
            name: r.get(1)?,
            agent,
            folder: r.get(3)?,
            lines: r.get(4)?,
            ended: r.get(5)?,
            now: r.get(6)?,
            conversation: r.get(7)?,
            began: r.get(8)?,
            last: r.get(9)?,
            asked,
            lost: r.get(11)?,
            title: r.get(12)?,
            parts: r.get(13)?,
            working: r.get::<_, Option<bool>>(14)?.or(waits.then_some(false)),
            talk: r.get(15)?,
            counts: Counts {
                files: r.get(16)?,
                files_read: r.get(17)?,
                sites: r.get(18)?,
                commands: r.get(19)?,
            },
        })
    }

    fn id(&self) -> &str {
        self.name.strip_suffix(END).unwrap_or(&self.name)
    }

    /// How many milliseconds ago that was up to which all that this agent did is told, while it is open.
    fn behind(&self) -> Option<u64> {
        let to = handled_to().filter(|_| !self.ended && self.now)?;
        Some(crate::hook::now().saturating_sub(to) / 1_000_000)
    }

    fn open(&self, folder: &Path) -> bool {
        !self.ended && self.now && in_use(&folder.join(&self.name))
    }
}

fn recordings(db: &Connection, folder: &Path, who: &str, wanted: &Wanted) -> Answer {
    let q = given(&wanted.q).map_or(String::new(), |q| q.trim().to_lowercase());
    let looked_for = q.clone();
    let flags = FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC;
    db.create_scalar_function("has", 1, flags, move |c| {
        Ok(c.get_raw(0).as_str()?.to_lowercase().contains(&looked_for))
    })?;
    let before = wanted.before.as_ref().map(|b| format!("{b}{END}"));
    let mut parts = db.prepare(&format!(
        "{PARTS} AND (?2 IS NULL OR r.name < ?2) AND (?3 IS NULL OR p.conversation = ?3)
         ORDER BY r.name DESC, p.id"
    ))?;
    let mut parts = parts.query(params![who, before, given(&wanted.conversation)])?;
    let mut out = vec![];
    let mut sites = Sites::default();
    let mut last = String::new();
    while let Some(r) = parts.next()? {
        let part = Part::of(r)?;
        // Whoever goes on after this answer names the last recording of it, so that one is whole.
        if out.len() >= wanted.most.min(MOST_ROWS) && part.name != last {
            break;
        }
        let Some(matches) = wanted.matches(db, &part, &q)? else {
            continue;
        };
        last.clone_from(&part.name);
        let names = sites.of(db, part.talk)?;
        out.push(row(db, folder, who, &part, names, matches)?);
    }
    Ok(out)
}

/// The sites of each conversation, the ones it reached most often first. It can be in many recordings, and each has a row.
#[derive(Default)]
struct Sites(HashMap<i64, Vec<String>>);

impl Sites {
    fn of(&mut self, db: &Connection, talk: i64) -> rusqlite::Result<Vec<String>> {
        if let Some(had) = self.0.get(&talk) {
            return Ok(had.clone());
        }
        let names = list(
            db,
            "SELECT s.name FROM part p JOIN seen s ON s.part = p.id WHERE p.talk = ? AND s.kind = ?
             GROUP BY s.name ORDER BY sum(s.times) DESC, s.name LIMIT ?",
            params![talk, SITE, MOST_SITES],
            |r| r.get::<_, String>(0),
        )?;
        self.0.insert(talk, names.clone());
        Ok(names)
    }
}

fn changes(db: &Connection, folder: &Path, who: &str, after: Option<&str>) -> Answer {
    let (made, now): (String, i64) = db.query_row("SELECT made, revision FROM state", [], |r| {
        Ok((r.get(0)?, r.get(1)?))
    })?;
    let since = after
        .and_then(|a| a.split_once('-'))
        .filter(|(m, _)| *m == made)
        .and_then(|(_, n)| n.parse::<i64>().ok())
        .filter(|n| *n <= now);
    let names = list(
        db,
        "SELECT name FROM recording WHERE user = ? ORDER BY name DESC",
        [who],
        |r| r.get::<_, String>(0),
    )?;
    let mut out = vec![json!({
        "token": format!("{made}-{now}"),
        "all": since.is_none(),
        "names": names,
    })];
    let parts = list(
        db,
        &format!("{PARTS} AND {CHANGED} ORDER BY r.name DESC, p.id"),
        params![who, since.unwrap_or(-1)],
        Part::of,
    )?;
    let mut sites = Sites::default();
    for part in parts {
        let names = sites.of(db, part.talk)?;
        out.push(row(db, folder, who, &part, names, vec![])?);
    }
    Ok(out)
}

/// `changed_at` and `cut_at` are never set: only a copy that is somewhere else can prove that a file was changed.
fn row(
    db: &Connection,
    folder: &Path,
    who: &str,
    part: &Part,
    site_names: Vec<String>,
    matches: Vec<Value>,
) -> rusqlite::Result<Value> {
    let of = |kind: &str| whats(db, part.id, kind, "");
    let said = !part.conversation.is_empty();
    let sent = list(
        db,
        "SELECT source, json_group_array(site) FROM (
            SELECT source, site, min(id) AS first FROM sent WHERE part = ? GROUP BY source, site ORDER BY first)
         GROUP BY source ORDER BY min(first) LIMIT ?",
        params![part.id, MOST_SECRETS],
        |r| {
            let mut to = texts(&r.get::<_, String>(1)?);
            to.truncate(MOST_SENT);
            Ok(json!({ "from": r.get::<_, String>(0)?, "to": to }))
        },
    )?;
    let others = list(
        db,
        "SELECT by FROM secret WHERE part = ? AND by <> '' GROUP BY by ORDER BY min(id)",
        [part.id],
        |r| r.get::<_, String>(0),
    )?;
    let others = others.into_iter().map(|by| {
        let of = |kind: &str| whats(db, part.id, kind, &by);
        Ok(json!({ "by": by, "reads": of("read")?, "tries": of("denied")?, "blocks": of("blocked")? }))
    });
    let others = others.collect::<Answer>()?;
    let sites = list(
        db,
        "SELECT name FROM seen WHERE part = ? AND kind = ? ORDER BY name LIMIT ?",
        params![part.id, SENT, MOST_SENT],
        |r| r.get::<_, String>(0),
    )?;
    // Copies of a secret that were deleted since.
    let temporary = list(
        db,
        "SELECT what FROM secret s WHERE part = ?1 AND kind = 'read' AND by = '' AND temporary
            AND EXISTS (SELECT 1 FROM seen WHERE part = ?1 AND kind = 'deleted' AND name = s.what)
         GROUP BY what ORDER BY min(id) LIMIT ?2",
        params![part.id, MOST_SECRETS],
        |r| r.get::<_, String>(0),
    )?;
    let mut out = json!({
        "id": part.id(),
        "part": part.id,
        "name": part.name,
        "agent": part.agent,
        "folder": part.folder,
        "computer": "this computer",
        "conversation": said.then(|| json!({ "body": part.conversation, "count": part.parts })),
        "title": part.title,
        "account": who,
        "secret_reads": of("read")?,
        "secret_tries": of("denied")?,
        "secret_blocks": of("blocked")?,
        "secret_sent_to": sites,
        // Not read, only possible, so it is no part of the above.
        "secret_maybe": of("maybe")?,
        "secret_temporary": temporary,
        "secret_sent": sent,
        "secret_others": others,
        "calls": part.asked,
        "lost": part.lost,
        "lines": part.lines,
        "ended": part.ended || !part.now,
        "open": part.open(folder),
        "working": part.working,
        "behind": part.behind(),
        "changed_at": null,
        "cut_at": null,
        "began_at": stamp(part.began),
        "last_at": stamp(part.last),
        "commands": part.counts.commands,
        "files": part.counts.files,
        "files_read": part.counts.files_read,
        "sites": part.counts.sites,
        "site_names": site_names,
    });
    if !matches.is_empty() {
        out["matches"] = matches.into();
    }
    Ok(out)
}

/// The files, or the names of credentials, with this said of them, in the order they came.
fn whats(db: &Connection, part: i64, kind: &str, by: &str) -> rusqlite::Result<Vec<String>> {
    list(
        db,
        "SELECT what FROM secret WHERE part = ? AND kind = ? AND by = ? GROUP BY what ORDER BY min(id) LIMIT ?",
        params![part, kind, by, MOST_SECRETS],
        |r| r.get(0),
    )
}

impl Wanted {
    fn good(&self) -> bool {
        given(&self.did).is_none_or(|d| d.split(',').all(|d| KINDS.contains(&d)))
            && given(&self.q).is_none_or(|q| q.trim().chars().count() <= MOST_WORDS)
    }

    /// What the search found in it, the most frequent first. None when it is not one of them.
    fn matches(
        &self,
        db: &Connection,
        part: &Part,
        q: &str,
    ) -> rusqlite::Result<Option<Vec<Value>>> {
        let folder = part.folder.trim_end_matches(['/', '\\']);
        let project = folder.rsplit(['/', '\\']).next().unwrap_or_default();
        let one_of = |all: &Option<String>, name: &str| {
            given(all).is_none_or(|a| a.lines().any(|a| a == name))
        };
        let is = |sql: &str, with: &[&dyn rusqlite::ToSql]| {
            db.prepare_cached(sql)?
                .query_row(with, |r| r.get::<_, bool>(0))
        };
        if !one_of(&self.agent, &part.agent)
            || !one_of(&self.project, project)
            || given(&self.since).is_some_and(|s| stamp(part.last).as_str() < s)
            || given(&self.secrets) == Some("true")
                && !is(
                    "SELECT EXISTS (SELECT 1 FROM secret WHERE part = ? AND kind <> 'maybe')",
                    &[&part.id],
                )?
        {
            return Ok(None);
        }
        let did: Vec<&str> = given(&self.did).map_or(vec![], |d| d.split(',').collect());
        if did.is_empty() && q.is_empty() {
            return Ok(Some(vec![]));
        }
        let id: &dyn rusqlite::ToSql = &part.id;
        let kinds = |of: &[&str]| json!(of).to_string();
        let any = "SELECT EXISTS (SELECT 1 FROM seen WHERE part = ? AND kind IN (SELECT value FROM json_each(?)))";
        if !did.is_empty() && !is(any, &[id, &kinds(&did)])? {
            return Ok(None);
        }
        // A failure has no name, so words beside it are looked for in everything.
        let everywhere = did.is_empty() || did.contains(&FAILED);
        let mut hits = list(
            db,
            "SELECT kind, name, times FROM seen WHERE part = ? AND kind IN (SELECT value FROM json_each(?))
                AND name <> '' AND has(name) ORDER BY times DESC, name LIMIT ?",
            params![part.id, kinds(if everywhere { &KINDS } else { &did }), MOST_MATCHES],
            |r| {
                let (kind, name, times) = (r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?);
                Ok(json!({ "kind": kind, "body": name, "times": times }))
            },
        )?;
        // Those by name come first: they are what the recording shows.
        if !q.is_empty() && (everywhere || did.contains(&FILE)) && hits.len() < MOST_MATCHES {
            let mut names =
                db.prepare_cached("SELECT names FROM listed WHERE part = ? ORDER BY id")?;
            let mut names = names.query([part.id])?;
            let mut had = BTreeSet::new();
            while let Some(row) = names.next()?
                && hits.len() < MOST_MATCHES
            {
                let all = listed::text(row.get_ref(0)?.as_str()?).unwrap_or_default();
                // Most lists have none.
                if !all.to_lowercase().contains(q) {
                    continue;
                }
                for name in all.lines().filter(|l| !l.starts_with(listed::READ)) {
                    let Some(name) = name.get(1..).filter(|n| n.to_lowercase().contains(q)) else {
                        continue;
                    };
                    if hits.len() < MOST_MATCHES && had.insert(name.to_owned()) {
                        hits.push(
                            json!({ "kind": FILE, "body": name, "times": 1, "listed": true }),
                        );
                    }
                }
            }
        }
        let has = |text: &str| text.to_lowercase().contains(q);
        let named = has(&part.folder) || part.title.as_deref().is_some_and(has);
        Ok((!hits.is_empty() || q.is_empty() || named).then_some(hits))
    }
}

/// The recordings that are not over.
fn working(db: &Connection, folder: &Path, who: &str) -> Answer {
    let sql = format!("{PARTS} AND NOT r.ended AND p.id = r.now ORDER BY r.name DESC");
    list(db, &sql, [who], |r| {
        let part = Part::of(r)?;
        Ok(json!({
            "name": part.name,
            "agent": part.agent,
            // The Claude app keeps some open that nobody wrote to.
            "used": !part.conversation.is_empty() || part.asked > 0,
            "ended": false,
            "changed_at": null,
            "cut_at": null,
            "last_at": stamp(part.last),
            "open": part.open(folder),
            "working": part.working,
            "behind": part.behind(),
        }))
    })
}

/// What agents did with secrets, for the app's Home, by conversation. What the system refused is none of it: Locksmith did
/// not block that, and nothing was read. Times are milliseconds since 1970.
fn secrets(db: &Connection, who: &str) -> Answer {
    let all = list(
        db,
        &format!("{PARTS} ORDER BY r.name DESC, p.id"),
        [who],
        Part::of,
    )?;
    let row = |part: Part| {
        let deeds = list(
            db,
            "SELECT kind, what, at, iif(kind = 'sent',
                (SELECT json_group_array(source ORDER BY id) FROM sent t WHERE t.part = s.part AND t.site = s.what
                    AND t.quarter = s.quarter), '[]')
             FROM (SELECT * FROM secret WHERE part = ? AND by = '' AND kind NOT IN ('denied', 'maybe') ORDER BY id DESC LIMIT ?) s
             ORDER BY id",
            params![part.id, MOST_SECRETS],
            |r| {
                let (outcome, what) = (r.get::<_, String>(0)?, r.get::<_, String>(1)?);
                let from = texts(&r.get::<_, String>(3)?);
                Ok(json!({ "outcome": outcome, "what": what, "from": from, "at": r.get::<_, u64>(2)? / 1_000_000 }))
            },
        )?;
        let said = !part.conversation.is_empty();
        Ok(json!({
            "id": if said { &part.conversation } else { part.id() },
            "agent": part.agent,
            "folder": part.folder,
            "began": part.began / 1_000_000,
            "last": part.last / 1_000_000,
            "secrets": deeds,
        }))
    };
    all.into_iter().map(row).collect()
}

/// The secrets that agents left in temporary files. Names only. Times are nanoseconds since 1970, because a time is part of
/// what tells one from the others.
fn temporary(db: &Connection, who: &str) -> Answer {
    list(
        db,
        "SELECT r.name, r.agent, r.folder, p.conversation,
            (SELECT t.title FROM title t JOIN recording o ON o.id = t.recording
             WHERE t.session = p.conversation AND o.user = r.user ORDER BY t.t DESC LIMIT 1),
            f.names, f.program, f.over, f.moved_to, s.name, s.kind, s.source, s.at, f.id
         FROM recording r JOIN file f ON f.recording = r.id JOIN part p ON p.id = f.part
            JOIN file_secret s ON s.file = f.id
         WHERE r.user = ? ORDER BY r.name DESC, s.id",
        [who],
        |r| {
            let name: String = r.get(0)?;
            let text = |i| r.get::<_, String>(i);
            Ok(json!({
                "recording": name.strip_suffix(END),
                "agent": text(1)?,
                "folder": text(2)?,
                "conversation": text(3)?,
                "title": r.get::<_, Option<String>>(4)?,
                "names": texts(&text(5)?),
                "program": text(6)?,
                "over": r.get::<_, Option<u64>>(7)?,
                "moved_to": r.get::<_, Option<String>>(8)?,
                "name": text(9)?,
                "kind": text(10)?,
                "from": text(11)?,
                "at": r.get::<_, u64>(12)?,
                "file": r.get::<_, i64>(13)?,
            }))
        },
    )
}

/// One line, or none when this account has no such file. Its text is only in the recording, which has it without secrets.
fn story(db: &Connection, folder: &Path, who: &str, file: i64) -> Answer {
    let name = "SELECT r.name FROM file f JOIN recording r ON r.id = f.recording WHERE f.id = ? AND r.user = ?";
    let name: Option<String> = db
        .query_row(name, params![file, who], |r| r.get(0))
        .optional()?;
    let Some(name) = name else { return Ok(vec![]) };
    let events = list(
        db,
        "SELECT did, at, other, program, command FROM step WHERE file = ? AND did <> 'content' ORDER BY id",
        [file],
        |r| {
            Ok(json!({
                "did": r.get::<_, String>(0)?,
                "at": r.get::<_, u64>(1)? / 1_000_000,
                "other": r.get::<_, Option<String>>(2)?,
                "program": r.get::<_, String>(3)?,
                "command": r.get::<_, String>(4)?,
            }))
        },
    )?;
    let held: Option<(Option<u64>, Option<u64>)> = db
        .query_row(
            "SELECT size, place FROM step WHERE file = ? AND did = 'content'",
            [file],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let (size, place) = held.unwrap_or_default();
    let text = place.and_then(|place| text_at(&folder.join(name), place));
    Ok(vec![
        json!({ "size": size, "text": text, "events": events }),
    ])
}

fn text_at(file: &Path, place: u64) -> Option<String> {
    let mut file = crate::safe::open(file).ok()?;
    file.seek(SeekFrom::Start(place)).ok()?;
    let mut line = vec![];
    BufReader::new(file).read_until(b'\n', &mut line).ok()?;
    let row: Value = serde_json::from_slice(&line).ok()?;
    row["text"].as_str().map(str::to_owned)
}

fn place(db: &Connection, who: &str, p: &Place) -> Answer {
    let place = db
        .query_row(
            "SELECT max(s.place) FROM recording r JOIN part a ON a.recording = r.id JOIN secret s ON s.part = a.id
             WHERE r.user = ?1 AND r.name = ?2 AND (?3 IS NULL OR a.conversation = ?3)
                AND s.kind = ?4 AND s.by = ?5 AND s.what = ?6",
            params![
                who,
                format!("{}{END}", p.id),
                p.conversation,
                p.kind,
                p.by.as_deref().unwrap_or_default(),
                p.what
            ],
            |r| r.get::<_, Option<u64>>(0),
        )
        .optional()?;
    Ok(place.flatten().into_iter().map(Value::from).collect())
}

fn list<T>(
    db: &Connection,
    sql: &str,
    with: impl rusqlite::Params,
    row: impl FnMut(&Row<'_>) -> rusqlite::Result<T>,
) -> rusqlite::Result<Vec<T>> {
    db.prepare_cached(sql)?.query_map(with, row)?.collect()
}

fn texts(json: &str) -> Vec<String> {
    serde_json::from_str(json).unwrap_or_default()
}

fn given(v: &Option<String>) -> Option<&str> {
    v.as_deref().filter(|v| !v.is_empty())
}

/// Nanoseconds since 1970 as `2026-12-27T07:18:25.000Z`, the form the window writes too, so two compare as text.
fn stamp(nanos: u64) -> String {
    let t = OffsetDateTime::from_unix_timestamp_nanos(nanos.into())
        .unwrap_or(OffsetDateTime::UNIX_EPOCH);
    let (d, h) = (t.date(), t.time());
    format!(
        "{d}T{:02}:{:02}:{:02}.{:03}Z",
        h.hour(),
        h.minute(),
        h.second(),
        h.millisecond()
    )
}

#[cfg(test)]
mod tests;
