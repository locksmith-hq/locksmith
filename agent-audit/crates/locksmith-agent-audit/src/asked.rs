//! What the app asks about the recordings of its user, answered from the index ([`crate::index`]) in the words of a server
//! that keeps recordings. The account is the one the system says that asks, so every question begins with the recordings
//! of that one.
//!
//! An answer is `ok LEFT`, how many recordings are not in the index to their end yet, and then a line of JSON for each thing.
//! `no` is said when there is no index, as in a recorder from before it.
use crate::index::{self, handled_to, left, reader};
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
        Ok(Self {
            id: r.get(0)?,
            name: r.get(1)?,
            agent: r.get(2)?,
            folder: r.get(3)?,
            lines: r.get(4)?,
            ended: r.get(5)?,
            now: r.get(6)?,
            conversation: r.get(7)?,
            began: r.get(8)?,
            last: r.get(9)?,
            asked: r.get(10)?,
            lost: r.get(11)?,
            title: r.get(12)?,
            parts: r.get(13)?,
            working: r.get(14)?,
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
mod tests {
    use super::*;
    use crate::index::Index;
    use std::io::Write as _;

    const T: u64 = 1_798_000_000_000_000_000;

    struct Fake {
        folder: tempfile::TempDir,
        index: std::cell::RefCell<Index>,
    }

    impl Fake {
        fn new() -> Self {
            let folder = tempfile::tempdir().unwrap();
            let index = Index::open(folder.path()).unwrap().into();
            Self { folder, index }
        }

        fn path(&self) -> &Path {
            self.folder.path()
        }

        fn write(&self, id: &str, rows: &[Value]) {
            let text: String = rows.iter().map(|r| format!("{}\n", line(r))).collect();
            let file = self.path().join(format!("{id}{END}"));
            let mut f = std::fs::File::options()
                .create(true)
                .append(true)
                .open(file)
                .unwrap();
            f.write_all(text.as_bytes()).unwrap();
        }

        fn says(&self, who: &str, what: &str, about: &Value) -> Option<Vec<Value>> {
            let mut index = self.index.borrow_mut();
            index.look(self.path(), |_| {}).unwrap();
            let said = answer(self.path(), who, what, &about.to_string()).unwrap()?;
            let (head, rows) = said.split_once('\n').unwrap();
            assert!(head.starts_with("ok "));
            Some(
                rows.lines()
                    .map(|l| serde_json::from_str(l).unwrap())
                    .collect(),
            )
        }

        fn ask(&self, what: &str, about: Value) -> Vec<Value> {
            self.says("dana", what, &about).unwrap()
        }

        fn list(&self, mut looking: Value) -> Vec<Value> {
            if looking["most"].is_null() {
                looking["most"] = json!(200);
            }
            self.ask("recordings", looking)
        }
    }

    /// The recorder writes the time first and then what was done.
    fn line(row: &Value) -> String {
        let mut rest = row.as_object().unwrap().clone();
        let (t, did) = (
            rest.remove("t").unwrap_or(json!(T)),
            rest.remove("do").unwrap(),
        );
        let rest = Value::Object(rest).to_string();
        let rest = rest.trim_start_matches('{');
        let comma = if rest == "}" { "" } else { "," };
        format!("{{\"t\":{t},\"pid\":1,\"do\":{did}{comma}{rest}")
    }

    fn begun(agent: &str, folder: &str) -> Value {
        json!({ "t": T, "do": "recording", "agent": agent, "platform": "linux", "version": "0", "folder": folder, "user": "dana" })
    }

    const A: &str = "2026-12-23T084640-codex-5";
    const B: &str = "2026-12-24T084640-claude-code-6";

    fn two() -> Fake {
        let f = Fake::new();
        f.write(
            A,
            &[
                begun("Codex", "/home/dana/invoices/"),
                json!({ "t": T + 1_000_000_000, "do": "secret_read", "path": "/home/dana/invoices/.env", "program": "cat", "refused": true, "by": "Locksmith" }),
                json!({ "t": T + 2_000_000_000, "do": "connect", "to": "192.0.2.1:443", "host": "api.github.com" }),
                json!({ "t": T + 3_000_000_000, "do": "open_write", "path": "/home/dana/invoices/a.ts" }),
                json!({ "t": T + 4_500_000_000, "do": "summary", "rows": 4 }),
            ],
        );
        f.write(
            B,
            &[
                begun("Claude Code", "/home/dana/shop"),
                json!({ "t": T, "do": "content", "of": "sent", "name": "evil.test:443", "bytes": 3, "text": "\"do\":\"summary\"", "holds": ["/p/.env"] }),
                json!({ "t": T, "do": "content", "of": "read", "name": "/p/a", "bytes": 3, "text": "abc" }),
                json!({ "t": T, "do": "secret_read", "path": "/p/.env", "program": "cat" }),
            ],
        );
        f
    }

    fn ids(list: &[Value]) -> Vec<&str> {
        list.iter().map(|r| r["id"].as_str().unwrap()).collect()
    }

    #[test]
    fn a_recording_reads_as_the_server_would_tell_it() {
        let f = two();
        let list = f.list(json!({}));
        assert_eq!(ids(&list), [B, A]);
        let a = &list[1];
        assert_eq!(a["agent"], "Codex");
        assert_eq!(a["account"], "dana");
        assert_eq!(a["secret_blocks"], json!(["/home/dana/invoices/.env"]));
        assert_eq!((&a["files"], &a["sites"]), (&json!(1), &json!(1)));
        assert_eq!((&a["lines"], &a["ended"]), (&json!(5), &json!(true)));
        // It was refused the only file it tried to read.
        assert_eq!(
            (&a["files_read"], &list[0]["files_read"]),
            (&json!(0), &json!(1))
        );
        assert_eq!(a["began_at"], "2026-12-23T04:26:40.000Z");
        assert_eq!(a["last_at"], "2026-12-23T04:26:44.500Z");
        assert_eq!(a["changed_at"], Value::Null);
        let b = &list[0];
        assert_eq!(b["secret_sent_to"], json!(["evil.test"]));
        assert_eq!(b["secret_reads"], json!(["/p/.env"]));
        // What a file held is not what the recorder says.
        assert_eq!(b["ended"], false);
    }

    #[test]
    fn what_may_have_been_sent_is_not_told_as_sent() {
        let f = Fake::new();
        f.write(
            A,
            &[
                begun("Codex", "/p"),
                json!({ "t": T, "do": "may_send", "to": "192.0.2.1:443", "host": "paste.test", "holds": ["/p/.env"] }),
                json!({ "t": T, "do": "may_send", "to": "192.0.2.2:443", "holds": ["/p/.env"] }),
            ],
        );
        let row = &f.list(json!({}))[0];
        assert_eq!(row["secret_maybe"], json!(["paste.test", "192.0.2.2"]));
        assert_eq!(row["secret_sent_to"], json!([]));
        assert_eq!(row["secret_sent"], json!([]));
        assert!(f.list(json!({ "secrets": "true" })).is_empty());
    }

    #[test]
    fn the_list_counts_temporary_files_with_secrets_and_the_files_whose_secrets_were_sent() {
        let f = Fake::new();
        let read = |path: &str| json!({ "t": T, "do": "secret_read", "path": path, "program": "cat", "temporary": true });
        let sent = |to: &str, holds: Value| json!({ "t": T, "do": "content", "of": "sent", "name": to, "bytes": 3, "holds": holds });
        let mut by_an_app = read("/tmp/app");
        by_an_app["linked"] = json!(true);
        f.write(
            A,
            &[
                begun("Codex", "/p"),
                json!({ "t": T, "do": "secret_read", "path": "/p/.env", "program": "cat" }),
                // One that is gone before the recorder tells of it, one that stays, and one of an app.
                json!({ "t": T, "do": "delete", "path": "/tmp/a" }),
                read("/tmp/a"),
                read("/tmp/a"),
                read("/tmp/stays"),
                by_an_app,
                json!({ "t": T, "do": "delete", "path": "/tmp/app" }),
                json!({ "t": T, "do": "delete", "path": "/p/.env" }),
                sent("evil.test:443", json!(["/p/.env", "/p/key.pem"])),
                sent("paste.test:443", json!(["/p/.env"])),
                sent("paste.test:443", json!(["/p/.env"])),
                // This one did not leave the computer.
                sent("127.0.0.1:80", json!(["/p/other"])),
            ],
        );
        let row = &f.list(json!({}))[0];
        assert_eq!(
            row["secret_reads"],
            json!(["/p/.env", "/tmp/a", "/tmp/stays"])
        );
        assert_eq!(row["secret_temporary"], json!(["/tmp/a"]));
        assert_eq!(
            row["secret_sent"],
            json!([
                { "from": "/p/.env", "to": ["evil.test", "paste.test"] },
                { "from": "/p/key.pem", "to": ["evil.test"] },
            ])
        );
        assert_eq!(row["secret_sent_to"], json!(["evil.test", "paste.test"]));
    }

    #[test]
    fn a_command_counts_once_whoever_told_of_it_and_in_whichever_file() {
        let f = Fake::new();
        let call = |tool: &str, id: &str, source: &str| json!({ "t": T, "do": "call", "agent": "codex", "session": "s", "id": id, "tool": tool, "asks": ["ls"], "source": source });
        let session = json!({ "t": T, "do": "session", "agent": "codex", "session": "s" });
        f.write(
            A,
            &[
                begun("Codex", "/p"),
                session.clone(),
                call("Bash", "1", "hook"),
                call("exec_command", "1", "log"),
                call("exec_command", "2", "log"),
                // Another tool, though its name has the word.
                call("BashOutput", "3", "log"),
            ],
        );
        f.write(
            B,
            &[
                begun("Codex", "/p"),
                session,
                call("exec_command", "2", "log"),
                call("shell", "4", "log"),
                call("shell", "5", "model"),
            ],
        );
        let list = f.list(json!({}));
        assert_eq!((list.len(), &list[0]["commands"]), (2, &json!(3)));
        assert_eq!(list[1]["commands"], 3);
        // An agent that does not say which tools it calls is not made to say none.
        let quiet = two();
        assert_eq!(quiet.list(json!({}))[0]["commands"], Value::Null);
    }

    #[test]
    fn an_agent_works_until_it_says_it_is_done_or_its_tools_answered() {
        let f = Fake::new();
        let now = |rows: &[Value]| {
            f.write(A, rows);
            let list = f.list(json!({}));
            let here = f.ask("working", json!({}));
            assert_eq!(here[0]["working"], list[0]["working"]);
            list[0]["working"].clone()
        };
        let turn = |t: u64, open: bool| json!({ "t": T + t, "do": "turn", "agent": "codex", "session": "a", "open": open });
        let tool = |t: u64, what: &str, id: &str| json!({ "t": T + t, "do": what, "agent": "codex", "session": "a", "id": id, "tool": "x" });
        // Only what a tool does is known of it.
        assert_eq!(now(&[begun("Codex", "/p")]), Value::Null);
        assert_eq!(now(&[tool(1, "call", "1"), tool(2, "call", "2")]), true);
        assert_eq!(now(&[tool(3, "answer", "1")]), true);
        assert_eq!(now(&[tool(4, "answer", "2")]), Value::Null);
        // The session file tells of the same call later.
        assert_eq!(now(&[tool(1, "call", "1")]), Value::Null);
        // One that was refused never answers.
        assert_eq!(now(&[tool(5, "call", "3")]), true);
        assert_eq!(
            now(&[json!({ "t": T + 6, "do": "prompt", "chars": 1 })]),
            Value::Null
        );
        // It says so itself.
        assert_eq!(now(&[turn(7, true)]), true);
        assert_eq!(now(&[tool(8, "call", "4"), turn(9, false)]), false);
        assert_eq!(now(&[tool(8, "call", "4")]), false);
        assert_eq!(now(&[turn(10, true)]), true);
    }

    #[test]
    fn an_agent_that_was_opened_and_left_alone_says_that_nobody_wrote_to_it() {
        let f = Fake::new();
        f.write(A, &[begun("Codex", "/p")]);
        let here = f.ask("working", json!({}));
        assert_eq!(here[0]["used"], false);
        assert_eq!(here[0]["name"], format!("{A}.jsonl"));
        f.write(
            A,
            &[json!({ "t": T + 1, "do": "session", "agent": "codex", "session": "a" })],
        );
        assert_eq!(f.ask("working", json!({}))[0]["used"], true);
    }

    #[test]
    fn an_agent_that_went_on_to_another_conversation_is_done_with_the_first() {
        let f = Fake::new();
        let says = |t: u64, id: &str| json!({ "t": T + t, "do": "session", "agent": "codex", "session": id });
        f.write(A, &[begun("Codex", "/p"), says(1, "a"), says(2, "b")]);
        let list = f.list(json!({}));
        let of = |id: &str| {
            list.iter()
                .find(|r| r["conversation"]["body"] == id)
                .unwrap()
        };
        assert_eq!(
            (&of("a")["ended"], &of("b")["ended"]),
            (&json!(true), &json!(false))
        );
    }

    #[test]
    fn what_a_program_the_agent_installed_reads_is_told_apart_from_what_the_agent_reads() {
        let f = Fake::new();
        let linked = |pid: u64, mut row: Value| {
            row["linked"] = json!(true);
            let line = line(&row);
            line.replacen("\"pid\":1", &format!("\"pid\":{pid},\"linked\":true"), 1)
        };
        let read =
            |path: &str| json!({ "t": T, "do": "secret_read", "path": path, "program": "x" });
        let app = "/Applications/Shop.app/Contents/MacOS/shop-desktop";
        let picked = |path: &str| json!({ "t": T, "do": "picked_up", "path": path, "written_by": 1, "program": path, "followed": true });
        let rows = [
            line(&begun("Codex", "/p")),
            line(&read("/p/.env")),
            linked(7, picked(app)),
            linked(7, read("/p/.env")),
            linked(7, json!({ "t": T, "do": "start", "child": 8 })),
            linked(8, read("/q/.env")),
            linked(9, picked("/p/job.sh")),
            linked(
                9,
                json!({ "t": T, "do": "secret_read", "path": "/etc/shadow", "program": "cat", "refused": true }),
            ),
        ];
        std::fs::write(
            f.path().join(format!("{A}{END}")),
            rows.map(|r| r + "\n").concat(),
        )
        .unwrap();
        let list = f.list(json!({ "secrets": "true" }));
        assert_eq!(list[0]["secret_reads"], json!(["/p/.env"]));
        // What the others read is not what the agent read.
        assert_eq!(list[0]["files_read"], 1);
        assert_eq!(
            list[0]["secret_others"],
            json!([
                { "by": "Shop", "reads": ["/p/.env", "/q/.env"], "tries": [], "blocks": [] },
                { "by": "job.sh", "reads": [], "tries": ["/etc/shadow"], "blocks": [] },
            ])
        );
        let home = f.ask("secrets", json!({}));
        assert_eq!(home[0]["secrets"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn every_secret_is_listed_however_many_there_are() {
        let f = Fake::new();
        f.write(A, &[begun("Codex", "/p")]);
        let rows: Vec<Value> = (0..600)
            .map(|i| json!({ "t": T, "do": "secret_read", "path": format!("/p{i}/.env"), "program": "x" }))
            .collect();
        f.write(A, &rows);
        let list = f.list(json!({}));
        assert_eq!(list[0]["secret_reads"].as_array().unwrap().len(), 600);
    }

    #[test]
    fn each_conversation_is_a_row_and_goes_on_in_another_recording() {
        let f = Fake::new();
        let says = |t: u64, id: &str| json!({ "t": T + t, "do": "session", "agent": "codex", "session": id });
        let wrote = |t: u64, path: &str| json!({ "t": T + t, "do": "open_write", "path": path });
        let read = |t: u64, path: &str| json!({ "t": T + t, "do": "secret_read", "path": path, "program": "cat" });
        let day = 86_400_000_000_000;
        f.write(
            A,
            &[
                begun("Codex", "/p"),
                wrote(1, "/p/a"),
                says(2, "one"),
                read(3, "/p/.env"),
                json!({ "t": T + 4, "do": "gap", "lost": 7 }),
                says(1_000_000_000, "two"),
                wrote(1_000_000_001, "/p/b"),
                says(2_000_000_000, "one"),
                wrote(2_000_000_000, "/p/c"),
            ],
        );
        let mut again = begun("Codex", "/p");
        again["t"] = json!(T + day);
        f.write(
            B,
            &[
                again,
                says(day, "one"),
                wrote(day, "/p/c"),
                wrote(day, "/p/d"),
            ],
        );
        f.write("2026-12-25T084640-cline-7", &[begun("Cline", "/p")]);
        let list = f.list(json!({}));
        assert_eq!(list.iter().filter(|r| r["lost"] == 7).count(), 1);
        let row = |r: &Value| {
            json!([
                r["conversation"]["body"],
                r["files"],
                r["secret_reads"],
                r["lines"],
                r["began_at"],
                r["last_at"]
            ])
        };
        // What came before the first id is of the first one. Files are counted over all its recordings.
        assert_eq!(
            list.iter().map(row).collect::<Vec<_>>(),
            [
                json!([
                    null,
                    0,
                    [],
                    1,
                    "2026-12-23T04:26:40.000Z",
                    "2026-12-23T04:26:40.000Z"
                ]),
                json!([
                    "one",
                    3,
                    [],
                    4,
                    "2026-12-24T04:26:40.000Z",
                    "2026-12-24T04:26:40.000Z"
                ]),
                json!([
                    "one",
                    3,
                    ["/p/.env"],
                    9,
                    "2026-12-23T04:26:40.000Z",
                    "2026-12-23T04:26:42.000Z"
                ]),
                json!([
                    "two",
                    1,
                    [],
                    9,
                    "2026-12-23T04:26:41.000Z",
                    "2026-12-23T04:26:41.000Z"
                ]),
            ]
        );
        assert_eq!(list[2]["conversation"]["count"], 2);
        assert_eq!(ids(&f.list(json!({ "conversation": "one" }))), [B, A]);
        assert_eq!(f.list(json!({ "q": "/p/b" })).len(), 1);
        let home = f.ask("secrets", json!({}));
        let home: Vec<_> = home.iter().map(|r| r["id"].as_str().unwrap()).collect();
        assert_eq!(home, ["2026-12-25T084640-cline-7", "one", "one", "two"]);
        // It goes on where the last lines were.
        f.write(A, &[wrote(2_000_000_001, "/p/e")]);
        assert_eq!(f.list(json!({ "conversation": "one" }))[0]["files"], 4);
    }

    #[test]
    fn a_conversation_has_its_newest_name_wherever_that_was_written_down() {
        let f = Fake::new();
        let says = |t: u64, id: &str| json!({ "t": T + t, "do": "session", "agent": "gemini", "session": id });
        let title = |t: u64, id: &str, name: &str| json!({ "t": T + t, "do": "title", "agent": "gemini", "session": id, "title": name });
        let day = 86_400_000_000_000;
        f.write(
            A,
            &[
                begun("Gemini CLI", "/p"),
                says(1, "one"),
                title(2, "one", "Fix the invoice totals"),
                title(3, "two", "Another"),
            ],
        );
        assert_eq!(f.list(json!({}))[0]["title"], "Fix the invoice totals");
        // Gemini names one when it is started the next time, so the name is in another recording.
        f.write(
            B,
            &[
                begun("Gemini CLI", "/p"),
                says(day, "three"),
                title(day + 1, "one", "Round invoice totals"),
            ],
        );
        let list = f.list(json!({}));
        assert_eq!(
            (&list[0]["title"], &list[1]["title"]),
            (&Value::Null, &json!("Round invoice totals"))
        );
        // It is found by that name, and not by the one from before.
        assert_eq!(ids(&f.list(json!({ "q": "ROUND inv" }))), [A]);
        assert!(f.list(json!({ "q": "fix the" })).is_empty());
    }

    #[test]
    fn a_row_names_its_sites_the_most_frequent_first() {
        let f = Fake::new();
        let to =
            |host: &str| json!({ "t": T, "do": "connect", "to": "192.0.2.1:443", "host": host });
        f.write(
            A,
            &[
                begun("Codex", "/p"),
                to("a.test"),
                to("b.test"),
                to("b.test"),
                to("c.test"),
            ],
        );
        let list = f.list(json!({}));
        assert_eq!(list[0]["sites"], 3);
        assert_eq!(list[0]["site_names"], json!(["b.test", "a.test", "c.test"]));
    }

    #[test]
    fn home_hears_what_became_of_secrets_and_when() {
        let f = two();
        // Again soon after, again much later, and what the system refused.
        let read = |t: u64| json!({ "t": T + t * 1_000_000_000, "do": "secret_read", "path": "/p/.env", "program": "cat" });
        let sent = json!({ "t": T + 5_000_000_000, "do": "content", "of": "sent", "name": "evil.test:443", "bytes": 3, "text": "", "holds": ["/p/.env", "/p/key"] });
        let denied = json!({ "t": T, "do": "secret_read", "path": "/etc/shadow", "program": "cat", "refused": true });
        f.write(B, &[read(5), sent, denied, read(3600)]);
        let got = f.ask("secrets", json!({}));
        let ms = T / 1_000_000;
        assert_eq!(
            got[0],
            json!({ "id": B, "agent": "Claude Code", "folder": "/home/dana/shop", "began": ms, "last": ms + 3_600_000, "secrets": [
                { "outcome": "sent", "what": "evil.test", "from": ["/p/.env", "/p/key"], "at": ms + 5000 },
                { "outcome": "read", "what": "/p/.env", "from": [], "at": ms + 5000 },
                { "outcome": "read", "what": "/p/.env", "from": [], "at": ms + 3_600_000 },
            ] })
        );
        assert_eq!(
            got[1]["secrets"],
            json!([{ "outcome": "blocked", "what": "/home/dana/invoices/.env", "from": [], "at": ms + 1000 }])
        );
    }

    #[test]
    fn a_search_finds_what_the_server_would() {
        let f = two();
        let finds = |looking: Value| ids(&f.list(looking)).join(" ");
        for (looking, found) in [
            (json!({ "q": "GITHUB" }), A),
            (json!({ "q": "invoices" }), A),
            (json!({ "q": "github", "did": "file" }), ""),
            (json!({ "did": "sent" }), B),
            (json!({ "agent": "Cursor\nCodex" }), A),
            (json!({ "project": "shop" }), B),
            (json!({ "project": "sho" }), ""),
            (json!({ "since": "2026-12-23T04:26:41.000Z" }), A),
            (json!({ "since": "2026-12-24T00:00:00.000Z" }), ""),
        ] {
            assert_eq!(finds(looking.clone()), found, "{looking}");
        }
        assert_eq!(finds(json!({ "secrets": "true" })), format!("{B} {A}"));
        let hit = f.list(json!({ "q": "github" }));
        assert_eq!(
            hit[0]["matches"],
            json!([{ "kind": "site", "body": "api.github.com", "times": 1 }])
        );
        for bad in [json!({ "did": "nothing" }), json!({ "q": "x".repeat(201) })] {
            assert_eq!(f.says("dana", "recordings", &bad), None);
        }
    }

    #[test]
    fn a_search_finds_a_changed_file_that_was_only_counted() {
        let f = Fake::new();
        let line = |did, path: &str| listed::line(did, path);
        let names = vec![
            line(listed::MADE, "/p/gen/Ledger-7.ts"),
            line(listed::DELETED, "/p/gen/old.ts"),
            line(listed::READ, "/usr/share/zoneinfo"),
        ];
        let many = json!({ "t": T, "do": "many_files", "path": "/p/gen", "files": 1, "deleted": 1, "names": listed::pack(names)[0] });
        let named = json!({ "t": T, "do": "create", "path": "/p/ledger.md" });
        f.write(A, &[begun("Codex", "/p"), many, named]);
        let hits = |q: &str, did: Option<&str>| {
            let all = f.list(json!({ "q": q, "did": did }));
            let bodies = all.first().map(|r| r["matches"].clone());
            bodies.map_or(vec![], |m| {
                let m = m.as_array().cloned().unwrap_or_default();
                m.iter()
                    .map(|m| m["body"].as_str().unwrap().to_owned())
                    .collect()
            })
        };
        assert_eq!(hits("ledger", None), ["/p/ledger.md", "/p/gen/Ledger-7.ts"]);
        assert_eq!(hits("old.ts", Some("file")), ["/p/gen/old.ts"]);
        assert!(hits("old.ts", Some("site")).is_empty());
        // The kinds a search knows are what was changed.
        assert!(hits("zoneinfo", None).is_empty());
    }

    #[test]
    fn the_place_is_where_the_last_line_ends_that_tells_of_a_secret() {
        let f = Fake::new();
        let session =
            |id: &str| json!({ "t": T, "do": "session", "agent": "codex", "session": id });
        let read =
            |path: &str| json!({ "t": T, "do": "secret_read", "path": path, "program": "cat" });
        let mut by_an_app = read("/p/.env");
        by_an_app["linked"] = json!(true);
        let mut refused = read("/p/key.pem");
        refused["refused"] = json!(true);
        let rows = [
            begun("Codex", "/p"),
            session("one"),
            read("/p/.env"),
            read("/p/.env"),
            session("two"),
            read("/p/.env"),
            by_an_app,
            refused,
            json!({ "t": T, "do": "content", "of": "sent", "name": "evil.test:443", "bytes": 3, "holds": ["/p/.env"] }),
        ];
        f.write(A, &rows);
        let ends = |n: usize| rows[..n].iter().map(|r| line(r).len() + 1).sum::<usize>();
        let place = |talk: Option<&str>, kind: &str, by: Option<&str>, what: &str| {
            let about =
                json!({ "id": A, "conversation": talk, "kind": kind, "by": by, "what": what });
            f.ask("place", about)
        };
        for (talk, kind, by, what, n) in [
            (Some("one"), "read", None, "/p/.env", 4),
            (Some("two"), "read", None, "/p/.env", 6),
            (None, "read", None, "/p/.env", 6),
            (None, "read", Some("cat"), "/p/.env", 7),
            (None, "denied", None, "/p/key.pem", 8),
            (Some("two"), "sent", None, "evil.test", 9),
        ] {
            assert_eq!(place(talk, kind, by, what), [json!(ends(n))]);
        }
        assert!(place(Some("one"), "sent", None, "evil.test").is_empty());
        assert!(place(None, "blocked", None, "/p/.env").is_empty());
    }

    #[test]
    fn only_what_was_added_is_read_again_and_what_was_deleted_goes() {
        let f = two();
        f.list(json!({}));
        let file = f.path().join(format!("{B}{END}"));
        // Were it read from its beginning again, it would say something else now.
        let text = std::fs::read_to_string(&file).unwrap();
        std::fs::write(&file, text.replace("/p/.env", "/p/.xyz")).unwrap();
        let new = json!({ "t": T + 9_000_000_000, "do": "delete", "path": "/home/dana/shop/x" });
        f.write(B, &[new]);
        let row = &f.list(json!({}))[0];
        assert_eq!((&row["files"], &row["lines"]), (&json!(1), &json!(5)));
        assert_eq!(row["secret_reads"], json!(["/p/.env"]));
        // The end of a line that is still being written waits.
        let mut half = std::fs::File::options().append(true).open(&file).unwrap();
        half.write_all(b"{\"t\":1").unwrap();
        assert_eq!(f.list(json!({}))[0]["lines"], 5);
        // One that is shorter than before is another one.
        std::fs::write(&file, "").unwrap();
        f.write(B, &[begun("Codex", "/p")]);
        assert_eq!(f.list(json!({}))[0]["lines"], 1);
        std::fs::remove_file(f.path().join(format!("{A}{END}"))).unwrap();
        assert_eq!(ids(&f.list(json!({}))), [B]);
        assert_eq!(f.ask("secrets", json!({})).len(), 1);
    }

    #[test]
    fn the_list_goes_on_after_the_last_one_and_stops_where_it_is_told() {
        let f = two();
        let get = |before, most| ids(&f.list(json!({ "before": before, "most": most }))).join(" ");
        assert_eq!(get(None::<&str>, 1), B);
        assert_eq!(get(Some(B), 9), A);
        assert_eq!(get(Some(A), 9), "");
    }

    #[test]
    fn nobody_hears_of_the_recordings_of_somebody_else() {
        let f = two();
        let mut theirs = begun("Codex", "/home/kim/x");
        theirs["user"] = json!("kim");
        let title = json!({ "t": T + 9, "do": "title", "session": "one", "title": "Theirs" });
        let session = json!({ "t": T, "do": "session", "agent": "codex", "session": "one" });
        let wrote = |path: &str| json!({ "t": T, "do": "open_write", "path": path });
        let read = json!({ "t": T, "do": "secret_read", "path": "/k/.env", "program": "cat" });
        let left =
            json!({ "t": T, "do": "left_secrets", "path": "/tmp/k", "secrets": [{ "name": "K" }] });
        let c = "2026-12-25T084640-codex-7";
        f.write(
            c,
            &[theirs, session.clone(), title, wrote("/k/a"), read, left],
        );
        f.write(A, &[session, wrote("/home/dana/b")]);
        // The account of one from before there was one to tell.
        let mut old = begun("Codex", "/old");
        old["user"] = json!("");
        f.write("2026-12-26T084640-codex-8", &[old]);
        let mine = f.list(json!({}));
        assert_eq!(ids(&mine), [B, A]);
        // The same conversation, as theirs says, adds nothing to mine.
        assert_eq!(
            (&mine[1]["files"], &mine[1]["title"]),
            (&json!(2), &json!(null))
        );
        assert_eq!(f.ask("secrets", json!({})).len(), 2);
        assert_eq!(f.ask("working", json!({})).len(), 1);
        assert!(f.ask("temporary", json!({})).is_empty());
        let about = json!({ "id": c, "kind": "read", "what": "/k/.env" });
        assert!(f.ask("place", about.clone()).is_empty());
        let kim = |what: &str, about: &Value| f.says("kim", what, about).unwrap().len();
        assert_eq!(kim("place", &about), 1);
        assert_eq!(kim("recordings", &json!({ "most": 9 })), 1);
        assert_eq!(kim("temporary", &json!({})), 1);
        assert_eq!(f.says("", "recordings", &json!({ "most": 9 })), None);
    }

    #[test]
    fn a_question_that_is_not_understood_and_one_without_an_index_are_answered_no() {
        let f = two();
        assert!(answer(f.path(), "dana", "list", "").is_none());
        for bad in [json!({}), json!({ "most": 1, "computer": "x" })] {
            assert_eq!(f.says("dana", "recordings", &bad), None);
        }
        let d = tempfile::tempdir().unwrap();
        assert_eq!(answer(d.path(), "dana", "working", ""), Some(None));
    }

    #[test]
    fn a_broken_index_and_one_of_another_version_are_made_again() {
        let f = two();
        let list = f.list(json!({}));
        let file = f.path().join("index.sqlite");
        for broken in [&b"no database, and longer than the head of one"[..], b""] {
            f.index
                .replace(Index::open(tempfile::tempdir().unwrap().path()).unwrap());
            std::fs::write(&file, broken.repeat(100)).unwrap();
            f.index.replace(Index::open(f.path()).unwrap());
            assert_eq!(f.list(json!({})), list);
        }
        let db = Connection::open(&file).unwrap();
        db.pragma_update(None, "user_version", 99).unwrap();
        assert_eq!(answer(f.path(), "dana", "working", ""), Some(None));
        drop(db);
        f.index.replace(Index::open(f.path()).unwrap());
        assert_eq!(f.list(json!({})), list);
        let mode = std::os::unix::fs::PermissionsExt::mode(&file.metadata().unwrap().permissions());
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn a_secret_in_a_temporary_file_is_followed_through_its_names() {
        let f = Fake::new();
        let at = |t: u64, mut row: Value| {
            row["t"] = json!(T + t);
            row
        };
        let left = |t: u64, path: &str, secrets: Value| {
            at(
                t,
                json!({ "do": "left_secrets", "path": path, "program": "cp", "secrets": secrets }),
            )
        };
        let moved = |t: u64, from: &str, path: &str| {
            at(t, json!({ "do": "rename", "from": from, "path": path }))
        };
        let read = |t: u64, path: &str| {
            at(
                t,
                json!({ "do": "secret_read", "path": path, "program": "curl", "temporary": true }),
            )
        };
        let mut an_apps = left(11, "/tmp/app", json!([{}]));
        an_apps["linked"] = json!(true);
        f.write(
            A,
            &[
                begun("Codex", "/p"),
                left(
                    1,
                    "/tmp/x",
                    json!([{ "name": "KEY", "kind": "stripe-live-key", "from": "/p/.env" }]),
                ),
                at(5, json!({ "do": "delete", "path": "/tmp/x" })),
                left(7, "/tmp/a", json!([{ "from": "/p/key" }])),
                moved(8, "/tmp/a", "/tmp/b"),
                moved(9, "/tmp/b", "/p/key"),
                // From a recorder that told no names yet. The second was not of the agent.
                at(9, json!({ "do": "create", "path": "/tmp/new" })),
                moved(9, "/tmp/new", "/tmp/old"),
                read(10, "/tmp/theirs"),
                read(10, "/tmp/old"),
                read(10, "/tmp/old"),
                // Now it is known which.
                left(12, "/tmp/old", json!([{ "name": "N" }])),
                an_apps,
            ],
        );
        let all = f.ask("temporary", json!({}));
        let say = |s: &Value| {
            json!([
                s["names"],
                s["name"],
                s["from"],
                s["at"],
                s["over"],
                s["moved_to"]
            ])
        };
        assert_eq!(
            all.iter().map(say).collect::<Vec<_>>(),
            [
                json!([["/tmp/x"], "KEY", "/p/.env", T + 1, T + 5, null]),
                json!([["/tmp/a", "/tmp/b"], "", "/p/key", T + 7, T + 9, "/p/key"]),
                json!([["/tmp/old"], "N", "", T + 12, null, null]),
            ]
        );
        assert_eq!(
            (&all[0]["kind"], &all[0]["recording"]),
            (&json!("stripe-live-key"), &json!(A))
        );
    }

    #[test]
    fn a_temporary_file_that_is_gone_still_has_its_story() {
        let f = Fake::new();
        let x = "/tmp/x";
        let at = |t: u64, did: &str, mut row: Value| {
            row["t"] = json!(T + t * 1_000_000_000);
            row["do"] = json!(did);
            row
        };
        let of = |t: u64, did: &str, path: &str| at(t, did, json!({ "path": path }));
        let secret = json!({ "path": x, "program": "zsh", "secrets": [{ "name": "KEY" }] });
        f.write(
            A,
            &[
                begun("Codex", "/p"),
                // Another file of that name, before.
                of(1, "create", x),
                of(2, "delete", x),
                of(2, "program", "/bin/zsh"),
                at(
                    2,
                    "args",
                    json!({ "args": ["zsh", "-c", "cat .env > /tmp/x"] }),
                ),
                of(3, "create", x),
                of(3, "open_write", x),
                at(4, "saved", json!({ "path": x, "size": 40 })),
                at(4, "left_secrets", secret),
                at(
                    4,
                    "content",
                    json!({ "of": "saved", "name": x, "bytes": 41, "text": "KEY= \"[REDACTED]\"" }),
                ),
            ],
        );
        let file = f.ask("temporary", json!({}))[0]["file"].clone();
        let story = || f.ask("story", json!({ "file": file })).remove(0);
        assert_eq!(story()["events"].as_array().unwrap().len(), 1);
        // It goes on in the next look, with another program.
        f.write(
            A,
            &[
                at(5, "start", json!({ "child": 1 })),
                of(5, "read", x),
                of(5, "read", x),
                of(5, "read", "/p/other"),
                at(6, "rename", json!({ "from": x, "path": "/tmp/y" })),
                of(7, "delete", "/tmp/y"),
                of(8, "create", x),
                of(8, "create", "/tmp/y"),
                at(9, "summary", json!({})),
            ],
        );
        let shell = "zsh -c cat .env > /tmp/x";
        let event = |t: u64, did: &str, other: Option<&str>| json!({ "at": (T + t * 1_000_000_000) / 1_000_000, "did": did, "other": other, "program": "zsh", "command": shell });
        let events = [
            event(3, "created", None),
            event(5, "read", None),
            event(6, "renamed", Some("/tmp/y")),
            event(7, "deleted", None),
        ];
        assert_eq!(
            story(),
            json!({ "size": 41, "text": "KEY= \"[REDACTED]\"", "events": events })
        );
        let kim = f.says("kim", "story", &json!({ "file": file }));
        assert_eq!(kim, Some(vec![]));
        assert!(f.says("dana", "story", &json!({ "path": x })).is_none());
        // Nothing is kept of files without a secret, nor of processes that are over.
        let db = reader(f.path()).unwrap();
        let count = |sql: &str| db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
        assert_eq!(count("SELECT count(*) FROM step WHERE file IS NULL"), 0);
        assert_eq!(count("SELECT count(*) FROM process"), 0);
    }

    #[test]
    fn a_temporary_file_that_another_replaces_or_that_leaves_ends_there() {
        let f = Fake::new();
        let mut t = 0;
        let mut row = |did: &str, mut row: Value| {
            t += 1_000_000;
            row["t"] = json!(T + t);
            row["do"] = json!(did);
            row
        };
        let secret = |path: &str| json!({ "path": path, "secrets": [{ "name": "KEY" }] });
        let mut rows = vec![
            begun("Codex", "/p"),
            row("left_secrets", secret("/tmp/a")),
            row("rename", json!({ "from": "/p/b", "path": "/tmp/a" })),
            row("left_secrets", secret("/tmp/a")),
            row("rename", json!({ "from": "/tmp/a", "path": "/p/kept" })),
            row("left_secrets", secret("/tmp/log")),
        ];
        for i in 0..300 {
            let did = if i % 2 == 0 { "read" } else { "open_write" };
            rows.push(row(did, json!({ "path": "/tmp/log" })));
        }
        rows.push(row("delete", json!({ "path": "/tmp/log" })));
        f.write(A, &rows);
        let did: Vec<Vec<String>> = f
            .ask("temporary", json!({}))
            .iter()
            .map(|s| {
                let story = f.ask("story", json!({ "file": s["file"] })).remove(0);
                let events = story["events"].as_array().unwrap().iter();
                events
                    .map(|e| format!("{} {}", e["did"], e["other"]).replace('"', ""))
                    .collect()
            })
            .collect();
        assert_eq!(did[0], ["deleted null"]);
        assert_eq!(did[1], ["renamed /tmp/a", "renamed /p/kept"]);
        assert_eq!((did[2].len(), did[2][200].as_str()), (201, "deleted null"));
    }

    /// Each row's number of commands, files, files read and sites.
    fn counted(rows: &[Value]) -> Vec<String> {
        let of = |r: &Value| {
            let n = ["commands", "files", "files_read", "sites"].map(|k| r[k].to_string());
            format!("{} {}", r["id"].as_str().unwrap(), n.join(" "))
        };
        rows.iter().map(of).collect()
    }

    fn began(user: &str) -> Value {
        json!({ "do": "recording", "agent": "Claude Code", "platform": "macos", "version": "0", "folder": "/p", "user": user })
    }

    #[test]
    fn the_counts_are_ready_and_the_same_as_when_all_is_counted_anew() {
        let f = Fake::new();
        let session = |id: &str| json!({ "do": "session", "session": id });
        let wrote = |name: &str| json!({ "do": "create", "path": format!("/p/{name}") });
        let call = |id: &str, source: &str| json!({ "do": "call", "id": id, "tool": "Bash", "source": source });
        let site = |host: &str| json!({ "do": "connect", "to": "1.2.3.4:443", "host": host });
        // What came before the conversation was named is of it, also when an earlier recording has that conversation.
        f.write(
            A,
            &[
                began("dana"),
                session("one"),
                wrote("a"),
                wrote("b"),
                wrote("a"),
                site("x.example"),
                call("1", "log"),
            ],
        );
        f.list(json!({}));
        f.write(
            B,
            &[began("dana"), wrote("b"), wrote("c"), call("1", "log")],
        );
        assert_eq!(
            counted(&f.list(json!({}))),
            [format!("{B} 1 2 0 0"), format!("{A} 1 2 0 1")]
        );
        f.write(
            B,
            &[
                session("one"),
                site("x.example"),
                site("y.example"),
                call("1", ""),
                call("2", ""),
            ],
        );
        // Somebody else's agent says the same name.
        f.write(
            "2026-12-27T100009-codex-9",
            &[began("noa"), session("one"), wrote("z")],
        );
        let all = f.list(json!({}));
        assert_eq!(
            counted(&all),
            [format!("{B} 2 3 0 2"), format!("{A} 2 3 0 2")]
        );
        assert_eq!(all[0]["site_names"], json!(["x.example", "y.example"]));
        // Another conversation in the same recording, and back.
        f.write(
            B,
            &[
                session("two"),
                wrote("a"),
                session("one"),
                wrote("d"),
                wrote("a"),
            ],
        );
        // A part has another number in an index that is made anew.
        let list = || {
            let mut all = f.list(json!({}));
            all.iter_mut().for_each(|r| r["part"] = Value::Null);
            all
        };
        let before = list();
        assert_eq!(
            counted(&before),
            [
                format!("{B} 2 4 0 2"),
                format!("{B} null 1 0 0"),
                format!("{A} 2 4 0 2")
            ]
        );
        let again = || {
            let db = Connection::open(f.path().join("index.sqlite")).unwrap();
            db.pragma_update(None, "user_version", 3).unwrap();
            // An index of the version before is made anew.
            f.index.replace(Index::open(f.path()).unwrap());
        };
        again();
        assert_eq!(list(), before);
        // What only a deleted recording had is no longer counted.
        std::fs::remove_file(f.path().join(format!("{A}{END}"))).unwrap();
        let left = list();
        assert_eq!(
            counted(&left),
            [format!("{B} 2 4 0 2"), format!("{B} null 1 0 0")]
        );
        again();
        assert_eq!(list(), left);
    }

    #[test]
    fn who_asks_again_hears_only_what_changed() {
        let f = Fake::new();
        let over = json!({ "do": "summary", "events": 1, "first": "", "last": "" });
        let session = |id: &str| json!({ "do": "session", "session": id });
        f.write(A, &[began("dana"), session("one"), over.clone()]);
        f.write(B, &[began("dana"), session("two"), over.clone()]);
        f.write(
            "2026-12-27T100009-codex-9",
            &[began("noa"), session("one"), over],
        );
        let ask = |after: &Value| {
            let mut said = f.ask("changes", json!({ "after": after }));
            let head = said.remove(0);
            (head, said)
        };
        let (head, rows) = ask(&Value::Null);
        assert_eq!(head["all"], true);
        assert_eq!(rows, f.list(json!({})));
        let (same, none) = ask(&head["token"]);
        assert_eq!((&same["all"], none.len()), (&json!(false), 0));
        assert_eq!(same["token"], head["token"]);
        // A name that another recording tells is of the first one too.
        let c = "2026-12-27T100005-claude-code-5";
        f.write(
            c,
            &[
                began("dana"),
                json!({ "do": "title", "session": "one", "title": "New" }),
            ],
        );
        let (next, rows) = ask(&head["token"]);
        assert_eq!(ids(&rows), [c, A]);
        assert_eq!(rows[1]["title"], "New");
        // One that is not over is always told: nobody writes down that an agent was killed.
        assert_eq!(ids(&ask(&next["token"]).1), [c]);
        std::fs::remove_file(f.path().join(format!("{A}{END}"))).unwrap();
        let (gone, rows) = ask(&next["token"]);
        assert_eq!(ids(&rows), [c]);
        assert_eq!(
            gone["names"],
            json!([format!("{c}{END}"), format!("{B}{END}")])
        );
        // The answer of another index says nothing of this one.
        assert_eq!(ask(&json!("other-1")).0["all"], true);
    }

    #[test]
    fn who_asks_again_does_not_have_every_recording_looked_at() {
        let f = Fake::new();
        let db = reader(f.path()).unwrap();
        let sql = format!("EXPLAIN QUERY PLAN {PARTS} AND {CHANGED}");
        let steps = list(&db, &sql, params!["dana", 1], |r| r.get::<_, String>(3)).unwrap();
        let has = |what: &str| steps.iter().any(|s| s.contains(what));
        assert!(has("part_changed (changed>?)"), "{steps:#?}");
        assert!(!has("SCAN p"), "{steps:#?}");
        assert!(
            !steps.iter().any(|s| s == "SCAN r" || s == "SCAN k"),
            "{steps:#?}"
        );
    }
}
