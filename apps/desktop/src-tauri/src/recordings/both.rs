//! One list of the recordings that are on this computer and of those that only the server still has. A recording is read
//! where its row says it is, and what is here is read here: that is at once, works without the server, and costs nothing.
//! The recorder keeps them for a month, the server for longer.
//!
//! The server is asked for its list only: in the background, once in a while, and never because an agent did something. It
//! alone knows which recordings are gone here, and which were changed after they were written. One that was changed is
//! read at the server, which has the lines as they were.

use super::local::{self, LISTED};
use crate::error::Result;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// The server is not asked for the same list again within this time.
const FRESH: Duration = Duration::from_secs(60);
/// Lists kept: each search is one.
const MOST_KEPT: usize = 20;

/// One page of the server's list, the newest or the one before a recording.
pub type Server = Arc<dyn Fn(Option<&str>) -> Result<Vec<Value>> + Send + Sync>;

/// What the server said of one list: its newest rows, without a gap.
#[derive(Clone, Default)]
struct Said {
    rows: Option<Vec<Value>>,
    /// Whether there is nothing after `rows`.
    end: bool,
    /// When it was asked for its newest last, and whether it did not answer.
    asked: Option<Instant>,
    failed: bool,
    busy: bool,
}

impl Said {
    fn rows(&self) -> &[Value] {
        self.rows.as_deref().unwrap_or_default()
    }

    /// Whether it says which of `mine` were changed. Without that, a changed one would be shown as if nothing happened to
    /// it.
    fn reaches(&self, mine: &[Value]) -> bool {
        let Some(rows) = &self.rows else { return false };
        let last = rows.last().map_or("", |r| text(r, "name"));
        // The last recording may have more rows than there was room for.
        let known = |m: &Value| text(m, "name") > last || rows.iter().any(|t| same(t, m));
        self.end || mine.iter().all(known)
    }

    /// The same, and what comes after them when they are the last ones here.
    fn covers(&self, mine: &[Value], names: &HashSet<String>) -> bool {
        let gone = |r: &&Value| !names.contains(text(r, "name"));
        self.reaches(mine)
            && (self.end || full(mine) || self.rows().iter().filter(gone).count() >= LISTED)
    }

    /// Asks for the next page.
    fn go_on(&mut self, server: &Server) -> Result<()> {
        let rows = self.rows.get_or_insert_default();
        let page = server(rows.last().map(|r| text(r, "id")))?;
        self.end = !full(&page);
        rows.extend(page);
        Ok(())
    }
}

/// What the server said, until another user signs in.
#[derive(Default)]
pub struct Memory(Mutex<HashMap<String, Said>>);

impl Memory {
    fn all(&self) -> MutexGuard<'_, HashMap<String, Said>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Changes what is known of one list. The others make room for a new one.
    fn of<T>(&self, key: &str, change: impl FnOnce(&mut Said) -> T) -> T {
        let mut all = self.all();
        if all.len() >= MOST_KEPT && !all.contains_key(key) {
            all.retain(|_, s| s.busy);
        }
        change(all.entry(key.to_owned()).or_default())
    }
}

pub struct Wanted<'a> {
    /// Names the list: the computer and what is searched for.
    pub key: String,
    pub before: Option<&'a str>,
    /// The file of `before`: one that was changed here is listed as the server's, and what comes after it is here still.
    pub before_name: Option<&'a str>,
    /// Set for a computer that is no longer connected to this workspace: what was recorded here since then is not of it,
    /// so only what is older than this, and what the server has too.
    pub only_until: Option<&'a str>,
    /// Only the recorder had news.
    pub local: bool,
    /// Only the runs of this conversation, for one who opens it. `key` names the whole list then: what the server said of
    /// that is used when it says enough of these runs.
    pub conversation: Option<&'a str>,
    /// The row that is opened. It is always in the answer when somebody still has it.
    pub opened: Option<&'a str>,
}

fn text<'a>(row: &'a Value, field: &str) -> &'a str {
    row[field].as_str().unwrap_or_default()
}
/// Whether both are what one recording has of one conversation.
fn same(a: &Value, b: &Value) -> bool {
    text(a, "name") == text(b, "name") && a["conversation"]["body"] == b["conversation"]["body"]
}
fn changed(row: &Value) -> bool {
    !row["changed_at"].is_null()
}
fn full(rows: &[Value]) -> bool {
    rows.len() >= LISTED
}

/// `here`: this computer's rows before one of them, as many as one answer lists. `names`: the files of all recordings here.
/// `news` is told when the server said something else than before.
pub fn list(
    memory: &Arc<Memory>,
    w: &Wanted,
    here: impl Fn(Option<&str>) -> Result<Vec<Value>>,
    names: HashSet<String>,
    server: &Server,
    news: impl FnOnce() + Send + 'static,
) -> Result<Vec<Value>> {
    let named = w.before_name.filter(|n| names.contains(*n)).map(id_of);
    let before = named.or(w.before);
    if let Some(before) = before.filter(|b| !local::is_here(b)) {
        return older(before, &names, server);
    }
    let mine = |theirs: &[Value]| match allowed(w, before, &here, theirs) {
        // The server's are shown also when these cannot be read.
        Err(_) if before.is_none() => Ok(vec![]),
        rows => rows,
    };
    let known = memory.all().get(&w.key).cloned().unwrap_or_default();
    let rows = mine(known.rows())?;
    if let Some(talk) = w.conversation {
        return runs(w, talk, known, rows, mine, &names, server);
    }
    // There is something to show meanwhile.
    if before.is_none() && (known.rows.is_some() || !rows.is_empty()) {
        later(memory, w, rows.clone(), names.clone(), server, news);
        return Ok(joined(rows, known.rows(), &names));
    }
    let (rows, said) = asked(known.clone(), rows, mine, &names, server)?;
    memory.of(&w.key, |s| {
        if known.rows.is_none() {
            s.asked = Some(Instant::now());
        }
        s.failed = false;
        (s.rows, s.end) = (said.rows.clone(), said.end);
    });
    Ok(joined(rows, said.rows(), &names))
}

/// All runs of one conversation.
fn runs(
    w: &Wanted,
    talk: &str,
    mut known: Said,
    mut rows: Vec<Value>,
    mine: impl Fn(&[Value]) -> Result<Vec<Value>>,
    names: &HashSet<String>,
    server: &Server,
) -> Result<Vec<Value>> {
    let enough = match known.rows {
        // The list has not heard of the server either.
        None => w.only_until.is_none(),
        Some(_) => known.reaches(&rows),
    };
    if let Some(all) = &mut known.rows {
        all.retain(|r| r["conversation"]["body"] == talk);
    }
    let there = |rows: &[Value]| {
        let mut all = rows.iter().chain(known.rows());
        w.opened.is_none_or(|id| all.any(|r| text(r, "id") == id))
    };
    let found = there(&rows) && !(rows.is_empty() && known.rows().is_empty());
    if !(enough && found) {
        match asked(Said::default(), rows.clone(), mine, names, server) {
            Ok((all, said)) => (rows, known) = (all, said),
            // What is known of it can be read without the server.
            Err(_) if found => {}
            Err(e) => return Err(e),
        }
    }
    Ok(joined(rows, known.rows(), names))
}

/// Asks the server on until it says enough of what is here.
fn asked(
    mut said: Said,
    mut rows: Vec<Value>,
    mine: impl Fn(&[Value]) -> Result<Vec<Value>>,
    names: &HashSet<String>,
    server: &Server,
) -> Result<(Vec<Value>, Said)> {
    while !said.covers(&rows, names) {
        said.go_on(server)?;
        rows = mine(said.rows())?;
    }
    Ok((rows, said))
}

/// One answer of this computer's rows, without those that are not of this workspace.
fn allowed(
    w: &Wanted,
    before: Option<&str>,
    here: impl Fn(Option<&str>) -> Result<Vec<Value>>,
    theirs: &[Value],
) -> Result<Vec<Value>> {
    let mut rows = here(before)?;
    let Some(until) = w.only_until else {
        return Ok(rows);
    };
    let mut out = vec![];
    loop {
        let more = full(&rows);
        let last = rows.last().map(|r| text(r, "id").to_owned());
        out.extend(rows.into_iter().filter(|r| {
            text(r, "id") < until || theirs.iter().any(|t| text(t, "name") == text(r, "name"))
        }));
        if !more || full(&out) {
            return Ok(out);
        }
        rows = here(last.as_deref())?;
    }
}

/// This computer's rows with what the server knows of them, and after the last of them those that only it has.
fn joined(mut mine: Vec<Value>, theirs: &[Value], names: &HashSet<String>) -> Vec<Value> {
    let last = !full(&mine);
    for row in &mut mine {
        // Of a recording that no secret left in the server has no line and so no conversation, only what was done to it.
        let bare = |t: &Value| t["lines"] == 0 && text(t, "name") == text(row, "name");
        let Some(their) = theirs.iter().find(|t| same(t, row) || bare(t)) else {
            continue;
        };
        if changed(their) && !bare(their) {
            *row = their.clone();
        } else {
            row["changed_at"] = their["changed_at"].clone();
            row["cut_at"] = their["cut_at"].clone();
        }
    }
    if last {
        mine.extend(only_there(theirs.to_vec(), names));
    }
    mine
}

fn id_of(name: &str) -> &str {
    name.strip_suffix(".jsonl").unwrap_or(name)
}

/// The rows of recordings that are not on this computer.
fn only_there(rows: Vec<Value>, names: &HashSet<String>) -> impl Iterator<Item = Value> {
    rows.into_iter()
        .filter(|r| !names.contains(text(r, "name")))
}

/// What the server has before one of its own.
fn older(before: &str, names: &HashSet<String>, server: &Server) -> Result<Vec<Value>> {
    let mut out = vec![];
    let mut before = before.to_owned();
    loop {
        let page = server(Some(&before))?;
        let more = full(&page);
        if let Some(last) = page.last() {
            before = text(last, "id").to_owned();
        }
        out.extend(only_there(page, names));
        if !more || full(&out) {
            return Ok(out);
        }
    }
}

/// Asks the server beside what is shown already: `mine`. Not again within a moment, unless it did not say enough of these.
fn later(
    memory: &Arc<Memory>,
    w: &Wanted,
    mine: Vec<Value>,
    names: HashSet<String>,
    server: &Server,
    news: impl FnOnce() + Send + 'static,
) {
    let wait = memory.of(&w.key, |said| {
        let fresh = said.asked.is_some_and(|t| t.elapsed() < FRESH);
        let enough = said.covers(&mine, &names) && (fresh || w.local);
        if said.busy || enough || (said.failed && fresh) {
            return true;
        }
        said.busy = true;
        said.asked = Some(Instant::now());
        false
    });
    if wait {
        return;
    }
    let (memory, key, server) = (memory.clone(), w.key.clone(), server.clone());
    std::thread::spawn(move || {
        let now = asked(
            Said::default(),
            mine.clone(),
            |_| Ok(mine.clone()),
            &names,
            &server,
        );
        let other = memory.of(&key, |said| {
            said.busy = false;
            said.failed = now.is_err();
            // What is here is shown. The next visit tries again.
            let Ok((_, now)) = now else { return false };
            // More was known when the user went further back. Its end is asked for again then.
            let other = said.rows.is_none() || !said.rows().starts_with(now.rows());
            (said.rows, said.end) = (now.rows, now.end);
            other
        });
        if other {
            news();
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::{Kind, err};
    use serde_json::json;
    use std::sync::mpsc::{Receiver, channel};

    const SOON: Duration = Duration::from_secs(5);

    fn row(id: &str, name: &str) -> Value {
        json!({ "id": id, "name": format!("{name}.jsonl"), "conversation": null, "changed_at": null, "cut_at": null })
    }
    fn on_disk(names: &[&str]) -> Vec<Value> {
        names.iter().map(|n| row(n, n)).collect()
    }
    fn ids(rows: &[Value]) -> Vec<&str> {
        rows.iter().map(|r| text(r, "id")).collect()
    }

    /// A computer and its server, which is told what was asked of it.
    struct Both {
        memory: Arc<Memory>,
        here: Vec<Value>,
        server: Server,
        asked: Arc<Mutex<Vec<Option<String>>>>,
        until: Option<&'static str>,
    }
    impl Both {
        fn new(here: Vec<Value>, theirs: Result<Vec<Value>>) -> Self {
            let asked: Arc<Mutex<Vec<Option<String>>>> = Arc::default();
            let heard = asked.clone();
            let server: Server = Arc::new(move |before| {
                heard.lock().unwrap().push(before.map(str::to_owned));
                let all = theirs.clone()?;
                let at = |b: &str| all.iter().position(|r| text(r, "id") == b).unwrap() + 1;
                let from = before.map_or(0, at);
                Ok(all[from..].iter().take(LISTED).cloned().collect())
            });
            Both {
                memory: Arc::default(),
                here,
                server,
                asked,
                until: None,
            }
        }
        /// The list now, and what tells when the server had something else to say.
        fn list(&self, before: Option<&str>, local: bool) -> (Result<Vec<Value>>, Receiver<()>) {
            let (tell, news) = channel();
            // The window names the file too.
            let all = self.memory.all().get("rcc_1").cloned();
            let row = all.and_then(|s| {
                let of = |r: &&Value| before.is_some_and(|b| text(r, "id") == b);
                s.rows().iter().find(of).cloned()
            });
            let w = Wanted {
                key: "rcc_1".into(),
                before,
                before_name: row.as_ref().map(|r| text(r, "name")),
                only_until: self.until,
                local,
                conversation: None,
                opened: None,
            };
            let here = |before: Option<&str>| {
                let older = |r: &&Value| before.is_none_or(|b| text(r, "id") < b);
                Ok(self
                    .here
                    .iter()
                    .filter(older)
                    .take(LISTED)
                    .cloned()
                    .collect())
            };
            let names = self.here.iter().map(|r| text(r, "name").to_owned());
            let news_of = move || tell.send(()).unwrap();
            let all = list(
                &self.memory,
                &w,
                here,
                names.collect(),
                &self.server,
                news_of,
            );
            (all, news)
        }
        fn times(&self) -> usize {
            self.asked.lock().unwrap().len()
        }
    }

    #[test]
    fn what_is_here_is_read_here_and_the_server_adds_what_is_gone() {
        let both = Both::new(
            on_disk(&["2026-3", "2026-2"]),
            Ok(vec![row("rec_2", "2026-2"), row("rec_1", "2026-1")]),
        );
        // At once, without waiting for the server.
        let (all, news) = both.list(None, false);
        assert_eq!(ids(&all.unwrap()), ["2026-3", "2026-2"]);
        news.recv_timeout(SOON).unwrap();
        let (all, _) = both.list(None, true);
        assert_eq!(ids(&all.unwrap()), ["2026-3", "2026-2", "rec_1"]);
        // Neither what an agent does nor another look a moment later asks it again.
        for local in [true, false] {
            both.list(None, local).0.unwrap();
        }
        assert_eq!(both.times(), 1);
    }

    #[test]
    fn one_that_was_changed_here_is_read_at_the_server() {
        let mut theirs = row("rec_2", "2026-2");
        theirs["changed_at"] = "2026-12-26T11:00:00Z".into();
        let mut cut = row("rec_1", "2026-1");
        cut["cut_at"] = "2026-12-26T12:00:00Z".into();
        let both = Both::new(on_disk(&["2026-2", "2026-1"]), Ok(vec![theirs, cut]));
        both.list(None, false).1.recv_timeout(SOON).unwrap();
        let all = both.list(None, true).0.unwrap();
        assert_eq!(ids(&all), ["rec_2", "2026-1"]);
        assert_eq!(all[1]["cut_at"], "2026-12-26T12:00:00Z");
        // What is older than it is still here.
        assert_eq!(ids(&both.list(Some("rec_2"), false).0.unwrap()), ["2026-1"]);
    }

    #[test]
    fn one_that_was_changed_here_and_never_sent_is_read_here() {
        let mut theirs = row("rec_1", "2026-1");
        theirs["changed_at"] = "2026-12-26T11:00:00Z".into();
        theirs["lines"] = 0.into();
        let mut mine = on_disk(&["2026-1"]);
        mine[0]["conversation"] = json!({ "body": "c-1", "count": 1 });
        let both = Both::new(mine, Ok(vec![theirs]));
        both.list(None, false).1.recv_timeout(SOON).unwrap();
        let all = both.list(None, true).0.unwrap();
        assert_eq!(ids(&all), ["2026-1"]);
        assert_eq!(all[0]["changed_at"], "2026-12-26T11:00:00Z");
        assert_eq!(all[0]["conversation"]["body"], "c-1");
    }

    #[test]
    fn without_the_server_what_is_here_still_shows_and_an_empty_computer_says_why() {
        let down = || Err(err(Kind::Unavailable, "down"));
        let both = Both::new(on_disk(&["2026-1"]), down());
        for _ in 0..2 {
            assert_eq!(ids(&both.list(None, false).0.unwrap()), ["2026-1"]);
        }
        let empty = Both::new(vec![], down());
        assert_eq!(empty.list(None, false).0.unwrap_err().message, "down");
    }

    #[test]
    fn a_computer_that_has_none_shows_the_servers() {
        let both = Both::new(vec![], Ok(vec![row("rec_1", "2026-1")]));
        assert_eq!(ids(&both.list(None, false).0.unwrap()), ["rec_1"]);
        assert_eq!(ids(&both.list(None, false).0.unwrap()), ["rec_1"]);
        assert_eq!(both.times(), 1);
    }

    #[test]
    fn older_ones_go_on_from_this_computer_to_the_server_with_none_twice() {
        let name = |i: usize| format!("2026-{i:04}");
        let theirs: Vec<Value> = (0..700)
            .rev()
            .map(|i| row(&format!("rec_{i}"), &name(i)))
            .collect();
        let here = (450..700).rev().map(|i| row(&name(i), &name(i))).collect();
        let both = Both::new(here, Ok(theirs));
        let (first, news) = both.list(None, false);
        let mut all = first.unwrap();
        assert_eq!(all.len(), LISTED);
        news.recv_timeout(SOON).unwrap();
        assert_eq!(both.times(), 1);
        loop {
            let last = text(all.last().unwrap(), "id").to_owned();
            let more = both.list(Some(&last), false).0.unwrap();
            let end = !full(&more);
            all.extend(more);
            if end {
                break;
            }
        }
        let names: Vec<&str> = all.iter().map(|r| id_of(text(r, "name"))).collect();
        assert_eq!(names, (0..700).rev().map(name).collect::<Vec<_>>());
        assert_eq!(
            all.iter().filter(|r| local::is_here(text(r, "id"))).count(),
            250
        );
    }

    #[test]
    fn the_runs_of_a_conversation_are_asked_of_the_server_only_when_none_is_here() {
        let said = |mut r: Value, talk: &str| {
            r["conversation"] = json!({ "body": talk, "count": 1 });
            r
        };
        let theirs = vec![
            said(row("rec_2", "2026-2"), "a"),
            said(row("rec_1", "2026-1"), "a"),
            said(row("rec_0", "2026-0"), "b"),
        ];
        let both = Both::new(vec![said(row("2026-2", "2026-2"), "a")], Ok(theirs));
        let runs = |talk: &'static str| {
            let w = Wanted {
                key: "rcc_1".into(),
                before: None,
                before_name: None,
                only_until: None,
                local: false,
                conversation: Some(talk),
                opened: None,
            };
            let of = |r: &&Value| r["conversation"]["body"] == talk;
            let here = |_: Option<&str>| Ok(both.here.iter().filter(of).cloned().collect());
            let names = HashSet::from(["2026-2.jsonl".to_owned()]);
            list(&both.memory, &w, here, names, &both.server, || {}).unwrap()
        };
        assert_eq!(ids(&runs("a")), ["2026-2"]);
        assert_eq!(both.times(), 0);
        // An older run of it is gone here, as the whole list says.
        both.list(None, false).1.recv_timeout(SOON).unwrap();
        assert_eq!(ids(&runs("a")), ["2026-2", "rec_1"]);
        assert_eq!(ids(&runs("b")), ["rec_0"]);
        assert_eq!(both.times(), 1);
        runs("c");
        assert_eq!(both.times(), 2);
    }

    #[test]
    fn a_computer_that_left_the_workspace_shows_nothing_from_after_that() {
        let mut both = Both::new(
            on_disk(&["2026-3", "2026-2", "2026-1"]),
            Ok(vec![row("rec_2", "2026-2")]),
        );
        both.until = Some("2026-2");
        both.list(None, false).1.recv_timeout(SOON).unwrap();
        assert_eq!(ids(&both.list(None, true).0.unwrap()), ["2026-2", "2026-1"]);
    }

    /// `count` recordings, newest first: the server's rows of them, and this computer's.
    fn many(count: usize) -> (Vec<Value>, Vec<Value>) {
        let name = |i: usize| format!("2026-{i:04}");
        let all = || (0..count).rev();
        let theirs = all().map(|i| row(&format!("rec_{i:04}"), &name(i)));
        (
            theirs.collect(),
            all().map(|i| row(&name(i), &name(i))).collect(),
        )
    }
    fn change(rows: &mut [Value], id: &str) {
        let row = rows.iter_mut().find(|r| text(r, "id") == id).unwrap();
        row["changed_at"] = "2026-12-26T11:00:00Z".into();
    }
    impl Both {
        fn runs(&self, talk: &str, opened: &str) -> Result<Vec<Value>> {
            let w = Wanted {
                key: "rcc_1".into(),
                before: None,
                before_name: None,
                only_until: None,
                local: false,
                conversation: Some(talk),
                opened: Some(opened),
            };
            let of = |r: &&Value| r["conversation"]["body"] == talk;
            let here = |_: Option<&str>| Ok(self.here.iter().filter(of).cloned().collect());
            let names = self.here.iter().map(|r| text(r, "name").to_owned());
            list(&self.memory, &w, here, names.collect(), &self.server, || {})
        }
    }

    #[test]
    fn a_changed_one_among_many_opens_at_the_server() {
        let (mut theirs, mut here) = many(LISTED + 50);
        for rows in [&mut theirs, &mut here] {
            let last = rows.len() - 100;
            rows[last]["conversation"] = json!({ "body": "a", "count": 1 });
        }
        change(&mut theirs, "rec_0099");
        let both = Both::new(here, Ok(theirs));
        both.list(None, false).1.recv_timeout(SOON).unwrap();
        let all = both.list(None, true).0.unwrap();
        assert!(ids(&all).contains(&"rec_0099"));
        // Also for one who opened it before the list heard that it was changed.
        for opened in ["rec_0099", "2026-0099"] {
            assert_eq!(ids(&both.runs("a", opened).unwrap()), ["rec_0099"]);
        }
        assert_eq!(both.times(), 1);
    }

    #[test]
    fn what_is_opened_is_in_the_answer_when_only_the_server_has_it() {
        let said = |mut r: Value| {
            r["conversation"] = json!({ "body": "a", "count": 1 });
            r
        };
        let (theirs, here) = many(2);
        let theirs = vec![said(theirs[0].clone()), said(theirs[1].clone())];
        let both = Both::new(vec![said(here[0].clone())], Ok(theirs));
        // Nothing is known of the server yet.
        assert_eq!(ids(&both.runs("a", "2026-0001").unwrap()), ["2026-0001"]);
        assert_eq!(both.times(), 0);
        let all = both.runs("a", "rec_0000").unwrap();
        assert_eq!(ids(&all), ["2026-0001", "rec_0000"]);
    }

    #[test]
    fn a_changed_one_further_back_is_never_shown_as_untouched() {
        let (mut theirs, here) = many(3 * LISTED);
        change(&mut theirs, "rec_0250");
        // The last of its page: the next page goes on after it all the same.
        change(&mut theirs, "rec_0200");
        let both = Both::new(here, Ok(theirs));
        both.list(None, false).1.recv_timeout(SOON).unwrap();
        let second = both.list(Some("2026-0400"), false).0.unwrap();
        assert_eq!(second.len(), LISTED);
        assert!(ids(&second).contains(&"rec_0250"));
        assert_eq!(ids(&second).last(), Some(&"rec_0200"));
        assert_eq!(both.times(), 2);
        let third = both.list(Some("rec_0200"), false).0.unwrap();
        assert_eq!(ids(&third)[0], "2026-0199");
        assert_eq!(third.len(), LISTED);
    }

    #[test]
    fn a_computer_that_left_long_ago_still_shows_what_is_from_before() {
        let (theirs, here) = many(LISTED + 60);
        let mut both = Both::new(here, Ok(theirs[LISTED + 10..].to_vec()));
        both.until = Some("2026-0050");
        both.list(None, false).1.recv_timeout(SOON).unwrap();
        let all = both.list(None, true).0.unwrap();
        assert_eq!((all.len(), ids(&all)[0]), (50, "2026-0049"));
    }

    #[test]
    fn only_so_many_searches_are_remembered() {
        let memory = Memory::default();
        for i in 0..3 * MOST_KEPT {
            memory.of(&i.to_string(), |_| ());
        }
        assert!(memory.all().len() <= MOST_KEPT);
    }
}
