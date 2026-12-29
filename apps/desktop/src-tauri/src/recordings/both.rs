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

/// What the server said of one list.
#[derive(Default)]
struct Said {
    rows: Option<Vec<Value>>,
    /// Whether `rows` go on to what is not on this computer, or to the end.
    deep: bool,
    asked: Option<Instant>,
    busy: bool,
}

/// What the server said, until another user signs in.
#[derive(Default)]
pub struct Memory(Mutex<HashMap<String, Said>>);

impl Memory {
    fn all(&self) -> MutexGuard<'_, HashMap<String, Said>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

pub struct Wanted<'a> {
    /// Names the list: the computer and what is searched for.
    pub key: String,
    pub before: Option<&'a str>,
    /// Set for a computer that is no longer connected to this workspace: what was recorded here since then is not of it,
    /// so only what is older than this, and what the server has too.
    pub only_until: Option<&'a str>,
    /// Only the recorder had news.
    pub local: bool,
    /// Only the runs of this conversation, for one who opens it. `key` names the whole list then: what the server said of
    /// that is enough, and it is asked only when nothing of the conversation is here.
    pub conversation: Option<&'a str>,
}

fn text<'a>(row: &'a Value, field: &str) -> &'a str {
    row[field].as_str().unwrap_or_default()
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
    // One that was changed here is listed as the server's, and what comes after it is here all the same.
    let named = w.before.filter(|b| !local::is_here(b)).and_then(|b| {
        let all = memory.all();
        let rows = all.get(&w.key)?.rows.as_ref()?;
        let row = rows.iter().find(|r| text(r, "id") == b)?;
        let name = text(row, "name");
        names.contains(name).then(|| id_of(name).to_owned())
    });
    let before = named.as_deref().or(w.before);
    if let Some(before) = before.filter(|b| !local::is_here(b)) {
        return older(before, &names, server);
    }
    let mut mine = match here(before) {
        Ok(rows) => rows,
        Err(e) if before.is_some() => return Err(e),
        // The server's are shown also when these cannot be read.
        Err(_) => vec![],
    };
    let deep = !full(&mine);
    let said = memory.all().get(&w.key).and_then(|s| {
        let good = s.deep || !deep;
        s.rows.clone().filter(|_| good)
    });
    let allowed = |r: &Value, theirs: &[Value]| {
        let name = text(r, "name");
        w.only_until.is_none_or(|until| text(r, "id") < until)
            || theirs.iter().any(|t| text(t, "name") == name)
    };
    let of = |r: &Value| {
        w.conversation
            .is_none_or(|c| r["conversation"]["body"] == c)
    };
    let said = match said {
        None if w.conversation.is_some() && !mine.is_empty() && w.only_until.is_none() => {
            Some(vec![])
        }
        said => said,
    };
    let said = said.map(|rows| rows.into_iter().filter(&of).collect::<Vec<_>>());
    let nothing = !mine
        .iter()
        .any(|r| allowed(r, said.as_deref().unwrap_or_default()));
    let theirs = match said {
        Some(rows) if w.conversation.is_some() && !(nothing && rows.is_empty()) => rows,
        _ if w.conversation.is_some() => ask(server, &names, deep)?,
        Some(rows) => {
            later(memory, w, deep, names.clone(), server, news);
            rows
        }
        // There is something to show meanwhile.
        None if before.is_none() && !nothing => {
            later(memory, w, deep, names.clone(), server, news);
            vec![]
        }
        None => {
            let rows = ask(server, &names, deep)?;
            keep(memory, &w.key, rows.clone(), deep);
            rows
        }
    };
    mine.retain(|r| allowed(r, &theirs));
    for row in &mut mine {
        let same = |t: &&Value| {
            text(t, "name") == text(row, "name")
                && t["conversation"]["body"] == row["conversation"]["body"]
        };
        let Some(their) = theirs.iter().find(same) else {
            continue;
        };
        if changed(their) {
            *row = their.clone();
        } else {
            row["cut_at"] = their["cut_at"].clone();
        }
    }
    if deep {
        mine.extend(only_there(theirs, &names));
    }
    Ok(mine)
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

/// The server's newest rows. `deep`: until there is a full answer of what is not here, or nothing more.
fn ask(server: &Server, names: &HashSet<String>, deep: bool) -> Result<Vec<Value>> {
    let mut rows = server(None)?;
    let mut more = full(&rows);
    let away = |rows: &[Value]| {
        let there = rows.iter().filter(|r| !names.contains(text(r, "name")));
        there.count()
    };
    while deep && more && away(&rows) < LISTED {
        let last = rows.last().map(|r| text(r, "id").to_owned());
        let page = server(last.as_deref())?;
        more = full(&page);
        rows.extend(page);
    }
    Ok(rows)
}

/// Whether it is another answer than the one before.
fn keep(memory: &Memory, key: &str, rows: Vec<Value>, deep: bool) -> bool {
    let mut all = memory.all();
    if all.len() >= MOST_KEPT && !all.contains_key(key) {
        all.retain(|_, s| s.busy);
    }
    let said = all.entry(key.to_owned()).or_default();
    let other = said.rows.as_ref() != Some(&rows) || said.deep != deep;
    *said = Said {
        rows: Some(rows),
        deep,
        asked: Some(Instant::now()),
        busy: false,
    };
    other
}

/// Asks the server beside what is shown already, unless it was asked a moment ago.
fn later(
    memory: &Arc<Memory>,
    w: &Wanted,
    deep: bool,
    names: HashSet<String>,
    server: &Server,
    news: impl FnOnce() + Send + 'static,
) {
    {
        let mut all = memory.all();
        let said = all.entry(w.key.clone()).or_default();
        let known = said.rows.is_some();
        let fresh = said.asked.is_some_and(|t| t.elapsed() < FRESH);
        if said.busy || fresh || (w.local && known) || w.before.is_some() {
            return;
        }
        said.busy = true;
        said.asked = Some(Instant::now());
    }
    let (memory, key, server) = (memory.clone(), w.key.clone(), server.clone());
    std::thread::spawn(move || match ask(&server, &names, deep) {
        Ok(rows) => {
            if keep(&memory, &key, rows, deep) {
                news();
            }
        }
        // What is here is shown. The next visit tries again.
        Err(_) => {
            if let Some(said) = memory.all().get_mut(&key) {
                said.busy = false;
            }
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
            let w = Wanted {
                key: "rcc_1".into(),
                before,
                only_until: self.until,
                local,
                conversation: None,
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
                only_until: None,
                local: false,
                conversation: Some(talk),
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
}
