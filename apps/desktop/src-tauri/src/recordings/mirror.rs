//! What the recorder's index says of this user's recordings, kept here. The recorder is asked only for what changed since
//! the last answer (`changes` in `agent-audit/crates/locksmith-agent-audit/src/asked.rs`), so the list, the number beside
//! its name and the agents that run all come from memory, however many recordings there are.
//!
//! [`Told`] does the same for the window: it gets the rows that are not as it was told them last.

use super::local::{SOCKET, asked};
use crate::error::Result;
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::path::Path;
use std::sync::{Mutex, PoisonError};

/// Every row of this user, the newest recording first, and the files that are there.
#[derive(Default)]
pub struct Mirror {
    token: Option<String>,
    pub rows: Vec<Value>,
    pub names: HashSet<String>,
}

static MIRROR: Mutex<Option<Mirror>> = Mutex::new(None);

/// Brings it up to date and uses it. None when no recorder runs that can say what changed.
pub fn with<T>(use_it: impl FnOnce(&Mirror) -> T) -> Result<Option<T>> {
    let mut mirror = MIRROR.lock().unwrap_or_else(PoisonError::into_inner);
    let mirror = mirror.get_or_insert_default();
    Ok(mirror.renew(Path::new(SOCKET))?.then(|| use_it(mirror)))
}

impl Mirror {
    pub fn renew(&mut self, at: &Path) -> Result<bool> {
        let Some(mut news) = asked(at, "changes", &json!({ "after": self.token }))? else {
            return Ok(false);
        };
        if news.is_empty() {
            return Ok(false);
        }
        let head = news.remove(0);
        let names = head["names"].as_array().into_iter().flatten();
        self.names = names
            .filter_map(|n| n.as_str().map(str::to_owned))
            .collect();
        if head["all"] == true {
            self.rows = news;
        } else {
            let new: HashSet<i64> = news.iter().map(part).collect();
            let names = &self.names;
            self.rows
                .retain(|r| !new.contains(&part(r)) && names.contains(name(r)));
            self.rows.append(&mut news);
        }
        self.rows
            .sort_by(|a, b| name(b).cmp(name(a)).then(part(a).cmp(&part(b))));
        // Last: whatever went wrong before this is asked for again.
        self.token = head["token"].as_str().map(str::to_owned);
        Ok(true)
    }

    /// As the recorder answers `recordings`: `most` rows and what else the last recording of them has.
    pub fn list(
        &self,
        before: Option<&str>,
        most: usize,
        conversation: Option<&str>,
    ) -> Vec<Value> {
        let mut out: Vec<Value> = vec![];
        let id = |r: &Value| r["id"].as_str().unwrap_or_default().to_owned();
        let rows = self.rows.iter().filter(|r| {
            before.is_none_or(|b| id(r).as_str() < b)
                && conversation.is_none_or(|c| r["conversation"]["body"] == c)
        });
        for r in rows {
            if out.len() >= most && out.last().is_some_and(|l| name(l) != name(r)) {
                break;
            }
            out.push(r.clone());
        }
        out
    }

    /// As the recorder answers `working`.
    pub fn working(&self) -> Vec<Value> {
        let open = self.rows.iter().filter(|r| r["ended"] == false);
        let row = |r: &Value| {
            let mut row = json!({ "used": !r["conversation"].is_null() || r["calls"] != 0 });
            for key in [
                "name",
                "agent",
                "ended",
                "changed_at",
                "cut_at",
                "last_at",
                "open",
                "working",
                "behind",
            ] {
                row[key] = r[key].clone();
            }
            row
        };
        open.map(row).collect()
    }
}

fn part(r: &Value) -> i64 {
    r["part"].as_i64().unwrap_or_default()
}
fn name(r: &Value) -> &str {
    r["name"].as_str().unwrap_or_default()
}

/// Answers that are remembered: the window has a list for each search.
const MOST_TOLD: usize = 12;

/// An answer for the window: `order` has the key of every row, and `rows` those that it does not have as they are.
#[derive(Serialize)]
pub struct News {
    token: String,
    order: Vec<String>,
    rows: HashMap<String, Value>,
}

/// What the window was told: of each answer the rows, as numbers made from them.
#[derive(Default)]
pub struct Told {
    count: u64,
    answers: VecDeque<(String, HashMap<String, u64>)>,
}
static TOLD: Mutex<Option<Told>> = Mutex::new(None);

/// `had`: the `token` of the answer that the window has. All rows are told when that is not known.
pub fn tell(had: Option<&str>, rows: Vec<Value>) -> News {
    let mut told = TOLD.lock().unwrap_or_else(PoisonError::into_inner);
    told.get_or_insert_default().tell(had, rows)
}

impl Told {
    fn tell(&mut self, had: Option<&str>, rows: Vec<Value>) -> News {
        let known = self.answers.iter().find(|a| Some(a.0.as_str()) == had);
        let mut now = HashMap::new();
        let mut order = vec![];
        let mut new = HashMap::new();
        for r in rows {
            let of = |v: &Value| v.as_str().unwrap_or_default().to_owned();
            let key = format!("{} {}", of(&r["id"]), of(&r["conversation"]["body"]));
            let mut hash = DefaultHasher::new();
            r.to_string().hash(&mut hash);
            let hash = hash.finish();
            now.insert(key.clone(), hash);
            order.push(key.clone());
            if known.is_none_or(|k| k.1.get(&key) != Some(&hash)) {
                new.insert(key, r);
            }
        }
        self.count += 1;
        let token = self.count.to_string();
        self.answers.push_front((token.clone(), now));
        self.answers.truncate(MOST_TOLD);
        News {
            token,
            order,
            rows: new,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::os::unix::net::UnixListener;

    fn row(part: i64, name: &str, talk: Option<&str>, ended: bool) -> Value {
        json!({ "part": part, "id": name, "name": format!("{name}.jsonl"), "ended": ended, "calls": 0,
            "conversation": talk.map(|t| json!({ "body": t, "count": 1 })) })
    }

    /// Answers these, one after the other, and gives what was asked.
    fn recorder(at: &Path, answers: Vec<String>) -> std::thread::JoinHandle<Vec<String>> {
        let there = UnixListener::bind(at).unwrap();
        std::thread::spawn(move || {
            let one = |answer: String| {
                let (mut c, _) = there.accept().unwrap();
                let mut asked = String::new();
                BufReader::new(c.try_clone().unwrap())
                    .read_line(&mut asked)
                    .unwrap();
                c.write_all(answer.as_bytes()).unwrap();
                asked.trim().to_owned()
            };
            answers.into_iter().map(one).collect()
        })
    }

    fn said(token: &str, all: bool, names: &[&str], rows: &[Value]) -> String {
        let names: Vec<_> = names.iter().map(|n| format!("{n}.jsonl")).collect();
        let head = json!({ "token": token, "all": all, "names": names });
        let rows: String = rows.iter().map(|r| format!("{r}\n")).collect();
        format!("ok 0\n{head}\n{rows}")
    }

    #[test]
    fn only_what_changed_is_asked_for_and_the_rest_stays() {
        let folder = std::env::temp_dir().join(format!("ls-mirror-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let at = folder.join("s");
        let _ = std::fs::remove_file(&at);
        let first = [
            row(3, "2026-3", Some("a"), false),
            row(2, "2026-2", None, true),
            row(1, "2026-1", Some("a"), true),
        ];
        let recorder = recorder(
            &at,
            vec![
                said("x-5", true, &["2026-3", "2026-2", "2026-1"], &first),
                // Another one began, one goes on in another conversation, and the oldest was deleted.
                said(
                    "x-9",
                    false,
                    &["2026-4", "2026-3", "2026-2"],
                    &[
                        row(5, "2026-4", None, false),
                        row(4, "2026-3", Some("b"), false),
                        row(3, "2026-3", Some("a"), true),
                    ],
                ),
                "no\n".into(),
            ],
        );
        let mut m = Mirror::default();
        assert!(m.renew(&at).unwrap());
        assert_eq!(m.rows, first);
        assert!(m.renew(&at).unwrap());
        let parts = |rows: &[Value]| rows.iter().map(part).collect::<Vec<_>>();
        assert_eq!(parts(&m.rows), [5, 3, 4, 2]);
        assert_eq!(m.names.len(), 3);
        // A recording is never cut in the middle.
        assert_eq!(parts(&m.list(None, 2, None)), [5, 3, 4]);
        assert_eq!(parts(&m.list(Some("2026-3"), 2, None)), [2]);
        assert_eq!(parts(&m.list(None, 9, Some("b"))), [4]);
        let working = m.working();
        assert_eq!(working.len(), 2);
        assert_eq!(working[0]["used"], false);
        assert_eq!(working[1]["used"], true);
        // One from before it could say.
        assert!(!m.renew(&at).unwrap());
        assert_eq!(
            recorder.join().unwrap(),
            [
                r#"changes {"after":null}"#,
                r#"changes {"after":"x-5"}"#,
                r#"changes {"after":"x-9"}"#
            ]
        );
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn the_window_gets_only_the_rows_it_does_not_have() {
        let mut told = Told::default();
        let (a, mut b) = (
            row(1, "2026-1", None, true),
            row(2, "2026-2", Some("t"), false),
        );
        let first = told.tell(None, vec![b.clone(), a.clone()]);
        assert_eq!(first.rows.len(), 2);
        b["last_at"] = "later".into();
        let next = told.tell(Some(&first.token), vec![b.clone(), a.clone()]);
        assert_eq!(next.order, ["2026-2 t", "2026-1 "]);
        assert_eq!(next.rows.keys().collect::<Vec<_>>(), ["2026-2 t"]);
        let same = told.tell(Some(&next.token), vec![b.clone(), a.clone()]);
        assert!(same.rows.is_empty());
        // A window that was loaded again, and one that was away for long.
        assert_eq!(told.tell(None, vec![a.clone()]).rows.len(), 1);
        for _ in 0..MOST_TOLD {
            told.tell(None, vec![]);
        }
        assert_eq!(told.tell(Some(&next.token), vec![a]).rows.len(), 1);
    }
}
