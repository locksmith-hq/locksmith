//! The conversations of an agent: their names, files and sessions.

use super::*;
use agent_audit_core::antigravity;

/// A helper that was started by a helper is of the conversation that the first one is of. Each file names only the one
/// before it.
fn to_the_first(all: &HashMap<String, Kept>, rows: &mut [Row]) {
    let above: HashMap<&str, &str> = all.values().filter_map(|k| k.log.helper_of()).collect();
    for r in rows {
        let (Act::Call { session, .. }
        | Act::Answer { session, .. }
        | Act::Session { session, .. }) = &mut r.act
        else {
            continue;
        };
        // A loop in the files ends.
        for _ in 0..10 {
            let Some(up) = above.get(session.as_str()) else {
                break;
            };
            *session = (*up).to_owned();
        }
    }
}

impl Sink {
    pub(super) fn keeps(&mut self, root: u32, (pid, ppid): (u32, u32), path: &str, new: bool) {
        let path = logs::kept_in(path);
        let Some(shape) = logs::shape(path).filter(|_| !is_calls(path)) else {
            return;
        };
        let Some(o) = self.open.get_mut(&root) else {
            return;
        };
        if o.logs.contains_key(path)
            || o.logs.len() >= 200
            || of_the_project(path, &o.folder)
            || of_a_clone(path)
        {
            return;
        }
        o.contents.session(path);
        let session = Path::new(path).file_stem().unwrap_or_default();
        let mut log = Log::new(&o.agent, &session.to_string_lossy(), o.since, Source::Log);
        let folder = Path::new(path).parent().and_then(Path::file_name);
        log.is_in(&folder.unwrap_or_default().to_string_lossy());
        log.is_at(path);
        if !new {
            log.was_there();
        }
        if let Some(up) = o.up {
            log.up_since(up);
        }
        if shape == Shape::Database {
            self.shared.joins(root, path);
        }
        o.logs.insert(
            path.to_owned(),
            Kept {
                pid,
                ppid,
                shape,
                log,
                read: 0,
                was: (0, None),
            },
        );
    }

    /// The tool calls that agents wrote down since the last time.
    pub(super) fn sessions(&mut self, root: u32, over: bool) {
        let Some((mut all, mut heard)) = self
            .open
            .get_mut(&root)
            .map(|o| (std::mem::take(&mut o.logs), std::mem::take(&mut o.heard)))
        else {
            return;
        };
        let mut rows = vec![];
        let cut: HashSet<String> = all
            .keys()
            .filter(|p| antigravity::in_full(p).is_some_and(|f| all.contains_key(&f)))
            .cloned()
            .collect();
        for (path, k) in &mut all {
            if cut.contains(path) {
                continue;
            }
            let old = k.log.is_old();
            let told = self.session(root, path, k);
            let changed = told.is_some();
            let mut told = told.unwrap_or_default();
            told.extend(k.log.waited(now()));
            if k.was.0 > 0 {
                k.log.looked();
            }
            // A session that goes on in another file can begin with a copy of the first.
            told.retain(|(_, act)| match act {
                Act::Call { id, .. } => heard.insert((id.clone(), false)),
                Act::Answer { id, .. } => heard.insert((id.clone(), true)),
                _ => true,
            });
            if k.shape == Shape::Database {
                if let Some(o) = self.open.get_mut(&root) {
                    told.iter_mut().for_each(|(_, act)| o.contents.row(act));
                }
                self.shared.told(root, path, told);
                told = self.shared.take(root, path, self.handled, over);
                // Several agents share the file, so only its calls say who works on what.
                let says = |(t, act): &(u64, Act)| match act {
                    Act::Call { agent, session, .. } => Some((
                        *t,
                        Act::Session {
                            agent: agent.clone(),
                            session: k.log.main(session).to_owned(),
                        },
                    )),
                    _ => None,
                };
                let says: Vec<_> = told.iter().filter_map(says).collect();
                told.splice(0..0, says);
            } else if changed
                && k.shape != Shape::Names
                && let Some(act) = k.log.says()
            {
                // The file was written to, in this recording unless this was the first look at one of before.
                let t = told.iter().map(|x| x.0).min();
                if let Some(t) = t.or((!old).then(crate::hook::now)) {
                    told.insert(0, (t, act));
                }
            }
            rows.extend(told.into_iter().map(|(t, act)| Row {
                t,
                pid: k.pid,
                ppid: k.ppid,
                linked: false,
                act,
            }));
        }
        to_the_first(&all, &mut rows);
        if let Some(o) = self.open.get_mut(&root) {
            o.logs = all;
            o.heard = heard;
        }
        rows.sort_by_key(|r| r.t);
        for r in rows {
            self.put(root, r);
        }
        self.in_app(root);
        self.titles(root);
    }

    /// Finds the file in which the Claude app keeps the name of a conversation. The app is no program of the agent, so
    /// nothing tells that it writes there. Once found, the file is followed like the agent's own.
    fn in_app(&mut self, root: u32) {
        let Some(o) = self.open.get_mut(&root) else {
            return;
        };
        let mut wanted = vec![];
        for (path, k) in &o.logs {
            let (Some(session), Some((home, _))) =
                (k.log.session(), path.split_once("/.claude/projects/"))
            else {
                continue;
            };
            let Some(named) = o.titles.get_mut(session) else {
                continue;
            };
            let changed = k.was.1.map_or(0, nanos);
            // One that nobody works on has nothing new, and one that was not found is looked for only now and then.
            if named.told.is_none()
                && changed > named.looked
                && now() > named.looked + LOOKED_IN_APP
            {
                named.looked = now();
                wanted.push((session.to_owned(), home.to_owned(), k.pid, k.ppid));
            }
        }
        let since = o.since;
        for (session, home, pid, ppid) in wanted {
            let Some(path) = self.app_file(root, pid, &session, Path::new(&home), since) else {
                continue;
            };
            self.keeps(root, (pid, ppid), &path, false);
            let named = self.open.get_mut(&root);
            if let Some(n) = named.and_then(|o| o.titles.get_mut(&session)) {
                n.looked = u64::MAX;
            }
        }
    }

    /// The app writes its file while the agent works, so older ones are not opened.
    fn app_file(
        &self,
        root: u32,
        pid: u32,
        session: &str,
        home: &Path,
        since: u64,
    ) -> Option<String> {
        use std::io::Read;
        let within = |d: PathBuf| std::fs::read_dir(d).into_iter().flatten().flatten();
        // The id is among the first things in the file, which can be large.
        let id = format!("\"cliSessionId\":\"{session}\"");
        within(home.join(logs::APP))
            .flat_map(|f| within(f.path()))
            .flat_map(|f| within(f.path()))
            .take(MOST_IN_APP)
            .filter(|f| {
                let changed = f.metadata().and_then(|m| m.modified());
                changed.is_ok_and(|t| nanos(t) >= since)
            })
            .filter_map(|f| f.path().into_os_string().into_string().ok())
            .filter(|path| logs::is_apps(path))
            .find(|path| {
                let mut head = Zeroizing::new(vec![]);
                self.reads(root, pid, Path::new(path))
                    .is_some_and(|f| f.take(4096).read_to_end(&mut head).is_ok())
                    && String::from_utf8_lossy(&head).contains(&id)
            })
    }

    /// What the conversations are called, when that is new. A file with the names of all has those of conversations that
    /// this agent did not work on, and they are nobody's business here.
    fn titles(&mut self, root: u32) {
        let Some(o) = self.open.get_mut(&root) else {
            return;
        };
        let mut new = vec![];
        // The agent's own file has the name that the user gave with `/rename`, so the app's counts only without one.
        let app = o.logs.keys().any(|path| logs::is_apps(path));
        let own: HashSet<String> = (o.logs.iter())
            .filter(|(path, _)| app && !logs::is_apps(path))
            .flat_map(|(_, k)| k.log.names().map(|(session, _)| session.to_owned()))
            .collect();
        // A conversation that went on in another file can have an older name in the first: the newest file has the last word.
        let mut logs: Vec<_> = o.logs.iter().collect();
        logs.sort_by_key(|(path, k)| (k.was.1, *path));
        for (path, k) in logs {
            for (session, name) in k.log.names() {
                let its = matches!(k.shape, Shape::Lines | Shape::Whole);
                if !its && !o.titles.contains_key(session)
                    || logs::is_apps(path) && own.contains(session)
                {
                    continue;
                }
                // Each time anew: a secret that is in it may have become known since.
                let Some(title) = o.contents.title(name) else {
                    continue;
                };
                let had = o.titles.entry(session.to_owned()).or_default();
                let same = had.by.insert(path.clone(), title.clone()).as_ref() == Some(&title);
                if same || had.told.replace(title.clone()).as_ref() == Some(&title) {
                    continue;
                }
                let act = Act::Title {
                    agent: k.log.agent().to_owned(),
                    session: session.to_owned(),
                    title,
                };
                new.push(Row {
                    t: crate::hook::now(),
                    pid: k.pid,
                    ppid: k.ppid,
                    linked: false,
                    act,
                });
            }
        }
        for r in new {
            self.put(root, r);
        }
    }

    fn session(&self, root: u32, path: &str, k: &mut Kept) -> Option<Vec<(u64, Act)>> {
        use std::io::{Read, Seek, SeekFrom};
        let mut f = self.reads(root, k.pid, Path::new(path))?;
        if k.shape == Shape::Database {
            // What is new is in its log for long, so the size of the file says nothing.
            let wal = self.reads(root, k.pid, Path::new(&format!("{path}-wal")));
            let sizes = |f: &std::fs::File| f.metadata().ok().map(|m| (m.len(), m.modified().ok()));
            let now = wal.as_ref().and_then(sizes).or_else(|| sizes(&f))?;
            if std::mem::replace(&mut k.was, now) == now {
                return None;
            }
            let buffered = std::io::BufReader::new;
            return Some(
                k.log
                    .database(buffered(f), wal.map(buffered), crate::hook::now()),
            );
        }
        let m = f.metadata().ok()?;
        let now = (m.len(), m.modified().ok());
        let anew = matches!(k.shape, Shape::Whole | Shape::Names);
        if std::mem::replace(&mut k.was, now) == now || anew && m.len() > AT_ONCE {
            return None;
        }
        if anew || m.len() < k.read {
            k.read = 0;
            k.log.again();
        }
        let mut out = vec![];
        f.seek(SeekFrom::Start(k.read)).ok()?;
        loop {
            // The user's words are in there, so nothing of it stays in memory.
            let mut b = Zeroizing::new(Vec::new());
            (&f).take(AT_ONCE).read_to_end(&mut b).ok()?;
            let end = match k.shape {
                Shape::Whole | Shape::Names => b.len(),
                // The last line may not be whole yet.
                _ => b.iter().rposition(|c| *c == b'\n').map_or(0, |i| i + 1),
            };
            if end == 0 {
                return Some(out);
            }
            let text = Zeroizing::new(String::from_utf8_lossy(&b[..end]).into_owned());
            if k.shape == Shape::Names {
                k.log.list(&text);
                return Some(out);
            }
            out.extend(k.log.json(&text, crate::hook::now()));
            k.read += end as u64;
            if (b.len() as u64) < AT_ONCE {
                return Some(out);
            }
            f.seek(SeekFrom::Start(k.read)).ok()?;
        }
    }
}
