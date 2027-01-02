//! Turning what happened into the lines of a recording.

use super::*;

impl Sink {
    pub fn row(&mut self, root: u32, mut row: Row) {
        #[cfg(target_os = "macos")]
        crate::leave::agent_did(&row.act);
        let app = self.is_ours(root, &row);
        if let Some(o) = self.open.get_mut(&root) {
            match &row.act {
                Act::Start { child } => {
                    match o.calls.get(&row.pid).cloned() {
                        Some(id) => o.calls.insert(*child, id),
                        None => o.calls.remove(child),
                    };
                }
                Act::ForCall { id } => {
                    if o.calls.insert(row.pid, id.clone()).as_ref() == Some(id) {
                        return;
                    }
                }
                Act::End { .. } => _ = o.calls.remove(&row.pid),
                Act::Create { path } | Act::OpenWrite { path } | Act::Saved { path, .. }
                    if is_temporary(path)
                        && (o.made.len() < REMEMBERED || o.made.contains_key(path)) =>
                {
                    let new = matches!(row.act, Act::Create { .. });
                    let alone = new || o.made.get(path) == Some(&row.pid);
                    o.made.insert(path.clone(), if alone { row.pid } else { 0 });
                }
                Act::Rename { from, path } => {
                    let made = o.made.remove(from);
                    let made = made.or_else(|| is_secret(from, None).then_some(0));
                    if let Some(by) = made.filter(|_| is_temporary(path)) {
                        o.made.insert(path.clone(), by);
                    } else if let Some(by) = o.made.get_mut(path) {
                        // Another file is there now, which that process did not write.
                        *by = 0;
                    }
                }
                _ => {}
            }
        }
        match &mut row.act {
            Act::Connect { to, host, .. } | Act::Send { to, host, .. } => {
                if let Some(h) = self.wire.host(to) {
                    h.clone_into(host);
                }
            }
            // Before the row of its end.
            Act::End { .. } => self.tell(row.t, Some(row.pid)),
            // The guard knows the file by its first name, so the name says nothing yet.
            Act::SecretRead { .. } if self.guard.runs() && self.denied.len() < REMEMBERED => {
                self.secret(root, &mut row);
                self.denied.push((root, row));
                return;
            }
            Act::SecretRead { path, .. } if !is_secret(path, None) => return,
            _ => {}
        }
        self.kept(root, &row);
        let row_path = match &row.act {
            Act::Saved { path, .. } if is_calls(path) => Some(path.clone()),
            _ => None,
        };
        // What the app reads is not told, but its secrets are taken out of the recording and looked for in what is sent.
        let ours = self
            .open
            .get(&root)
            .is_some_and(|o| o.ours.contains_key(&row.pid));
        let quiet = ours && matches!(row.act, Act::Read { .. });
        // First, because one in which secrets are found is told by name.
        let mut held = self.held(root, row.pid, row.t, &row.act);
        let counted = self.counted(root, &row);
        if counted && held.take().is_some() {
            // Its text is told when the file is told by name later.
            if let (Some(o), Some(path)) = (self.open.get_mut(&root), row.act.path()) {
                o.contents.untold(path);
            }
        }
        let held = held.filter(|_| !quiet);
        let (t, pid, ppid, linked) = (row.t, row.pid, row.ppid, row.linked);
        // Before its file is forgotten, or the process that made it.
        let left = match &row.act {
            Act::Delete { path } => {
                let left = self.left(root, &row, path);
                if let Some(o) = self.open.get_mut(&root) {
                    o.contents.gone(path);
                }
                left
            }
            Act::End { .. } => self.unsaid(root, &row),
            _ => vec![],
        };
        for r in left {
            self.put(root, r);
        }
        let may = self.may_send(root, &row);
        let secret = self.secret(root, &mut row);
        let left = match &row.act {
            Act::Rename { from, path } => {
                if let Some(o) = self.open.get_mut(&root)
                    && let Some(told) = o.left.remove(from).filter(|_| is_temporary(path))
                {
                    o.left.insert(path.clone(), told);
                }
                self.left(root, &row, path)
            }
            Act::Read { path } | Act::Saved { path, .. } => self.left(root, &row, path),
            _ => vec![],
        };
        if let Act::End { .. } = row.act {
            self.many(root, |pid, _| pid == row.pid);
            if let Some(o) = self.open.get_mut(&root) {
                o.named.remove(&row.pid);
                o.many.retain(|(pid, _), _| *pid != row.pid);
            }
        }
        if !counted {
            self.put(root, row);
        }
        for r in left {
            self.put(root, r);
        }
        if let Some(r) = app {
            self.put(root, r);
        }
        if let Some(r) = secret {
            if let (true, Act::SecretRead { path, .. }, Some(o)) =
                (self.blind, &r.act, self.open.get_mut(&root))
            {
                o.maybe.read(r.pid, r.t, path);
            }
            self.put(root, r);
        }
        if let Some(act) = may {
            self.put(
                root,
                Row {
                    t,
                    pid,
                    ppid,
                    linked,
                    act,
                },
            );
        }
        let file = row_path.and_then(|p| self.reads(root, pid, Path::new(&p)));
        if let Some(f) = &file
            && let Some(o) = self.open.get_mut(&root)
            && let Some(told) = o.broken.take()
        {
            // This hook is the agent's, so its file is that of the agent's session.
            let between = o.since..o.began;
            for r in missed(f, between, told) {
                self.put(root, r);
            }
        }
        let calls = file.map_or_else(Vec::new, |f| calls(f, pid, t));
        if let Some(act) = held {
            self.put(
                root,
                Row {
                    t,
                    pid,
                    ppid,
                    linked,
                    act,
                },
            );
        }
        let last = calls.iter().map(|r| r.t).max();
        let before = match (self.open.get_mut(&root), last) {
            (Some(o), Some(last)) => {
                if o.told.len() > 10_000 {
                    o.told.clear();
                }
                o.told.insert(pid, last)
            }
            _ => None,
        };
        for mut r in calls {
            if before.is_none_or(|b| r.t > b) {
                // The hook has the clock of the computer, which the events of Windows only had when the recorder began.
                // The agent waits for its hook, so the call is not told too late.
                if cfg!(windows) || r.t > t {
                    r.t = t;
                }
                if matches!(r.act, Act::SecretRead { .. }) {
                    self.blocked(root, r);
                } else {
                    self.asks(root, &r);
                    self.put(root, r);
                }
            }
        }
    }

    /// Whether this is only counted, by folder: [`keep::lane`] says so, with what is known here of the file.
    fn counted(&mut self, root: u32, row: &Row) -> bool {
        let Some(o) = self.open.get_mut(&root) else {
            return false;
        };
        let of = keep::of(&row.act);
        let Some(path) = row.act.path().filter(|_| of != Of::Event) else {
            return false;
        };
        let from = match &row.act {
            Act::Rename { from, .. } => Some(from.as_str()),
            _ => None,
        };
        // Secrets were found in it, or it is where a temporary one with a copy of them went.
        let secret = |p: &str| {
            o.contents.found_in(p) == Some(true)
                || is_temporary(p)
                    && (o.left.contains_key(p)
                        || !o.contents.left_in(p, o.copies.sources(p)).is_empty())
        };
        let secret = secret(path) || from.is_some_and(secret);
        let names = o.named.entry(row.pid).or_default();
        if row.t.saturating_sub(names.since) > TOLD_TOGETHER {
            *names = ByName {
                since: row.t,
                ..ByName::default()
            };
        }
        let names = match of {
            Of::Read => &mut names.read,
            _ => &mut names.changed,
        };
        let had = |p: &str| names.project.contains(p) || names.others.contains(p);
        // One that was written under another name first is still that file.
        let named = had(path) || from.is_some_and(had);
        let names = match keep::is_of_project(path, &o.folder) {
            true => &mut names.project,
            false => &mut names.others,
        };
        let known = Known {
            secret,
            named,
            told: names.len(),
        };
        match keep::lane(&row.act, known) {
            Lane::Always => {
                // What a file with secrets is called now is told from here on too.
                if from.is_some() {
                    names.insert(path.to_owned());
                }
                return false;
            }
            // The recorder reads the tool calls from there.
            _ if is_calls(path) => return false,
            Lane::Named => {
                names.insert(path.to_owned());
                return false;
            }
            Lane::Counted => {}
        }
        let folder = counted_in(path, &o.folder);
        let many = o.many.entry((row.pid, folder)).or_default();
        if many.is_empty() {
            many.since = row.t;
        }
        (many.last, many.ppid, many.linked) = (row.t, row.ppid, row.linked);
        *match of {
            Of::Read => &mut many.read,
            Of::Deleted => &mut many.deleted,
            Of::Made => &mut many.files,
            Of::Changed | Of::Event => &mut many.other,
        } += 1;
        let did = match of {
            Of::Read => listed::READ,
            Of::Deleted => listed::DELETED,
            Of::Made => listed::MADE,
            Of::Changed | Of::Event => listed::CHANGED,
        };
        if of != Of::Read || o.listed.insert(hash(path)) {
            many.names.insert(listed::line(did, path));
        }
        if let Some(from) = from {
            many.names.insert(listed::line(listed::FROM, from));
        }
        true
    }

    /// Tells what was counted by [`Self::counted`] of those that this picks, by process and by what was counted.
    pub(super) fn many(&mut self, root: u32, which: impl Fn(u32, &Many) -> bool) {
        let Some(o) = self.open.get_mut(&root) else {
            return;
        };
        let mut rows = vec![];
        for ((pid, path), of) in &mut o.many {
            if of.is_empty() || !which(*pid, of) {
                continue;
            }
            let names = std::mem::take(&mut of.names).into_iter().collect();
            let mut names = listed::pack(names).into_iter();
            // The first has the numbers. More names than fit in it follow in rows of their own.
            let mut next = Some(names.next().unwrap_or_default());
            while let Some(some) = next {
                let act = Act::ManyFiles {
                    path: path.clone(),
                    files: std::mem::take(&mut of.files),
                    deleted: std::mem::take(&mut of.deleted),
                    other: std::mem::take(&mut of.other),
                    read: std::mem::take(&mut of.read),
                    names: some,
                };
                rows.push(Row {
                    t: of.last,
                    pid: *pid,
                    ppid: of.ppid,
                    linked: of.linked,
                    act,
                });
                next = names.next();
            }
        }
        rows.sort_by_key(|r| r.t);
        for r in rows {
            self.put(root, r);
        }
    }

    /// Remembers a file that may be an agent's own session: one that a program writes outside the project.
    fn kept(&mut self, root: u32, row: &Row) {
        match &row.act {
            Act::Create { path, .. } | Act::OpenWrite { path, .. } | Act::Saved { path, .. } => {
                let new = matches!(row.act, Act::Create { .. }) && logs::kept_in(path) == path;
                self.keeps(root, (row.pid, row.ppid), path, new);
            }
            // Written under another name first, as programs do with a file that they write anew.
            Act::Rename { path, .. } if logs::shape(path) == Some(Shape::Names) => {
                self.keeps(root, (row.pid, row.ppid), path, false);
            }
            _ => {}
        }
    }

    /// A program of this agent ran before the recorder did: the session it has open already was opened unseen.
    pub fn found(&mut self, root: u32, pid: u32, ppid: u32, it: Found) {
        if pid == root {
            if let Some(o) = self.open.get_mut(&root) {
                o.up = it.born;
            }
            self.goes_on(root, it.born);
        }
        for path in it.writes {
            self.keeps(root, (pid, ppid), &path, false);
        }
    }

    /// When the recorder was killed, what its system had not handed over yet is lost with it. The tool calls among that are
    /// not: the agent keeps its session, and the hooks their file. So this recording has those that the one before has not,
    /// and all of them when even the agent's start was among what was lost.
    fn goes_on(&mut self, root: u32, born: Option<u64>) {
        let (Some(o), Some(born)) = (self.open.get_mut(&root), born) else {
            return;
        };
        let Some((began, told)) = broken_off(&self.folder, &o.path, born, self.on_since) else {
            return;
        };
        let told = answered(told);
        o.since = began / 1_000_000 * 1_000_000;
        // What the hooks told is no reason to leave out what the session says: only that may know how a call ended.
        o.heard.extend(told.iter().filter_map(|r| match &r.act {
            Act::Call { id, source, .. } if *source == Source::Log => Some((id.clone(), false)),
            Act::Answer { id, source, .. } if *source == Source::Log => Some((id.clone(), true)),
            _ => None,
        }));
        o.broken = Some(told);
    }
}
