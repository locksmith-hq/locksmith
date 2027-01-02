//! Secrets that were read, and where they may have gone.

use super::*;

impl Sink {
    /// Follows which programs are the Locksmith app itself, and gives the row that says so.
    pub(super) fn is_ours(&mut self, root: u32, row: &Row) -> Option<Row> {
        let o = self.open.get_mut(&root)?;
        match &row.act {
            Act::Start { child } => drop(o.ours.remove(child)),
            Act::End { .. } => drop(o.ours.remove(&row.pid)),
            // The second one when it was opened by the user, or by `open`: the system starts it then, not the agent.
            Act::Program { path }
            | Act::PickedUp {
                program: path,
                followed: true,
                ..
            } => {
                o.ours.remove(&row.pid);
                // Of this very start: a number is used again, and a program can turn into another one.
                let code = self.origins.get(&(row.pid, row.t))?.app.as_ref()?;
                if (self.app)(path, code) {
                    o.ours.insert(row.pid, path.clone());
                    let act = Act::Ours { path: path.clone() };
                    return Some(Row { act, ..row.clone() });
                }
            }
            _ => {}
        }
        None
    }

    /// Follows which program had a secret, and gives the row to add when one of these reaches a site.
    pub(super) fn may_send(&mut self, root: u32, row: &Row) -> Option<Act> {
        let o = self.open.get_mut(&root).filter(|_| self.blind)?;
        match &row.act {
            Act::Start { child } => o.maybe.started(row.pid, *child, row.t),
            Act::Args { args } => {
                let given = o.contents.told_in(args);
                o.maybe.given(row.pid, given);
            }
            Act::End { .. } => o.maybe.ended(row.pid, row.t),
            // The first time it is told, which `row` hears of. A program that runs for long reads its file again.
            Act::Read { path } if o.secrets.contains(&(row.pid, path.clone(), false)) => {
                o.maybe.read(row.pid, row.t, path);
            }
            // What the agent itself reads goes to its model, as the conversation shows. Our own app sends none.
            Act::Connect { to, proto, host } | Act::Send { to, proto, host }
                if row.pid != root && !o.ours.contains_key(&row.pid) && is_site(to, proto) =>
            {
                let site = if host.is_empty() { to } else { host };
                let (mut holds, mut secrets) = o.maybe.reaches(root, row.pid, row.t, site);
                holds.retain(|f| !its_own(f, site));
                secrets.retain(|s| !its_own(&s.from, site));
                for f in &holds {
                    secrets.extend(o.contents.told_from(f));
                }
                holds.extend(secrets.iter().map(|s| s.from.clone()));
                holds.sort();
                holds.dedup();
                return (!holds.is_empty()).then(|| Act::MaySend {
                    to: to.clone(),
                    host: host.clone(),
                    holds,
                    secrets,
                });
            }
            _ => {}
        }
        None
    }

    /// Follows which program is which, and gives the row to add when this one read a secret.
    pub(super) fn secret(&mut self, root: u32, row: &mut Row) -> Option<Row> {
        let o = self.open.get_mut(&root)?;
        let (mut known, mut temporary, mut own) = (false, false, false);
        if let Act::Read { path } = &row.act {
            known = is_secret(path, o.contents.found_in(path));
            // A project can be in such a folder, and its files are no temporary ones.
            let project =
                !o.folder.as_os_str().is_empty() && Path::new(path).starts_with(&o.folder);
            temporary = !known
                && !project
                && is_temporary(path)
                && (o.copies.holds(path)
                    || o.contents.surely(path)
                        && (from_elsewhere(&o.contents.left_in(path, &[])) || !of_a_clone(path)));
            // A test writes a made-up `.env` and reads it: a program learns nothing from what it wrote itself.
            own = !project
                && o.made.get(path) == Some(&row.pid)
                && !o.copies.holds(path)
                && !from_elsewhere(&o.contents.left_in(path, &[]));
        }
        let program = o.programs.get(&row.pid);
        o.copies
            .follow(row.pid, program, &row.act, known || temporary);
        match &mut row.act {
            Act::Start { child } => {
                if let Some(p) = o.programs.get(&row.pid).cloned() {
                    o.programs.insert(*child, p);
                }
            }
            Act::Program { path } => o.programs.entry(row.pid).or_default().started(path),
            Act::Args { args } => o.programs.entry(row.pid).or_default().args(args),
            Act::End { .. } => {
                o.programs.remove(&row.pid);
                // What was refused is the whole agent's, and calls that came to nothing are told after its end.
                o.secrets.retain(|s| s.2 || s.0 != row.pid);
            }
            // From the kernel, which does not know the program.
            Act::SecretRead { program, .. } => {
                if let Some(p) = o.programs.get(&row.pid) {
                    p.name().clone_into(program);
                }
            }
            // It looks for keys left in files, and shows them to the user.
            Act::Read { .. } if o.ours.contains_key(&row.pid) => {}
            Act::Read { path } if known || temporary => {
                o.asked.retain(|a| a.path != *path);
                let program = o.programs.get(&row.pid);
                if own
                    || program.is_some_and(|p| p.signs_in_with(path))
                    || row.pid == root && agent_signs_in_with(&o.agent, path)
                    || o.secrets.len() >= REMEMBERED
                    || !o.secrets.insert((row.pid, path.clone(), false))
                {
                    return None;
                }
                let act = Act::SecretRead {
                    path: path.clone(),
                    program: program.map_or_else(String::new, |p| p.name().to_owned()),
                    refused: false,
                    by: String::new(),
                    session: String::new(),
                    temporary,
                };
                return Some(Row { act, ..row.clone() });
            }
            _ => {}
        }
        None
    }

    /// The files with secrets that a process made and that nothing was told of before its end: a system that copies a file
    /// at once tells of no writing.
    pub(super) fn unsaid(&mut self, root: u32, row: &Row) -> Vec<Row> {
        let Some(o) = self.open.get_mut(&root) else {
            return vec![];
        };
        let mut out = vec![];
        for path in o.copies.made_by(row.pid) {
            if self
                .open
                .get(&root)
                .is_some_and(|o| o.left.contains_key(&path))
            {
                continue;
            }
            let saved = Act::Saved { path, size: None };
            let text = self.held(root, row.pid, row.t, &saved);
            out.extend(text.map(|act| Row { act, ..row.clone() }));
            if let Act::Saved { path, .. } = &saved {
                out.extend(self.left(root, row, path));
            }
        }
        out
    }

    /// The row that says which secrets are in this temporary file, when there are some that it was not told of before.
    pub(super) fn left(&mut self, root: u32, row: &Row, path: &str) -> Vec<Row> {
        let Some(o) = self.open.get_mut(&root) else {
            return vec![];
        };
        let over = matches!(row.act, Act::Delete { .. });
        let had = if over { o.left.remove(path) } else { None };
        let made = if over {
            o.made.remove(path).is_some()
        } else {
            o.made.contains_key(path)
        };
        let project = !o.folder.as_os_str().is_empty() && Path::new(path).starts_with(&o.folder);
        if project || !made || o.ours.contains_key(&row.pid) {
            return vec![];
        }
        let mut secrets = o.contents.left_in(path, o.copies.sources(path));
        if let Some(told) = had.as_ref().or(o.left.get(path)) {
            secrets.retain(|s| !told.contains(&unplaced(s)));
        }
        if secrets.is_empty() || o.left.len() >= REMEMBERED {
            return vec![];
        }
        // Remembered also when it is not told: once the clone is deleted, nobody can say that it was one.
        let example = !from_elsewhere(&secrets) && of_a_clone(path);
        if !over {
            let told = o.left.entry(path.to_owned()).or_default();
            told.extend(secrets.iter().map(unplaced));
        }
        if example {
            return vec![];
        }
        let program = o.programs.get(&row.pid);
        let act = Act::LeftSecrets {
            path: path.to_owned(),
            program: program.map_or_else(String::new, |p| p.name().to_owned()),
            secrets,
        };
        vec![Row { act, ..row.clone() }]
    }

    /// Remembers a call to read a secret, and says so when its answer is that it did not work.
    pub(super) fn asks(&mut self, root: u32, row: &Row) {
        let Some(o) = self.open.get_mut(&root) else {
            return;
        };
        match &row.act {
            Act::Call {
                session,
                id,
                tool,
                asks,
                ..
            } => {
                for path in asked_for(tool, asks) {
                    // Relative names start in the agent's folder, as far as anybody can say.
                    let full = o.folder.join(path);
                    // Asking for one that is not there is no try to read a secret.
                    if o.asked.len() < 100 && full.symlink_metadata().is_ok() {
                        o.asked.push(Asked {
                            t: row.t,
                            pid: row.pid,
                            ppid: row.ppid,
                            session: session.clone(),
                            id: id.clone(),
                            path: full.to_string_lossy().into_owned(),
                        });
                    }
                }
            }
            Act::Answer {
                session, id, ok, ..
            } => {
                let of: Vec<_> = o
                    .asked
                    .extract_if(.., |a| a.session == *session && a.id == *id)
                    .collect();
                if *ok == Some(false) {
                    self.tried(root, of);
                }
            }
            _ => {}
        }
    }

    /// Locksmith's hook refused this before anything ran, so the agent itself did it. Trying again is the same try, and
    /// the call that comes to nothing after it is no other one.
    pub(super) fn blocked(&mut self, root: u32, row: Row) {
        let Act::SecretRead { path, session, .. } = row.act else {
            return;
        };
        let Some(o) = self.open.get_mut(&root) else {
            return;
        };
        // In another conversation it is another try.
        let tried = (root, format!("{path}\0{session}"), true);
        if o.secrets.len() >= REMEMBERED || !o.secrets.insert(tried) {
            return;
        }
        o.secrets.insert((root, path.clone(), true));
        let act = Act::SecretRead {
            path,
            program: String::new(),
            refused: true,
            by: "Locksmith".into(),
            session,
            temporary: false,
        };
        self.put(
            root,
            Row {
                t: row.t,
                pid: root,
                ppid: 0,
                linked: false,
                act,
            },
        );
    }

    /// Says who refused what: the guard, when it told so, or else the system. With `over` nothing more is waited for.
    pub(super) fn by_whom(&mut self, over: bool) {
        let now = now();
        self.guard.read(now);
        let denied = std::mem::take(&mut self.denied);
        // By name first, so that a file which the system refused is not taken for another one of the same process.
        for (_, row) in &denied {
            if let Act::SecretRead { path, .. } = &row.act {
                self.guard.name(row.pid, row.t, path);
            }
        }
        for (root, mut row) in denied {
            let (t, pid) = (row.t, row.pid);
            let Act::SecretRead { path, by, .. } = &mut row.act else {
                continue;
            };
            if let Some(first) = self.guard.refused(pid, t, path) {
                *path = first;
                "Locksmith".clone_into(by);
            } else if !over && now.saturating_sub(t) < TOLD {
                self.denied.push((root, row));
                continue;
            } else if !is_secret(path, None) {
                continue;
            }
            self.put(root, row);
        }
        for (root, running) in std::mem::take(&mut self.leaving) {
            self.end(root, running);
        }
    }

    /// These calls came to nothing.
    pub(super) fn tried(&mut self, root: u32, asked: Vec<Asked>) {
        for a in asked {
            let Some(o) = self.open.get_mut(&root) else {
                return;
            };
            if !o.secrets.insert((root, a.path.clone(), true)) {
                continue;
            }
            let act = Act::SecretRead {
                path: a.path,
                program: String::new(),
                refused: true,
                by: String::new(),
                session: String::new(),
                temporary: false,
            };
            self.put(
                root,
                Row {
                    t: a.t,
                    pid: a.pid,
                    ppid: a.ppid,
                    linked: false,
                    act,
                },
            );
        }
    }

    /// The calls that nothing came of in time.
    pub(super) fn overdue(&mut self, now: u64) {
        let mut over = vec![];
        for (root, o) in &mut self.open {
            let late = |a: &mut Asked| now.saturating_sub(a.t) > ANSWERED;
            let late: Vec<_> = o.asked.extract_if(.., late).collect();
            if !late.is_empty() {
                over.push((*root, late));
            }
        }
        for (root, late) in over {
            self.tried(root, late);
        }
    }

    /// The row that says which conversation a program works on from here, when this one shows that it is another than
    /// before. Several sources tell of it, some of them late.
    pub(super) fn goes_to(&mut self, root: u32, row: &Row) -> Option<Row> {
        let (agent, session, pid) = match &row.act {
            Act::Session { agent, session } => (agent, session, row.pid),
            Act::Call {
                agent,
                session,
                source: Source::Hook,
                ..
            }
            | Act::Prompt { agent, session, .. }
            | Act::Reply { agent, session, .. } => (agent, session, row.ppid),
            _ => return None,
        };
        let o = self.open.get_mut(&root)?;
        // A hook may be started through a shell.
        let known = o.sessions.contains_key(&pid) || matches!(row.act, Act::Session { .. });
        let pid = if known { pid } else { root };
        if session.is_empty() || o.sessions.len() >= 1000 {
            return None;
        }
        let told = o.sessions.values().any(|s| s.1 == *session);
        match o.sessions.get_mut(&pid) {
            Some(s) if s.1 == *session => {
                s.0 = s.0.max(row.t);
                return None;
            }
            // It worked on that one before.
            Some(s) if s.0 > row.t => return None,
            // Another program of the agent told of it, which does the work.
            None if told => return None,
            _ => {}
        }
        o.sessions.insert(pid, (row.t, session.clone()));
        o.titles.entry(session.clone()).or_default();
        let act = Act::Session {
            agent: agent.clone(),
            session: session.clone(),
        };
        Some(Row {
            pid,
            ppid: if pid == row.pid { row.ppid } else { 0 },
            linked: false,
            act,
            t: row.t,
        })
    }
}
