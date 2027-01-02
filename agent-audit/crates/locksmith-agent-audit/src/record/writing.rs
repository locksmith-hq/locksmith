//! Writing the recordings, closing them, and making room for new ones.

use super::*;

impl Sink {
    pub(super) fn put(&mut self, root: u32, row: Row) {
        if let Some(says) = self.goes_to(root, &row) {
            self.write(root, says);
        }
        if !matches!(row.act, Act::Session { .. }) {
            self.write(root, row);
        }
    }

    fn write(&mut self, root: u32, mut row: Row) {
        if let Some(o) = self.open.get_mut(&root) {
            o.contents.row(&mut row.act);
            self.shared.did(root, &row);
            match &row.act {
                Act::PickedUp { followed: true, .. } => {
                    o.picked_up.insert(row.pid, row.act.clone());
                }
                Act::Start { child } => {
                    if let Some(of) = o.picked_up.get(&row.pid).cloned() {
                        o.picked_up.insert(*child, of);
                    }
                }
                Act::End { .. } => drop(o.picked_up.remove(&row.pid)),
                _ => {}
            }
            if let Err(e) = o.out.put(row) {
                self.failed = Some(e);
            }
        }
    }

    /// A file that a program of this agent named, when the account that sees the recording may read it.
    pub(super) fn reads(&self, root: u32, pid: u32, path: &Path) -> Option<std::fs::File> {
        let whose = self.open.get(&root)?.whose.as_ref()?;
        safe::named_by(pid, path, whose, self.there).ok()
    }

    /// What the file of this row holds now. The recorder opens it a moment after the agent did, so a file that is gone
    /// by then has only its name in the recording.
    pub(super) fn held(&mut self, root: u32, pid: u32, t: u64, act: &Act) -> Option<Act> {
        let (of, path) = match act {
            Act::Read { path } => ("read", path),
            Act::Saved { path, .. } => ("saved", path),
            // Many programs write a file under another name first, to never leave half of one.
            Act::Rename { from, path } => {
                let missed = self
                    .missed
                    .iter()
                    .rposition(|m| m.0 == root && m.1 == *from);
                if let Some(o) = self.open.get_mut(&root) {
                    o.contents.renamed(from, path);
                }
                self.missed.remove(missed?);
                ("saved", path)
            }
            _ => return None,
        };
        if !self.keep.contents || routine(path) {
            return None;
        }
        // A program that goes through very many files must not keep the recorder from everything else.
        let many = |n: &Names| n.project.len() >= keep::NAMED || n.others.len() >= keep::NAMED;
        let of_it = self.open.get(&root).and_then(|o| o.named.get(&pid));
        let most = match of_it.is_some_and(|n| many(&n.changed) || many(&n.read)) {
            true => LOOK,
            false => FILE,
        };
        let file = self.reads(root, pid, Path::new(path));
        let Some((bytes, size, changed)) = file.as_ref().and_then(|f| beginning(f, most)) else {
            if of == "saved" {
                // Most are only deleted again, so the newest are kept.
                if self.missed.len() >= 1000 {
                    self.missed.pop_front();
                }
                self.missed.push_back((root, path.clone()));
            }
            return None;
        };
        // A file is empty for a moment before it is written again, and has its old time then. So nothing found is not
        // told as what the agent read.
        if of == "read" && bytes.is_empty() {
            return None;
        }
        let o = self.open.get_mut(&root)?;
        let copy = o.copies.holds(path);
        let mut act = o.contents.file(of, path, &bytes, size, copy)?;
        if let Act::Content { later, .. } = &mut act {
            // The system may note the time of saving a little after it told of it. And Linux's clock for files is up to
            // 10 ms behind, so what an agent read and changed at once may be either text: that is said too.
            *later = if of == "saved" {
                changed > t + 20_000_000
            } else {
                changed + 10_000_000 > t
            };
        }
        Some(act)
    }

    /// A name and its address, from a platform that says both.
    #[cfg(any(test, not(target_os = "linux")))]
    pub fn learn(&mut self, name: &str, ip: std::net::IpAddr) {
        self.wire.learn(name, ip);
    }

    /// Something was sent or received.
    pub fn piece(&mut self, p: Piece) {
        let (t, root, pid, ppid) = (p.t, p.root, p.pid, p.ppid);
        if let Some(name) = self.wire.take(p) {
            let act = Act::Lookup { name };
            self.put(
                root,
                Row {
                    t,
                    pid,
                    ppid,
                    linked: false,
                    act,
                },
            );
        }
        if self.wire.full() {
            self.tell(t, None);
        }
    }

    /// Deletes finished recordings that are too old, then the oldest while they take too much room. Of those, the ones that
    /// the server has go first, then the ones that are only here, and last the ones it is still to get.
    pub(super) fn tidy(&mut self, now: u64) -> std::io::Result<()> {
        const HOUR: u64 = 3_600_000_000_000;
        if self.packing.as_ref().is_some_and(|p| !p.is_finished()) {
            return Ok(());
        }
        // Once they are, what still takes too much room goes.
        let packed = self.packing.take().is_some();
        if !packed && now.saturating_sub(self.tidied) < HOUR {
            return Ok(());
        }
        self.tidied = now;
        let server = send::Server::read(&self.folder);
        // What the server has is known a moment after the start. Without an answer, room is made all the same.
        let unknown = server.is_some()
            && !send::knows(&self.folder)
            && now.saturating_sub(self.started) < HOUR / 6;
        if unknown {
            self.tidied = now.saturating_sub(HOUR - HOUR / 60);
        }
        let mut all = vec![];
        for f in std::fs::read_dir(&self.folder)? {
            let (path, m) = match f.and_then(|f| Ok((f.path(), f.metadata()?))) {
                Ok(f) => f,
                Err(_) => continue,
            };
            // They begin with a date. Another recorder may write one of them now.
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            let ours = m.is_file()
                && name.ends_with(".jsonl")
                && name.starts_with(|c: char| c.is_ascii_digit());
            let ending = self.ending.iter().any(|e| e.0 == path);
            if ours && !ending && !self.open.values().any(|o| o.path == path) && !in_use(&path) {
                let t = m.modified()?.duration_since(std::time::UNIX_EPOCH);
                let t = t.map_or(0, |t| t.as_nanos() as u64);
                let old = now.saturating_sub(t) > self.keep.days * 24 * HOUR;
                let copy = send::copy(server.as_ref(), &path, m.len());
                all.push((!old, copy, t, pack::room(&m), path));
            }
        }
        all.sort();
        #[cfg(target_os = "macos")]
        if self.packs && !packed {
            let loose = |f: &&(bool, send::Copy, u64, u64, PathBuf)| {
                let m = std::fs::metadata(&f.4);
                f.0 && now.saturating_sub(f.2) > HOUR && m.is_ok_and(|m| !pack::is_packed(&m))
            };
            let loose: Vec<_> = all.iter().filter(loose).map(|f| f.4.clone()).collect();
            if !loose.is_empty() {
                self.packing = Some(std::thread::spawn(move || pack::all(&loose)));
                return Ok(());
            }
        }
        let open: u64 = self.open.values().map(|o| o.out.size()).sum();
        #[cfg(unix)]
        let open = open + crate::index::room(&self.folder);
        let mut room = open + all.iter().map(|f| f.3).sum::<u64>();
        // An agent that wrote a lot makes room itself, so that it does not push out everybody else's recordings.
        let most = self.keep.megabytes << 20;
        let mut of_agent: HashMap<String, u64> = HashMap::new();
        let open = self
            .open
            .values()
            .map(|o| (agent_in(&o.path), o.out.size()));
        for (agent, size) in open.chain(all.iter().map(|f| (agent_in(&f.4), f.3))) {
            *of_agent.entry(agent).or_default() += size;
        }
        while let Some((recent, copy, ..)) = all.first() {
            if *recent && (unknown || room <= most) {
                break;
            }
            // Of those that can go now, which are sorted by age.
            let alike = all.iter().take_while(|f| (&f.0, &f.1) == (recent, copy));
            let large = alike
                .enumerate()
                .map(|(at, f)| (of_agent[&agent_in(&f.4)], std::cmp::Reverse(at)))
                .filter(|(size, _)| *recent && *size > most / 4)
                .max();
            let (_, _, _, size, path) = all.remove(large.map_or(0, |(_, at)| at.0));
            if let Some(of) = of_agent.get_mut(&agent_in(&path)) {
                *of -= size;
            }
            let noted = server.is_none() || send::deleting(&path).is_ok();
            std::fs::remove_file(&path)?;
            // The disk was full, and now there is room.
            if !noted && let Err(e) = send::deleting(&path) {
                eprintln!("Not noted that {} is deleted: {e}", path.display());
            }
            room -= size;
            eprintln!("Deleted the old recording {}", path.display());
            #[cfg(unix)]
            crate::index::wake();
        }
        Ok(())
    }

    /// The connections that went quiet, or all of a program that ended.
    pub(super) fn tell(&mut self, now: u64, ended: Option<u32>) {
        for x in self.wire.told(now, ended) {
            let Some(o) = self.open.get_mut(&x.root) else {
                continue;
            };
            let of = if x.received { "received" } else { "sent" };
            let calls = if x.data.is_empty() || o.models.len() >= 1000 {
                vec![]
            } else {
                let since = o.since;
                let new = || Calls::new(&o.agent, x.pid, since);
                let calls = o.models.entry(x.pid).or_insert_with(new);
                calls.take(x.t, x.of, &x.data)
            };
            // The name of the other side is no content, and all there is where only the first packet is seen.
            let act = if x.sealed && x.first && !x.received && !x.host.is_empty() {
                Some(Act::Connect {
                    to: x.to,
                    proto: "tls".into(),
                    host: x.host,
                })
            } else {
                let kept = self.keep.contents;
                kept.then(|| o.contents.wire(of, &x.name, &x.data, x.size))
            };
            let row = |t, act| Row {
                t,
                pid: x.pid,
                ppid: x.ppid,
                linked: false,
                act,
            };
            let all = act.map(|a| (x.t, a)).into_iter().chain(calls);
            for r in all.map(|(t, act)| row(t, act)).collect::<Vec<_>>() {
                self.put(x.root, r);
            }
        }
    }

    /// Something was lost, and nobody can say whose it was: every open recording says so.
    pub fn gap(&mut self, lost: u64) {
        let t = now();
        for root in self.open.keys().copied().collect::<Vec<_>>() {
            self.row(
                root,
                Row {
                    t,
                    pid: 0,
                    ppid: 0,
                    linked: false,
                    act: Act::Gap { lost },
                },
            );
        }
    }

    pub fn end(&mut self, root: u32, still_running: u64) {
        self.missed.retain(|m| m.0 != root);
        // Closed by `by_whom`, when it is known who refused the last ones.
        if self.denied.iter().any(|d| d.0 == root) {
            self.leaving.push((root, still_running));
            return;
        }
        self.finish(root, still_running);
    }

    pub(super) fn finish(&mut self, root: u32, still_running: u64) {
        let left = self
            .open
            .get_mut(&root)
            .map(|o| std::mem::take(&mut o.asked));
        self.tried(root, left.unwrap_or_default());
        self.many(root, |_, _| true);
        self.sessions(root, true);
        self.shared.ended(root, self.handled);
        if let Some(mut o) = self.open.remove(&root) {
            match o.out.finish(still_running) {
                Ok(last) if o.out.full() => {
                    self.ending.push((o.path, last, o.out, o.user.clone()));
                }
                Ok(last) => {
                    if let Err(e) = o.out.sync() {
                        self.failed = Some(e);
                    }
                    self.done.push((o.path, last));
                }
                Err(e) => self.failed = Some(e),
            }
            #[cfg(unix)]
            crate::index::news(&o.user);
        }
    }

    /// A recording that somebody changed, or that the server takes no more of, is over: what comes after would be on this
    /// computer only, and in a file that is known to have been touched. So the agent gets a new one at once. So does one
    /// whose recording is very long: only finished ones can be deleted when they take too much room.
    fn again(&mut self) {
        let longest = LONGEST.min((self.keep.megabytes << 20) / 4);
        let mut over = vec![];
        for (root, o) in &self.open {
            let name = o.path.file_name().unwrap_or_default().to_string_lossy();
            let touched = !o.out.intact(&o.path);
            if touched {
                send::replaced(&o.path);
            }
            let long = o.out.size() > longest;
            if touched || long || send::no_more(&name) {
                eprintln!("{name}: this recording is over. A new one goes on from here");
                if long {
                    self.tidied = 0;
                }
                // Never the name of the old one, which the server has closed.
                over.push((*root, o.agent.clone(), now().max(o.began + 1_000_000_000)));
            }
        }
        for (root, agent, t) in over {
            let sessions = self.open.get_mut(&root);
            // The new one says again what each conversation is called.
            let (sessions, titles) = sessions.map_or_else(Default::default, |o| {
                (
                    std::mem::take(&mut o.sessions),
                    std::mem::take(&mut o.titles),
                )
            });
            // A secret the agent read before is still one.
            let known = self.open.get_mut(&root).map(|o| {
                (
                    std::mem::take(&mut o.contents),
                    std::mem::take(&mut o.programs),
                    std::mem::take(&mut o.asked),
                    o.whose.clone(),
                    (std::mem::take(&mut o.logs), std::mem::take(&mut o.models)),
                    (
                        std::mem::take(&mut o.ours),
                        std::mem::take(&mut o.copies),
                        std::mem::take(&mut o.left),
                        std::mem::take(&mut o.made),
                    ),
                )
            });
            let picked_up = self.open.get_mut(&root);
            let picked_up =
                picked_up.map_or_else(BTreeMap::new, |o| std::mem::take(&mut o.picked_up));
            self.finish(root, 1);
            self.begin(root, &agent, t);
            // Or what these programs do next would look like the agent's own. What they did since `handled` is still to come.
            let since = if self.handled == 0 {
                t
            } else {
                t.min(self.handled)
            };
            for (pid, act) in picked_up {
                self.put(
                    root,
                    Row {
                        t: since,
                        pid,
                        ppid: 0,
                        linked: true,
                        act,
                    },
                );
            }
            if let (Some(o), Some(known)) = (self.open.get_mut(&root), known) {
                o.titles = titles
                    .into_keys()
                    .map(|id| (id, Named::default()))
                    .collect();
                (
                    o.contents,
                    o.programs,
                    o.asked,
                    o.whose,
                    (o.logs, o.models),
                    (o.ours, o.copies, o.left, o.made),
                ) = known;
                let ours: Vec<_> = (o.ours.iter())
                    .map(|(pid, path)| (*pid, path.clone(), o.picked_up.contains_key(pid)))
                    .collect();
                for (pid, path, linked) in ours {
                    let act = Act::Ours { path };
                    self.put(
                        root,
                        Row {
                            t: since,
                            pid,
                            ppid: 0,
                            linked,
                            act,
                        },
                    );
                }
            }
            // The new one says what the agent is in the middle of.
            let says = |(pid, (_, session))| {
                let agent = agent.clone();
                (pid, Act::Session { agent, session })
            };
            let mut middle: Vec<_> = sessions.into_iter().map(says).collect();
            let logs = self
                .open
                .get(&root)
                .into_iter()
                .flat_map(|o| o.logs.values());
            middle.extend(logs.filter_map(|k| Some((k.pid, k.log.now()?))));
            for (pid, act) in middle {
                self.put(
                    root,
                    Row {
                        t,
                        pid,
                        ppid: 0,
                        linked: false,
                        act,
                    },
                );
            }
        }
    }

    /// The files that can be finished now that there is room, and a word when the disk is full or no longer is.
    fn room(&mut self) -> std::io::Result<()> {
        let mut wait = vec![];
        for (path, last, mut out, user) in std::mem::take(&mut self.ending) {
            out.flush()?;
            if out.full() {
                wait.push((path, last, out, user));
            } else {
                self.done.push((path, last));
                #[cfg(unix)]
                crate::index::news(&user);
            }
        }
        self.ending = wait;
        let full = !self.ending.is_empty() || self.open.values().any(|o| o.out.full());
        if full != self.full {
            self.full = full;
            eprintln!(
                "{}",
                if full {
                    "The disk is full: what agents do is kept in memory until there is room"
                } else {
                    "The disk has room again: everything that waited is written"
                }
            );
        }
        Ok(())
    }

    /// At the very end. What still waits for room is lost after this, so that must not look like success.
    pub fn close(&mut self) -> Result<(), Fail> {
        let began = std::time::Instant::now();
        while !self.denied.is_empty() && began.elapsed() < std::time::Duration::from_secs(1) {
            self.by_whom(false);
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        self.by_whom(true);
        for _ in 0..50 {
            self.flush()?;
            if self.ending.is_empty() {
                return Ok(());
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        let names: Vec<_> = self
            .ending
            .iter()
            .map(|e| e.0.display().to_string())
            .collect();
        Err(format!(
            "the disk is full, so the end is missing of {}",
            names.join(", ")
        )
        .into())
    }

    /// Whether the recorder has to end, because the user quit the app (`quit.rs`).
    #[cfg(unix)]
    pub fn quits(&self, an_agent_runs: bool, of_an_agent: impl Fn(u32) -> bool) -> bool {
        crate::quit::turn(&self.folder, self.handled, an_agent_runs, of_an_agent)
    }

    /// After each batch. A disk that cannot be written must stop the recorder with an error, not leave a file that
    /// looks complete. A full one is waited for.
    pub fn flush(&mut self) -> Result<(), Fail> {
        #[cfg(unix)]
        crate::index::handled(self.handled);
        self.tell(now(), None);
        self.overdue(now());
        self.by_whom(false);
        if now().saturating_sub(self.looked) > LOOKED {
            self.looked = now();
            let all: Vec<u32> = self.open.keys().copied().collect();
            all.into_iter().for_each(|root| self.sessions(root, false));
        }
        let of_before = now().saturating_sub(TOLD_TOGETHER);
        for root in self.open.keys().copied().collect::<Vec<_>>() {
            self.many(root, |_, of| {
                of.since < of_before || of.names.len() > MOST_LISTED
            });
        }
        self.tidy(now())?;
        let sync = now().saturating_sub(self.synced) > SYNCED;
        if sync {
            self.synced = now();
        }
        for o in self.open.values_mut() {
            o.out.flush()?;
            if sync {
                o.out.sync()?;
            }
            // What the guard refused is in here too: its rows go in the recording like any other.
            #[cfg(unix)]
            if o.out.written() > o.heard_of {
                o.heard_of = o.out.written();
                crate::index::news(&o.user);
            }
        }
        self.room()?;
        self.again();
        match self.failed.take() {
            Some(e) => Err(format!("could not write the recording: {e}").into()),
            None => Ok(()),
        }
    }
}
