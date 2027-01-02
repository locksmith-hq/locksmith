//! One round over all recordings: what each still has to send.

use super::*;

impl Sender {
    /// Sends what did not arrive yet, and says how many rows that were.
    pub(super) fn round(&mut self, since: &str, ask: Ask) -> Result<u64, Fail> {
        // The plan can have changed since the last round, and then no line may leave this computer. So the server is asked
        // before the first one of each round, without any.
        let mut takes = !self.asked;
        if !self.asked {
            let (mut code, mut text) = ask(&format!("?from={since}&parts=true"), None)?;
            let parts = code == 200;
            if matches!(code, 400 | 422) {
                // A server from before it took parts does not know the word.
                (code, text) = ask(&format!("?from={since}"), None)?;
            }
            if code != 200 {
                return Err(refused(code, &text).into());
            }
            let known: serde_json::Value = serde_json::from_str(&text)?;
            // What is no longer there is sent anew, as all is that another kind of server gets.
            let other = std::mem::replace(&mut self.parts, parts) != parts;
            for (name, f) in &mut self.far {
                let all = known.as_array().into_iter().flatten();
                let has = all
                    .filter(|k| k["name"] == **name)
                    .find_map(|k| k["lines"].as_u64());
                if other || has.unwrap_or(0) != f.lines {
                    (f.lines, f.at, f.goes) = (0, None, false);
                    (f.looked, f.seen, f.picker) = (0, None, None);
                }
            }
            for k in known.as_array().into_iter().flatten() {
                let f = self
                    .far
                    .entry(k["name"].as_str().unwrap_or_default().into())
                    .or_default();
                f.lines = k["lines"].as_u64().unwrap_or(0);
                k["head"].as_str().unwrap_or("").clone_into(&mut f.head);
                f.goes |= f.lines > 0;
                f.ended = k["ended"].as_bool().unwrap_or(false) || !f.goes && f.ended;
                f.at = None;
                // Its file can be gone since a time when no recorder ran.
                let arrived = k["updated_at"].as_str().and_then(|t| {
                    OffsetDateTime::parse(t, &time::format_description::well_known::Rfc3339).ok()
                });
                f.changed = f.changed.or(arrived.map(SystemTime::from));
            }
            for name in std::mem::take(&mut self.stopped) {
                if !self.far.get(&name).is_some_and(|f| f.ended) {
                    self.cut.insert(name);
                }
            }
            self.asked = true;
            // It may be a newer one by now.
            self.packs = self.packs.filter(|p| *p);
        }
        let parts = self.parts;
        let ask: Ask = &mut |path: &str, body: Option<&[u8]>| {
            if body.is_some() && !takes {
                // While a server is replaced, the old one can still answer after the new one has started. So one that took
                // no parts is asked each time whether it does now, or whole recordings would go to it for a day.
                // That one was interrupted is no line of it, and there may be no next round to tell it in.
                let line = !path.ends_with("/cut");
                if !parts && line {
                    match ask("?from=9&parts=true", None)? {
                        // As when it has another number of lines: how far each one got is asked anew, and then only parts go.
                        (200, _) => {
                            takes = true;
                            return Ok((409, String::new()));
                        }
                        // A server from before it took parts does not know the word.
                        (400 | 422, _) => {}
                        (code, said) => return Err(refused(code, &said).into()),
                    }
                }
                let (code, said) = ask("?from=9", None)?;
                if code != 200 {
                    return Err(refused(code, &said).into());
                }
                takes = parts || line;
            }
            ask(path, body)
        };
        let mut sent = 0;
        let unfinished = self.parts && self.scan(&self.files(since)?);
        // Before anything of the file that is there now is sent.
        for name in self.touched(since) {
            let far = self.far.entry(name.clone()).or_default();
            if far.waits() {
                continue;
            }
            if !far.over {
                match far.send(&name, GONE, &mut self.packs, ask)? {
                    Took::Yes => far.over = true,
                    Took::Another => return self.ask_again(&name, since, sent, ask),
                    Took::Held => continue,
                }
            }
            let path = self.folder.join(name);
            names(&REPLACED).retain(|p| *p != path);
        }
        let files = self.files(since)?;
        for (name, (_, changed)) in &files {
            self.far.entry(name.clone()).or_default().changed = *changed;
        }
        // One part of each in turn: an agent that does very much does not hold back what the others did. First the ones
        // that were cut off, then the ones that wait longest, and of those the newest.
        let mut left: Vec<_> = files.iter().collect();
        left.sort_by_key(|(n, f)| {
            let served = self.far.get(*n).and_then(|f| f.served);
            (!self.cut.contains(*n), served, std::cmp::Reverse(f.1))
        });
        // Once one of them goes, the others go with it: the question before the first line is then for all.
        let gather = self.gather.filter(|_| {
            !files.iter().any(|(n, (size, _))| {
                let f = &self.far[n];
                let due = !f.over && !f.waits() && !f.done(*size);
                // Of one that was not looked through yet nobody knows.
                let due = due && (!self.parts || f.wants());
                f.goes && due && !self.gathers(n, f, self.gather)
            })
        });
        let (began, mut did) = (Instant::now(), false);
        self.more = unfinished;
        'time: while !left.is_empty() {
            let mut more = vec![];
            for (name, file) in left {
                if did && self.most.is_some_and(|m| began.elapsed() >= m) {
                    self.more = true;
                    break 'time;
                }
                let far = self.far.entry(name.clone()).or_default();
                if far.over || far.done(file.0) || far.waits() || self.parts && !far.wants() {
                    continue;
                }
                // One that went in this round already can have grown since: that waits for the next.
                let far = &self.far[name];
                let went = far.whole.is_some_and(|at| at >= began);
                if self.gathers(name, far, if went { self.gather } else { gather }) {
                    continue;
                }
                let far = self.far.entry(name.clone()).or_default();
                if !far.goes {
                    did = true;
                    match far.look(&self.folder.join(name), self.matters) {
                        Ok(Looked::Whole) => {}
                        // As one that was sent and is shorter now: the server marks it.
                        Ok(Looked::Cut | Looked::Broken) => {
                            match far.send(name, GONE, &mut self.packs, ask)? {
                                Took::Yes => far.over = true,
                                Took::Another => return self.ask_again(name, since, sent, ask),
                                Took::Held => {}
                            }
                            continue;
                        }
                        Err(e) => {
                            // The others are still looked at.
                            if self.odd.insert(name.clone()) {
                                eprintln!("{name}: not looked at: {e}");
                            }
                            continue;
                        }
                    }
                    if !far.goes {
                        continue;
                    }
                }
                let most = if self.packs == Some(false) || far.held.is_some() {
                    // Of one that a proxy stopped, what comes before the reason may still get through.
                    PART_PLAIN
                } else {
                    PART
                };
                let path = self.folder.join(name);
                let part = match &mut far.picker {
                    Some(p) => safe::open(&path).and_then(|mut f| p.part(&mut f, most as usize)),
                    None => next(&path, far, most),
                };
                let part = match part {
                    Ok(p) => p,
                    Err(e) if self.parts && e.kind() == std::io::ErrorKind::InvalidData => {
                        // Since it was looked through, somebody changed it. The next round tells the server.
                        replaced(&path);
                        far.over = far.lines == 0;
                        continue;
                    }
                    Err(e) => {
                        // The others are still sent.
                        if self.odd.insert(name.clone()) {
                            eprintln!("{name}: not sent: {e}");
                        }
                        // Nor may it make them go each time.
                        far.whole = Some(Instant::now());
                        continue;
                    }
                };
                if part.is_empty() {
                    // All but the beginning of a line, which may never get its end.
                    far.whole = Some(Instant::now());
                    continue;
                }
                let (rows, start) = (far.rows, far.at.unwrap_or(0));
                match far.send(name, &part, &mut self.packs, ask)? {
                    Took::Yes => {}
                    Took::Another => return self.ask_again(name, since, sent, ask),
                    Took::Held => continue,
                }
                (far.served, did) = (Some(Instant::now()), true);
                // The agent can have written more in the meantime, and the end of a line can be missing.
                let read_to_end = start.saturating_add(most) >= file.0;
                let all = read_to_end && far.at == Some(start + part.len() as u64);
                let all = if self.parts { !far.wants() } else { all };
                far.whole = all.then_some(Instant::now());
                // One that is refused as too long, or as changed, is taken no further.
                #[cfg(unix)]
                if far.rows > rows {
                    crate::local::tell_of(&self.folder, name, crate::local::SENT);
                }
                sent += far.rows - rows;
                more.push((name, file));
            }
            left = more;
            self.tell_cut(ask)?;
        }
        self.arrived(&files);
        self.deleted(&files);
        let mut clash = None;
        for (name, far) in &mut self.far {
            if far.lost(files.contains_key(name)) && !far.waits() {
                match far.send(name, GONE, &mut self.packs, ask)? {
                    Took::Yes => far.over = true,
                    Took::Another => {
                        clash = Some(name.clone());
                        break;
                    }
                    Took::Held => {}
                }
            }
        }
        if let Some(name) = clash {
            return self.ask_again(&name, since, sent, ask);
        }
        self.tell_cut(ask)?;
        if !self.more {
            self.cut.clear();
        }
        self.clash = false;
        Ok(sent)
    }

    /// Notes which files need not be kept for the server, or not any longer.
    fn arrived(&self, files: &BTreeMap<String, (u64, Option<SystemTime>)>) {
        let done = files.iter().filter_map(|(name, (size, _))| {
            let far = self.far.get(name)?;
            // Of one that stayed here and was changed, the server has only the name, and of others no more than parts.
            let copy = if far.lines > 0 && !self.parts {
                Copy::There
            } else {
                Copy::None
            };
            (far.over || far.done(*size)).then(|| (name.clone(), (*size, copy)))
        });
        names(&ARRIVED).insert(self.folder.clone(), done.collect());
    }

    /// The server has another number of lines: what was on its way when the last one was stopped may have arrived after
    /// all. Nothing is given up before the server took it.
    fn ask_again(&mut self, name: &str, since: &str, sent: u64, ask: Ask) -> Result<u64, Fail> {
        self.asked = false;
        if std::mem::replace(&mut self.clash, true) {
            return Err(format!("{name}: another one sends it too: asking again").into());
        }
        Ok(sent + self.round(since, ask)?)
    }

    /// Tells the server which recordings were cut off: of the ones it gets once it has a part, of the others only this.
    fn tell_cut(&mut self, ask: Ask) -> Result<(), Fail> {
        let stays = |f: &Far| !f.goes && f.seen.is_some();
        let known = |n: &&String| self.far.get(*n).is_some_and(|f| f.lines > 0 || stays(f));
        for name in self.cut.iter().filter(known).cloned().collect::<Vec<_>>() {
            // One that was changed is marked as that already.
            if !self.far[&name].over {
                let (code, said) = ask(&format!("/{name}/cut"), Some(b"{}"))?;
                if code != 200 {
                    return Err(refused(code, &said).into());
                }
            }
            self.cut.remove(&name);
        }
        Ok(())
    }
}
