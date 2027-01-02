//! What is asked of the server, and what it took.

use super::*;

/// How far one recording got.
#[derive(Default)]
pub(super) struct Far {
    /// How many the server has, or knows to have stayed here.
    pub(super) lines: u64,
    /// The hash of the last of them, when the server says it.
    pub(super) head: String,
    /// How many were sent.
    pub(super) rows: u64,
    /// Where the next line starts in the file, once it was looked for.
    pub(super) at: Option<u64>,
    pub(super) ended: bool,
    /// The server takes no more of it.
    pub(super) over: bool,
    pub(super) changed: Option<SystemTime>,
    /// When a part of it was last sent.
    pub(super) served: Option<Instant>,
    /// When the server last had all of it.
    pub(super) whole: Option<Instant>,
    /// Since when its next part does not get through, and how long until it is tried again.
    pub(super) held: Option<(Instant, Duration)>,
    /// A secret left in it, or the server has a part of it already: it is sent to its end. The others stay here.
    pub(super) goes: bool,
    /// How far one that stays was looked through for that, in whole lines, and how long the file was then.
    pub(super) looked: u64,
    pub(super) seen: Option<u64>,
    /// What of it goes to a server that takes parts.
    pub(super) picker: Option<Picker>,
}

/// How a recording that stays here was found.
pub(super) enum Looked {
    Whole,
    /// Shorter than it was.
    Cut,
    /// A line does not follow the one before.
    Broken,
}

/// What became of one part.
pub(super) enum Took {
    Yes,
    /// The server has another number of lines.
    Another,
    /// It did not get to the server: see [`on_the_way`].
    Held,
}

pub(super) type Ask<'a> = &'a mut dyn FnMut(&str, Option<&[u8]>) -> Result<(u16, String), Fail>;

impl Far {
    /// Whether its file went away before its end. See [`Sender::deleted`] for those the recorder deletes itself.
    pub(super) fn lost(&self, there: bool) -> bool {
        let fresh = |t: SystemTime| t.elapsed().is_ok_and(|e| e < DAY);
        !there && !self.ended && !self.over && self.changed.is_some_and(fresh)
    }

    /// Whether there is nothing to do for it as long as its file is this long.
    pub(super) fn done(&self, size: u64) -> bool {
        if self.picker.is_some() {
            return self.seen == Some(size) && !self.wants();
        }
        (if self.goes { self.at } else { self.seen }) == Some(size)
    }

    /// Whether something of it is to go to a server that takes parts.
    pub(super) fn wants(&self) -> bool {
        self.picker.as_ref().is_some_and(Picker::wants)
    }

    /// Looks through what is new, for what a server that takes parts is to get.
    pub(super) fn scan(&mut self, path: &Path) -> std::io::Result<Looked> {
        let picker = self
            .picker
            .get_or_insert_with(|| Picker::new(self.lines, &self.head));
        let mut f = BufReader::with_capacity(PART as usize, safe::open(path)?);
        let size = f.get_ref().metadata()?.len();
        if self.looked > size {
            return Ok(Looked::Cut);
        }
        f.seek(SeekFrom::Start(self.looked))?;
        let mut line = Vec::new();
        loop {
            line.clear();
            f.read_until(b'\n', &mut line)?;
            // The end of a line that is still being written waits.
            let Some(text) = line.strip_suffix(b"\n") else {
                break;
            };
            let fits = std::str::from_utf8(text).is_ok_and(|t| picker.feed(t, self.looked).is_ok());
            if !fits {
                return Ok(Looked::Broken);
            }
            self.looked += line.len() as u64;
        }
        if picker.lines() < self.lines {
            return Ok(Looked::Cut);
        }
        self.seen = Some(size);
        self.goes = self.lines > 0 || picker.wants();
        // The server says when it has the last line of one that goes.
        self.ended |= !self.goes && picker.ended();
        Ok(Looked::Whole)
    }

    /// Looks through what is new in one that stayed here so far, up to a line with which it goes.
    pub(super) fn look(
        &mut self,
        path: &Path,
        matters: fn(&str) -> bool,
    ) -> std::io::Result<Looked> {
        let mut f = BufReader::with_capacity(PART as usize, safe::open(path)?);
        let size = f.get_ref().metadata()?.len();
        if self.looked > size {
            // The recorder only adds, so somebody else did this.
            return Ok(Looked::Cut);
        }
        f.seek(SeekFrom::Start(self.looked))?;
        let mut line = Vec::new();
        loop {
            line.clear();
            f.read_until(b'\n', &mut line)?;
            // The end of a line that is still being written waits.
            if line.last() != Some(&b'\n') {
                self.seen = Some(size);
                return Ok(Looked::Whole);
            }
            self.looked += line.len() as u64;
            let text = String::from_utf8_lossy(&line);
            if matters(&text) {
                self.goes = true;
                return Ok(Looked::Whole);
            }
            // As the server says of the others: one that is over may go away.
            self.ended = line.len() < 1000 && text.contains("\"do\":\"summary\"");
        }
    }

    /// Whether it waits before its next part is tried again.
    pub(super) fn waits(&self) -> bool {
        self.held.is_some_and(|(at, wait)| at.elapsed() < wait)
    }

    /// Sends as many of these lines as fit.
    pub(super) fn send(
        &mut self,
        name: &str,
        part: &str,
        packs: &mut Option<bool>,
        ask: Ask,
    ) -> Result<Took, Fail> {
        let pack = part != GONE && *packs != Some(false);
        let (part, body) = request(self.lines, part, pack)?;
        let (code, text) = ask(&format!("/{name}"), Some(&body))?;
        if pack && matches!(code, 200 | 409 | 422) {
            *packs = Some(true);
        }
        match code {
            // A server from before it could unpack takes this for broken JSON, which says nothing about the recording. It
            // can also be put back to that later.
            _ if pack && (matches!(code, 400 | 415) || code == 413 && packs.is_none()) => {
                *packs = Some(false);
                return self.send(name, part, packs, ask);
            }
            200 => {
                let v: serde_json::Value = serde_json::from_str(&text)?;
                self.lines += counted(part);
                self.rows += part.lines().filter(|l| !l.starts_with(STAYS)).count() as u64;
                if let Some(p) = &mut self.picker {
                    p.took(part);
                }
                self.at = self.at.map(|a| a + part.len() as u64);
                self.ended = v["ended"].as_bool().unwrap_or(false);
            }
            409 => return Ok(Took::Another),
            // What is there now is no recording: the server marks it when it gets a line that follows nothing. Without
            // this, one broken file would keep all the others back.
            400 if part != GONE => return self.send(name, GONE, packs, ask),
            413 | 422 => {
                self.over = true;
                names(&REFUSED).push(name.to_owned());
                eprintln!(
                    "{name}: {}",
                    if code == 413 {
                        "it is too long for the server, which has its beginning"
                    } else {
                        "it was changed on this computer. The server has it as it was"
                    }
                );
            }
            _ if on_the_way(code, &text) => {
                // Only this part is known to be stopped. The other recordings go on, and this one is tried again later.
                let wait = self.held.map_or(EVERY, |(_, w)| (w * 2).min(MOST_WAIT));
                self.held = Some((Instant::now(), wait));
                return Ok(Took::Held);
            }
            _ => return Err(refused(code, &text).into()),
        }
        self.held = None;
        Ok(Took::Yes)
    }
}

/// What packed bytes begin with. JSON never does.
pub(super) const GZIP: [u8; 2] = [0x1f, 0x8b];

pub(super) fn gzip(plain: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut z = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    z.write_all(plain)?;
    z.finish()
}

/// As many of these lines as one request can hold, at least one, and that request.
pub(super) fn request(after: u64, mut part: &str, pack: bool) -> std::io::Result<(&str, Vec<u8>)> {
    loop {
        // What is told again counts for nothing, so it goes with the line after it.
        let mut first = 0;
        for l in part.split_inclusive('\n') {
            first += l.len();
            if stands_for(l.trim_end_matches('\n')) > 0 {
                break;
            }
        }
        let plain = serde_json::json!({ "after": after, "lines": part }).to_string();
        let (mut size, mut most) = (plain.len(), if pack { UNPACKED } else { REQUEST });
        if size <= most || first == part.len() {
            let body = if pack {
                gzip(plain.as_bytes())?
            } else {
                plain.into_bytes()
            };
            (size, most) = (body.len(), REQUEST);
            if size <= most || first == part.len() {
                return Ok((part, body));
            }
        }
        // A bit less than its share: some lines take more room than others.
        let keep = part.floor_char_boundary(part.len() * most / size * 9 / 10);
        part = &part[..part[..keep].rfind('\n').map_or(first, |i| first.max(i + 1))];
    }
}
