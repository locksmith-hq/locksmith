//! The lines of a recording, a page at a time.

use super::*;

/// Every recording that is here, read to its end, the newest first. None when nothing records here.
pub fn all_at<T>(at: &Path, use_them: impl FnOnce(&All, &[String]) -> T) -> Result<Option<T>> {
    let mut all = ALL.lock().unwrap_or_else(PoisonError::into_inner);
    let all = all.get_or_insert_default();
    let Some(files) = files_at(at, all)? else {
        return Ok(None);
    };
    let ids = read_at(at, all, files)?;
    Ok(Some(use_them(all, &ids)))
}

/// The lines of one recording, one by one, until `each` says that it has enough.
pub fn lines_at(at: &Path, id: &str, mut each: impl FnMut(&str) -> bool) -> Result<()> {
    let id = good_id(id)?;
    let gone = || err(Kind::BadRequest, "That is no longer here.");
    let mut answer = ask(at, &format!("read {id}{END} 0 {}", u64::MAX))?.ok_or_else(gone)?;
    let mut line = vec![];
    let mut first = true;
    while answer.read_until(b'\n', &mut line).map_err(|_| unread())? > 0 {
        let text = String::from_utf8_lossy(&line);
        if first && !text.starts_with("ok ") {
            return Err(gone());
        }
        if !first && !each(&text) {
            break;
        }
        first = false;
        line.clear();
    }
    Ok(())
}

/// The recordings the recorder has, the newest first. None when there is no recorder.
pub(super) fn files_at(at: &Path, all: &mut All) -> Result<Option<Vec<File>>> {
    let Some(answer) = ask(at, "list")? else {
        return Ok(None);
    };
    let mut files = files_of(answer)?;
    files.sort_by(|a, b| b.name.cmp(&a.name));
    // The recorder deleted the old ones.
    all.retain(|id, _| files.iter().any(|f| f.id() == id));
    Ok(Some(files))
}

pub(super) fn files_of(answer: BufReader<UnixStream>) -> Result<Vec<File>> {
    let mut files: Vec<File> = vec![];
    for line in answer.lines().skip(1) {
        let line = line.map_err(|_| unread())?;
        files.push(serde_json::from_str(&line).map_err(|_| unread())?);
    }
    files.retain(|f| f.name.ends_with(END) && good_id(f.id()).is_ok());
    Ok(files)
}

/// Reads what was added to these recordings, and gives the ids of those that are still there.
pub(super) fn read_at(at: &Path, all: &mut All, files: Vec<File>) -> Result<Vec<String>> {
    let mut ids: Vec<String> = files.iter().map(|f| f.id().to_owned()).collect();
    let mut grown = vec![];
    for f in files {
        let known = all.entry(f.id().to_owned()).or_default();
        if f.size < known.read {
            *known = Known::default();
        }
        known.open = f.open;
        if f.size > known.read {
            grown.push((f, std::mem::take(known)));
        }
    }
    // The first time that is a month of recordings. Later it is one of them.
    let threads = grown.len().min(READERS);
    let left = Mutex::new(grown.into_iter());
    let next = || left.lock().unwrap_or_else(PoisonError::into_inner).next();
    let work = || {
        let mut done = vec![];
        while let Some((f, mut known)) = next() {
            let there = read_on(at, &f, &mut known);
            done.push((f, known, there));
        }
        done
    };
    let done = std::thread::scope(|s| {
        let others: Vec<_> = (1..threads).map(|_| s.spawn(work)).collect();
        let mut done = work();
        for o in others {
            done.extend(o.join().unwrap_or_default());
        }
        done
    });
    let mut failed = None;
    for (f, known, there) in done {
        // What was read stays known, whatever became of the rest.
        all.insert(f.id().to_owned(), known);
        match there {
            Ok(true) => {}
            Ok(false) => ids.retain(|id| id != f.id()),
            Err(e) => failed = Some(e),
        }
    }
    failed.map_or(Ok(ids), Err)
}

/// Reads what was added to one recording. False when it is no longer there.
fn read_on(at: &Path, f: &File, known: &mut Known) -> Result<bool> {
    let Some(mut lines) = ask(at, &format!("read {} {} {}", f.name, known.read, f.size))? else {
        return Ok(false);
    };
    let mut head = String::new();
    lines.read_line(&mut head).map_err(|_| unread())?;
    if !head.starts_with("ok ") {
        return Ok(false);
    }
    known.follow(lines).map_err(|_| unread())?;
    Ok(true)
}

/// One page of a recording's lines from its end back. `before` is a place in the file: the `next` of the page before.
pub fn page(id: &str, before: Option<u64>) -> Result<Value> {
    page_at(Path::new(SOCKET), id, before, PAGE)
}

/// The page of a recording that tells of the last time this happened, so that nobody has to read back to it. None when the
/// recording is not here or does not tell of it, or when the recorder has no index.
pub fn about(id: &str, conversation: Option<&str>, secret: &Secret) -> Result<Option<Value>> {
    about_at(Path::new(SOCKET), id, conversation, secret, PAGE)
}

pub(super) fn about_at(
    at: &Path,
    id: &str,
    conversation: Option<&str>,
    secret: &Secret,
    most: u64,
) -> Result<Option<Value>> {
    let mut about = serde_json::to_value(secret).map_err(|_| unread())?;
    about["id"] = id.into();
    about["conversation"] = conversation.into();
    let place = asked(at, "place", &about)?.and_then(|p| p.first()?.as_u64());
    place.map(|p| around(at, id, p, most)).transpose()
}

/// The page that ends a little after this place.
fn around(at: &Path, id: &str, place: u64, most: u64) -> Result<Value> {
    let mut page = page_at(at, id, Some(place.saturating_add(AFTER)), most)?;
    if let Some(from) = page["next"].as_u64() {
        page["start"] = beginning(at, id, from)?;
    }
    Ok(page)
}

/// How a recording began, up to `from`: without that nobody can tell what the later lines are about.
fn beginning(at: &Path, id: &str, from: u64) -> Result<Value> {
    let mut start = part_of(at, id, 0, BEGINNING.min(from))?.1;
    whole(&mut start);
    Ok(serde_json::json!({ "body": text(&start) }))
}

/// These bytes of a recording, and how many it has.
fn part_of(at: &Path, id: &str, from: u64, to: u64) -> Result<(u64, Vec<u8>)> {
    let mut answer = ask(at, &format!("read {id}{END} {from} {to}"))?.ok_or_else(|| {
        err(
            Kind::Unavailable,
            "Agent Audit does not run on this computer, so its recordings cannot be read.",
        )
    })?;
    let mut head = String::new();
    answer.read_line(&mut head).map_err(|_| unread())?;
    let size = head.trim().strip_prefix("ok ").and_then(|n| n.parse().ok());
    let size = size.ok_or_else(|| err(Kind::BadRequest, "That is no longer here."))?;
    let mut body = vec![];
    answer.read_to_end(&mut body).map_err(|_| unread())?;
    Ok((size, body))
}

/// The end of a line that is still being written waits.
pub(super) fn whole(body: &mut Vec<u8>) {
    body.truncate(body.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1));
}

pub(super) fn text(body: &[u8]) -> String {
    String::from_utf8_lossy(body).into_owned()
}

/// What was written after a place in the file, the `end` of a page before, up to a page of it.
pub fn rest(id: &str, after: u64) -> Result<Value> {
    rest_at(Path::new(SOCKET), id, after, PAGE)
}

pub(super) fn rest_at(at: &Path, id: &str, after: u64, most: u64) -> Result<Value> {
    let id = good_id(id)?;
    let mut take = most;
    loop {
        let (size, mut body) = part_of(at, id, after, after.saturating_add(take))?;
        whole(&mut body);
        // One line that is longer than a page.
        if body.is_empty() && after.saturating_add(take) < size {
            take *= 2;
            continue;
        }
        let end = after + body.len() as u64;
        let next = (!body.is_empty() && end < size).then_some(end);
        return Ok(serde_json::json!({ "body": text(&body), "next": next, "end": end }));
    }
}

pub(super) fn page_at(at: &Path, id: &str, before: Option<u64>, most: u64) -> Result<Value> {
    let id = good_id(id)?;
    let part = |from: u64, to: u64| part_of(at, id, from, to);
    let size = part(0, 0)?.0;
    let end = before.map_or(size, |b| b.min(size));
    let mut take = most;
    loop {
        let mut from = end.saturating_sub(take);
        let mut body = part(from, end)?.1;
        whole(&mut body);
        if from > 0 {
            // It begins in the middle of a line, which belongs to the page before.
            let Some(first) = body
                .iter()
                .position(|b| *b == b'\n')
                .filter(|i| i + 1 < body.len())
            else {
                take *= 2;
                continue;
            };
            body.drain(..=first);
            from += first as u64 + 1;
        }
        let next = (from > 0).then_some(from);
        let end = from + body.len() as u64;
        let mut page = serde_json::json!({ "body": text(&body), "next": next, "end": end });
        if before.is_none() && from > 0 {
            page["start"] = beginning(at, id, from)?;
        }
        return Ok(page);
    }
}

/// What the recorder's index says, a line for each thing. None when there is no recorder, or one without an index.
pub fn asked(at: &Path, what: &str, about: &Value) -> Result<Option<Vec<Value>>> {
    let Some(answer) = ask(at, &format!("{what} {about}"))? else {
        return Ok(None);
    };
    let mut lines = answer.lines();
    // An old one may hang up in the middle of a question that is longer than any it knows.
    let head = lines.next().and_then(std::io::Result::ok);
    if !head.is_some_and(|h| h.starts_with("ok ")) {
        return Ok(None);
    }
    let row = |line: std::io::Result<String>| {
        serde_json::from_str(&line.map_err(|_| unread())?).map_err(|_| unread())
    };
    lines.map(row).collect::<Result<_>>().map(Some)
}

/// Asks the recorder. None when nobody answers there: it is off, or from before it could.
pub fn ask(at: &Path, question: &str) -> Result<Option<BufReader<UnixStream>>> {
    let mut c = match UnixStream::connect(at) {
        Ok(c) => c,
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused) => {
            return Ok(None);
        }
        Err(_) => return Err(unread()),
    };
    c.set_read_timeout(Some(PATIENCE))
        .and_then(|()| c.set_write_timeout(Some(PATIENCE)))
        .and_then(|()| writeln!(c, "{question}"))
        .map_err(|_| unread())?;
    Ok(Some(BufReader::new(c)))
}
