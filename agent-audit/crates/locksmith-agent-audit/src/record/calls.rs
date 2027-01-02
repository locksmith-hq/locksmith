//! The tool calls that an agent's hooks wrote down.

use super::*;

pub(super) fn nanos(t: std::time::SystemTime) -> u64 {
    t.duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |t| t.as_nanos() as u64)
}

/// Whether hooks write tool calls here: see `Place::calls`.
pub fn is_calls(path: &str) -> bool {
    let p = path.replace('\\', "/").to_ascii_lowercase();
    p.ends_with(".jsonl") && (p.contains("/locksmith/calls/") || p.contains("/recordings/calls/"))
}

/// The recording of this same process that ends without its last line: when it began, and the tool calls in it.
pub(super) fn broken_off(
    folder: &Path,
    now: &Path,
    born: u64,
    on_since: Option<u64>,
) -> Option<(u64, Vec<Row>)> {
    let none = || on_since.map(|on| (born.max(on), vec![]));
    // They are called after when they began, the agent and its number.
    let of = |p: &Path| Some(p.file_name()?.to_str()?.split_at_checked(17)?.1.to_owned());
    let agent = of(now)?;
    let all = std::fs::read_dir(folder).ok()?.flatten().map(|e| e.path());
    let before = all.filter(|p| p < &now.to_path_buf() && of(p).as_ref() == Some(&agent));
    let mut before: Vec<_> = before.collect();
    before.sort();
    let row = |l: &[u8]| serde_json::from_slice::<Row>(l).ok();
    // One without a whole first line, as when the disk was full, tells nothing.
    let begun = |p: &PathBuf| {
        let mut lines = BufReader::new(std::fs::File::open(p).ok()?).split(b'\n');
        let began = row(&lines.next()?.ok()?)?.t;
        Some((began, lines))
    };
    let Some((began, lines)) = before.iter().rev().find_map(begun) else {
        return none();
    };
    // Another one had this number then.
    if born > began {
        return none();
    }
    let mut calls = vec![];
    for l in lines {
        let l = Zeroizing::new(l.ok()?);
        // Most lines are of files, and there can be a hundred thousand. What it is comes after three numbers.
        let begins = String::from_utf8_lossy(&l[..l.len().min(120)]);
        let is = |what: &&str| begins.contains(&format!(r#""do":"{what}""#));
        if !["call", "answer", "prompt", "reply", "summary"]
            .iter()
            .any(is)
        {
            continue;
        }
        match row(&l) {
            Some(r) if matches!(r.act, Act::Summary { .. }) => return None,
            Some(r) if is_told(&r) => calls.push(r),
            _ => {}
        }
    }
    Some((began, calls))
}

/// Without the calls that had no answer yet: the next recording has those whole, since an answer alone says nothing.
pub(super) fn answered(mut told: Vec<Row>) -> Vec<Row> {
    told.sort_by_key(|r| r.t);
    let mut open: Vec<usize> = vec![];
    for (i, r) in told.iter().enumerate() {
        match &r.act {
            Act::Call { .. } => open.push(i),
            Act::Answer {
                session,
                id,
                tool,
                source,
                ..
            } => {
                let its = |c: &usize| {
                    matches!(&told[*c].act, Act::Call { session: s, id: i, tool: t, source: o, .. }
                        if s == session && o == source && if id.is_empty() { t == tool } else { i == id })
                };
                if let Some(c) = open.iter().position(its) {
                    open.remove(c);
                }
            }
            _ => {}
        }
    }
    let mut i = 0;
    told.retain(|_| {
        i += 1;
        !open.contains(&(i - 1))
    });
    told
}

/// Whether hooks write this down.
fn is_told(r: &Row) -> bool {
    matches!(
        r.act,
        Act::Call { .. } | Act::Answer { .. } | Act::Prompt { .. } | Act::Reply { .. }
    )
}

/// What hooks wrote between those times and nobody told.
pub(super) fn missed(
    mut f: &std::fs::File,
    between: std::ops::Range<u64>,
    mut told: Vec<Row>,
) -> Vec<Row> {
    use std::io::Seek;
    // By the hook that told it, since some agents give no number and ask for the same twice. Its words may be hidden since.
    let same = |a: &Row, b: &Row| {
        a.pid == b.pid
            && match (&a.act, &b.act) {
                (Act::Call { id: a, .. }, Act::Call { id: b, .. })
                | (Act::Answer { id: a, .. }, Act::Answer { id: b, .. }) => a == b,
                (Act::Prompt { .. }, Act::Prompt { .. })
                | (Act::Reply { .. }, Act::Reply { .. }) => true,
                _ => false,
            }
    };
    if f.rewind().is_err() {
        return vec![];
    }
    let lines = BufReader::new(f.take(AT_ONCE)).split(b'\n').flatten();
    lines
        .filter_map(|l| serde_json::from_slice::<Row>(&Zeroizing::new(l)).ok())
        .filter(|r| is_told(r) && between.contains(&r.t))
        .filter(|r| match told.iter().position(|a| same(a, r)) {
            Some(i) => {
                told.swap_remove(i);
                false
            }
            None => true,
        })
        .collect()
}

/// The tool calls that this hook just wrote. They go in the recording, which the agent cannot change afterwards, and
/// from there to the server. A hook is one of the agent's own programs, so it can only speak for its own agent.
pub(super) fn calls(mut f: std::fs::File, pid: u32, t: u64) -> Vec<Row> {
    use std::io::{Seek, SeekFrom};
    let mut read = || -> std::io::Result<Zeroizing<Vec<u8>>> {
        // Other hooks of the same agent write there too, so not only the last line.
        let from = f.metadata()?.len().saturating_sub(4 * LOOK as u64);
        f.seek(SeekFrom::Start(from))?;
        let mut b = Zeroizing::new(Vec::with_capacity(4 * LOOK + 64));
        (&f).take(4 * LOOK as u64).read_to_end(&mut b)?;
        Ok(b)
    };
    let near = |r: &Row| r.pid == pid && r.t.abs_diff(t) < 60_000_000_000;
    // On Windows nobody can read it while another hook writes there, which is over at once.
    let mut told = read();
    for _ in 0..20 {
        if told.is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
        told = read();
    }
    let mut all: Vec<Row> = told
        .unwrap_or_default()
        .split(|b| *b == b'\n')
        .filter_map(|l| serde_json::from_slice::<Row>(l).ok())
        .filter(|r| {
            near(r)
                && match &r.act {
                    _ if is_told(r) => true,
                    // From `smith hook`, in a file of its own. A read that worked is not a hook's to tell.
                    Act::SecretRead {
                        refused: true, by, ..
                    } => !by.is_empty(),
                    _ => false,
                }
        })
        .collect();
    // Windows gives the number of a process that ended to the next one, which may be a hook too: a hook writes once.
    if let Some(mine) = all.iter().map(|r| r.t).min_by_key(|x| x.abs_diff(t)) {
        all.retain(|r| r.t.abs_diff(mine) < 20_000_000);
    }
    all
}

/// The beginning of an ordinary file, its whole size, and when it was last changed.
pub(super) fn beginning(f: &std::fs::File, most: usize) -> Option<(Zeroizing<Vec<u8>>, u64, u64)> {
    // With room for all of it, so that no copy is left behind when it grows.
    // The system says that its own files, such as those in `/proc`, are empty.
    let most = match f.metadata().ok()?.len() {
        0 => LOOK,
        n => most.min(usize::try_from(n).unwrap_or(most) + LOOK),
    };
    let mut b = Zeroizing::new(Vec::with_capacity(most + 64));
    f.take(most as u64).read_to_end(&mut b).ok()?;
    // Asked after reading, so that a change while it was read counts.
    let m = f.metadata().ok()?;
    let changed = m.modified().ok()?.duration_since(std::time::UNIX_EPOCH);
    Some((b, m.len(), changed.map_or(0, |c| c.as_nanos() as u64)))
}
