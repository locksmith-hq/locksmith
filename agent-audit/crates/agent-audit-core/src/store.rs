//! The recording file: one JSON row per line. Each line carries a SHA-256 over itself and the line before, so a line
//! that was changed, removed or moved shows, and the last row says how many there should be.
//!
//! The chain does not stop somebody who can rewrite the whole file: full mode keeps the file where only an
//! administrator can write.
use crate::clean::{Cleaner, each_text};
use crate::row::{Act, Row};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Seek, Write};
use std::path::Path;

pub(crate) const MARK: &str = ",\"chain\":\"";

pub(crate) fn link(prev: &str, body: impl AsRef<[u8]>) -> String {
    let mut h = Sha256::new();
    h.update(prev.as_bytes());
    h.update(body);
    h.finalize()
        .iter()
        .fold(String::with_capacity(64), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// The SHA-256 of a text, in hex.
#[must_use]
pub fn sha256(of: impl AsRef<[u8]>) -> String {
    link("", of)
}

/// A row as a chained line, without the line end.
fn line(prev: &mut String, row: &Row) -> io::Result<String> {
    let body = serde_json::to_string(row)?;
    *prev = link(prev, &body);
    Ok(format!("{}{MARK}{prev}\"}}", &body[..body.len() - 1]))
}

/// A new file only its owner can read.
pub fn create_private(path: &Path) -> io::Result<File> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(path)
}

/// Whether whoever wrote this recording is gone and left it without a last row.
pub fn left(path: &Path) -> io::Result<bool> {
    let mut f = File::open(path)?;
    if cfg!(unix) && f.try_lock_shared().is_err() {
        return Ok(false);
    }
    Ok(!matches!(last(&mut f)?, Some(Act::Summary { .. })))
}

/// Whether it has its last row.
pub fn finished(path: &Path) -> io::Result<bool> {
    Ok(matches!(
        last(&mut File::open(path)?)?,
        Some(Act::Summary { .. })
    ))
}

/// How many programs of the agent still ran when the recorder wrote the last row.
pub fn still_running(path: &Path) -> io::Result<u64> {
    Ok(match last(&mut File::open(path)?)? {
        Some(Act::Summary { still_running, .. }) => still_running,
        _ => 0,
    })
}

/// The last row, when it is a short one, as the last row of a finished recording is.
fn last(f: &mut File) -> io::Result<Option<Act>> {
    let size = f.metadata()?.len();
    f.seek(io::SeekFrom::Start(size.saturating_sub(1000)))?;
    let mut end = Vec::new();
    f.read_to_end(&mut end)?;
    let line = end.trim_ascii_end().rsplit(|b| *b == b'\n').next();
    Ok(line
        .and_then(|l| serde_json::from_slice::<Row>(l).ok())
        .map(|r| r.act))
}

/// The longest line. The server takes 100 KB at once, and a line can double on its way there: a longer one would let an
/// agent end the server's copy with one strange command.
pub const LINE: usize = 45_000;

/// Shortens what a row says to about `most` bytes, and shows where.
fn fit(act: &mut Act, most: usize) {
    if let Act::Args { args } = act
        && args.len() > most / 16
    {
        args.truncate(most / 16);
        args.push("\u{2026}".into());
    }
    if let Act::Call { asks: many, .. } | Act::Content { holds: many, .. } = act {
        many.truncate(most / 16);
    }
    if let Act::Content { secrets, .. } = act {
        secrets.truncate(most / 64);
    }
    let mut left = most;
    each_text(act, &mut |s| {
        if s.len() > left {
            s.truncate(s.floor_char_boundary(left));
            s.push('\u{2026}');
        }
        left = left.saturating_sub(s.len());
    });
}

/// How much waits in memory for room on a full disk. What comes after is only counted.
const WAITING: usize = 16 << 20;

/// Writes one recording. An agent can fill the disk, by accident or to not be seen, so a full disk is no error: the rows
/// wait in memory until there is room again.
pub struct Writer<W: Write> {
    out: W,
    waiting: Vec<u8>,
    full: bool,
    /// Rows for which there was no room in memory either.
    dropped: u64,
    clean: Cleaner,
    prev: String,
    rows: u64,
    lost: u64,
    last: u64,
    bytes: u64,
    /// How much of that is sure to be on the disk.
    synced: u64,
}

/// A new file only its owner can read. When the disk has no room for even an empty one, it is made later.
pub struct Private {
    path: std::path::PathBuf,
    file: Option<File>,
}

impl Private {
    fn file(&mut self) -> io::Result<&mut File> {
        if self.file.is_none() {
            let f = create_private(&self.path)?;
            // For as long as somebody writes it: see `left`. Windows would keep readers out as well.
            #[cfg(unix)]
            let _ = f.try_lock();
            self.file = Some(f);
        }
        self.file.as_mut().ok_or(io::ErrorKind::NotFound.into())
    }
}

impl Write for Private {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.file()?.write(b)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.as_mut().map_or(Ok(()), File::flush)
    }
}

/// Whether a recorder writes this file at the moment.
pub fn in_use(path: &Path) -> bool {
    cfg!(unix)
        && File::open(path)
            .is_ok_and(|f| matches!(f.try_lock_shared(), Err(std::fs::TryLockError::WouldBlock)))
}

impl Writer<Private> {
    pub fn create(path: &Path) -> io::Result<Self> {
        let mut out = Private {
            path: path.into(),
            file: None,
        };
        match out.file() {
            Err(e) if !is_full(&e) => Err(e),
            _ => Ok(Self::new(out)),
        }
    }

    /// Has the disk keep what was written, also when the power goes. Nothing is asked of it when nothing was written since.
    pub fn sync(&mut self) -> io::Result<()> {
        if let Some(f) = &self.out.file
            && self.synced != self.bytes
        {
            f.sync_data()?;
            self.synced = self.bytes;
        }
        Ok(())
    }

    /// Whether the file at this path is still this one, as long as it was written. Call it after `flush`.
    pub fn intact(&self, path: &Path) -> bool {
        let Some(ours) = &self.out.file else {
            return true;
        };
        let (Ok(there), Ok(ours)) = (std::fs::symlink_metadata(path), ours.metadata()) else {
            return false;
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if (there.dev(), there.ino()) != (ours.dev(), ours.ino()) {
                return false;
            }
        }
        there.len() == self.bytes && ours.len() == self.bytes
    }
}

impl<W: Write> Writer<W> {
    pub fn new(out: W) -> Self {
        Self {
            out,
            waiting: vec![],
            full: false,
            dropped: 0,
            clean: Cleaner::new(),
            prev: String::new(),
            rows: 0,
            lost: 0,
            last: 0,
            bytes: 0,
            synced: 0,
        }
    }

    pub fn put(&mut self, row: Row) -> io::Result<()> {
        if self.waiting.len() >= WAITING {
            self.dropped += 1;
            return Ok(());
        }
        self.missing(row.t)?;
        self.add(row)?;
        if self.waiting.len() >= 1 << 16 && !self.full {
            self.flush()?;
        }
        Ok(())
    }

    /// Says how many rows were dropped, where they are missing.
    fn missing(&mut self, t: u64) -> io::Result<()> {
        match std::mem::take(&mut self.dropped) {
            0 => Ok(()),
            lost => self.add(Row {
                t,
                pid: 0,
                ppid: 0,
                linked: false,
                act: Act::Gap { lost },
            }),
        }
    }

    fn add(&mut self, mut row: Row) -> io::Result<()> {
        if let Act::Gap { lost } = row.act {
            self.lost += lost;
        }
        self.last = self.last.max(row.t);
        row.act = self.clean.act(row.act);
        let before = self.prev.clone();
        let mut l = line(&mut self.prev, &row)?;
        let mut most = LINE;
        while l.len() > LINE && most > 64 {
            most /= 2;
            fit(&mut row.act, most);
            self.prev.clone_from(&before);
            l = line(&mut self.prev, &row)?;
        }
        self.rows += 1;
        self.waiting.extend_from_slice(l.as_bytes());
        self.waiting.push(b'\n');
        Ok(())
    }

    /// Writes what there is room for.
    pub fn flush(&mut self) -> io::Result<()> {
        let mut n = 0;
        let r = loop {
            if n == self.waiting.len() {
                self.full = false;
                break self.out.flush();
            }
            match self.out.write(&self.waiting[n..]) {
                Ok(0) => break Err(io::ErrorKind::WriteZero.into()),
                Ok(w) => n += w,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if is_full(&e) => {
                    self.full = true;
                    break Ok(());
                }
                Err(e) => break Err(e),
            }
        };
        self.waiting.drain(..n);
        self.bytes += n as u64;
        r
    }

    /// How long it is, with what still waits.
    pub fn size(&self) -> u64 {
        self.bytes + self.waiting.len() as u64
    }

    /// How much of it is in the file.
    pub fn written(&self) -> u64 {
        self.bytes
    }

    /// Whether rows wait for room on the disk.
    pub fn full(&self) -> bool {
        self.full
    }

    /// Ends the file: nothing is put in it after this, but `flush` it until it is not `full`. The chain's last link is
    /// returned: kept somewhere else, it proves the file was not replaced.
    pub fn finish(&mut self, still_running: u64) -> io::Result<String> {
        self.missing(self.last)?;
        let act = Act::Summary {
            rows: self.rows,
            lost: self.lost,
            still_running,
        };
        self.add(Row {
            t: self.last,
            pid: 0,
            ppid: 0,
            linked: false,
            act,
        })?;
        self.flush()?;
        Ok(self.prev.clone())
    }
}

/// No room on the disk, or no more for this user.
pub fn is_full(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded
    )
}

/// Adds rows to a file several short-lived processes write (an agent starts its hook once per tool call): the file is
/// locked, and the chain goes on from its last line.
pub fn append(path: &Path, rows: Vec<Row>) -> io::Result<()> {
    use std::io::{Read, Seek, SeekFrom};
    let mut o = std::fs::OpenOptions::new();
    o.read(true).append(true).create(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.open(path)?;
    f.lock()?;
    // The last link is the end of the last line.
    let len = f.metadata()?.len();
    let mut tail = String::new();
    if len > 0 {
        f.seek(SeekFrom::Start(len.saturating_sub(70)))?;
        let mut b = Vec::new();
        f.read_to_end(&mut b)?;
        tail = String::from_utf8_lossy(&b)
            .trim_end()
            .trim_end_matches("\"}")
            .chars()
            .rev()
            .take(64)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
    }
    let (clean, mut text) = (Cleaner::new(), String::new());
    for mut r in rows {
        r.act = clean.act(r.act);
        text += &line(&mut tail, &r)?;
        text.push('\n');
    }
    f.write_all(text.as_bytes())
}

/// What a check of a file found.
#[derive(Debug, PartialEq, Eq)]
pub enum Check {
    /// Every link holds and the last row is there.
    Whole,
    /// Every link holds but there is no last row: still recording, or cut off.
    Open,
    /// The first line whose link does not hold.
    Broken { line: usize },
}

pub struct Loaded {
    pub rows: Vec<Row>,
    pub check: Check,
    /// Rows the file itself says were lost.
    pub lost: u64,
}

/// Reads a file and checks its chain. Lines after a broken one are still returned.
pub fn load(path: &Path) -> io::Result<Loaded> {
    load_from(File::open(path)?)
}

/// The same of a file that is open.
pub fn load_from(from: impl io::Read) -> io::Result<Loaded> {
    let (mut rows, mut prev, mut broken, mut end, mut lost) =
        (Vec::new(), String::new(), None, false, 0);
    for (i, l) in BufReader::new(from).split(b'\n').enumerate() {
        let l = l?;
        let l = String::from_utf8_lossy(&l);
        if l.is_empty() {
            continue;
        }
        let body = l.rfind(MARK).map(|at| {
            (
                format!("{}}}", &l[..at]),
                l[at + MARK.len()..].trim_end_matches("\"}"),
            )
        });
        let good = body
            .as_ref()
            .is_some_and(|(b, given)| !end && link(&prev, b) == *given);
        if !good && broken.is_none() {
            broken = Some(i + 1);
        }
        if let Some((_, given)) = &body {
            prev = (*given).to_owned();
        }
        let Ok(r) = serde_json::from_str::<Row>(&l) else {
            broken = broken.or(Some(i + 1));
            continue;
        };
        if let Act::Gap { lost: n } = r.act {
            lost += n;
        }
        if let Act::Summary { rows: n, .. } = r.act {
            end = true;
            if n != rows.len() as u64 && broken.is_none() {
                broken = Some(i + 1);
            }
        }
        rows.push(r);
    }
    let check = match (broken, end) {
        (Some(line), _) => Check::Broken { line },
        (None, true) => Check::Whole,
        (None, false) => Check::Open,
    };
    Ok(Loaded { rows, check, lost })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(t: u64, path: &str) -> Row {
        Row {
            t,
            pid: 7,
            ppid: 1,
            linked: false,
            act: Act::Create { path: path.into() },
        }
    }

    fn file(dir: &Path) -> std::path::PathBuf {
        let p = dir.join("r.jsonl");
        let mut w = Writer::create(&p).unwrap();
        for i in 0..4 {
            w.put(row(i, &format!("/f{i}"))).unwrap();
        }
        w.finish(0).unwrap();
        p
    }

    /// A disk with this much room.
    struct Disk {
        kept: Vec<u8>,
        room: usize,
    }

    impl Write for Disk {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            let n = b.len().min(self.room);
            if n == 0 {
                return Err(io::ErrorKind::StorageFull.into());
            }
            self.room -= n;
            self.kept.extend_from_slice(&b[..n]);
            Ok(n)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_secret_in_a_packed_name_is_taken_out() {
        use crate::listed;
        let token = format!("ghp_{}", "a1B2c3D4e5F6".repeat(3));
        let names = vec![
            listed::line(listed::MADE, &format!("/p/{token}")),
            listed::line(listed::MADE, "/p/z"),
        ];
        let act = Act::ManyFiles {
            path: "/p".into(),
            files: 2,
            deleted: 0,
            other: 0,
            read: 0,
            names: listed::pack(names).remove(0),
        };
        let Act::ManyFiles { names, .. } = Cleaner::new().act(act) else {
            unreachable!()
        };
        let text = listed::text(&names).unwrap();
        assert!(
            !text.contains(&token) && text.contains("[REDACTED]"),
            "{text}"
        );
        assert!(text.ends_with("w/p/z"), "{text}");
    }

    #[test]
    fn rows_wait_for_room_on_a_full_disk() {
        let mut w = Writer::new(Disk {
            kept: vec![],
            room: 100,
        });
        for i in 0..20 {
            w.put(row(i, "/a")).unwrap();
        }
        w.flush().unwrap();
        assert!(w.full());
        assert_eq!((w.out.kept.len(), w.bytes), (100, 100));
        w.finish(0).unwrap();
        assert!(w.full());
        w.out.room = usize::MAX;
        w.flush().unwrap();
        assert!(!w.full());
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("r.jsonl");
        std::fs::write(&p, &w.out.kept).unwrap();
        let l = load(&p).unwrap();
        assert_eq!((l.check, l.rows.len(), l.lost), (Check::Whole, 21, 0));
    }

    #[test]
    fn a_disk_that_stays_full_costs_no_more_memory_and_what_is_missing_is_counted() {
        let mut w = Writer::new(Disk {
            kept: vec![],
            room: 0,
        });
        let long = "x".repeat(8000);
        for i in 0..2500 {
            w.put(row(i, &long)).unwrap();
            w.flush().unwrap();
        }
        assert!(w.waiting.len() < WAITING + 10_000);
        w.out.room = usize::MAX;
        w.flush().unwrap();
        w.put(row(3000, "/after")).unwrap();
        w.finish(0).unwrap();
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("r.jsonl");
        std::fs::write(&p, &w.out.kept).unwrap();
        let l = load(&p).unwrap();
        assert_eq!(l.check, Check::Whole);
        assert!(l.lost > 0);
        // All rows, the gap and the summary.
        assert_eq!(l.rows.len() as u64 - 2 + l.lost, 2501);
    }

    #[test]
    fn a_line_never_gets_too_long_to_be_sent() {
        let mut w = Writer::new(Vec::new());
        let long = [
            vec!["x".repeat(200_000)],
            vec!["\u{1}é".repeat(40_000)],
            vec!["a".into(); 90_000],
        ];
        for args in long {
            let act = Act::Args { args };
            w.put(Row {
                t: 1,
                pid: 1,
                ppid: 0,
                linked: false,
                act,
            })
            .unwrap();
        }
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("x.jsonl");
        w.flush().unwrap();
        std::fs::write(&p, &w.out).unwrap();
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(
            text.lines()
                .all(|l| l.len() <= LINE && l.contains('\u{2026}'))
        );
        let l = load(&p).unwrap();
        assert_eq!((l.check, l.rows.len()), (Check::Open, 3));
    }

    #[test]
    fn a_file_reads_back_whole() {
        let d = tempfile::tempdir().unwrap();
        let l = load(&file(d.path())).unwrap();
        assert_eq!((l.check, l.rows.len(), l.lost), (Check::Whole, 5, 0));
        assert_eq!(l.rows[2], row(2, "/f2"));
    }

    #[test]
    fn a_changed_removed_moved_or_added_line_shows() {
        let d = tempfile::tempdir().unwrap();
        let p = file(d.path());
        let whole = std::fs::read_to_string(&p).unwrap();
        let lines: Vec<&str> = whole.lines().collect();
        let mut moved = lines.clone();
        moved.swap(0, 1);
        let mut gone = lines.clone();
        gone.remove(1);
        let mut more = lines.clone();
        more.push(lines[0]);
        let changed = whole.replace("/f1", "/g1");
        for (what, text, line) in [
            ("changed", changed, 2),
            ("moved", moved.join("\n"), 1),
            ("removed", gone.join("\n"), 2),
            ("added", more.join("\n"), 6),
            ("not a row", whole.replacen('{', "x", 1), 1),
        ] {
            std::fs::write(&p, text).unwrap();
            assert_eq!(load(&p).unwrap().check, Check::Broken { line }, "{what}");
        }
    }

    #[test]
    fn a_file_cut_off_at_the_end_is_not_called_whole() {
        let d = tempfile::tempdir().unwrap();
        let p = file(d.path());
        let text = std::fs::read_to_string(&p).unwrap();
        std::fs::write(&p, text.lines().take(3).collect::<Vec<_>>().join("\n")).unwrap();
        assert_eq!(load(&p).unwrap().check, Check::Open);
    }

    #[test]
    fn lost_rows_are_counted() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("r");
        let mut w = Writer::create(&p).unwrap();
        w.put(Row {
            act: Act::Gap { lost: 9 },
            ..row(1, "")
        })
        .unwrap();
        w.finish(2).unwrap();
        let l = load(&p).unwrap();
        assert_eq!(l.lost, 9);
        assert_eq!(
            l.rows[1].act,
            Act::Summary {
                rows: 1,
                lost: 9,
                still_running: 2
            }
        );
    }

    #[test]
    fn an_existing_file_is_never_written_over() {
        let d = tempfile::tempdir().unwrap();
        let p = file(d.path());
        assert!(Writer::create(&p).is_err());
    }

    #[test]
    fn many_hooks_at_once_keep_one_chain() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("calls");
        std::thread::scope(|s| {
            for i in 0..8 {
                let p = &p;
                s.spawn(move || {
                    (0..10).for_each(|k| append(p, vec![row(i * 10 + k, "/x")]).unwrap())
                });
            }
        });
        let l = load(&p).unwrap();
        assert_eq!((l.check, l.rows.len()), (Check::Open, 80));
    }

    #[cfg(unix)]
    #[test]
    fn only_the_owner_can_read_a_recording() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        assert_eq!(
            std::fs::metadata(file(d.path()))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    #[test]
    fn no_call_of_a_hook_makes_a_line_too_long() {
        let call = |session: usize, asks: usize| Act::Call {
            agent: "a".into(),
            session: "s".repeat(session),
            id: "i".repeat(session),
            tool: "t".into(),
            asks: vec!["x".into(); asks],
            source: crate::Source::Hook,
            sub: Default::default(),
        };
        for act in [call(200_000, 1), call(1, 90_000), call(200_000, 90_000)] {
            let mut out = vec![];
            let mut w = Writer::new(&mut out);
            w.put(Row { act, ..row(1, "") }).unwrap();
            w.flush().unwrap();
            drop(w);
            assert!(out.len() <= LINE + 1, "{}", out.len());
        }
    }
}
