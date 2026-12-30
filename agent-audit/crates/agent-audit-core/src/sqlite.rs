//! Reads the newest rows of one table of an `SQLite` file, and nothing else. An agent that keeps its session in such a file
//! has it open while the recorder looks, so its log (`-wal`) is read too. The file is the user's and may hold anything: what
//! does not fit ends the reading.
use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom};

/// A value of a row. Numbers with a fraction and bytes are left out.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Int(i64),
    Text(String),
}

/// A row longer than this is passed over.
const LONGEST: usize = 16 << 20;
/// Pages that are read at most, so that a loop in the file ends.
const PAGES: u32 = 50_000;

struct Pages<D, W> {
    db: D,
    wal: Option<W>,
    /// Where the newest copy of a page is in the log.
    newer: HashMap<u32, u64>,
    size: usize,
    usable: usize,
    left: u32,
}

fn u16_at(b: &[u8], at: usize) -> Option<usize> {
    Some(usize::from(u16::from_be_bytes(
        b.get(at..at + 2)?.try_into().ok()?,
    )))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// A number of one to nine bytes, and how many it took.
fn varint(b: &[u8]) -> Option<(u64, usize)> {
    let mut n = 0u64;
    for i in 0..8 {
        let x = *b.get(i)?;
        n = n << 7 | u64::from(x & 0x7f);
        if x & 0x80 == 0 {
            return Some((n, i + 1));
        }
    }
    Some((n << 8 | u64::from(*b.get(8)?), 9))
}

fn read_at(f: &mut (impl Read + Seek), at: u64, size: usize) -> Option<Vec<u8>> {
    f.seek(SeekFrom::Start(at)).ok()?;
    let mut b = vec![0; size];
    f.read_exact(&mut b).ok()?;
    Some(b)
}

impl<D: Read + Seek, W: Read + Seek> Pages<D, W> {
    fn new(mut db: D, mut wal: Option<W>) -> Option<Self> {
        let head = read_at(&mut db, 0, 100)?;
        if !head.starts_with(b"SQLite format 3\0") {
            return None;
        }
        let size = match u16_at(&head, 16)? {
            1 => 65536,
            n if n >= 512 && n.is_power_of_two() => n,
            _ => return None,
        };
        let usable = size - usize::from(head[20]);
        let mut newer = HashMap::new();
        if let Some(w) = &mut wal
            && let Some(head) = read_at(w, 0, 32)
            && u32_at(&head, 8)? as usize == size
        {
            // Only what was committed counts, and what is left of an older log has other marks.
            let (mut at, mut waiting) = (32u64, vec![]);
            while let Some(frame) = read_at(w, at, 24) {
                if frame[8..16] != head[16..24] {
                    break;
                }
                waiting.push((u32_at(&frame, 0)?, at + 24));
                if u32_at(&frame, 4)? != 0 {
                    newer.extend(waiting.drain(..));
                }
                at += 24 + size as u64;
            }
        }
        (usable >= 480).then_some(Self {
            db,
            wal,
            newer,
            size,
            usable,
            left: PAGES,
        })
    }

    fn page(&mut self, n: u32) -> Option<Vec<u8>> {
        self.left = self.left.checked_sub(1)?;
        match (self.newer.get(&n), &mut self.wal) {
            (Some(at), Some(w)) => read_at(w, *at, self.size),
            _ => read_at(
                &mut self.db,
                u64::from(n.checked_sub(1)?) * self.size as u64,
                self.size,
            ),
        }
    }

    /// Gives every row of a table to `each`, the newest first, until that says no.
    fn walk(&mut self, root: u32, each: &mut impl FnMut(&[Value]) -> bool) -> Option<()> {
        let mut todo = vec![root];
        while let Some(n) = todo.pop() {
            let page = self.page(n)?;
            // The first page begins with the head of the file.
            let at = if n == 1 { 100 } else { 0 };
            let cells = u16_at(&page, at + 3)?;
            match page[at] {
                0x05 => {
                    for i in 0..cells {
                        let cell = u16_at(&page, at + 12 + 2 * i)?;
                        todo.push(u32_at(&page, cell)?);
                    }
                    todo.push(u32_at(&page, at + 8)?);
                }
                0x0d => {
                    for i in (0..cells).rev() {
                        let cell = page.get(u16_at(&page, at + 8 + 2 * i)?..)?;
                        if let Some(row) = self.row(cell)
                            && !each(&row)
                        {
                            return Some(());
                        }
                    }
                }
                _ => return None,
            }
        }
        Some(())
    }

    fn row(&mut self, cell: &[u8]) -> Option<Vec<Value>> {
        let (size, a) = varint(cell)?;
        let (_, b) = varint(&cell[a..])?;
        let size = usize::try_from(size).ok().filter(|s| *s <= LONGEST)?;
        let cell = &cell[a + b..];
        // What does not fit on the page goes on in others.
        let most = self.usable - 35;
        let here = if size <= most {
            size
        } else {
            let least = (self.usable - 12) * 32 / 255 - 23;
            let k = least + (size - least) % (self.usable - 4);
            if k <= most { k } else { least }
        };
        let mut all = cell.get(..here)?.to_vec();
        if here < size {
            let mut next = u32_at(cell, here)?;
            while all.len() < size {
                let page = self.page(next)?;
                next = u32_at(&page, 0)?;
                let part = (size - all.len()).min(self.usable - 4);
                all.extend_from_slice(page.get(4..4 + part)?);
            }
        }
        values(&all)
    }
}

fn values(b: &[u8]) -> Option<Vec<Value>> {
    let (head, mut at) = varint(b)?;
    let head = usize::try_from(head).ok()?;
    let (mut data, mut out) = (b.get(head..)?, vec![]);
    while at < head {
        let (kind, n) = varint(b.get(at..head)?)?;
        at += n;
        let size = match kind {
            0 | 8 | 9 => 0,
            1..=4 => kind as usize,
            5 => 6,
            6 | 7 => 8,
            10 | 11 => return None,
            n => usize::try_from((n - 12) / 2).ok()?,
        };
        let (v, rest) = data.split_at_checked(size)?;
        data = rest;
        out.push(match kind {
            1..=6 => {
                let first = if v[0] & 0x80 == 0 { 0 } else { -1 };
                Value::Int(v.iter().fold(first, |n, x| n << 8 | i64::from(*x)))
            }
            8 | 9 => Value::Int(i64::from(kind == 9)),
            n if n >= 13 && n % 2 == 1 => Value::Text(String::from_utf8_lossy(v).into_owned()),
            _ => Value::Null,
        });
    }
    Some(out)
}

/// The names of a table's columns, in the order that its rows have them.
pub fn columns<D: Read + Seek, W: Read + Seek>(
    db: D,
    wal: Option<W>,
    table: &str,
) -> Option<Vec<String>> {
    let mut made = None;
    Pages::new(db, wal)?.walk(1, &mut |r| {
        if let [Value::Text(kind), Value::Text(name), .., Value::Text(sql)] = r
            && kind == "table"
            && name == table
        {
            made = Some(sql.clone());
        }
        made.is_none()
    })?;
    let made = made?;
    let (mut names, mut deep, mut begins) = (vec![], 0usize, 0);
    let all = made.get(made.find('(')? + 1..)?;
    // A comma inside brackets is a part of one column.
    for (i, c) in all.char_indices() {
        match c {
            '(' => deep += 1,
            ')' if deep > 0 => deep -= 1,
            ',' | ')' if deep == 0 => {
                let one = all[begins..i].split_whitespace().next()?;
                let quote = ['`', '"', '[', ']', '\''];
                names.push(one.trim_matches(quote).to_ascii_lowercase());
                begins = i + 1;
                if c == ')' {
                    break;
                }
            }
            _ => {}
        }
    }
    // These stand behind the columns.
    let rule = ["constraint", "primary", "foreign", "unique", "check"];
    names.retain(|n| !rule.iter().any(|r| n.split('(').next() == Some(r)));
    Some(names)
}

/// The rows of this table, the newest first, until `each` says no. `None` when the file is none, or is being changed.
pub fn newest<D: Read + Seek, W: Read + Seek>(
    db: D,
    wal: Option<W>,
    table: &str,
    mut each: impl FnMut(&[Value]) -> bool,
) -> Option<()> {
    let mut pages = Pages::new(db, wal)?;
    let mut root = None;
    pages.walk(1, &mut |r| {
        if let [Value::Text(kind), Value::Text(name), _, Value::Int(at), ..] = r
            && kind == "table"
            && name == table
        {
            root = u32::try_from(*at).ok();
        }
        root.is_none()
    })?;
    pages.walk(root?, &mut each)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// Made by `SQLite` itself: `tests/sqlite/make.py`.
    const DB: &[u8] = include_bytes!("../tests/sqlite/a.db");
    const WAL: &[u8] = include_bytes!("../tests/sqlite/a.db-wal");

    fn rows(db: &[u8], wal: Option<&[u8]>, table: &str) -> Option<Vec<Vec<Value>>> {
        let mut out = vec![];
        newest(Cursor::new(db), wal.map(Cursor::new), table, |r| {
            out.push(r.to_vec());
            true
        })?;
        Some(out)
    }

    #[test]
    fn the_newest_rows_come_first_with_long_ones_whole() {
        let all = rows(DB, None, "part").unwrap();
        assert_eq!(all.len(), 300);
        for (i, r) in all.iter().enumerate() {
            let n = 299 - i;
            // Every 50th row is longer than a page.
            let long = if n % 50 == 0 { 9000 } else { 10 };
            let text = |s: String| Value::Text(s);
            assert_eq!(r[0], text(format!("prt_{n}")));
            assert_eq!(r[1], Value::Int(1_798_449_803_461 + n as i64));
            assert_eq!(r[2], text("x".repeat(long)));
            assert_eq!(r[3..], [Value::Null, Value::Int(-(n as i64))][..], "{n}");
        }
    }

    #[test]
    fn what_was_committed_to_the_log_counts_and_the_rest_does_not() {
        let all = rows(DB, Some(WAL), "part").unwrap();
        assert_eq!(all.len(), 301);
        assert_eq!(all[0][0], Value::Text("new".into()));
        assert_eq!(all[1][2], Value::Text("changed".into()));
        // The end of the log is missing: the commit is not whole.
        let cut = &WAL[..32 + 24 + 100];
        assert_eq!(rows(DB, Some(cut), "part").unwrap().len(), 300);
    }

    #[test]
    fn the_columns_have_the_names_that_the_table_was_made_with() {
        let of = |db: &[u8], table| columns(Cursor::new(db), None::<Cursor<&[u8]>>, table);
        assert_eq!(
            of(DB, "part").unwrap(),
            ["id", "made", "data", "none", "less"]
        );
        let opencode = include_bytes!("../tests/sqlite/opencode.db");
        let session = of(opencode, "session").unwrap();
        // `CONSTRAINT` and what stands in brackets is none.
        assert_eq!(session, ["id", "parent_id", "title", "cost"]);
        assert!(of(DB, "nothing").is_none());
    }

    #[test]
    fn it_stops_when_told_and_reads_no_other_file() {
        let mut n = 0;
        let mut three = |_: &[Value]| {
            n += 1;
            n < 3
        };
        newest(Cursor::new(DB), None::<Cursor<&[u8]>>, "part", &mut three).unwrap();
        assert_eq!(n, 3);
        assert!(rows(DB, None, "none").is_none());
        assert!(rows(b"hello", None, "part").is_none());
        // Whatever somebody wrote there, reading ends.
        for at in (0..DB.len()).step_by(97) {
            for x in [0, 5, 13, 0xff] {
                let mut b = DB.to_vec();
                b[at] = x;
                let _ = rows(&b, Some(WAL), "part");
            }
        }
    }
}
