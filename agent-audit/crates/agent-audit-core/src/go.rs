//! Where a program written in Go takes and gives the text of an encrypted connection. Go programs carry their own
//! encryption and are often shipped without symbols, but every one has the table its own stack traces are made from: the
//! names and places of all functions (`gopclntab`). The file may be made by an agent, so every number in it can be a lie.
use aho_corasick::AhoCorasick;

const NAMES: [&str; 3] = [
    "\0crypto/tls.(*Conn).Write\0",
    "\0crypto/tls.(*Conn).Read\0",
    "\0crypto/tls.(*Conn).Close\0",
];
/// Programs with C code in them have it before Go's own: so far into the code is looked for the beginning of Go's.
const BEFORE: u64 = 16 << 20;

/// Places in the file.
#[derive(Debug, Default, PartialEq)]
pub struct Places {
    pub write: u64,
    pub read: u64,
    /// Where `read` returns.
    pub read_ends: Vec<u64>,
    pub close: Option<u64>,
}

fn number(b: &[u8], at: u64, bytes: usize) -> Option<u64> {
    let at = usize::try_from(at).ok()?;
    let b = b.get(at..at.checked_add(bytes)?)?;
    Some(b.iter().rev().fold(0, |n, x| n << 8 | u64::from(*x)))
}

struct Section {
    address: u64,
    at: u64,
    long: u64,
}

struct Function {
    entry: u64,
    long: u64,
    ends: Vec<u64>,
}

/// `read` gives so many bytes of the file from a place on, or nothing when it does not have them or was asked for too
/// much. `None`: no program in Go 1.18 or newer, or one without encryption.
pub fn places(read: &mut dyn FnMut(u64, u64) -> Option<Vec<u8>>) -> Option<Places> {
    let head = read(0, 64)?;
    if !head.starts_with(b"\x7fELF\x02\x01") || number(&head, 58, 2)? != 64 {
        return None;
    }
    let is_end: fn(&[u8]) -> bool = match number(&head, 18, 2)? {
        62 => |code| code.first() == Some(&0xc3),
        183 => |code| code.starts_with(&[0xc0, 0x03, 0x5f, 0xd6]),
        _ => return None,
    };
    let sections = read(number(&head, 40, 8)?, number(&head, 60, 2)? * 64)?;
    let section = |s: &[u8]| {
        Some(Section {
            address: number(s, 16, 8)?,
            at: number(s, 24, 8)?,
            long: number(s, 32, 8)?,
        })
    };
    let names = sections.as_chunks::<64>().0;
    let names = section(names.get(usize::try_from(number(&head, 62, 2)?).ok()?)?)?;
    let names = read(names.at, names.long)?;
    let named = |name: &[u8]| {
        sections.as_chunks::<64>().0.iter().find_map(|s| {
            let of = names.get(usize::try_from(number(s, 0, 4)?).ok()?..)?;
            of.split(|b| *b == 0)
                .next()?
                .ends_with(name)
                .then(|| section(s))?
        })
    };
    let (table, code) = (named(b"gopclntab")?, named(b".text")?);

    let head = read(table.at, 72)?;
    // Go 1.18 and 1.20. Older ones passed values another way.
    if !matches!(number(&head, 0, 4)?, 0xffff_fff0 | 0xffff_fff1) || head[7] != 8 {
        return None;
    }
    let step = u64::from(head[6]);
    let part = |at| table.at.checked_add(number(&head, at, 8)?);
    let (names, names_end, steps, functions) = (part(32)?, part(40)?, part(56)?, part(64)?);
    let found = {
        // One byte earlier, for the end of the name before the first.
        let all = read(
            names.checked_sub(1)?,
            names_end.checked_sub(names)?.checked_add(1)?,
        )?;
        let mut found = [None; 3];
        for m in AhoCorasick::new(NAMES).ok()?.find_overlapping_iter(&all) {
            found[m.pattern().as_usize()].get_or_insert(m.start() as u64);
        }
        found
    };
    // Without these two there is nothing to see.
    let (write, get) = (found[0]?, found[1]?);

    let count = number(&head, 8, 8)?;
    let list = read(functions, count.checked_mul(8)?.checked_add(4)?)?;
    let mut window = (0, vec![]);
    let mut of = [const { None }; 3];
    for i in 0..count {
        let (entry, about) = (number(&list, i * 8, 4)?, number(&list, i * 8 + 4, 4)?);
        let inside = |w: &(u64, Vec<u8>)| {
            let at = about.checked_sub(w.0)?;
            w.1.get(usize::try_from(at).ok()?..)?
                .get(..20)
                .map(<[u8]>::to_vec)
        };
        let f = match inside(&window) {
            Some(f) => f,
            None => {
                let from = functions.checked_add(about)?;
                window = (about, read(from, 1 << 20).or_else(|| read(from, 20))?);
                inside(&window)?
            }
        };
        let name = Some(number(&f, 4, 4)?);
        if let Some(which) = found.iter().position(|n| *n == name) {
            let long = number(&list, i * 8 + 8, 4)?.checked_sub(entry)?;
            let from = steps.checked_add(number(&f, 16, 4)?)?;
            let steps = (1..=6).rev().find_map(|n| read(from, 1 << (2 * n)))?;
            of[which] = Some(Function {
                entry,
                long,
                ends: ends(&steps, step, long),
            });
            if of
                .iter()
                .zip(&found)
                .all(|(f, n)| f.is_some() || n.is_none())
            {
                break;
            }
        }
    }
    let [w, r, c] = of;
    let (w, r) = (w.filter(|_| write != get)?, r?);

    // The table says how far from the beginning of Go's code. Where that is, newer programs do not say here, but at the
    // place where a function returns there must be the instruction that does.
    let (low, high) = (
        w.entry.min(r.entry),
        (w.entry + w.long).max(r.entry + r.long),
    );
    let more = BEFORE.min(code.long.checked_sub(high)?);
    let start = code.at.checked_add(low)?;
    let mut bytes = read(start, high - low)?;
    let good = |bytes: &[u8], shift: u64| -> Option<Vec<u64>> {
        let is = |f: &Function, end: &&u64| {
            let at = usize::try_from(shift + f.entry - low + **end).ok();
            at.and_then(|at| bytes.get(at..)).is_some_and(is_end)
        };
        // Other instructions can stand where a function is as deep as at its beginning, such as the call for more room.
        let mut all = [&r, &w].map(|f| {
            f.ends
                .iter()
                .filter(|e| is(f, e))
                .copied()
                .collect::<Vec<_>>()
        });
        (all.iter().all(|a| a.len() >= 2)).then(|| std::mem::take(&mut all[0]))
    };
    let said = number(&head, 24, 8)?.checked_sub(code.address);
    let mut answer = good(&bytes, 0).map(|e| (0, e));
    if answer.is_none() {
        bytes = read(start, high - low + more)?;
        answer = said
            .filter(|s| *s <= more)
            .into_iter()
            .chain((0..=more).step_by(16))
            .find_map(|shift| Some((shift, good(&bytes, shift)?)));
    }
    let (shift, ends) = answer?;
    let place = |f: &Function| code.at + shift + f.entry;
    Some(Places {
        write: place(&w),
        read: place(&r),
        read_ends: ends.iter().map(|e| place(&r) + e).collect(),
        close: c.filter(|c| shift + c.entry < code.long).map(|c| place(&c)),
    })
}

/// The places after the first where a function has given back all of its stack: that is where it returns. The table says
/// from where to where the stack is how deep, as differences to what came before.
fn ends(steps: &[u8], step: u64, long: u64) -> Vec<u64> {
    let mut b = steps;
    let mut next = || {
        let mut n = 0_u64;
        for shift in [0, 7, 14, 21, 28] {
            let byte = *b.split_off_first()?;
            n |= u64::from(byte & 0x7f) << shift;
            if byte < 0x80 {
                return Some(n);
            }
        }
        None
    };
    let (mut deep, mut at, mut out) = (-1_i64, 0_u64, vec![]);
    while at < long {
        let Some(change) = next().filter(|c| *c != 0 || at == 0) else {
            break;
        };
        // The lowest bit is the sign.
        deep += (change >> 1) as i64 ^ -((change & 1) as i64);
        if deep == 0 && at > 0 {
            out.push(at);
        }
        let Some(go) = next() else { break };
        at += go * step;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: u64 = 0x40_1000;
    /// Entry in Go's code, length, and the depth of the stack from place to place (from, depth).
    type Made<'a> = (&'a str, u32, u32, &'a [(u32, i64)]);
    /// As the compiler makes them: a check for room at both ends, and two returns.
    const DEEP: &[(u32, i64)] = &[
        (0, 0),
        (8, 0x60),
        (40, 0),
        (41, 0x60),
        (70, 0),
        (71, 0x60),
        (90, 0),
    ];
    const ALL: [Made; 5] = [
        ("runtime.text", 0, 64, &[(0, 0)]),
        ("crypto/tls.(*Conn).WriteTo", 64, 64, &[(0, 0)]),
        ("crypto/tls.(*Conn).Write", 128, 100, DEEP),
        ("crypto/tls.(*Conn).Read", 256, 100, DEEP),
        ("crypto/tls.(*Conn).Close", 384, 64, &[(0, 0)]),
    ];

    /// A program with C code of this length before Go's.
    fn made(machine: u16, before: usize, functions: &[Made]) -> Vec<u8> {
        let step = if machine == 62 { 1 } else { 4 };
        let mut code = vec![0x90; before];
        let (mut names, mut steps) = (vec![], vec![0]);
        let (mut list, mut about) = (vec![], vec![]);
        for (name, entry, long, deep) in functions {
            let begin = before + (entry * step) as usize;
            code.resize(begin + (long * step) as usize, 0x90);
            for at in [40, 70] {
                if deep.len() > 1 {
                    let end: &[u8] = if step == 1 {
                        &[0xc3]
                    } else {
                        &[0xc0, 0x03, 0x5f, 0xd6]
                    };
                    let at = begin + at * step as usize;
                    code[at..at + end.len()].copy_from_slice(end);
                }
            }
            let at = 8 * functions.len() + 4 + about.len();
            list.extend((entry * step).to_le_bytes());
            list.extend((at as u32).to_le_bytes());
            for n in [entry * step, names.len() as u32, 0, 0, steps.len() as u32] {
                about.extend(n.to_le_bytes());
            }
            names.extend(name.bytes().chain([0]));
            let mut was = -1;
            for (i, (from, depth)) in deep.iter().enumerate() {
                let change = depth - was;
                was = *depth;
                let to = deep.get(i + 1).map_or(*long, |d| d.0);
                for mut n in [(change << 1 ^ change >> 63) as u64, u64::from(to - from)] {
                    while n > 0x7f {
                        steps.push(n as u8 | 0x80);
                        n >>= 7;
                    }
                    steps.push(n as u8);
                }
            }
            steps.push(0);
        }
        let last = functions.last().map_or(0, |f| (f.1 + f.2) * step);
        list.extend(last.to_le_bytes());
        list.extend(about);
        let mut table = 0xffff_fff1_u32.to_le_bytes().to_vec();
        table.extend([0, 0, step as u8, 8]);
        // The end of the header, then the names, the steps and the functions.
        let at = |parts: &[&Vec<u8>]| 73 + parts.iter().map(|p| p.len() as u64).sum::<u64>();
        for n in [
            functions.len() as u64,
            0,
            0,
            at(&[]),
            at(&[&names]),
            0,
            at(&[&names]),
            at(&[&names, &steps]),
        ] {
            table.extend(n.to_le_bytes());
        }
        table.push(0);
        table.extend(names.iter().chain(&steps).chain(&list));

        let strings = b"\0.text\0.data.rel.ro.gopclntab\0".to_vec();
        let mut file = b"\x7fELF\x02\x01".to_vec();
        file.resize(64, 0);
        let mut sections = vec![0; 64];
        for (name, address, bytes) in [(1_u32, TEXT, &code), (7, 0, &table), (0, 0, &strings)] {
            let mut s = name.to_le_bytes().to_vec();
            s.extend([0; 12]);
            for n in [address, file.len() as u64, bytes.len() as u64] {
                s.extend(n.to_le_bytes());
            }
            s.resize(64, 0);
            sections.extend(s);
            file.extend(bytes);
        }
        file[18..20].copy_from_slice(&machine.to_le_bytes());
        let at = file.len() as u64;
        file[40..48].copy_from_slice(&at.to_le_bytes());
        file[58..60].copy_from_slice(&64_u16.to_le_bytes());
        file[60..62].copy_from_slice(&4_u16.to_le_bytes());
        file[62..64].copy_from_slice(&3_u16.to_le_bytes());
        file.extend(sections);
        file
    }
    fn of(file: &[u8]) -> Option<Places> {
        let mut left = 64_u64 << 20;
        places(&mut |at, long| {
            left = left.checked_sub(long)?;
            let at = usize::try_from(at).ok()?;
            Some(
                file.get(at..at.checked_add(usize::try_from(long).ok()?)?)?
                    .to_vec(),
            )
        })
    }

    #[test]
    fn the_places_are_found_without_symbols() {
        let want = |go: u64, step: u64| Places {
            write: go + 128 * step,
            read: go + 256 * step,
            read_ends: vec![go + 296 * step, go + 326 * step],
            close: Some(go + 384 * step),
        };
        assert_eq!(of(&made(62, 0, &ALL)), Some(want(64, 1)));
        assert_eq!(of(&made(183, 0, &ALL)), Some(want(64, 4)));
        // C code comes first, and nothing says how much.
        assert_eq!(of(&made(62, 4096, &ALL)), Some(want(64 + 4096, 1)));
        // The table says it, as older programs do.
        let mut f = made(62, 4096, &ALL);
        let table = f
            .windows(4)
            .position(|w| w == [0xf1, 0xff, 0xff, 0xff])
            .unwrap();
        f[table + 24..table + 32].copy_from_slice(&(TEXT + 4096).to_le_bytes());
        assert_eq!(of(&f), Some(want(64 + 4096, 1)));
    }

    #[test]
    fn other_programs_have_none() {
        assert_eq!(of(b""), None);
        assert_eq!(of(&made(62, 0, &ALL[..2])), None, "Go without encryption");
        assert_eq!(of(&made(3, 0, &ALL)), None, "another processor");
        assert_eq!(
            of(&std::fs::read("/proc/self/exe").unwrap_or_default()),
            None
        );
        let old = made(62, 0, &ALL);
        let table = old
            .windows(4)
            .position(|w| w == [0xf1, 0xff, 0xff, 0xff])
            .unwrap();
        let mut old = old;
        old[table] = 0xfa;
        assert_eq!(of(&old), None, "Go 1.17");
        // The instructions where the functions should return are others: this is not the place.
        let mut other = made(62, 0, &ALL);
        for b in &mut other[64..table] {
            *b = 0x90;
        }
        assert_eq!(of(&other), None);
    }

    #[test]
    fn a_file_that_lies_is_no_problem() {
        let good = made(62, 64, &ALL);
        for at in 0..good.len() {
            for lie in [0, 1, 0x7f, 0xff] {
                let mut b = good.clone();
                b[at] = lie;
                of(&b);
            }
            of(&good[..at]);
        }
    }
}
