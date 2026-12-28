//! Where functions are in a program without symbols, by the errors they report. The bytes of a function change with every
//! compiler and version. BoringSSL, and AWS-LC that comes from it, name with each error its library, its reason, its
//! source file and its line, and those go together the same way in all versions. The file may be made by an agent, so
//! every number in it can be a lie.

/// No function that is looked for is longer.
pub(crate) const LONG: u64 = 4096;
const PIECE: u64 = 4 << 20;
/// Names of the source file in one program: it may have more than one copy of the library.
const COPIES: usize = 4;

/// One source file of a library, and the reasons of its errors that say which function it is.
pub(crate) struct Source {
    /// How its name ends.
    pub file: &'static [u8],
    /// Every error also says which library it is of. That finds them when the file has another name one day.
    pub library: u32,
    pub reasons: &'static [u32],
}

/// How errors are known to be of a source file.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum By {
    /// They give its name. Quick: a program without the name has only its text looked through.
    Name,
    /// The same with the name among the code, where some linkers put it.
    NameInCode,
    /// They give the library, whatever the name is. All code is looked through.
    Library,
}

struct Part {
    runs: bool,
    at: u64,
    address: u64,
    long: u64,
}

pub(crate) struct Error {
    pub at: u64,
    pub reason: u32,
    pub line: u32,
}

pub(crate) fn number(b: &[u8], at: usize, bytes: usize) -> Option<u64> {
    let b = b.get(at..at.checked_add(bytes)?)?;
    Some(b.iter().rev().fold(0, |n, x| n << 8 | u64::from(*x)))
}

pub(crate) fn four(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        b.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

pub(crate) type Read<'a> = &'a mut dyn FnMut(u64, u64) -> Option<Vec<u8>>;

/// The part in pieces, each with `over` bytes of the next: `see` gets the bytes and how far into the part they are.
fn pieces(read: Read, p: &Part, over: u64, see: &mut dyn FnMut(&[u8], u64)) -> Option<()> {
    let mut from = 0;
    while from < p.long {
        let b = read(p.at + from, (PIECE + over).min(p.long - from))?;
        see(&b, from);
        from += PIECE;
    }
    Some(())
}

/// A program's file.
pub(crate) struct Program {
    parts: Vec<(u64, Part)>,
    list: Option<Listed>,
    arm: bool,
    /// Always loaded at the addresses that it says.
    fixed: bool,
}

impl Program {
    /// `read` gives so many bytes of the file from a place on, or nothing when it does not have them or was asked for too
    /// much. `None`: no program for a processor this knows.
    pub(crate) fn new(read: Read) -> Option<Self> {
        let head = read(0, 64)?;
        if !head.starts_with(b"\x7fELF\x02\x01") || number(&head, 54, 2)? != 56 {
            return None;
        }
        let arm = match number(&head, 18, 2)? {
            62 => false,
            183 => true,
            _ => return None,
        };
        let all = read(number(&head, 32, 8)?, number(&head, 56, 2)? * 56)?;
        let all = all.as_chunks::<56>().0;
        let parts: Vec<(u64, Part)> = all
            .iter()
            .filter(|p| p[..4] == [1, 0, 0, 0])
            .filter_map(|p| {
                let part = Part {
                    runs: p[4] & 1 != 0,
                    at: number(p, 8, 8)?,
                    address: number(p, 16, 8)?,
                    long: number(p, 32, 8)?,
                };
                part.at.checked_add(part.long)?;
                part.address.checked_add(part.long)?;
                Some((number(p, 4, 4)?, part))
            })
            .collect();

        let list = all
            .iter()
            .find(|p| four(&p[..], 0) == Some(0x6474_e550))
            .and_then(|p| {
                Listed::new(read, number(p, 8, 8)?, number(p, 16, 8)?, number(p, 32, 8)?)
            });
        let fixed = number(&head, 16, 2)? == 2;
        Some(Self {
            parts,
            list,
            arm,
            fixed,
        })
    }

    /// Looks for errors of `source`. `known` says what they mean, or that they are not the right ones.
    pub(crate) fn find<T>(
        &self,
        read: Read,
        source: &Source,
        by: By,
        known: &mut dyn FnMut(Read, &[Error]) -> Option<T>,
    ) -> Option<T> {
        if by == By::Library {
            return self.named(read, source, None, known);
        }
        let parts = &self.parts;
        // Where the name may begin, and where it does at the latest: what is before it may look like a part of it.
        let mut names: Vec<(u64, u64)> = vec![];
        let runs = by == By::NameInCode;
        for (_, p) in parts.iter().filter(|(f, p)| f & 2 == 0 && p.runs == runs) {
            pieces(read, p, 256, &mut |b, from| {
                for i in memchr::memmem::find_iter(b, source.file) {
                    let long = b[..i]
                        .iter()
                        .rev()
                        .take(200)
                        .take_while(|c| (b' '..=b'~').contains(*c))
                        .count();
                    let name = p.address + from + i as u64;
                    if names.len() < COPIES && !names.iter().any(|n| n.1 == name) {
                        names.push((name - long as u64, name));
                    }
                }
            })?;
        }
        names
            .into_iter()
            .find_map(|name| self.named(read, source, Some(name), known))
    }

    fn named<T>(
        &self,
        read: Read,
        source: &Source,
        name: Option<(u64, u64)>,
        known: &mut dyn FnMut(Read, &[Error]) -> Option<T>,
    ) -> Option<T> {
        let mut errors = vec![];
        for (_, p) in self.parts.iter().filter(|(_, p)| p.runs) {
            let before = errors.len();
            pieces(read, p, 64, &mut |b, from| {
                let address = p.address + from;
                if self.arm {
                    on_arm(b, address, name, source, &mut errors);
                } else {
                    on_intel(b, address, name, source, self.fixed, &mut errors);
                }
            })?;
            if errors.len() > before
                && let Some(f) = known(read, &errors)
            {
                return Some(f);
            }
        }
        None
    }

    /// Finds where the function with one of these errors begins, and how long it is: its place in the file.
    pub(crate) fn starts(&self, read: Read, errors: &[Error]) -> Option<Starts<'_>> {
        let (parts, list, arm) = (&self.parts, self.list.as_ref(), self.arm);
        let near: Vec<u64> = errors.iter().map(|e| e.at).collect();
        let mut called = vec![];
        if list.is_none() {
            for (_, p) in parts.iter().filter(|(_, p)| p.runs) {
                pieces(read, p, 8, &mut |b, from| {
                    calls(b, p.address + from, arm, &near, &mut called);
                })?;
            }
        }
        Some(Starts { of: self, called })
    }
}

pub(crate) struct Starts<'a> {
    of: &'a Program,
    called: Vec<u64>,
}

impl Starts<'_> {
    pub(crate) fn of(&self, read: Read, at: u64) -> Option<(u64, u64)> {
        let (parts, list, arm) = (&self.of.parts, self.of.list.as_ref(), self.of.arm);
        let p = &parts
            .iter()
            .find(|(_, p)| p.runs && p.address <= at && at - p.address < p.long)?
            .1;
        if let Some((from, to)) = list.and_then(|l| l.function(read, at)) {
            return Some((p.at + from.checked_sub(p.address)?, to - from));
        }
        let (from, to) = (
            at.saturating_sub(LONG).max(p.address),
            (at + LONG).min(p.address + p.long),
        );
        let b = read(p.at + (from - p.address), to - from)?;
        let begins = |a: &u64| self.called.contains(a) || begins(&b, (a - from) as usize, *a, arm);
        let start = (from + 1..=at).rev().find(begins)?;
        let end = (at + 1..to).find(begins).unwrap_or(to);
        Some((p.at + (start - p.address), end - start))
    }
}

/// `mov` of a number, and what else there is between the parts of a call that reports an error. Gives how long the
/// instruction is, and the register and number.
fn intel(b: &[u8]) -> Option<(usize, Option<(u8, u32)>)> {
    match b {
        [0x41, r @ 0xb8..=0xbf, ..] => Some((6, Some((r - 0xb8 + 8, four(b, 2)?)))),
        [r @ 0xb8..=0xbf, ..] => Some((5, Some((r - 0xb8, four(b, 1)?)))),
        [0x31, r, ..] if *r >= 0xc0 => Some((2, None)),
        [0x48 | 0x4c, 0x8d, r, ..] if r & 0xc7 == 5 => Some((7, None)),
        _ => None,
    }
}

fn on_intel(
    b: &[u8],
    address: u64,
    name: Option<(u64, u64)>,
    source: &Source,
    fixed: bool,
    errors: &mut Vec<Error>,
) {
    let mut look = |at: usize| {
        let mut values = [None; 16];
        let mut see = |of: Option<(u8, u32)>| {
            if let Some((r, n)) = of {
                values[usize::from(r)].get_or_insert(n);
            }
        };
        let mut to = at;
        while let Some((long, of)) = b.get(to..).and_then(intel) {
            see(of);
            to += long;
        }
        let mut to = at;
        for _ in 0..8 {
            let before = [6, 5, 7, 2].into_iter().find_map(|long| {
                let start = to.checked_sub(long)?;
                intel(b.get(start..)?).filter(|(l, _)| *l == long)
            });
            let Some((long, of)) = before else { break };
            see(of);
            to -= long;
        }
        // rdi, then rdx and r8, or rsi and rcx where the compiler left out the argument that is not used.
        add(
            errors,
            source,
            address + at as u64,
            values[7],
            [(values[2], values[8]), (values[6], values[1])],
        );
    };
    let Some((first, last)) = name else {
        return b
            .windows(5)
            .enumerate()
            .filter(|(_, w)| w[0] == 0xbf && four(w, 1) == Some(source.library))
            .for_each(|(i, _)| look(i));
    };
    let long = (last - first) as u32;
    // `lea` with how far it is from the next instruction.
    for i in memchr::memchr_iter(0x8d, b) {
        let next = address + i as u64 + 6;
        let far = i >= 1 && b[i - 1] == 0x48 && b.get(i + 1).is_some_and(|r| r & 0xc7 == 5);
        let far = four(b, i + 2).filter(|_| far);
        if far.is_some_and(|n| (last.wrapping_sub(next) as u32).wrapping_sub(n) <= long) {
            look(i - 1);
        }
    }
    // Or `mov` of the address itself.
    if fixed && u32::try_from(last).is_ok() {
        for (i, _) in b.iter().enumerate().filter(|(_, x)| *x & 0xf8 == 0xb8) {
            if four(b, i + 1).is_some_and(|n| (last as u32).wrapping_sub(n) <= long) {
                look(i);
            }
        }
    }
}

fn on_arm(
    b: &[u8],
    address: u64,
    name: Option<(u64, u64)>,
    source: &Source,
    errors: &mut Vec<Error>,
) {
    let code = b.as_chunks::<4>().0;
    let at = |i: usize| code.get(i).map(|c| u32::from_le_bytes(*c));
    let set = |c: u32| (c & 0xffe0_0000 == 0x5280_0000).then_some((c & 31, c >> 5 & 0xffff));
    for i in 0..code.len() {
        let Some(c) = at(i) else { break };
        let here = address + i as u64 * 4;
        if let Some((first, last)) = name {
            // adrp: the page of the address. The next instructions add the rest.
            if c & 0x9f00_0000 != 0x9000_0000 {
                continue;
            }
            let pages = (c >> 5 & 0x7_ffff) << 2 | c >> 29 & 3;
            let pages = i64::from((pages << 11).cast_signed() >> 11) << 12;
            let page = (here & !4095).wrapping_add_signed(pages);
            let adds = |c: u32| {
                c & 0xffc0_0000 == 0x9100_0000
                    && (first..=last).contains(&page.wrapping_add(u64::from(c >> 10 & 4095)))
            };
            if !(first & !4095..=last).contains(&page)
                || !(i + 1..i + 12)
                    .filter_map(at)
                    .any(|a| a >> 5 & 31 == c & 31 && adds(a))
            {
                continue;
            }
        } else if set(c) != Some((0, source.library)) {
            continue;
        }
        // Up to where the code goes somewhere else.
        let leaves = |c: &u32| {
            matches!(c >> 26, 0b00_0101 | 0b10_0101)
                || matches!(c >> 24, 0x34..=0x37 | 0x54 | 0xb4..=0xb7 | 0xd6)
        };
        let mut values = [None; 32];
        let after = (i..i + 12).map_while(at).take_while(|c| !leaves(c));
        let before = (i.saturating_sub(8)..i)
            .rev()
            .map_while(at)
            .take_while(|c| !leaves(c));
        for (r, n) in after.chain(before).filter_map(set) {
            values[r as usize].get_or_insert(n);
        }
        let ways = [(values[2], values[4]), (values[1], values[3])];
        add(errors, source, here, values[0], ways);
    }
}

/// An error, when the numbers are there in one of the two ways to give them.
fn add(
    errors: &mut Vec<Error>,
    source: &Source,
    at: u64,
    library: Option<u32>,
    ways: [(Option<u32>, Option<u32>); 2],
) {
    let told = ways.into_iter().find_map(|(reason, line)| reason.zip(line));
    let Some((reason, line)) = told.filter(|_| library == Some(source.library)) else {
        return;
    };
    // Pieces overlap.
    if source.reasons.contains(&reason)
        && errors.len() < 10_000
        && !errors.iter().any(|e| e.at == at)
    {
        errors.push(Error { at, reason, line });
    }
}

/// The list of functions that programs carry for their own errors (`.eh_frame_hdr`). Agents made with Bun have none.
pub(crate) struct Listed {
    at: u64,
    address: u64,
    /// Where each begins and where more is said about it, both from `address` on.
    table: Vec<[u8; 8]>,
}

impl Listed {
    pub(crate) fn new(read: Read, at: u64, address: u64, long: u64) -> Option<Self> {
        let b = read(at, long)?;
        // How the numbers are written. No linker does it in another way.
        if !b.starts_with(&[1, 0x1b, 3, 0x3b]) {
            return None;
        }
        let table = b.get(12..)?.as_chunks::<8>().0;
        let table = table.get(..four(&b, 8)? as usize)?.to_vec();
        Some(Self { at, address, table })
    }

    /// The function that has this address in it: where it begins and ends.
    pub(crate) fn function(&self, read: Read, address: u64) -> Option<(u64, u64)> {
        let is = |n: &[u8]| i64::from(u32::from_le_bytes([n[0], n[1], n[2], n[3]]).cast_signed());
        let begins = |t: &[u8; 8]| self.address.wrapping_add_signed(is(&t[..4]));
        let i = self.table.partition_point(|t| begins(t) <= address);
        let t = self.table.get(i.checked_sub(1)?)?;
        let more = read(self.at.checked_add_signed(is(&t[4..]))?, 16)?;
        let end = begins(t).checked_add(number(&more, 12, 4)?)?;
        (address < end).then_some((begins(t), end))
    }
}

/// Where calls go to, when that is not far before one of the errors: a function begins there, however it was compiled.
fn calls(b: &[u8], address: u64, arm: bool, near: &[u64], called: &mut Vec<u64>) {
    let (Some(first), Some(last)) = (near.iter().min(), near.iter().max()) else {
        return;
    };
    let any = first.saturating_sub(LONG)..=*last;
    let mut see = |to: u64| {
        if any.contains(&to)
            && near.iter().any(|at| at.wrapping_sub(to) < LONG)
            && !called.contains(&to)
        {
            called.push(to);
        }
    };
    if arm {
        for (i, c) in b.as_chunks::<4>().0.iter().enumerate() {
            let c = u32::from_le_bytes(*c);
            if c >> 26 == 0b10_0101 {
                let far = i64::from((c << 6).cast_signed() >> 6) * 4;
                see((address + i as u64 * 4).wrapping_add_signed(far));
            }
        }
    } else {
        for i in memchr::memchr_iter(0xe8, b) {
            let Some(far) = four(b, i + 1) else { break };
            see((address + i as u64 + 5).wrapping_add_signed(far.cast_signed().into()));
        }
    }
}

/// A function begins here: what is before it only fills up, or cannot go on.
pub(crate) fn begins(b: &[u8], i: usize, address: u64, arm: bool) -> bool {
    if arm {
        // It makes room on the stack and keeps where to return to.
        let at = |i: usize| four(b, i).unwrap_or(0);
        let room = |c: u32| c & 0xffc0_03ff == 0xd100_03ff || c & 0xffc0_7fff == 0xa980_7bfd;
        address.is_multiple_of(4)
            && i >= 4
            && room(at(i))
            && (matches!(at(i - 4), 0 | 0xd65f_03c0 | 0xd503_201f | 0xd420_0020)
                || matches!(at(i - 4) >> 26, 0b00_0101 | 0b10_0101))
    } else {
        // Some compilers fill up with instructions that do nothing, also before a loop. No loop begins with a `push`.
        let nothing: [&[u8]; 6] = [
            &[0x90],
            &[0x0f, 0x1f, 0x00],
            &[0x0f, 0x1f, 0x40, 0x00],
            &[0x0f, 0x1f, 0x44, 0x00, 0x00],
            &[0x0f, 0x1f, 0x80, 0, 0, 0, 0],
            &[0x0f, 0x1f, 0x84, 0x00, 0, 0, 0, 0],
        ];
        let pushes = matches!(b[i..], [0x50..=0x57, ..] | [0x41, 0x50..=0x57, ..]);
        // Where a processor lets a call arrive (`endbr64`).
        let arrives = b[i..].starts_with(&[0xf3, 0x0f, 0x1e, 0xfa]);
        // What is right before a function: filler, or the end of the one before (a return or an unconditional jump).
        let follows = nothing.iter().any(|n| b[..i].ends_with(n))
            || b[..i].ends_with(&[0xc3]) // ret
            || i >= 2 && b[i - 2] == 0xeb // jmp short
            || i >= 5 && b[i - 5] == 0xe9 // jmp near
            || i >= 2 && b[i - 2] == 0xff && b[i - 1] & 0xf8 == 0xe0; // jmp/call through a register
        arrives
            || address.is_multiple_of(16) && pushes && follows
            || address.is_multiple_of(16) && b[..i].ends_with(&[0xcc]) && b[i] != 0xcc
    }
}

/// Programs for the tests: functions that report errors, and nothing that says their names.
#[cfg(test)]
pub(crate) mod made {
    use super::Source;

    pub const TEXT: u64 = 0x1000;
    pub const CODE: u64 = 0x2000;
    /// Where the parts are once loaded.
    const LOADED: u64 = 0x20_0000;

    #[derive(Clone, Copy, PartialEq)]
    pub enum As {
        Intel,
        /// Found from where the code is, with one argument less, and filled up with instructions that do nothing.
        IntelMoved,
        Arm,
    }

    /// A function that reports these errors, and then does `more` things.
    fn function(
        code: &mut Vec<u8>,
        how: As,
        library: u8,
        name: u64,
        errors: &[(u32, u32)],
        more: usize,
    ) -> u64 {
        let nothing: &[u8] = match how {
            As::Intel => &[0xcc],
            As::IntelMoved => &[0x90],
            As::Arm => &[0; 4],
        };
        code.extend(nothing);
        while !code.len().is_multiple_of(16) {
            code.extend(nothing);
        }
        let start = code.len() as u64;
        let mut arm = |c: u32| code.extend(c.to_le_bytes());
        if how == As::Arm {
            arm(0xa9bf_7bfd); // stp x29, x30, [sp, #-16]!
            for (reason, line) in errors {
                let here = LOADED + CODE + start;
                let pages = ((name >> 12).wrapping_sub(here >> 12) & 0x1f_ffff) as u32;
                arm(0x5280_0000 | u32::from(library) << 5); // mov w0, #library
                arm(0x5280_0002 | reason << 5);
                arm(0x9000_0003 | (pages & 3) << 29 | (pages >> 2) << 5);
                arm(0x9100_0063 | ((name & 4095) as u32) << 10);
                arm(0x5280_0004 | line << 5);
                arm(0x9400_0100); // bl
            }
            (0..more).for_each(|_| arm(0xaa00_03e1));
            arm(0xd65f_03c0);
            return start;
        }
        code.extend([0x55, 0x48, 0x89, 0xe5]);
        for (reason, line) in errors {
            let [reason, line] = [reason, line].map(|n| n.to_le_bytes());
            if how == As::Intel {
                code.push(0xb9);
                code.extend((name as u32).to_le_bytes());
                code.extend([0xbf, library, 0, 0, 0, 0x31, 0xf6, 0xba]);
                code.extend(reason);
                code.extend([0x41, 0xb8]);
                code.extend(line);
            } else {
                code.extend([0xbf, library, 0, 0, 0, 0xbe]);
                code.extend(reason);
                code.extend([0x48, 0x8d, 0x15]);
                let next = LOADED + CODE + code.len() as u64 + 4;
                code.extend((name.wrapping_sub(next) as u32).to_le_bytes());
                code.push(0xb9);
                code.extend(line);
            }
            code.extend([0xe8, 1, 2, 3, 4]);
        }
        code.extend([0x48, 0x89, 0xc7].repeat(more));
        code.extend([0x5d, 0xc3]);
        start
    }

    fn part(flags: u64, at: u64, long: usize) -> [u8; 56] {
        let mut p = [0; 56];
        let fields = [
            1 | flags << 32,
            at,
            LOADED + at,
            0,
            long as u64,
            long as u64,
            0,
        ];
        for (to, n) in p.as_chunks_mut::<8>().0.iter_mut().zip(fields) {
            *to = n.to_le_bytes();
        }
        p
    }

    /// A program with these functions, each with its errors and how much else it does, and where they are in its file.
    pub fn program(
        how: As,
        source: &Source,
        folder: &str,
        functions: &[(&[(u32, u32)], usize)],
    ) -> (Vec<u8>, Vec<u64>) {
        let mut text = b"other text\0".to_vec();
        text.extend(folder.as_bytes());
        text.extend(source.file);
        let name = LOADED + TEXT + 11;
        let mut code = vec![];
        let mut f = |(errors, more): &(&[_], _)| {
            CODE + function(&mut code, how, source.library as u8, name, errors, *more)
        };
        let places = functions.iter().map(&mut f).collect();
        code.extend([0xcc; 32]);

        let mut file = vec![0; TEXT as usize];
        file[..6].copy_from_slice(b"\x7fELF\x02\x01");
        file[16] = if how == As::Intel { 2 } else { 3 };
        file[18] = if how == As::Arm { 183 } else { 62 };
        file[32] = 64;
        file[54] = 56;
        file[56] = 2;
        file[64..120].copy_from_slice(&part(4, TEXT, text.len()));
        file[120..176].copy_from_slice(&part(5, CODE, code.len()));
        file.extend(text);
        file.resize(CODE as usize, 0);
        file.extend(code);
        (file, places)
    }

    /// Reads from memory, as `Program::new` asks for it.
    pub fn reader(file: &[u8]) -> impl FnMut(u64, u64) -> Option<Vec<u8>> {
        move |at, long| {
            let at = usize::try_from(at).ok()?;
            let end = at.checked_add(long.try_into().ok()?)?;
            Some(file.get(at..end)?.to_vec())
        }
    }
}
