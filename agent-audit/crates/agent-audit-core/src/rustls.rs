//! Where a program built with rustls, and without symbols, takes the text it has received on an encrypted connection.
//! Codex is such a program: a static Rust binary with no symbols, so neither the BoringSSL errors that [`crate::boring`]
//! looks for nor the function table that [`crate::go`] reads name the function that copies received plaintext out of its
//! buffer. But rustls, like every Rust library, leaves a marker behind each place that can panic: a `core::panic::Location`
//! that names a source file, a line and a column. The marker's bytes are the same in every build, and the code that
//! reaches for it is right there in the function, so the function is found by what it can report, not by a byte pattern a
//! build could change.
//!
//! The function is `ChunkVecBuffer::read` in rustls' `vecbuf.rs`: it is the one that empties `received_plaintext` into the
//! caller's buffer, and its slice index (`buf[offs..]`) leaves a marker on its own line. The file may be made by an agent,
//! so every number read here can be a lie; nothing is trusted that does not line up.

use crate::boring::{Listed, four, number};

type Read<'a> = &'a mut dyn FnMut(u64, u64) -> Option<Vec<u8>>;

/// The end of the source path of the function that copies received plaintext out. The build machine's own directory comes
/// before `rustls-<version>`, and the version changes, so only this end is matched.
const FILE: &[u8] = b"/src/vecbuf.rs";
/// What comes before the end, so a path of another crate ending the same way is not taken.
const CRATE: &[u8] = b"rustls-";
/// A `core::panic::Location` is a pointer and a length to the path, then the line and the column.
const LOCATION: usize = 24;
/// No source path, and no function, is longer than this.
const LONG: u64 = 8192;
const PIECE: u64 = 4 << 20;

/// Places in the file.
#[derive(Debug, Default, PartialEq)]
pub struct Places {
    /// `ChunkVecBuffer::read`: it is given the caller's buffer and returns how many bytes of plaintext it put there.
    pub read: u64,
}

struct Part {
    runs: bool,
    at: u64,
    address: u64,
    long: u64,
}

/// A part in pieces, each with `over` bytes of the next: `see` gets the bytes and where they begin.
fn pieces(read: Read, p: &Part, over: u64, see: &mut dyn FnMut(&[u8], u64)) -> Option<()> {
    let mut from = 0;
    while from < p.long {
        let b = read(p.at + from, (PIECE + over).min(p.long - from))?;
        see(&b, from);
        from += PIECE;
    }
    Some(())
}

/// `read` gives so many bytes of the file from a place on, or nothing when it does not have them. `None`: a program
/// without rustls, or one this does not understand. Only 64-bit Intel is looked at: Codex ships that and ARM as separate
/// builds, and the one in hand is the one that runs.
pub fn places(read: Read) -> Option<Places> {
    let head = read(0, 64)?;
    if !head.starts_with(b"\x7fELF\x02\x01") || number(&head, 54, 2)? != 56 {
        return None;
    }
    // 62 is x86-64. ARM is left for later: its markers are the same, the walk to a function start is not.
    if number(&head, 18, 2)? != 62 {
        return None;
    }
    let all = read(number(&head, 32, 8)?, number(&head, 56, 2)? * 56)?;
    let all = all.as_chunks::<56>().0;
    let parts: Vec<Part> = all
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
            Some(part)
        })
        .collect();

    // The table of functions the program carries for unwinding (`.eh_frame_hdr`): it gives the exact bounds of every
    // function, so a marker inside one leads to where it begins with no guessing. A Rust binary always has it.
    let list = all
        .iter()
        .find(|p| four(&p[..], 0) == Some(0x6474_e550))
        .and_then(|p| Listed::new(read, number(p, 8, 8)?, number(p, 16, 8)?, number(p, 32, 8)?))?;

    // Where each copy of the path to the plaintext file ends once loaded. The path is one `&str` with no end byte of its
    // own, laid next to others, so its start and length cannot be read from the bytes; but a marker holds the start and
    // the length, and start + length is exactly here, right after `vecbuf.rs`. `rustls-` must come not far before, so a
    // `vecbuf.rs` of some other crate is not taken.
    let mut ends: Vec<u64> = vec![];
    for p in parts.iter().filter(|p| !p.runs) {
        pieces(read, p, LONG, &mut |b, from| {
            for i in memchr::memmem::find_iter(b, FILE) {
                let back = i.saturating_sub(LONG as usize);
                if b[back..i].windows(CRATE.len()).any(|w| w == CRATE) {
                    let end = p.address + from + (i + FILE.len()) as u64;
                    if !ends.contains(&end) {
                        ends.push(end);
                    }
                }
            }
        })?;
    }
    if ends.is_empty() {
        return None;
    }

    // Every marker that names such a path: a `core::panic::Location`, a pointer and a length to the path then the line and
    // the column. It is kept when the pointer plus the length lands right after `vecbuf.rs` and the line and column could
    // be real. Markers live in data that is read, never in code, so only those parts are looked through.
    let mut markers: Vec<(u64, u32)> = vec![];
    for p in parts.iter().filter(|p| !p.runs) {
        pieces(read, p, LOCATION as u64, &mut |b, from| {
            for i in (0..b.len().saturating_sub(LOCATION)).step_by(4) {
                let ptr = number(b, i, 8).unwrap_or(0);
                let long = number(b, i + 8, 8).unwrap_or(0);
                if (16..=LONG).contains(&long) && ends.contains(&ptr.wrapping_add(long)) {
                    let line = four(b, i + 16).unwrap_or(0);
                    let col = four(b, i + 20).unwrap_or(0);
                    if (1..100_000).contains(&line) && (1..1000).contains(&col) {
                        markers.push((p.address + from + i as u64, line));
                    }
                }
            }
        })?;
    }
    markers.sort_unstable();
    markers.dedup();
    if markers.is_empty() {
        return None;
    }

    // Where the code reaches for each marker, in one pass over the code: a marker a function reaches for is on a line of
    // that function. The code is large, so it is not read once per marker.
    let mut reach: Vec<Option<u64>> = vec![None; markers.len()];
    for p in parts.iter().filter(|p| p.runs) {
        pieces(read, p, 8, &mut |b, from| {
            // 48/4c 8d, then a modrm that is rip-relative (its low three bits are 101), then how far the marker is.
            for i in memchr::memchr2_iter(0x48, 0x4c, b) {
                let Some(w) = b.get(i..i + 7) else { continue };
                if w[1] == 0x8d && w[2] & 0xc7 == 5 {
                    let next = p.address + from + i as u64 + 7;
                    if let Some(far) = four(w, 3) {
                        let to = next.wrapping_add(far.cast_signed() as i64 as u64);
                        if let Ok(m) = markers.binary_search_by_key(&to, |&(a, _)| a) {
                            reach[m].get_or_insert(p.address + from + i as u64);
                        }
                    }
                }
            }
        })?;
    }

    // The function at the earliest line is the copy-out: the ones before it in the file (filling a buffer, popping a
    // chunk) do no slice index that stays in a release build, so they leave no marker. Take the function that holds each
    // place the code reaches from, and keep the one whose marker is earliest.
    // `list.function` gives the start as a loaded address; a uprobe attaches at the offset in the file, so turn it into
    // one through the executable part that holds it, exactly as `boring` does.
    let offset = |at: u64| {
        parts
            .iter()
            .find(|p| p.runs && p.address <= at && at - p.address < p.long)
            .and_then(|p| Some(p.at + at.checked_sub(p.address)?))
    };
    let mut found: Vec<(u32, u64)> = vec![];
    for (m, &(_, line)) in markers.iter().enumerate() {
        if let Some(at) = reach[m]
            && let Some((start, _)) = list.function(read, at)
            && let Some(file) = offset(start)
        {
            found.push((line, file));
        }
    }
    found.sort_unstable();
    found.dedup_by_key(|f| f.1);
    found.first().map(|&(_, read)| Places { read })
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOADED: u64 = 0x20_0000;
    const RODATA: u64 = 0x1000;
    const DATA: u64 = 0x2000;
    const CODE: u64 = 0x3000;
    const EH: u64 = 0x4000;

    /// A reader over bytes in memory, as the file would be read.
    fn of(file: &[u8]) -> impl FnMut(u64, u64) -> Option<Vec<u8>> + '_ {
        move |at, long| {
            let at = usize::try_from(at).ok()?;
            file.get(at..at.checked_add(usize::try_from(long).ok()?)?)
                .map(<[u8]>::to_vec)
        }
    }

    fn phdr(kind: u32, flags: u32, off: u64, long: u64) -> [u8; 56] {
        let mut p = [0u8; 56];
        p[..4].copy_from_slice(&kind.to_le_bytes());
        p[4..8].copy_from_slice(&flags.to_le_bytes());
        p[8..16].copy_from_slice(&off.to_le_bytes());
        p[16..24].copy_from_slice(&(LOADED + off).to_le_bytes());
        p[32..40].copy_from_slice(&long.to_le_bytes());
        p[40..48].copy_from_slice(&long.to_le_bytes());
        p
    }

    /// A program like Codex: a stripped Rust binary with rustls' panic markers and an `.eh_frame_hdr` function table. Each
    /// function reaches for the marker on its own source line; the one on the earliest line stands for `ChunkVecBuffer::read`.
    /// `lines` are the markers' lines, in the order the functions appear in the code.
    fn program(lines: &[u32]) -> (Vec<u8>, u64) {
        // The path to the plaintext file, with nothing printable before it, so its length is its own.
        let path = b"\0rustls-0.23.46/src/vecbuf.rs";
        let path_vaddr = LOADED + RODATA + 1;
        let path_len = (path.len() - 1) as u64;

        // One panic marker per line, all naming that path.
        let mut data = vec![];
        for (i, line) in lines.iter().enumerate() {
            data.extend(path_vaddr.to_le_bytes());
            data.extend(path_len.to_le_bytes());
            data.extend(line.to_le_bytes());
            data.extend((i as u32 + 1).to_le_bytes()); // a column, each different
        }

        // A function per marker: prologue, a `lea rcx, [rip + marker]`, then return, filled to a 16 boundary.
        let mut code = vec![];
        let mut starts = vec![];
        for i in 0..lines.len() {
            while !code.len().is_multiple_of(16) {
                code.push(0xcc);
            }
            let start = CODE + code.len() as u64;
            starts.push(start);
            code.extend([0x55, 0x48, 0x89, 0xe5]); // push rbp; mov rbp, rsp
            let lea = LOADED + CODE + code.len() as u64;
            let marker = LOADED + DATA + (i as u64) * LOCATION as u64;
            let far = (marker.wrapping_sub(lea + 7)) as u32;
            code.extend([0x48, 0x8d, 0x0d]);
            code.extend(far.to_le_bytes());
            code.extend([0x5d, 0xc3]); // pop rbp; ret
        }
        let code_end = CODE + code.len() as u64;

        // The function table: its head, a count, then an entry per function sorted by where it begins, then the records
        // the entries point at, each giving a function's length at offset 12.
        let mut eh = vec![1u8, 0x1b, 3, 0x3b, 0, 0, 0, 0];
        eh.extend((lines.len() as u32).to_le_bytes());
        let table_at = eh.len();
        eh.extend(std::iter::repeat_n(0u8, lines.len() * 8));
        let mut order: Vec<usize> = (0..lines.len()).collect();
        order.sort_by_key(|&i| starts[i]);
        for (slot, &i) in order.iter().enumerate() {
            let end = starts.get(i + 1).copied().unwrap_or(code_end);
            let record_at = eh.len();
            let mut record = [0u8; 16];
            record[12..16].copy_from_slice(&((end - starts[i]) as u32).to_le_bytes());
            eh.extend(record);
            let entry = table_at + slot * 8;
            let begin_delta = (LOADED + CODE)
                .wrapping_add(starts[i] - CODE)
                .wrapping_sub(LOADED + EH) as u32;
            let record_delta = (EH + record_at as u64).wrapping_sub(EH) as u32;
            eh[entry..entry + 4].copy_from_slice(&begin_delta.to_le_bytes());
            eh[entry + 4..entry + 8].copy_from_slice(&record_delta.to_le_bytes());
        }

        let mut file = vec![0u8; 64 + 4 * 56];
        file[..6].copy_from_slice(b"\x7fELF\x02\x01");
        file[18] = 62;
        file[32] = 64; // program headers right after the header
        file[54] = 56;
        file[56] = 4; // four of them
        let eh_frame: u32 = 0x6474_e550;
        for (n, p) in [
            phdr(1, 4, RODATA, path.len() as u64),
            phdr(1, 6, DATA, data.len() as u64),
            phdr(1, 5, CODE, code.len() as u64),
            phdr(eh_frame, 4, EH, eh.len() as u64),
        ]
        .into_iter()
        .enumerate()
        {
            file[64 + n * 56..64 + n * 56 + 56].copy_from_slice(&p);
        }
        let put = |file: &mut Vec<u8>, at: u64, bytes: &[u8]| {
            file.resize(at as usize, 0);
            file.extend(bytes);
        };
        put(&mut file, RODATA, path);
        put(&mut file, DATA, &data);
        put(&mut file, CODE, &code);
        put(&mut file, EH, &eh);

        // The earliest line is the one that stands for the copy-out. A uprobe wants the offset in the file, which here is
        // `starts[earliest]`: the code segment loads at `LOADED + CODE` from file offset `CODE`, so the loaded address
        // `LOADED + starts[earliest]` sits at file offset `starts[earliest]`.
        let earliest = (0..lines.len()).min_by_key(|&i| lines[i]).unwrap();
        (file, starts[earliest])
    }

    #[test]
    fn the_copy_out_is_found_by_its_marker_not_a_pattern() {
        // vecbuf.rs's read (line 150) comes before consume (162), write_to (202) and chunk (229) in the file.
        let (file, read) = program(&[162, 150, 202, 229]);
        assert_eq!(places(&mut of(&file)), Some(Places { read }));
    }

    #[test]
    fn the_order_of_the_functions_does_not_matter() {
        // The same markers, with the functions laid out in another order: still the earliest line.
        let (file, read) = program(&[229, 202, 150, 162]);
        assert_eq!(places(&mut of(&file)), Some(Places { read }));
    }

    #[test]
    fn a_program_without_rustls_has_none() {
        let (file, _) = program(&[150]);
        // Blank the path so no marker can be tied to a function.
        let mut file = file;
        let at = RODATA as usize + 1;
        file[at..at + 7].copy_from_slice(b"glibc-0");
        assert_eq!(places(&mut of(&file)), None);
    }

    #[test]
    fn not_an_elf_has_none() {
        assert_eq!(places(&mut of(b"not an elf at all, just text")), None);
    }

    #[test]
    fn a_32_bit_or_arm_build_is_left_alone() {
        let (mut file, _) = program(&[150]);
        file[18] = 183; // aarch64
        assert_eq!(places(&mut of(&file)), None);
    }
}
