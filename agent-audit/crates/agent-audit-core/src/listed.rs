//! The names of the files that are only counted, packed: the timeline stays short, and no name is lost. They stand in the
//! row that counts them ([`crate::Act::ManyFiles`]), so they are chained, sent and deleted with it.
//!
//! One name is a line: a letter that says what was done, and the path. Sorted, because names that begin alike pack best.
use miniz_oxide::{deflate::compress_to_vec, inflate::decompress_to_vec_with_limit};

pub const MADE: char = 'w';
pub const DELETED: char = 'd';
/// Saved, renamed, a new folder or new permissions.
pub const CHANGED: char = 'c';
/// What a renamed file was called before.
pub const FROM: char = 'f';
pub const READ: char = 'r';

/// The longest text of one row. A row has to fit in [`crate::store::LINE`] with it.
const MOST: usize = 40_000;
/// So much is packed at once. More of it does not pack better.
const AT_ONCE: usize = 256 << 10;
/// Nobody can make a reader unpack more than this.
const UNPACKED: usize = 16 << 20;

/// One name, as it is packed.
pub fn line(did: char, path: &str) -> String {
    // A line is one name.
    format!("{did}{}", path.replace(['\n', '\r'], " "))
}

/// The packed names, in as many texts as it takes for each to fit in a row.
pub fn pack(mut lines: Vec<String>) -> Vec<String> {
    lines.sort_unstable();
    lines.dedup();
    let mut out = vec![];
    let mut from = 0;
    let mut size = 0;
    for (i, l) in lines.iter().enumerate() {
        size += l.len() + 1;
        if size >= AT_ONCE {
            fitting(&lines[from..=i], &mut out);
            (from, size) = (i + 1, 0);
        }
    }
    fitting(&lines[from..], &mut out);
    out
}

fn fitting(lines: &[String], out: &mut Vec<String>) {
    if lines.is_empty() {
        return;
    }
    let one = packed(&lines.join("\n"));
    if one.len() > MOST && lines.len() > 1 {
        let (a, b) = lines.split_at(lines.len() / 2);
        fitting(a, out);
        fitting(b, out);
    } else {
        out.push(one);
    }
}

fn packed(text: &str) -> String {
    base64(&compress_to_vec(text.as_bytes(), 6))
}

/// What was packed, a name on each line. None when it is not that.
pub fn text(names: &str) -> Option<String> {
    let b = decompress_to_vec_with_limit(&from_base64(names)?, UNPACKED).ok()?;
    String::from_utf8(b).ok()
}

/// The same names after `clean` took the secrets out of them.
pub(crate) fn cleaned(names: &str, clean: impl Fn(&str) -> String) -> String {
    let Some(was) = text(names) else {
        return String::new();
    };
    let is = clean(&was);
    if is == was {
        names.to_owned()
    } else {
        packed(&is)
    }
}

const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len().div_ceil(3) * 4);
    for g in b.chunks(3) {
        let at = |i: usize| u32::from(g.get(i).copied().unwrap_or(0));
        let n = at(0) << 16 | at(1) << 8 | at(2);
        for (i, s) in [18, 12, 6, 0].into_iter().enumerate() {
            out.push(match i <= g.len() {
                true => char::from(LETTERS[(n >> s & 63) as usize]),
                false => '=',
            });
        }
    }
    out
}

fn from_base64(s: &str) -> Option<Vec<u8>> {
    let s = s.trim_end_matches('=').as_bytes();
    let mut out = Vec::with_capacity(s.len() / 4 * 3 + 2);
    for g in s.chunks(4) {
        let mut n = 0;
        for i in 0..4 {
            let six = match g.get(i) {
                Some(c) => LETTERS.iter().position(|l| l == c)?,
                None => 0,
            };
            n = n << 6 | six as u32;
        }
        let bytes = n.to_be_bytes();
        out.extend_from_slice(&bytes[1..g.len().max(1)]);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_name_comes_back_in_rows_that_fit() {
        let name = |i: u32| {
            let odd = u64::from(i).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            line(READ, &format!("/p/node_modules/{}/lib/{odd:x}.js", i % 700))
        };
        let mut all: Vec<_> = (0..30_000).map(name).collect();
        let packs = pack(all.clone());
        assert!(packs.len() > 1 && packs.iter().all(|p| p.len() <= MOST));
        let mut back = vec![];
        for p in &packs {
            back.extend(text(p).unwrap().lines().map(str::to_owned));
        }
        all.sort_unstable();
        assert_eq!(back, all);
    }

    #[test]
    fn a_name_is_one_line_and_is_there_once() {
        let twice = vec![
            line(MADE, "/p/a\nb"),
            line(MADE, "/p/a\nb"),
            line(DELETED, "/p/é"),
        ];
        let packs = pack(twice);
        assert_eq!(text(&packs[0]).unwrap(), "d/p/é\nw/p/a b");
        assert!(pack(vec![]).is_empty());
    }

    #[test]
    fn base64_is_the_usual_one() {
        for (b, s) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
        ] {
            assert_eq!(base64(b.as_bytes()), s);
            assert_eq!(from_base64(s).unwrap(), b.as_bytes());
        }
    }

    #[test]
    fn what_is_no_list_or_unpacks_to_too_much_is_refused() {
        assert_eq!(text("*"), None);
        assert_eq!(text("AAAA"), None);
        let bomb = "x".repeat(UNPACKED + 1);
        assert_eq!(text(&packed(&bomb)), None);
        assert_eq!(cleaned("*", str::to_owned), "");
    }
}
