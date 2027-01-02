//! A secret that was found, and when it was told.

use super::*;

pub(super) struct Secret {
    /// The value, then how it looks in base64 and in a web address.
    pub(super) looks: Vec<Zeroizing<String>>,
    pub(super) from: String,
    /// What that file calls it, and which kind of key it is; empty when neither says so.
    pub(super) name: String,
    pub(super) kind: &'static str,
    /// Where it is in that file, from 1, once that is known.
    pub(super) line: u32,
    /// Nobody would have it as the name of a file or a computer.
    pub(super) random: bool,
}

/// Finds all of them in one pass over a text. It holds the values in its own memory, which is not wiped: no search for many
/// values at once does without that. It lives as long as the agent, and the recorder's memory is an administrator's.
pub(super) struct Finder {
    pub(super) all: AhoCorasick,
    /// Which secret each pattern is of.
    pub(super) of: Vec<usize>,
    /// The secrets that it knows.
    pub(super) knows: Range<usize>,
}

/// How each look begins. Hardly any text has one of them, and that is known at a tenth of the time that a search takes, so
/// the search is only for those that do. Nothing is built again when there is one more.
pub(super) struct Begins {
    /// A bit for each value the first four bytes can have, made shorter, and one for the next four.
    first: Box<[u64; 1024]>,
    second: Box<[u64; 1024]>,
    all: HashSet<[u8; SHORT]>,
}

impl Default for Begins {
    fn default() -> Self {
        Self {
            first: Box::new([0; 1024]),
            second: Box::new([0; 1024]),
            all: HashSet::new(),
        }
    }
}

impl Begins {
    fn bit(four: &[u8; 4]) -> (usize, u64) {
        let n = u32::from_le_bytes(*four).wrapping_mul(0x9e37_79b1) >> 16;
        (n as usize / 64, 1 << (n % 64))
    }

    pub(super) fn add(&mut self, look: &str) {
        let Some(begin) = look.as_bytes().first_chunk::<SHORT>() else {
            return;
        };
        let [a, b] = begin.as_chunks::<4>().0 else {
            return;
        };
        let ((i, x), (j, y)) = (Self::bit(a), Self::bit(b));
        self.first[i] |= x;
        self.second[j] |= y;
        self.all.insert(*begin);
    }

    /// Whether one of them may be in the text.
    pub(super) fn may_be_in(&self, text: &str) -> bool {
        text.as_bytes().array_windows::<SHORT>().any(|w| {
            let has = |bits: &[u64; 1024], four: &[u8; 4]| {
                let (i, x) = Self::bit(four);
                bits[i] & x != 0
            };
            let [a, b] = w.as_chunks::<4>().0 else {
                return true;
            };
            has(&self.first, a) && has(&self.second, b) && self.all.contains(w)
        })
    }
}

impl Drop for Begins {
    fn drop(&mut self) {
        for mut begin in self.all.drain() {
            begin.zeroize();
        }
    }
}

impl Secret {
    pub(super) fn told(&self, from: String, line: u32) -> Left {
        Left {
            name: self.name.clone(),
            kind: self.kind.into(),
            from,
            line,
        }
    }
}
