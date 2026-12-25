//! Tells a random key from a word. Entropy alone cannot: `ConfigurationManager` has more of it than many keys do. What
//! gives a name away is which letter follows which, so a small table of that (`words.txt`, made from source code by
//! `scripts/gen-scan-model.py`) is asked whether the value reads more like code or more like chance.

use std::sync::OnceLock;

/// The table's classes: a-z, A-Z, a digit, anything else.
const KINDS: usize = 54;

fn kind(b: u8) -> usize {
    match b {
        b'a'..=b'z' => usize::from(b - b'a'),
        b'A'..=b'Z' => usize::from(b - b'A') + 26,
        b'0'..=b'9' => 52,
        _ => 53,
    }
}

fn table() -> &'static [&'static [u8]] {
    static TABLE: OnceLock<Vec<&'static [u8]>> = OnceLock::new();
    TABLE.get_or_init(|| {
        include_str!("words.txt")
            .lines()
            .map(str::as_bytes)
            .collect()
    })
}

/// Above 0: reads like words. Below: like chance. In bits per character.
fn wordiness(value: &[u8]) -> f64 {
    let table = table();
    let sum: i32 = value
        .windows(2)
        .map(|w| i32::from(table[kind(w[0])][kind(w[1])]) - 64)
        .sum();
    debug_assert_eq!(table[0].len(), KINDS);
    f64::from(sum) / 6.0 / (value.len().max(2) - 1) as f64
}

/// The character after `b` for someone who types a sample: `z` and `9` start again, `9` also goes on to `a`.
fn follows(b: u8, next: u8) -> bool {
    match b {
        b'9' => matches!(next, b'0' | b'a' | b'A'),
        b'z' | b'Z' => next == b - 25 || next == b'0' || next == b'1',
        b'f' | b'F' => next == b + 1 || next == b'0' || next == b'1',
        _ => next == b.wrapping_add(1),
    }
}

/// Typed by a person as a sample: `1234567890abcdef`, `aaaaaaaa`, `a1b2c3d4e5f6`, `deadbeefdeadbeef`.
pub(crate) fn made_up(value: &[u8]) -> bool {
    /// Eight in a row happen by chance once in many millions of keys.
    const RUN: usize = 8;
    let longest = |same: &dyn Fn(usize) -> bool, from: usize| {
        let (mut run, mut best) = (1, 1);
        for i in from..value.len() {
            run = if same(i) { run + 1 } else { 1 };
            best = best.max(run);
        }
        best
    };
    // `AAAA` is how base64 writes zeros, which real keys hold.
    if longest(&|i| value[i] == value[i - 1] && value[i] != b'A', 1) >= RUN
        || longest(&|i| follows(value[i - 1], value[i]), 1) >= RUN
        || longest(&|i| follows(value[i], value[i - 1]), 1) >= RUN
        // Two sequences, one character of each in turn.
        || longest(
            &|i| follows(value[i - 2], value[i]) || follows(value[i], value[i - 2]),
            2,
        ) > RUN
        // Bytes that count up: `000102030405`.
        || value.as_chunks::<2>().0.windows(6).any(|w| {
            w.windows(2)
                .all(|p| p[0][0] == p[1][0] && follows(p[0][1], p[1][1]))
        })
    {
        return true;
    }
    // One short piece again and again.
    (2..=value.len() / 2)
        .take(16)
        .any(|n| value.len() >= 12 && value.iter().zip(&value[n..]).all(|(a, b)| a == b))
}

fn hex(value: &[u8]) -> bool {
    let bare = value.iter().filter(|b| **b != b'-');
    bare.clone().all(u8::is_ascii_hexdigit) && bare.clone().any(u8::is_ascii_digit)
}

/// Whether `value` looks drawn at random, as a key is. A prefix (`sntryu_`) does not count, and short values are judged
/// more strictly.
pub(crate) fn looks_random(value: &[u8]) -> bool {
    let value = value
        .split(|b| matches!(b, b'_' | b'-' | b'.' | b':'))
        .max_by_key(|piece| piece.len())
        .filter(|piece| piece.len() >= 16)
        .unwrap_or(value);
    let mut seen = [false; 256];
    value.iter().for_each(|b| seen[usize::from(*b)] = true);
    let kinds = seen.iter().filter(|s| **s).count();
    if kinds < (value.len() / 3).clamp(6, 10) || made_up(value) {
        return false;
    }
    if hex(value) {
        // Letters a to f are common pairs in words, and no word is made of only those and digits.
        return value.len() >= 16 && value.iter().any(u8::is_ascii_alphabetic);
    }
    wordiness(value) < if value.len() < 16 { -0.5 } else { 0.0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_is_random_and_a_name_is_not() {
        for key in [
            "q7Zp2LxW9vKd4RtY",
            "9f2c4e7a1b3d5068c7e1f4a29b8d6035",
            "zKJh8sPqXw3LmVt6BnRy",
            "kx9q2mvz7rjw4tpl",
            "Vb7/Qp+2xLzT9dKe3MwR",
        ] {
            assert!(
                looks_random(key.as_bytes()),
                "{key}: {}",
                wordiness(key.as_bytes())
            );
        }
        for name in [
            "ConfigurationManager",
            "my-secret-token-value",
            "getAccessTokenFromHeader",
            "com.example.service.TokenProvider",
            "sha256WithRSAEncryption",
            "NEXT_PUBLIC_API_KEY",
            "application/json",
            "refresh_token_2024",
            "user-service-v2-production",
        ] {
            assert!(
                !looks_random(name.as_bytes()),
                "{name}: {}",
                wordiness(name.as_bytes())
            );
        }
    }

    #[test]
    fn what_a_person_types_as_a_sample_is_made_up() {
        for sample in [
            "1234567890abcdef1234567890abcdef",
            "abcdefghijklmnop",
            "0f1e2d3c4b5a69788796a5b4c3d2e1f0",
            "a1b2c3d4e5f6a7b8",
            "aaaaaaaaaaaaaaaa",
            "deadbeefdeadbeef",
            "ABCDEFGHIJ1234567890",
            "808182838485868788898a8b8c8d8e8f",
        ] {
            assert!(made_up(sample.as_bytes()), "{sample}");
        }
        assert!(!made_up(b"9f2c4e7a1b3d5068c7e1f4a29b8d6035"));
    }
}
