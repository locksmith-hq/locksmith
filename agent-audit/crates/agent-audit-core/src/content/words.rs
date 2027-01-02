//! Words that say a value is a secret, or that it is none.

use super::*;

/// All of them at once: hardly any text has one.
pub(super) static SURE: LazyLock<Regex> = LazyLock::new(|| {
    let kinds: Vec<&str> = KINDS.iter().map(|k| k.1).collect();
    Regex::new(&kinds.join("|")).expect("key pattern")
});

pub(super) static EACH: LazyLock<Vec<(&str, Regex)>> = LazyLock::new(|| {
    let one = |(kind, form): &(&'static str, &str)| (*kind, Regex::new(form).expect("key pattern"));
    KINDS.iter().map(one).collect()
});

/// The name right before a value: `TOKEN=`, `"token": "`, `token: Bearer `.
static NAMED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"([A-Za-z_][A-Za-z0-9_.-]{1,63})["']?\s*[:=]\s*["']?(?:Bearer |token )?$"#)
        .expect("name pattern")
});

/// What a file calls one of its secrets. A name that looks like a value may be one.
pub(super) fn name_of(key: &str) -> String {
    let key = key.trim().trim_end_matches([':', '=']).trim_end();
    let key = key
        .trim_start_matches("export ")
        .trim_matches(['"', '\'', ' ']);
    let fits = |c: char| c.is_ascii_alphanumeric() || "_-.".contains(c);
    let good = key.len() <= 64 && key.chars().all(fits) && !made_up(key) && !SURE.is_match(key);
    if good { key.to_owned() } else { String::new() }
}

/// A file that is called `.oauth_token`, `api-key` or `password.txt` is one, whatever wrote it. Code that is about them
/// (`tokens.css`, `auth_token.py`) has an ending of its own.
pub(super) fn named_as_secret(path: &str) -> bool {
    // Git keeps a file for each branch, and the user chose its name.
    let git = path.split_once("/.git/").map_or("", |(_, p)| p);
    if git.starts_with("refs/") || git.starts_with("logs/") || git.contains("/logs/") {
        return false;
    }
    let name = path.rsplit('/').next().unwrap_or("").to_ascii_lowercase();
    let (stem, ending) = match name.rsplit_once('.') {
        // `.token` has no ending.
        Some((stem, ending)) if !stem.is_empty() => (stem, ending),
        _ => (name.trim_start_matches('.'), ""),
    };
    let word = |w: &str| {
        stem.strip_suffix(w)
            .is_some_and(|before| before.is_empty() || before.ends_with(['.', '_', '-', ' ']))
    };
    // The colors and sizes of a design are kept in `tokens.json`.
    matches!(ending, "" | "txt" | "json" | "jwt")
        && name != "tokens.json"
        // Lists of what nobody should choose are public.
        && !stem.contains("common-password")
        && [
            "token",
            "tokens",
            "apikey",
            "api_key",
            "api-key",
            "secret",
            "secrets",
            "password",
            "passwords",
            "credential",
            "credentials",
        ]
        .iter()
        .any(|w| word(w))
}

/// The certificates a computer trusts are in a file like the one of a private key, but everybody has them.
pub(super) fn only_public(path: &str, text: &str) -> bool {
    [".pem", ".crt", ".cer"].iter().any(|e| path.ends_with(e))
        && (text.contains("-----BEGIN CERTIFICATE") || text.contains("-----BEGIN PUBLIC KEY"))
        && !text.contains("PRIVATE KEY")
}

/// What Windows' own tools often write: two bytes for each letter, with a mark in front.
pub(super) fn two_byte_text(b: &[u8]) -> Option<Zeroizing<String>> {
    let of = match b.get(..2)? {
        [0xff, 0xfe] => u16::from_le_bytes,
        [0xfe, 0xff] => u16::from_be_bytes,
        _ => return None,
    };
    let units = b[2..].as_chunks::<2>().0.iter().map(|u| of(*u));
    // With room for all of it, so that no copy is left behind when it grows.
    let mut out = Zeroizing::new(String::with_capacity(b.len() * 2));
    out.extend(char::decode_utf16(units).map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER)));
    Some(out)
}

pub(super) fn base64(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(b.len() * 4 / 3 + 4);
    // Only whole groups: what follows the value would change the last letters.
    for g in b.as_chunks::<3>().0 {
        let n = u32::from(g[0]) << 16 | u32::from(g[1]) << 8 | u32::from(g[2]);
        for s in [18, 12, 6, 0] {
            out.push(char::from(A[(n >> s & 63) as usize]));
        }
    }
    out
}

/// `key = value` and `"key": "value",` as key and value. A secret alone on its line can hold these characters too.
pub(super) fn pair(line: &str) -> Option<(&str, &str)> {
    let at = line.find(['=', ':'])?;
    let key = line[..at].trim().trim_start_matches("export ");
    let key = key.trim_matches(['"', '\'']);
    let name = |c: char| c.is_alphanumeric() || "_-. ".contains(c);
    let padding = line[at..].trim_end().bytes().all(|b| b == b'=');
    let constant = key.contains('_') && !key.contains(|c: char| c.is_ascii_lowercase());
    if key.is_empty()
        || key.len() > 100
        || !key.trim_start_matches(['-', ' ']).chars().all(name)
        || padding && key.len() >= 16 && !constant
        || line[at..].starts_with("://")
    {
        return None;
    }
    let v = line[at + 1..]
        .trim()
        .trim_end_matches(',')
        .trim_matches(['"', '\'']);
    Some((&line[..at + 1], v))
}

/// Whether this is JSON, whole or cut. `[section]` is not.
pub(super) fn is_json(text: &str) -> bool {
    let after = text.trim_start();
    after.starts_with(['{', '['])
        && after
            .trim_start_matches(|c: char| c.is_whitespace() || "{[".contains(c))
            .chars()
            .next()
            .is_none_or(|c| "\"-}]/".contains(c) || c.is_ascii_digit())
}

/// A line that can stay in a file of secrets: an empty one, `[section]`, or only brackets.
pub(super) fn says_nothing(line: &str) -> bool {
    let l = line.trim();
    let section = l.strip_prefix('[').and_then(|l| l.strip_suffix(']'));
    l.chars().all(|c| "{}[](),;#".contains(c))
        || section.is_some_and(|s| {
            s.len() <= 100
                && s.chars()
                    .all(|c| c.is_alphanumeric() || " _-.:/@\"'[]".contains(c))
        })
}

/// A credentials file also holds a region, a user's name or an address. Knowing those again would tell of secrets that
/// were never sent.
pub(super) fn is_secret(key: &str, v: &str) -> bool {
    let k = key.to_ascii_lowercase();
    let has = |names: &[&str]| names.iter().any(|n| k.contains(n));
    // `sso_session = work` and `credsStore: desktop` name a thing. Looking for such a word everywhere would take it out of
    // every path and command that has it.
    let word = v.len() < 20
        && v.bytes()
            .all(|b| b.is_ascii_lowercase() || b"-_".contains(&b));
    let named = has(&["key", "secret", "token", "pass", "pwd", "private", "cookie"])
        || !word && has(&["cred", "auth", "session"]);
    let kind = |f: fn(&char) -> bool| v.chars().any(|c| f(&c));
    let random = v.len() >= 16
        && kind(char::is_ascii_digit)
        && kind(char::is_ascii_alphabetic)
        && !v.contains(char::is_whitespace);
    let place = v.contains("://") || v.starts_with(['/', '~', '.']) && !v.contains(['+', '=']);
    if place {
        // An address with a password in it.
        return v.split("://").nth(1).is_some_and(|r| {
            r.split('/')
                .next()
                .is_some_and(|h| h.split_once('@').is_some_and(|u| u.0.contains(':')))
        });
    }
    named || random
}

/// The secrets of a line that is no `key = value`: an address with a password (`.git-credentials`), the words of
/// `.netrc`, the last field of `.pgpass`, or the line itself.
pub(super) fn alone<'a>(path: &str, line: &'a str) -> Vec<&'a str> {
    let line = line.trim();
    let name = path.rsplit(['/', '\\']).next().unwrap_or("");
    if let Some((login, _)) = line.split_once("://").and_then(|l| l.1.split_once('@')) {
        return login
            .split(':')
            .skip(usize::from(login.contains(':')))
            .collect();
    }
    if name.contains("netrc") {
        let words: Vec<&str> = line.split_whitespace().collect();
        let after = |w: &&[&'a str]| matches!(w[0], "password" | "account");
        return words.windows(2).filter(after).map(|w| w[1]).collect();
    }
    if name.contains("pgpass") {
        return line.splitn(5, ':').nth(4).into_iter().collect();
    }
    // A path or the name of a computer is no secret. If it were, an agent could hide what it does there by writing the
    // name in a file that is called `x.key`.
    let word = |p: &str| p.len() < 20 && !p.contains(['+', '=']);
    let place = line.starts_with(['/', '~', '.']) || line.contains(['/', '\\', '.']);
    if line.contains(char::is_whitespace) || place && line.split(['/', '\\', '.']).all(word) {
        return vec![];
    }
    vec![line]
}

/// The checksums of empty text. Everybody has them, programs send them with every request that has no body, and a rule
/// takes them for a secret when they stand after a word like `token`.
pub(super) fn of_nothing(value: &str) -> bool {
    const HEX: [&str; 4] = [
        "d41d8cd98f00b204e9800998ecf8427e",
        "da39a3ee5e6b4b0d3255bfef95601890afd80709",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce\
         47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
    ];
    // Of SHA-256, also as a web address has it.
    const BASE64: [&str; 2] = [
        "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
        "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU",
    ];
    HEX.iter().any(|h| h.eq_ignore_ascii_case(value))
        || BASE64.contains(&value.trim_end_matches('='))
}

/// The rules also take out ordinary words next to a name like `keywords`, and addresses of people. In a file that is not
/// for secrets, only what nobody would write as words is one that is worth knowing again.
pub(super) fn made_up(w: &str) -> bool {
    w.bytes().any(|b| b.is_ascii_digit())
        && !w.contains('@')
        && w.split(['-', '_', '/', '.', ':']).any(|part| {
            let digits = part.bytes().filter(u8::is_ascii_digit).count();
            part.len() >= 8 && digits > 0 && digits < part.len()
        })
}

/// What the text calls the value that begins here.
pub(super) fn name_before(text: &str, at: usize) -> String {
    let before = &text[text.floor_char_boundary(at.saturating_sub(100))..at];
    let name = NAMED.captures(before).and_then(|c| c.get(1));
    name_of(name.map_or("", |n| n.as_str()))
}

/// What is told of a clean text: its beginning. When secrets were taken out of what comes after that, the lines around each.
pub(super) fn area(clean: &str) -> String {
    const NEAR: usize = 200;
    let told = clean.char_indices().nth(KEEP).map_or(clean.len(), |c| c.0);
    if !clean[told..].contains(GONE) {
        return cut(clean);
    }
    let mut out = String::new();
    let mut end = 0;
    for (at, _) in clean.match_indices(GONE) {
        let after = at + GONE.len();
        // Two lines before and two after, and of a long line only what is near.
        let first = clean[..at]
            .rmatch_indices('\n')
            .nth(2)
            .map_or(0, |l| l.0 + 1);
        let last = clean[after..].match_indices('\n').nth(2);
        let last = last.map_or(clean.len(), |l| after + l.0 + 1);
        let from = clean
            .floor_char_boundary(first.max(at.saturating_sub(NEAR)))
            .max(end);
        let to = clean.ceil_char_boundary(last.min(after + NEAR));
        if to <= from {
            continue;
        }
        if from > end {
            if !out.is_empty() && !out.ends_with('\n') {
                out.push('\n');
            }
            out.push_str("\u{2026}\n");
        }
        out.push_str(&clean[from..to]);
        end = to;
        if out.len() > 4 * KEEP {
            break;
        }
    }
    if end < clean.len() {
        out.push('\u{2026}');
    }
    cut(&out)
}

pub(super) fn told(of: &str, path: &str, bytes: u64, text: String, secrets: Vec<Left>) -> Act {
    Act::Content {
        of: of.into(),
        name: path.into(),
        bytes,
        text,
        holds: vec![],
        secrets,
        later: false,
    }
}

/// After cleaning, so half a secret is never what is left at the end.
pub(super) fn cut(s: &str) -> String {
    match s.char_indices().nth(KEEP) {
        Some((i, _)) => format!("{}…", &s[..i]),
        None => s.to_owned(),
    }
}
