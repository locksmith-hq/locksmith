//! The lines around a key, to show where it stands in its file. The key is masked here, and so is all else on those lines
//! that may be a secret. A password can be any word, so a value is shown only when it is one of a few that are none, such
//! as `true`, `3000` or `debug`. Names, comments and brackets are shown; a line that is none of these is masked.

use super::place;
use super::scan::{self, File, Key};
use ls_hooks::rules;
use serde::Serialize;
use std::ops::Range;
use zeroize::Zeroizing;

/// How many lines are shown before and after the key.
const BESIDE: usize = 3;
/// A longer text is cut in its middle, such as a JSON file on one line.
const MAX_TEXT: usize = 240;

#[derive(Serialize, Debug, PartialEq, Eq)]
pub struct Line {
    /// Counted from 1. Lines are left out between two numbers that do not follow each other.
    number: usize,
    parts: Vec<Part>,
}

/// It says nothing of a secret, not even its length.
#[derive(Serialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Part {
    Text(String),
    /// The key the finding is about.
    Key,
    /// Something else that is or may be a secret.
    Hidden,
}

/// The lines around every place `key` stands in. `data` is the content of `file` in which it was found.
pub fn around(file: &File, data: &[u8], key: &Key) -> Vec<Line> {
    let within = scan::within(&file.path, &file.root);
    let text = Zeroizing::new(String::from_utf8_lossy(data).into_owned());
    let keys: Vec<Range<usize>> = (key.spots.iter())
        .map(|s| whole(&text, &s.at, s.place.is_some() || s.only.is_some()))
        .collect();
    let others: Vec<Range<usize>> = rules::find(&scan::read_as(&within), &text)
        .iter()
        .map(|h| match place::place(&within, &text, &h.at) {
            Some(p) => whole(&text, &p.value, true),
            None => whole(&text, &h.at, false),
        })
        .collect();

    let mut starts = vec![0];
    starts.extend(text.match_indices('\n').map(|(i, _)| i + 1));
    // Nothing stands behind the last line's end.
    if starts.len() > 1 && starts.last() == Some(&text.len()) {
        starts.pop();
    }
    let line_of = |at: usize| starts.partition_point(|s| *s <= at) - 1;
    let shown: Vec<Range<usize>> = keys
        .iter()
        .flat_map(|k| {
            let (first, last) = (line_of(k.start), line_of(k.end.max(k.start + 1) - 1));
            [
                first.saturating_sub(BESIDE)..first + 1,
                last..last + BESIDE + 1,
            ]
        })
        .collect();
    let end = shown.iter().map(|s| s.end).max().unwrap_or(0);
    let known: Vec<&Range<usize>> = keys.iter().chain(&others).collect();
    let mut below = Below::default();
    let mut out = Vec::new();
    // From the first line on, because a name may stand lines above its value.
    for (i, start) in starts.iter().copied().enumerate().take(end) {
        let line = text[start..].split('\n').next().unwrap_or_default();
        let line = line.trim_end_matches('\r');
        let here = |r: &Range<usize>| {
            let (from, to) = (r.start.max(start), r.end.min(start + line.len()));
            (from < to).then(|| from - start..to - start)
        };
        let mut ranges: Vec<Range<usize>> = known.iter().filter_map(|r| here(r)).collect();
        ranges.sort_by_key(|r| r.start);
        if ranges
            .iter()
            .any(|r| r.len() == line.len() && !r.is_empty())
            && !keys.iter().any(|k| line_of(k.start) == i)
        {
            // Inside a secret of many lines, whose first line has the mask.
            if known.iter().any(|r| r.start < start && here(r).is_some()) {
                continue;
            }
        }
        let guessed = guess(line, &ranges, &mut below);
        if !shown.iter().any(|s| s.contains(&i)) {
            continue;
        }
        let mut paint = vec![Paint::Text; line.len()];
        for r in ranges.into_iter().chain(guessed) {
            paint[r].fill(Paint::Hidden);
        }
        for k in &keys {
            // The same key in a comment, say.
            for (at, same) in line.match_indices(&text[k.clone()]) {
                paint[at..at + same.len()].fill(Paint::Hidden);
            }
        }
        for k in &keys {
            if let Some(r) = here(k) {
                let goes_on = k.start < start;
                paint[r].fill(if goes_on { Paint::Above } else { Paint::Key });
            }
        }
        out.push(Line {
            number: i + 1,
            parts: parts(line, &paint),
        });
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Paint {
    Text,
    Hidden,
    Key,
    /// The rest of a key that began on a line above.
    Above,
}

fn parts(line: &str, paint: &[Paint]) -> Vec<Part> {
    let mut out: Vec<Part> = Vec::new();
    let mut at = 0;
    while at < line.len() {
        let is = paint[at];
        let len = paint[at..].iter().take_while(|p| **p == is).count();
        let text = &line[at..at + len];
        at += len;
        match is {
            Paint::Key => out.push(Part::Key),
            Paint::Hidden if out.last() != Some(&Part::Hidden) => out.push(Part::Hidden),
            // Words behind each other are one secret.
            Paint::Text
                if text.trim().is_empty()
                    && out.last() == Some(&Part::Hidden)
                    && paint.get(at) == Some(&Paint::Hidden) => {}
            Paint::Text => out.push(Part::Text(cut(text))),
            Paint::Hidden | Paint::Above => {}
        }
    }
    out
}

fn cut(text: &str) -> String {
    let n = text.chars().count();
    if n <= MAX_TEXT {
        return text.to_owned();
    }
    let first: String = text.chars().take(MAX_TEXT / 2).collect();
    let last: String = text.chars().skip(n - MAX_TEXT / 2).collect();
    format!("{first} … {last}")
}

/// All of the secret at `at`. When its end is not `sure`, it goes on to the end of its line.
fn whole(text: &str, at: &Range<usize>, sure: bool) -> Range<usize> {
    let found = &text[at.clone()];
    let start = at.start + (found.len() - found.trim_start().len());
    let end = (start + found.trim().len()).max(start);
    let line_end = |from: usize| text[from..].find('\n').map_or(text.len(), |i| from + i);
    if text[start..].starts_with("-----BEGIN ") {
        let first = line_end(start);
        let last = text[start..].find("-----END ").map(|i| start + i);
        let head = text[start..first].trim_end();
        if first < text.len() && is_label(head) {
            let last = last.map_or(text.len(), |l| {
                text[..l].rfind('\n').map_or(l, |i| i + 1).max(first + 1)
            });
            return first + 1..last;
        }
        return start..last.map_or(text.len(), line_end).max(end);
    }
    if sure {
        return start..end;
    }
    let begins = |c: char| c.is_whitespace() || "\"'`=".contains(c);
    let start = text[..start].rfind(begins).map_or(0, |i| {
        i + text[i..].chars().next().map_or(1, char::len_utf8)
    });
    start..line_end(end)
}

/// What the lines above say of the next one.
#[derive(Default)]
struct Below {
    under: Under,
    /// In a section with the name of a secret, such as `[tokens]`.
    section: bool,
}

#[derive(Default)]
enum Under {
    #[default]
    Nothing,
    /// The value of a secret's name, as long as they are further in than this.
    Name(usize),
    /// The next line is the value, as in a list of arguments or behind a `\`.
    Next,
    /// The value goes on until this quote, which may be three.
    Quote(String),
}

/// Whether `text` has this quote, and not behind a `\`.
fn closes(text: &str, quote: &str) -> bool {
    text.match_indices(quote)
        .any(|(i, _)| !text[..i].ends_with('\\'))
}

/// `-----BEGIN PRIVATE KEY-----` and the like, which say only what kind of key it is.
fn is_label(line: &str) -> bool {
    (line.starts_with("-----BEGIN ") || line.starts_with("-----END "))
        && line.ends_with("-----")
        && (line.chars()).all(|c| c.is_ascii_uppercase() || c == ' ' || c == '-')
}

/// Parts of a line that may be secrets no rule knows. `known`: those that are masked anyway.
fn guess(line: &str, known: &[Range<usize>], below: &mut Below) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    let all = line.trim();
    if all.is_empty() || is_label(all) {
        return out;
    }
    let indent = line.len() - line.trim_start().len();
    let inside = match &below.under {
        Under::Nothing => false,
        Under::Name(i) => indent > *i || all.starts_with("- "),
        Under::Next => true,
        Under::Quote(q) => {
            if closes(all, q) {
                below.under = Under::Nothing;
            }
            out.push(indent..indent + all.len());
            return out;
        }
    };
    let outer = match below.under {
        Under::Name(i) if inside => Some(i),
        _ => None,
    };
    if outer.is_none() {
        below.under = Under::Nothing;
    }
    let header = all.strip_prefix('[').and_then(|h| h.strip_suffix(']'));
    if let Some(name) = header.filter(|_| indent == 0 && !inside) {
        let name = name.trim_matches(['[', ']']);
        let is_name = |c: char| c.is_ascii_alphanumeric() || "_-. ".contains(c);
        if name.chars().all(is_name) && name.split(' ').all(|w| is_plain(w, true)) {
            below.section = is_secret(name);
            return out;
        }
    }
    let inside = inside || below.section;

    let is_end = |c: char| c.is_whitespace() || "\"'`,;{}[]()<>|&=".contains(c);
    let is_space = |c: char| c.is_whitespace() || "\"'`,".contains(c);
    let mut at = 0;
    let mut named = false;
    // Its words are shown, but for those behind a `=`: that is a setting which is switched off.
    let mut comment = all.starts_with(['#', ';']) || all.starts_with("// ");
    let mut set = false;
    while let Some(from) = line[at..].find(|c| !is_end(c)).map(|i| at + i) {
        if let Some(k) = known.iter().find(|k| k.contains(&from)) {
            at = k.end;
            named = true;
            continue;
        }
        let before = &line[..from];
        if line[from..].starts_with('#')
            && before.ends_with(char::is_whitespace)
            && ['"', '\'']
                .iter()
                .all(|q| before.matches(*q).count() % 2 == 0)
        {
            (comment, set) = (true, false);
        }
        let end =
            |is: &dyn Fn(char) -> bool| line[from..].find(is).map_or(line.len(), |i| from + i);
        let mut to = end(&is_end);
        // An address goes on behind a `=` or a `&`, which its password may have too.
        let whole = end(&is_space);
        if line[from..to].contains("://") {
            to = whole;
        }
        let word = &line[from..to];
        at = to;
        if comment && word.chars().all(|c| "#/".contains(c)) {
            continue;
        }
        let next = line[to..].trim_start_matches(|c: char| c.is_whitespace() || "\"'".contains(c));
        let is_set = next.starts_with('=') && !next.starts_with("==");
        let is_name = word.ends_with(':') || next.starts_with(':') || is_set;
        let is_flag = word.starts_with('-') && word.len() > 1;
        if is_name || is_flag {
            if !is_plain(word, true) || (is_flag && !word.starts_with("--") && word.len() > 2) {
                out.push(from..to);
            }
            if !(is_secret(word) || (inside && is_name)) {
                named = true;
                set |= is_set;
                continue;
            }
            named = true;
            // All that is behind it, whatever it is.
            let value = line[to..].trim_start_matches(|c: char| {
                c.is_whitespace() || "\"':=".contains(c) || (is_flag && c == ',')
            });
            let from = line.len() - value.len();
            if let Some(k) = known.iter().find(|k| k.contains(&from)) {
                at = k.end;
                continue;
            }
            let raw = value.trim_end().trim_end_matches(',');
            let value = raw.strip_suffix(['"', '\'']).unwrap_or(raw);
            let quote = line[to..from].rsplit([':', '=', ',']).next();
            let quote = quote.unwrap_or_default().trim_start();
            // One that is there twice is an empty value.
            let opens = matches!(quote.len(), 1 | 3) && !closes(raw, quote);
            let is_empty = value.chars().all(|c| "{[(|>-+".contains(c));
            below.under = if opens {
                Under::Quote(quote.to_owned())
            } else if value.ends_with('\\') || (is_empty && is_flag && !is_name) {
                Under::Next
            } else {
                Under::Name(outer.unwrap_or(indent))
            };
            if !is_empty {
                out.push(from..from + value.len());
                return out;
            }
            continue;
        }
        let shown = if inside {
            false
        } else if comment && !set {
            is_plain(word, false)
        } else if named {
            is_harmless(word)
        } else {
            WORDS.contains(&word)
        };
        if !shown {
            at = whole;
            out.push(from..whole);
        }
    }
    if inside && !named && !all.chars().all(|c| "{}[](),".contains(c)) {
        out.clear();
        out.push(indent..indent + all.len());
    }
    out
}

/// Words that may stand before a name, or alone.
const WORDS: &[&str] = &[
    "-", "\\", "alias", "default", "do", "done", "elif", "else", "esac", "eval", "export", "fi",
    "function", "if", "local", "login", "machine", "password", "readonly", "set", "setenv",
    "source", "then", "unset",
];

/// A value that is no secret whatever its name is.
fn is_harmless(value: &str) -> bool {
    const VALUES: &[&str] = &[
        "bash",
        "bun",
        "bunx",
        "debug",
        "default",
        "dev",
        "development",
        "docker",
        "error",
        "false",
        "file",
        "http",
        "https",
        "info",
        "json",
        "local",
        "localhost",
        "no",
        "node",
        "none",
        "npm",
        "npx",
        "null",
        "off",
        "on",
        "prod",
        "production",
        "python",
        "python3",
        "sse",
        "staging",
        "stdio",
        "test",
        "text",
        "trace",
        "true",
        "utf-8",
        "uv",
        "uvx",
        "warn",
        "warning",
        "yes",
        "zsh",
    ];
    if VALUES.iter().any(|v| value.eq_ignore_ascii_case(v)) {
        return true;
    }
    if value.starts_with("http://") || value.starts_with("https://") {
        return !value.contains(['=', '&']) && is_plain(value, false);
    }
    // A port, a date or a version.
    let value = value.strip_prefix("localhost:").unwrap_or(value);
    let runs: Vec<&str> = value.split(['.', '-']).collect();
    let is_number = |r: &&str| !r.is_empty() && r.chars().all(|c| c.is_ascii_digit());
    runs.iter().all(is_number)
        && (value.len() <= 5 || (runs.len() == 3 && runs.iter().all(|r| r.len() <= 4)))
}

/// Whether what has this name is a secret.
fn is_secret(name: &str) -> bool {
    let name: String = (name.chars().filter(char::is_ascii_alphanumeric))
        .map(|c| c.to_ascii_lowercase())
        .collect();
    [
        "pass",
        "pwd",
        "secret",
        "token",
        "key",
        "auth",
        "cred",
        "cookie",
        "private",
        "seed",
        "otp",
        "dsn",
        "session",
        "signature",
        "salt",
        "bearer",
        "cert",
        "pin",
        "mnemonic",
        "webhook",
    ]
    .iter()
    .any(|w| name.contains(w))
}

/// Words, short numbers, and names, paths and addresses made of them: nothing a key could be. A `name` may have a longer
/// number at the end of a word, such as `OAUTH2`.
fn is_plain(word: &str, name: bool) -> bool {
    let word = word.trim_end_matches(['!', '?', '.', ':']);
    if word.contains(['!', '^']) {
        return false;
    }
    match word.split_once("://") {
        Some((_, rest)) if rest.contains(['@', '?']) => return false,
        // `user:password`, but not `host:5432`.
        None if !name
            && (word.split_once(':'))
                .is_some_and(|(_, v)| !v.chars().all(|c| c.is_ascii_digit())) =>
        {
            return false;
        }
        _ => {}
    }
    let mut mixed = 0;
    let fits = word.split(|c: char| !c.is_alphanumeric()).all(|run| {
        let n = run.chars().count();
        let digits = run.chars().filter(char::is_ascii_digit).count();
        if digits == n {
            return n <= 5;
        }
        // `mcpServers` changes its case once, a random text all the time.
        let turns = run
            .as_bytes()
            .windows(2)
            .filter(|w| w[0].is_ascii_lowercase() && w[1].is_ascii_uppercase())
            .count();
        if digits == 0 {
            return n <= 20 && turns <= 3;
        }
        mixed += 1;
        let ends = run.trim_end_matches(|c: char| c.is_ascii_digit());
        n <= 4 || (name && n <= 20 && turns <= 3 && !ends.contains(|c: char| c.is_ascii_digit()))
    });
    fits && mixed <= 2
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    // Built at run time, so a scanner of this repository finds no key in it.
    fn stripe() -> String {
        format!("sk_{}_{}", "live", "9aZ3kQ7mLw2Rb4XcV8tY1pNd")
    }

    /// The lines around the first key in a file, as the window shows them: `<key>` and `<hidden>` for what is masked.
    fn shown(path: &str, text: &str) -> Vec<String> {
        let root: std::rc::Rc<Path> = Path::new("/nowhere").into();
        let file = File {
            path: root.join(path),
            root,
        };
        let keys = scan::keys(&file, text.as_bytes());
        around(&file, text.as_bytes(), &keys[0])
            .iter()
            .map(|l| {
                let parts = l.parts.iter().map(|p| match p {
                    Part::Text(t) => t.as_str(),
                    Part::Key => "<key>",
                    Part::Hidden => "<hidden>",
                });
                format!("{} {}", l.number, parts.collect::<String>())
            })
            .collect()
    }

    #[test]
    fn a_key_is_shown_among_the_lines_beside_it() {
        let key = stripe();
        let text = format!(
            "A=1\nB=2\n# Shop, see https://docs.shop.test/setup\nPORT=3000\nREGION=eu-west-1\nSTRIPE_KEY={key} # live\n\nDEBUG=true\nLAST=1\nFAR=1\n"
        );
        assert_eq!(
            shown("a/.env", &text),
            [
                "3 # Shop, see https://docs.shop.test/setup",
                "4 PORT=3000",
                "5 REGION=<hidden>",
                "6 STRIPE_KEY=<key> # live",
                "7 ",
                "8 DEBUG=true",
                "9 LAST=1",
            ]
        );
    }

    #[test]
    fn a_key_in_two_places_shows_both_and_says_what_is_left_out() {
        let key = stripe();
        let text = format!("A={key}\r\n{}B={key}\n", "X=1\r\n".repeat(9));
        let shown = shown("a/.env", &text);
        let numbers: Vec<_> = shown.iter().map(|l| l.split(' ').next().unwrap()).collect();
        assert_eq!(numbers, ["1", "2", "3", "4", "8", "9", "10", "11"]);
        assert_eq!((&*shown[0], &*shown[7]), ("1 A=<key>", "11 B=<key>"));
    }

    #[test]
    fn other_secrets_beside_it_are_masked_whether_a_rule_knows_them_or_not() {
        let key = stripe();
        for (line, masked) in [
            ("DB_PASSWORD=hunter2", "DB_PASSWORD=<hidden>"),
            ("DB_PASS='a b, c;'", "DB_PASS='<hidden>'"),
            ("# old password: tulip", "# old password: <hidden>"),
            ("# OLD=tulip", "# OLD=<hidden>"),
            ("NOTE=\"a # tulip\"", "NOTE=\"<hidden>\""),
            ("NOTE=tulip", "NOTE=<hidden>"),
            ("NOTE=tu;lip{x", "NOTE=<hidden>"),
            ("NOTE=2026-10-01 # a date", "NOTE=2026-10-01 # a date"),
            ("NOTE=1234567890", "NOTE=<hidden>"),
            ("tulip", "<hidden>"),
            ("alias x='tulip rose'", "alias x='<hidden>'"),
            ("ID=9f8b7c6d5e4f", "ID=<hidden>"),
            ("ID=7f3a9c21-77aa-4b1c", "ID=<hidden>"),
            ("CODE=AB12-CD34-EF56", "CODE=<hidden>"),
            ("NOTE=aBcDeFgHiJ", "NOTE=<hidden>"),
            ("DB=postgres://shop:tulip@db.test/shop", "DB=<hidden>"),
            ("HOOK=https://x.test/a?sig=abc", "HOOK=<hidden>"),
            ("DB=mysql://shop:tu=lip@db.test/shop", "DB=<hidden>"),
            ("LOGIN=token:tulip", "LOGIN=<hidden>"),
            ("LOGIN=tulip!rose", "LOGIN=<hidden>"),
            ("DB_PASS=\"\"", "DB_PASS=\"\""),
            ("ADDRESS=localhost:5432", "ADDRESS=localhost:5432"),
            ("db.test:5432:shop:dana:tulip", "<hidden>"),
            (
                "machine db.test login dana account tulip",
                "machine <hidden> login <hidden>",
            ),
            ("run --token tulip rose", "<hidden> --token <hidden>"),
            ("OAUTH2_CLIENT=shop", "OAUTH2_CLIENT=<hidden>"),
        ] {
            let text = format!("{line}\nSTRIPE_KEY={key}\n");
            assert_eq!(shown("a/.env", &text)[0], format!("1 {masked}"), "{line}");
        }
        // The same key where no rule looks, and another one a rule knows.
        let other = key.replace('9', "7");
        let text = format!("STRIPE_KEY={key}\nx{key}x\nB={other}\n");
        let shown = shown("a/.env", &text).join("\n");
        assert!(
            !shown.contains(&key[8..]) && !shown.contains(&other[8..]),
            "{shown}"
        );
    }

    #[test]
    fn a_value_lines_below_its_name_is_masked() {
        let key = stripe();
        let text = format!(
            "{{\n  \"args\": [\n    \"--token\",\n    \"tulip\",\n    \"start\"\n  ],\n  \"apiKey\": \"{key}\",\n  \"secrets\": {{\n    \"one\": \"tulip\"\n  }}\n}}\n"
        );
        assert_eq!(
            shown("a/.cursor/mcp.json", &text),
            [
                "4     <hidden>",
                "5     \"<hidden>\"",
                "6   ],",
                "7   \"apiKey\": \"<key>\",",
                "8   \"secrets\": {",
                "9     \"one\": \"<hidden>\"",
                "10   }",
            ]
        );
        let text = format!("password: |\n  tulip rose\n  lily\nplain: rose\nstripe: \"{key}\"\n");
        assert_eq!(
            shown("a/.claude/secrets.yaml", &text),
            [
                "2   <hidden>",
                "3   <hidden>",
                "4 plain: <hidden>",
                "5 stripe: \"<key>\"",
            ]
        );
    }

    #[test]
    fn all_in_a_block_or_a_section_of_secrets_is_masked() {
        let key = stripe();
        // Numbers, which would be shown elsewhere.
        for text in [
            "secrets:\n  db:\n    one: 12\n  two: 34\n",
            "[secrets]\none = 12\n\ntwo = 34\n",
            "[[api.tokens]]\none = 12\n[default]\none: 1\n",
        ] {
            let shown = shown("a/.env", &format!("STRIPE_KEY={key}\n{text}")).join("\n");
            assert!(!shown.contains("12") && !shown.contains("34"), "{shown}");
        }
        let text = format!("[tokens]\none = 12\n[default]\none = 12\nSTRIPE_KEY={key}\n");
        let shown = shown("a/.env", &text);
        assert_eq!(
            shown[..3],
            ["2 one = <hidden>", "3 [default]", "4 one = 12"]
        );
    }

    #[test]
    fn a_value_that_goes_on_below_is_masked_to_its_end() {
        let key = stripe();
        for text in [
            "PASSWORD=\"tulip\nrose\"\nPORT=1\n",
            "PASSWORD=\\\nrose\nPORT=1\n",
            "PASSWORD='tulip\nrose'\nPORT=1\n",
            "PASSWORD=\"tu\\\"lip\n12\"\nPORT=1\n",
            "PASSWORD=\"\"\"tulip\n12\"\"\"\nPORT=1\n",
            "PASSWORD='''\n12 \" '''\nPORT=1\n",
            "PASSWORD=tulip\n  12\nPORT=1\n",
            "PASSWORD: | # note\n  12\nPORT=1\n",
            "PASSWORDS: [\"tulip\",\n  12]\nPORT=1\n",
            "PASSWORD=\"\nrose tulip\"\nPORT=1\n",
        ] {
            let shown = shown("a/.env", &format!("{text}STRIPE_KEY={key}\n"));
            assert!(!shown.join("\n").contains("tulip"), "{shown:?}");
            let next = shown[1].split_whitespace().collect::<Vec<_>>();
            assert_eq!((next, &*shown[2]), (vec!["2", "<hidden>"], "3 PORT=1"));
        }
    }

    #[test]
    fn a_key_of_many_lines_is_one_mask_between_its_first_and_its_last_line() {
        let body = "MIIEowIBAAKCAQEAx9aZ3kQ7mLw2Rb4XcV8tY1pNd\n".repeat(20);
        let label = format!("{} PRIVATE KEY", "RSA");
        let text = format!("-----BEGIN {label}-----\n{body}-----END {label}-----\n# after\n");
        assert_eq!(
            shown("a/dev.pem", &text),
            [
                format!("1 -----BEGIN {label}-----"),
                "2 <key>".to_owned(),
                format!("22 -----END {label}-----"),
                "23 # after".to_owned(),
            ]
        );
        // Without its end, all that follows may be the key.
        let text = format!("-----BEGIN {label}-----\n{body}");
        assert_eq!(shown("a/dev.pem", &text).len(), 2);
        // On one line, as cloud providers write it.
        let text = format!(
            "{{\"private_key\": \"-----BEGIN {label}-----\\n{}\\n-----END {label}-----\\n\", \"a\": 1}}",
            body.lines().next().unwrap().repeat(2)
        );
        let shown = shown("a/.claude/settings.json", &text).join("\n");
        assert!(shown.contains("<key>") && !shown.contains("MII"), "{shown}");
    }

    #[test]
    fn a_long_line_is_cut() {
        let text = format!("{}\nSTRIPE_KEY={}\n", "word ".repeat(400), stripe());
        assert!(shown("a/.env", &text)[0].len() < 300);
    }
}
