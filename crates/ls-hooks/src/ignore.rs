//! `.locksmithignore`: the places where `smith scan` leaves a key format alone, such as test fixtures. One path pattern
//! per line, as in `.gitignore`, and after it the rules it is for (none: every rule):
//!
//! ```text
//! tests/fixtures/
//! docs/**/*.md aws-access-key-id google-api-key
//! ```
//!
//! It never hides a value that is in the vault: that one is real wherever it stands.

use regex::Regex;
use std::path::Path;

pub const FILE: &str = ".locksmithignore";

#[derive(Default)]
pub struct Ignore(Vec<(Regex, Vec<String>)>);

/// `*` and `?` stay inside one folder, `**` crosses folders, a pattern with no `/` before its end matches at any
/// depth, and a pattern that names a folder covers everything in it.
fn pattern(glob: &str) -> Option<Regex> {
    let bare = glob.trim_end_matches('/');
    let mut re = String::from(if bare.contains('/') { "^" } else { "^(?:.*/)?" });
    let mut rest = bare.trim_start_matches('/');
    while let Some(c) = rest.chars().next() {
        let (piece, used) = if rest.starts_with("**/") {
            ("(?:.*/)?".to_owned(), 3)
        } else if rest.starts_with("**") {
            (".*".to_owned(), 2)
        } else if c == '*' {
            ("[^/]*".to_owned(), 1)
        } else if c == '?' {
            ("[^/]".to_owned(), 1)
        } else {
            (regex::escape(&rest[..c.len_utf8()]), c.len_utf8())
        };
        re.push_str(&piece);
        rest = &rest[used..];
    }
    re.push_str(if glob.ends_with('/') { "/" } else { "(?:/|$)" });
    Regex::new(&re).ok()
}

impl Ignore {
    pub fn parse(text: &str) -> Self {
        Self(
            text.lines()
                .map(|l| l.split(" #").next().unwrap_or(l).trim())
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .filter_map(|l| {
                    let mut words = l.split_whitespace();
                    let re = pattern(words.next()?)?;
                    Some((re, words.map(str::to_owned).collect()))
                })
                .collect(),
        )
    }

    /// The file in `root`, or nothing ignored when there is none.
    pub fn load(root: &Path) -> Self {
        std::fs::read_to_string(root.join(FILE))
            .map_or_else(|_| Self::default(), |t| Self::parse(&t))
    }

    /// The same patterns from somewhere else, for every rule.
    pub fn paths(patterns: &[String]) -> Self {
        Self(
            patterns
                .iter()
                .filter_map(|p| Some((pattern(p.trim())?, vec![])))
                .collect(),
        )
    }

    /// `path` is relative to the folder that holds the file.
    pub fn covers(&self, path: &str, rule: &str) -> bool {
        self.0.iter().any(|(re, rules)| {
            (rules.is_empty() || rules.iter().any(|r| r == rule)) && re.is_match(path)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns_match_as_in_gitignore() {
        for (glob, yes, no) in [
            (
                "tests/fixtures/",
                &["tests/fixtures/a/b.txt"][..],
                &["tests/fixtures", "x/tests/fixtures/a"][..],
            ),
            (
                "tests/fixtures",
                &["tests/fixtures/a", "tests/fixtures"],
                &["tests/fixtures2/a"],
            ),
            ("*.snap", &["a.snap", "web/x/b.snap"], &["a.snap.ts"]),
            ("docs/*.md", &["docs/a.md"], &["docs/x/a.md", "docs/aXmd"]),
            (
                "docs/**/*.md",
                &["docs/a.md", "docs/x/y/a.md"],
                &["doc/a.md"],
            ),
            ("/top.txt", &["top.txt"], &["a/other.txt"]),
            ("a?c/**", &["abc/d/e"], &["a/c/d"]),
        ] {
            let i = Ignore::parse(glob);
            for p in yes {
                assert!(i.covers(p, "any"), "{glob} should cover {p}");
            }
            for p in no {
                assert!(!i.covers(p, "any"), "{glob} should not cover {p}");
            }
        }
    }

    #[test]
    fn a_line_can_name_its_rules() {
        let i = Ignore::parse("# samples\n\nREADME.md npm-token slack-token # shown to users\n");
        assert!(i.covers("README.md", "slack-token"));
        assert!(!i.covers("README.md", "github-token"));
        assert!(!i.covers("shown", "npm-token"));
    }
}
