//! The larger set of key formats behind `smith scan`: `rules.json`, taken from the Betterleaks rule file (MIT, see
//! `THIRD_PARTY.md`) by `scripts/gen-scan-rules.py`, and our own few in [`generic`]. The prompt guard uses only
//! the latter: it must answer at once and never stop an ordinary prompt.
//!
//! A rule is tried only on text that holds one of its keywords, and compiled the first time that happens, so a scan
//! pays for the formats a repository mentions.

use crate::generic;
use aho_corasick::AhoCorasick;
use regex::bytes::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};
use serde::Deserialize;
use std::ops::Range;
use std::sync::OnceLock;

#[derive(Deserialize)]
struct File {
    /// Lock files, vendored code and minified libraries.
    skip_paths: Vec<String>,
    /// Values that are no secret under any rule: `${NAME}`, one repeated letter.
    refuse: Vec<String>,
    rules: Vec<Rule>,
}

#[derive(Deserialize)]
struct Rule {
    id: String,
    regex: String,
    /// Lower case; the text must hold one of them.
    keywords: Vec<String>,
    /// Bits per character the value must have more than.
    #[serde(default)]
    entropy: f64,
    #[serde(default)]
    require: Vec<String>,
    #[serde(default)]
    refuse: Vec<String>,
    /// The capture group with the value; without it the first one that matched, else the whole match.
    group: Option<usize>,
    #[serde(skip)]
    ready: OnceLock<Ready>,
}

struct Ready {
    regex: Regex,
    require: Vec<Regex>,
    refuse: RegexSet,
}

struct Rules {
    skip_paths: RegexSet,
    refuse: RegexSet,
    keywords: AhoCorasick,
    /// The rule of each keyword, in the matcher's order.
    owner: Vec<usize>,
    rules: Vec<Rule>,
}

/// One value in a text: which format it has and where it is. Never the value itself.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Hit {
    pub rule: &'static str,
    pub at: Range<usize>,
}

/// The patterns are written for Go, where `\w`, `\d` and `\b` are ASCII only.
fn compile(pattern: &str) -> Regex {
    RegexBuilder::new(pattern)
        .unicode(false)
        .size_limit(64 << 20)
        .build()
        .expect("a committed rule compiles")
}

fn set(patterns: &[String]) -> RegexSet {
    RegexSetBuilder::new(patterns)
        .unicode(false)
        .build()
        .expect("a committed rule compiles")
}

fn rules() -> &'static Rules {
    static RULES: OnceLock<Rules> = OnceLock::new();
    RULES.get_or_init(|| {
        let f: File =
            serde_json::from_str(include_str!("rules.json")).expect("rules.json is valid");
        let (mut words, mut owner) = (Vec::new(), Vec::new());
        for (i, r) in f.rules.iter().enumerate() {
            for k in &r.keywords {
                words.push(k.as_str());
                owner.push(i);
            }
        }
        Rules {
            skip_paths: set(&f.skip_paths),
            refuse: set(&f.refuse),
            keywords: AhoCorasick::builder()
                .ascii_case_insensitive(true)
                .build(&words)
                .expect("the keywords fit a matcher"),
            owner,
            rules: f.rules,
        }
    })
}

/// Shannon entropy in bits per byte.
fn entropy(value: &[u8]) -> f64 {
    let mut seen = [0u32; 256];
    for b in value {
        seen[usize::from(*b)] += 1;
    }
    let len = value.len() as f64;
    seen.iter()
        .filter(|n| **n > 0)
        .map(|n| f64::from(*n) / len)
        .map(|p| -p * p.log2())
        .sum()
}

impl Rule {
    fn find(&'static self, all: &Rules, text: &[u8], out: &mut Vec<Hit>) {
        let ready = self.ready.get_or_init(|| Ready {
            regex: compile(&self.regex),
            require: self.require.iter().map(|p| compile(p)).collect(),
            refuse: set(&self.refuse),
        });
        for c in ready.regex.captures_iter(text) {
            let m = match self.group {
                Some(g) => c.get(g),
                None => c.iter().skip(1).flatten().find(|m| !m.is_empty()),
            };
            let Some(m) = m.or_else(|| c.get(0)) else {
                continue;
            };
            let value = m.as_bytes();
            if entropy(value) > self.entropy
                && !all.refuse.is_match(value)
                && !ready.refuse.is_match(value)
                && ready.require.iter().all(|r| r.is_match(value))
            {
                out.push(Hit {
                    rule: &self.id,
                    at: m.range(),
                });
            }
        }
    }
}

/// Every key format found in `text`, in order. `path` decides only whether the larger set applies: a lock file or a
/// vendored library is full of long random strings that are no secret.
pub fn find(path: &str, text: &str) -> Vec<Hit> {
    let all = rules();
    let mut out: Vec<Hit> = generic::spans(text)
        .map(|(rule, at)| Hit { rule, at })
        .collect();
    if !all.skip_paths.is_match(path.as_bytes()) {
        let mut hit = vec![false; all.rules.len()];
        for k in all.keywords.find_overlapping_iter(text) {
            hit[all.owner[k.pattern().as_usize()]] = true;
        }
        for (rule, _) in all.rules.iter().zip(hit).filter(|(_, hit)| *hit) {
            let mut found = Vec::new();
            rule.find(all, text.as_bytes(), &mut found);
            // One value, one finding: the first rule that names it, ours before the imported ones.
            found.retain(|f| {
                !out.iter()
                    .any(|o| o.at.start < f.at.end && f.at.start < o.at.end)
            });
            out.extend(found);
        }
    }
    out.sort_by_key(|h| h.at.start);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Random-looking text over `letters`, the same each time. Built at run time, so a scanner reading this file finds
    /// no key in it.
    fn noise(letters: &str, len: usize) -> String {
        let letters = letters.as_bytes();
        let mut x = 0x2545_f491_u64;
        (0..len)
            .map(|_| {
                x = x
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                char::from(letters[(x >> 33) as usize % letters.len()])
            })
            .collect()
    }

    const HEX: &str = "0123456789abcdef";
    const ALNUM: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

    fn names(path: &str, text: &str) -> Vec<&'static str> {
        find(path, text).into_iter().map(|h| h.rule).collect()
    }

    #[test]
    fn every_committed_rule_compiles_and_can_be_reached() {
        let all = rules();
        assert!(all.rules.len() > 300, "{}", all.rules.len());
        for r in &all.rules {
            compile(&r.regex);
            r.require.iter().for_each(|p| drop(compile(p)));
            set(&r.refuse);
            assert!(!r.keywords.is_empty(), "{} has no keyword", r.id);
            assert!(
                r.keywords.iter().all(|k| *k == k.to_lowercase()),
                "{}",
                r.id
            );
        }
    }

    #[test]
    fn a_key_with_its_own_prefix_is_found_where_it_stands() {
        for (prefix, body, rule) in [
            (
                "dckr_pat_",
                noise(ALNUM, 27),
                "dockerhub-personal-access-token",
            ),
            ("hvs.", noise(ALNUM, 95), "vault-service-token"),
            ("sntryu_", noise(HEX, 64), "sentry-user-token"),
            ("dop_v1_", noise(HEX, 64), "digitalocean-pat"),
        ] {
            let text = format!("first line\nTOKEN=\"{prefix}{body}\"\n");
            let hits = find("app/.env", &text);
            assert_eq!(hits.len(), 1, "{rule}: {hits:?}");
            assert_eq!(hits[0].rule, rule);
            assert_eq!(hits[0].at.len(), prefix.len() + body.len(), "{rule}");
            assert_eq!(hits[0].at.start, 18, "{rule}");
        }
    }

    #[test]
    fn a_key_without_a_prefix_needs_its_name_beside_it() {
        let key = noise(HEX, 40);
        assert_eq!(
            names("a.env", &format!("GITEA_TOKEN={key}\n")),
            ["gitea-access-token"]
        );
        assert!(names("a.env", &format!("COMMIT={key}\n")).is_empty());
    }

    #[test]
    fn our_own_name_wins_over_an_imported_one() {
        let text = format!("t = \"ghp_{}\"", noise(ALNUM, 36));
        assert_eq!(names("a.py", &text), ["github-token"]);
    }

    #[test]
    fn a_value_that_only_looks_the_part_is_left_out() {
        // Too regular, no digit, a template.
        for v in [
            "a".repeat(64),
            "ab".repeat(32),
            "abcdef".repeat(11)[..64].into(),
        ] {
            assert!(names("a.env", &format!("T=sntryu_{v}\n")).is_empty(), "{v}");
        }
        assert!(names("a.env", "GITEA_TOKEN=${GITEA_TOKEN}\n").is_empty());
    }

    #[test]
    fn a_lock_file_is_read_only_for_our_own_formats() {
        let key = noise(HEX, 40);
        let text = format!("GITEA_TOKEN={key}\nghp_{}\n", noise(ALNUM, 36));
        assert_eq!(names("web/package-lock.json", &text), ["github-token"]);
        assert_eq!(names("web/package.json", &text).len(), 2);
    }
}
