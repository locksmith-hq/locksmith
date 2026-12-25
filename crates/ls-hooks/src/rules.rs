//! What `smith scan` finds: the key formats of `rules.json`, taken from three open catalogs (see `THIRD_PARTY.md`) by
//! `scripts/gen-scan-rules.py`, our own few in [`generic`], and secrets known only by the name they are assigned to, in
//! [`crate::guess`]. The prompt guard uses only the second: it must answer at once and never stop an ordinary prompt.
//!
//! Text in base64 is decoded and read too. Nobody is asked whether a key works: a key that carries its own checksum is
//! checked against that, and the rest by how it looks.
//!
//! A rule is tried only on text that holds one of its keywords, and compiled the first time that happens, so a scan
//! pays for the formats a repository mentions.

use crate::random::{looks_random, made_up};
use crate::{generic, guess};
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
    /// The value must look drawn at random, not like words.
    #[serde(default)]
    random: bool,
    #[serde(default)]
    confidence: Confidence,
    /// The other half of the credential, each within so many lines (0: anywhere in the file). Without it the finding is
    /// less sure.
    #[serde(default)]
    near: Vec<(String, usize)>,
    /// Only the other half of a rule with `near`, such as an account id: never reported.
    #[serde(default)]
    part: bool,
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

/// How sure a finding is a live secret.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    /// A password that may be a sample, or anything but a sure format in a test or a document.
    Low,
    /// Looks like a secret and stands beside a name that says so.
    Medium,
    /// A format only that kind of key has.
    #[default]
    High,
}

/// One value in a text: which format it has and where it is. Never the value itself.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Hit {
    pub rule: &'static str,
    pub at: Range<usize>,
    pub confidence: Confidence,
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

/// GitHub and npm end a token with a checksum of the rest, so a made-up one is known without asking anyone.
/// <https://github.blog/engineering/behind-githubs-new-authentication-token-formats/>
fn checksum_fails(value: &[u8]) -> bool {
    let own = [b"ghp_", b"gho_", b"ghu_", b"ghs_", b"ghr_", b"npm_"];
    value.len() == 40
        && own.iter().any(|p| value.starts_with(*p))
        && value[34..] != checksum(&value[4..34])
}

/// CRC-32 in six digits of base 62.
fn checksum(body: &[u8]) -> [u8; 6] {
    const DIGITS: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut crc = u32::MAX;
    for b in body {
        crc ^= u32::from(*b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & (crc & 1).wrapping_neg());
        }
    }
    let mut left = !crc;
    let mut out = [b'0'; 6];
    for place in out.iter_mut().rev() {
        *place = DIGITS[(left % 62) as usize];
        left /= 62;
    }
    out
}

/// The number of line breaks between two places.
fn lines_between(text: &[u8], a: &Range<usize>, b: &Range<usize>) -> usize {
    let (from, to) = (a.end.min(b.end), a.start.max(b.start));
    text.get(from..to)
        .map_or(0, |t| t.iter().filter(|c| **c == b'\n').count())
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
                && !made_up(value)
                && (!self.random || looks_random(value))
                && !all.refuse.is_match(value)
                && !ready.refuse.is_match(value)
                && ready.require.iter().all(|r| r.is_match(value))
            {
                out.push(Hit {
                    rule: &self.id,
                    at: m.range(),
                    confidence: self.confidence,
                });
            }
        }
    }
}

impl Hit {
    pub(crate) fn overlaps(&self, other: &Hit) -> bool {
        self.at.start < other.at.end && other.at.start < self.at.end
    }
}

/// Adds each of `found`: one value, one finding, named by the surest rule, and by the first of two as sure.
fn add(out: &mut Vec<Hit>, found: Vec<Hit>) {
    for f in found {
        if out
            .iter()
            .all(|o| !o.overlaps(&f) || o.confidence < f.confidence)
        {
            out.retain(|o| !o.overlaps(&f));
            out.push(f);
        }
    }
}

fn imported(text: &str, out: &mut Vec<Hit>) {
    let all = rules();
    let bytes = text.as_bytes();
    let mut named = vec![false; all.rules.len()];
    for k in all.keywords.find_overlapping_iter(text) {
        named[all.owner[k.pattern().as_usize()]] = true;
    }
    let found: Vec<(&Rule, Vec<Hit>)> = all
        .rules
        .iter()
        .zip(named)
        .filter(|(_, named)| *named)
        .map(|(rule, _)| {
            let mut found = Vec::new();
            rule.find(all, bytes, &mut found);
            (rule, found)
        })
        .collect();
    let beside = |hit: &Hit, (id, lines): &(String, usize)| {
        found.iter().filter(|(r, _)| r.id == *id).any(|(_, other)| {
            other
                .iter()
                .any(|o| *lines == 0 || lines_between(bytes, &hit.at, &o.at) <= *lines)
        })
    };
    for (rule, hits) in found.iter().filter(|(r, _)| !r.part) {
        let hits = hits.iter().map(|h| Hit {
            confidence: if rule.near.iter().all(|n| beside(h, n)) {
                h.confidence
            } else {
                h.confidence.min(Confidence::Medium)
            },
            ..h.clone()
        });
        add(out, hits.collect());
    }
}

/// How often text inside text is decoded.
const DEPTH: usize = 3;

fn read(path: &str, text: &str, depth: usize) -> Vec<Hit> {
    let mut out: Vec<Hit> = generic::spans(text)
        .filter(|(_, at)| !checksum_fails(&text.as_bytes()[at.clone()]))
        .map(|(rule, at)| Hit {
            rule,
            at,
            confidence: Confidence::High,
        })
        .collect();
    if !rules().skip_paths.is_match(path.as_bytes()) {
        imported(text, &mut out);
        out.retain(|h| !checksum_fails(&text.as_bytes()[h.at.clone()]));
        add(&mut out, guess::find(path, text.as_bytes()));
    }
    if depth > 0 {
        for (at, inner) in guess::encoded(text) {
            let hits = read(path, &inner, depth - 1).into_iter().map(|h| Hit {
                at: at.clone(),
                ..h
            });
            add(&mut out, hits.collect());
        }
    }
    out
}

/// Every secret found in `text`, in order. `path` decides whether anything but our own formats is looked for (a lock
/// file or a vendored library is full of long random strings that are no secret), and how sure the rest can be.
pub fn find(path: &str, text: &str) -> Vec<Hit> {
    let mut out = read(path, text, DEPTH);
    if guess::sample_file(path) {
        for h in &mut out {
            if h.confidence == Confidence::Medium {
                h.confidence = Confidence::Low;
            }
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

    /// A token as GitHub makes them, with the checksum at its end.
    fn github() -> String {
        let body = noise(ALNUM, 30);
        let end = checksum(body.as_bytes());
        format!("ghp_{body}{}", String::from_utf8_lossy(&end))
    }

    fn names(path: &str, text: &str) -> Vec<&'static str> {
        find(path, text).into_iter().map(|h| h.rule).collect()
    }

    #[test]
    fn every_committed_rule_compiles_and_can_be_reached() {
        let all = rules();
        assert!(all.rules.len() > 600, "{}", all.rules.len());
        for r in &all.rules {
            compile(&r.regex);
            r.require.iter().for_each(|p| drop(compile(p)));
            set(&r.refuse);
            assert!(!r.keywords.is_empty(), "{} has no keyword", r.id);
            for (id, _) in &r.near {
                assert!(all.rules.iter().any(|o| o.id == *id), "{}: no {id}", r.id);
            }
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
        let text = format!("t = \"{}\"", github());
        assert_eq!(names("a.py", &text), ["github-token"]);
    }

    #[test]
    fn a_guess_does_not_hide_a_surer_rule() {
        use base64::Engine;
        let coded = base64::engine::general_purpose::STANDARD.encode(github());
        let text = format!("data:\n  password: {coded}\n");
        for path in ["k8s/secret.yaml", "tests/secret.yaml"] {
            let hits = find(path, &text);
            assert_eq!(hits.len(), 1, "{hits:?}");
            assert_eq!(hits[0].rule, "github-token");
            assert_eq!(hits[0].confidence, Confidence::High, "{path}");
        }
    }

    #[test]
    fn a_word_after_a_command_is_prose() {
        for text in [
            "enable password authentication",
            "enable secret scanning",
            "enable password Protection.",
        ] {
            assert!(names("README.md", text).is_empty(), "{text}");
        }
        let real = format!("enable secret 9 $9${}\n", noise(ALNUM, 40));
        assert_eq!(names("router.conf", &real), ["cisco-enable-password"]);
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
    fn a_token_whose_checksum_is_wrong_was_made_up() {
        let good = github();
        let last = if good.ends_with('0') { "1" } else { "0" };
        let bad = format!("{}{last}", &good[..39]);
        assert_eq!(names("a.txt", &good), ["github-token"]);
        assert!(names("a.txt", &bad).is_empty());
    }

    #[test]
    fn half_a_credential_is_less_sure_than_both() {
        let half = format!("algolia_key = \"{}\"\n", noise(HEX, 32));
        let both = format!("{half}algolia_app_id = \"{}\"\n", "Q7ZP2LXW9V");
        let sure = |text: &str| {
            let hits = find("a.py", text);
            assert_eq!(hits.len(), 1, "{hits:?}");
            assert_eq!(hits[0].rule, "algolia-api-key");
            hits[0].confidence
        };
        assert_eq!(sure(&half), Confidence::Medium);
        assert_eq!(sure(&both), Confidence::High);
    }

    #[test]
    fn a_lock_file_is_read_only_for_our_own_formats() {
        let key = noise(HEX, 40);
        let text = format!("GITEA_TOKEN={key}\n{}\n", github());
        assert_eq!(names("web/package-lock.json", &text), ["github-token"]);
        assert_eq!(names("web/package.json", &text).len(), 2);
    }

    /// The console's Rules page lists what `smith scan` can report. `UPDATE_RULES=1` writes the list.
    #[test]
    fn the_console_lists_every_rule() {
        let known: std::collections::BTreeSet<&str> = rules()
            .rules
            .iter()
            .filter(|r| !r.part)
            .map(|r| r.id.as_str())
            .chain(generic::RULES.iter().map(|(id, _)| *id))
            .chain([
                guess::PASSWORD,
                guess::SECRET,
                guess::URL,
                guess::HEADER,
                guess::JWT,
            ])
            .collect();
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../apps/web/src/console/pages/scan-rules.json"
        );
        let list = format!("[\n  \"{}\"\n]\n", Vec::from_iter(known).join("\",\n  \""));
        if std::env::var_os("UPDATE_RULES").is_some() {
            std::fs::write(path, &list).unwrap();
        }
        assert!(
            std::fs::read_to_string(path).unwrap_or_default() == list,
            "run UPDATE_RULES=1 cargo test -p ls-hooks the_console_lists_every_rule"
        );
    }
}
