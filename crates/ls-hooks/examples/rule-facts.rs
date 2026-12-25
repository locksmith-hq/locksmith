//! What `scripts/gen-scan-rules.py` asks the scanner's own regex engine, as JSON on standard input and output: for each
//! pattern the words a text must hold one of, the names of its groups, and which of the texts it matches.

use regex::bytes::RegexBuilder;
use regex_syntax::hir::{Hir, HirKind};
use serde::Deserialize;
use serde_json::json;
use std::io::Read;

#[derive(Deserialize)]
struct Ask {
    patterns: Vec<String>,
    texts: Vec<String>,
}

/// More words than this are no filter.
const MOST: usize = 24;

/// Every way to spell a short piece of a pattern, in lower case, or `None` when there are too many.
fn spellings(hir: &Hir) -> Option<Vec<String>> {
    let mut out = match hir.kind() {
        HirKind::Empty | HirKind::Look(_) => vec![String::new()],
        HirKind::Literal(l) => vec![String::from_utf8(l.0.to_vec()).ok()?.to_lowercase()],
        HirKind::Class(c) => {
            let bytes: Vec<u8> = match c {
                regex_syntax::hir::Class::Bytes(b) => {
                    b.iter().flat_map(|r| r.start()..=r.end()).collect()
                }
                regex_syntax::hir::Class::Unicode(_) => return None,
            };
            if bytes.len() > 4 || !bytes.is_ascii() {
                return None;
            }
            bytes
                .iter()
                .map(|b| char::from(b.to_ascii_lowercase()).to_string())
                .collect()
        }
        HirKind::Capture(c) => spellings(&c.sub)?,
        HirKind::Repetition(r) if r.min <= 1 && r.max == Some(1) => {
            let mut all = spellings(&r.sub)?;
            if r.min == 0 {
                all.push(String::new());
            }
            all
        }
        HirKind::Repetition(_) => return None,
        HirKind::Alternation(all) => {
            let mut out = Vec::new();
            for h in all {
                out.extend(spellings(h)?);
            }
            out
        }
        HirKind::Concat(all) => {
            let mut out = vec![String::new()];
            for h in all {
                out = join(&out, &spellings(h)?)?;
            }
            out
        }
    };
    out.sort();
    out.dedup();
    (out.len() <= MOST).then_some(out)
}

fn join(a: &[String], b: &[String]) -> Option<Vec<String>> {
    (a.len() * b.len() <= MOST).then(|| {
        a.iter()
            .flat_map(|x| b.iter().map(move |y| format!("{x}{y}")))
            .collect()
    })
}

fn shortest(words: &[String]) -> usize {
    words.iter().map(String::len).min().unwrap_or(0)
}

/// The words of which any match holds one, the longest that can be named.
fn needed(hir: &Hir) -> Vec<String> {
    if let Some(all) = spellings(hir) {
        return all;
    }
    match hir.kind() {
        HirKind::Capture(c) => needed(&c.sub),
        HirKind::Repetition(r) if r.min > 0 => needed(&r.sub),
        HirKind::Alternation(all) => {
            let each: Vec<_> = all.iter().map(needed).collect();
            let known = each.iter().all(|w| shortest(w) > 0);
            let mut out: Vec<_> = each.into_iter().flatten().collect();
            out.sort();
            out.dedup();
            if known && out.len() <= MOST {
                out
            } else {
                vec![]
            }
        }
        HirKind::Concat(all) => {
            let mut best: Vec<String> = vec![];
            let mut run = vec![String::new()];
            for h in all {
                match spellings(h).and_then(|s| join(&run, &s)) {
                    Some(longer) => run = longer,
                    None => {
                        run = spellings(h).unwrap_or_else(|| vec![String::new()]);
                        let inner = needed(h);
                        if shortest(&inner) > shortest(&best) {
                            best = inner;
                        }
                    }
                }
                if shortest(&run) > shortest(&best) {
                    best.clone_from(&run);
                }
            }
            best
        }
        _ => vec![],
    }
}

fn main() {
    let mut text = String::new();
    std::io::stdin().read_to_string(&mut text).expect("input");
    let ask: Ask = serde_json::from_str(&text).expect("a question");
    let answers: Vec<_> = ask
        .patterns
        .iter()
        .map(|p| {
            let regex = match RegexBuilder::new(p)
                .unicode(false)
                .size_limit(64 << 20)
                .build()
            {
                Ok(r) => r,
                Err(e) => return json!({ "error": e.to_string() }),
            };
            let hir = regex_syntax::ParserBuilder::new()
                .unicode(false)
                .utf8(false)
                .build()
                .parse(p)
                .expect("a pattern that compiled");
            let hits: Vec<_> = (0..ask.texts.len())
                .filter(|i| regex.is_match(ask.texts[*i].as_bytes()))
                .collect();
            json!({
                "groups": regex.capture_names().collect::<Vec<_>>(),
                "words": needed(&hir),
                "hits": hits,
            })
        })
        .collect();
    println!("{}", json!(answers));
}
