#!/usr/bin/env python3
"""Writes crates/ls-hooks/src/rules.json, the key formats `smith scan` knows, from the rule file of Betterleaks (MIT,
the successor of Gitleaks by the same author; see THIRD_PARTY.md).

    scripts/gen-scan-rules.py path/to/betterleaks.toml > crates/ls-hooks/src/rules.json

The rule file is `config/betterleaks.toml` of a Betterleaks release. Only rules that stand alone and seldom hit
ordinary code are taken: high confidence, and a filter that is no more than an entropy floor and patterns the value
must or must not match. The names of the rest are printed to stderr with the reason.
"""
import json
import re
import sys
import tomllib

ENTROPY = re.compile(r'entropy\(finding\["secret"\]\)\s*<=?\s*(\d+(?:\.\d+)?)')
# "Reads like words" by a language model's tokenizer, which is megabytes. We ask for a digit instead: words have none.
WORDS = re.compile(r'tokenRatio\(finding\["secret"\]\)\s*>=\s*[\d.]+')
# One package's own README; our placeholder and ignore rules cover it.
README = re.compile(r'matchesAny\(attributes\["path"\],\s*\[`\(\?:\^\|/\)@octokit/[^`]*`\]\)')
PATTERNS = re.compile(r'(!?)matchesAny\((?:finding\["secret"\]|attributes\["path"\]),\s*\[(.*?["`])\s*,?\s*\]\s*\)', re.S)
WORDLIST = re.compile(r'containsAny\(finding\["secret"\],\s*\[(.*?["`])\s*,?\s*\]\s*\)', re.S)
STRING = re.compile(r'`([^`]*)`|"((?:\\.|[^"\\])*)"')

# Formats of our own in generic.rs, where the imported rule would report more than a leaked key.
OURS = {
    "stripe-access-token": "test keys are not secret",
    "private-key": "a header with no key body is documentation",
}
# Not a secret, or one that every repository holds on purpose.
NOT_SECRET = {
    "jwt": "most in a repository are expired or test samples",
    "jwt-base64": "as jwt",
    "kubernetes-secret-yaml": "matches sealed and templated manifests",
    "sidekiq-sensitive-url": "a URL, matched by its shape alone",
}
# These rules find the public half: an account or an address.
IDENTIFIER = re.compile(r"(?:-id|-identifier|-host|-url|-name|-domain|-public-key|-pub-key|-location)(?:\.\d+)?$")


def for_rust(pattern):
    """Go reads a `{` that starts no repetition as itself; Rust wants it escaped."""
    return re.sub(r"\\.|\[(?:\\.|[^\]\\])*\]|\{(?!\d+(?:,\d*)?\})", lambda m: r"\{" if m[0] == "{" else m[0], pattern)


def strings(text):
    return [raw or json.loads(f'"{quoted}"') for raw, quoted in STRING.findall(text)]


def simple_filter(text):
    """What a value must be and must not be, or None when the filter says anything else."""
    out = {"entropy": 0.0, "require": [], "refuse": []}
    text = README.sub("", text)
    for floor in ENTROPY.findall(text):
        out["entropy"] = max(out["entropy"], float(floor))
    text = ENTROPY.sub("", text)
    if WORDS.search(text):
        out["require"].append("[0-9]")
        text = WORDS.sub("", text)
    for negated, patterns in PATTERNS.findall(text):
        out["require" if negated else "refuse"] += map(for_rust, strings(patterns))
    text = PATTERNS.sub("", text)
    for words in WORDLIST.findall(text):
        out["refuse"] += [re.escape(w) for w in strings(words)]
    text = WORDLIST.sub("", text)
    return None if re.sub(r"[\s|()]", "", text) else {k: v for k, v in out.items() if v}


def main():
    with open(sys.argv[1], "rb") as f:
        config = tomllib.load(f)
    rules = config["rules"]
    out, left = [], []
    for r in rules:
        name = re.sub(r"\.\d+$", "", r["id"])
        parsed = simple_filter(r.get("filter", ""))
        why = (
            OURS.get(r["id"])
            or NOT_SECRET.get(r["id"])
            or (r["confidence"] != "high" and f"{r['confidence']} confidence")
            or (r.get("skipReport") and "only part of another rule")
            or (IDENTIFIER.search(r["id"]) and "names an account, not a key")
            or (any(not c.get("optional") for c in r.get("components", [])) and "needs another rule beside it")
            or ("regex" not in r and "matches a file name")
            or ("path" in r and "for one kind of file")
            or (not r.get("keywords") and "no keyword")
            or (parsed is None and "a filter this scanner does not have")
        )
        if why:
            left.append(f"{r['id']}: {why}")
            continue
        rule = {"id": name, "regex": for_rust(r["regex"]), "keywords": sorted({k.lower() for k in r["keywords"]})}
        rule |= parsed
        if r.get("valueGroup"):
            rule["group"] = r["valueGroup"]
        out.append(rule)
    everywhere = {
        "source": "Derived from Betterleaks, MIT, Copyright (c) 2026 Zachary Rice; see LICENSE-rules",
        "skip_paths": simple_filter(config["prefilter"])["refuse"],
        "refuse": simple_filter(config["filter"])["refuse"],
    }
    lines = ",\n".join(json.dumps(r) for r in out)
    print(f"{json.dumps(everywhere)[:-1]}, \"rules\": [\n{lines}\n]}}")
    print("\n".join(left) + f"\n{len(out)} rules taken, {len(left)} left out", file=sys.stderr)


if __name__ == "__main__":
    main()
