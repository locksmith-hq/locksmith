#!/usr/bin/env python3
"""Writes crates/ls-hooks/src/rules.json, the key formats `smith scan` knows, from three rule catalogs (their licences
are in THIRD_PARTY.md):

    scripts/gen-scan-rules.py betterleaks.toml kingfisher-rules/generated/rules titus/pkg/rule/rules \\
        > crates/ls-hooks/src/rules.json

The first is the rule file of Betterleaks (the successor of Gitleaks), the second the rules of Kingfisher's own, the
third those of Titus (the successor of Nosey Parker). They overlap, so a rule of the second or third is taken only when
one of its own examples is a key that no rule taken before finds. Rules that name an account, an address or a hash are
left out, as is any with a condition this scanner does not have; the names of those are printed to stderr with the
reason. Needs PyYAML and a build of `crates/ls-hooks/examples/rule-facts.rs`, which asks the scanner's regex engine.
"""
import json
import pathlib
import re
import subprocess
import sys
import tomllib

import yaml

ENTROPY = re.compile(r'entropy\(finding\["secret"\]\)\s*<=?\s*(\d+(?:\.\d+)?)')
# "Reads like words" by a language model's tokenizer, which is megabytes. We ask our own small table (random.rs).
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
IDENTIFIER = re.compile(r"(?<!-webhook)(?:-id|-identifier|-host|-url|-name|-domain|-public-key|-pub-key|-location)(?:\.\d+)?$")

# The same in the other two catalogs, by the name of the rule: never a key, and an address unless it holds one.
NEVER_KEY = re.compile(r"(?i)publishable|public key|public_key|client-side|test key|hash|recipient|credit card|encrypted"
                       r"|indicator|reporter|\bID$|username$|integrated security")
ADDRESS = re.compile(r"(?i)\b(?:URL|URI|host|domain|bucket|endpoint|origin|resource|organization$|site|identifier)\b")
HOLDS_KEY = re.compile(r"(?i)credential|password|secret|webhook")
LEAVE_OUT = {
    "np.pem.1": "our own rule finds it",
    "np.pem.2": "encoded text is decoded and read",
    "kingfisher.privkey.1": "our own rule finds it",
    "kingfisher.privkey.2": "our own rule finds it",
    "kingfisher.stripe.1": "our own rule finds it",
    "np.stripe.1": "our own rule finds it",
    "np.jwt.1": "most in a repository are expired or test samples",
    "kingfisher.mysql.1": "our own detector does this",
    "np.postgres.1": "our own detector does this",
    "np.redis.1": "our own detector does this",
    "kingfisher.rabbitmq.1": "our own detector does this",
    "np.http.1": "our own detector does this",
    "np.http.2": "our own detector does this",
    "kingfisher.uri.1": "our own detector does this",
    "kingfisher.credentials.1": "our own detector does this",
    "kingfisher.intercom.1": "hits ordinary base64 after a common word",
    "kingfisher.glean-api-token.cli-config": "hits any token in any JSON file",
    "kingfisher.sentry.4": "made to be public",
    "kingfisher.posthog.1": "made to be public",
    "kingfisher.datadog.4": "made to be public",
    "kingfisher.pubnub.1": "made to be public",
}

# What stands after a command or a name, whatever it looks like: a value with no format cannot be a sure find.
ANY_VALUE = {
    "cisco-enable-password", "cisco-pac-key", "curl-auth-user", "netrc-credentials", "snmp-read-write-community-string",
    "sql-account-creation-with-password", "windows-unattend-xml-administrator-password",
    "windows-unattend-xml-autologon-password",
}
# "enable password authentication" is prose.
REFUSE = {"cisco-enable-password": ["^[A-Za-z][a-z]+[.,:;]?$"]}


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
        out["random"] = True
        text = WORDS.sub("", text)
    for negated, patterns in PATTERNS.findall(text):
        out["require" if negated else "refuse"] += map(for_rust, strings(patterns))
    text = PATTERNS.sub("", text)
    for words in WORDLIST.findall(text):
        out["refuse"] += [re.escape(w) for w in strings(words)]
    text = WORDLIST.sub("", text)
    return None if re.sub(r"[\s|()]", "", text) else {k: v for k, v in out.items() if v}


def slug(name):
    name = re.sub(r"\s*\((?!v\d)[^)]*\)", "", name.replace(".io", "io").replace("'", ""))
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")


def lines_of(within):
    """`5L`, `7L,200C` or nothing (anywhere in the file) as a number of lines."""
    m = re.match(r"(\d+)L", within or "")
    return int(m[1]) if m else 0


def ask_engine(patterns, texts):
    out = subprocess.run(
        ["cargo", "run", "-q", "--release", "-p", "ls-hooks", "--example", "rule-facts"],
        input=json.dumps({"patterns": patterns, "texts": texts}), capture_output=True, text=True, check=True)
    return json.loads(out.stdout)


def first_catalog(path, left):
    with open(path, "rb") as f:
        config = tomllib.load(f)
    rules, parts = [], {p["id"] for r in config["rules"] for p in r.get("components", []) if not p.get("optional")}
    for r in config["rules"]:
        parsed = simple_filter(r.get("filter", ""))
        part = r["id"] in parts and (r.get("skipReport") or IDENTIFIER.search(r["id"]))
        why = (
            OURS.get(r["id"])
            or NOT_SECRET.get(r["id"])
            or ("regex" not in r and "matches a file name")
            or ("path" in r and "for one kind of file")
            or (not r.get("keywords") and "no keyword")
            or (not part and r.get("skipReport") and "only part of another rule")
            or (not part and IDENTIFIER.search(r["id"]) and "names an account, not a key")
            or (parsed is None and "a filter this scanner does not have")
        )
        if why:
            left.append(f"{r['id']}: {why}")
            continue
        rule = {"id": re.sub(r"\.\d+$", "", r["id"]), "regex": for_rust(r["regex"]),
                "keywords": sorted({k.lower() for k in r["keywords"]})} | parsed
        if r.get("valueGroup"):
            rule["group"] = r["valueGroup"]
        if r["confidence"] != "high":
            rule["confidence"] = "medium"
        # With a prefix of its own the key needs no other half beside it.
        near = [] if all(re.search(r"[_-]$|[0-9]", k) for k in rule["keywords"]) else [[re.sub(r"\.\d+$", "", c["id"]), lines_of(c.get("within"))]
                for c in r.get("components", []) if not c.get("optional")]
        if near:
            rule["near"] = near
        if part:
            rule["part"] = True
        rules.append(rule)
    known = {r["id"] for r in rules}
    for r in [r for r in rules if any(n not in known for n, _ in r.get("near", []))]:
        left.append(f"{r['id']}: needs a rule that was left out")
        rules.remove(r)
    used = {n for r in rules for n, _ in r.get("near", [])}
    rules = [r for r in rules if not r.get("part") or r["id"] in used]
    everywhere = {"skip_paths": simple_filter(config["prefilter"])["refuse"],
                  "refuse": simple_filter(config["filter"])["refuse"]}
    return everywhere, rules


class Loader(yaml.CSafeLoader):
    """Some rules have a bare `=` in a list, which YAML 1.1 gives a type of its own."""


Loader.add_constructor("tag:yaml.org,2002:value", lambda loader, node: node.value)


def plain(pattern):
    """The notes in a pattern are dropped, a group named twice loses its name, and Go's end of text is Rust's."""
    pattern = re.sub(r"\(\?#[^)]*\)", "", pattern)
    names = re.findall(r"\(\?P?<(\w+)>", pattern)
    for n in {n for n in names if names.count(n) > 1}:
        pattern = re.sub(r"\(\?P?<" + n + ">", "(", pattern)
    return pattern


def yaml_catalog(folder, left):
    for path in sorted(pathlib.Path(folder).glob("*.yml")):
        if path.stem == "betterleaks":
            continue
        for r in yaml.load(path.read_text(), Loader)["rules"]:
            asked = r.get("pattern_requirements") or {}
            why = (
                LEAVE_OUT.get(r["id"])
                or (NEVER_KEY.search(r["name"]) and "not a key")
                or (ADDRESS.search(r["name"]) and not HOLDS_KEY.search(r["name"]) and "an address")
                or (set(r.get("categories") or []) & {"identifier", "hashed", "pii", "test", "configuration"} and "not a key")
                or (r["id"].startswith("np.generic.") and "our own detector does this")
                or (r.get("visible") is False and "only part of another rule")
                or (not r.get("examples") and "no example to check it with")
                or ("checksum" in asked and not asked["checksum"].get("skip_if_missing") and "a checksum of its own")
            )
            if why:
                left.append(f"{r['id']}: {why}")
                continue
            groups = re.findall(r"\(\?P?<(\w+)>", r["pattern"])
            fuzzy = "fuzzy" in (r.get("categories") or []) or r.get("confidence", "high") != "high"
            need = [(asked.get(k, 0), c) for k, c in
                    (("min_digits", "0-9"), ("min_uppercase", "A-Z"), ("min_lowercase", "a-z"))]
            yield {
                "id": slug(r["name"]),
                "regex": plain(r["pattern"]),
                "entropy": float(r.get("min_entropy") or 0),
                "require": [f"(?:[{c}][^{c}]*){{{n}}}" for n, c in need if n],
                "refuse": ["(?i)" + re.escape(w) for w in asked.get("ignore_if_contains", [])],
                "confidence": "medium" if fuzzy else "high",
                "examples": [str(e) for e in r["examples"]],
                "wanted": r.get("secret_group") or next((g for g in ("token", "secret", "TOKEN", "SECRET") if g in groups), None),
                "from": r["id"],
            }


def main():
    left = []
    everywhere, rules = first_catalog(sys.argv[1], left)
    more = [r for folder in sys.argv[2:] for r in yaml_catalog(folder, left)]
    texts = [e for r in more for e in r["examples"]]
    facts = ask_engine([r["regex"] for r in rules + more], texts)
    found = {i for r, f in zip(rules, facts) if not r.get("part") and not r["id"].startswith("generic") for i in f["hits"]}
    at = 0
    for r, f in zip(more, facts[len(rules):]):
        own = set(range(at, at + len(r["examples"])))
        at += len(own)
        source = r.pop("from")
        why = (f.get("error") and "a pattern this engine does not have: " + f["error"].splitlines()[-1]) or (
            own <= found and "another rule finds its examples") or (
            not own & set(f["hits"]) and "does not find its own examples") or (
            min(map(len, f["words"]), default=0) < 3 and "no keyword")
        if why:
            left.append(f"{source}: {why}")
            continue
        found |= set(f["hits"])
        del r["examples"]
        wanted = r.pop("wanted")
        if wanted in f["groups"]:
            r["group"] = f["groups"].index(wanted)
        r["keywords"] = f["words"]
        rules.append(r)
    for r in rules:
        if r["id"] in ANY_VALUE:
            r["confidence"] = "medium"
        r["refuse"] = REFUSE.get(r["id"], []) + r.get("refuse", [])
        for k in ("entropy", "require", "refuse"):
            if not r.get(k):
                r.pop(k, None)
        if r.get("confidence") == "high":
            del r["confidence"]
    # A value is named by the first rule that finds it: the surest first.
    rules.sort(key=lambda r: "confidence" in r)
    head = {"source": "Derived from Betterleaks (MIT), Kingfisher and Titus (Apache-2.0); see LICENSE-rules"} | everywhere
    lines = ",\n".join(json.dumps(r) for r in rules)
    print(f"{json.dumps(head)[:-1]}, \"rules\": [\n{lines}\n]}}")
    print("\n".join(left) + f"\n{len(rules)} rules taken, {len(left)} left out", file=sys.stderr)


if __name__ == "__main__":
    main()
