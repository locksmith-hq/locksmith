#!/usr/bin/env python3
"""The log-call lint (.claude/skills/writing-logs and no-secrets-in-telemetry): reads every `tracing` call in the Rust
code that ships and refuses the ones a reader could not use or that could print a secret:

- a field whose name the redaction stage hides (it holds a deny-listed word such as `key`, `token` or `secret`): it
  would always print `[REDACTED]`, so give it a name that says what it is (`secret_id`, `version`, `key_count`);
- `?` (Debug) on a request, response, headers, body or config: Debug prints every field;
- an id under its old dotted name (`org.id`): one name per id, so one query finds it in every service.
- `#[instrument]` without `skip_all`, which records every argument with Debug.

The deny list is read from crates/ls-redact/src/shapes.rs, so the two cannot drift.

Usage: scripts/log-check.py [FILE...]   (no files: every tracked .rs file)    scripts/log-check.py --self-test
"""
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CALL = re.compile(
    r"\b(?:tracing::)?(?:trace|debug|info|warn|error|critical|event|(?:trace_|debug_|info_|warn_|error_)?span)!\("
    r"|#\[(?:tracing::)?instrument\b\(?"
)
FIELD = re.compile(r"^(?:r#)?([A-Za-z_][\w.]*)\s*=(?!=)\s*(.*)$", re.S)
SHORTHAND = re.compile(r"^[%?]?\s*([A-Za-z_][\w.]*)$")
DEBUG_OF = re.compile(
    r"^\?\s*&?(?:\w+\.)*(req|request|res|resp|response|headers?|body|config|cfg|settings|payload)(?:\(\))?$"
)
DOTTED_ID = re.compile(
    r"^(?:org|project|secret|agent|user|grant|session|connection|sync|share|restore|credential|approval)\.id$"
)
# Names the redaction stage lets through although a deny-listed word is in them (`Redactor::is_denied_name`).
ID_SUFFIX = ("_id", ".id", "_ids")


def deny_list():
    text = (ROOT / "crates/ls-redact/src/shapes.rs").read_text()
    body = re.search(r"DENY_SUBSTRINGS: \[&str; \d+\] = \[(.*?)\];", text, re.S).group(1)
    return re.findall(r'"(\w+)"', body)


def arguments(src, at):
    """The top-level comma-separated arguments of the call whose `(` ends at `at`."""
    out, depth, start, i = [], 0, at, at
    while i < len(src):
        c = src[i]
        if c == '"':
            i += 1
            while i < len(src) and src[i] != '"':
                i += 2 if src[i] == "\\" else 1
        elif src.startswith("//", i):
            end = src.find("\n", i)
            src = src[:i] + " " * (end - i) + src[end:]
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                out.append(src[start:i])
                break
            depth -= 1
        elif c == "," and depth == 0:
            out.append(src[start:i])
            start = i + 1
        i += 1
    return [a.strip() for a in out if a.strip()]


def product_code(src):
    """`src` without its trailing test module."""
    cut = re.search(r"^#\[cfg\(test\)\]\n(?:#\[.*\]\n)*(?:pub(?:\(\w+\))? )?mod \w+ \{", src, re.M)
    return src[: cut.start()] if cut else src


def findings(src, deny):
    src = product_code(src)
    for m in CALL.finditer(src):
        line_start = src.rfind("\n", 0, m.start()) + 1
        if src[line_start : m.start()].lstrip().startswith("//"):
            continue
        line = src.count("\n", 0, m.start()) + 1
        args = arguments(src, m.end()) if m.group().endswith("(") else []
        if "instrument" in m.group():
            if "skip_all" not in args:
                yield line, "#[instrument] without skip_all records every argument"
            fields = next((a for a in args if a.startswith("fields(")), None)
            args = arguments(fields, len("fields(")) if fields else []
        for a in args:
            if a.startswith('"') or re.match(r"(target|parent|name)\s*:", a):
                continue
            field = FIELD.match(a) or SHORTHAND.match(a)
            if not field:
                continue
            name = field.group(1)
            value = field.group(2).strip() if field.re is FIELD else a
            low = name.lower()
            if (
                any(w in low for w in deny)
                and not low.endswith(ID_SUFFIX)
                and low != "critical_flow"
                and not name.isupper()
            ):
                yield line, f"field `{name}` is always printed as [REDACTED]: name it for what it holds"
            if DOTTED_ID.match(low):
                yield line, f"field `{name}`: use the shared name `{low.replace('.', '_')}`"
            if DEBUG_OF.match(value):
                yield line, f"`{value}` prints every field with Debug: record the one you need"


def self_test():
    deny = deny_list()
    assert "secret" in deny and "key" in deny, deny
    bad = {
        'tracing::info!(secret.version = v, "stored");': "[REDACTED]",
        'info!(keys = n, "refreshed");': "[REDACTED]",
        'tracing::warn!(%token, "x");': "[REDACTED]",
        'tracing::info!(org.id = %id, "x");': "org_id",
        'tracing::debug!(req = ?request, "x");': "Debug",
        "tracing::debug!(?headers);": "Debug",
        "#[instrument(fields(a = 1))]\nfn f() {}": "skip_all",
        '#[tracing::instrument(skip_all, fields(api_key = %k))]\nfn f() {}': "[REDACTED]",
    }
    for src, want in bad.items():
        got = [why for _, why in findings(src, deny)]
        assert any(want in why for why in got), (src, got)
    good = [
        'tracing::info!(secret_id = %id, version, "stored");',
        '#[instrument(skip_all, fields(org_id = %org.org_id))]\nfn f() {}',
        'tracing::warn!(parent: &span, reason = e.reason(), "a, key = value: in the text");',
        '// tracing::info!(token = %t, "x");',
        '#[cfg(test)]\nmod tests {\n fn t() { tracing::info!(password = "canary", "x"); }\n}',
        'tracing::info!(state = f(a, b), kind = ?ev.kind, "x");',
    ]
    for src in good:
        assert not list(findings(src, deny)), (src, list(findings(src, deny)))
    print("log-check self-test: ok")


def main(argv):
    if argv == ["--self-test"]:
        return self_test()
    files = argv or subprocess.check_output(["git", "ls-files", "*.rs"], cwd=ROOT, text=True).split()
    deny, bad = deny_list(), 0
    for f in files:
        if re.search(r"(^|/)(tests|benches|examples)/|_tests?\.rs$|/tests\.rs$", f):
            continue
        path = ROOT / f
        if not path.is_file():
            continue
        for line, why in findings(path.read_text(), deny):
            print(f"{f}:{line}: {why}")
            bad += 1
    if bad:
        sys.exit(f"log-check: {bad} log call(s) to fix (rules: .claude/skills/writing-logs/SKILL.md)")
    print("log-check: ok")


if __name__ == "__main__":
    main(sys.argv[1:])
