#!/usr/bin/env python3
"""Which workspace crates a pull request needs to test: the crates that own a changed file, plus every workspace
crate that depends on them (normal, dev or build dependency, directly or not) or is tested together with them
(TOGETHER). Prints cargo package arguments ("-p a -p b") or "--workspace" when a changed file can affect any crate (Cargo.lock, the workspace Cargo.toml,
.config, scripts, a path that belongs to no crate, ...), and nothing when only files no crate reads changed (the
console, docs). An empty diff prints "--workspace".

Usage: scripts/affected-crates.py [--libs] BASE [HEAD]   (for example origin/main), or --files PATH... --libs keeps only crates with a
library target (for `cargo test --doc`, which refuses a binary-only package named with -p). Main, nightly and manual runs test everything.
"""
import json, os, re, subprocess, sys

# Paths no Rust crate reads: what the `rust` filter in .github/affected.yml leaves out (scripts/affected.test.mjs checks
# that the two agree). The desktop app and Agent Audit are not workspace members: the
# `desktop` and `agent-audit` jobs test them.
IGNORE = re.compile(
    r"^(agent-audit/|apps/(web|site|docs|keycloak-theme|desktop)/|design-system/|packages/"
    r"|tests/(kit/(?!oracle\.py$)|adversarial/(?!gateway/residuals\.toml$))"
    r"|tests/playwright/.*\.(tsx?|md|json)$|docs/.*\.(md|html|svg|png|txt)$|(apps/)?[^/]+\.md$"
    r"|\.(claude|changeset|githooks)/|\.github/(?!workflows/ci\.yml$)"
    r"|infra/(docker|helm)/|infra/README\.md$|infra/compose/(?![^/]+\.b64$)|integrations/README\.md$"
    r"|scripts/(?!(apt-install\.sh|affected-crates\.py|coverage\.py|coverage\.toml|junit-annotate\.py)$)"
    r"|(package|package-lock|turbo|knip|context7|renovate|\.oxfmtrc|\.oxlintrc|\.mcp)\.json$"
    r"|(\.npmrc|\.nvmrc|\.gitignore|\.gitleaks\.toml|\.gitleaksignore|\.git-blame-ignore-revs|\.dockerignore|install\.sh)$"
    r"|LICENSE[^/]*$)"
)

# Files outside the crates that tests read, and whose. A file on neither list tests the whole workspace.
READERS = {
    "integrations/": {"ls-agents", "ls-hooks", "smith-cli", "locksmith-mcp"},
    ".claude-plugin/": {"smith-cli"},
    "infra/observability/": {"ls-flows"},
    "infra/compose/dev-checkpoint-ml-dsa-key.b64": {"ls-audit"},
    "docs/schemas/doctor.v1.json": {"smith-cli", "ls-diag"},
    "tests/kit/oracle.py": {"ls-gateway"},
    "tests/adversarial/gateway/residuals.toml": {"ls-gateway"},
    "tests/playwright/stacks/dev-seal-verifying-key.b64": {"ls-core-service"},
}

# Crates whose tests run another crate's program, which no Cargo.toml says. Each pair is tested, and its coverage
# measured, together: smith-cli's tests start the daemon, and most of the daemon's lines run only there.
TOGETHER = [{"smith-cli", "locksmithd"}]

def main() -> int:
    args = sys.argv[1:]
    libs = "--libs" in args
    args = [a for a in args if a != "--libs"]
    if args == ["--ignored"]:  # for scripts/affected.test.mjs: the paths on stdin that no crate reads
        print("\n".join(f for f in sys.stdin.read().split("\n") if IGNORE.match(f)))
        return 0
    base = args[0] if args else "origin/main"
    head = args[1] if len(args) > 1 else "HEAD"
    if base == "--files":
        files = args[1:]
    else:
        files = subprocess.run(["git", "diff", "--name-only", f"{base}...{head}"], check=True, capture_output=True,
                               text=True).stdout.split()
    meta = json.loads(subprocess.run(["cargo", "metadata", "--format-version", "1", "--no-deps"], check=True,
                                     capture_output=True, text=True).stdout)
    root = meta["workspace_root"]
    members = {p["id"]: p for p in meta["packages"] if p["id"] in set(meta["workspace_members"])}
    dirs = {os.path.relpath(os.path.dirname(p["manifest_path"]), root): p["name"] for p in members.values()}
    names = {p["name"] for p in members.values()}

    owners = set()
    for f in files:
        if IGNORE.match(f):
            continue
        if readers := [crates for path, crates in READERS.items() if f.startswith(path)]:
            owners.update(*readers)
            continue
        d = os.path.dirname(f)
        while d and d not in dirs:
            d = os.path.dirname(d)
        if not d:  # a file outside every crate: cannot tell what it affects
            print("--workspace")
            return 0
        owners.add(dirs[d])
    if not files:  # nothing to compare: test everything
        print("--workspace")
        return 0
    if not owners:  # only files no Rust crate reads (console, docs): nothing to test
        print("")
        return 0

    # Reverse dependencies inside the workspace, followed to a fixed point.
    users = {n: set() for n in names}
    for p in members.values():
        for dep in p["dependencies"]:
            if dep["name"] in names:
                users[dep["name"]].add(p["name"])
    todo, seen = list(owners), set(owners)
    while todo:
        crate = todo.pop()
        for u in users[crate].union(*(pair for pair in TOGETHER if crate in pair)):
            if u not in seen:
                seen.add(u)
                todo.append(u)
    if libs:
        has_lib = {p["name"] for p in members.values() if any("lib" in t["kind"] for t in p["targets"])}
        seen &= has_lib
    seen.discard("ls-e2e")  # needs the `just up` stack; `just test-rust` excludes it as well
    print(" ".join(f"-p {n}" for n in sorted(seen)))
    return 0

if __name__ == "__main__":
    sys.exit(main())
