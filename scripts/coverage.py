#!/usr/bin/env python3
"""The Rust coverage gate: every crate keeps at least the share of its lines run by tests that scripts/coverage.toml
asks for (85%). Reads the lcov files of one or more test runs, adds them up, and prints one row per crate.

Only product code counts. Inline `#[cfg(test)]` code and test files are left out, because a test always covers itself
and would push the number up without testing anything. Files listed in scripts/coverage.toml are left out too, each
with its reason.

Usage: scripts/coverage.py LCOV...                       every crate
       scripts/coverage.py --affected BASE LCOV...       only the crates a pull request tests (affected-crates.py): the
                                                         others ran a part of their tests, so their number means nothing
       scripts/coverage.py --missing CRATE LCOV...       the lines of a crate that no test runs, worst file first
"""
import argparse, json, os, re, subprocess, sys, tomllib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CFG_TEST = re.compile(r"^\s*#\[cfg\((test|all\(test\b.*|any\(test\b.*)\)\]\s*$")
ATTR = re.compile(r"^\s*(#\[|//)")
PATH = re.compile(r'^\s*#\[path\s*=\s*"([^"]+)"\]')
MOD_FILE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+(\w+)\s*;")


def test_code(path: str, text: str) -> tuple[set[int], set[str]]:
    """The line numbers of `#[cfg(test)]` items in a file, and the files of the test modules it declares. Relies on
    rustfmt (CI checks it): an item that opens a block closes it at its own indentation."""
    lines, skip, files = text.split("\n"), set(), set()
    i = 0
    while i < len(lines):
        if not CFG_TEST.match(lines[i]):
            i += 1
            continue
        start, named = i, None
        while i + 1 < len(lines) and ATTR.match(lines[i]):
            named = m[1] if (m := PATH.match(lines[i])) else named
            i += 1
        if m := MOD_FILE.match(lines[i]):
            folder = os.path.dirname(path)
            stem = os.path.basename(path)[: -len(".rs")]
            nested = folder if stem in ("lib", "main", "mod") else os.path.join(folder, stem)
            at = os.path.join(folder, named) if named else os.path.join(nested, m[1] + ".rs")
            files |= {os.path.normpath(at), os.path.normpath(at)[: -len(".rs")] + "/"}
            files.add(os.path.normpath(os.path.join(nested, m[1])) + "/")
        indent = lines[i][: len(lines[i]) - len(lines[i].lstrip())]
        end = i
        while end < len(lines) and not lines[end].rstrip().endswith((";", "{", "}", ",")):
            end += 1
        if end < len(lines) and lines[end].rstrip().endswith("{"):
            end += 1
            while end < len(lines) and not re.match(re.escape(indent) + r"[}\])]", lines[end]):
                end += 1
        skip |= set(range(start + 1, end + 2))
        i = end + 1
    return skip, files


def read_lcov(paths: list[str], root: str) -> dict[str, dict[int, int]]:
    hits: dict[str, dict[int, int]] = {}
    for p in paths:
        current: dict[int, int] = {}
        for line in open(p, encoding="utf-8"):
            if line.startswith("SF:"):
                source = line[3:].strip()
                # A file downloaded from CI names its sources in the runner's checkout.
                if not source.startswith(root + "/"):
                    source = re.sub(r"^/home/runner/work/([^/]+)/\1/", root + "/", source)
                current = hits.setdefault(os.path.relpath(source, root), {})
            elif line.startswith("DA:"):
                n, count = line[3:].split(",")[:2]
                current[int(n)] = current.get(int(n), 0) + int(count)
    return hits


def product_lines(hits: dict[str, dict[int, int]], root: str, excluded: dict[str, str]) -> dict[str, dict[int, int]]:
    out, test_files = {}, set()
    for path, lines in hits.items():
        if path.startswith("..") or not os.path.exists(os.path.join(root, path)):
            continue
        skip, files = test_code(path, open(os.path.join(root, path), encoding="utf-8").read())
        test_files |= files
        out[path] = {n: c for n, c in lines.items() if n not in skip}
    in_test = lambda p: "/src/" not in f"/{p}" or p in test_files or any(p.startswith(f) for f in test_files if f[-1] == "/")
    return {p: l for p, l in out.items() if not in_test(p) and p not in excluded}


def ranges(lines: list[int]) -> str:
    parts: list[list[int]] = []
    for n in sorted(lines):
        if parts and n <= parts[-1][1] + 2:
            parts[-1][1] = n
        else:
            parts.append([n, n])
    return " ".join(f"{a}" if a == b else f"{a}-{b}" for a, b in parts)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--affected", metavar="BASE")
    ap.add_argument("--missing", metavar="CRATE")
    ap.add_argument("--root", default=ROOT, help="the cargo workspace the lcov files are about")
    ap.add_argument("--config", help="default: scripts/coverage.toml of this repository")
    ap.add_argument("lcov", nargs="*")
    args = ap.parse_args()
    root = os.path.abspath(args.root)
    config = tomllib.load(open(args.config or os.path.join(ROOT, "scripts/coverage.toml"), "rb"))
    excluded, minimum = config.get("exclude", {}), config["minimum"]
    if gone := [p for p in excluded if not os.path.exists(os.path.join(root, p))]:
        print(f"coverage: excluded files that are gone, remove them: {' '.join(gone)}", file=sys.stderr)
        return 1

    meta = json.loads(subprocess.run(["cargo", "metadata", "--format-version", "1", "--no-deps"], cwd=root, check=True,
                                     capture_output=True, text=True).stdout)
    crates = {os.path.relpath(os.path.dirname(p["manifest_path"]), root): p["name"] for p in meta["packages"]}
    wanted = set(crates.values()) - set(config.get("exclude_crates", {}))
    if args.affected:
        pkgs = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "scripts/affected-crates.py"), args.affected],
                              cwd=root, check=True, capture_output=True, text=True).stdout.split()
        if pkgs != ["--workspace"]:
            wanted &= set(pkgs)

    files: dict[str, dict[str, dict[int, int]]] = {}
    for path, lines in product_lines(read_lcov(args.lcov, root), root, excluded).items():
        # A crate at the root of its workspace (".") owns what no other crate does.
        owner = next((c for d, c in crates.items() if path.startswith(d + "/")), crates.get("."))
        if owner in wanted and lines:
            files.setdefault(owner, {})[path] = lines

    if args.missing:
        rows = [(sum(1 for c in l.values() if not c), len(l), p, l) for p, l in files.get(args.missing, {}).items()]
        for miss, total, path, lines in sorted(rows, reverse=True):
            if miss:
                print(f"{path} {100 * (total - miss) / total:.0f}% {miss} missing: {ranges([n for n in lines if not lines[n]])}")
        if whole := sum(r[1] for r in rows):
            run = whole - sum(r[0] for r in rows)
            print(f"{args.missing}: {run} of {whole} lines run by tests, {100 * run / whole:.1f}% (at least {minimum}%)")
        return 0

    table, short = [], []
    for crate, own in files.items():
        total = sum(len(l) for l in own.values())
        run = sum(1 for l in own.values() for c in l.values() if c)
        table.append((100 * run / total, run, total, crate))
        if 100 * run < minimum * total:
            short.append((crate, 100 * run / total))
    # A crate that should have a number and has none would otherwise pass unseen.
    absent = sorted(wanted - set(files))
    print(f"{'crate':<24}{'lines':>8}{'run':>8}{'share':>8}")
    for share, run, total, crate in sorted(table):
        print(f"{crate:<24}{total:>8}{run:>8}{share:>7.1f}%")
    run, total = sum(t[1] for t in table), sum(t[2] for t in table)
    if total:
        print(f"{'all':<24}{total:>8}{run:>8}{100 * run / total:>7.1f}%")
    for crate in absent:
        print(f"::error title=no coverage for {crate}::no test run reported its lines")
    for crate, share in sorted(short):
        print(f"::error title=coverage of {crate}::{share:.1f}% of its lines are run by tests, {minimum}% is the minimum."
              f" See what is missing: just coverage {crate}")
    return 1 if short or absent else 0


if __name__ == "__main__":
    sys.exit(main())
