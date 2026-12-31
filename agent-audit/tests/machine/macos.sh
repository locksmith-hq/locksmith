#!/usr/bin/env bash
# Records a pretend agent that does 35 different things on a Mac: tests/machine/macos.sh [target/release/locksmith-agent-audit]
# It asks for the administrator's password. The terminal needs Full Disk Access.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
recorder="${1:-$here/../../target/release/locksmith-agent-audit}"
recorder="$(cd "$(dirname "$recorder")" && pwd)/$(basename "$recorder")"
work="$(mktemp -d)"; kept="$(mktemp -d)"
trap 'rm -rf "$work"; sudo rm -rf "$kept"' EXIT
echo "API_KEY=purple-monkey-dishwasher" >"$work/act25.env"
sudo chown root "$kept"
cd "$work"
# A Mac of GitHub that just started may not find any site for a moment, and then there is no connection to record.
for _ in $(seq 30); do curl -sS -m 10 -o /dev/null https://example.com/ && break; sleep 2; done
"$recorder" run --to "$kept" -- python3 "$here/actions-macos.py"
sudo "$recorder" check --to "$kept"
sudo "$recorder" look --to "$kept" --project "$work"
# Only an administrator can list the folder, so the shell that fills in the names needs the rights too.
sudo sh -c 'cat "$1"/*.jsonl' sh "$kept" | python3 -I -c '
import sys, json
t = sys.stdin.read(); rows = [json.loads(l) for l in t.splitlines()]
# What files held is left out: the text of the pretend agent itself names every action.
acts = "\n".join(json.dumps(r) for r in rows if r["do"] != "content")
# These have no number in a name: an address, a changed size, a signal.
other = {18: "127.0.0.1:22018", 19: "[::1]:22019", 20: "127.0.0.1:22020", 21: "[::1]:22021", 27: "length", 30: "\"signal\""}
missing = [n for n in range(1, 36) if other.get(n, f"act{n:02}") not in acts]
names = {r.get("host") for r in rows}
print(f"{35 - len(missing)} of 35 actions seen, {len(rows)} rows, missing {missing}, names {sorted(filter(None, names))}")
bad = [w for w in ("purple-monkey", "not-a-real-token") if w in t]
print("secrets kept:", bad)
# curl sends that file over an encrypted connection (act35), and nothing else had a secret and reached a site.
may = [(r["host"], [h.split("/")[-1] for h in r["holds"]], [s["name"] for s in r.get("secrets", [])]) for r in rows if r["do"] == "may_send"]
print("may have been sent:", may)
right = may and all(m[1:] == (["act25.env"], ["API_KEY"]) for m in may)
sys.exit(bool(missing or bad or not right or "example.com" not in names))'
