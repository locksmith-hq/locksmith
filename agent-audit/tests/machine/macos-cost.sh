#!/usr/bin/env bash
# How much each kind of event of `eslogger` costs while packages are installed, and how much of it says something: what is
# kept for `EVENTS` of agent-audit-core/src/macos.rs is decided with these numbers.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"; trap 'sudo pkill -x eslogger || true; sudo rm -rf "$work"' EXIT
all="$(sudo eslogger --list-events)"
events="$(sed -n '/pub const EVENTS/,/^];/s/^ *"\(.*\)",$/\1/p' "$here/../../crates/agent-audit-core/src/macos.rs" | grep -Fx "$all")"
# `eslogger` leaves out its own process group, and the install must not be in it: `set -m` gives it one of its own.
set -m
# The files are ours, not the administrator's.
# shellcheck disable=SC2086,SC2024
sudo eslogger $events >"$work/events" 2>"$work/said" &
set +m
sleep 5
mkdir "$work/app"; cd "$work/app"
npm init -y >/dev/null
began=$SECONDS
npm install --no-audit --no-fund --cache "$work/cache" vite typescript eslint webpack jest >"$work/npm" 2>&1 || { tail -n 5 "$work/npm"; exit 1; }
echo "installed $(find node_modules -type f | wc -l | tr -d ' ') files in $((SECONDS - began)) s"
sleep 20
running="$(pgrep -x eslogger | head -1)" || true
[ -n "$running" ] || { cat "$work/said"; echo "eslogger is not running"; exit 1; }
ps -o rss=,%cpu=,comm= -p "$running"
sudo pkill -x eslogger || true
wait || true
python3 -I - "$work/events" <<'PY'
import collections, json, sys
n, size, said = collections.Counter(), collections.Counter(), collections.Counter()
first, last, seen, ours = None, None, 0, 0
for l in open(sys.argv[1], errors="replace"):
    try: m = json.loads(l)
    except ValueError: continue
    seen += 1
    ours += "node_modules" in l
    g = m.get("global_seq_num")
    if g is not None:
        first = g if first is None else first
        last = g
    (kind, e), = m["event"].items()
    n[kind] += 1; size[kind] += len(l)
    f = e.get("target" if kind == "close" else "file") or {}
    mode = (f.get("stat") or {}).get("st_mode", 0) & 0o170000
    # As `acts()` of macos.rs: a folder that is only opened, a terminal and `/dev/null` say nothing.
    plain = mode != 0o020000 or f.get("path", "").startswith("/dev/rdisk")
    said[kind] += bool({
        "open": plain and mode != 0o040000,
        "close": plain and e.get("modified"),
        "mmap": e.get("protection", 0) & 2 and e.get("flags", 0) & 1,
    }.get(kind, True))
all = sum(size.values()) or 1
lost = last - first + 1 - seen if first is not None else "?"
print(f"{seen} events, {all >> 20} MB, {lost} lost, {ours} of the install")
for k, b in size.most_common(8):
    print(f"{k}: {n[k]} events, {100 * b / all:.0f}% of the bytes, {b // n[k]} bytes each, {said[k]} say something")
if not ours: sys.exit("the install is not in what was recorded")
PY
# Whether a newer macOS can be asked for less.
sudo eslogger --help 2>&1 | tr -s ' \n' ' ' | cut -c1-590 || true
