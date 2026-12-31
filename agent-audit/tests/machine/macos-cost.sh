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
n, size, said, by = (collections.Counter() for _ in range(4))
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
    program = ((m["process"].get("executable") or {}).get("path") or "?").split("/")
    by["/".join(program[:3])] += len(l)
    f = e.get("target" if kind == "close" else "file") or {}
    mode = (f.get("stat") or {}).get("st_mode", 0) & 0o170000
    # As `acts()` of macos.rs: a folder that is only opened, a terminal and `/dev/null` say nothing.
    plain = mode != 0o020000 or f.get("path", "").startswith("/dev/rdisk")
    said[kind] += bool({
        "open": plain and mode != 0o040000,
        "close": plain and e.get("modified"),
    }.get(kind, True))
all = sum(size.values()) or 1
lost = last - first + 1 - seen if first is not None else "?"
print(f"{seen} events, {all >> 20} MB, {lost} lost, {ours} of the install")
print("; ".join(f"{k} {n[k]}, {100 * b / all:.0f}% of the bytes, {said[k]} say something" for k, b in size.most_common(9)))
print("by programs in: " + "; ".join(f"{k} {100 * b / all:.0f}%" for k, b in by.most_common(12)))
if not ours: sys.exit("the install is not in what was recorded")
PY
# A newer macOS can be asked for less: what its manual says of that, and what comes then.
man eslogger 2>/dev/null | col -b | grep -A 14 -e '--select' | tr -s ' \n' ' ' | fold -w 590 | head -n 3 || true; echo
if sudo eslogger --help 2>&1 | grep -q -e --select; then
  set -m
  # shellcheck disable=SC2024
  sudo eslogger --select /bin/ exec fork open >"$work/some" 2>&1 &
  set +m
  sleep 3; /bin/sh -c '/bin/ls / >/dev/null; /usr/bin/true; /usr/bin/head -c 1 /etc/hosts >/dev/null'; sleep 3
  sudo pkill -x eslogger || true
  wait || true
  echo "with --select /bin/: $(grep -o '"event":{"[a-z]*"\|"process":{.*"executable":{[^}]*"path":"[^"]*"' "$work/some" | grep -o '"path":"[^"]*"$' | sort | uniq -c | sort -rn | head -n 8 | tr -s ' \n' ' ') $(head -c 200 "$work/some" | grep -v '^{' || true)"
fi
