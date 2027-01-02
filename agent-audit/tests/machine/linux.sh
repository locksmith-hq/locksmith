#!/usr/bin/env bash
# Records a pretend agent that does 33 different things, as root on a Linux machine or virtual machine (a container
# refuses the recorder): tests/machine/linux.sh [target/release/locksmith-agent-audit]
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
recorder="$(realpath "${1:-$here/../../target/release/locksmith-agent-audit}")"
[ "$(id -u)" = 0 ] || { echo "run this as root" >&2; exit 2; }
# Two of the actions go through io_uring, which some systems turn off.
sysctl -qw kernel.io_uring_disabled=0 2>/dev/null || true
work="$(mktemp -d)"; kept="$(mktemp -d)"; other=
trap '[ -z "$other" ] || kill "$other"; rm -rf "$work" "$kept"' EXIT
if [ -n "${AGENT:-}" ]; then cp "$AGENT" "$work/agentbin"; else cc -O1 -w -pthread -o "$work/agentbin" "$here/agent.c"; fi
echo KEY=1 >"$work/act26.env"
chmod 777 "$work"
cd "$work"
# The service the agent talks to.
python3 -c '
import os, socket, time
s = socket.socket(socket.AF_UNIX); s.bind("act30.sock"); os.chmod("act30.sock", 0o777); s.listen(5)
l = socket.socket(); l.setsockopt(1, 2, 1); l.bind(("127.0.0.1", 21032)); l.listen(5)
time.sleep(60)' &
other=$!
until [ -S act30.sock ]; do sleep 0.1; done
"$recorder" run --to "$kept" -- \
  setpriv --reuid 65534 --regid 65534 --clear-groups env HOME="$work" ./agentbin
"$recorder" check --to "$kept"
limits=()
[ "${LOCKSMITH_AGENT_AUDIT_BY:-}" != reports ] ||
  limits=("permissions" "truncate by path" "TCP over IPv6" "unix socket" "listen")
python3 -I "$here/score.py" "$kept"/*.jsonl "${limits[@]}"
