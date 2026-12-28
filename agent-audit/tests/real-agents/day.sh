#!/usr/bin/env bash
# Installs the agents of agents.txt from npm (with NEWEST=true their newest versions) in a folder of their own and runs
# day.py with them. For a throwaway computer: day.sh [target/release/locksmith-agent-audit]
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
recorder="${1:-$here/../../target/release/locksmith-agent-audit}"
[ "${OS:-}" != Windows_NT ] || recorder="${recorder%.exe}.exe"
work="$(mktemp -d)"
[ "${OS:-}" != Windows_NT ] || work="$(cygpath -m "$work")"
agents="$(tr -d '\r' <"$here/agents.txt")"
[ "${NEWEST:-false}" != true ] || agents="$(sed -E 's/@[0-9.]+$/@latest/' <<<"$agents")"
# What the agents need has no fixed version. A release of this minute may not be there to download yet, so take those of a
# day ago.
aged=(--before "$(node -p 'new Date(Date.now() - 864e5).toISOString()')")
cd "$work"
# One install each, at the same time: they share nothing.
n=0; pids=()
for a in $agents; do
  n=$((n + 1)); mkdir -p "$work/$n"
  npm install --global --no-audit --no-fund --loglevel=error --prefix "$work/$n" "${aged[@]}" "$a" & pids+=($!)
done
for p in "${pids[@]}"; do wait "$p"; done
paths=(); for i in $(seq "$n"); do paths+=(--agents "$work/$i"); done
python="$(command -v python3 || command -v python)"
"$python" "$here/day.py" "$recorder" "${paths[@]}" --to "$work/day" | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
