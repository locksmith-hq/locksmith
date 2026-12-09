#!/usr/bin/env bash
# Claude Code Stop hook: before Claude ends a turn with uncommitted code changes, typecheck the npm workspaces they
# touch (and their dependents) and `cargo check` the crates they touch. Exit 2 keeps Claude working with the errors.
# Runs once per stop: when Claude is already continuing because of this hook, it lets the turn end.
set -uo pipefail
cd "${CLAUDE_PROJECT_DIR:-$(git rev-parse --show-toplevel)}" || exit 0
. scripts/hooks/lib.sh
active=$(node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{try{process.stdout.write(String(JSON.parse(s).stop_hook_active===true))}catch{process.stdout.write("false")}})')
[ "$active" = true ] && exit 0
changed=$( { git diff --name-only HEAD; git ls-files --others --exclude-standard; } 2>/dev/null | sort -u | while read -r f; do [ -f "$f" ] && echo "$f"; done)
[ -n "$changed" ] || exit 0
fail=0
ts=$(ts_files <<<"$changed")
if [ -n "$ts" ]; then
  need_node || exit 2
  # shellcheck disable=SC2086
  filters=$(turbo_filters $ts)
  if [ -n "$filters" ]; then
    # shellcheck disable=SC2086
    out=$(npx turbo run typecheck $filters --output-logs=errors-only 2>&1) || { echo "$out" | tail -60 >&2; fail=1; }
  fi
fi
rs=$(rs_files <<<"$changed")
if [ -n "$rs" ]; then
  # shellcheck disable=SC2086
  while read -r arg; do
    out=$(cargo check $arg --all-targets --message-format short 2>&1) || { echo "$out" | grep -E '^(error|warning: unused)|^[^ ].*: error' | head -40 >&2; fail=1; }
  done < <(rust_packages $rs)
fi
[ "$fail" -eq 0 ] || { echo "Uncommitted changes do not typecheck or compile; fix the errors above before finishing." >&2; exit 2; }
exit 0
