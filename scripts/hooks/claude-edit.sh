#!/usr/bin/env bash
# Claude Code PostToolUse hook (Edit, Write, MultiEdit): formats the file Claude just changed and lints it, so
# Claude sees lint errors at once instead of in CI. Exit 2 sends stderr back to Claude; formatting is applied silently.
set -uo pipefail
cd "${CLAUDE_PROJECT_DIR:-$(git rev-parse --show-toplevel)}" || exit 0
. scripts/hooks/lib.sh
file=$(node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{try{const i=JSON.parse(s).tool_input||{};process.stdout.write(i.file_path||"")}catch{}})')
[ -n "$file" ] && [ -f "$file" ] || exit 0
file=${file#"$PWD"/}
case "$file" in /*) exit 0 ;; esac # outside this repo

if [ -n "$(rs_files <<<"$file")" ]; then
  out=$(rustfmt "$file" 2>&1) || { echo "rustfmt failed on $file:" >&2; echo "$out" >&2; exit 2; }
elif [ -n "$(ts_files <<<"$file")" ]; then
  need_node || exit 2
  npx oxfmt -c .oxfmtrc.json "$file" >/dev/null 2>&1 || true
  out=$(npx oxlint -c .oxlintrc.json "$file" 2>&1) || { echo "oxlint found errors in $file:" >&2; echo "$out" >&2; exit 2; }
fi
exit 0
