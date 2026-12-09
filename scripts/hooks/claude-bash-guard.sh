#!/usr/bin/env bash
# Claude Code PreToolUse hook (Bash): refuses `git commit --no-verify` / `-n` and `git push --no-verify`, so the git
# hooks cannot be skipped. Fix what the hook reports instead.
cmd=$(node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{try{process.stdout.write((JSON.parse(s).tool_input||{}).command||"")}catch{}})')
# Quoted text (commit messages) is dropped first so a message that mentions a flag is not refused.
bare=$(sed -E "s/\"([^\"\\\\]|\\\\.)*\"//g; s/'[^']*'//g" <<<"$cmd")
if grep -qE '(^|[;&|[:space:]])git([[:space:]]+-[^[:space:]]+)*[[:space:]]+commit\b[^;&|]*[[:space:]](--no-verify|-[a-zA-Z]*n[a-zA-Z]*)([[:space:]]|$)' <<<"$bare" ||
  grep -qE '(^|[;&|[:space:]])git([[:space:]]+-[^[:space:]]+)*[[:space:]]+push\b[^;&|]*[[:space:]]--no-verify' <<<"$bare"; then
  echo "Blocked: do not skip the git hooks (--no-verify). Run the failing check, fix what it reports, and commit again." >&2
  exit 2
fi
exit 0
