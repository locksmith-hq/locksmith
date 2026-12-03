#!/usr/bin/env bash
# Commit email allow-list: every author, committer and Co-authored-by email in a range of commits
# must match scripts/commit-email-allow.txt. GitHub credits a commit to whichever account owns its
# email, so a stray address can make a stranger a contributor of this public repository.
# Usage: scripts/commit-email-check.sh [rev-range]   (default origin/main..HEAD; ALLOW_FILE overrides the list)
set -euo pipefail
cd "$(dirname "$0")/.."
range="${1:-origin/main..HEAD}"
allow="${ALLOW_FILE:-scripts/commit-email-allow.txt}"
[ -r "$allow" ] || { echo "commit-email-check: allow-list $allow not found" >&2; exit 2; }
pattern=$(grep -vE '^[[:space:]]*(#|$)' "$allow" | paste -sd'|' -)
[ -n "$pattern" ] || { echo "commit-email-check: allow-list $allow is empty" >&2; exit 2; }
commits=$(git rev-list "$range") || { echo "commit-email-check: bad range $range (fetch the base first)" >&2; exit 2; }

bad=0
n=0
for c in $commits; do
  n=$((n + 1))
  while IFS=$'\t' read -r role email; do
    [ -n "$email" ] || continue
    if ! grep -qixE "($pattern)" <<<"$email"; then
      echo "commit-email-check: $(git log -1 --format=%h "$c") $role <$email> is not on the allow-list" >&2
      bad=1
    fi
  done < <(
    git log -1 --format='author%x09%ae%ncommitter%x09%ce' "$c"
    git log -1 --format='%(trailers:key=Co-authored-by,valueonly)' "$c" |
      sed -n 's/.*<\([^>]*\)>.*/co-author\t\1/p'
  )
done

if [ "$bad" -ne 0 ]; then
  cat >&2 <<'MSG'
Fix: amend the commit with an allowed identity, e.g.
  git -c user.email=<allowed address> commit --amend --no-edit --reset-author
or, if the address is right and new, add it to scripts/commit-email-allow.txt in this PR.
Use an id-prefixed noreply address (<id>+<login>@users.noreply.github.com), never <login>@users.noreply.github.com.
MSG
  exit 1
fi
echo "commit-email-check: OK ($n commits)"
