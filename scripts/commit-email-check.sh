#!/usr/bin/env bash
# Commit email check: GitHub credits a commit to whichever account owns its email, so a stray address
# can make a stranger a contributor of this public repository. Every author, committer and
# Co-authored-by email in the range must either be on scripts/commit-email-allow.txt, or (in CI)
# be linked by GitHub to the account that opened the pull request, so outside contributors pass
# with their own address.
#
# Usage: scripts/commit-email-check.sh [rev-range]   (default origin/main..HEAD)
# Env:
#   ALLOW_FILE  allow-list path (default scripts/commit-email-allow.txt)
#   PR_AUTHOR   login that opened the PR (CI)
#   LINKED      file of "<sha> <author-login> <committer-login>" lines from GitHub's PR commits API (CI);
#               "-" when GitHub links the email to no account
# Run locally (no PR_AUTHOR), your own `git config user.email` is accepted too: CI checks the link.
set -euo pipefail
cd "$(dirname "$0")/.."
range="${1:-origin/main..HEAD}"
allow="${ALLOW_FILE:-scripts/commit-email-allow.txt}"
pr_author="${PR_AUTHOR:-}"
linked="${LINKED:-}"
[ -r "$allow" ] || { echo "commit-email-check: allow-list $allow not found" >&2; exit 2; }
pattern=$(grep -vE '^[[:space:]]*(#|$)' "$allow" | paste -sd'|' -)
[ -n "$pattern" ] || { echo "commit-email-check: allow-list $allow is empty" >&2; exit 2; }
commits=$(git rev-list "$range") || { echo "commit-email-check: bad range $range (fetch the base first)" >&2; exit 2; }
if [ -n "$pr_author" ] && { [ -z "$linked" ] || [ ! -r "$linked" ]; }; then
  echo "commit-email-check: PR_AUTHOR is set but LINKED is not a readable file" >&2; exit 2
fi
me=""
[ -n "$pr_author" ] || me=$(git config user.email || true)

# login GitHub links to the author (field 2) or committer (field 3) of a commit, or "-".
login_of() { [ -n "$linked" ] && awk -v s="$1" -v f="$2" '$1 == s { print $f; exit }' "$linked"; }
lower() { tr '[:upper:]' '[:lower:]' <<<"$1"; }

bad=0
n=0
for c in $commits; do
  n=$((n + 1))
  ok_emails=()
  rows=$(
    git log -1 --format='author%x09%ae%ncommitter%x09%ce' "$c"
    git log -1 --format='%(trailers:key=Co-authored-by,valueonly)' "$c" |
      sed -n 's/.*<\([^>]*\)>.*/co-author\t\1/p'
  )
  while IFS=$'\t' read -r role email; do
    [ -n "$email" ] || continue
    e=$(lower "$email")
    if grep -qixE "($pattern)" <<<"$e" || { [ -n "$me" ] && [ "$e" = "$(lower "$me")" ]; }; then
      ok_emails+=("$e"); continue
    fi
    field=""
    case "$role" in author) field=2 ;; committer) field=3 ;; esac
    if [ -n "$pr_author" ] && [ -n "$field" ]; then
      login=$(login_of "$c" "$field")
      if [ -n "$login" ] && [ "$login" != "-" ] && [ "$(lower "$login")" = "$(lower "$pr_author")" ]; then
        ok_emails+=("$e"); continue
      fi
    fi
    # A co-author trailer may repeat an address this commit already proved (author or committer).
    if [ "$role" = co-author ] && printf '%s\n' ${ok_emails[@]+"${ok_emails[@]}"} | grep -qxF "$e"; then continue; fi
    why="is not on the allow-list"
    if [ -n "$pr_author" ] && [ -n "$field" ]; then
      why="is not on the allow-list and GitHub links it to '${login:--}', not the PR author '$pr_author'"
    fi
    echo "commit-email-check: $(git log -1 --format=%h "$c") $role <$email> $why" >&2
    bad=1
  done <<<"$rows"
done

if [ "$bad" -ne 0 ]; then
  cat >&2 <<'MSG'
GitHub credits a commit to the account that owns its email, so each email must be one that belongs to you.
Fix: commit with an address that is verified on your GitHub account (Settings > Emails), ideally your
id-prefixed noreply address <id>+<login>@users.noreply.github.com, never <login>@users.noreply.github.com:
  git -c user.email=<your address> commit --amend --no-edit --reset-author
Crew and project bots that commit here are listed in scripts/commit-email-allow.txt.
MSG
  exit 1
fi
echo "commit-email-check: OK ($n commits)"
