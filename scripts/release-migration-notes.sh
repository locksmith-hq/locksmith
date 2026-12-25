#!/usr/bin/env bash
# Usage: release-migration-notes.sh NOTES_FILE FROM_REF TO_REF [REPO]
# Appends a "Database migrations" section to the release notes in NOTES_FILE when TO_REF adds migrations
# (services/control-plane/migrations) that FROM_REF, the previous release, did not have: each file, the pull request
# that added it, and that pull request's own "Database migrations" section (the template asks whether the migration
# is online or needs a maintenance window). Notes of a release with no new migration are left as they are.
# Needs the history of both refs (fetch-depth 0) and `gh api` (GH_TOKEN). Used by release.yml before it creates the
# GitHub release; a failed lookup names the pull request instead of stopping the release.
set -euo pipefail

NOTES="${1:?usage: release-migration-notes.sh NOTES_FILE FROM_REF TO_REF [REPO]}"
FROM="${2:?usage: release-migration-notes.sh NOTES_FILE FROM_REF TO_REF [REPO]}"
TO="${3:?usage: release-migration-notes.sh NOTES_FILE FROM_REF TO_REF [REPO]}"
REPO="${4:-${GITHUB_REPOSITORY:?set GITHUB_REPOSITORY or pass REPO}}"
DIR="${MIGRATIONS_DIR:-services/control-plane/migrations}"
DOCS="https://docs.withlocksmith.com/self-hosting"

added="$(git diff --name-only --diff-filter=A "$FROM" "$TO" -- "$DIR" | sort)"
[ -n "$added" ] || exit 0

# The "Database migrations" section of a pull request description, as release-upgrade-notes.sh reads "Upgrade notes".
section() {
  awk '
    !f && match($0, /^#+ +Database migrations *$/) {f=1; level=index($0, " ") - 1; next}
    f && /^[[:space:]]*(```|~~~)/ {fence = !fence}
    f && !fence && match($0, /^#+ /) && RLENGTH - 1 <= level {exit}
    f' | sed -e 's/<!--.*-->//g' -e '/<!--/,/-->/d' \
    | grep -viE '^[[:space:]]*(none|n/?a|nothing)\.?[[:space:]]*$' \
    | awk 'NF' || true
}

out="$(mktemp)"
trap 'rm -f "$out"' EXIT
{
  printf '\n### Database migrations\n\n'
  printf 'This release adds %s database migration(s). The server applies them when it starts, one server at a time.\n' "$(grep -c . <<<"$added")"
  printf '[Back up](%s/backup/) the database first. What each one needs:\n\n' "$DOCS"
  declare -A seen=()
  while read -r f; do
    # -m --first-parent: a file renumbered while its branch merged main is added by a merge, not by a plain commit.
    sha="$(git log -m --first-parent --diff-filter=A --format=%H -1 "$FROM..$TO" -- "$f")"
    n=""
    [ -z "$sha" ] || n="$(gh api "repos/$REPO/commits/$sha/pulls" --jq '.[0].number // empty' 2>/dev/null || true)"
    # A refused lookup prints GitHub's error as JSON, so only a number counts.
    if ! [[ "$n" =~ ^[0-9]+$ ]]; then
      printf -- '- `%s`\n' "$(basename "$f")"
      continue
    fi
    if [ -n "${seen[$n]:-}" ]; then
      printf -- '- `%s` ([#%s](https://github.com/%s/pull/%s), above)\n' "$(basename "$f")" "$n" "$REPO" "$n"
      continue
    fi
    seen[$n]=1
    body="$(gh api "repos/$REPO/pulls/$n" --jq '.body // ""' 2>/dev/null)" || body=""
    note="$(tr -d '\r' <<<"$body" | section | tr '\n' ' ' | sed 's/ *$//')"
    printf -- '- `%s` ([#%s](https://github.com/%s/pull/%s)): %s\n' "$(basename "$f")" "$n" "$REPO" "$n" \
      "${note:-runs at start-up; its pull request has no downtime note.}"
  done <<<"$added"
} >"$out"
cat "$out" >>"$NOTES"
