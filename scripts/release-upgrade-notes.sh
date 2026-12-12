#!/usr/bin/env bash
# Usage: release-upgrade-notes.sh NOTES_FILE [REPO]
# When the release notes in NOTES_FILE have a "Breaking changes" heading, appends an "Upgrading" section: the backup
# and upgrade pages, then each breaking pull request's own "Upgrade notes" section from its description (the pull
# request template asks for one). A pull request without one is named with a pointer to it. Notes with no breaking
# change are left as they are. Reads pull requests with `gh api` (GH_TOKEN), from REPO or $GITHUB_REPOSITORY.
# Used by release.yml before it creates the GitHub release.
set -euo pipefail

NOTES="${1:?usage: release-upgrade-notes.sh NOTES_FILE [REPO]}"
REPO="${2:-${GITHUB_REPOSITORY:?set GITHUB_REPOSITORY or pass REPO}}"
DOCS="https://docs.withlocksmith.com/self-hosting"

# The lines under the "Breaking changes" heading (### in CHANGELOG.md, ## in GitHub's generated notes).
breaking="$(awk '
  /^#+ +Breaking changes *$/ {f=1; next}
  f && /^#+ / {exit}
  f' "$NOTES")"
grep -q '[^[:space:]]' <<<"$breaking" || exit 0

# The "Upgrade notes" section of a pull request description: from its heading to the next heading of the same or a
# higher level (a `#` line inside a code fence is not a heading), with HTML comments (the template's hints) dropped. Empty, "None" or "N/A" counts as no notes.
upgrade_notes() {
  awk '
    !f && match($0, /^#+ +Upgrade notes *$/) {f=1; level=index($0, " ") - 1; next}
    f && /^[[:space:]]*(```|~~~)/ {fence = !fence}
    f && !fence && match($0, /^#+ /) && RLENGTH - 1 <= level {exit}
    f' | sed -e 's/<!--.*-->//g' -e '/<!--/,/-->/d' \
    | grep -viE '^[[:space:]]*(none|n/?a|nothing)\.?[[:space:]]*$' \
    | awk '{line[NR]=$0} NF {if (!first) first=NR; last=NR} END {for (i=first; first && i<=last; i++) print line[i]}' \
    || true
}

# Written to a file first, so a failed lookup leaves the notes as they were.
out="$(mktemp)"
trap 'rm -f "$out"' EXIT
{
  printf '\n### Upgrading\n\n'
  printf 'This release has breaking changes. [Back up](%s/backup/) the database and the `data` volume, then follow\n' "$DOCS"
  printf '[Upgrade](%s/upgrade/) (on Kubernetes, [Kubernetes (Helm)](%s/kubernetes/#upgrade)). What each change needs:\n\n' "$DOCS" "$DOCS"
  # Each pull request once, in the order the notes list them.
  for n in $(grep -oE '/pull/[0-9]+' <<<"$breaking" | cut -d/ -f3 | awk '!seen[$0]++'); do
    # A failed lookup (rate limit, outage) must not stop the release: point at the pull request instead.
    if ! pr="$(gh api "repos/$REPO/pulls/$n")"; then
      printf '#### [#%s](https://github.com/%s/pull/%s)\n\nRead the pull request for its upgrade steps.\n\n' "$n" "$REPO" "$n"
      continue
    fi
    # The subject without its Conventional Commit type: "feat(audit)!: ledger codes" reads "ledger codes".
    title="$(jq -r .title <<<"$pr" | sed -E 's/^[a-z]+(\([^)]*\))?!?: *//')"
    notes="$(jq -r '.body // ""' <<<"$pr" | tr -d '\r' | upgrade_notes)"
    printf '#### %s ([#%s](https://github.com/%s/pull/%s))\n\n' "$title" "$n" "$REPO" "$n"
    if [ -n "$notes" ]; then
      printf '%s\n\n' "$notes"
    else
      printf 'No upgrade steps beyond the ones above. Read the pull request for what changed.\n\n'
    fi
  done
} >"$out"
cat "$out" >>"$NOTES"
