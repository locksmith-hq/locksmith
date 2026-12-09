#!/usr/bin/env bash
# Print the next release version from the newest v* tag:
#   scripts/next-version.sh beta|patch|minor|major [<last version>]
# beta:  0.1.0-beta.3 -> 0.1.0-beta.4; after a stable 0.1.0 -> 0.1.1-beta.1
# patch: 0.1.0-beta.3 -> 0.1.0 (finishes the beta); 0.1.0 -> 0.1.1
# minor: -> 0.2.0-beta.1 below 1.0 (betas until v1), 1.2.3 -> 1.3.0 from 1.0 on
# major: -> 1.0.0 from 0.x, 1.2.3 -> 2.0.0
# Tags that never became a release (a failed run) still count, so a version is never reused.
set -euo pipefail
bump=${1:?usage: scripts/next-version.sh beta|patch|minor|major [<last version>]}
last=${2:-}
if [ -z "$last" ]; then
  last=$(git tag --list 'v[0-9]*' | sed 's/^v//' | sort -V | tail -1)
  # sort -V puts 0.1.0 before 0.1.0-beta.1; a stable version is newer than its betas.
  stable=$(git tag --list 'v[0-9]*' | sed 's/^v//' | grep -v -- - | sort -V | tail -1 || true)
  if [ -n "$stable" ] && [ "${last%%-*}" = "$stable" ]; then last=$stable; fi
fi
[ -n "$last" ] || last=0.0.0
[[ $last =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)(-(.+))?$ ]] || { echo "not a version: $last" >&2; exit 1; }
M=${BASH_REMATCH[1]} m=${BASH_REMATCH[2]} p=${BASH_REMATCH[3]} pre=${BASH_REMATCH[5]}
case "$bump" in
  beta)
    if [[ $pre =~ ^beta\.([0-9]+)$ ]]; then echo "$M.$m.$p-beta.$((BASH_REMATCH[1] + 1))"
    elif [ -n "$pre" ]; then echo "$M.$m.$p-beta.1"
    else echo "$M.$m.$((p + 1))-beta.1"; fi ;;
  patch) if [ -n "$pre" ]; then echo "$M.$m.$p"; else echo "$M.$m.$((p + 1))"; fi ;;
  minor) if [ "$M" = 0 ]; then echo "0.$((m + 1)).0-beta.1"; else echo "$M.$((m + 1)).0"; fi ;;
  major) if [ "$M" = 0 ]; then echo "1.0.0"; else echo "$((M + 1)).0.0"; fi ;;
  *) echo "bump must be beta, patch, minor or major: $bump" >&2; exit 1 ;;
esac
