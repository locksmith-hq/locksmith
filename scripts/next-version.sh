#!/usr/bin/env bash
# Print the next release version from the newest v* tag:
#   scripts/next-version.sh <bump> [<last version> [<last stable version>]]
# The bump comes from the pull request titles (scripts/conventional.py bump), or is picked by hand:
#   fix | patch:   x.y.z -> x.y.(z+1)
#   feature | minor: x.y.z -> x.(y+1).0
#   breaking:      x.y.z -> (x+1).0.0 from 1.0 on; below 1.0 it bumps the minor (0.3.2 -> 0.4.0): the beta stays below 1.0
#   major:         x.y.z -> (x+1).0.0, also from 0.x: the one way to 1.0, picked by hand
#   beta:          0.1.0-beta.3 -> 0.1.0-beta.4; after a stable 0.1.0 -> 0.1.1-beta.1 (only when picked by hand)
# After a pre-release (0.1.0-beta.6) every other bump releases at least its version: 0.1.0-beta.6 + fix -> 0.1.0,
# + feature -> 0.1.0 (above the last stable version, so already a minor step), and higher only when the bump from the
# last stable version asks for more.
# Tags that never became a release (a failed run) still count, so a version is never reused.
set -euo pipefail
usage="usage: scripts/next-version.sh fix|feature|breaking|patch|minor|major|beta [<last version> [<last stable>]]"
bump=${1:?$usage}
if [ $# -ge 2 ]; then
  last=$2
  stable=${3:-}
  [ $# -ge 3 ] || [[ $last == *-* ]] || stable=$last
else
  last=$(git tag --list 'v[0-9]*' | sed 's/^v//' | sort -V | tail -1)
  stable=$(git tag --list 'v[0-9]*' | sed 's/^v//' | grep -v -- - | sort -V | tail -1 || true)
  # sort -V puts 0.1.0 before 0.1.0-beta.1; a stable version is newer than its betas.
  if [ -n "$stable" ] && [ "${last%%-*}" = "$stable" ]; then last=$stable; fi
fi
[ -n "$last" ] || last=0.0.0
[ -n "$stable" ] || stable=0.0.0

parse() {
  [[ $1 =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)(-(.+))?$ ]] || { echo "not a version: $1" >&2; exit 1; }
  M=${BASH_REMATCH[1]} m=${BASH_REMATCH[2]} p=${BASH_REMATCH[3]} pre=${BASH_REMATCH[5]}
}

# The version one bump makes from a stable version.
step() {
  parse "$2"
  case "$1" in
    fix | patch) echo "$M.$m.$((p + 1))" ;;
    feature | minor) echo "$M.$((m + 1)).0" ;;
    breaking) if [ "$M" = 0 ]; then echo "0.$((m + 1)).0"; else echo "$((M + 1)).0.0"; fi ;;
    major) echo "$((M + 1)).0.0" ;;
    *) echo "$usage" >&2; exit 1 ;;
  esac
}

parse "$last"
if [ "$bump" = beta ]; then
  if [[ $pre =~ ^beta\.([0-9]+)$ ]]; then echo "$M.$m.$p-beta.$((BASH_REMATCH[1] + 1))"
  elif [ -n "$pre" ]; then echo "$M.$m.$p-beta.1"
  else echo "$M.$m.$((p + 1))-beta.1"; fi
  exit 0
fi
if [ -z "$pre" ]; then step "$bump" "$last"; exit 0; fi
# A pre-release: its own version, or what the bump makes from the last stable version if that is higher.
base="$M.$m.$p"
want=$(step "$bump" "$stable")
printf '%s\n%s\n' "$base" "$want" | sort -V | tail -1
