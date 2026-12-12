#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
fail=0
# t <bump> <last> <want> [<last stable>]
t() {
  got=$(./next-version.sh "$1" "$2" ${4:+"$4"})
  [ "$got" = "$3" ] || { echo "next $1 from $2${4:+ (stable $4)}: got $got, want $3"; fail=1; }
}
# Picked by hand.
t beta 0.1.0-beta.3 0.1.0-beta.4
t beta 0.1.0 0.1.1-beta.1
t beta 0.1.0-rc.1 0.1.0-beta.1
t patch 0.1.0-beta.3 0.1.0
t patch 0.1.0 0.1.1
t minor 0.1.0-beta.3 0.1.0
t minor 0.1.0 0.2.0
t minor 1.2.3 1.3.0
t major 0.4.0 1.0.0
t major 1.2.3 2.0.0
# From the pull request titles: below 1.0 a breaking change bumps the minor.
t fix 0.1.0-beta.7 0.1.0
t feature 0.1.0-beta.7 0.1.0
t breaking 0.1.0-beta.7 0.1.0
t fix 0.1.0 0.1.1
t feature 0.1.3 0.2.0
t breaking 0.1.3 0.2.0
t breaking 0.9.0 0.10.0
t breaking 1.4.2 2.0.0
t feature 1.4.2 1.5.0
# A pre-release after a stable one: the bump from the stable version wins when it is higher.
t feature 0.2.1-beta.1 0.3.0 0.2.0
t fix 0.2.1-beta.1 0.2.1 0.2.0
t breaking 1.0.1-beta.2 2.0.0 1.0.0
[ "$fail" = 0 ] && echo "next-version: ok"
exit "$fail"
