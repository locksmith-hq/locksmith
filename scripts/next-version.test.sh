#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
fail=0
t() { got=$(./next-version.sh "$1" "$2"); [ "$got" = "$3" ] || { echo "next $1 from $2: got $got, want $3"; fail=1; }; }
t beta 0.1.0-beta.3 0.1.0-beta.4
t beta 0.1.0 0.1.1-beta.1
t beta 0.1.0-rc.1 0.1.0-beta.1
t patch 0.1.0-beta.3 0.1.0
t patch 0.1.0 0.1.1
t minor 0.1.0-beta.3 0.2.0-beta.1
t minor 1.2.3 1.3.0
t major 0.4.0 1.0.0
t major 1.2.3 2.0.0
[ "$fail" = 0 ] && echo "next-version: ok"
exit "$fail"
