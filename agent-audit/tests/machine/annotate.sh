#!/usr/bin/env bash
# Runs a test in GitHub Actions and puts the end of what it said in an annotation, which can be read without the job's log.
set -uo pipefail
said="$(mktemp)"; trap 'rm -f "$said"' EXIT
"$@" 2>&1 | tee "$said"
code="${PIPESTATUS[0]}"
kind=notice; lines=6
if [ "$code" != 0 ]; then kind=error; lines=25; fi
text="$(tail -n "$lines" "$said" | cut -c1-600)"
text="${text//'%'/%25}"; text="${text//$'\r'/}"; text="${text//$'\n'/%0A}"
echo "::$kind title=$(basename "$1") on macOS $(sw_vers -productVersion) $(uname -m)::$text"
exit "$code"
