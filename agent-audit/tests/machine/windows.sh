#!/usr/bin/env bash
# Records a pretend agent that does 26 different things on Windows, as an administrator, in Git's bash with a MinGW gcc:
# tests/machine/windows.sh [target/release/locksmith-agent-audit.exe]
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
recorder="$(realpath "${1:-$here/../../target/release/locksmith-agent-audit.exe}")"
work="$(mktemp -d)"
gcc -O1 -w -o "$work/agentbin.exe" "$here/agent-windows.c" -lws2_32 -ldnsapi -ladvapi32
cd "$work"
echo KEY=1 >act25.env
"$recorder" run --to "$(cygpath -w "$work/kept")" -- ./agentbin.exe
"$recorder" check --to "$(cygpath -w "$work/kept")"
# Windows cuts a very long command, and the rest is only in the program while it runs. This one ends at once.
python -I "$here/score.py" kept/*.jsonl "end of a long argument"
