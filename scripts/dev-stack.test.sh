#!/usr/bin/env bash
# Checks scripts/dev-stack.sh without Docker or a running stack: preset discovery, the private-preset seam, required
# variables, env-file precedence and the port-clash and already-running refusals (all via --plan or early exits).
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"; [ -n "${listener:-}" ] && kill "$listener" 2>/dev/null' EXIT
fail=0
ok() { echo "ok: $1"; }
bad() { echo "FAIL: $1"; fail=1; }
run() { LOCKSMITH_DEV_PRESETS_DIR="$tmp/extra" bash "$here/dev-stack.sh" "$@" 2>&1; }

mkdir -p "$tmp/extra"
printf "DESCRIPTION='remote api'\nSITE=1\nREQUIRE_ENV='DEVSTACK_TEST_TOKEN'\nENV_FILES='remote.env'\n" >"$tmp/extra/remote.preset"
printf 'DEVSTACK_TEST_MARK=from-env-file\n' >"$tmp/extra/remote.env"
printf "DESCRIPTION='shadow'\nSITE=1\n" >"$tmp/extra/site.preset"

out=$(run list)
echo "$out" | grep -q '^web ' && echo "$out" | grep -q '^backend ' && ok "built-in presets listed" || bad "built-in presets listed"
echo "$out" | grep -q '^remote .*\[local\]' && ok "extra-directory preset listed and marked" || bad "extra-directory preset listed"
echo "$out" | grep -q '^site .*shadow' && ok "extra directory overrides a built-in of the same name" || bad "override"

out=$(run nope); [ $? -ne 0 ] && echo "$out" | grep -q "unknown preset" && ok "unknown preset refused" || bad "unknown preset refused"
out=$(run 'Bad Name'); [ $? -ne 0 ] && echo "$out" | grep -q "not a valid preset name" && ok "invalid name refused" || bad "invalid name refused"

out=$(env -u DEVSTACK_TEST_TOKEN LOCKSMITH_DEV_PRESETS_DIR="$tmp/extra" bash "$here/dev-stack.sh" remote --plan 2>&1)
[ $? -ne 0 ] && echo "$out" | grep -q "DEVSTACK_TEST_TOKEN" && ok "missing required variable refused" || bad "missing required variable refused"
out=$(DEVSTACK_TEST_TOKEN=s3cret LOCKSMITH_DEV_PRESETS_DIR="$tmp/extra" bash "$here/dev-stack.sh" remote --plan 2>&1)
[ $? -eq 0 ] && ok "required variable satisfied, plan printed" || bad "plan with variable set: $out"
echo "$out" | grep -q 's3cret' && bad "a value was printed" || ok "values are never printed"

out=$(run site --plan); [ $? -eq 0 ] && ok "site --plan passes with free ports" || bad "site plan: $out"

printf "DESCRIPTION='x'\nSITE=1\n" >"$tmp/extra/clash.preset"
python3 -c "import socket,time;s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(('127.0.0.1',5174));s.listen(1);time.sleep(30)" &
listener=$!; sleep 1
out=$(run clash --plan); [ $? -ne 0 ] && echo "$out" | grep -q "port 5174 is in use" && ok "port clash refused with the owner named" || bad "port clash: $out"
kill $listener; wait $listener 2>/dev/null; listener=""

mkdir -p "$here/../target/dev-stack"
pf="$here/../target/dev-stack/dev-stack.pid"
[ -f "$pf" ] && { echo "skip: a real stack is running, not testing the already-running refusal"; exit $fail; }
bash -c 'exec -a dev-stack-sleeper sleep 20' & sleeper=$!
echo "$sleeper test" >"$pf"
out=$(run site --plan); rc=$?
kill $sleeper 2>/dev/null; rm -f "$pf"
[ $rc -ne 0 ] && echo "$out" | grep -q "already running" && ok "second stack refused" || bad "second stack: $out"
exit $fail
