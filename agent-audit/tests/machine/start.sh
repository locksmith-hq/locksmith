#!/usr/bin/env bash
# A machine that nobody sets up by hand joins with a key and records, without a service manager. As root on a Linux
# machine, virtual machine or cloud agent's sandbox:
#   start.sh LOCKSMITH_AGENT_AUDIT FOLDER
# FOLDER is AGENT_AUDIT_E2E of the test `machines_that_join_by_themselves_send_what_their_agents_do` of the API, which
# runs at the same time and says what arrived. It sets up the hooks of this machine's agents and takes them out again.
set -euo pipefail
recorder="$(realpath "$1")" folder="$(realpath "$2")"
installed=/usr/local/sbin/locksmith-agent-audit
[ "$(id -u)" = 0 ] || { echo "run this as root" >&2; exit 2; }
[ ! -d /run/systemd/system ] || { echo "this is for a machine without systemd" >&2; exit 2; }
[ ! -e "$installed" ] || { echo "Agent Audit is installed here already" >&2; exit 2; }
work="$(mktemp -d)"; cd "$work"; mkdir -m 700 kept; export LOCKSMITH_RECORDINGS="$work/kept"
trap 'kill "${site_pid:-}" 2>/dev/null; "$recorder" uninstall --disconnect >/dev/null 2>&1 || true; echo > "$folder/done"' EXIT
until [ -s "$folder/server" ]; do sleep 0.2; done
read -r port key < "$folder/server"
api="http://127.0.0.1:$port" bad=0
good() { if eval "$2"; then echo "good  $1"; else echo "BAD   $1"; bad=1; fi; }
running() { pgrep -f "^$installed $1" >/dev/null; }
cp "$(command -v bash)" codex
echo "DB_PASSWORD=purple-monkey-dishwasher" > app.env
# Only a recording in which a secret left goes to the server, so each agent sends one to a site: this computer by the address
# that others reach it at.
site="$(hostname -I | cut -d' ' -f1)"
python3 -I - "$site" > site.port <<'P' &
import http.server, sys
class Site(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"])); self.send_response(200); self.end_headers()
    def log_message(self, *_): pass
s = http.server.ThreadingHTTPServer((sys.argv[1], 0), Site)
print(s.server_port, flush=True); s.serve_forever()
P
site_pid=$!
until [ -s site.port ]; do sleep 0.1; done
site="http://$site:$(cat site.port)/"
# The server gets what is near the secret, so its file says which agent it was.
agent() { cp app.env "$1.env"; ./codex -c "curl -s --noproxy '*' -d @$1.env $site; echo x > $1.txt; sleep ${2:-1}; true"; }

LOCKSMITH_AGENT_AUDIT_KEY="${key}x" "$recorder" start "$api" >out 2>&1 && code=0 || code=$?
good "a wrong key is an error" '[ $code != 0 ] && grep -q "does not take this enrollment key" out'
good "and nothing runs" '! running keep'
"$recorder" required claude-code >out 2>err && code=0 || code=$?
good "an agent that has to be recorded is refused its tools" '[ $code = 2 ] && grep -q "the recorder does not run" err'

export LOCKSMITH_AGENT_AUDIT_KEY="$key"
began=$(date +%s%N)
"$recorder" start "$api"
echo "started in $(( ($(date +%s%N) - began) / 1000000 )) ms"
unset LOCKSMITH_AGENT_AUDIT_KEY
good "it records when the command is over" 'running watch'
good "status says so" '"$installed" status | grep -q "^On"'
good "an agent that has to be recorded may work, and hears nothing" '"$installed" required claude-code >out 2>&1 && [ ! -s out ]'
good "the key is not in the environment of what runs" '! tr "\0" "\n" < /proc/$(pgrep -f "^$installed keep")/environ | grep -q lsenr_'
agent first
"$recorder" start "$api" >out
good "again changes nothing" 'grep -q "recorded already" out && [ "$(pgrep -cf "^$installed keep")" = 1 ]'
pkill -9 -f "^$installed watch"; sleep 1
# The kernel takes a moment to let go of what the killed one watched.
for _ in $(seq 50); do ! running watch || break; sleep 0.2; done; sleep 2
good "a recorder that is killed comes back" 'running watch'
agent second

# What was recorded is on the server before the machine is gone. A busy one takes longer.
sleep 1; file="$(grep -l second.txt kept/*.jsonl | head -1)"
line="$(grep -n second.txt "$file" | tail -1 | cut -d: -f1)"
sent() {
  curl -fsS --noproxy '*' -K kept/server.conf "$api/v1/recorder/recordings?from=2" |
    python3 -c 'import json, sys; print(max([r["lines"] for r in json.load(sys.stdin) if r["name"] == sys.argv[1]], default=0))' "$(basename "$file")"
}
for _ in $(seq 60); do [ "$(sent)" -lt "$line" ] || break; sleep 0.5; done
good "it was sent" '[ "$(sent)" -ge "$line" ]'

# The kernel takes seconds to let go of what a killed recorder watched, and until then its file is locked.
killed() {
  pkill -9 -f "^$installed keep" || true; pkill -9 -f "^$installed watch" || true; sleep 0.3
  flock -w 60 kept/watch.lock true
}
# A copy of the machine's files, where nothing runs: the first prompt starts it, as another machine.
killed
good "nothing runs in the copy" '! running keep && ! running watch'
sed -i 's/"machine":"[^"]*"/"machine":"another"/' kept/start.json
called=(); for _ in 1 2 3; do echo '{"session_id":"s","prompt":"go"}' | "$installed" hook claude-code UserPromptSubmit >>hook.out & called+=($!); done
wait "${called[@]}"
good "the first hook starts it, once" 'running watch && [ "$(pgrep -cf "^$installed keep")" = 1 ]'
good "and the agent is told nothing" '[ ! -s hook.out ]'
killed
good "so does the question of an agent that has to be recorded" '"$installed" required claude-code && running watch'
agent third 3
sleep 4
"$installed" uninstall --disconnect
good "uninstalled: nothing runs, nothing is left" '! running keep && ! running watch && [ ! -e "$installed" ] && [ ! -e kept/enrol.conf ]'
good "and no hook" '[ ! -e /etc/claude-code/managed-settings.d/50-locksmith-agent-audit.json ]'
exit $bad
