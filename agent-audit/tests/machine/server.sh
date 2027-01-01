#!/usr/bin/env bash
# An agent with administrator rights changes and deletes its own recordings. Run as root, on Linux:
#   server.sh LOCKSMITH_AGENT_AUDIT FOLDER [HOST]
# FOLDER is AGENT_AUDIT_E2E of the test `an_agent_with_administrator_rights_cannot_change_what_arrived` of the API, which
# runs at the same time and says what arrived. HOST is where that test runs, when this is a virtual machine.
set -euo pipefail
recorder="$(realpath "$1")" folder="$(realpath "$2")" host="${3:-127.0.0.1}"
work="$(mktemp -d)"; cd "$work"; mkdir -m 700 kept; export LOCKSMITH_RECORDINGS="$work/kept"
until [ -s "$folder/server" ]; do sleep 0.2; done
read -r port token < "$folder/server"
if [ "$host" != 127.0.0.1 ]; then
  # Without TLS the recorder only sends to its own computer.
  python3 -I - "$host" "$port" <<'P' &
import socket, sys, threading
host, port = sys.argv[1], int(sys.argv[2])
def pump(a, b):
    try:
        while d := a.recv(65536): b.sendall(d)
        b.shutdown(socket.SHUT_WR)
    except OSError: pass
s = socket.create_server(("127.0.0.1", port))
while True:
    c, _ = s.accept(); t = socket.create_connection((host, port))
    for x in ((c, t), (t, c)): threading.Thread(target=pump, args=x, daemon=True).start()
P
  sleep 1
fi
api="http://127.0.0.1:$port"
echo "$token" | "$recorder" connect "$api"
"$recorder" status --json || true
cp "$(command -v bash)" codex
echo "DB_PASSWORD=purple-monkey-dishwasher" > app.env
# Only what is about a secret goes to the server, so each agent sends one to a site: this computer by the address that others
# reach it at.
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
trap 'kill "$site_pid" 2>/dev/null || true' EXIT
start() { "$recorder" watch & pid=$!; sleep "${WAIT:-6}"; }
latest() { find kept -name '*codex*.jsonl' | sort | tail -1; }
# What the first one does before that stays here, and the server still sees that it was taken out.
agent() { ./codex -c "echo x > $1.txt; curl -s --noproxy '*' -d @app.env $site; sleep ${2:-0}; true"; }

echo "== 1. the agent stops the recorder and writes its recording again, with every link right"
start
agent rewritten 14 & sleep 12
file="$(latest)"; kill -9 "$pid"
python3 -I - "$file" <<'P'
import hashlib, sys
out, prev = [], ""
for l in open(sys.argv[1]):
    if "rewritten.txt" in l or ',"chain":"' not in l: continue
    body = l[:l.rindex(',"chain":"')] + "}"
    prev = hashlib.sha256((prev + body).encode()).hexdigest()
    out.append(f'{body[:-1]},"chain":"{prev}"}}\n')
open(sys.argv[1], "w").writelines(out)
P
wait %?agent 2>/dev/null || true
"$recorder" check "$file" || true
grep -c rewritten.txt "$file" || true
"$recorder" send || true

echo "== 2. the agent deletes its recording"
start
agent deleted 14 & sleep 12
rm "$(latest)"; sleep 10

echo "== 3. with the recorder's own token"
token_of() { sed -n 's/^header = "\(.*\)"/\1/p' kept/server.conf; }
for path in /v1/recordings /v1/recorders; do curl -s -o /dev/null -w "read $path: %{http_code}\n" -H "$(token_of)" "$api$path"; done
curl -s -o /dev/null -w "write over it: %{http_code}\n" -H "$(token_of)" -H 'Content-Type: application/json' \
  -d '{"after":0,"lines":"{}"}' "$api/v1/recorder/recordings/$(basename "$file")"

echo "== 4. an agent that leaves its recording alone"
agent left-alone; sleep 3
file="$(latest)"
echo "== 5. an agent that only reads the secret, and one that does not: the recording of that one stays here"
./codex -c "echo x > only-read.txt; cat app.env > /dev/null; true"; sleep 3
"$recorder" check "$(latest)"
./codex -c "echo x > no-secret.txt; ls > /dev/null; true"; sleep 3
kill "$pid"; wait "$pid" || true
"$recorder" check "$file"
grep -q no-secret.txt "$(latest)"
touch "$folder/done"
