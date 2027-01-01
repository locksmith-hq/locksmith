#!/usr/bin/env bash
# The user chose that nothing is recorded after Quit: the recorder ends when the app is quit, the system starts it when the
# app opens, and no agent ends it. The app is a pretend one that asks what the real one asks.
# For a throwaway Mac, or as root on a throwaway Linux machine with systemd:
#   tests/machine/after-quit.sh [target/release/locksmith-agent-audit]
# On a Mac it runs after macos-service.sh in GitHub Actions, and gives the recorder Full Disk Access as that does.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
recorder="${1:-$here/../../target/release/locksmith-agent-audit}"
recorder="$(cd "$(dirname "$recorder")" && pwd -P)/$(basename "$recorder")"
work="$(mktemp -d)"; work="$(cd "$work" && pwd -P)"; cd "$work"
# The agent runs as another account than the recorder.
chmod 755 "$work"
if [ "$(uname)" = Darwin ]; then
  mac=yes
  socket=/var/run/locksmith-agent-audit.sock
  kept="/Library/Application Support/Locksmith/recordings"
  installed=/Library/PrivilegedHelperTools/Locksmith.app/Contents/MacOS/locksmith-agent-audit
  mkdir -p Locksmith.app/Contents/{MacOS,Helpers/Locksmith.app/Contents/MacOS}
  cp "$recorder" Locksmith.app/Contents/Helpers/Locksmith.app/Contents/MacOS/
  recorder="$work/Locksmith.app/Contents/Helpers/Locksmith.app/Contents/MacOS/locksmith-agent-audit"
  app="$work/Locksmith.app/Contents/MacOS/locksmith-desktop"
else
  mac=
  socket=/run/locksmith-agent-audit/recordings.sock
  kept=/var/lib/locksmith/recordings
  app=/usr/bin/locksmith-desktop
  [ ! -e "$app" ] || { echo "the real app is on this computer" >&2; exit 2; }
fi
cp "$recorder" "$work/kept-recorder"
leave() {
  sudo "$work/kept-recorder" uninstall >/dev/null 2>&1 || true
  [ -n "$mac" ] || sudo rm -f "$app"
  sudo rm -rf "$work"
}
trap leave EXIT

json() { python3 -I -c "import json,sys; print(json.load(sys.stdin)$1)"; }
state() { "$recorder" status --json | json '["state"]'; }
until_is() { for _ in $(seq "${2:-30}"); do [ "$(state)" = "$1" ] && return; sleep 1; done; echo "it is $(state), not $1"; return 1; }
runs() { pgrep -f "locksmith-agent-audit watch" >/dev/null; }
ended() { for _ in $(seq 30); do runs || return 0; sleep 1; done; return 1; }
service() {
  if [ -n "$mac" ]; then
    sudo launchctl print system/com.withlocksmith.agent-audit | grep -E "state|runs|reason|exit|path|event" | head -n 20
    sudo tail -n 15 /Library/Logs/locksmith-agent-audit.log
  else systemctl status --no-pager locksmith-agent-audit.service locksmith-agent-audit.socket; journalctl --no-pager -n 30 -u locksmith-agent-audit; fi
}
fail() { echo "FAILED: $*"; service || true; exit 1; }
ask() { python3 -I - "$socket" "$1" <<'P'
import socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(20); s.connect(sys.argv[1]); s.sendall(sys.argv[2].encode() + b"\n")
out = b""
while d := s.recv(65536): out += d
print(out.decode(), end="")
P
}

# The app: opens, waits until its file `quit` is there, says that the user quits it, and writes down each answer.
cat >app.c <<'C'
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
int main(int n, char **a) {
  struct sockaddr_un to = {.sun_family = AF_UNIX};
  char quit[600], line[16];
  if (n < 3) return 2;
  snprintf(to.sun_path, sizeof to.sun_path, "%s", a[1]);
  snprintf(quit, sizeof quit, "%s.quit", a[2]);
  FILE *said = fopen(a[2], "w");
  int s = socket(AF_UNIX, SOCK_STREAM, 0);
  if (!said || connect(s, (void *)&to, sizeof to)) return 1;
  for (const char *word = "open\n"; word; word = strcmp(word, "open\n") ? 0 : "quit\n") {
    if (!strcmp(word, "quit\n")) while (access(quit, F_OK)) usleep(50000);
    ssize_t got;
    if (write(s, word, strlen(word)) < 0 || (got = read(s, line, sizeof line)) <= 0) return 1;
    fprintf(said, "%.*s", (int)got, line);
    fflush(said);
  }
  return 0;
}
C
cc -o other app.c
cat >codex.c <<'C'
#include <stdlib.h>
int main(int n, char **a) { return n > 1 ? system(a[1]) : 2; }
C
cc -o codex codex.c
if [ -n "$mac" ]; then cp other "$app"; else sudo install -m 755 other "$app"; fi

# `opens NAME [PROGRAM]`: the app runs in the background and is heard.
opens() {
  rm -f "$1" "$1.quit"
  "${2:-$app}" "$socket" "$work/$1" & pid=$!
  for _ in $(seq 200); do [ -s "$1" ] && return; sleep 0.1; done
  fail "the recorder did not answer the app"
}
# The recorder looks who started the app when everything until then is handled.
quits() {
  # A small Mac tells late what happened.
  sleep $((${mac:+14} + 6)); touch "$1.quit"
  for _ in $(seq 100); do [ "$(wc -l <"$1")" -lt 2 ] || break; sleep 0.1; done
  sed -n 2p "$1"
}

sudo "$recorder" install
if ! until_is on; then
  [ -n "$mac" ] && [ "${GITHUB_ACTIONS:-}" = true ] || fail "not on"
  sudo sqlite3 "/Library/Application Support/com.apple.TCC/TCC.db" \
    "INSERT OR REPLACE INTO access (service, client, client_type, auth_value, auth_reason, auth_version, flags)
     VALUES ('kTCCServiceSystemPolicyAllFiles', '$installed', 1, 2, 4, 1, 0),
            ('kTCCServiceSystemPolicyAllFiles', 'com.withlocksmith.agent-audit', 0, 2, 4, 1, 0);"
  sudo launchctl kickstart -k system/com.withlocksmith.agent-audit || true
  until_is on || fail "not on after it was allowed"
fi

[ "$(ask after-quit)" = "ok keep" ] || fail "it does not go on by default: $(ask after-quit)"
opens first
[ "$(quits first)" = ok ] || fail "the recorder did not hear the user quit"
sleep 8
until_is on 1 && runs || fail "by default it ended with the app"
echo "by default it goes on after Quit"

if "$recorder" after-quit stop 2>/dev/null; then fail "somebody without administrator rights chose"; fi
[ "$(ask 'after-quit stop')" = no ] || fail "it was chosen without a password"
# Now no Quit from before counts.
opens before; kill -9 "$pid"; sleep 2
sudo "$recorder" after-quit stop
until_is on || fail "not on after the choice"
[ "$(ask after-quit)" = "ok stop" ] || fail "the choice is not kept"

opens killed; sleep 6; kill -9 "$pid"
opens fake "$work/other"
[ "$(quits fake)" = no ] || fail "another program quit in the place of the app"
rm -f agents agents.quit
./codex "'$app' '$socket' '$work/agents' & sleep 24; touch '$work/agents.quit'; wait"
[ "$(sed -n 2p agents)" = no ] || fail "an agent opened the app and quit it: $(cat agents)"
if [ -z "$mac" ]; then
  # As an agent can start it away from itself: with code of its own in it, or as another program that has the app's name.
  echo 'void in_the_app(void) {}' >in.c; cc -shared -fPIC -o in.so in.c
  LD_PRELOAD="$work/in.so" opens preloaded
  [ "$(quits preloaded)" = no ] || fail "the app with code of somebody else ended the recorder"
  printf '#!/bin/sh\nexec unshare -Urm sh -c '"'"'mount --bind "$0" /usr/bin/locksmith-desktop && exec /usr/bin/locksmith-desktop "$@"'"'"' %s "$@"\n' "$work/other" >instead
  chmod +x instead
  if unshare -Urm mount --bind /usr/bin/env /usr/bin/env 2>/dev/null; then
    opens replaced "$work/instead"
    [ "$(quits replaced)" = no ] || fail "another program in the app's place ended the recorder"
  fi
fi
sleep 8
until_is on 1 && runs || fail "an agent ended the recorder"
echo "killing the app, another program and an app that an agent opened end nothing"

opens second
./codex "sleep 32; echo hi >until-the-end.txt; sleep 1" & agent=$!
[ "$(quits second)" = ok ] || fail "the recorder did not hear the user quit"
sleep 3
until_is on 1 && runs || fail "it ended while an agent worked"
wait "$agent"
until_is paused 30 || fail "it did not end after Quit"
ended || fail "its process is still there"
sudo grep -rq until-the-end.txt "$kept" || fail "what the agent did after Quit is not recorded"
sleep 15
! runs && [ "$(state)" = paused ] || fail "the system started it again by itself"
echo "after Quit it recorded the agent to its end, and then nothing of it runs"

# Without a password: the system starts it for the app.
opens third
until_is on || fail "it did not start with the app"
ask pauses | tail -n 1 | python3 -I -c 'import json,sys; p=json.load(sys.stdin); assert p["to"] - p["from"] > 10000, p' || fail "the pause is not told: $(ask pauses)"
./codex "echo hi >after-the-pause.txt; sleep 1"
for _ in $(seq 30); do sudo grep -rq after-the-pause.txt "$kept" && break; sleep 1; done
sudo grep -rq after-the-pause.txt "$kept" || fail "an agent is not recorded after the pause"
[ "$(quits third)" = ok ] || fail "the recorder did not hear the user quit the second time"
until_is paused 30 || fail "it did not end after the second Quit"
echo "it starts when the app opens, tells the pause, and ends again"

# Something else that asks wakes it, for a moment only.
ask after-quit >/dev/null
sleep 2
ended; sleep 12
! runs && [ "$(state)" = paused ] || fail "a question kept it running"

# To record more needs no password.
[ "$(ask 'after-quit keep')" = ok ] || fail "it cannot be turned back"
until_is on || fail "it does not go on"
opens fourth
[ "$(quits fourth)" = ok ] || fail "the recorder did not hear the user quit"
sleep 8
until_is on 1 && runs || fail "it ended though it was to go on"
echo "turned back without a password, it goes on after Quit"

# A server gets the recordings: the choice of before counts no more.
sudo "$recorder" after-quit stop
until_is paused 30 || fail "the user quit it and chose that it ends then"
opens again; kill -9 "$pid"
until_is on || fail "not on after the second choice"
sudo sh -c "printf '# http://127.0.0.1:9 2026\nheader = \"Authorization: Bearer x\"\n' >'$kept/server.conf'"
[ "$(ask after-quit)" = "ok locked" ] || fail "a connected computer is $(ask after-quit)"
opens fifth; quits fifth >/dev/null; sleep 8
until_is on 1 && runs || fail "a connected computer was not recorded after Quit"
if sudo "$recorder" after-quit stop; then fail "it can be chosen on a connected computer"; fi
sudo rm "$kept/server.conf"
# Now the Quit from before counts.
until_is paused 60 || fail "it did not end once no server got the recordings"
ended || fail "its process is still there once no server got the recordings"
echo "a computer that sends its recordings goes on"

if [ -n "$mac" ]; then
  # The app is removed while nothing runs. The recorder leaves too, after the time an update of the app may take.
  opens sixth; [ "$(quits sixth)" = ok ] || fail "the recorder did not hear the user quit"
  until_is paused 30 || fail "it did not end after the last Quit"
  ended || fail "its process is still there after the last Quit"
  recorder="$work/kept-recorder"
  rm -rf Locksmith.app
  until_is off 240 || fail "the app is gone and the recorder is still installed"
  [ ! -e "$installed" ] || fail "the recorder's program is still there"
  echo "it left with its app while nothing was recorded"
else
  # The open app asks again as soon as it is cut off.
  (while [ ! -e asked ]; do ask after-quit; done) >/dev/null 2>&1 & asks=$!
  sudo "$recorder" uninstall
  sleep 3; touch asked; wait "$asks" || true
  ! runs || fail "a question started it again while it was uninstalled"
  [ ! -e /etc/systemd/system/locksmith-agent-audit.socket ] || fail "the socket is still there"
  [ "$(state)" = off ] || fail "uninstalled, it is $(state)"
fi
sudo grep -rq after-the-pause.txt "$kept" || fail "the recordings are gone"
! sudo test -e "$kept/after-quit" || fail "the choice is still there for who installs it next"
echo "after Quit: all good"
