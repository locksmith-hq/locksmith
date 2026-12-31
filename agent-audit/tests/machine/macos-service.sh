#!/usr/bin/env bash
# The always-on recorder on a Mac: turned on, records an agent that starts by itself, and turned off with the recordings
# kept. For a throwaway Mac: macos-service.sh [target/release/locksmith-agent-audit]
# In GitHub Actions it gives the recorder Full Disk Access itself, as a user does in System Settings. GitHub's Macs let an
# administrator do that; on any other Mac allow Locksmith by hand first.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
recorder="${1:-$here/../../target/release/locksmith-agent-audit}"
kept="/Library/Application Support/Locksmith/recordings"
installed=/Library/PrivilegedHelperTools/Locksmith.app/Contents/MacOS/locksmith-agent-audit
work="$(mktemp -d)"
trap 'rm -rf "$work"; sudo "$recorder" uninstall >/dev/null 2>&1 || true' EXIT
state() { "$recorder" status --json | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["state"])'; }
until_on() { for _ in $(seq 30); do [ "$(state)" = on ] && return; sleep 1; done; return 1; }

asked=no
sudo "$recorder" install
if until_on; then
  echo "it records without being allowed first"
else
  echo "before it is allowed: $(state)"
  asked=yes
  [ "${GITHUB_ACTIONS:-}" = true ] || exit 1
  sudo sqlite3 "/Library/Application Support/com.apple.TCC/TCC.db" \
    "INSERT OR REPLACE INTO access (service, client, client_type, auth_value, auth_reason, auth_version, flags)
     VALUES ('kTCCServiceSystemPolicyAllFiles', '$installed', 1, 2, 4, 1, 0),
            ('kTCCServiceSystemPolicyAllFiles', 'com.withlocksmith.agent-audit', 0, 2, 4, 1, 0);"
  sudo launchctl kickstart -k system/com.withlocksmith.agent-audit || true
  until_on || { echo "after it is allowed: $(state)"; exit 1; }
  echo "after it is allowed: on"
fi

# A program with an agent's name. macOS refuses changed copies of its own programs, so this one is made here.
cat >"$work/codex.c" <<'C'
#include <stdlib.h>
#include <unistd.h>
int main(void) { int r = system("echo hi >always-on.txt"); sleep(2); return r; }
C
cc -o "$work/codex" "$work/codex.c"
(cd "$work" && ./codex)
seen() { sudo grep -rq always-on.txt "$kept"; }
for _ in $(seq 30); do seen && break; sleep 1; done
seen || { echo "the agent is not in a recording"; exit 1; }
if ls "$kept" >/dev/null 2>&1; then echo "a user without administrator rights can list the recordings"; exit 1; fi
sudo "$recorder" uninstall
seen || { echo "uninstall removed the recordings"; exit 1; }
echo "always on: the agent was recorded, only an administrator can list the recordings, and they stay after uninstall"

# The recorder leaves with the app it came with, but not when an agent took the app away.
app="$work/Locksmith.app"
make_app() {
  mkdir -p "$app/Contents/Helpers/Locksmith.app/Contents/MacOS"
  cp "$recorder" "$app/Contents/Helpers/Locksmith.app/Contents/MacOS/"
}
of_app="$app/Contents/Helpers/Locksmith.app/Contents/MacOS/locksmith-agent-audit"
sed -i '' 's/echo hi >always-on.txt/mv Locksmith.app away/' "$work/codex.c"
cc -o "$work/codex" "$work/codex.c"
make_app
sudo "$of_app" install
until_on || { echo "from the app: $(state)"; exit 1; }
sleep 3
(cd "$work" && ./codex)
[ ! -e "$app" ] || { echo "the agent did not move the app"; exit 1; }
rm -rf "$work/away"
sleep 60
# What it knows of the agent is not forgotten with a restart.
sudo launchctl kickstart -k system/com.withlocksmith.agent-audit
sleep 75
until_on || { echo "an agent ended the recorder by removing the app"; exit 1; }
make_app
sudo "$of_app" update
until_on || { echo "after the update: $(state)"; exit 1; }
# Or a build on every core leaves it minutes behind.
sudo launchctl print system/com.withlocksmith.agent-audit | grep -i "spawn type = interactive" || {
  sudo launchctl print system/com.withlocksmith.agent-audit | grep -i type; echo "macOS holds the recorder back"; exit 1; }
sleep 3
rm -rf "$app"
sleep 60
[ "$(state)" = on ] || { echo "it did not wait for a new version of the app"; exit 1; }
for _ in $(seq 90); do [ "$(state)" = off ] && break; sleep 1; done
[ "$(state)" = off ] || { echo "the app is gone and the recorder is $(state)"; exit 1; }
[ ! -e "$installed" ] || { echo "the recorder's program is still there"; exit 1; }
seen || { echo "the recordings left with the app"; exit 1; }
echo "the recorder left with its app, stayed when an agent took the app away, and kept the recordings"

# One that may not record starts again and again, and leaves too.
if [ "$asked" = yes ]; then
  sudo sqlite3 "/Library/Application Support/com.apple.TCC/TCC.db" \
    "DELETE FROM access WHERE client IN ('$installed', 'com.withlocksmith.agent-audit');"
  make_app
  sudo "$of_app" install
  for _ in $(seq 30); do [ "$(state)" = needs_access ] && break; sleep 1; done
  [ "$(state)" = needs_access ] || { echo "without access it is $(state)"; exit 1; }
  rm -rf "$app"
  for _ in $(seq 180); do [ "$(state)" = off ] && break; sleep 1; done
  [ "$(state)" = off ] || { echo "the app is gone and the recorder without access is $(state)"; exit 1; }
  echo "a recorder that may not record left with its app"
fi
