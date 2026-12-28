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

sudo "$recorder" install
if until_on; then
  echo "it records without being allowed first"
else
  echo "before it is allowed: $(state)"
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
