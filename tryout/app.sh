#!/usr/bin/env bash
# The real app on a Mac: each way to quit it.
set -uo pipefail
recorder="$PWD/agent-audit/target/release/locksmith-agent-audit"
sudo rm -rf /Applications/Locksmith.app
cp -R apps/desktop/src-tauri/target/debug/bundle/macos/Locksmith.app /Applications/
in=/Applications/Locksmith.app/Contents/Helpers/Locksmith.app/Contents/MacOS
mkdir -p "$in"; cp "$recorder" "$in/"
codesign --force --deep -s - /Applications/Locksmith.app
recorder="$in/locksmith-agent-audit"
installed=/Library/PrivilegedHelperTools/Locksmith.app/Contents/MacOS/locksmith-agent-audit
mkdir -p shots
state() { "$recorder" status --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["state"])'; }
until_is() { for _ in $(seq "${2:-30}"); do [ "$(state)" = "$1" ] && return; sleep 1; done; return 1; }
app() { pgrep -x locksmith-desktop >/dev/null; }
gone() { for _ in $(seq 20); do app || return 0; sleep 0.5; done; return 1; }
shot() { screencapture -x "shots/$1.png"; }
bad=0; is() { if eval "$2"; then echo "ok   $1"; else echo "BAD  $1 (state $(state), app $(app && echo runs || echo gone))"; shot "bad-$bad"; bad=$((bad+1)); fi; }
sudo "$recorder" install
until_is on || {
  sudo sqlite3 "/Library/Application Support/com.apple.TCC/TCC.db" \
    "INSERT OR REPLACE INTO access (service, client, client_type, auth_value, auth_reason, auth_version, flags)
     VALUES ('kTCCServiceSystemPolicyAllFiles', '$installed', 1, 2, 4, 1, 0),
            ('kTCCServiceSystemPolicyAllFiles', 'com.withlocksmith.agent-audit', 0, 2, 4, 1, 0);"
  sudo launchctl kickstart -k system/com.withlocksmith.agent-audit; }
is "the recorder is on" 'until_is on'
opens() { open -a /Applications/Locksmith.app; for _ in $(seq 30); do app && break; sleep 0.5; done; sleep 8; }
cmd_q() { osascript -e 'tell application "System Events" to tell process "locksmith-desktop" to set frontmost to true' -e 'delay 1' -e 'tell application "System Events" to keystroke "q" using command down'; }
menu() { osascript -e 'tell application "System Events" to tell process "locksmith-desktop"
  set frontmost to true
  delay 1
  click menu item "Quit Locksmith" of menu 1 of menu bar item 2 of menu bar 1
end tell'; }
dock() { osascript -e 'tell application "System Events" to tell process "Dock"
  set i to UI element "Locksmith" of list 1
  perform action "AXShowMenu" of i
  delay 1.5
  click menu item "Quit" of menu 1 of i
end tell'; }
opens; shot open
is "the app opens" app
echo "menu: $(osascript -e 'tell application "System Events" to tell process "locksmith-desktop" to get name of menu items of menu 1 of menu bar item 2 of menu bar 1' 2>&1)"
menu; sleep 5; shot first-quit
is "the first Quit keeps the app open" app
echo "windows: $(osascript -e 'tell application "System Events" to tell process "locksmith-desktop" to get {name, position, size} of windows' 2>&1)"
osascript -e 'tell application "System Events" to key code 53'; sleep 2; shot escaped
is "Escape keeps it open" app
menu; is "the second Quit ends it" gone
is "and recording goes on by default" '[ "$(state)" = on ]'
sudo "$recorder" after-quit stop; is "on after the choice" 'until_is on'
opens; menu; is "the menu quits" gone; is "menu: paused" 'until_is paused 60'
opens; is "it starts with the app" 'until_is on'
cmd_q; is "Command Q quits" gone; is "Command Q: paused" 'until_is paused 60'
opens; is "it starts again" 'until_is on'
dock; sleep 1; shot dock; is "the Dock quits" gone; is "Dock: paused" 'until_is paused 60'
opens; is "it starts once more" 'until_is on'
osascript -e 'tell application "Locksmith" to quit'; is "a program's quit ends the app" gone; sleep 25
is "a program's quit does not end the recording" '[ "$(state)" = on ]'
opens; pkill -9 -x locksmith-desktop; sleep 25
is "a killed app does not end the recording" '[ "$(state)" = on ]'
sudo log show --last 3m --predicate 'process == "locksmith-agent-audit"' 2>/dev/null | tail -5
sudo "$recorder" uninstall
echo "bad: $bad"; exit "$bad"
