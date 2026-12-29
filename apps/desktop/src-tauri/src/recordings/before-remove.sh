#!/bin/sh
# Before the .deb or .rpm takes the app off this computer, as root: nothing of it goes on running. The app and its programs
# end, the recorder is turned off, and what the app set up in each user's agents is taken out. Recordings stay.
# dpkg says "remove"; rpm says how many versions stay. Neither is so when a new version comes in its place.
case "$1" in remove | 0) ;; *) exit 0 ;; esac

for p in /proc/[0-9]*; do
  case "$(readlink "$p/exe" 2>/dev/null)" in
    /usr/bin/locksmith-desktop | /usr/bin/locksmith-mcp) kill "${p#/proc/}" 2>/dev/null ;;
  esac
done

# As that user, because the program is in a folder of theirs.
getent passwd | while IFS=: read -r name _ uid _ _ home _; do
  if [ "$uid" -ge 1000 ] && [ "$uid" -lt 60000 ]; then
    smith=$home/.local/share/dev.locksmith.desktop/bin/smith
    [ ! -x "$smith" ] || runuser -u "$name" -- env -i HOME="$home" PATH=/usr/bin:/bin "$smith" app-removed </dev/null || true
  fi
done

# A computer that joined with an enrollment key was set up by an administrator, not by the app.
recorder=/usr/local/sbin/locksmith-agent-audit
if [ -x "$recorder" ] && [ ! -e /var/lib/locksmith/recordings/enrol.conf ]; then
  "$recorder" uninstall --disconnect || echo "Agent Audit still runs. To end it: sudo $recorder uninstall" >&2
fi
exit 0
