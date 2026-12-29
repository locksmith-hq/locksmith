#!/bin/sh
# After the .deb or .rpm put a new version of the app in place, as root: Agent Audit, where it is turned on here, becomes
# the one that came with it. The package was allowed by an administrator already, and only root can write where it put
# the program, so nobody is asked again. Whatever goes wrong here, the app is installed and offers the update itself.
new=/usr/bin/locksmith-agent-audit
if [ -x "$new" ] && [ -f /etc/systemd/system/locksmith-agent-audit.service ]; then
  "$new" update || echo "Agent Audit was not updated. Locksmith asks for it when it is opened." >&2
fi
exit 0
