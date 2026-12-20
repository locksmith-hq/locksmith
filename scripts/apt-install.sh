#!/usr/bin/env bash
# Installs Ubuntu packages on a GitHub-hosted runner: `scripts/apt-install.sh <package>...`.
#
# The runner image lists Microsoft's package repository among its apt sources, and none of our jobs installs from it.
# When that repository answers 403 or loses its signature, `apt-get update` exits 100 and the whole job fails before
# it starts (seen 2026-12-20 on rust-lint and rust-test). Dropping that source first keeps an outage there from
# failing our checks; every package we install comes from Ubuntu's own archive.
set -euo pipefail
[ "$#" -gt 0 ] || { echo "usage: $0 <package>..." >&2; exit 2; }
sudo find /etc/apt/sources.list.d -maxdepth 1 \( -name 'microsoft*' -o -name 'azure-cli*' \) -print -delete
sudo apt-get update -q
sudo apt-get install -y -q "$@"
