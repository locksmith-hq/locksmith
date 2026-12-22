#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Install smith, the Locksmith command line, from a GitHub release, with the two binaries it runs beside it: locksmithd
# (the local daemon smith starts for sessions) and locksmith-mcp (the MCP server `smith init` points agents at).
#
#   curl -fsSL https://raw.githubusercontent.com/locksmith-hq/locksmith/main/install.sh | sh
#
# Settings (environment):
#   LOCKSMITH_VERSION   the release to install, such as 0.1.1 or 0.2.0-beta.1 (default: the newest on the channel)
#   LOCKSMITH_CHANNEL   stable (default: releases without a suffix, such as 0.1.1) or beta (also -beta.N and -rc.N)
#   LOCKSMITH_REQUIRE_SIGNATURE  set to 1 to refuse to install unless minisign checks the manifest's signature
#   LOCKSMITH_BIN_DIR   where to put the binaries (default: /usr/local/bin if writable, else ~/.local/bin)
#   LOCKSMITH_DOWNLOAD_BASE  where releases are downloaded from (default: this repository's GitHub releases; for
#                       mirrors and scripts/install.test.sh)
#   LOCKSMITH_RELEASES_URL   the release list to pick from (default: this repository's GitHub API; for
#                       scripts/install.test.sh)
#
# The script checks each binary's SHA-256 against the release's manifest.json. When minisign is installed it also
# checks the manifest's signature, and refuses to install if either check fails. Without minisign the SHA-256 comes
# from the same place as the binary, so it only catches a broken download: install minisign, or set
# LOCKSMITH_REQUIRE_SIGNATURE=1 to fail instead.
set -eu

REPO="locksmith-hq/locksmith"
PUBKEY="RWRHF9QxvmYFb0KYv/ldkbN0BBRHzQX+HtJGDNr7Du2wns/68KSuLuhd"

say() { printf 'locksmith: %s\n' "$*" >&2; }
die() { say "$*"; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "$1 is required"; }

# highest: the highest of the versions on stdin by SemVer precedence (https://semver.org/#spec-item-11): a release sorts
# above its pre-releases (0.2.0-beta.1 < 0.2.0), and pre-releases of the form <word>.<number> compare word, then number.
# shortcut: pre-releases with more than two parts compare by their first two only; ours are -beta.N and -rc.N.
highest() {
  awk '{
    v = $0; sub(/\+.*/, "", v)
    core = v; sub(/-.*/, "", core); split(core, c, ".")
    pre = v; if (!sub(/^[^-]*-/, "", pre)) pre = ""
    n = split(pre, p, ".")
    print c[1] + 0, c[2] + 0, c[3] + 0, (pre == "" ? 1 : 0), (n >= 1 ? p[1] : "~"), (n >= 2 ? p[2] + 0 : 0), $0
  }' | sort -k1,1n -k2,2n -k3,3n -k4,4n -k5,5 -k6,6n | tail -n 1 | awk '{ print $NF }'
}

need curl
need uname

case "$(uname -s)" in
  Darwin) os=apple-darwin ;;
  Linux) os=unknown-linux-gnu ;;
  *) die "smith runs on macOS and Linux; this is $(uname -s)" ;;
esac
case "$(uname -m)" in
  arm64 | aarch64) arch=aarch64 ;;
  x86_64 | amd64) arch=x86_64 ;;
  *) die "no smith build for $(uname -m)" ;;
esac
target="$arch-$os"

case "${LOCKSMITH_REQUIRE_SIGNATURE:-0}" in
  0 | "") ;;
  1) command -v minisign >/dev/null 2>&1 ||
    die "LOCKSMITH_REQUIRE_SIGNATURE=1 but minisign is not installed (https://jedisct1.github.io/minisign/)" ;;
  *) die "LOCKSMITH_REQUIRE_SIGNATURE must be 0 or 1, not $LOCKSMITH_REQUIRE_SIGNATURE" ;;
esac

channel="${LOCKSMITH_CHANNEL:-stable}"
case "$channel" in
  stable | beta) ;;
  *) die "unknown LOCKSMITH_CHANNEL: $channel (use stable or beta)" ;;
esac

version="${LOCKSMITH_VERSION:-}"
if [ -z "$version" ]; then
  # /releases/latest skips GitHub pre-releases, and every 0.x release is one, so read the list. A stable release is a
  # tag without a suffix (v0.1.1); beta takes any. The list is by date, so take the highest version.
  tags="$(curl -fsSL "${LOCKSMITH_RELEASES_URL:-https://api.github.com/repos/$REPO/releases?per_page=100}" |
    sed -n 's/.*"tag_name": *"v\([^"]*\)".*/\1/p')"
  [ -n "$tags" ] || die "could not list the releases; set LOCKSMITH_VERSION"
  [ "$channel" = beta ] || tags="$(printf '%s\n' "$tags" | grep -v -- -)" || true
  [ -n "$tags" ] || die "no stable release yet; use LOCKSMITH_CHANNEL=beta or set LOCKSMITH_VERSION"
  version="$(printf '%s\n' "$tags" | highest)"
fi
version="${version#v}"
case "$version" in
  *[!A-Za-z0-9.+-]*) die "unexpected version: $version" ;;
esac

base="${LOCKSMITH_DOWNLOAD_BASE:-https://github.com/$REPO/releases/download}/v$version"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT INT TERM

if command -v sha256sum >/dev/null 2>&1; then
  sha256() { sha256sum "$1" | cut -d ' ' -f 1; }
else
  need shasum
  sha256() { shasum -a 256 "$1" | cut -d ' ' -f 1; }
fi

say "downloading smith $version for $target"
curl -fsSL -o "$tmp/manifest.json" "$base/manifest.json" || die "no manifest.json in release v$version"

if command -v minisign >/dev/null 2>&1; then
  curl -fsSL -o "$tmp/manifest.json.minisig" "$base/manifest.json.minisig"
  minisign -Vq -P "$PUBKEY" -m "$tmp/manifest.json" -x "$tmp/manifest.json.minisig" ||
    die "manifest.json signature check failed"
  say "manifest signature verified"
else
  say "WARNING: minisign not found, so the release signature is NOT checked."
  say "WARNING: the SHA-256 below comes from the same server as the binary and only catches a broken download."
  say "WARNING: install minisign and run this again, or set LOCKSMITH_REQUIRE_SIGNATURE=1 to make this an error."
fi

# sha_of KEY: the sha256 of the manifest entry named KEY (a target triple under `targets`, or a file name under
# `files`), read without jq: take the entry's object, whatever the whitespace or the order of its fields, then its
# sha256. Keys are matched whole, so smith's x86_64-apple-darwin never matches locksmithd-x86_64-apple-darwin.
compact="$(tr -d ' \t\r\n' <"$tmp/manifest.json")"
sha_of() {
  printf '%s' "$compact" |
    sed -n "s/.*\"$1\":{\([^}]*\)}.*/\1/p" |
    sed -n 's/.*"sha256":"\([0-9a-f]\{64\}\)".*/\1/p'
}

# fetch NAME ASSET KEY: download ASSET to $tmp/NAME and check it against the manifest entry KEY.
fetch() {
  want="$(sha_of "$3")"
  [ -n "$want" ] || die "manifest.json has no entry for $3"
  curl -fsSL -o "$tmp/$1" "$base/$2" || die "no $2 in release v$version"
  got="$(sha256 "$tmp/$1")"
  [ "$got" = "$want" ] || die "SHA-256 mismatch for $2 (got $got, want $want)"
  chmod +x "$tmp/$1"
}

# Every binary is downloaded and checked before any is installed. smith starts the locksmithd beside it and the daemon
# trusts only the smith and locksmith-mcp beside it, so the three always go into the same folder.
fetch smith "smith-$target" "$target"
bins=smith
for b in locksmithd locksmith-mcp; do
  if [ -n "$(sha_of "$b-$target")" ]; then
    fetch "$b" "$b-$target" "$b-$target"
    bins="$bins $b"
  else
    say "WARNING: release v$version has no $b; sessions and agent setup need it (it ships from the release after 0.1.1)"
  fi
done
say "SHA-256 verified ($bins)"

dir="${LOCKSMITH_BIN_DIR:-}"
if [ -z "$dir" ]; then
  if [ -w /usr/local/bin ]; then dir=/usr/local/bin; else dir="$HOME/.local/bin"; fi
fi
mkdir -p "$dir"
# smith last, so a failure part way never leaves a new smith beside an old daemon.
for b in locksmithd locksmith-mcp smith; do
  [ -f "$tmp/$b" ] || continue
  mv "$tmp/$b" "$dir/$b"
  say "installed $dir/$b"
done
# A running daemon keeps the binaries it pinned when it started, so it would not trust the new smith.
if command -v pgrep >/dev/null 2>&1 && pgrep -x locksmithd >/dev/null 2>&1; then
  say "locksmithd is running an older copy: restart it (smith lock, then pkill -x locksmithd; smith starts it again)"
fi

case ":$PATH:" in
  *":$dir:"*) ;;
  *) say "add $dir to your PATH, for example: export PATH=\"$dir:\$PATH\"" ;;
esac
say "next: smith doctor"
