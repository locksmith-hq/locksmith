#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Install smith, the Locksmith command line, from a GitHub release.
#
#   curl -fsSL https://raw.githubusercontent.com/locksmith-hq/locksmith/main/install.sh | sh
#
# Settings (environment):
#   LOCKSMITH_VERSION   the release to install, such as 0.1.1 or 0.2.0-beta.1 (default: the newest on the channel)
#   LOCKSMITH_CHANNEL   stable (default: releases without a suffix, such as 0.1.1) or beta (also -beta.N and -rc.N)
#   LOCKSMITH_REQUIRE_SIGNATURE  set to 1 to refuse to install unless minisign checks the manifest's signature
#   LOCKSMITH_BIN_DIR   where to put smith (default: /usr/local/bin if writable, else ~/.local/bin)
#   LOCKSMITH_DOWNLOAD_BASE  where releases are downloaded from (default: this repository's GitHub releases; for
#                       mirrors and scripts/install.test.sh)
#   LOCKSMITH_RELEASES_URL   the release list to pick from (default: this repository's GitHub API; for
#                       scripts/install.test.sh)
#
# The script checks the binary's SHA-256 against the release's manifest.json. When minisign is installed it also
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

say "downloading smith $version for $target"
curl -fsSL -o "$tmp/smith" "$base/smith-$target" || die "no smith-$target in release v$version"
curl -fsSL -o "$tmp/manifest.json" "$base/manifest.json"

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

# Read the target's SHA-256 from manifest.json without needing jq: take the target's object, whatever the whitespace
# or the order of its fields, then its sha256.
want="$(tr -d ' \t\r\n' <"$tmp/manifest.json" |
  sed -n "s/.*\"$target\":{\([^}]*\)}.*/\1/p" |
  sed -n 's/.*"sha256":"\([0-9a-f]\{64\}\)".*/\1/p')"
[ -n "$want" ] || die "manifest.json has no entry for $target"
if command -v sha256sum >/dev/null 2>&1; then
  got="$(sha256sum "$tmp/smith" | cut -d ' ' -f 1)"
else
  need shasum
  got="$(shasum -a 256 "$tmp/smith" | cut -d ' ' -f 1)"
fi
[ "$got" = "$want" ] || die "SHA-256 mismatch for smith-$target (got $got, want $want)"
say "SHA-256 verified"

dir="${LOCKSMITH_BIN_DIR:-}"
if [ -z "$dir" ]; then
  if [ -w /usr/local/bin ]; then dir=/usr/local/bin; else dir="$HOME/.local/bin"; fi
fi
mkdir -p "$dir"
chmod +x "$tmp/smith"
mv "$tmp/smith" "$dir/smith"
say "installed $dir/smith"

case ":$PATH:" in
  *":$dir:"*) ;;
  *) say "add $dir to your PATH, for example: export PATH=\"$dir:\$PATH\"" ;;
esac
say "next: smith doctor"
