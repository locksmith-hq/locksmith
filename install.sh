#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Install smith, the Locksmith command line, from a GitHub release.
#
#   curl -fsSL https://raw.githubusercontent.com/locksmith-hq/locksmith/main/install.sh | sh
#
# Settings (environment):
#   LOCKSMITH_VERSION   the release to install, such as 0.1.0-beta.3 (default: the newest release, betas included)
#   LOCKSMITH_BIN_DIR   where to put smith (default: /usr/local/bin if writable, else ~/.local/bin)
#   LOCKSMITH_DOWNLOAD_BASE  where releases are downloaded from (default: this repository's GitHub releases; for
#                       mirrors and scripts/install.test.sh)
#
# The script checks the binary's SHA-256 against the release's manifest.json. When minisign is installed it also
# checks the manifest's signature, and refuses to install if either check fails.
set -eu

REPO="locksmith-hq/locksmith"
PUBKEY="RWRHF9QxvmYFb0KYv/ldkbN0BBRHzQX+HtJGDNr7Du2wns/68KSuLuhd"

say() { printf 'locksmith: %s\n' "$*" >&2; }
die() { say "$*"; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "$1 is required"; }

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

version="${LOCKSMITH_VERSION:-}"
if [ -z "$version" ]; then
  # /releases/latest skips pre-releases, so read the newest entry of the list instead.
  version="$(curl -fsSL "https://api.github.com/repos/$REPO/releases?per_page=1" |
    sed -n 's/.*"tag_name": *"v\([^"]*\)".*/\1/p' | head -n 1)"
  [ -n "$version" ] || die "could not find the newest release; set LOCKSMITH_VERSION"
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
  say "minisign not found: checking the SHA-256 only (install minisign to check the signature too)"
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
