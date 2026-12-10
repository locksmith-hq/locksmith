#!/usr/bin/env bash
# Tests install.sh against stub releases on disk: manifests from make-manifest.sh with and without jq, a manifest with
# other whitespace and field order, a tampered binary, a bad signature and an unsafe version. With minisign installed
# the stub releases are signed with a throwaway key (swapped into a copy of install.sh); without it the installer's
# SHA-256-only path runs.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(dirname "$here")"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
T="aarch64-apple-darwin x86_64-apple-darwin aarch64-unknown-linux-gnu x86_64-unknown-linux-gnu"

# A PATH with every tool except jq, for make-manifest.sh's no-jq path.
mkdir -p "$tmp/bin"
IFS=: read -r -a dirs <<<"$PATH"
for d in "${dirs[@]}"; do
  [ -d "$d" ] || continue
  for f in "$d"/*; do
    n="$(basename "$f")"
    [ "$n" = jq ] && continue
    [ -e "$tmp/bin/$n" ] || ln -s "$f" "$tmp/bin/$n" 2>/dev/null || true
  done
done
NOJQ="$tmp/bin"

# The installer under test: the real one, with a throwaway public key when minisign can sign the stubs.
cp "$root/install.sh" "$tmp/install.sh"
SIGN=0
if command -v minisign >/dev/null 2>&1; then
  minisign -G -W -p "$tmp/pub" -s "$tmp/sec" >/dev/null 2>&1
  key="$(tail -n 1 "$tmp/pub")"
  sed "s|^PUBKEY=.*|PUBKEY=\"$key\"|" "$root/install.sh" >"$tmp/install.sh"
  SIGN=1
  echo "     minisign found: signature path"
else
  echo "     minisign not found: SHA-256-only path"
fi
sign() { [ "$SIGN" = 1 ] || return 0; minisign -S -s "$tmp/sec" -m "$1/manifest.json" -x "$1/manifest.json.minisig" </dev/null >/dev/null 2>&1; }

# release DIR VERSION [jq|nojq]: stub smith binaries and a manifest under DIR/vVERSION.
release() {
  local d="$1/v$2"; mkdir -p "$d"
  for t in $T; do printf '#!/bin/sh\necho "smith %s %s"\n' "$2" "$t" >"$d/smith-$t"; done
  if [ "${3:-jq}" = jq ]; then
    command -v jq >/dev/null 2>&1 || { echo "SKIP jq manifest: jq not installed" >&2; return 1; }
    "$here/make-manifest.sh" "$2" "$d" >/dev/null
  else
    PATH="$NOJQ" "$here/make-manifest.sh" "$2" "$d" >/dev/null
  fi
  sign "$d"
}
run() { # run BASE VERSION BINDIR
  LOCKSMITH_DOWNLOAD_BASE="file://$1" LOCKSMITH_VERSION="$2" LOCKSMITH_BIN_DIR="$3" sh "$tmp/install.sh" 2>"$tmp/err"
}
installs() { # installs NAME BASE VERSION
  local bin="$tmp/out-$1"
  run "$2" "$3" "$bin" || { cat "$tmp/err" >&2; fail "$1: install failed"; }
  "$bin/smith" | grep -q "smith $3" || fail "$1: installed binary is not $3"
  echo "ok   $1"
}

if release "$tmp/rel-jq" 1.2.3 jq; then installs "manifest written with jq" "$tmp/rel-jq" 1.2.3; fi
release "$tmp/rel-nojq" 1.2.3 nojq
installs "manifest written without jq" "$tmp/rel-nojq" 1.2.3

# Other whitespace (tabs, CRLF) and sha256 before name.
release "$tmp/rel-odd" 2.0.0-beta.1 nojq
m="$tmp/rel-odd/v2.0.0-beta.1/manifest.json"
{
  printf '{\r\n\t"version": "2.0.0-beta.1",\r\n\t"targets": {\r\n'
  sep=""
  for t in $T; do
    sum="$(cd "$tmp/rel-odd/v2.0.0-beta.1" && (sha256sum "smith-$t" 2>/dev/null || shasum -a 256 "smith-$t") | cut -d ' ' -f 1)"
    printf '%s\t\t"%s": {\r\n\t\t\t"sha256": "%s",\r\n\t\t\t"name": "smith-%s"\r\n\t\t}' "$sep" "$t" "$sum" "$t"
    sep=$',\r\n'
  done
  printf '\r\n\t}\r\n}\r\n'
} >"$m"
sign "$tmp/rel-odd/v2.0.0-beta.1"
installs "tabs, CRLF and field order" "$tmp/rel-odd" 2.0.0-beta.1

# A binary that does not match the manifest is refused and nothing is installed.
release "$tmp/rel-bad" 1.2.3 nojq
for t in $T; do echo tampered >>"$tmp/rel-bad/v1.2.3/smith-$t"; done
if run "$tmp/rel-bad" 1.2.3 "$tmp/out-bad"; then fail "tampered binary installed"; fi
grep -q "SHA-256 mismatch" "$tmp/err" || fail "tampered binary: wrong error: $(cat "$tmp/err")"
[ ! -e "$tmp/out-bad/smith" ] || fail "tampered binary left in place"
echo "ok   tampered binary refused"

# A manifest whose signature does not match is refused.
if [ "$SIGN" = 1 ]; then
  release "$tmp/rel-sig" 1.2.3 nojq
  printf ' ' >>"$tmp/rel-sig/v1.2.3/manifest.json"
  if run "$tmp/rel-sig" 1.2.3 "$tmp/out-sig"; then fail "manifest with a bad signature installed"; fi
  grep -q "signature check failed" "$tmp/err" || fail "bad signature: wrong error: $(cat "$tmp/err")"
  echo "ok   bad signature refused"
fi

# A version with shell characters is refused before any download.
if run "$tmp/rel-nojq" '1.2.3;id' "$tmp/out-ver"; then fail "unsafe version accepted"; fi
grep -q "unexpected version" "$tmp/err" || fail "unsafe version: wrong error: $(cat "$tmp/err")"
echo "ok   unsafe version refused"

echo "install.test.sh: PASS"
