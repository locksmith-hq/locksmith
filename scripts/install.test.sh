#!/usr/bin/env bash
# Tests install.sh against stub releases on disk: manifests from make-manifest.sh with and without jq, a manifest with
# other whitespace and field order, a tampered binary, a bad signature, an unsafe version, the stable and beta channels
# and the signature requirement. With minisign installed
# the stub releases are signed with a throwaway key (swapped into a copy of install.sh); without it the installer's
# SHA-256-only path runs.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(dirname "$here")"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
T="aarch64-apple-darwin x86_64-apple-darwin aarch64-unknown-linux-gnu x86_64-unknown-linux-gnu"

# without TOOL: a directory for PATH with every tool but TOOL (jq for make-manifest.sh's no-jq path, minisign for the
# installer's unsigned path).
without() {
  local out="$tmp/without-$1" d f n
  mkdir -p "$out"
  IFS=: read -r -a dirs <<<"$PATH"
  for d in "${dirs[@]}"; do
    [ -d "$d" ] || continue
    for f in "$d"/*; do
      n="$(basename "$f")"
      [ "$n" = "$1" ] && continue
      [ -e "$out/$n" ] || ln -s "$f" "$out/$n" 2>/dev/null || true
    done
  done
  echo "$out"
}
NOJQ="$(without jq)"
NOMINISIGN="$(without minisign)"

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
  local files=() t b
  for t in $T; do
    printf '#!/bin/sh\necho "smith %s %s"\n' "$2" "$t" >"$d/smith-$t"
    for b in locksmithd locksmith-mcp; do
      printf '#!/bin/sh\necho "%s %s %s"\n' "$b" "$2" "$t" >"$d/$b-$t"
      files+=(--file "$b-$t")
    done
  done
  if [ "${3:-jq}" = jq ]; then
    command -v jq >/dev/null 2>&1 || { echo "SKIP jq manifest: jq not installed" >&2; return 1; }
    "$here/make-manifest.sh" "$2" "$d" "${files[@]}" >/dev/null
  else
    PATH="$NOJQ" "$here/make-manifest.sh" "$2" "$d" "${files[@]}" >/dev/null
  fi
  sign "$d"
}
run() { # run BASE VERSION BINDIR
  LOCKSMITH_DOWNLOAD_BASE="file://$1" LOCKSMITH_VERSION="$2" LOCKSMITH_BIN_DIR="$3" sh "$tmp/install.sh" 2>"$tmp/err"
}
installs() { # installs NAME BASE VERSION [smith-only]
  local bin="$tmp/out-$1"
  run "$2" "$3" "$bin" || { cat "$tmp/err" >&2; fail "$1: install failed"; }
  "$bin/smith" | grep -q "smith $3" || fail "$1: installed binary is not $3"
  if [ "${4:-}" != smith-only ]; then
    "$bin/locksmithd" | grep -q "locksmithd $3" || fail "$1: locksmithd is not $3"
    "$bin/locksmith-mcp" | grep -q "locksmith-mcp $3" || fail "$1: locksmith-mcp is not $3"
  fi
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
installs "tabs, CRLF and field order" "$tmp/rel-odd" 2.0.0-beta.1 smith-only
# That manifest lists no companion binaries, like the releases up to 0.1.1: smith alone, with a warning.
grep -q "has no locksmithd" "$tmp/err" || fail "release without locksmithd: no warning: $(cat "$tmp/err")"
[ ! -e "$tmp/out-tabs, CRLF and field order/locksmithd" ] || fail "release without locksmithd: one installed"
echo "ok   a release without the companion binaries installs smith and warns"

# A binary that does not match the manifest is refused and nothing is installed.
release "$tmp/rel-bad" 1.2.3 nojq
for t in $T; do echo tampered >>"$tmp/rel-bad/v1.2.3/smith-$t"; done
if run "$tmp/rel-bad" 1.2.3 "$tmp/out-bad"; then fail "tampered binary installed"; fi
grep -q "SHA-256 mismatch" "$tmp/err" || fail "tampered binary: wrong error: $(cat "$tmp/err")"
[ ! -e "$tmp/out-bad/smith" ] || fail "tampered binary left in place"
echo "ok   tampered binary refused"

# A tampered companion binary stops the install before anything is put in place.
release "$tmp/rel-bad-mcp" 1.2.3 nojq
for t in $T; do echo tampered >>"$tmp/rel-bad-mcp/v1.2.3/locksmith-mcp-$t"; done
if run "$tmp/rel-bad-mcp" 1.2.3 "$tmp/out-bad-mcp"; then fail "tampered locksmith-mcp installed"; fi
grep -q "SHA-256 mismatch for locksmith-mcp-" "$tmp/err" || fail "tampered locksmith-mcp: wrong error: $(cat "$tmp/err")"
for b in smith locksmithd locksmith-mcp; do [ ! -e "$tmp/out-bad-mcp/$b" ] || fail "tampered locksmith-mcp: $b installed"; done
echo "ok   tampered companion binary refused, nothing installed"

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

# Without LOCKSMITH_VERSION the channel picks the highest version from the release list, which GitHub orders by date:
# stable skips suffixed tags, beta.2 beats beta.1 listed above it, and 1.2.3 beats 1.2.2 published after it.
release "$tmp/rel-nojq" 2.0.0-beta.2 nojq
{
  echo '['
  for t in v1.2.2 v2.0.0-beta.1 v2.0.0-beta.2; do printf '  {\n    "tag_name": "%s",\n    "draft": false\n  },\n' "$t"; done
  printf '  {\n    "tag_name": "v1.2.3",\n    "draft": false\n  }\n]\n'
} >"$tmp/releases.json"
pick() { # pick CHANNEL BINDIR
  LOCKSMITH_RELEASES_URL="file://$tmp/releases.json" LOCKSMITH_DOWNLOAD_BASE="file://$tmp/rel-nojq" \
    LOCKSMITH_CHANNEL="$1" LOCKSMITH_BIN_DIR="$2" sh "$tmp/install.sh" 2>"$tmp/err"
}
pick stable "$tmp/out-stable" || { cat "$tmp/err" >&2; fail "stable channel: install failed"; }
"$tmp/out-stable/smith" | grep -q "smith 1.2.3" || fail "stable channel did not pick 1.2.3"
echo "ok   stable channel takes the highest stable"
pick beta "$tmp/out-beta" || { cat "$tmp/err" >&2; fail "beta channel: install failed"; }
"$tmp/out-beta/smith" | grep -q "smith 2.0.0-beta.2" || fail "beta channel did not pick 2.0.0-beta.2"
echo "ok   beta channel takes the highest version"
if pick nightly "$tmp/out-nightly"; then fail "unknown channel accepted"; fi
grep -q "unknown LOCKSMITH_CHANNEL" "$tmp/err" || fail "unknown channel: wrong error: $(cat "$tmp/err")"
printf '[{"tag_name": "v2.0.0-beta.1"}]' >"$tmp/releases.json"
if pick stable "$tmp/out-nostable"; then fail "stable channel installed a beta"; fi
grep -q "no stable release yet" "$tmp/err" || fail "no stable: wrong error: $(cat "$tmp/err")"
echo "ok   unknown channel and missing stable refused"

# Without minisign the installer warns loudly, and fails closed when a signature is required.
PATH="$NOMINISIGN" run "$tmp/rel-nojq" 1.2.3 "$tmp/out-nosig" || { cat "$tmp/err" >&2; fail "unsigned install failed"; }
grep -q "signature is NOT checked" "$tmp/err" || fail "no warning without minisign: $(cat "$tmp/err")"
echo "ok   warns without minisign"
if PATH="$NOMINISIGN" LOCKSMITH_REQUIRE_SIGNATURE=1 run "$tmp/rel-nojq" 1.2.3 "$tmp/out-req"; then
  fail "installed without a signature check although one was required"
fi
grep -q "minisign is not installed" "$tmp/err" || fail "required signature: wrong error: $(cat "$tmp/err")"
[ ! -e "$tmp/out-req/smith" ] || fail "required signature: smith installed"
echo "ok   LOCKSMITH_REQUIRE_SIGNATURE=1 fails closed"
if LOCKSMITH_REQUIRE_SIGNATURE=yes run "$tmp/rel-nojq" 1.2.3 "$tmp/out-req-yes"; then fail "LOCKSMITH_REQUIRE_SIGNATURE=yes accepted"; fi
grep -q "must be 0 or 1" "$tmp/err" || fail "bad LOCKSMITH_REQUIRE_SIGNATURE: wrong error: $(cat "$tmp/err")"
echo "ok   LOCKSMITH_REQUIRE_SIGNATURE other than 0 or 1 refused"
if [ "$SIGN" = 1 ]; then
  LOCKSMITH_REQUIRE_SIGNATURE=1 run "$tmp/rel-nojq" 1.2.3 "$tmp/out-req-ok" || { cat "$tmp/err" >&2; fail "signed install failed"; }
  echo "ok   LOCKSMITH_REQUIRE_SIGNATURE=1 installs a signed release"
fi

echo "install.test.sh: PASS"
