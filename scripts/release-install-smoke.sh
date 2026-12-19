#!/usr/bin/env bash
# Usage: release-install-smoke.sh DIST [--pubkey FILE]
#
# Installs smith from the release files in DIST (what the release workflow is about to publish) the way a customer does,
# with install.sh and a required signature check, then uses it as a new user would on a machine with nothing else of
# Locksmith on it: `smith init` in a repository with an agent, the locksmith-mcp it points the agent at, `smith vault
# init` on a terminal, and `smith session start`, which starts the locksmithd installed beside smith.
#
# Run it on a clean machine or container (the release workflow runs it in a fresh ubuntu:24.04 container and on a macOS
# runner): it installs into a throwaway prefix and HOME, but a locksmithd already running for this user would be used.
# Needs: bash, curl, minisign, git, python3 (only to type on the vault init terminal).
# --pubkey FILE: the minisign public key line to check against (a dry run's throwaway key); default: install.sh's own.
set -euo pipefail

USAGE="usage: release-install-smoke.sh DIST [--pubkey FILE]"
DIST="${1:?$USAGE}"
shift
PUBKEY=""
while [ $# -gt 0 ]; do
  case "$1" in
    --pubkey) PUBKEY="${2:?$USAGE}"; shift 2 ;;
    *) echo "release-install-smoke: unknown option: $1" >&2; exit 2 ;;
  esac
done
root="$(cd "$(dirname "$0")/.." && pwd)"
DIST="$(cd "$DIST" && pwd)"
for t in curl minisign git python3; do
  command -v "$t" >/dev/null 2>&1 || { echo "release-install-smoke: $t is required" >&2; exit 1; }
done
VERSION="$(sed -n 's/.*"version": *"\([^"]*\)".*/\1/p' "$DIST/manifest.json" | head -n 1)"
[ -n "$VERSION" ] || { echo "release-install-smoke: no version in $DIST/manifest.json" >&2; exit 1; }

work="$(mktemp -d)"
daemon_lock=""
cleanup() {
  if [ -n "$daemon_lock" ] && [ -f "$daemon_lock" ]; then kill "$(cat "$daemon_lock")" 2>/dev/null || true; fi
  rm -rf "$work"
}
trap cleanup EXIT
fail() { echo "release-install-smoke: FAIL: $*" >&2; exit 1; }
step() { echo "release-install-smoke: $*"; }

# A user's machine: own HOME, the binaries on PATH from the install folder only (plus the system's tools).
export HOME="$work/home"
mkdir -p "$HOME"
unset LOCKSMITH_HOME LOCKSMITH_UPDATE_URL LOCKSMITH_CHANNEL
bin="$work/bin"
# Keep the folders the needed tools came from (minisign is in /opt/homebrew/bin on an Apple silicon Mac).
tool_dirs="$(for t in curl minisign git python3; do dirname "$(command -v "$t")"; done | sort -u | tr '\n' ':')"
export PATH="$bin:${tool_dirs}/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"

# 1. install.sh from the release files, as https://github.com/.../releases/download/v$VERSION/ would serve them.
mkdir -p "$work/releases"
ln -s "$DIST" "$work/releases/v$VERSION"
cp "$root/install.sh" "$work/install.sh"
if [ -n "$PUBKEY" ]; then
  key="$(grep -v '^untrusted comment' "$PUBKEY" | head -n 1)"
  [[ "$key" =~ ^[A-Za-z0-9+/=]+$ ]] || fail "bad public key in $PUBKEY"
  sed "s|^PUBKEY=.*|PUBKEY=\"$key\"|" "$root/install.sh" >"$work/install.sh"
fi
LOCKSMITH_DOWNLOAD_BASE="file://$work/releases" LOCKSMITH_VERSION="$VERSION" LOCKSMITH_REQUIRE_SIGNATURE=1 \
  LOCKSMITH_BIN_DIR="$bin" sh "$work/install.sh" || fail "install.sh failed"
for b in smith locksmithd locksmith-mcp; do [ -x "$bin/$b" ] || fail "install.sh did not install $b"; done
smith --version | grep -q "$VERSION" || fail "smith --version does not say $VERSION: $(smith --version)"
step "installed smith $VERSION, locksmithd and locksmith-mcp"

# 2. smith init in a repository Claude Code works in: the MCP entry it writes must start a working locksmith-mcp.
repo="$work/repo"
mkdir -p "$repo/.claude"
git -C "$repo" init -q
(cd "$repo" && smith init --yes) || fail "smith init failed"
[ -f "$repo/.locksmith.toml" ] || fail "smith init wrote no .locksmith.toml"
mcp="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["mcpServers"]["locksmith"]["command"])' \
  "$repo/.mcp.json")" || fail "smith init wrote no locksmith MCP server to .mcp.json"
command -v "$mcp" >/dev/null || fail "the MCP server smith init configured ($mcp) is not on PATH"
reply="$(printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"smoke","version":"0"}}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' | (cd "$repo" && "$mcp"))" || fail "$mcp exited with an error"
grep -q '"id":2' <<<"$reply" && grep -q 'locksmith_list_keys' <<<"$reply" ||
  fail "$mcp did not list its tools: $reply"
step "smith init configured $mcp, and it answers"

# 3. A vault, created on a terminal as a person does (the 24 words, then three of them typed back).
pw="smoke-$RANDOM-$RANDOM-passphrase"
SMOKE_PW="$pw" python3 -I - "$bin/smith" <<'PY' || fail "smith vault init failed"
import os, pty, re, sys, time
pw = os.environ["SMOKE_PW"].encode()
pid, fd = pty.fork()
if pid == 0:
    os.execv(sys.argv[1], [sys.argv[1], "vault", "init"])
buf, pos, deadline = b"", 0, time.time() + 180
def expect(pat):
    """Wait for PAT after the last match; return the match."""
    global buf, pos
    while True:
        m = re.compile(pat).search(buf, pos)
        if m:
            pos = m.end()
            return m
        if time.time() > deadline:
            sys.exit("vault init: timed out waiting for %r; output ends %r" % (pat, buf[-300:]))
        try:
            chunk = os.read(fd, 4096)
        except OSError:
            chunk = b""
        if not chunk:
            sys.exit("vault init: ended before %r; output ends %r" % (pat, buf[-300:]))
        buf += chunk
expect(rb"New passphrase: ")
os.write(fd, pw + b"\n")
expect(rb"Repeat new passphrase: ")
os.write(fd, pw + b"\n")
for _ in range(3):
    n = int(expect(rb"Re-type word #(\d+): ").group(1))
    words = dict((int(i), w) for i, w in re.findall(rb"(?m)^\s*(\d+)\. ([a-z]+)\s*$", buf))
    if n not in words:
        sys.exit("vault init: word #%d was never shown" % n)
    os.write(fd, words[n] + b"\n")
while True:
    try:
        chunk = os.read(fd, 4096)
    except OSError:
        break
    if not chunk:
        break
    buf += chunk
_, status = os.waitpid(pid, 0)
if not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0 or b"vault created" not in buf:
    sys.exit("vault init failed; output ends %r" % buf[-300:])
PY
step "vault created"

# 4. A session: smith starts the locksmithd installed beside it, which must trust that smith.
export LOCKSMITH_IDLE_LOCK_SECS=0
cd "$repo"
printf '%s\n' "$pw" | smith --passphrase-stdin session start --ttl 2m -- sh -c 'smith status >"$1"' sh "$work/status.out" ||
  fail "smith session start failed"
grep -q "default/development" "$work/status.out" || fail "no session seen from inside it: $(cat "$work/status.out")"
daemon_lock="$(find "$HOME" -name locksmithd.lock -path '*/run/*' 2>/dev/null | head -n 1)"
step "session started; locksmithd running from $bin"
step "PASS ($VERSION)"
