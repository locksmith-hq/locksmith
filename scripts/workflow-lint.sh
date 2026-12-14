#!/usr/bin/env bash
# Lint the GitHub Actions workflows: actionlint (syntax, expressions, shellcheck of every run block) and zizmor
# (security: unpinned actions, template injection, credential persistence, over-broad tokens, risky triggers).
# Accepted zizmor findings, each with its reason, are in .github/zizmor.yml. Both tools are pinned and checksummed;
# actionlint is downloaded once into ~/.cache/locksmith-tools, zizmor runs through uvx or pipx.
# With GH_TOKEN set (CI), zizmor also runs its online audits (impostor commits, actions with known advisories).
set -euo pipefail
cd "$(dirname "$0")/.."

ACTIONLINT_VERSION=1.7.12
ZIZMOR_VERSION=1.33.1
cache="${XDG_CACHE_HOME:-$HOME/.cache}/locksmith-tools"

actionlint_bin() {
  if command -v actionlint >/dev/null 2>&1 && actionlint -version | head -1 | grep -qx "$ACTIONLINT_VERSION"; then
    command -v actionlint
    return
  fi
  local bin="$cache/actionlint-$ACTIONLINT_VERSION"
  if [ ! -x "$bin" ]; then
    local os arch sum
    os=$(uname -s | tr '[:upper:]' '[:lower:]')
    arch=$(uname -m)
    case "$arch" in x86_64) arch=amd64 ;; aarch64 | arm64) arch=arm64 ;; esac
    case "${os}_$arch" in
      linux_amd64) sum=8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8 ;;
      linux_arm64) sum=325e971b6ba9bfa504672e29be93c24981eeb1c07576d730e9f7c8805afff0c6 ;;
      darwin_amd64) sum=5b44c3bc2255115c9b69e30efc0fecdf498fdb63c5d58e17084fd5f16324c644 ;;
      darwin_arm64) sum=aba9ced2dee8d27fecca3dc7feb1a7f9a52caefa1eb46f3271ea66b6e0e6953f ;;
      *) echo "workflow-lint: no actionlint build for ${os}_$arch" >&2; return 1 ;;
    esac
    local tmp
    tmp=$(mktemp -d)
    local tgz="actionlint_${ACTIONLINT_VERSION}_${os}_$arch.tar.gz"
    curl -fsSL -o "$tmp/$tgz" "https://github.com/rhysd/actionlint/releases/download/v$ACTIONLINT_VERSION/$tgz"
    (cd "$tmp" && echo "$sum  $tgz" | { sha256sum -c - 2>/dev/null || shasum -a 256 -c -; } >/dev/null)
    tar -xzf "$tmp/$tgz" -C "$tmp" actionlint
    mkdir -p "$cache"
    mv "$tmp/actionlint" "$bin"
    rm -rf "$tmp"
  fi
  echo "$bin"
}

zizmor() {
  if command -v uvx >/dev/null 2>&1; then uvx "zizmor@$ZIZMOR_VERSION" "$@"
  elif command -v pipx >/dev/null 2>&1; then pipx run --spec "zizmor==$ZIZMOR_VERSION" zizmor "$@"
  else echo "workflow-lint: zizmor needs uvx or pipx" >&2; return 1
  fi
}

echo "actionlint $ACTIONLINT_VERSION"
"$(actionlint_bin)"
echo "zizmor $ZIZMOR_VERSION"
online=(--offline)
if [ -n "${GH_TOKEN:-}" ]; then online=(); else unset GH_TOKEN GITHUB_TOKEN; fi
zizmor "${online[@]}" --config .github/zizmor.yml .github/workflows
