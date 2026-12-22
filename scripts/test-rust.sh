#!/usr/bin/env bash
# Rust tests on this machine, ready to run: starts Docker in a cloud container, reuses one throwaway Postgres for every
# test (LS_PG_TEST_PORT, as CI does), builds without debug info so the disk lasts, and prints only the totals and the
# failures. The whole output is in the log it names.
# Usage: scripts/test-rust.sh -p <crate> [nextest args]     (`just t -p ls-control-plane --test shares`)
#        scripts/test-rust.sh                               the crates the branch changes, with uncommitted files
#        scripts/test-rust.sh --gen                         after an API route change: openapi.json, the SDK types and
#                                                           the authorization matrix, regenerated
#        scripts/test-rust.sh --in <folder> [nextest args]  the same in another cargo workspace (a private build)
# A filter is a word of the test's name: scripts/test-rust.sh -p ls-control-plane share_link
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
dir="$root" gen=0
while :; do
  case "${1:-}" in
    --in) dir="$(cd "${2:?--in needs a folder}" && pwd)"; shift 2 ;;
    --gen) gen=1; shift ;;
    *) break ;;
  esac
done
if [ "$gen" = 1 ] && [ "$dir" != "$root" ]; then echo "test-rust: --gen works on this checkout only, without --in" >&2; exit 2; fi
cd "$dir"
target="${CARGO_TARGET_DIR:-$dir/target}"
mkdir -p "$target"
log="$target/test-rust.log"
port="${LS_PG_TEST_PORT:-55432}"
name=ls-pg-test

say() { echo "test-rust: $*" >&2; }

docker_up() {
  docker info >/dev/null 2>&1 && return 0
  [ "${CLAUDE_CODE_REMOTE:-}" = true ] || { say "Docker is not running"; exit 1; }
  setsid dockerd --registry-mirror https://mirror.gcr.io >"$target/dockerd.log" 2>&1 </dev/null &
  for _ in $(seq 60); do docker info >/dev/null 2>&1 && return 0; sleep 0.5; done
  tail -n 20 "$target/dockerd.log" >&2
  exit 1
}

# The Postgres of `just pg-test-server`, kept between runs: started again only when it does not answer.
postgres_up() {
  docker exec "$name" pg_isready -q -h 127.0.0.1 -U postgres 2>/dev/null &&
    [ "$(docker port "$name" 5432/tcp 2>/dev/null)" = "127.0.0.1:$port" ] && return 0
  (cd "$root" && just pg-test-server "$port")
}

# Each test file is a binary of its own: with debug info a few runs of the API's tests fill a cloud container's disk.
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
free_gb=$(df -Pk "$target" | awk 'NR == 2 { print int($4 / 1048576) }')
if [ "$free_gb" -lt "${LS_TEST_MIN_FREE_GB:-12}" ]; then
  say "only ${free_gb} GB free: dropping target/debug/incremental (cargo makes it again)"
  rm -rf "$target/debug/incremental"
fi

docker_up
postgres_up
export LS_PG_TEST_PORT="$port"

if [ "$gen" = 1 ]; then
  UPDATE_OPENAPI=1 UPDATE_AUTHZ_MATRIX=1 cargo test -q -p ls-control-plane --test openapi --test authz_matrix >"$log" 2>&1 || {
    grep -E '^error|panicked|FAILED' -A8 "$log" | head -60 >&2
    say "failed; whole output: $log"
    exit 1
  }
  (cd packages/sdk && npm run gen >>"$log" 2>&1) || {
    tail -n 20 "$log" >&2
    say "the SDK types failed; whole output: $log"
    exit 1
  }
  git status --short -- services/control-plane packages/sdk
  exit 0
fi

if [ $# -eq 0 ]; then
  # shellcheck disable=SC1091
  . "$root/scripts/hooks/lib.sh"
  changed=$({ git diff --name-only --diff-filter=ACMR "$(git merge-base origin/main HEAD)"; git ls-files -o --exclude-standard; } | rs_files)
  [ -n "$changed" ] || { say "no Rust file changed since origin/main"; exit 0; }
  # shellcheck disable=SC2046,SC2086
  set -- $(rust_packages $changed | grep -v manifest-path)
  [ $# -gt 0 ] || { say "only the desktop app changed; it has its own tests"; exit 0; }
  say "changed: $*"
fi

start=$SECONDS status=0
if cargo nextest --version >/dev/null 2>&1; then
  cargo nextest run --no-fail-fast --status-level fail --final-status-level fail --color never "$@" >"$log" 2>&1 || status=$?
else
  cargo test --no-fail-fast "$@" >"$log" 2>&1 || status=$?
fi
grep -E '^ +Summary|^test result: F|^error' "$log" | sort -u | head -20 || true
if [ "$status" -ne 0 ]; then
  grep -E "panicked at|^ +(FAIL|TIMEOUT|SIGABRT)|^error" -A4 "$log" | head -80 || true
fi
say "exit $status after $((SECONDS - start))s; whole output: $log"
exit "$status"
