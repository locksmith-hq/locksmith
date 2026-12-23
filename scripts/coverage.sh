#!/usr/bin/env bash
# How much of a Rust crate its tests run, and which lines none does: the number CI's `rust-coverage` job holds at 85%.
# Runs through scripts/test-rust.sh, so Docker and Postgres are ready.
# Usage: scripts/coverage.sh <crate> [nextest args]                (`just coverage smith-cli --test vault`)
#        scripts/coverage.sh --in <folder> <crate> [nextest args]  a crate of another cargo workspace
#        scripts/coverage.sh [--in <folder>] --all [nextest args]  every crate, held at the minimum as in CI
# Runs add up; `--fresh` starts the count again. With --in, the settings are that repository's
# coverage.toml when COVERAGE_CONFIG names it.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
dir="$root" fresh=0 in=()
while :; do
  case "${1:-}" in
    --in) dir="$(cd "${2:?--in needs a folder}" && pwd)"; in=(--in "$dir"); shift 2 ;;
    --fresh) fresh=1; shift ;;
    *) break ;;
  esac
done
crate="${1:?which crate? scripts/coverage.sh <crate>, or --all}"; shift
if [ "$crate" = --all ]; then which=(--workspace) ask=() crate=all; else which=(-p "$crate") ask=(--missing "$crate"); fi
cargo llvm-cov --version >/dev/null 2>&1 || {
  echo "coverage: cargo-llvm-cov is missing: cargo install cargo-llvm-cov --locked" >&2
  exit 1
}

# A target folder of its own: instrumented builds would otherwise rebuild the everyday ones. The counters are written
# as the code runs, as in ci.yml, because some tests end their daemons with SIGKILL.
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$dir/target}/coverage"
cd "$dir"
eval "$(cargo llvm-cov show-env --export-prefix 2>/dev/null)"
export RUSTFLAGS="-Cllvm-args=-runtime-counter-relocation"
export LLVM_PROFILE_FILE="$CARGO_TARGET_DIR/locksmith-%c%8m.profraw"
if [ "$fresh" = 1 ]; then rm -f "$CARGO_TARGET_DIR"/*.profraw; fi

status=0
"$root/scripts/test-rust.sh" ${in[@]+"${in[@]}"} "${which[@]}" "$@" || status=$?
lcov="$CARGO_TARGET_DIR/$crate.lcov"
cargo llvm-cov report --lcov --output-path "$lcov" 2>"$CARGO_TARGET_DIR/report.log" || {
  tail -n 20 "$CARGO_TARGET_DIR/report.log" >&2
  exit 1
}
config=(${COVERAGE_CONFIG:+--config "$COVERAGE_CONFIG"})
python3 -I "$root/scripts/coverage.py" --root "$dir" ${config[@]+"${config[@]}"} ${ask[@]+"${ask[@]}"} "$lcov" || status=$?
exit "$status"
