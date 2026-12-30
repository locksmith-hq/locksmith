#!/usr/bin/env bash
# Everything about Agent Audit that can be checked without administrator rights: format, lints for all three systems,
# licences, tests and coverage. `just agent-audit` and CI run it.
set -euo pipefail
cd "$(dirname "$0")"
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
if [ "$(uname)" = Linux ]; then
  for target in x86_64-pc-windows-gnu aarch64-apple-darwin; do
    rustup target add "$target" >/dev/null 2>&1 || true
    # Nothing is linked, so SQLite's C code needs no compiler for the Mac here.
    CC_aarch64_apple_darwin=true AR_aarch64_apple_darwin=true \
      cargo clippy --workspace --locked --target "$target" -- -D warnings
  done
fi
cargo deny --config ../deny.toml check licenses bans sources advisories
# Tests that only root can do say nothing for anybody else, and the coverage counts them.
if [ "${GITHUB_ACTIONS:-}" = true ] && [ "$(uname)" = Linux ]; then
  export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="sudo -E"
fi
out="$(mktemp)"; trap 'rm -f "$out"' EXIT
cargo llvm-cov --workspace --locked --lcov --output-path "$out"
python3 -I ../scripts/coverage.py --root "$PWD" --config "$PWD/coverage.toml" "$out"
