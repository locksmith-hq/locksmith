#!/usr/bin/env bash
# Enforces the repo layout: Rust sources and package.json only where allowed.
set -euo pipefail

cd "$(dirname "$0")/.."
fail=0
prune=( \( -name target -o -name node_modules -o -name .git -o -path ./.claude/worktrees \) -prune -o )

while IFS= read -r f; do
  case "$f" in
    crates/*|services/*|agent-audit/crates/*|apps/desktop/src-tauri/*|tests/e2e/*) ;;
    *) echo "tree-check: Rust file outside crates/, services/, agent-audit/crates/, tests/e2e/ or apps/desktop/src-tauri/: $f" >&2; fail=1 ;;
  esac
done < <(find . "${prune[@]}" -name '*.rs' -type f -print | sed 's|^\./||')

while IFS= read -r f; do
  echo "tree-check: package.json not allowed under crates/ or services/: $f" >&2
  fail=1
done < <(find . "${prune[@]}" -name package.json -type f -print | sed 's|^\./||' | grep -E '^(crates|services)/' || true)

# Every workflow job needs timeout-minutes: GitHub's default is 6 hours, and a stuck job burns quota.
# A job that calls a reusable workflow (`uses:`) cannot set it; the called workflow's own jobs must.
while IFS= read -r j; do
  echo "tree-check: workflow job without timeout-minutes: $j" >&2
  fail=1
done < <(for w in .github/workflows/*.yml; do
  awk -v f="$w" '/^jobs:/{j=1; next} /^[^ #]/{j=0}
    j && /^  [A-Za-z0-9_-]+:[[:space:]]*$/{if (job && !t) print f": "job; job=$1; t=0}
    j && /^    (timeout-minutes|uses):/{t=1} END{if (job && !t) print f": "job}' "$w"
done)

# AWS infrastructure code lives in the private locksmith-cloud repo (owner 2026-11-22).
if [ -e infra/tofu ]; then
  echo "tree-check: infra/tofu belongs in the private locksmith-cloud repo, not here" >&2; fail=1
fi

# No two tracked paths may differ only in letter case: macOS and Windows treat them as one file, so the build breaks
# there while Linux CI passes (Waitlist.tsx/waitlist.ts in #837, Settings.tsx/settings.ts fixed in #964).
while IFS= read -r p; do
  echo "tree-check: paths differ only in letter case (macOS/Windows see one file): $p" >&2
  fail=1
done < <(git ls-files | sort -f | uniq -di)

# Integration tests that start Postgres (ls-pg-test) cannot run on the macOS runner (no Docker). The portable nextest
# profile skips the integration tests of the packages listed there; a package outside that list must not use it.
pg_pkgs=$(sed -n 's/.*package(\/^(\([^)]*\))\$\/) & kind(test).*/\1/p' .config/nextest.toml)
while IFS= read -r f; do
  d=${f%%/tests/*}
  name=$(sed -n 's/^name *= *"\(.*\)"/\1/p' "$d/Cargo.toml" | head -1)
  if ! grep -qxF "$name" <<<"$(tr '|' '\n' <<<"$pg_pkgs")"; then
    echo "tree-check: $f uses ls-pg-test; add $name to the kind(test) package list in .config/nextest.toml (portable)" >&2
    fail=1
  fi
done < <(git grep -l 'ls_pg_test' -- ':(glob)crates/*/tests/**/*.rs' ':(glob)services/*/tests/**/*.rs' | sort -u)

# A source file has at most 1,000 lines (AGENTS.md, File length). Generated files do not count.
while read -r n f; do
  case "$f" in
    total | packages/sdk/src/schema.d.ts | packages/seal/wasm/*) ;; # generated
    design-system/docs/src/demos.tsx) ;;                           # owner-reviewed; to be split with the design system
    services/control-plane/src/app.rs) ;;                          # owner-reviewed; to be split in its own pull request
    *) echo "tree-check: $f has $n lines; split it by what its parts do (at most 1000, aim for 500)" >&2; fail=1 ;;
  esac
done < <(git ls-files -z -- '*.rs' '*.ts' '*.tsx' '*.mjs' '*.js' '*.py' '*.sh' '*.css' '*.swift' '*.c' '*.h' |
  while IFS= read -r -d '' f; do if [ -f "$f" ]; then printf '%s\0' "$f"; fi; done | xargs -0 wc -l | awk '$1 > 1000')

# docs/testing.md must have a row per component directory.
bash scripts/test-recipes-check.sh || fail=1

if [ "$fail" -ne 0 ]; then
  echo "tree-check: FAILED" >&2
  exit 1
fi
echo "tree-check: OK"
