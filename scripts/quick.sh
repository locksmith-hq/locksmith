#!/usr/bin/env bash
# Fast local check of the branch's committed changes since BASE (default origin/main): rustfmt and clippy of the
# crates that own a changed .rs file, and lint, format, knip and typecheck when a TypeScript file changed.
# A commit that passed is not checked again (the push right after `just quick`), as long as nothing is uncommitted.
# Run by `just quick` and by the pre-push hook. The full `just ci` runs in GitHub Actions on every PR.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
. scripts/hooks/lib.sh
base="${1:-origin/main}"
passed="$(git rev-parse --git-path locksmith-quick-passed)"
this="$(git rev-parse HEAD) $(git merge-base "$base" HEAD)"
tree_clean() { [ -z "$(git status --porcelain)" ]; }
if tree_clean && [ "$(cat "$passed" 2>/dev/null)" = "$this" ]; then echo "quick: this commit already passed"; exit 0; fi
clean=0
if tree_clean; then clean=1; fi
files=$(git diff --name-only --diff-filter=ACMR "$base"...HEAD)
[ -n "$files" ] || { echo "quick: no committed changes vs $base"; exit 0; }
rs=$(rs_files <<<"$files")
if [ -n "$rs" ]; then
  # shellcheck disable=SC2086
  rustfmt --check $rs
  # shellcheck disable=SC2086
  python3 scripts/log-check.py $rs
  # Clippy only the crates that own a changed file, in one run so deps build once; the desktop crate is separate.
  ws=""
  while read -r arg; do
    case "$arg" in
      --manifest-path*) cargo clippy $arg --all-targets -- -D warnings ;;
      *) ws="$ws $arg" ;;
    esac
  done < <(rust_packages $rs)
  if [ -n "$ws" ]; then cargo clippy $ws --all-targets -- -D warnings; fi
fi
if grep -qE '\.(tsx?|mjs|js)$|^knip\.json$|^\.oxfmtrc\.json$|^\.oxlintrc\.json$|package\.json$' <<<"$files"; then
  need_node
  npx turbo run lint format:check knip typecheck --output-logs=errors-only
fi
# Clean before and after: the checks saw this commit and nothing else.
if [ "$clean" = 1 ] && tree_clean && [ "$(git rev-parse HEAD)" = "${this% *}" ]; then echo "$this" >"$passed"; fi
