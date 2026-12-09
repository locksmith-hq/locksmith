#!/usr/bin/env bash
# Pre-commit check of the staged files: formatting (rustfmt, oxfmt), oxlint, typecheck of the npm workspaces that own
# a staged TypeScript file and of every workspace that depends on them, and file names that differ only in case.
# Clippy and knip run in the pre-push hook (scripts/quick.sh); CI runs everything again.
# Do not bypass it with --no-verify: fix what it reports.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
. scripts/hooks/lib.sh
staged=$(git diff --cached --name-only --diff-filter=ACMR)
[ -n "$staged" ] || exit 0
fail=0

clash=$(git ls-files | sort -f | uniq -di)
if [ -n "$clash" ]; then
  echo "pre-commit: these paths differ only in letter case, and macOS and Windows see them as one file:" >&2
  echo "$clash" >&2
  fail=1
fi

rs=$(rs_files <<<"$staged")
if [ -n "$rs" ]; then
  # shellcheck disable=SC2086
  rustfmt --check $rs >&2 || { echo "pre-commit: run 'cargo fmt --all' (and 'cargo fmt' in apps/desktop/src-tauri)" >&2; fail=1; }
fi

ts=$(ts_files <<<"$staged")
if [ -n "$ts" ]; then
  need_node || exit 1
  # shellcheck disable=SC2086
  npx oxfmt --check -c .oxfmtrc.json $ts >&2 || { echo "pre-commit: run 'npx oxfmt -c .oxfmtrc.json <files>'" >&2; fail=1; }
  # shellcheck disable=SC2086
  npx oxlint -c .oxlintrc.json $ts >&2 || fail=1
  # shellcheck disable=SC2086
  filters=$(turbo_filters $ts)
  if [ -n "$filters" ]; then
    # shellcheck disable=SC2086
    npx turbo run typecheck $filters --output-logs=errors-only >&2 || fail=1
  fi
fi

[ "$fail" -eq 0 ] || { echo "pre-commit: FAILED (fix the errors above; CI would fail on them too)" >&2; exit 1; }
