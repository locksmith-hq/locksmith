#!/usr/bin/env bash
# Typecheck and test the console, ready to run in a fresh clone: installs packages when the lockfile changed, builds the
# design system and the packages the console imports (cached), then runs tsc and vitest side by side.
# Usage: scripts/test-web.sh                 the tests that reach a file the branch changes (`just tw`)
#        scripts/test-web.sh <vitest args>   e.g. src/console/Sharing.test.tsx, -t "expires"
#        scripts/test-web.sh --all           every console test
#        scripts/test-web.sh --ready         only prepare
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p target/test-web
logs="$PWD/target/test-web"
# Newer is not enough: a branch switch touches the lockfile without changing it.
lock=$(git hash-object package-lock.json)
if [ ! -x node_modules/.bin/turbo ] ||
  { [ package-lock.json -nt node_modules/.package-lock.json ] && [ "$(cat node_modules/.locksmith-lock 2>/dev/null)" != "$lock" ]; }; then
  # npm ci, not npm install: it never rewrites package-lock.json.
  npm ci --no-audit --no-fund >"$logs/npm.log" 2>&1 || { tail -n 20 "$logs/npm.log" >&2; exit 1; }
fi
echo "$lock" >node_modules/.locksmith-lock
npx turbo run build --filter=@locksmith/web^... --output-logs=errors-only >"$logs/build.log" 2>&1 || { tail -n 40 "$logs/build.log" >&2; exit 1; }
case "${1:-}" in
  --ready) exit 0 ;;
  --all) shift ;;
  "") set -- --changed "$(git merge-base origin/main HEAD)" --passWithNoTests ;;
esac
cd apps/web
npx tsc --noEmit --pretty false >"$logs/tsc.log" 2>&1 &
tsc=$!
status=0
NO_COLOR=1 npx vitest run "$@" >"$logs/vitest.log" 2>&1 || status=1
grep -E '^ *(FAIL|Test Files|Tests|No test files)|Error:' "$logs/vitest.log" | head -40 || true
if wait "$tsc"; then echo "tsc: OK"; else status=1; echo "tsc: FAILED"; head -20 "$logs/tsc.log"; fi
[ "$status" -eq 0 ] || echo "test-web: whole output in target/test-web/" >&2
exit "$status"
