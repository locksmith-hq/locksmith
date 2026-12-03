#!/usr/bin/env bash
# Tests for commit-email-check.sh in a scratch git repository.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
pass=0; fail=0
ok() { echo "PASS  $1"; pass=$((pass+1)); }
no() { echo "FAIL  $1"; fail=$((fail+1)); }
good=37261280+tomer555@users.noreply.github.com
new() {
  S=$(mktemp -d); mkdir -p "$S/scripts"
  cp "$here/commit-email-check.sh" "$here/commit-email-allow.txt" "$S/scripts/"
  ( cd "$S" && git init -q -b main && git config user.email "$good" && git config user.name t \
    && git commit -q --allow-empty -m base && git checkout -q -b work )
}
commit() { ( cd "$S" && git "$@" commit -q --allow-empty -m change ); }
expect() { # expect pass|fail "name"
  if ( cd "$S" && bash scripts/commit-email-check.sh main..HEAD >/dev/null 2>&1 ); then r=pass; else r=fail; fi
  if [ "$r" = "$1" ]; then ok "$2"; else no "$2"; fi
  rm -rf "$S"
}

new; expect pass "no commits passes"
new; commit; expect pass "maintainer noreply address passes"
new; commit -c user.email=358306025+captain-america-locksmith[bot]@users.noreply.github.com; expect pass "crew bot (current slug) passes"
new; commit -c user.email=358306025+locksmith-alfie[bot]@users.noreply.github.com; expect pass "crew bot (old slug, same id) passes"
new; commit -c user.email=NoReply@Anthropic.com; expect pass "allowed address in other case passes"
new; ( cd "$S" && git commit -q --allow-empty -m "c" -m "Co-Authored-By: Claude <noreply@anthropic.com>" ); expect pass "allowed co-author trailer passes"
new; commit -c user.email=x@users.noreply.github.com; expect fail "login-style noreply author fails"
new; commit -c user.email=999+someone[bot]@users.noreply.github.com; expect fail "unknown bot id fails"
new; ( cd "$S" && GIT_COMMITTER_EMAIL=someone@example.com git commit -q --allow-empty -m c ); expect fail "committer off the list fails"
new; ( cd "$S" && git commit -q --allow-empty -m "c" -m "Co-authored-by: Bot <bot@example.com>" ); expect fail "co-author trailer off the list fails"
new; commit -c user.email=evil.noreply@anthropic.com.example; expect fail "address must match whole, not a substring"
new; commit; commit -c user.email=x@users.noreply.github.com; commit; expect fail "one bad commit among good ones fails"

echo "commit-email-check tests: $pass passed, $fail failed"; [ "$fail" -eq 0 ]
