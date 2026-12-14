#!/usr/bin/env bash
# Tests for scripts/conventional.py: the title check, the bump and the changelog from GitHub's generated notes.
set -euo pipefail
cd "$(dirname "$0")"
fail=0
c() { python3 -I ./conventional.py "$@"; }
ok() { c check-title "$1" 2>/dev/null || { echo "should pass: $1"; fail=1; }; }
bad() { ! c check-title "$1" 2>/dev/null || { echo "should fail: $1"; fail=1; }; }
ok "feat(api): sign-in codes by email"
ok "fix: keep the filter on reload"
ok "feat(console)!: drop the old ?env= links"
ok "chore(deps): bump axum"
ok "docs(IN0): import from .env"
ok 'Revert "feat(api): sign-in codes by email"'
bad 'Revert feat(api): no quotes'
bad "Fix self-host trial 4 findings"
bad "feature(api): something"
bad "feat(api):missing space"
bad "feat: "
bad "Feat: capital type"

notes() {
  cat <<'N'
<!-- Release notes generated using configuration in .github/release.yml at abc -->

## What's Changed
### Breaking changes
* Fix self-host trial 4 findings and UI review by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1034
### Security
* fix(api): reset links end with their giver's rights by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1030
### Everything else
* feat(ee): seat count on the licence page by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1040
* feat(console): import secrets from .env by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1014
* docs: support the latest beta in SECURITY.md by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1029
* test(e2e-web): find the member row by email by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1028
* Link the landing page by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1016
* design-system: version packages by @github-actions[bot] in https://github.com/locksmith-hq/locksmith/pull/933

## New Contributors
* @someone made their first contribution in https://github.com/locksmith-hq/locksmith/pull/1016

**Full Changelog**: https://github.com/locksmith-hq/locksmith/compare/v0.1.0-beta.5...next
N
}
b() { got=$(printf '%s\n' "$2" | c bump); [ "$got" = "$1" ] || { echo "bump: got $got, want $1 for: $2"; fail=1; }; }
e() { echo "* $1 by @tomer555 in https://github.com/locksmith-hq/locksmith/pull/1"; }
b breaking "$(notes)"
b breaking "$(e 'feat(api)!: drop v0 routes')"
b feature "$(e 'feat(api): x'; e 'fix: y')"
b fix "$(e 'fix: y'; e 'docs: z')"
b fix "$(e 'perf(gateway): faster relay')"
b fix "$(e 'An old-style title')"
b fix "$(e 'Revert "feat(api): x"')"
b none "$(e 'docs: z'; e 'ci: w'; e 'chore: v'; e 'refactor(api): u')"
b none ""

want=$(cat <<'W'
### Breaking changes

* Fix self-host trial 4 findings and UI review ([#1034](https://github.com/locksmith-hq/locksmith/pull/1034))

### Security

* **api:** reset links end with their giver's rights ([#1030](https://github.com/locksmith-hq/locksmith/pull/1030))

### Team and Enterprise

* **ee:** seat count on the licence page ([#1040](https://github.com/locksmith-hq/locksmith/pull/1040))

### Features

* **console:** import secrets from .env ([#1014](https://github.com/locksmith-hq/locksmith/pull/1014))

### Documentation

* support the latest beta in SECURITY.md ([#1029](https://github.com/locksmith-hq/locksmith/pull/1029))

### Other changes

* Link the landing page ([#1016](https://github.com/locksmith-hq/locksmith/pull/1016))

### Maintenance

* **e2e-web:** find the member row by email ([#1028](https://github.com/locksmith-hq/locksmith/pull/1028))

**Full Changelog**: https://github.com/locksmith-hq/locksmith/compare/v0.1.0-beta.5...next
W
)
got=$(notes | c changelog)
[ "$got" = "$want" ] || { echo "changelog differs:"; diff <(echo "$want") <(echo "$got") || true; fail=1; }
[ "$fail" = 0 ] && echo "conventional: ok"
exit "$fail"
