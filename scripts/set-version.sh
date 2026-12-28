#!/usr/bin/env bash
# Set the release version everywhere it is written down:
#   scripts/set-version.sh 0.1.0-beta.4
# [workspace.package] in Cargo.toml, the crates that pin a sibling by version, the desktop app, the two OpenAPI contracts,
# the Claude Code plugin, the docs site's latest release, the console's and desktop app's package.json, and the lockfiles. The cut-release workflow runs it; it is also fine by hand.
set -euo pipefail
cd "$(dirname "$0")/.."
new=${1:?usage: scripts/set-version.sh <version>}
[[ $new =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || { echo "not a version: $new" >&2; exit 1; }
old=$(awk '/^\[workspace\.package\]/{f=1;next} /^\[/{f=0} f && /^version *=/{gsub(/[" ]/,"",$3); print $3; exit}' Cargo.toml)
[ -n "$old" ] || { echo "no [workspace.package] version in Cargo.toml" >&2; exit 1; }
[ "$old" != "$new" ] || { echo "already $new"; exit 0; }

o=${old//./\\.} # the old version as a sed pattern
# Workspace version: only the line inside [workspace.package].
awk -v old="$old" -v new="$new" '
  /^\[workspace\.package\]/{f=1} /^\[/ && !/^\[workspace\.package\]/{f=0}
  f && $0 ~ "^version *= *\"" old "\"" {sub(old, new)} {print}' Cargo.toml >Cargo.toml.tmp && mv Cargo.toml.tmp Cargo.toml
# Sibling crates pinned by version next to their path.
grep -rlE "version = \"$o\", path = " --include=Cargo.toml crates services apps 2>/dev/null |
  xargs -r sed -i.bak -E "s/version = \"$o\", path = /version = \"$new\", path = /"
sed -i.bak -E "0,/^version = \"$o\"/s//version = \"$new\"/" apps/desktop/src-tauri/Cargo.toml
sed -i.bak -E "s/^    \"version\": \"$o\"$/    \"version\": \"$new\"/" services/control-plane/openapi.json services/gateway/openapi.json
sed -i.bak -E "s/^  \"version\": \"$o\",$/  \"version\": \"$new\",/" integrations/claude-code/.claude-plugin/plugin.json
# The docs: the latest release in apps/docs/src/site.ts and on the Releases page, and the `VERSION=<old>` lines of
# its install and upgrade pages.
sed -i.bak -E "s/^const LATEST = \"$o\";$/const LATEST = \"$new\";/" apps/docs/src/site.ts
grep -rlE "VERSION=$o( |$|\`)" apps/docs/content | xargs -r sed -i.bak -E "s/VERSION=$o( |$|\`)/VERSION=$new\1/g"
sed -i.bak -E "s/^The latest release is \`$o\`\./The latest release is \`$new\`./" apps/docs/content/reference/releases.md
find crates services apps integrations -name '*.bak' -delete
rm -f services/control-plane/openapi.json.bak services/gateway/openapi.json.bak

# The shipped front ends' package.json (the console, the desktop app) and their package-lock.json entries.
python3 -I - "$new" <<'PY'
import json, re, sys
new = sys.argv[1]
for app in ("apps/web", "apps/desktop"):
    p = f"{app}/package.json"
    s = open(p).read()
    s2 = re.sub(r'^(  "version": )"[^"]*",$', rf'\g<1>"{new}",', s, count=1, flags=re.M)
    assert s2 != s or json.loads(s)["version"] == new, f"no version line in {p}"
    open(p, "w").write(s2)
lock = open("package-lock.json").read()
for app in ("apps/web", "apps/desktop"):
    lock, n = re.subn(rf'(\n    "{re.escape(app)}": \{{\n      "name": "[^"]+",\n      "version": )"[^"]*"', rf'\g<1>"{new}"', lock, count=1)
    assert n == 1, f"no {app} entry in package-lock.json"
open("package-lock.json", "w").write(lock)
PY

# Lockfiles: cargo rewrites the versions of workspace members (no network needed beyond what is cached).
cargo metadata --format-version 1 >/dev/null
# The desktop app is not part of a release yet: its lockfile is refreshed when it can be, and a failure there never stops
# a release cut (gap H-22).
(cd apps/desktop/src-tauri && cargo metadata --format-version 1 >/dev/null) ||
  echo "warning: the desktop app's Cargo.lock was not refreshed" >&2
# Agent Audit has a version of its own; its lockfile names the crates of this workspace that it uses.
cargo metadata --manifest-path agent-audit/Cargo.toml --format-version 1 >/dev/null

# Only the lines this script rewrites: a third-party dependency may share the number.
left=$(grep -lE "^version = \"$o\"|version = \"$o\", path = " Cargo.toml crates/*/Cargo.toml services/*/Cargo.toml \
  apps/desktop/src-tauri/Cargo.toml 2>/dev/null || true)
grep -qE "^    \"version\": \"$o\"$" services/control-plane/openapi.json && left="$left openapi.json"
grep -qE "^    \"version\": \"$o\"$" services/gateway/openapi.json && left="$left gateway/openapi.json"
grep -qE "^  \"version\": \"$o\",$" integrations/claude-code/.claude-plugin/plugin.json && left="$left plugin.json"
grep -qE "^const LATEST = \"$o\";$" apps/docs/src/site.ts && left="$left site.ts"
[ -z "${left// }" ] || { echo "still $old in: $left" >&2; exit 1; }
echo "$old -> $new"
