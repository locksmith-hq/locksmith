#!/usr/bin/env bash
# Set the release version everywhere it is written down:
#   scripts/set-version.sh 0.1.0-beta.4
# [workspace.package] in Cargo.toml, the crates that pin a sibling by version, the desktop app, the OpenAPI contract,
# the Claude Code plugin, and both lockfiles. The cut-release workflow runs it; it is also fine by hand.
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
sed -i.bak -E "s/^    \"version\": \"$o\"$/    \"version\": \"$new\"/" services/control-plane/openapi.json
sed -i.bak -E "s/^  \"version\": \"$o\",$/  \"version\": \"$new\",/" integrations/claude-code/.claude-plugin/plugin.json
find crates services apps integrations -name '*.bak' -delete
rm -f services/control-plane/openapi.json.bak

# Lockfiles: cargo rewrites the versions of workspace members (no network needed beyond what is cached).
cargo metadata --format-version 1 >/dev/null
(cd apps/desktop/src-tauri && cargo metadata --format-version 1 >/dev/null)

# Only the lines this script rewrites: a third-party dependency may share the number.
left=$(grep -lE "^version = \"$o\"|version = \"$o\", path = " Cargo.toml crates/*/Cargo.toml services/*/Cargo.toml \
  apps/desktop/src-tauri/Cargo.toml 2>/dev/null || true)
grep -qE "^    \"version\": \"$o\"$" services/control-plane/openapi.json && left="$left openapi.json"
grep -qE "^  \"version\": \"$o\",$" integrations/claude-code/.claude-plugin/plugin.json && left="$left plugin.json"
[ -z "${left// }" ] || { echo "still $old in: $left" >&2; exit 1; }
echo "$old -> $new"
