#!/usr/bin/env bash
# Checks that the design diagrams (docs/architecture*.html) still match the code. Fails when:
#   1. a table created by a migration is drawn on no schema page (`<!-- Table: public.<name> -->`), or a schema page
#      draws a table that no migration creates (or that a later migration drops or renames);
#   2. a code unit (a folder under crates/, services/, apps/, packages/ or integrations/) is named in no diagram and
#      is not listed in docs/architecture-undrawn.txt with a reason; or that list names a folder that is gone;
#   3. a diagram names a code path that does not exist;
#   4. a schema page is missing from the tab row of another schema page.
# Fix the diagram in the same PR as the code (see the "How to update" comment at the top of each page).
set -euo pipefail

cd "$(dirname "$0")/.."
fail=0
err() { echo "diagram-check: $*" >&2; fail=1; }

diagrams=(docs/architecture*.html)
schema_pages=(docs/architecture-database-schema.html docs/architecture-schema-*.html)
undrawn=docs/architecture-undrawn.txt
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# --- 1. Tables ----------------------------------------------------------------------------------------------------
# Comments are stripped first, so a commented-out statement does not count.
sed -e 's/--.*$//' services/control-plane/migrations/*.sql | tr 'A-Z' 'a-z' >"$tmp/sql"
grep -oE 'create table( if not exists)? ("?public"?\.)?"?[a-z_0-9]+' "$tmp/sql" | awk '{print $NF}' |
  sed -e 's/"//g' -e 's/^public\.//' | sort -u >"$tmp/created"
{
  grep -oE 'drop table( if exists)? ("?public"?\.)?"?[a-z_0-9]+' "$tmp/sql" | awk '{print $NF}' || true
  grep -oE 'alter table( if exists)? ("?public"?\.)?"?[a-z_0-9]+"? rename to' "$tmp/sql" | awk '{print $(NF-2)}' || true
} | sed -e 's/"//g' -e 's/^public\.//' | sort -u >"$tmp/gone"
{
  cat "$tmp/created"
  grep -oE 'alter table( if exists)? [^;]*rename to "?[a-z_0-9]+' "$tmp/sql" | awk '{print $NF}' | sed 's/"//g' || true
} | sort -u | comm -23 - "$tmp/gone" >"$tmp/live"
grep -ohE '<!-- Table: public\.[a-z_0-9]+ -->' "${schema_pages[@]}" | sed -E 's/.*public\.([a-z_0-9]+).*/\1/' |
  sort -u >"$tmp/drawn"

while read -r t; do err "table $t (services/control-plane/migrations) is on no schema page (docs/architecture-schema-*.html)"; done \
  < <(comm -23 "$tmp/live" "$tmp/drawn")
while read -r t; do err "a schema page draws table $t, which no migration creates (or it was dropped or renamed)"; done \
  < <(comm -13 "$tmp/live" "$tmp/drawn")

# --- 2. Code units ------------------------------------------------------------------------------------------------
cat "${diagrams[@]}" >"$tmp/all"
named() { # a unit counts as drawn when a diagram names it, or names its parent folder with /*
  grep -qE "(^|[^A-Za-z0-9_./-])$1([^A-Za-z0-9_-]|$)" "$tmp/all" || grep -qF "${1%/*}/*" "$tmp/all"
}
[ -f "$undrawn" ] || err "$undrawn is missing"
grep -vE '^\s*(#|$)' "$undrawn" 2>/dev/null | awk '{print $1}' | sort -u >"$tmp/undrawn" || true
while read -r line; do
  [ "$(echo "$line" | awk '{print NF}')" -ge 2 ] || err "$undrawn: '$line' needs a reason after the path"
done < <(grep -vE '^\s*(#|$)' "$undrawn" 2>/dev/null || true)

for d in crates/* services/* apps/* packages/* integrations/*; do
  [ -d "$d" ] || continue
  # A folder with nothing tracked in it (a leftover build output) is not a unit.
  [ -n "$(git ls-files -- "$d" | head -1)" ] || continue
  if named "$d"; then
    grep -qxF "$d" "$tmp/undrawn" && err "$d is drawn now: remove it from $undrawn"
  elif ! grep -qxF "$d" "$tmp/undrawn"; then
    err "$d is in no diagram: draw it (docs/architecture*.html) or list it in $undrawn with a reason"
  fi
done
while read -r d; do
  [ -d "$d" ] || err "$undrawn lists $d, which does not exist any more"
done <"$tmp/undrawn"

# --- 3. Dead paths ------------------------------------------------------------------------------------------------
grep -ohE '(crates|services|apps|packages|integrations|infra|scripts|tests)/[A-Za-z0-9_.*/-]*[A-Za-z0-9_*]' "$tmp/all" |
  sort -u >"$tmp/paths"
while read -r p; do
  # shellcheck disable=SC2086 # the glob in $p is meant to expand
  compgen -G "$p" >/dev/null || [ -e "$p" ] || err "a diagram names $p, which does not exist"
done <"$tmp/paths"

# --- 4. Schema tabs -----------------------------------------------------------------------------------------------
for page in "${schema_pages[@]}"; do
  for other in "${schema_pages[@]}"; do
    grep -qF "href=\"$(basename "$other")\"" "$page" || err "$page has no tab for $(basename "$other")"
  done
done

if [ "$fail" -ne 0 ]; then
  echo "diagram-check: the diagrams do not match the code (see above)" >&2
  exit 1
fi
echo "diagram-check: $(wc -l <"$tmp/live") tables and every code unit match the diagrams"
