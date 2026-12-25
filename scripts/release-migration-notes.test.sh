#!/usr/bin/env bash
# The "Database migrations" section of the release notes, on a small repository and a stand-in for `gh`.
set -euo pipefail
script="$(cd "$(dirname "$0")" && pwd)/release-migration-notes.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
fail=0
has() { grep -qF -- "$1" "$tmp/notes.md" || { echo "release-migration-notes: missing: $1"; fail=1; }; }

export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.com GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.com
git init -q -b main "$tmp/repo"
cd "$tmp/repo"
add() { echo "-- $1" >"m/$1" && git add m && git commit -qm "$1" && git rev-parse HEAD; }
mkdir m
add 0001_first.sql >/dev/null
git tag v1
one="$(add 0002_with_note.sql)"
# A branch that merges main and gives its migration a new number in the merge commit.
git checkout -qb feature v1
add 0002_renumbered.sql >/dev/null
git merge -q --no-commit main >/dev/null 2>&1
git mv m/0002_renumbered.sql m/0003_renumbered.sql
echo "-- rewritten for its new number" >m/0003_renumbered.sql
git add m
git commit -qm "Merge main"
git checkout -q main
git merge -q --no-ff -m "Merge pull request #12" feature
two="$(git rev-parse HEAD)"
add 0004_refused_commit.sql >/dev/null
three="$(add 0005_refused_pull.sql)"

mkdir "$tmp/bin"
cat >"$tmp/bin/gh" <<GH
#!/usr/bin/env bash
case "\$2" in
  repos/o/r/commits/$one/pulls) echo 11 ;;
  repos/o/r/commits/$two/pulls) echo 12 ;;
  repos/o/r/commits/$three/pulls) echo 13 ;;
  repos/o/r/pulls/11) printf '## Database migrations\nOnline, takes seconds.\n## Other\nno\n' ;;
  repos/o/r/pulls/12) echo 'No section here.' ;;
  *) echo '{"message":"refused","status":"422"}'; exit 1 ;;
esac
GH
chmod +x "$tmp/bin/gh"

echo "# v2" >"$tmp/notes.md"
PATH="$tmp/bin:$PATH" MIGRATIONS_DIR=m "$script" "$tmp/notes.md" v1 main o/r \
  || { echo "release-migration-notes: stopped instead of naming the files"; fail=1; }
has 'This release adds 4 database migration(s).'
has '- `0002_with_note.sql` ([#11](https://github.com/o/r/pull/11)): Online, takes seconds.'
has '- `0003_renumbered.sql` ([#12](https://github.com/o/r/pull/12)): runs at start-up; its pull request has no downtime note.'
has '- `0004_refused_commit.sql`'
has '- `0005_refused_pull.sql` ([#13](https://github.com/o/r/pull/13)): runs at start-up'

echo "# v2" >"$tmp/notes.md"
PATH="$tmp/bin:$PATH" MIGRATIONS_DIR=m "$script" "$tmp/notes.md" main main o/r
[ "$(cat "$tmp/notes.md")" = "# v2" ] || { echo "release-migration-notes: a release with no migration got a section"; fail=1; }

[ "$fail" = 0 ] && echo "release-migration-notes: ok"
exit "$fail"
