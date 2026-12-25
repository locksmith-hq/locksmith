#!/usr/bin/env bash
# Upgrade test of the self-hosted bundle (infra/docker/compose.yaml): install the previous release, save a secret,
# switch the same volumes to the new images, and check that everything made before still works.
#   scripts/upgrade-smoke.sh --from <version> --to <tag> [--from-compose <file>] [--version-only]
#     --from          the release installed first (image tag, `v` prefix optional: v1.4.0 and 1.4.0 are the same)
#     --to            the images upgraded to (default: smoke, as the `image` workflow builds them)
#     --from-compose  the compose.yaml published with --from (default: this checkout's); the upgrade then copies
#                     this checkout's compose.yaml over it, as the upgrade docs tell a user to
#     --version-only  change only LOCKSMITH_VERSION and keep the old compose.yaml, the other way a user upgrades
# Steps: 1. the old release starts and the `upgrade-before` Playwright project makes the owner (setup link), a
# project, an environment and a secret with a random value, and an invite; 2. the new images start on the same
# volumes: the database is migrated, no newer-schema error, the key files in /data/keys are unchanged, and the
# `upgrade-after` project signs the owner in again, reads the secret's value back and answers the invites, and no
# database role logs in with its public development password; 3. the old release again must refuse to start on the
# newer schema (only when the new release added a migration).
# Needs Docker, and Playwright with Chromium (npm ci, npx playwright install chromium).
set -euo pipefail

FROM=""
TO=smoke
FROM_COMPOSE=""
VERSION_ONLY=0
while [ $# -gt 0 ]; do
  case "$1" in
    --from) FROM="${2:?--from needs a version}"; shift 2 ;;
    --to) TO="${2:?--to needs a tag}"; shift 2 ;;
    --from-compose) FROM_COMPOSE="${2:?--from-compose needs a file}"; shift 2 ;;
    --version-only) VERSION_ONLY=1; shift ;;
    *) echo "usage: $0 --from <version> [--to <tag>] [--from-compose <file>] [--version-only]" >&2; exit 2 ;;
  esac
done
[ -n "$FROM" ] || { echo "usage: $0 --from <version> [--to <tag>] [--from-compose <file>] [--version-only]" >&2; exit 2; }
if [ "$VERSION_ONLY" = 1 ] && [ -z "$FROM_COMPOSE" ]; then
  echo "--version-only needs --from-compose <the old release's compose.yaml>: the default is this checkout's file" >&2
  exit 2
fi
# Release tags are vX.Y.Z; their images are tagged X.Y.Z.
FROM="${FROM#v}"
TO="${TO#v}"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIR="$(mktemp -d)"
PROJECT="ls-upgrade-$$"
NEW_COMPOSE="$ROOT/infra/docker/compose.yaml"
OLD_COMPOSE="${FROM_COMPOSE:-$NEW_COMPOSE}"
cp "$OLD_COMPOSE" "$DIR/compose.yaml"
{
  echo "POSTGRES_PASSWORD=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
  echo "LOCKSMITH_VERSION=$FROM"
  # Sharing a saved secret by link (how the after spec reads its value) has the server call the gateway at this
  # address, which must be reachable from the locksmith container (apps/docs/content/self-hosting/settings.md).
  echo "LOCKSMITH_GATEWAY_URL=http://gateway:8081"
} > "$DIR/.env"
compose() { docker compose -p "$PROJECT" --project-directory "$DIR" -f "$DIR/compose.yaml" "$@"; }

cleanup() {
  status=$?
  if [ "$status" -ne 0 ]; then compose logs --tail 60 >&2 || true; fi
  compose down -v >/dev/null 2>&1 || true
  rm -rf "$DIR"
  exit "$status"
}
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
step() { echo "--- $*"; }

# Every service healthy, then each URL answering 200 (healthy is not ready: sign-in answers 503 while it starts).
wait_ok() {
  for _ in $(seq 1 40); do
    curl -fsS "$1" >/dev/null 2>&1 && return 0
    sleep 3
  done
  return 1
}
wait_up() {
  local healthy=0
  for _ in $(seq 1 120); do
    healthy=$(compose ps --format '{{.Service}} {{.Health}}' | grep -c ' healthy$' || true)
    [ "$healthy" -ge 4 ] && break
    sleep 3
  done
  [ "$healthy" -ge 4 ] || fail "not every service became healthy ($1)"
  wait_ok http://localhost:8080/readyz || fail "server /readyz ($1)"
  wait_ok http://localhost:8081/healthz || fail "gateway /healthz ($1)"
  wait_ok http://localhost:8180/realms/locksmith/.well-known/openid-configuration || fail "sign-in discovery ($1)"
}
set_version() { sed -i "s/^LOCKSMITH_VERSION=.*/LOCKSMITH_VERSION=$1/" "$DIR/.env"; }
# The newest migration applied to the database.
migration() {
  compose exec -T postgres psql -U locksmith -d locksmith -tAc \
    "SELECT coalesce(max(version), 0) FROM _sqlx_migrations WHERE success" | tr -d '[:space:]'
}
# A sha256 per file under /data/keys, read through a helper container (the server's image has no shell): the bundle's
# own Postgres image, already pulled. Written to a file, never printed.
key_hashes() {
  docker run --rm -v "${PROJECT}_data:/data:ro" --entrypoint sh "$(compose config --images | grep -m1 '^postgres:')" \
    -c 'cd /data/keys && find . -type f | sort | xargs sha256sum' > "$1"
}
playwright() {
  (cd "$ROOT/tests/playwright" && E2E_STACK=upgrade SELFHOST_URL=http://localhost:8080 UPGRADE_STATE="$DIR/made.json" \
    UPGRADE_SECRET_VALUE="$SECRET_VALUE" npx playwright test "$@")
}
# A random value, only in this process's environment and the browser tests': never echoed or written to a file.
SECRET_VALUE="upgrade-$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')"

step "1. install $FROM"
compose up -d --quiet-pull
wait_up "$FROM"
SETUP_LINK="$(compose logs --no-log-prefix locksmith 2>&1 | grep -o 'http://[^ ]*/#/setup/[A-Za-z0-9_-]*' | tail -n1 || true)"
[ -n "$SETUP_LINK" ] || fail "no setup link in the server's logs"
SETUP_LINK="$SETUP_LINK" playwright --project=upgrade-before || fail "the before test failed on $FROM"
before_migration="$(migration)"
key_hashes "$DIR/keys-before"
[ -s "$DIR/keys-before" ] || fail "no key files in /data/keys after the install"
echo "installed $FROM: database at migration $before_migration, $(wc -l < "$DIR/keys-before") key files"

step "2. upgrade to $TO"
[ "$VERSION_ONLY" = 1 ] || cp "$NEW_COMPOSE" "$DIR/compose.yaml"
set_version "$TO"
compose up -d --quiet-pull
wait_up "$TO"
after_migration="$(migration)"
echo "upgraded to $TO: database at migration $after_migration"
[ "$after_migration" -ge "$before_migration" ] || fail "database went back: $before_migration -> $after_migration"
if [ "$TO" = smoke ]; then
  # Built from this checkout: every migration it carries must be applied.
  newest="$(find "$ROOT/services/control-plane/migrations" -name '[0-9]*.sql' -printf '%f\n' | sort | tail -n1)"
  newest=$((10#${newest%%_*}))
  [ "$after_migration" -eq "$newest" ] || fail "database at migration $after_migration, not $newest"
fi
# The public development passwords an earlier release left on the roles are gone after the upgrade (gap C-7).
"$ROOT/scripts/db-roles-check.sh" "${PROJECT}_default" postgres || fail "a database role still logs in with its public password"
logs="$(compose logs --no-log-prefix locksmith 2>&1)"
if grep -q 'cannot start\|a newer Locksmith ran against this database\|migrations failed' <<<"$logs"; then
  fail "the server logged a start or migration error after the upgrade"
fi
key_hashes "$DIR/keys-after"
# Every key file of the install is still there, byte for byte (a release may add a new one).
changed="$(comm -23 <(sort "$DIR/keys-before") <(sort "$DIR/keys-after") | awk '{print $2}')"
# File names only: the hashes stay in the files.
[ -z "$changed" ] || fail "key files in /data/keys changed or went missing during the upgrade: ${changed//$'\n'/ }"
playwright --project=upgrade-after || fail "the after test failed on $TO"

step "3. downgrade to $FROM (must be refused when $TO added migrations)"
cp "$OLD_COMPOSE" "$DIR/compose.yaml"
set_version "$FROM"
# Only the server: the gateway waits for it to be healthy, which it must not become.
# The old file may not know a service that holds the port now, so what it does not name goes first.
compose up -d --remove-orphans --no-deps locksmith
refused=0
started=0
for _ in $(seq 1 30); do
  if grep -qF 'a newer Locksmith ran against this database' <<<"$(compose logs --no-log-prefix locksmith 2>&1)"; then
    refused=1
    break
  fi
  if curl -fsS http://localhost:8080/readyz >/dev/null 2>&1; then
    started=1
    break
  fi
  sleep 3
done
if [ "$after_migration" -gt "$before_migration" ]; then
  [ "$started" = 0 ] || fail "$FROM started on a database migrated by $TO"
  [ "$refused" = 1 ] || fail "$FROM did not refuse the newer schema with its message"
  echo "downgrade refused: the database is at migration $after_migration, $FROM knows up to $before_migration"
elif [ "$started" = 1 ]; then
  echo "note: $TO added no migration, so $FROM starts again on the same database"
else
  fail "$FROM neither started nor refused on a database at its own migration"
fi

echo "upgrade smoke test passed: $FROM -> $TO"
