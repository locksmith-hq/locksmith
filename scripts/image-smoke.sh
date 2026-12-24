#!/usr/bin/env bash
# Smoke test of the self-hosted image: start it the way the README tells a user to (a Postgres and one container with
# a data volume, next to Valkey on its loopback), then check the API, the console, the gateway, that a restart reuses the keys it made,
# that no database role logs in with its public development password, and that a DATABASE_URL using one is refused.
#   scripts/image-smoke.sh [image]        (default: locksmith:smoke)
set -euo pipefail

IMAGE="${1:-locksmith:smoke}"
RUN="ls-smoke-$$"
NET="$RUN-net"
PG="$RUN-pg"
APP="$RUN-app"
VK="$RUN-valkey"
VOL="$RUN-data"
PG_PASSWORD="smoke-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"

cleanup() {
  status=$?
  if [ "$status" -ne 0 ]; then
    echo "--- locksmith logs" >&2
    docker logs "$APP" 2>&1 | tail -n 80 >&2 || true
  fi
  docker rm -f "$APP" "$VK" "$PG" >/dev/null 2>&1 || true
  docker volume rm "$VOL" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  exit "$status"
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

docker network create "$NET" >/dev/null
docker run -d --name "$PG" --network "$NET" \
  -e POSTGRES_USER=locksmith -e POSTGRES_PASSWORD="$PG_PASSWORD" -e POSTGRES_DB=locksmith \
  postgres:18.7 >/dev/null
# Over TCP: while it sets up its data folder, the image runs a first server on the socket only, then restarts it.
for _ in $(seq 1 60); do
  docker exec "$PG" pg_isready -h 127.0.0.1 -U locksmith -d locksmith >/dev/null 2>&1 && break
  sleep 1
done
docker exec "$PG" pg_isready -h 127.0.0.1 -U locksmith -d locksmith >/dev/null || fail "postgres did not start"
# Valkey owns the network the server joins (as in the bundle), so the ports are published here.
docker run -d --name "$VK" --network "$NET" -p 127.0.0.1::8080 -p 127.0.0.1::8081 \
  "$(sed -n 's/^ *image: \(valkey\/valkey:.*\)$/\1/p' "$(dirname "$0")/../infra/docker/compose.yaml")" \
  valkey-server --bind 127.0.0.1 --appendonly yes --appendfsync always --save "" >/dev/null
for _ in $(seq 1 30); do
  docker exec "$VK" valkey-cli ping >/dev/null 2>&1 && break
  sleep 1
done
docker exec "$VK" valkey-cli ping >/dev/null || fail "valkey did not start"

# Only the owner URL, as the README says: the server gives locksmith_app a password of its own from /data.
start() {
  docker run -d --name "$APP" --network "container:$VK" -v "$VOL:/data" \
    -e DATABASE_OWNER_URL="postgres://locksmith:$PG_PASSWORD@$PG:5432/locksmith" \
    "$IMAGE" >/dev/null
  API="http://$(docker port "$VK" 8080 | head -n1)"
  GW="http://$(docker port "$VK" 8081 | head -n1)"
  for _ in $(seq 1 90); do
    [ "$(docker inspect -f '{{.State.Health.Status}}' "$APP")" = healthy ] && return 0
    [ "$(docker inspect -f '{{.State.Running}}' "$APP")" = true ] || fail "the container exited"
    sleep 2
  done
  fail "the container never became healthy"
}

check() {
  curl -fsS "$API/readyz" >/dev/null || fail "/readyz"
  curl -fsS "$API/" | grep -qi '<!doctype html' || fail "the console page"
  curl -fsS "$API/config.json" | grep -q '"apiUrl"' || fail "/config.json"
  curl -fsS "$GW/healthz" >/dev/null || fail "gateway /healthz"
  docker exec "$APP" /usr/local/bin/locksmith version >/dev/null || fail "locksmith version"
}

# The whole log first: `docker logs | grep -q` fails under pipefail when grep stops early (SIGPIPE).
logs_have() { local l; l="$(docker logs "$APP" 2>&1)"; grep -qF -- "$1" <<<"$l"; }

start
check
first_key="$(curl -fsS "$API/config.json" | sed -n 's/.*"sealVerifyingKey":"\([^"]*\)".*/\1/p')"
[ -n "$first_key" ] || fail "no seal verifying key in /config.json"
logs_have 'local-kek' || fail "the first start did not report the keys it made"
logs_have '/#/setup/' || fail "the first start printed no setup link"

docker rm -f "$APP" >/dev/null
start
check
second_key="$(curl -fsS "$API/config.json" | sed -n 's/.*"sealVerifyingKey":"\([^"]*\)".*/\1/p')"
[ "$first_key" = "$second_key" ] || fail "the restart made new keys instead of reusing /data"
if logs_have 'local-kek'; then fail "the restart made keys again"; fi

"$(dirname "$0")/db-roles-check.sh" "$NET" "$PG" || fail "a database role logs in with its public password"

# An operator's own DATABASE_URL with the public app password: the server must not start.
docker rm -f "$APP" >/dev/null
docker exec "$PG" psql -U locksmith -d locksmith -qc "ALTER ROLE locksmith_app PASSWORD 'locksmith-app-dev-only'" >/dev/null
docker run -d --name "$APP" --network "container:$VK" -v "$VOL:/data" \
  -e DATABASE_URL="postgres://locksmith_app:locksmith-app-dev-only@$PG:5432/locksmith" "$IMAGE" >/dev/null
for _ in $(seq 1 30); do
  [ "$(docker inspect -f '{{.State.Running}}' "$APP")" = true ] || break
  sleep 1
done
[ "$(docker inspect -f '{{.State.Running}}' "$APP")" = false ] || fail "the server started with a public app password"
logs_have 'still logs in with the development password' || fail "the refusal did not say why"

echo "image smoke test passed"
