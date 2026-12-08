#!/usr/bin/env bash
# Smoke test of the self-hosted bundle (infra/docker/compose.yaml): start it from a folder holding only compose.yaml
# and .env, as a user would, then check the server, the setup link, the gateway and sign-in.
#   scripts/bundle-smoke.sh [version]      (default: smoke; the images ghcr.io/locksmith-hq/locksmith{,-keycloak}:<version>
#                                           must exist locally)
set -euo pipefail

VERSION="${1:-smoke}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIR="$(mktemp -d)"
PROJECT="ls-bundle-$$"
cp "$ROOT/infra/docker/compose.yaml" "$DIR/compose.yaml"
{
  echo "POSTGRES_PASSWORD=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
  echo "LOCKSMITH_VERSION=$VERSION"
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

compose up -d --quiet-pull
for _ in $(seq 1 120); do
  healthy=$(compose ps --format '{{.Service}} {{.Health}}' | grep -c ' healthy$' || true)
  [ "$healthy" -ge 4 ] && break
  sleep 3
done
[ "$healthy" -ge 4 ] || fail "not every service became healthy"

curl -fsS http://localhost:8080/readyz >/dev/null || fail "server /readyz"
curl -fsS http://localhost:8080/config.json | grep -q '"oidcIssuer":"http://localhost:8180/realms/locksmith"' \
  || fail "the console's sign-in settings"
curl -fsS http://localhost:8081/healthz >/dev/null || fail "gateway /healthz"
curl -fsS http://localhost:8180/realms/locksmith/.well-known/openid-configuration | grep -q '"issuer"' \
  || fail "sign-in discovery"
compose logs locksmith 2>&1 | grep -q '/#/setup/' || fail "no setup link in the server's logs"

echo "bundle smoke test passed"
