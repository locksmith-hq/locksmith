#!/usr/bin/env bash
# Smoke test of the self-hosted bundle (infra/docker/compose.yaml): start it from a folder holding only compose.yaml
# and .env, as a user would, then check the server, the setup link, the gateway and sign-in.
#   scripts/bundle-smoke.sh [--e2e] [version]   (default: smoke; the images ghcr.io/locksmith-hq/locksmith{,-keycloak}:
#                                                <version> must exist locally)
# With --e2e it then runs the `selfhost` Playwright project (tests/playwright/ui/selfhost) against the running bundle
# (Playwright and Chromium must be installed: npm ci, npx playwright install chromium).
set -euo pipefail

E2E=0
if [ "${1:-}" = --e2e ]; then E2E=1; shift; fi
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

# Healthy is not ready: the sign-in server answers 503 while it finishes starting.
# Wait up to two minutes for each URL to answer 200, then check what it says.
wait_ok() {
  for _ in $(seq 1 40); do
    curl -fsS "$1" >/dev/null 2>&1 && return 0
    sleep 3
  done
  return 1
}
wait_ok http://localhost:8080/readyz || fail "server /readyz"
wait_ok http://localhost:8081/healthz || fail "gateway /healthz"
# MCP clients find the sign-in from the gateway alone (OAuth discovery, RFC 9728).
curl -fsS http://localhost:8081/.well-known/oauth-protected-resource/mcp \
  | grep -q '"authorization_servers":\["http://localhost:8080/v1/oauth"\]' || fail "the gateway's OAuth discovery for MCP clients"
DISCOVERY=http://localhost:8180/realms/locksmith/.well-known/openid-configuration
wait_ok "$DISCOVERY" || fail "sign-in discovery"
curl -fsS http://localhost:8080/config.json | grep -q '"oidcIssuer":"http://localhost:8180/realms/locksmith"' \
  || fail "the console's sign-in settings"
curl -fsS "$DISCOVERY" | grep -q '"issuer"' || fail "sign-in discovery"
SETUP_LINK="$(compose logs --no-log-prefix locksmith 2>&1 | grep -o 'http://[^ ]*/#/setup/[A-Za-z0-9_-]*' | tail -n1 || true)"
[ -n "$SETUP_LINK" ] || fail "no setup link in the server's logs"
"$ROOT/scripts/db-roles-check.sh" "${PROJECT}_default" postgres || fail "a database role logs in with its public password"

if [ "$E2E" = 1 ]; then
  (cd "$ROOT/tests/playwright" && E2E_STACK=selfhost SELFHOST_URL=http://localhost:8080 SETUP_LINK="$SETUP_LINK" \
    npx playwright test) || fail "the browser test failed"
fi

echo "bundle smoke test passed"
