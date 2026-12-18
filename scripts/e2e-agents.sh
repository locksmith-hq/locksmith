#!/usr/bin/env bash
# Playwright tests of agents on the gateway (tests/playwright, E2E_STACK=agents: the `gateway` project). The real
# services come from compose (Postgres, OpenBao, the core, Valkey); the Rust API runs here with dev auth, so tests
# make their own workspaces through it. What we do not control is faked inside the tests: the upstream services
# (HTTPS, from the local CA of tests/playwright/stacks/mock-tls.sh) and the agents (the official MCP SDK client).
# The tests start their own gateways (fixtures/gateways.ts), configured as the hosted shared gateway.
# Usage: scripts/e2e-agents.sh [playwright args...]   (`just e2e-agents`)
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
logs="$root/target/e2e-agents"
mkdir -p "$logs"
compose=(docker compose -f infra/compose/compose.yaml --env-file infra/compose/.env.example)
if [ -z "${CREW_EXTRA_CA:-}" ]; then
  : >"$logs/no-extra-ca.pem"
  export CREW_EXTRA_CA="$logs/no-extra-ca.pem"
fi
"${compose[@]}" up -d --wait --pull missing postgres openbao core valkey

bash tests/playwright/stacks/mock-tls.sh
cargo build -q -p ls-control-plane --bin locksmith-api -p ls-gateway --bin locksmith-gateway
target="${CARGO_TARGET_DIR:-$root/target}"
export LOCKSMITH_GATEWAY_BIN="$target/debug/locksmith-gateway"

set -a
# shellcheck disable=SC1091
. infra/compose/.env.example
set +a
api_port="${E2E_API_PORT:-8080}"
export E2E_API_URL="http://127.0.0.1:$api_port"
pid=
trap '[ -n "$pid" ] && kill "$pid" 2>/dev/null || true' EXIT
# Dev auth: the tests' fixtures act in a workspace with the dev-only X-Locksmith-Dev-Org header.
LOCKSMITH_DEV_AUTH=1 LOCKSMITH_ALLOW_DEV_AUTH=1 LOCKSMITH_BIND="127.0.0.1:$api_port" \
  LOCKSMITH_MCP_RESOURCE_URL="$E2E_API_URL/mcp" LOCKSMITH_CORE_URL="http://127.0.0.1:${LOCKSMITH_CORE_PORT}" \
  "$target/debug/locksmith-api" >"$logs/control-plane.log" 2>&1 &
pid=$!
for _ in $(seq 1 120); do
  curl -sf -o /dev/null "$E2E_API_URL/readyz" && break
  sleep 1
done
curl -sf -o /dev/null "$E2E_API_URL/readyz" || {
  echo "e2e-agents: the API did not come up; last lines of $logs/control-plane.log:" >&2
  tail -n 40 "$logs/control-plane.log" >&2
  exit 1
}

cd tests/playwright
E2E_STACK=agents npx playwright test "$@"
