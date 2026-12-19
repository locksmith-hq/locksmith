#!/usr/bin/env bash
# Playwright end-to-end tests on the dev stack (tests/playwright, E2E_STACK=dev: every project of the stack, `web`,
# `mobile`, `api` and `gateway`). Real services from compose: Postgres, OpenBao, the core, Valkey, Keycloak and
# mailpit; the Rust API (`locksmith-api`, :8080) started here, with Keycloak sign-in and the dev-only org header (honoured
# only on a request without a token, so the console's sign-in is unchanged), and the gateway the API calls (:8090).
# Playwright starts the console's dev server; the gateway tests start their own gateways (the binary built here) and the
# fakes of what we do not run in production (upstream services over HTTPS from the local CA of
# tests/playwright/stacks/mock-tls.sh, MCP SDK agents).
# Dev-only values from .env.example.
# Usage: scripts/e2e-dev.sh [playwright args...]   (`just e2e`, `just e2e dev --project=gateway`)
#        scripts/e2e-dev.sh --prepare              (`just e2e-prepare`: fetch and build everything, run nothing)
# After one --prepare (or one run) online, a run needs no network: each compose image is rebuilt only when its own
# inputs change (a hash of them is the image's dev.locksmith.inputs label), and every download is cached.
set -euo pipefail
prepare=0
if [ "${1:-}" = "--prepare" ]; then
  prepare=1
  shift
fi
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
logs="$root/target/e2e-dev"
mkdir -p "$logs"
compose=(docker compose -f infra/compose/compose.yaml --env-file infra/compose/.env.example --profile auth)
images=(core keycloak)
# shellcheck source=scripts/e2e-images.sh
. "$root/scripts/e2e-images.sh"
"${compose[@]}" up -d --wait --pull missing postgres openbao core valkey keycloak mailpit
bash tests/playwright/stacks/mock-tls.sh

set -a
# shellcheck disable=SC1091
. infra/compose/.env.example
set +a
pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT

wait_for() { # url name log
  for _ in $(seq 1 180); do
    curl -sf -o /dev/null "$1" && return 0
    sleep 1
  done
  echo "e2e-dev: $2 did not come up; last lines of $3:" >&2
  tail -n 40 "$3" >&2
  return 1
}

cargo build -q -p ls-control-plane --bin locksmith-api -p ls-gateway --bin locksmith-gateway
target="${CARGO_TARGET_DIR:-$root/target}"
export LOCKSMITH_GATEWAY_BIN="$target/debug/locksmith-gateway"
# The console imports the built design system and API client (turbo replays its cache when nothing changed).
npx turbo run build --filter=@locksmith/web^... --output-logs=errors-only >"$logs/build.log" 2>&1 || {
  tail -n 40 "$logs/build.log" >&2
  exit 1
}
if [ "$prepare" = 1 ]; then
  (cd tests/playwright && npx playwright install chromium)
  echo "e2e-dev: ready; runs need no network until an image's inputs or a dependency change" >&2
  exit 0
fi
# The API's own email (sign-in codes, notifications) goes to mailpit too, where tests read it. Dev auth lets the
# fixtures make a workspace per test (fixtures/workspace.ts).
LOCKSMITH_DEV_AUTH=1 LOCKSMITH_ALLOW_DEV_AUTH=1 LOCKSMITH_BIND=127.0.0.1:8080 LOCKSMITH_MCP_RESOURCE_URL=http://127.0.0.1:8080/mcp \
  LOCKSMITH_CORE_URL="http://127.0.0.1:${LOCKSMITH_CORE_PORT}" \
  SMTP_HOST=127.0.0.1 SMTP_PORT=1025 SMTP_FROM=locksmith@locksmith.test \
  "$target/debug/locksmith-api" >"$logs/control-plane.log" 2>&1 &
pids+=($!)
wait_for http://127.0.0.1:8080/readyz "the Rust API" "$logs/control-plane.log"
# The gateway the API itself calls (LOCKSMITH_GATEWAY_URL, :8090): it checks an MCP server before the API saves it and
# seals share links. Set up like the fixtures' gateways (fixtures/gateways.ts) so it reaches the HTTPS mocks.
bundle="${LOCKSMITH_DEV_MOCK_TLS:-$HOME/.locksmith-dev/mock-tls}/bundle.pem"
gateway_env=(LOCKSMITH_GATEWAY_ORG_MODE=token LOCKSMITH_INSTALL=single LOCKSMITH_GATEWAY_INTERNAL_HOSTS=127.0.0.1
  LOCKSMITH_GATEWAY_SHORT_LIVED_STORE_URL="redis://127.0.0.1:${E2E_VALKEY_PORT:-6379}"
  LOCKSMITH_GATEWAY_SHORT_LIVED_STORE_KEY="$(openssl rand -hex 32)"
  LOCKSMITH_GATEWAY_MCP_ALLOWED_HOSTS="${LOCKSMITH_GATEWAY_BIND:?}" LOCKSMITH_GATEWAY_MCP_STATELESS=true)
if [ "$(uname)" = Linux ] && [ -r "$bundle" ]; then gateway_env+=(SSL_CERT_FILE="$bundle"); fi
env "${gateway_env[@]}" "$LOCKSMITH_GATEWAY_BIN" >"$logs/gateway.log" 2>&1 &
gateway_pid=$!
pids+=("$gateway_pid")
wait_for "$LOCKSMITH_GATEWAY_URL/readyz" "the API's gateway" "$logs/gateway.log"
# Another gateway already on :8090 would answer readyz while ours has exited on the taken port.
if ! kill -0 "$gateway_pid" 2>/dev/null; then
  echo "e2e-dev: the API's gateway exited (is :8090 already in use?)" >&2
  tail -n 40 "$logs/gateway.log" >&2
  exit 1
fi

cd tests/playwright
E2E_STACK=dev npx playwright test "$@"
