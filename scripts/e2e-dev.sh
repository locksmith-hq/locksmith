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
#        scripts/e2e-dev.sh --up | --down          (`just e2e up`, `just e2e down`: keep the stack running between runs)
#        scripts/e2e-dev.sh --quick | --full | --review [playwright args...]   (`just e2e quick`, ...: the presets of the
#        run-e2e skill, with a short summary: the fast tier; every suite and the review walk; the walk alone)
#        scripts/e2e-dev.sh --on onprem|dev <any of the above>   (`just e2e on onprem explore`: the presets of the run-e2e
#        skill on a self-hosted install of this checkout, or on the deployed dev environment; scripts/e2e-elsewhere.sh)
#        scripts/e2e-dev.sh --look '<code>'        (`just e2e look`: a few lines of Playwright, see ui/review/look.spec.ts)
#        scripts/e2e-dev.sh --explore ['<code>']   (`just e2e explore`: the same, with Locksmith's MCP servers, agents and
#        fake outside services to build and try a new setup; without code, the tools of the MCP servers)
# While a kept stack is up, a run uses it as it is and starts in seconds. After changing Rust code: --down, then --up.
# After one --prepare (or one run) online, a run needs no network: each compose image is rebuilt only when its own
# inputs change (a hash of them is the image's dev.locksmith.inputs label), and every download is cached.
set -euo pipefail
if [ "${1:-}" = --on ]; then
  export E2E_ON="${2:?--on needs cloud, onprem or dev}"
  shift 2
fi
mode=run
case "${1:-}" in
  --prepare | --up | --down) mode="${1#--}"; shift ;;
  --quick) shift; set -- --project=web --project=mobile --project=api --grep-invert @slow "$@"; export E2E_SUMMARY=1 ;;
  --full) shift; export E2E_SUMMARY=1 E2E_REVIEW=1 ;;
  --review) shift; set -- --project=review "$@"; export E2E_SUMMARY=1 E2E_REVIEW=1 ;;
  --explore) export E2E_LOOK="${2:-}" E2E_EXPLORE=1 E2E_SUMMARY=1 E2E_REVIEW=1; set -- --project=review ;;
  --look) export E2E_LOOK="${2:?--look needs the code to run}" E2E_SUMMARY=1 E2E_REVIEW=1; set -- --project=review ;;
esac
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
logs="$root/target/e2e-dev"
mkdir -p "$logs"
kept="$logs/kept.pids" # the processes of a stack left running by --up
target="${CARGO_TARGET_DIR:-$root/target}"
# Another build of the API or the gateway to test in place of this checkout's (it takes the same settings).
api_bin="${E2E_API_BIN:-$target/debug/locksmith-api}"
export LOCKSMITH_GATEWAY_BIN="${E2E_GATEWAY_BIN:-$target/debug/locksmith-gateway}"

playwright() {
  set -a
  # shellcheck disable=SC1091
  . infra/compose/.env.example
  set +a
  cd tests/playwright
  E2E_STACK=dev npx playwright test "$@"
}
case "${E2E_ON:=cloud}" in
  cloud) ;;
  onprem | dev)
    # shellcheck source=scripts/e2e-elsewhere.sh
    . "$root/scripts/e2e-elsewhere.sh"
    exit
    ;;
  *) echo "e2e-dev: --on $E2E_ON: expected cloud, onprem or dev" >&2; exit 2 ;;
esac
stop_kept() {
  [ -f "$kept" ] || return 0
  local p
  while read -r p; do
    # The file outlives a reboot or a crash, and the system reuses numbers: stop only what is still ours.
    case "$(ps -o args= -p "$p" 2>/dev/null)" in
      *locksmith-api* | *locksmith-gateway* | *vite*) kill -- "-$p" 2>/dev/null || true ;;
    esac
  done <"$kept"
  rm -f "$kept"
}
if [ "$mode" = down ]; then
  stop_kept
  if docker info >/dev/null 2>&1; then
    docker compose --progress quiet -f infra/compose/compose.yaml --env-file infra/compose/.env.example --profile auth stop
  fi
  exit 0
fi
if [ -f "$kept" ] && curl -sf -o /dev/null http://127.0.0.1:8080/readyz && curl -sf -o /dev/null http://localhost:5173/; then
  echo "e2e-dev: using the stack that is up (stop it: scripts/e2e-dev.sh --down)" >&2
  if [ -n "$(find crates services -name '*.rs' -newer "$kept" -print -quit)" ]; then
    echo "e2e-dev: Rust files changed since it started; --down and --up to run the new code" >&2
  fi
  if [ "$mode" = run ]; then playwright "$@"; fi
  exit
fi
stop_kept
if [ -f "$logs/onprem/setup-link" ] && curl -s -o /dev/null http://127.0.0.1:8080/; then
  echo "e2e-dev: the self-hosted install has the ports; throw it away first: scripts/e2e-dev.sh --on onprem --down" >&2
  exit 1
fi
if [ "${CLAUDE_CODE_REMOTE:-}" = true ]; then
  # shellcheck source=scripts/e2e-cloud.sh
  . "$root/scripts/e2e-cloud.sh"
fi
compose=(docker compose --progress quiet -f infra/compose/compose.yaml --env-file infra/compose/.env.example --profile auth)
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
if [ "$mode" = up ]; then set -m; fi # each service in its own process group, so --down stops its children too

wait_for() { # url name log
  for _ in $(seq 1 180); do
    curl -sf -o /dev/null "$1" && return 0
    sleep 1
  done
  echo "e2e-dev: $2 did not come up; last lines of $3:" >&2
  tail -n 40 "$3" >&2
  return 1
}

cargo build -q -p ls-control-plane --bin locksmith-api -p ls-gateway --bin locksmith-gateway -p smith-cli --bin smith
# The console imports the built design system and API client (turbo replays its cache when nothing changed).
npx turbo run build --filter=@locksmith/web^... --output-logs=errors-only >"$logs/build.log" 2>&1 || {
  tail -n 40 "$logs/build.log" >&2
  exit 1
}
if [ "$mode" = prepare ]; then
  (cd tests/playwright && npx playwright install chromium)
  echo "e2e-dev: ready; runs need no network until an image's inputs or a dependency change" >&2
  exit 0
fi
# The API's own email (sign-in codes, notifications) goes to mailpit too, where tests read it. Dev auth lets the
# fixtures make a workspace per test (fixtures/workspace.ts).
LOCKSMITH_DEV_AUTH=1 LOCKSMITH_ALLOW_DEV_AUTH=1 LOCKSMITH_BIND=127.0.0.1:8080 LOCKSMITH_MCP_RESOURCE_URL=http://127.0.0.1:8080/mcp \
  LOCKSMITH_CORE_URL="http://127.0.0.1:${LOCKSMITH_CORE_PORT}" \
  SMTP_HOST=127.0.0.1 SMTP_PORT=1025 SMTP_FROM=locksmith@locksmith.test \
  "$api_bin" >"$logs/control-plane.log" 2>&1 &
api_pid=$!
pids+=("$api_pid")
wait_for http://127.0.0.1:8080/readyz "the Rust API" "$logs/control-plane.log"
# Another API already on :8080 would answer readyz while ours has exited on the taken port.
if ! kill -0 "$api_pid" 2>/dev/null; then
  echo "e2e-dev: the API exited (is :8080 already in use?)" >&2
  tail -n 40 "$logs/control-plane.log" >&2
  exit 1
fi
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

if [ "$mode" = up ]; then
  # The console, with the settings Playwright gives it (playwright.config.ts), which then reuses this server.
  (
    cd apps/web
    export VITE_API_URL=/ VITE_OIDC_ISSUER="$LOCKSMITH_OIDC_ISSUER" VITE_OIDC_CLIENT_ID=locksmith-web
    export API_PROXY=http://127.0.0.1:8080 VITE_GATEWAY_URL="$LOCKSMITH_GATEWAY_URL"
    VITE_SEAL_VERIFYING_KEY="$(tr -d '\n' <"$root/tests/playwright/stacks/dev-seal-verifying-key.b64")"
    export VITE_SEAL_VERIFYING_KEY
    exec npx vite --host localhost
  ) >"$logs/console.log" 2>&1 </dev/null &
  pids+=($!)
  wait_for http://localhost:5173/ "the console" "$logs/console.log"
  trap - EXIT
  printf '%s\n' "${pids[@]}" >"$kept"
  disown -a
  echo "e2e-dev: up. Console http://localhost:5173, API :8080, gateway :8090, mail http://127.0.0.1:8025; logs in target/e2e-dev" >&2
  exit 0
fi

playwright "$@"
