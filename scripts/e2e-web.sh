#!/usr/bin/env bash
# Playwright end-to-end tests on the dev stack (tests/playwright, E2E_STACK=dev: the `web`, `mobile` and `api`
# projects; the `gateway` project has its own stack, scripts/e2e-agents.sh) against the local stack: Postgres, OpenBao, the core service and Keycloak from compose, plus the
# Rust API (`locksmith-api`, :8080) started here. Playwright starts the console's dev server, which sends every /v1
# call to the API. Dev-only values from .env.example.
# Usage: scripts/e2e-web.sh [playwright args...]   (`just e2e-web`)
#        scripts/e2e-web.sh --prepare              (`just e2e-web-prepare`: fetch and build everything, run nothing)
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
logs="$root/target/e2e-web"
mkdir -p "$logs"
compose=(docker compose -f infra/compose/compose.yaml --env-file infra/compose/.env.example --profile auth)
if [ -z "${CREW_EXTRA_CA:-}" ] && [ -r "${SSL_CERT_FILE:-}" ] && [ -f "${SSL_CERT_FILE:-}" ]; then export CREW_EXTRA_CA="$SSL_CERT_FILE"; fi
# The core image's build secret defaults to /dev/null, which compose's bake builder refuses to read without a
# privilege flag; an empty file of our own needs none.
if [ -z "${CREW_EXTRA_CA:-}" ]; then
  : >"$logs/no-extra-ca.pem"
  export CREW_EXTRA_CA="$logs/no-extra-ca.pem"
fi

# A hash of the files an image is built from (tracked and untracked, as they are on disk now).
inputs_hash() {
  git ls-files -z -c -o --exclude-standard -- "$@" | xargs -0 sha256sum 2>/dev/null | sha256sum | cut -c1-16
}
export CORE_INPUTS_HASH KEYCLOAK_INPUTS_HASH
CORE_INPUTS_HASH="$(inputs_hash Cargo.toml Cargo.lock rust-toolchain.toml crates services tests/e2e docs/schemas)"
KEYCLOAK_INPUTS_HASH="$(inputs_hash infra/compose/keycloak package-lock.json ':(glob)**/package.json' apps/keycloak-theme design-system)"
# Rebuild an image only when its inputs changed since it was built: a core image left from an older checkout would
# lack routes this tree serves, and an unchanged one needs no rebuild (and no network).
stale=()
for svc in core keycloak; do
  want="CORE_INPUTS_HASH"
  [ "$svc" = keycloak ] && want="KEYCLOAK_INPUTS_HASH"
  # Image names from infra/compose/compose.yaml.
  have="$(docker image inspect -f '{{index .Config.Labels "dev.locksmith.inputs"}}' "locksmith-dev/$svc" 2>/dev/null || true)"
  [ "$have" = "${!want}" ] || stale+=("$svc")
done
# E2E_IMAGE_REGISTRY (CI: ghcr.io/<owner>/locksmith-dev): images already built for these exact inputs are pulled
# instead of rebuilt, tagged <registry>-<svc>:<inputs hash>. The Keycloak build fetches its theme tooling from Maven
# Central, which answers 429 now and then, so most runs then never reach it. E2E_IMAGE_PUSH=1 (main and the nightly)
# pushes what was built here for later runs.
if [ -n "${E2E_IMAGE_REGISTRY:-}" ] && [ ${#stale[@]} -gt 0 ]; then
  left=()
  for svc in "${stale[@]}"; do
    want="CORE_INPUTS_HASH"
    [ "$svc" = keycloak ] && want="KEYCLOAK_INPUTS_HASH"
    ref="$E2E_IMAGE_REGISTRY-$svc:${!want}"
    if docker pull -q "$ref" >/dev/null 2>&1 \
      && [ "$(docker image inspect -f '{{index .Config.Labels "dev.locksmith.inputs"}}' "$ref")" = "${!want}" ]; then
      docker tag "$ref" "locksmith-dev/$svc"
      echo "e2e-web: $svc from $ref" >&2
    else
      left+=("$svc")
    fi
  done
  stale=(${left[@]+"${left[@]}"})
fi
if [ ${#stale[@]} -gt 0 ]; then
  echo "e2e-web: building ${stale[*]} (inputs changed)" >&2
  "${compose[@]}" build "${stale[@]}"
  if [ -n "${E2E_IMAGE_REGISTRY:-}" ] && [ "${E2E_IMAGE_PUSH:-}" = 1 ]; then
    for svc in "${stale[@]}"; do
      want="CORE_INPUTS_HASH"
      [ "$svc" = keycloak ] && want="KEYCLOAK_INPUTS_HASH"
      ref="$E2E_IMAGE_REGISTRY-$svc:${!want}"
      docker tag "locksmith-dev/$svc" "$ref"
      docker push -q "$ref" >/dev/null && echo "e2e-web: pushed $ref" >&2 || echo "e2e-web: could not push $ref (the run goes on)" >&2
    done
  fi
fi
# The other images are pulled only when missing, so an offline run uses the ones already here.
"${compose[@]}" up -d --wait --pull missing postgres openbao core keycloak mailpit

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
  echo "e2e-web: $2 did not come up; last lines of $3:" >&2
  tail -n 40 "$3" >&2
  return 1
}

cargo build -q -p ls-control-plane --bin locksmith-api
# The console imports the built design system and API client (turbo replays its cache when nothing changed).
npx turbo run build --filter=@locksmith/web^... --output-logs=errors-only >"$logs/build.log" 2>&1 || {
  tail -n 40 "$logs/build.log" >&2
  exit 1
}
if [ "$prepare" = 1 ]; then
  (cd tests/playwright && npx playwright install chromium)
  echo "e2e-web: ready; runs need no network until an image's inputs or a dependency change" >&2
  exit 0
fi
# The API's own email (sign-in codes, notifications) goes to mailpit too, where tests read it.
LOCKSMITH_BIND=127.0.0.1:8080 LOCKSMITH_MCP_RESOURCE_URL=http://127.0.0.1:8080/mcp \
  LOCKSMITH_CORE_URL="http://127.0.0.1:${LOCKSMITH_CORE_PORT}" \
  SMTP_HOST=127.0.0.1 SMTP_PORT=1025 SMTP_FROM=locksmith@locksmith.test \
  target/debug/locksmith-api >"$logs/control-plane.log" 2>&1 &
pids+=($!)
wait_for http://127.0.0.1:8080/readyz "the Rust API" "$logs/control-plane.log"

cd tests/playwright
E2E_STACK=dev npx playwright test "$@"
