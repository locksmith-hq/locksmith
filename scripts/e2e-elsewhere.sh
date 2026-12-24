#!/usr/bin/env bash
# The presets of the run-e2e skill on an install other than the local cloud stack. Sourced by scripts/e2e-dev.sh for
# `--on onprem|dev`, which sets `root`, `logs`, `mode` and `playwright`. The product review runs there (its checks
# take what differs from tests/playwright/stacks/target.ts), and `--full` on `onprem` adds the access check of every API
# route; the other suites need the local stack.
#   onprem  the self-hosted bundle as a customer runs it (infra/docker/compose.yaml), from this checkout's images or a
#           release's (E2E_ONPREM_VERSION=0.1.1). --up starts it, --down throws it away with its data.
#   dev     the deployed dev environment, a cloud install. Nothing is started. It needs E2E_DEV_URL, E2E_DEV_GATEWAY_URL,
#           and E2E_DEV_EMAIL and E2E_DEV_PASSWORD of a test account there; a run deletes what it made.
# Another build of the server (as E2E_API_BIN is for the cloud stack) runs on `onprem` with E2E_SERVER_BIN=<a Linux
# binary>, in a cloud container; E2E_ONPREM_OVERRIDE names a compose file to add to the bundle's.
# shellcheck disable=SC2154 # root, logs and mode come from e2e-dev.sh

export E2E_REVIEW=1 E2E_SUMMARY=1
# The suites `--quick` names (five words, first) do not run here: it builds every saved setup instead. The other presets
# name the review themselves. What the caller added is passed on as it is.
projects=(--project=review)
case "${1:-}" in
  --project=web) shift 5; set -- -g "saved setup" "$@" ;;
  --project=review) shift ;;
  *) if [ "$E2E_ON" = onprem ]; then projects+=(--project=api); fi ;;
esac
args=("$@")
run() {
  # Where the containers reach the fake outside services, and no other machine does: Docker's own bridge on Linux;
  # Docker Desktop brings them to this machine's loopback.
  if [ "$E2E_ON" = onprem ] && [ "$(uname)" = Linux ]; then
    E2E_MOCK_BIND="$(docker network inspect bridge -f '{{(index .IPAM.Config 0).Gateway}}')"
    export E2E_MOCK_BIND
  fi
  playwright "${projects[@]}" ${args[@]+"${args[@]}"}
}

if [ "$E2E_ON" = dev ]; then
  if [ "$mode" != run ]; then echo "e2e: nothing to start or stop on dev" >&2; return 0; fi
  # Node's fetch reads the proxy settings of a sandbox only when asked to.
  if [ -n "${HTTPS_PROXY:-}" ]; then export NODE_USE_ENV_PROXY=1; fi
  run
  return
fi

export E2E_ONPREM_DIR="$logs/onprem"
name=locksmith-e2e-onprem
onprem() {
  docker compose --progress quiet -p "$name" --project-directory "$E2E_ONPREM_DIR" \
    -f "$E2E_ONPREM_DIR/compose.yaml" -f "$E2E_ONPREM_DIR/e2e.yaml" \
    ${E2E_ONPREM_OVERRIDE:+-f "$E2E_ONPREM_OVERRIDE"} "$@"
}
up() { [ -f "$E2E_ONPREM_DIR/setup-link" ] && curl -sf -o /dev/null http://localhost:8080/readyz; }

if [ "$mode" = down ]; then
  if [ -f "$E2E_ONPREM_DIR/compose.yaml" ]; then onprem down -v >/dev/null 2>&1 || true; fi
  rm -rf "$E2E_ONPREM_DIR"
  return 0
fi
if up; then
  echo "e2e: using the self-hosted install that is up (throw it away: scripts/e2e-dev.sh --on onprem --down)" >&2
  if [ "$mode" = run ]; then run; fi
  return
fi
if [ -f "$kept" ] || curl -s -o /dev/null http://127.0.0.1:8080/ || curl -s -o /dev/null http://127.0.0.1:8180/; then
  echo "e2e: the ports of the self-hosted install are taken (the local cloud stack? scripts/e2e-dev.sh --down)" >&2
  exit 1
fi
if [ "${CLAUDE_CODE_REMOTE:-}" = true ]; then
  # shellcheck source=scripts/e2e-cloud.sh
  . "$root/scripts/e2e-cloud.sh"
  # Its network does not reach Kubernetes' registry: any container that does nothing holds the bundle's namespace.
  pause="$(sed -n 's/^ *image: \(.*pause.*\)/\1/p' infra/docker/compose.yaml)"
  docker image inspect "$pause" >/dev/null 2>&1 || printf '%s\n' \
    "FROM mirror.gcr.io/library/ubuntu:$(. /etc/os-release && echo "$VERSION_ID")" 'CMD ["sleep", "infinity"]' \
    | docker build -q -t "$pause" - >/dev/null
fi

# The two images of the bundle, built from this checkout and rebuilt only when their inputs change.
version="${E2E_ONPREM_VERSION:-e2e}"
if [ "$version" = e2e ]; then
  images=()
  # shellcheck source=scripts/e2e-images.sh
  . "$root/scripts/e2e-images.sh" # inputs_hash
  web=(package.json package-lock.json turbo.json design-system packages)
  bundle_image() { # name dockerfile inputs...
    local repo="ghcr.io/locksmith-hq/$1" dockerfile="$2" want
    shift 2
    want="$(inputs_hash infra/docker "$@")"
    if [ "$1" = Cargo.toml ] && [ -n "${E2E_SERVER_BIN:-}" ]; then
      want="$(sha256sum "$E2E_SERVER_BIN" | cut -c1-8)-$want"
    fi
    [ "$(docker image inspect -f '{{index .Config.Labels "dev.locksmith.inputs"}}' "$repo:e2e" 2>/dev/null || true)" = "$want" ] && return 0
    echo "e2e: building $repo:e2e (inputs changed)" >&2
    if declare -F host_image >/dev/null; then # a cloud container (scripts/e2e-cloud.sh)
      host_image "${repo##*/}" "$want" "$repo:e2e"
    else
      docker build -q -f "infra/docker/$dockerfile" -t "$repo:e2e" --label "dev.locksmith.inputs=$want" . >/dev/null
    fi
  }
  bundle_image locksmith locksmith.Dockerfile Cargo.toml Cargo.lock rust-toolchain.toml crates services docs/schemas "${web[@]}" apps/web
  bundle_image locksmith-keycloak locksmith-keycloak.Dockerfile "${web[@]}" apps/keycloak-theme
fi

bash tests/playwright/stacks/mock-tls.sh
rm -rf "$E2E_ONPREM_DIR" && mkdir -p "$E2E_ONPREM_DIR/ca"
cp infra/docker/compose.yaml "$E2E_ONPREM_DIR/"
cp "${LOCKSMITH_DEV_MOCK_TLS:-$HOME/.locksmith-dev/mock-tls}/ca.pem" "$E2E_ONPREM_DIR/ca/"
{
  echo "POSTGRES_PASSWORD=$(openssl rand -hex 16)"
  echo "LOCKSMITH_VERSION=$version"
  echo "LOCKSMITH_INTERNAL_HOSTS=host.docker.internal"
} >"$E2E_ONPREM_DIR/.env"
# What a customer with internal services sets (docs: Internal services), for the fake ones on this machine: their
# authority's certificate, and a name the containers find them by.
cat >"$E2E_ONPREM_DIR/e2e.yaml" <<'YAML'
services:
  net:
    extra_hosts: ["host.docker.internal:host-gateway"]
  gateway:
    environment:
      SSL_CERT_FILE: /etc/ssl/certs/ca-certificates.crt
      SSL_CERT_DIR: /etc/locksmith/ca
    volumes: ["./ca:/etc/locksmith/ca:ro"]
YAML
onprem up -d --wait --pull missing || { onprem logs --tail 30 >&2; exit 1; }
# Healthy is not ready: sign-in answers 503 while it finishes starting.
for url in http://localhost:8080/readyz http://localhost:8081/healthz \
  http://localhost:8180/realms/locksmith/.well-known/openid-configuration; do
  for _ in $(seq 1 60); do curl -sf -o /dev/null "$url" && continue 2; sleep 2; done
  echo "e2e: $url did not come up" >&2
  onprem logs --tail 30 >&2
  exit 1
done
(umask 077 && onprem logs --no-log-prefix locksmith 2>&1 | grep -o 'http://[^ ]*/#/setup/[A-Za-z0-9_-]*' | tail -n1 >"$E2E_ONPREM_DIR/setup-link")
echo "e2e: self-hosted install up. Console http://localhost:8080, gateway :8081, sign-in :8180" >&2
if [ "$mode" = up ]; then return 0; fi
run
