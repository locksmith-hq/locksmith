#!/usr/bin/env bash
# What scripts/e2e-dev.sh needs first in a Claude Code cloud container (CLAUDE_CODE_REMOTE=true), which starts with no
# Docker daemon and a network that may refuse apt and the registry's file host. Sourced by e2e-dev.sh, which sets
# `root` and `logs`; e2e-images.sh then calls `host_image` for an image it could neither find nor pull.

# The images main's e2e run built for the same inputs. Pulling them takes seconds, building them minutes.
export E2E_IMAGE_REGISTRY="${E2E_IMAGE_REGISTRY:-ghcr.io/locksmith-hq/locksmith-dev}"

if ! docker info >/dev/null 2>&1; then
  echo "e2e: starting the Docker daemon (log: $logs/dockerd.log)" >&2
  setsid dockerd --registry-mirror https://mirror.gcr.io >"$logs/dockerd.log" 2>&1 </dev/null &
  for _ in $(seq 1 60); do docker info >/dev/null 2>&1 && break; sleep 1; done
  docker info >/dev/null 2>&1 || { tail -n 20 "$logs/dockerd.log" >&2; exit 1; }
fi

lock_sum="$(sha256sum package-lock.json | cut -d' ' -f1)"
if [ "$(cat node_modules/.e2e-lock 2>/dev/null)" != "$lock_sum" ]; then
  echo "e2e: installing npm packages (log: $logs/npm.log)" >&2
  npm ci --no-audit --no-fund >"$logs/npm.log" 2>&1 || { tail -n 20 "$logs/npm.log" >&2; exit 1; }
  echo "$lock_sum" >node_modules/.e2e-lock
fi

# Builds what goes in the image on the host, where npm, cargo and Maven already reach the network, and copies it in.
# The result carries the same inputs label as the real image, so it is reused until those files change.
host_image() { # core|keycloak|locksmith|locksmith-keycloak inputs-hash [tag]
  local ctx="$logs/image-$1"
  rm -rf "$ctx" && mkdir -p "$ctx"
  local ubuntu
  # The same Ubuntu as the container, so a binary finds the C library it was linked with.
  ubuntu="FROM mirror.gcr.io/library/ubuntu:$(. /etc/os-release && echo "$VERSION_ID")"
  case "$1" in
    core)
      cargo build -q -p ls-core-service --bin locksmith-core
      cp "${CARGO_TARGET_DIR:-$root/target}/debug/locksmith-core" "$ctx/"
      cp /etc/ssl/certs/ca-certificates.crt "$ctx/" # its HTTP client refuses to start without any
      printf '%s\n' "$ubuntu" \
        'COPY ca-certificates.crt /etc/ssl/certs/ca-certificates.crt' 'RUN useradd --system --uid 10001 core' 'COPY locksmith-core /usr/local/bin/locksmith-core' 'USER core' \
        'ENTRYPOINT ["/usr/local/bin/locksmith-core"]' >"$ctx/Dockerfile"
      ;;
    # The self-hosted server (infra/docker/locksmith.Dockerfile): the same files, user and settings, a debug binary.
    locksmith)
      [ -n "${E2E_SERVER_BIN:-}" ] || cargo build -q -p ls-server --bin locksmith
      strip -o "$ctx/locksmith" "${E2E_SERVER_BIN:-${CARGO_TARGET_DIR:-$root/target}/debug/locksmith}"
      npx turbo run build --filter=@locksmith/web^... --output-logs=errors-only >"$logs/build.log" 2>&1 \
        && (cd apps/web && VITE_RUNTIME_CONFIG=1 npx vite build --logLevel warn --outDir "$ctx/console" --emptyOutDir) >>"$logs/build.log" 2>&1 \
        || { tail -n 30 "$logs/build.log" >&2; return 1; }
      cp /etc/ssl/certs/ca-certificates.crt "$ctx/"
      mkdir "$ctx/empty"
      { printf '%s\n' "$ubuntu" 'COPY ca-certificates.crt /etc/ssl/certs/ca-certificates.crt' \
          'COPY locksmith /usr/local/bin/locksmith' 'COPY console /usr/share/locksmith/console' \
          'COPY --chown=65532:65532 empty /data' 'COPY --chown=65532:65532 empty /run/locksmith-issuer' 'USER 65532:65532'
        sed -n '/^ENV LOCKSMITH_DATA_DIR/,$p' infra/docker/locksmith.Dockerfile; } >"$ctx/Dockerfile"
      ;;
    keycloak | locksmith-keycloak)
      { npm run build -w @locksmith-hq/ui \
        && KEYCLOAKIFY_USE_DEFAULT_MAVEN_REPO=true npm run build-keycloak-theme -w @locksmith/keycloak-theme; } \
        >"$logs/theme.log" 2>&1 || { tail -n 30 "$logs/theme.log" >&2; return 1; }
      cp apps/keycloak-theme/dist_keycloak/locksmith-keycloak-theme.jar "$ctx/"
      printf '%s\n' "FROM $(sed -n 's/^ARG KEYCLOAK_IMAGE=//p' infra/compose/keycloak/Dockerfile)" \
        'COPY locksmith-keycloak-theme.jar /opt/keycloak/providers/' >"$ctx/Dockerfile"
      if [ "$1" = locksmith-keycloak ]; then # the real file's own stages, given the jar
        cp -r infra "$ctx/infra"
        sed -n '/^FROM ${KEYCLOAK_IMAGE} AS build/,$p' infra/docker/locksmith-keycloak.Dockerfile \
          | sed 's|^COPY --from=theme [^ ]*|COPY locksmith-keycloak-theme.jar|' \
          | { grep '^ARG KEYCLOAK_IMAGE=' infra/docker/locksmith-keycloak.Dockerfile; cat; } >"$ctx/Dockerfile"
      fi
      ;;
  esac
  docker build -q -t "${3:-locksmith-dev/$1}" --label "dev.locksmith.inputs=$2" "$ctx" >/dev/null
}
