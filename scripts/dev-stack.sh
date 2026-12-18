#!/usr/bin/env bash
# Local dev loop driven by presets (docs/dev-stack.md): starts the Docker infrastructure a preset needs, then the Rust
# control plane and the Vite apps, each restarting or hot-reloading when you save. Refuses to start when
# another stack is running or a port is taken. Ctrl-C stops what it started (Docker stays up; `just down` stops it).
# Presets are plain files: scripts/dev-presets/*.preset here, plus any in $LOCKSMITH_DEV_PRESETS_DIR (default
# scripts/dev-presets.d/, git-ignored) where a private checkout can add its own. This script knows no hostnames.
# Usage: scripts/dev-stack.sh [preset] [--plan]   (`just dev-stack [preset]`; default web; `list` prints the presets)
#   --plan  resolve the preset, run the preflight, print what would start, start nothing.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

preset_dirs=("$root/scripts/dev-presets" "${LOCKSMITH_DEV_PRESETS_DIR:-$root/scripts/dev-presets.d}")

fail() { echo "dev-stack: $*" >&2; exit 1; }

# The path of the preset file; a later directory wins over an earlier one.
find_preset() { # name
  local d f="" name="$1"
  [[ "$name" =~ ^[a-z0-9][a-z0-9-]*$ ]] || fail "'$name' is not a valid preset name"
  for d in "${preset_dirs[@]}"; do [ -f "$d/$name.preset" ] && f="$d/$name.preset"; done
  printf '%s' "$f"
}

list_presets() {
  # bash 3.2 (macOS) has no associative arrays: collect "name file" lines, a later directory's line wins.
  local d f name
  local lines=""
  for d in "${preset_dirs[@]}"; do
    [ -d "$d" ] || continue
    for f in "$d"/*.preset; do
      [ -f "$f" ] || continue
      lines="$lines$(basename "$f" .preset) $f"$'\n'
    done
  done
  printf '%s' "$lines" | awk '{ f[$1] = $2 } END { for (n in f) print n, f[n] }' | sort | while read -r name f; do
    # shellcheck disable=SC1090
    ( DESCRIPTION=""; . "$f"; printf '%-10s %s%s\n' "$name" "$DESCRIPTION" "$([ "$(dirname "$f")" = "${preset_dirs[0]}" ] || echo '  [local]')" )
  done
}

plan_only=0
args=()
for a in "$@"; do if [ "$a" = --plan ]; then plan_only=1; else args+=("$a"); fi; done
preset="${args[0]:-web}"
if [ "$preset" = list ] || [ "$preset" = --list ]; then list_presets; exit 0; fi

preset_file="$(find_preset "$preset")"
if [ -z "$preset_file" ]; then
  echo "dev-stack: unknown preset '$preset'. Available:" >&2
  list_presets >&2
  exit 2
fi

# --- Preset keys and their defaults ------------------------------------------------------------------------------
DESCRIPTION="" INFRA=none RUST=0 WEB=0 SITE=0 AUTH=0 GATEWAY=0 MOCKS=0
API_PROXY="" KEYCLOAK_PROXY=""
COMPOSE_FILES="" ENV_FILES="" REQUIRE_ENV="" CHECK_URLS=""
# shellcheck disable=SC1090
. "$preset_file"
case "$INFRA" in none | lite | auth) ;; *) fail "preset '$preset': INFRA must be none, lite or auth (got '$INFRA')" ;; esac

# Logs and the pid file; tests point it elsewhere so a running stack does not affect them.
logs="${LOCKSMITH_DEV_STACK_STATE:-$root/target/dev-stack}"
mkdir -p "$logs"

# --- Environment: dev defaults, then the preset's env files, then your own overrides ----------------------------
# ENV_FILES entries are relative to the preset's directory. .dev-stack.local.env (git-ignored) is yours alone.
set -a
# shellcheck disable=SC1091
. infra/compose/.env.example
for f in $ENV_FILES; do
  case "$f" in /*) ef="$f" ;; *) ef="$(dirname "$preset_file")/$f" ;; esac
  [ -f "$ef" ] || fail "preset '$preset': env file '$f' not found"
  # shellcheck disable=SC1090
  . "$ef"
done
# shellcheck disable=SC1091
[ -f "$root/.dev-stack.local.env" ] && . "$root/.dev-stack.local.env"
set +a

missing=()
for v in $REQUIRE_ENV; do [ -n "${!v:-}" ] || missing+=("$v"); done
[ "${#missing[@]}" -eq 0 ] || fail "preset '$preset' needs these variables set (values are never printed): ${missing[*]}"

API_PROXY="${API_PROXY:-http://127.0.0.1:8080}"

# The console's build settings, unless an env file set them: the dev seal key the local core signs with (only when
# this stack runs that core; against a remote API the console must not pin it), the Keycloak issuer when dev auth is
# off, and the gateway's address when the preset runs one.
if [ "$WEB" = 1 ]; then
  if [ "$INFRA" != none ]; then
    export VITE_SEAL_VERIFYING_KEY="${VITE_SEAL_VERIFYING_KEY:-$(cat tests/playwright/stacks/dev-seal-verifying-key.b64)}"
  fi
  if [ "$AUTH" = 1 ]; then
    export VITE_OIDC_ISSUER="${VITE_OIDC_ISSUER:-$LOCKSMITH_OIDC_ISSUER}" VITE_OIDC_CLIENT_ID="${VITE_OIDC_CLIENT_ID:-locksmith-web}"
  fi
  if [ "$GATEWAY" = 1 ]; then export VITE_GATEWAY_URL="${VITE_GATEWAY_URL:-$LOCKSMITH_GATEWAY_PUBLIC_URL}"; fi
fi

# --- Preflight: one stack at a time, every port free, every tool present -----------------------------------------
pidfile="$logs/dev-stack.pid"
if [ -f "$pidfile" ]; then
  read -r old_pid old_preset <"$pidfile" || true
  if [ -n "${old_pid:-}" ] && kill -0 "$old_pid" 2>/dev/null && ps -p "$old_pid" -o command= | grep -q dev-stack; then
    fail "a '${old_preset:-?}' stack is already running (pid $old_pid). Stop it with Ctrl-C in its terminal or: kill $old_pid"
  fi
  rm -f "$pidfile"
fi

for tool in curl lsof; do command -v "$tool" >/dev/null || fail "$tool is required"; done
if [ "$INFRA" != none ]; then
  command -v docker >/dev/null || fail "docker is required for the '$preset' preset"
  docker info >/dev/null 2>&1 || fail "the Docker daemon is not running"
fi
if [ "$RUST$GATEWAY" != 00 ]; then command -v cargo >/dev/null || fail "cargo is required for the '$preset' preset"; fi
if [ "$WEB$SITE" != 00 ]; then command -v npx >/dev/null || fail "npm/npx is required for the '$preset' preset"; fi
if [ "$MOCKS" = 1 ]; then for tool in openssl python3; do command -v "$tool" >/dev/null || fail "$tool is required for the '$preset' preset"; done; fi

# Who holds a TCP port: "docker:<project>/<container>" or "<command> (pid N)"; empty when free. Docker is asked first:
# on Linux a published port belongs to root's docker-proxy (or to no process at all), which a non-root lsof cannot see.
# `ss` is the last resort, for a root listener that lsof cannot name.
port_owner() { # port
  local port="$1" pid c
  if command -v docker >/dev/null && c="$(docker ps --filter "publish=$port" --format '{{.Label "com.docker.compose.project"}}/{{.Names}}' 2>/dev/null | head -n1)" && [ -n "$c" ]; then
    echo "docker:$c"
    return 0
  fi
  pid="$(lsof -nP -iTCP:"$port" -sTCP:LISTEN -t 2>/dev/null | head -n1 || true)"
  if [ -n "$pid" ]; then
    echo "$(ps -p "$pid" -o comm= 2>/dev/null | sed 's|.*/||') (pid $pid)"
  elif command -v ss >/dev/null && [ -n "$(ss -ltnH "sport = :$port" 2>/dev/null)" ]; then
    echo "a process this user cannot see (ss shows a listener)"
  fi
}

compose=(docker compose -f infra/compose/compose.yaml)
for f in $COMPOSE_FILES; do
  case "$f" in /*) cf="$f" ;; *) cf="$(dirname "$preset_file")/$f" ;; esac
  [ -f "$cf" ] || fail "preset '$preset': compose file '$f' not found"
  compose+=(-f "$cf")
done
compose+=(--env-file infra/compose/.env.example)

# App ports must be free. Infrastructure ports may already be held by our own compose project (compose up is
# idempotent), never by anything else.
app_ports=()
if [ "$RUST" = 1 ]; then app_ports+=(8080); fi
if [ "$WEB" = 1 ]; then app_ports+=(5173); fi
if [ "$SITE" = 1 ]; then app_ports+=(5174); fi
if [ "$GATEWAY" = 1 ]; then app_ports+=(8090); fi
if [ "$MOCKS" = 1 ]; then app_ports+=(9443 9444); fi
infra_ports=()
case "$INFRA" in
  lite) infra_ports=(5432 8200 "${LOCKSMITH_CORE_PORT:-8091}") ;;
  auth) infra_ports=(5432 8200 "${LOCKSMITH_CORE_PORT:-8091}" 8180 8025 1025) ;;
esac

compose_project=""
if [ "$INFRA" != none ]; then
  compose_project="$("${compose[@]}" config --format json 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin).get("name",""))' 2>/dev/null || true)"
fi

clash=()
for port in ${app_ports[@]+"${app_ports[@]}"}; do
  owner="$(port_owner "$port")"
  if [ -n "$owner" ]; then clash+=("port $port is in use by $owner"); fi
done
for port in ${infra_ports[@]+"${infra_ports[@]}"}; do
  owner="$(port_owner "$port")"
  [ -z "$owner" ] && continue
  case "$owner" in
    docker:"$compose_project"/*) ;;
    *) clash+=("port $port is in use by $owner") ;;
  esac
done
if [ "${#clash[@]}" -gt 0 ]; then
  printf "dev-stack: cannot start the '%s' preset:\n" "$preset" >&2
  printf '  - %s\n' "${clash[@]}" >&2
  echo "Stop what holds those ports (docker stop <container>, or kill <pid>) and run it again." >&2
  exit 1
fi

# Remote targets a preset depends on must answer before anything starts.
for u in $CHECK_URLS; do
  curl -sf -o /dev/null --max-time 10 "$u" || fail "preset '$preset': $u did not answer; check your network or VPN"
done

if [ "$plan_only" = 1 ]; then
  echo "preset $preset ($preset_file)"
  echo "  infra=$INFRA rust=$RUST web=$WEB site=$SITE auth=$AUTH gateway=$GATEWAY mocks=$MOCKS"
  if [ "$WEB" = 1 ]; then echo "  web /v1 -> $API_PROXY"; fi
  echo "  app ports free: ${app_ports[*]:-none}; infra ports: ${infra_ports[*]:-none}"
  exit 0
fi

echo "$$ $preset" >"$pidfile"
pids=()
kill_tree() { # pid
  local c
  for c in $(pgrep -P "$1" 2>/dev/null || true); do kill_tree "$c"; done
  kill "$1" 2>/dev/null || true
}
cleanup() {
  trap - EXIT INT TERM
  for p in ${pids[@]+"${pids[@]}"}; do kill_tree "$p"; done
  rm -f "$pidfile"
}
trap cleanup EXIT INT TERM

wait_for() { # url name log
  for _ in $(seq 1 240); do
    curl -sf -o /dev/null "$1" && return 0
    sleep 1
  done
  echo "dev-stack: $2 did not come up; last lines of $3:" >&2
  tail -n 40 "$3" >&2
  return 1
}

# --- Start ------------------------------------------------------------------------------------------------------
# The Vite apps import workspace packages from their built output (the kit's exports point at dist/), so a fresh or
# switched checkout needs `npm install` and those builds first. Install only when package-lock.json changed since the
# last run; turbo's cache makes the dependency build a no-op when nothing changed.
if [ "$WEB$SITE" != 00 ]; then
  stamp="$root/node_modules/.dev-stack-lock"
  lock_sum="$(shasum package-lock.json | cut -d' ' -f1)"
  if [ ! -d "$root/node_modules" ] || [ "$(cat "$stamp" 2>/dev/null)" != "$lock_sum" ]; then
    echo "dev-stack: package-lock.json changed, running npm install (log: $logs/npm-install.log)"
    npm install --no-audit --no-fund >"$logs/npm-install.log" 2>&1 || { tail -n 30 "$logs/npm-install.log" >&2; fail "npm install failed"; }
    shasum package-lock.json | cut -d' ' -f1 >"$stamp"
  fi
  filters=()
  if [ "$WEB" = 1 ]; then filters+=("--filter=@locksmith/web^..."); fi
  if [ "$SITE" = 1 ]; then filters+=("--filter=@locksmith/site^..."); fi
  echo "dev-stack: building the apps' workspace dependencies (log: $logs/deps-build.log)"
  npx turbo run build "${filters[@]}" >"$logs/deps-build.log" 2>&1 || { tail -n 30 "$logs/deps-build.log" >&2; fail "building the workspace dependencies failed"; }
  # Rebuild the kit on save, so a change under design-system/ui reaches the running app.
  npx tsc -p design-system/ui/tsconfig.json --watch --preserveWatchOutput >"$logs/kit-watch.log" 2>&1 &
  pids+=($!)
fi

if [ "$INFRA" != none ]; then
  if [ -z "${CREW_EXTRA_CA:-}" ] && [ -r "${SSL_CERT_FILE:-}" ] && [ -f "${SSL_CERT_FILE:-}" ]; then export CREW_EXTRA_CA="$SSL_CERT_FILE"; fi
  if [ -z "${CREW_EXTRA_CA:-}" ]; then : >"$logs/no-extra-ca.pem"; export CREW_EXTRA_CA="$logs/no-extra-ca.pem"; fi
  if [ "$INFRA" = auth ]; then
    "${compose[@]}" --profile auth up -d --wait postgres openbao core keycloak mailpit
  else
    "${compose[@]}" up -d --wait postgres openbao core
  fi
  bash scripts/audit-verifier-config.sh
fi

# Run a Rust server and restart it when Rust files change (watchexec or cargo-watch).
watch_rust() { # log package bin
  local log="$1"
  local cmd=(cargo run -q -p "$2" --bin "$3")
  if command -v watchexec >/dev/null; then
    watchexec -q -r -w crates -w services -w Cargo.toml -e rs,toml,sql -- "${cmd[@]}" >"$log" 2>&1 &
  elif command -v cargo-watch >/dev/null; then
    cargo watch -q -w crates -w services -x "run -q -p $2 --bin $3" >"$log" 2>&1 &
  else
    echo "dev-stack: no watchexec or cargo-watch found (brew install watchexec); the Rust side will not reload." >&2
    "${cmd[@]}" >"$log" 2>&1 &
  fi
  pids+=($!)
}

if [ "$RUST" = 1 ]; then
  export LOCKSMITH_BIND=127.0.0.1:8080 LOCKSMITH_MCP_RESOURCE_URL=http://127.0.0.1:8080/mcp OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318
  # The core makes environment seal keys; its address comes from .env.example (as in `just api`).
  export LOCKSMITH_CORE_URL="http://127.0.0.1:${LOCKSMITH_CORE_PORT}"
  if [ "$AUTH" = 0 ]; then export LOCKSMITH_DEV_AUTH=1 LOCKSMITH_ALLOW_DEV_AUTH=1; fi
  # Build in the foreground first: a cold build can take longer than the readiness wait, and its progress shows here.
  echo "dev-stack: building the control plane"
  cargo build -q -p ls-control-plane --bin locksmith-api || fail "the control plane did not build"
  watch_rust "$logs/control-plane.log" ls-control-plane locksmith-api
  wait_for http://127.0.0.1:8080/readyz "the control plane" "$logs/control-plane.log"
fi

if [ "$MOCKS" = 1 ]; then
  bash scripts/dev-mocks.sh --certs
  bash scripts/dev-mocks.sh >"$logs/mocks.log" 2>&1 &
  pids+=($!)
fi

if [ "$GATEWAY" = 1 ]; then
  echo "dev-stack: building the gateway"
  cargo build -q -p ls-gateway --bin locksmith-gateway || fail "the gateway did not build"
  # One gateway for every workspace, as hosted. With the mocks it may also reach 127.0.0.1, which only a
  # single-workspace install allows; first-use key bindings still never reach it.
  (
    export LOCKSMITH_GATEWAY_ORG_MODE=token OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318
    if [ "$MOCKS" = 1 ]; then export LOCKSMITH_INSTALL=single LOCKSMITH_GATEWAY_INTERNAL_HOSTS=127.0.0.1; fi
    watch_rust "$logs/gateway.log" ls-gateway locksmith-gateway
    wait
  ) &
  pids+=($!)
  wait_for http://127.0.0.1:8090/readyz "the gateway" "$logs/gateway.log"
fi

if [ "$WEB" = 1 ]; then
  (cd apps/web && VITE_API_URL=/ API_PROXY="$API_PROXY" ${KEYCLOAK_PROXY:+KEYCLOAK_PROXY="$KEYCLOAK_PROXY"} \
    exec npx vite --port 5173 --strictPort) >"$logs/web.log" 2>&1 &
  pids+=($!)
  wait_for http://localhost:5173/ "the web console" "$logs/web.log"
fi

if [ "$SITE" = 1 ]; then
  (cd apps/site && exec npm run dev) >"$logs/site.log" 2>&1 &
  pids+=($!)
  wait_for http://localhost:5174/ "the site" "$logs/site.log"
fi

echo "dev-stack '$preset' is up. Logs: $logs/*.log"
if [ "$WEB" = 1 ]; then echo "  console        http://localhost:5173  (/v1 -> $API_PROXY)"; fi
if [ "$SITE" = 1 ]; then echo "  site           http://localhost:5174"; fi
if [ "$RUST" = 1 ]; then echo "  control plane  http://127.0.0.1:8080"; fi
if [ "$GATEWAY" = 1 ]; then echo "  gateway        $LOCKSMITH_GATEWAY_PUBLIC_URL  (agents: /mcp, Smith MCP: /mcp/upstream/<slug>)"; fi
if [ "$MOCKS" = 1 ]; then echo "  mock MCP       https://127.0.0.1:9443/mcp   echo API  https://127.0.0.1:9444"; fi
if [ "$AUTH" = 1 ]; then echo "  mail catcher   http://127.0.0.1:8025"; fi
echo "Ctrl-C stops what this script started."
wait
