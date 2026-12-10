#!/bin/bash
# Starts the bundled sign-in service (Keycloak), then makes sure the realm has what this release needs.
#
# A new install gets everything from the realm file (keycloak-realm.json). An install made by an older release keeps
# its realm, because a realm import never changes a realm that exists. So once the server is up, this script signs in
# as the realm's `locksmith-server` client. Its secret is random and made by the Locksmith server: compose shares it
# as a file (LOCKSMITH_SERVER_SECRET_FILE), Helm as a Kubernetes secret (LOCKSMITH_SERVER_SECRET). If signing in fails
# (an older realm, or a new secret), it stops the server, adds a one-time admin service
# account with Keycloak's own `bootstrap-admin` command, starts again, and with it:
#   * lets "Forgot your password?" show on the sign-in page (`resetPasswordAllowed`),
#   * gives the console client its address (`baseUrl`), where that link goes,
#   * creates or updates `locksmith-server`, allowed only to manage users and given the admin API's scope (the Locksmith
#     server sets a password from a reset link with it),
# and then deletes the one-time admin account. Nothing here prints a secret.
set -uo pipefail

KC=/opt/keycloak/bin
ADMIN_CONFIG=/tmp/kcadm.config
pid=

log() { echo "locksmith: $*" >&2; }

# Ready when the overall status (the first "status" in the answer) is UP: each check has a status of its own, and
# one of them is UP while the server still starts.
ready() {
  (exec 3<>/dev/tcp/127.0.0.1/9000 && printf 'GET /health/ready HTTP/1.0\r\n\r\n' >&3 &&
    grep -m1 '"status"' <&3 | grep -q '"UP"') 2>/dev/null
}

wait_ready() {
  for _ in $(seq 1 150); do
    ready && return 0
    kill -0 "$pid" 2>/dev/null || return 1
    sleep 2
  done
  return 1
}

start() {
  "$KC/kc.sh" "$@" &
  pid=$!
}

stop() {
  kill -TERM "$pid" 2>/dev/null
  wait "$pid"
}

kcadm() { "$KC/kcadm.sh" "$@" --config "$ADMIN_CONFIG"; }

# The `locksmith-server` client's secret: given, or read from the file the Locksmith server makes on its first start.
server_secret() {
  [ -n "${LOCKSMITH_SERVER_SECRET:-}" ] && return 0
  local file=${LOCKSMITH_SERVER_SECRET_FILE:-}
  [ -n "$file" ] || return 1
  for _ in $(seq 1 60); do
    if [ -s "$file" ]; then
      LOCKSMITH_SERVER_SECRET=$(tr -d '\r\n' <"$file")
      [ "${#LOCKSMITH_SERVER_SECRET}" -ge 32 ] && return 0
    fi
    sleep 2
  done
  return 1
}

signs_in() {
  kcadm config credentials --server http://127.0.0.1:8080 --realm "$1" --client "$2" --secret "$LOCKSMITH_SERVER_SECRET" \
    >/dev/null 2>&1
}

client_id() { kcadm get clients -r "$1" -q "clientId=$2" --fields id --format csv --noquotes 2>/dev/null | head -n1; }

bring_realm_up_to_date() {
  log "updating the sign-in realm for this release"
  stop
  LS_SETUP_CLIENT=locksmith-setup "$KC/kc.sh" bootstrap-admin service --optimized --no-prompt \
    --client-id:env LS_SETUP_CLIENT --client-secret:env LOCKSMITH_SERVER_SECRET >/dev/null 2>&1 ||
    log "a one-time admin account exists already; using it"
  start "$@"
  wait_ready || { log "the sign-in service did not start again"; return 1; }
  signs_in master locksmith-setup || { log "could not sign in to update the realm; password reset stays off"; return 1; }

  kcadm update realms/locksmith -s resetPasswordAllowed=true >/dev/null || log "could not turn on Forgot your password"
  local web
  web=$(client_id locksmith locksmith-web)
  [ -n "$web" ] && [ -n "${LOCKSMITH_URL:-}" ] && { kcadm update "clients/$web" -r locksmith -s "baseUrl=$LOCKSMITH_URL" >/dev/null || log "could not set the console's address"; }

  local server
  server=$(client_id locksmith locksmith-server)
  if [ -z "$server" ]; then
    kcadm create clients -r locksmith -s clientId=locksmith-server -s enabled=true -s publicClient=false \
      -s serviceAccountsEnabled=true -s standardFlowEnabled=false -s directAccessGrantsEnabled=false \
      -s "secret=$LOCKSMITH_SERVER_SECRET" >/dev/null
  else
    kcadm update "clients/$server" -r locksmith -s serviceAccountsEnabled=true -s "secret=$LOCKSMITH_SERVER_SECRET" >/dev/null
  fi
  kcadm add-roles -r locksmith --uusername service-account-locksmith-server --cclientid realm-management \
    --rolename manage-users >/dev/null
  # The admin API takes only tokens with the `kc-admin-api` scope (and its audience).
  server=$(client_id locksmith locksmith-server)
  local scope
  scope=$(kcadm get client-scopes -r locksmith --fields id,name --format csv --noquotes 2>/dev/null | grep ',kc-admin-api$' | cut -d, -f1)
  [ -n "$scope" ] && kcadm update "clients/$server/default-client-scopes/$scope" -r locksmith >/dev/null

  local setup
  setup=$(client_id master locksmith-setup)
  [ -n "$setup" ] && kcadm delete "clients/$setup" -r master >/dev/null
  rm -f "$ADMIN_CONFIG"
  if signs_in locksmith locksmith-server; then log "the sign-in realm is up to date"; else log "the realm update did not take"; fi
  rm -f "$ADMIN_CONFIG"
}

trap 'stop; exit 143' TERM INT
if server_secret; then
  export LOCKSMITH_SERVER_SECRET
  manage=1
else
  # No secret from the Locksmith server: the realm file still needs one, so it gets a random secret nobody holds, and
  # password reset stays off.
  log "no secret for the locksmith-server client; password reset stays off"
  LOCKSMITH_SERVER_SECRET=$(head -c 32 /dev/urandom | base64 | tr -d '=+/\n')
  export LOCKSMITH_SERVER_SECRET
  manage=
fi
start "$@"
if [ -n "$manage" ] && wait_ready; then
  if signs_in locksmith locksmith-server; then
    rm -f "$ADMIN_CONFIG"
  else
    bring_realm_up_to_date "$@"
  fi
fi
wait "$pid"
