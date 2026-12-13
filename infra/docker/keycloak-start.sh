#!/bin/bash
# Starts the bundled sign-in service (Keycloak), then makes sure the realm has what this release needs.
#
# A new install gets everything from the realm file (keycloak-realm.json). An install made by an older release keeps
# its realm, because a realm import never changes a realm that exists. So once the server is up, this script signs in
# as the realm's `locksmith-server` client. Its secret is random and made by the Locksmith server: compose shares it
# as a file (LOCKSMITH_SERVER_SECRET_FILE), Helm as a Kubernetes secret (LOCKSMITH_SERVER_SECRET). If signing in fails
# (an older realm, or a new secret), it updates the realm as a one-time admin client of the master realm, made before
# the server starts with a new random secret known only to this script. The server is never restarted, so health
# probes see one ordinary start. With that admin client it:
#   * lets "Forgot your password?" show on the sign-in page (`resetPasswordAllowed`),
#   * gives the console client its address (`baseUrl`), where that link goes,
#   * creates or updates `locksmith-server`, allowed only to manage users and given the admin API's scope (the Locksmith
#     server sets a password from a reset link with it).
# It also keeps the settings every install needs (keep_realm_settings: password policy, no account console) and the
# single sign-on client when one is configured (keep_sso_client).
# Every start then deletes its one-time admin client, and any left by an earlier start that was killed, whether or not
# the realm needed an update. Nothing here prints a secret. The server runs as this script's process (PID 1 in the
# container), and the realm work runs beside it.
set -uo pipefail

KC=/opt/keycloak/bin
ADMIN_CONFIG=/tmp/kcadm.config
# The server's process: this script's own, once it has become the server with `exec` (see the end).
pid=$$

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

SETUP_PREFIX=locksmith-setup-

bring_realm_up_to_date() {
  log "updating the sign-in realm for this release"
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
}

# Settings every install gets, checked at each start (cheap, and idempotent):
#   * a password policy (at least 12 characters, as the console's reset page asks, not the email itself, and not one of
#     the common passwords in keycloak-common-passwords.txt);
#   * Keycloak's own account console off: names come from the console and the email from the invite, so it would only
#     be a second, unbranded settings page.
PASSWORD_POLICY='length(12) and maxLength(128) and notUsername and notEmail and passwordBlacklist(common-passwords.txt)'
keep_realm_settings() {
  local policy
  policy=$(kcadm get realms/locksmith --fields passwordPolicy --format csv --noquotes 2>/dev/null | head -n1)
  if [ "$policy" != "$PASSWORD_POLICY" ]; then
    kcadm update realms/locksmith -s "passwordPolicy=$PASSWORD_POLICY" >/dev/null && log "password policy set" ||
      log "could not set the password policy"
  fi
  local account
  account=$(client_id locksmith account-console)
  [ -n "$account" ] && { kcadm update "clients/$account" -r locksmith -s enabled=false >/dev/null || log "could not turn off the account console"; }
}

# Single sign-on (self-hosted Enterprise): with LOCKSMITH_SSO_ADMIN_CLIENT_SECRET (or _FILE) set, the
# `locksmith-sso` client exists with that secret and holds `manage-identity-providers`, which is how the Locksmith
# server adds a company's sign-in connection. Its secret is set by the operator in both containers. Unset: a client
# left by an earlier start is turned off and loses its secret to a random one nobody holds.
# That right is not narrow: whoever holds the secret can add an identity provider they control with mappers that
# grant roles, so treat the secret like a realm admin's. Only the paid server holds it, and it adds providers with no
# mappers and the realm's first sign-in flow (keep_first_sign_in_flow: an existing account is linked only after its
# own sign-in).
# A secret that was given but cannot be used is logged, never silently treated as "not set".
sso_secret() {
  local file=${LOCKSMITH_SSO_ADMIN_CLIENT_SECRET_FILE:-}
  if [ -z "${LOCKSMITH_SSO_ADMIN_CLIENT_SECRET:-}" ] && [ -n "$file" ]; then
    if [ -s "$file" ]; then
      LOCKSMITH_SSO_ADMIN_CLIENT_SECRET=$(tr -d '\r\n' <"$file")
    else
      log "WARNING: LOCKSMITH_SSO_ADMIN_CLIENT_SECRET_FILE names a missing or empty file; single sign-on stays off"
      return 1
    fi
  fi
  [ -n "${LOCKSMITH_SSO_ADMIN_CLIENT_SECRET:-}" ] || return 1
  [ "${#LOCKSMITH_SSO_ADMIN_CLIENT_SECRET}" -ge 32 ] && return 0
  log "WARNING: the single sign-on client secret is shorter than 32 characters; single sign-on stays off"
  return 1
}

keep_sso_client() {
  local sso
  sso=$(client_id locksmith locksmith-sso)
  if [ -z "$sso_on" ]; then
    [ -n "$sso" ] || return 0
    kcadm update "clients/$sso" -r locksmith -s enabled=false \
      -s "secret=$(head -c 32 /dev/urandom | base64 | tr -d '=+/\n')" >/dev/null ||
      log "could not turn off the single sign-on client"
    return 0
  fi
  if [ -z "$sso" ]; then
    kcadm create clients -r locksmith -s clientId=locksmith-sso -s enabled=true -s publicClient=false \
      -s serviceAccountsEnabled=true -s standardFlowEnabled=false -s directAccessGrantsEnabled=false \
      -s "secret=$LOCKSMITH_SSO_ADMIN_CLIENT_SECRET" >/dev/null || { log "could not create the single sign-on client"; return 0; }
    sso=$(client_id locksmith locksmith-sso)
  else
    kcadm update "clients/$sso" -r locksmith -s enabled=true -s serviceAccountsEnabled=true \
      -s "secret=$LOCKSMITH_SSO_ADMIN_CLIENT_SECRET" >/dev/null || log "could not update the single sign-on client"
  fi
  kcadm add-roles -r locksmith --uusername service-account-locksmith-sso --cclientid realm-management \
    --rolename manage-identity-providers >/dev/null || log "could not let the single sign-on client manage providers"
  local scope
  scope=$(kcadm get client-scopes -r locksmith --fields id,name --format csv --noquotes 2>/dev/null | grep ',kc-admin-api$' | cut -d, -f1)
  [ -n "$scope" ] && [ -n "$sso" ] && kcadm update "clients/$sso/default-client-scopes/$scope" -r locksmith >/dev/null
}

# The first single sign-on of someone who already has a password account (self-host trial 7). Keycloak's own first
# sign-in flow shows its "Account already exists" page, whose "Review profile" loops back to the same page. This flow
# asks only for what the company's provider left out, creates the account when its email is new, and otherwise asks
# for the existing account's password once (Keycloak's re-authentication step, on our sign-in page), then links the
# two. An existing account is never linked by email alone. It becomes the realm's first sign-in flow, which every
# provider without one of its own uses. A flow that a killed start left half made is made again.
FIRST_SIGN_IN=locksmith-first-sign-in
first_sign_in_complete() {
  kcadm get "authentication/flows/$FIRST_SIGN_IN/executions" -r locksmith --fields providerId,requirement --format csv \
    --noquotes 2>/dev/null | grep -qx 'idp-username-password-form,REQUIRED'
}
# The first field of the first CSV line on stdin whose second or third field is `$1`. Plain bash: the Keycloak
# image has no awk (self-host trial 8).
first_id_named() {
  local id second third
  while IFS=, read -r id second third _; do
    if [ "$second" = "$1" ] || [ "$third" = "$1" ]; then
      printf '%s\n' "$id"
      return 0
    fi
  done
  return 0
}
# The id of the execution of `$2` in flow `$1`, or of its sub-flow named `$2`.
execution_id() {
  kcadm get "authentication/flows/$1/executions" -r locksmith --fields id,providerId,displayName --format csv \
    --noquotes 2>/dev/null | first_id_named "$2"
}
requirement() {
  local id
  id=$(execution_id "$1" "$2")
  [ -n "$id" ] && kcadm update "authentication/flows/$1/executions" -r locksmith -b "{\"id\":\"$id\",\"requirement\":\"$3\"}" >/dev/null
}
make_first_sign_in() {
  local user=$FIRST_SIGN_IN-user link=$FIRST_SIGN_IN-link review
  kcadm create authentication/flows -r locksmith -s "alias=$FIRST_SIGN_IN" -s providerId=basic-flow -s topLevel=true \
    -s builtIn=false -s "description=Locksmith: first single sign-on; an existing account is linked after its password" >/dev/null &&
    kcadm create "authentication/flows/$FIRST_SIGN_IN/executions/execution" -r locksmith -s provider=idp-review-profile >/dev/null &&
    kcadm create "authentication/flows/$FIRST_SIGN_IN/executions/flow" -r locksmith -s "alias=$user" -s type=basic-flow \
      -s provider=registration-page-form -s "description=Create the account, or link an existing one" >/dev/null &&
    kcadm create "authentication/flows/$user/executions/execution" -r locksmith -s provider=idp-create-user-if-unique >/dev/null &&
    kcadm create "authentication/flows/$user/executions/flow" -r locksmith -s "alias=$link" -s type=basic-flow \
      -s provider=registration-page-form -s "description=Link after the existing account's own sign-in" >/dev/null &&
    kcadm create "authentication/flows/$link/executions/execution" -r locksmith -s provider=idp-username-password-form >/dev/null &&
    requirement "$FIRST_SIGN_IN" idp-review-profile REQUIRED &&
    requirement "$FIRST_SIGN_IN" "$user" REQUIRED &&
    requirement "$user" idp-create-user-if-unique ALTERNATIVE &&
    requirement "$user" "$link" ALTERNATIVE &&
    requirement "$link" idp-username-password-form REQUIRED || return 1
  review=$(execution_id "$FIRST_SIGN_IN" idp-review-profile)
  kcadm create "authentication/executions/$review/config" -r locksmith -s "alias=$FIRST_SIGN_IN-review" \
    -s 'config."update.profile.on.first.login"=missing' >/dev/null
}
keep_first_sign_in_flow() {
  if ! first_sign_in_complete; then
    local id
    id=$(kcadm get authentication/flows -r locksmith --fields id,alias --format csv --noquotes 2>/dev/null |
      first_id_named "$FIRST_SIGN_IN")
    if [ -n "$id" ]; then
      kcadm update realms/locksmith -s 'firstBrokerLoginFlow=first broker login' >/dev/null
      kcadm delete "authentication/flows/$id" -r locksmith >/dev/null
    fi
    make_first_sign_in || { log "WARNING: could not make the first single sign-on flow"; return 0; }
    # Checked again, so a flow that was only half made is never put in use and is reported.
    if ! first_sign_in_complete; then
      log "WARNING: the first single sign-on flow is incomplete, so Keycloak's own first sign-in page is used"
      return 0
    fi
    log "first single sign-on flow made"
  fi
  kcadm update realms/locksmith -s "firstBrokerLoginFlow=$FIRST_SIGN_IN" >/dev/null ||
    log "could not use the first single sign-on flow"
}

# Delete every one-time admin client in the master realm: earlier starts' leftovers first, this start's own last.
remove_setup_clients() {
  local id client
  while IFS=, read -r id client; do
    [ "$client" = "$SETUP_CLIENT" ] || kcadm delete "clients/$id" -r master >/dev/null
  done < <(kcadm get clients -r master --fields id,clientId --format csv --noquotes 2>/dev/null | grep ",$SETUP_PREFIX")
  id=$(client_id master "$SETUP_CLIENT")
  [ -n "$id" ] && kcadm delete "clients/$id" -r master >/dev/null
}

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
# Read once, so a secret that cannot be used is reported once.
sso_on=
if sso_secret; then
  export LOCKSMITH_SSO_ADMIN_CLIENT_SECRET
  sso_on=1
fi
# This start's one-time admin client. On a new install Keycloak makes it with the master realm, from the
# KC_BOOTSTRAP_ADMIN_CLIENT_* variables; on an existing one Keycloak's `bootstrap-admin` command makes it before the
# server starts (it fails on a new install, which has no database yet).
SETUP_CLIENT=$SETUP_PREFIX$(head -c 6 /dev/urandom | od -An -tx1 | tr -d ' \n')
KC_BOOTSTRAP_ADMIN_CLIENT_ID=$SETUP_CLIENT
KC_BOOTSTRAP_ADMIN_CLIENT_SECRET=$(head -c 32 /dev/urandom | base64 | tr -d '=+/\n')
export KC_BOOTSTRAP_ADMIN_CLIENT_ID KC_BOOTSTRAP_ADMIN_CLIENT_SECRET
if [ -n "$manage" ] || [ -n "$sso_on" ]; then
  "$KC/kc.sh" bootstrap-admin service --optimized --no-prompt --client-id:env KC_BOOTSTRAP_ADMIN_CLIENT_ID \
    --client-secret:env KC_BOOTSTRAP_ADMIN_CLIENT_SECRET >/dev/null 2>&1 || true
fi
# The realm work runs beside the server, which takes this script's process with `exec`: the server is then PID 1, so
# `docker compose stop` reaches it directly and it shuts down cleanly. The background part needs nothing from the
# server's environment once it has the setup client's secret.
(
  unset KC_BOOTSTRAP_ADMIN_CLIENT_ID
  if wait_ready; then
    current=
    if [ -n "$manage" ] && signs_in locksmith locksmith-server; then current=1; fi
    rm -f "$ADMIN_CONFIG"
    if kcadm config credentials --server http://127.0.0.1:8080 --realm master --client "$SETUP_CLIENT" \
      --secret "$KC_BOOTSTRAP_ADMIN_CLIENT_SECRET" >/dev/null 2>&1; then
      if [ -n "$manage" ] && [ -z "$current" ]; then
        bring_realm_up_to_date
      fi
      keep_realm_settings
      keep_sso_client
      [ -n "$sso_on" ] && keep_first_sign_in_flow
      remove_setup_clients
      rm -f "$ADMIN_CONFIG"
      if [ -n "$manage" ] && [ -z "$current" ]; then
        if signs_in locksmith locksmith-server; then log "the sign-in realm is up to date"; else log "the realm update did not take"; fi
        rm -f "$ADMIN_CONFIG"
      fi
    else
      if [ -n "$manage" ] && [ -z "$current" ]; then
        log "WARNING: could not sign in as this start's one-time admin client, so the sign-in realm was not updated and password reset stays off"
      fi
      [ -n "$sso_on" ] &&
        log "WARNING: could not sign in as this start's one-time admin client, so the single sign-on client was not set up"
    fi
  fi
) &
exec "$KC/kc.sh" "$@"
