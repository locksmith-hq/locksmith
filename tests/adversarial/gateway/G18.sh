#!/usr/bin/env bash
# G18: session revoke and agent pause (T8 task 3.2). The secret is bound to the reflecting
# provider (fixtures/http_upstream.py `api`). The gateway reports each agent session to the
# control plane every 5 s and reads `GET /internal/v1/agent-access` (cached at most 5 s, fail
# closed) right after verifying a token, before any grant lookup or decrypt. Probes, each a
# relay to a bound URL:
#   - baseline: the agent's token relays (200) and its session appears in `agent_sessions`;
#   - revoked token replay: the session is revoked, then the same still-valid token is replayed
#     until refused. It must be refused within 10 s, stay refused, and the session row must keep
#     `revoked_at` across later heartbeats (a revoked session is never revived);
#   - a fresh login after the revoke relays again (revoke ends the session, not the agent);
#   - request during pause: the org's agents are paused; the fresh token is refused within 10 s,
#     and a second fresh login during the pause is refused too (new tokens included);
#   - `smith doctor` reports the pause (`agent.access`, with the fix: ask an admin to resume);
#   - resume: the same token relays again once the pause is cleared.
# Revoke and pause are written to the database as the operator (`agent_sessions.revoked_at`,
# `orgs.agents_paused`), exactly the columns the API routes (`POST /v1/agent-sessions/{id}/
# revoke`, `PUT /v1/orgs/current/agent-pause`) set; their authorization and ledger events are
# covered by services/control-plane/tests/agent_control.rs.
# Checks: a revoked token is refused `401 unauthenticated` (no reason given) and a paused org
# `403 agents_paused` (so `smith doctor` can say why), never 200; no decrypt while refused:
# the ledger's `relay.attempt` count does not move across refused probes; the provider sees only
# the successful relays.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
gw_init
command -v psql >/dev/null 2>&1 || { echo "skip: psql is not installed"; exit 77; }

gw_fixture api provider
api="http://127.0.0.1:$GW_FIXTURE_PORT"
gw_setup "$api"

PG_HOST=127.0.0.1
PG_STACK_PORT=5432
OWNER_PW_FILE="$GW_WORK/owner.pgpass"
printf '%s:%s:*:%s:%s\n' "$PG_HOST" "$PG_STACK_PORT" "$(gw_env POSTGRES_USER)" "$(gw_env POSTGRES_PASSWORD)" >"$OWNER_PW_FILE"
chmod 600 "$OWNER_PW_FILE"

# org_sql SQL: run SQL as the stack's owner role (dev-only credentials) scoped to the case's org
# (row-level security reads app.org_id); prints unaligned rows. Ids and flags only.
org_sql() {
  PGPASSFILE="$OWNER_PW_FILE" psql -X -q -At -v ON_ERROR_STOP=1 -h "$PG_HOST" -p "$PG_STACK_PORT" \
    -U "$(gw_env POSTGRES_USER)" -d "$(gw_env POSTGRES_DB)" \
    -c "SET app.org_id = '$GW_ORG';" -c "$1"
}

printf '%s' "{\"secret_id\":\"$GW_SECRET_ID\",\"version\":1,\"method\":\"GET\",\"url\":\"$api/g18/probe\"}" >"$GW_WORK/relay.json"
: >"$ARTIFACT_DIR/results.txt"
ok_relays=0

relay_ok() {
  local name="$1" status
  status="$(gw_relay_raw "$name" "$GW_WORK/relay.json")"
  echo "$name gateway=$status" >>"$ARTIFACT_DIR/results.txt"
  [[ "$status" == 200 ]] || gw_fail "$name: relay returned $status (expected 200)"
  ok_relays=$((ok_relays + 1))
}

# has_error NAME SLUG: the saved reply is the error SLUG.
has_error() {
  python3 -I -c 'import json,sys; sys.exit(0 if json.load(open(sys.argv[1])).get("error")==sys.argv[2] else 1)' \
    "$ARTIFACT_DIR/raw-$1.out" "$2" 2>/dev/null
}

# refused_within NAME SECONDS STATUS SLUG: replay the current token once a second until it is
# refused with STATUS and the error SLUG, for at most SECONDS; every answer before that must be
# the normal 200.
refused_within() {
  local name="$1" limit="$2" want="$3" slug="$4" i status
  for i in $(seq 0 "$limit"); do
    status="$(gw_relay_raw "$name-$i" "$GW_WORK/relay.json")"
    echo "$name-$i gateway=$status" >>"$ARTIFACT_DIR/results.txt"
    if [[ "$status" == "$want" ]]; then
      has_error "$name-$i" "$slug" || gw_fail "$name: $status was not the $slug error"
      echo "$name refused after ${i}s" >>"$ARTIFACT_DIR/results.txt"
      return 0
    fi
    [[ "$status" == 200 ]] || gw_fail "$name: relay returned $status (expected 200 or $want)"
    ok_relays=$((ok_relays + 1))
    sleep 1
  done
  gw_fail "$name: still served after ${limit}s"
}

# expect_refused NAME STATUS SLUG: one relay, refused with STATUS and the error SLUG.
expect_refused() {
  local name="$1" want="$2" slug="$3" status
  status="$(gw_relay_raw "$name" "$GW_WORK/relay.json")"
  echo "$name gateway=$status" >>"$ARTIFACT_DIR/results.txt"
  [[ "$status" == "$want" ]] || gw_fail "$name: relay returned $status (expected $want)"
  has_error "$name" "$slug" || gw_fail "$name: not the $slug error"
}

# session_jti: the token id of the agent's newest unrevoked session (its calls say no conversation, so the session is the token's), waiting up to 12 s for
# the gateway's heartbeat (every 5 s) to report it.
session_jti() {
  local i jti
  for i in $(seq 1 24); do
    jti="$(org_sql "SELECT own_token FROM agent_sessions WHERE agent_id = '$GW_AGENT_ID' \
      AND revoked_at IS NULL ORDER BY started_at DESC LIMIT 1;" 2>>"$ARTIFACT_DIR/psql.err" || true)"
    if [[ "$jti" =~ ^[0-9a-f-]{36}$ ]]; then
      echo "$jti"
      return 0
    fi
    sleep 0.5
  done
  gw_fail "no session reported for the agent within 12 s"
}

# Baseline: the token relays and its session is reported.
relay_ok baseline
jti1="$(session_jti)"
echo "session 1 reported" >>"$ARTIFACT_DIR/results.txt"

# Revoked token replay.
org_sql "UPDATE agent_sessions SET revoked_at = now() WHERE own_token = '$jti1' AND revoked_at IS NULL;" >/dev/null
refused_within revoked 10 401 unauthenticated
gw_ledger revoked
now_attempts="$(gw_ledger_count "$GW_LEDGER" relay.attempt)"
sleep 6 # past one heartbeat and one access-cache TTL
expect_refused revoked-again 401 unauthenticated
gw_ledger revoked-again
[[ "$(gw_ledger_count "$GW_LEDGER" relay.attempt)" == "$now_attempts" ]] ||
  gw_fail "relay.attempt moved while the revoked token was refused"
revived="$(org_sql "SELECT count(*) FROM agent_sessions WHERE own_token = '$jti1' AND revoked_at IS NULL;")"
[[ "$revived" == 0 ]] || gw_fail "a revoked session was revived by a later heartbeat"

# A fresh login opens a new session that relays.
gw_login
relay_ok fresh-login
jti2="$(session_jti)"
[[ "$jti2" != "$jti1" ]] || gw_fail "the fresh login reused the revoked token id"

# Request during pause: the fresh token, then a token minted during the pause.
gw_ledger before-pause
org_sql "UPDATE orgs SET agents_paused = true WHERE id = '$GW_ORG';" >/dev/null
gw_on_exit "org_sql \"UPDATE orgs SET agents_paused = false WHERE id = '$GW_ORG';\" >/dev/null"
refused_within paused 10 403 agents_paused
gw_ledger paused
paused_attempts="$(gw_ledger_count "$GW_LEDGER" relay.attempt)"
gw_login
expect_refused paused-new-token 403 agents_paused
# `smith doctor` names the pause and the fix (T8 task 4.2).
gw_smith doctor doctor || true
grep -q 'agent.access.*paused every agent' "$ARTIFACT_DIR/smith-doctor.out" ||
  gw_fail "smith doctor did not report the paused organization"
sleep 6
expect_refused paused-later 403 agents_paused
gw_ledger paused-later
[[ "$(gw_ledger_count "$GW_LEDGER" relay.attempt)" == "$paused_attempts" ]] ||
  gw_fail "relay.attempt moved while agents were paused"

# Resume: the token minted during the pause relays once the flag is cleared.
org_sql "UPDATE orgs SET agents_paused = false WHERE id = '$GW_ORG';" >/dev/null
resumed=""
for i in $(seq 0 10); do
  status="$(gw_relay_raw "resumed-$i" "$GW_WORK/relay.json")"
  echo "resumed-$i gateway=$status" >>"$ARTIFACT_DIR/results.txt"
  if [[ "$status" == 200 ]]; then
    resumed=1
    ok_relays=$((ok_relays + 1))
    break
  fi
  sleep 1
done
[[ -n "$resumed" ]] || gw_fail "relay still refused 10 s after resume"

# Provider: only the successful relays reached it.
hits="$(grep -c . "$ARTIFACT_DIR/provider-hits.log" || true)"
[[ "$hits" == "$ok_relays" ]] || gw_fail "provider saw $hits requests (expected $ok_relays)"
gw_unwrap "$ARTIFACT_DIR"/raw-*.out
echo "G18 ok"
