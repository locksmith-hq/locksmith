#!/usr/bin/env bash
# Fail when a Locksmith database role still logs in with the development password that migrations 0001 and 0008 give
# it, public in this repository (gap C-7; apps/docs/content/self-hosting/database-roles.md). The self-host smoke and
# upgrade tests run it against the install they started. It signs in from a client container on the install's network
# with a password, as an attacker on that network would (inside the Postgres container, 127.0.0.1 is trusted).
#   scripts/db-roles-check.sh <docker network> <postgres host> [database]   (default database: locksmith)
# Set EXPECT_PUBLIC=1 to check the opposite (an install from before the fix, which must still have them).
set -euo pipefail

NET="${1:?usage: $0 <docker network> <postgres host> [database]}"
HOST="${2:?usage: $0 <docker network> <postgres host> [database]}"
DB="${3:-locksmith}"
CLIENT="${DB_ROLES_CHECK_IMAGE:-postgres:18.7}"

# Each line: role and its public password, exactly as the migrations set them.
ROLES="locksmith_owner locksmith-owner-dev-only
locksmith_app locksmith-app-dev-only
audit_verifier locksmith-audit-verifier-dev-only"

bad=0
while read -r role password; do
  if docker run --rm --network "$NET" -e PGCONNECT_TIMEOUT=5 -e PGPASSWORD="$password" "$CLIENT" \
      psql -h "$HOST" -U "$role" -d "$DB" -tAc 'SELECT 1' >/dev/null 2>&1; then
    if [ "${EXPECT_PUBLIC:-0}" = 1 ]; then echo "ok: $role logs in with its public password (before the fix)"
    else echo "FAIL: $role logs in with its public development password" >&2; bad=1; fi
  else
    if [ "${EXPECT_PUBLIC:-0}" = 1 ]; then echo "FAIL: $role did not log in with its public password" >&2; bad=1
    else echo "ok: $role refuses its public password"; fi
  fi
done <<<"$ROLES"
exit "$bad"
