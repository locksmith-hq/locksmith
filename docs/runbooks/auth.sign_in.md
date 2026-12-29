# auth.sign_in: Sign in

Priority **P1**. Alerts on: more than 20% of sign-ins failed over 10 minutes, or at least 5 failures in 30 minutes, whatever the share.

## What it is

A person signs in. Authentication happens at the OIDC issuer (Keycloak or the configured provider); the console then calls `POST /v1/auth/sign-in`, where the control plane verifies the token (fetching the issuer's keys) and records the sign-in in the audit ledger (`session::sign_in` in `services/control-plane/src/api/session.rs`). That call is the flow: a server error there (issuer unreachable, ledger write failed) is a failure, a bad or expired token a refusal.

With cookie sign-in (`LOCKSMITH_OIDC_CLIENT_ID` set), `GET /v1/auth/callback` (`console_auth::callback` in `services/control-plane/src/api/console_auth.rs`) is part of the flow too: the issuer's token endpoint or the session store being unreachable is a failure; a used, expired or forged sign-in, or a code the issuer refuses, a refusal. Check the token endpoint (`LOCKSMITH_OIDC_TOKEN_URL`) and the shared Redis store (`LOCKSMITH_REDIS_URL`, look for `redis store connection failed` with `store=redis`).

**Impact when it fails:** People can't reach the console.

A wrong password or code is a refusal, not a failure.

## Find the failure

In Grafana (Explore, Loki), the failure event holds the error, its cause chain (`error_cause_chain`) and the stack trace (`exception_stacktrace`):

```logql
{service_name=~".+"} | critical_flow="auth.sign_in"
```

Open its trace from the event's `trace_id` to see every span of the request. The counter shows how runs end:

```promql
sum by (outcome) (increase(locksmith_critical_flow_total{flow="auth.sign_in"}[15m]))
```

Outcomes: `ok`, `refused` (an expected refusal, never alerted on), `failure`, `abandoned` (a panic before the run ended: a failure), `cancelled` (dropped without an end, usually a client that went away: counted, never alerted on).

## Check

1. Check the issuer is up and its JWKS endpoint answers.
2. Check the control plane's bearer verification errors (`HumanAuth`) in the same minutes.

## Close

When it is fixed, note the cause and the fix in the alert's incident. If the failure exposed a secret in a log, follow the leak runbook in `.claude/skills/no-secrets-in-telemetry/SKILL.md` first: rotate, then delete the lines, then fix.
