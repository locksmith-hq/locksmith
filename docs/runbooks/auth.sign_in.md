# auth.sign_in: Sign in

Priority **P1**. Alerts on: more than 20% of sign-ins failed over 10 minutes.

## What it is

A person signs in. Authentication happens at the OIDC issuer (Keycloak or the configured provider); no service call site records this flow yet, so the rule stays quiet until one does.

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

Outcomes: `ok`, `refused` (an expected refusal, never alerted on), `failure`, `abandoned` (dropped without an end: a panic, an early return or a cancelled request).

## Check

1. Check the issuer is up and its JWKS endpoint answers.
2. Check the control plane's bearer verification errors (`HumanAuth`) in the same minutes.

## Close

When it is fixed, note the cause and the fix in the alert's incident. If the failure exposed a secret in a log, follow the leak runbook in `.claude/skills/no-secrets-in-telemetry/SKILL.md` first: rotate, then delete the lines, then fix.
