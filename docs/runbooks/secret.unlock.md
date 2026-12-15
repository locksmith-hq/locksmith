# secret.unlock: Unlock secrets

Priority **P1**. Alerts on: any single failure.

## What it is

A person unlocks their secrets. Unlocking runs in the browser and the CLI, not in a service, so the services emit no event for it yet; the flow is declared so clients tag their reports with the same id.

**Impact when it fails:** People can't reach their secrets.

A wrong passphrase is the person's mistake, not a failure.

## Find the failure

In Grafana (Explore, Loki), the failure event holds the error, its cause chain (`error_cause_chain`) and the stack trace (`exception_stacktrace`):

```logql
{service_name=~".+"} | critical_flow="secret.unlock"
```

Open its trace from the event's `trace_id` to see every span of the request. The counter shows how runs end:

```promql
sum by (outcome) (increase(locksmith_critical_flow_total{flow="secret.unlock"}[15m]))
```

Outcomes: `ok`, `refused` (an expected refusal, never alerted on), `failure`, `abandoned` (dropped without an end: a panic, an early return or a cancelled request).

## Check

1. Check the console's Sentry issues tagged `critical_flow:secret.unlock`.
2. Check the seal-key and version routes of the control plane for errors in the same minutes.

## Close

When it is fixed, note the cause and the fix in the alert's incident. If the failure exposed a secret in a log, follow the leak runbook in `.claude/skills/no-secrets-in-telemetry/SKILL.md` first: rotate, then delete the lines, then fix.
