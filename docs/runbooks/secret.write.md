# secret.write: Save a secret version

Priority **P2**. Alerts on: any single failure.

## What it is

A new secret version is stored: browser-sealed (`api/sealed.rs`) or sealed by the control plane (`api/versions.rs`), with its audit event in the same transaction.

**Impact when it fails:** People can't save or rotate secrets; existing values still work.

## Find the failure

In Grafana (Explore, Loki), the failure event holds the error, its cause chain (`error_cause_chain`) and the stack trace (`exception_stacktrace`):

```logql
{service_name=~".+"} | critical_flow="secret.write"
```

Open its trace from the event's `trace_id` to see every span of the request. The counter shows how runs end:

```promql
sum by (outcome) (increase(locksmith_critical_flow_total{flow="secret.write"}[15m]))
```

Outcomes: `ok`, `refused` (an expected refusal, never alerted on), `failure`, `abandoned` (a panic before the run ended: a failure), `cancelled` (dropped without an end, usually a client that went away: counted, never alerted on).

## Check

1. `error.type` is the API error kind (`internal`, `unavailable`); 4xx answers (validation, conflict, not found, forbidden) are refusals.
2. `unavailable`: Postgres or the core service. `internal`: look for the `database error` event with its SQLSTATE code in the same trace.
3. An audit.append failure in the same trace is the cause: follow that runbook.

## Close

When it is fixed, note the cause and the fix in the alert's incident. If the failure exposed a secret in a log, follow the leak runbook in `.claude/skills/no-secrets-in-telemetry/SKILL.md` first: rotate, then delete the lines, then fix.
