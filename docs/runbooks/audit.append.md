# audit.append: Append to the audit ledger

Priority **P1**. Alerts on: any single failure.

## What it is

An event is appended to an org's hash-chained audit ledger (`audit::append` in `services/control-plane/src/audit.rs`), inside the transaction of the change it records.

**Impact when it fails:** The change it records is rolled back (a value is never saved unrecorded), and the ledger's integrity may be at risk.

## Find the failure

In Grafana (Explore, Loki), the failure event holds the error, its cause chain (`error_cause_chain`) and the stack trace (`exception_stacktrace`):

```logql
{service_name=~".+"} | critical_flow="audit.append"
```

Open its trace from the event's `trace_id` to see every span of the request. The counter shows how runs end:

```promql
sum by (outcome) (increase(locksmith_critical_flow_total{flow="audit.append"}[15m]))
```

Outcomes: `ok`, `refused` (an expected refusal, never alerted on), `failure`, `abandoned` (a panic before the run ended: a failure), `cancelled` (dropped without an end, usually a client that went away: counted, never alerted on).

## Check

1. `error.type` is the database error class (`database`, `pool_timed_out`, `io`) and `error.message` its SQLSTATE code; the statement and parameters are never logged.
2. Pool timeouts or I/O: check Postgres health and connections.
3. A unique or check violation on the chain columns means two writers raced or the chain is inconsistent: run `locksmith-audit verify` for the org before anything else.

## Close

When it is fixed, note the cause and the fix in the alert's incident. If the failure exposed a secret in a log, follow the leak runbook in `.claude/skills/no-secrets-in-telemetry/SKILL.md` first: rotate, then delete the lines, then fix.
