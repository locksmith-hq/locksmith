# kms.operation: Use a KMS key

Priority **P2**. Alerts on: any single failure.

## What it is

An agent uses a Locksmith KMS key through the gateway (`services/gateway/src/kms.rs`): material from the control plane, unwrap, the operation in memory, the `kms.used` audit event.

**Impact when it fails:** Agents can't encrypt, decrypt, sign or verify with their keys.

## Find the failure

In Grafana (Explore, Loki), the failure event holds the error, its cause chain (`error_cause_chain`) and the stack trace (`exception_stacktrace`):

```logql
{service_name=~".+"} | critical_flow="kms.operation"
```

Open its trace from the event's `trace_id` to see every span of the request. The counter shows how runs end:

```promql
sum by (outcome) (increase(locksmith_critical_flow_total{flow="kms.operation"}[15m]))
```

Outcomes: `ok`, `refused` (an expected refusal, never alerted on), `failure`, `abandoned` (a panic before the run ended: a failure), `cancelled` (dropped without an end, usually a client that went away: counted, never alerted on).

## Check

1. A failure is a 5xx answer: `key_service_error` (material or unwrap), `unavailable` (no KMS configured or the control plane is down), `audit_failed` (the ledger did not take `kms.used`, so the result was withheld).
2. Refusals (no grant, a disabled key, an operation the key does not allow) are 4xx and never alert.

## Close

When it is fixed, note the cause and the fix in the alert's incident. If the failure exposed a secret in a log, follow the leak runbook in `.claude/skills/no-secrets-in-telemetry/SKILL.md` first: rotate, then delete the lines, then fix.
