# console.secret_reveal: Reveal a secret in the console

Priority **P1**. Alerts on: a Sentry issue.

## What it is

The console decrypts a secret in the browser to show it. The console reports the failure to Sentry with the tag `critical_flow:console.secret_reveal`; no Grafana rule is generated for it.

**Impact when it fails:** People can't see their secrets in the console.

The value itself is never in the report: Session Replay blocks the secret fields.

## Find the failure

In Grafana (Explore, Loki), the failure event holds the error, its cause chain (`error_cause_chain`) and the stack trace (`exception_stacktrace`):

```logql
{service_name=~".+"} | critical_flow="console.secret_reveal"
```

Open its trace from the event's `trace_id` to see every span of the request. The counter shows how runs end:

```promql
sum by (outcome) (increase(locksmith_critical_flow_total{flow="console.secret_reveal"}[15m]))
```

Outcomes: `ok`, `refused` (an expected refusal, never alerted on), `failure`, `abandoned` (a panic before the run ended: a failure), `cancelled` (dropped without an end, usually a client that went away: counted, never alerted on).

## Check

1. Open the Sentry issue; it carries the trace id, which opens the backend spans in Tempo.
2. Check the seal-key route and the version routes of the control plane for errors in the same trace.

## Close

When it is fixed, note the cause and the fix in the alert's incident. If the failure exposed a secret in a log, follow the leak runbook in `.claude/skills/no-secrets-in-telemetry/SKILL.md` first: rotate, then delete the lines, then fix.
