# secret.export: Export secrets

Priority **P1**. Alerts on: a Sentry issue.

## What it is

A person exports their secrets. Export runs in the browser and the CLI, so no service can log its failure. The console reports it to Sentry with the tag `critical_flow:secret.export`; no Grafana rule is generated for it. The CLI does not report it yet.

**Impact when it fails:** People can't take their secrets out. Export must never be blocked by licensing, billing or a hold.

## Find the failure

In Grafana (Explore, Loki), the failure event holds the error, its cause chain (`error_cause_chain`) and the stack trace (`exception_stacktrace`):

```logql
{service_name=~".+"} | critical_flow="secret.export"
```

Open its trace from the event's `trace_id` to see every span of the request. The counter shows how runs end:

```promql
sum by (outcome) (increase(locksmith_critical_flow_total{flow="secret.export"}[15m]))
```

Outcomes: `ok`, `refused` (an expected refusal, never alerted on), `failure`, `abandoned` (a panic before the run ended: a failure), `cancelled` (dropped without an end, usually a client that went away: counted, never alerted on).

## Check

1. Check the console's Sentry issues tagged `critical_flow:secret.export`.
2. If the failure follows a plan or hold change, that is a bug: export never depends on either (AGENTS.md security rules).

## Close

When it is fixed, note the cause and the fix in the alert's incident. If the failure exposed a secret in a log, follow the leak runbook in `.claude/skills/no-secrets-in-telemetry/SKILL.md` first: rotate, then delete the lines, then fix.
