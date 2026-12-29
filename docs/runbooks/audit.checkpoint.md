# audit.checkpoint: Sign audit checkpoints

Priority **P1**. Alerts on: more than 50% of passes failed over 15 minutes, or at least 3 failure events in 30 minutes, whatever the share.

## What it is

The scheduled pass that signs each org's audit checkpoint (`CheckpointJob` in `services/control-plane/src/checkpoint.rs`). A pass succeeds when it finishes and every due org was signed. A pass with nothing due is not counted, so idle passes never hide a failing one. A pass that keeps failing (it runs every 5 seconds) sends one critical event every 10 minutes from each process and logs a warning on the passes in between; each of them still counts as a failure.

**Impact when it fails:** New audit events are not anchored by a signed checkpoint, so tampering would go unnoticed until one is signed.

## Find the failure

In Grafana (Explore, Loki), the failure event holds the error, its cause chain (`error_cause_chain`) and the stack trace (`exception_stacktrace`):

```logql
{service_name=~".+"} | critical_flow="audit.checkpoint"
```

Open its trace from the event's `trace_id` to see every span of the request. The counter shows how runs end:

```promql
sum by (outcome) (increase(locksmith_critical_flow_total{flow="audit.checkpoint"}[15m]))
```

Outcomes: `ok`, `refused` (an expected refusal, never alerted on), `failure`, `abandoned` (a panic before the run ended: a failure), `cancelled` (dropped without an end, usually a client that went away: counted, never alerted on).

## Check

1. Look for failed passes: a database error stops a pass; `sign_failed` means the checkpoint signer (OpenBao transit or the local key) refused or was unreachable.
2. No events at all: the job is not running. Check the control plane started it (checkpoint signer configured) and that migrations are applied.
3. With an on-demand database the job only runs near requests that used the database, so an idle install never alerts (the rule needs traffic).

## Close

When it is fixed, note the cause and the fix in the alert's incident. If the failure exposed a secret in a log, follow the leak runbook in `.claude/skills/no-secrets-in-telemetry/SKILL.md` first: rotate, then delete the lines, then fix.
