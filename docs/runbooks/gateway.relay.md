# gateway.relay: Relay an agent request

Priority **P1**. Alerts on: more than 5% of relays failed over 5 minutes, or at least 5 failures in 30 minutes, whatever the share. The 5 leave out calls whose target was down (`error.type` starting with `upstream_`).

## What it is

An agent's request through the gateway relay (`handle_scoped` in `services/gateway/src/relay.rs`): grant and binding checks, decrypt, inject, upstream call, response redaction, audit events.

**Impact when it fails:** Agents can't work.

## Find the failure

In Grafana (Explore, Loki), the failure event holds the error, its cause chain (`error_cause_chain`) and the stack trace (`exception_stacktrace`):

```logql
{service_name=~".+"} | critical_flow="gateway.relay"
```

Open its trace from the event's `trace_id` to see every span of the request. The counter shows how runs end:

```promql
sum by (outcome) (increase(locksmith_critical_flow_total{flow="gateway.relay"}[15m]))
```

Outcomes: `ok`, `refused` (an expected refusal, never alerted on), `failure`, `abandoned` (a panic before the run ended: a failure), `cancelled` (dropped without an end, usually a client that went away: counted, never alerted on).

## Check

1. Split by the relay span's `outcome`: `decrypt_failed` and `material_error` point at secret.read, `credential_unavailable` at the source that makes the credential, `upstream_*` at the upstream service or the network, `audit_failed` or `audit_unavailable` at audit.append, `redaction_failed` at the response scanner.
2. Denials (`no_grant`, `denied`, `denied_address`, `grants_unavailable`) and a secret the relay cannot use (`secret_too_short`, `secret_unusable`) are refusals and never count toward the ratio.
3. If one upstream host dominates, the problem is probably theirs: check its status page before changing anything here.

## Close

When it is fixed, note the cause and the fix in the alert's incident. If the failure exposed a secret in a log, follow the leak runbook in `.claude/skills/no-secrets-in-telemetry/SKILL.md` first: rotate, then delete the lines, then fix.
