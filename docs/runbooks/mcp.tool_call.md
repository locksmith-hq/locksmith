# mcp.tool_call: Call an MCP tool

Priority **P2**. Alerts on: more than 10% of tool calls failed over 10 minutes, or at least 5 failures in 30 minutes, whatever the share. The 5 leave out calls whose target was down (`error.type` starting with `upstream_`).

## What it is

An agent calls a tool of the gateway's MCP server (`call_tool` in `services/gateway/src/mcp_endpoint.rs`).

**Impact when it fails:** Agents using MCP can't list their keys, relay or get short-lived credentials.

## Find the failure

In Grafana (Explore, Loki), the failure event holds the error, its cause chain (`error_cause_chain`) and the stack trace (`exception_stacktrace`):

```logql
{service_name=~".+"} | critical_flow="mcp.tool_call"
```

Open its trace from the event's `trace_id` to see every span of the request. The counter shows how runs end:

```promql
sum by (outcome) (increase(locksmith_critical_flow_total{flow="mcp.tool_call"}[15m]))
```

Outcomes: `ok`, `refused` (an expected refusal, never alerted on), `failure`, `abandoned` (a panic before the run ended: a failure), `cancelled` (dropped without an end, usually a client that went away: counted, never alerted on).

## Check

1. A failure is a tool error with a 5xx status; bad arguments, unknown tools and 401/403 answers are refusals.
2. `relay_http_request` failures are relay failures: check gateway.relay first.
3. Settings unavailable: the gateway can't read its MCP settings from the control plane.

## Close

When it is fixed, note the cause and the fix in the alert's incident. If the failure exposed a secret in a log, follow the leak runbook in `.claude/skills/no-secrets-in-telemetry/SKILL.md` first: rotate, then delete the lines, then fix.
