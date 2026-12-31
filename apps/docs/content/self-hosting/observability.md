---
description: Send a self-hosted install's logs, traces and metrics to OpenTelemetry, load the critical-flow dashboard into Grafana and alert on failures.
nav: Observability
runs: [self-hosted]
since: 0.2.0
---

# Observability

The `locksmith` and `gateway` services write logs on stdout and can send logs, traces and metrics to an
OpenTelemetry collector over OTLP. Nothing leaves the install unless you set a collector. Every log and every exported
value goes through the same redaction: no setting logs a secret value.

## Send telemetry to a collector

Set `OTEL_EXPORTER_OTLP_ENDPOINT` in `.env` to your collector's OTLP/HTTP address, for example
`http://collector:4318`, then run `docker compose up -d`. Add `OTEL_EXPORTER_OTLP_HEADERS` when the collector needs a
key, and `LOCKSMITH_LOG_OTLP` to send more or fewer events than stdout. Every logging setting, including JSON logs,
log files and personal data in logs, is in [Settings](settings.md#logs-and-telemetry).

On Kubernetes, the Helm chart's `otlp` values (`endpoint`, `level`, `headersSecret`) set the same variables. See
[Kubernetes](kubernetes.md).

### Try it with the bundled stack

The compose file has an optional all-in-one Grafana stack (an OpenTelemetry collector with Grafana, Loki, Tempo and
Prometheus in one container). It is meant for a first look, not for production:

```bash
docker compose --profile observability up -d
```

Set `OTEL_EXPORTER_OTLP_ENDPOINT=http://lgtm:4318` in `.env`, run `docker compose up -d` again, and open Grafana at
`http://localhost:3000` on the server itself.

## Health checks

The server answers `GET /healthz` (it is running) and `GET /readyz` (it is ready to serve). Point your load balancer
or uptime monitor at them.

## Critical-flow alerts

Locksmith marks the operations users depend on most as critical flows: reading and writing a secret, signing in, the
gateway relay, MCP tool calls, KMS operations and the audit log. When one fails, its service logs a failure event
with the flow's name (`critical_flow`), the error and its causes.

Each run also counts in the metric `locksmith_critical_flow_total`, with the labels `flow` and `outcome` (`ok`,
`refused`, `failure`, `abandoned` or `cancelled`). `refused` is an expected refusal, such as a missing permission, and
is not a failure.

### Alert on a failure

Send logs and metrics to your collector, as above, and make alert rules in your own monitoring. The queries below are
for Grafana with Loki and Prometheus. They return nothing while all is well, so in each rule set **Alert state if no
data or all values are null** to **Normal**, or Grafana alerts on a healthy install.

Some flows should never fail. This query counts their failures. Alert when it is above 0:

```logql
sum by (critical_flow) (count_over_time(
  {service_name=~".+"} | critical_flow=~"secret.read|secret.write|audit.append|kms.operation"
    | (detected_level=~"critical|fatal" or critical="true") [5m]
))
```

Other flows fail now and then for reasons outside Locksmith, such as a target that is down. Give each of them two rules,
one on the share of runs that failed and one on the number of failures:

| Flow | Share that failed | Failures in 30 minutes |
| --- | --- | --- |
| `gateway.relay` | above 5% in 5 minutes | 5 or more |
| `mcp.tool_call` | above 10% in 10 minutes | 5 or more |
| `auth.sign_in` | above 20% in 10 minutes | 5 or more |
| `audit.checkpoint` | above 50% in 15 minutes | 3 or more |

This Prometheus query is the share for `gateway.relay`. Alert when it is above 0.05:

```promql
(sum(increase(locksmith_critical_flow_total{flow="gateway.relay",outcome=~"failure|abandoned"}[5m]))
  or sum(increase(locksmith_critical_flow_total{flow="gateway.relay"}[5m])) * 0)
  / sum(increase(locksmith_critical_flow_total{flow="gateway.relay"}[5m]))
```

On an install with little traffic the share can miss failures. This Loki query counts them, without the targets that were
down. Alert when it is above 4:

```logql
sum(count_over_time(
  {service_name=~".+"} | critical_flow="gateway.relay"
    | (detected_level=~"critical|fatal" or critical="true") | error_type!~"upstream_.*" [30m]
))
```

### The Critical flows dashboard

The repository has a Grafana dashboard with the runs by flow and outcome, the failure share, the failure events and
the alerts that fire, in
[`infra/observability/dashboards`](https://github.com/locksmith-hq/locksmith/tree/main/infra/observability/dashboards).
The bundled stack does not load it. To use it in your Grafana:

1. Make sure the Loki data source has the uid `loki` and the Prometheus data source the uid `prometheus`: the dashboard
   names them by uid.
2. Load the dashboard in one of two ways:
   - Import `critical-flows.json` in **Dashboards > New > Import**.
   - Or provision it: put `critical-flows.json` in a folder of your choice on the Grafana host, set `options.path` in
     `provisioning.yaml` to that folder (the path in the file is the bundled container's), copy the YAML into Grafana's
     `provisioning/dashboards` folder and restart Grafana.

Take the files from the same release as your install.

## Logs for a support request

The console's **Administration > Diagnostics** page shows each service's recent events, and `smith support-bundle` writes them, with
the install's settings and every secret removed, to a file on your machine. See [Troubleshooting](troubleshooting.md)
and the [`smith` CLI](../reference/cli.md).
