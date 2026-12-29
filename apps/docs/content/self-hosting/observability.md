---
description: Send a self-hosted install's logs, traces and metrics to OpenTelemetry, and load the critical-flow alert rules and dashboard into Grafana.
nav: Observability
runs: [self-hosted]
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

The repository holds Grafana files that alert on them, in
[`infra/observability`](https://github.com/locksmith-hq/locksmith/tree/main/infra/observability):

| File | What it is |
|---|---|
| `rules/critical-flows.yaml` | Grafana alert rules, one or two per critical flow (a flow with a failure share also alerts on a number of failures), each with a priority (P1 or P2), a failure threshold and a runbook link |
| `dashboards/critical-flows.json` | The Critical flows dashboard: alerts, runs by flow and outcome, failure share and the failure events |
| `dashboards/provisioning.yaml` | A Grafana dashboard provider that loads the dashboard from a folder |

The bundled stack does not load them. To use them in your Grafana:

1. Send logs and metrics to it over OTLP, as above.
2. Make sure its Loki data source has the uid `loki` and its Prometheus data source the uid `prometheus`: the rules
   and the dashboard name them by uid.
3. Copy `rules/critical-flows.yaml` into Grafana's `provisioning/alerting` folder.
4. Load the dashboard in one of two ways:
   - Import `dashboards/critical-flows.json` in **Dashboards > New > Import**.
   - Or provision it: put `critical-flows.json` in a folder of your choice on the Grafana host, set `options.path`
     in `dashboards/provisioning.yaml` to that folder (the path in the file is the bundled container's), and copy
     the YAML into Grafana's `provisioning/dashboards` folder.
5. Restart Grafana.
6. Route the alerts with a Grafana contact point. The rules carry the labels `flow` and `priority` to match on.

Take the files from the same release as your install. Each alert links to its runbook in
[`docs/runbooks`](https://github.com/locksmith-hq/locksmith/tree/main/docs/runbooks).

## Logs for a support request

The console's **Diagnostics** page shows each service's recent events, and `smith support-bundle` writes them, with
the install's settings and every secret removed, to a file on your machine. See [Troubleshooting](troubleshooting.md)
and the [`smith` CLI](../reference/cli.md).
