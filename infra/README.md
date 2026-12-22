# infra/

Infrastructure as code and deployment packaging. No secrets committed here.

| Path | Contents |
|---|---|
| `compose/` | The local stack (`just up`) |
| `observability/` | Generated Grafana alert rules for the critical flows (`rules/critical-flows.yaml`, from `cargo run -p ls-flows --bin flow-rules`) and the Critical flows dashboard; the local `lgtm` Grafana provisions both, and an on-premise Grafana can load the same files |
| `docker/` | The self-hosted install: `locksmith.Dockerfile` (`ghcr.io/locksmith-hq/locksmith`: the `locksmith` binary and the console), `locksmith-keycloak.Dockerfile` (sign-in, with `keycloak-realm.json`), and the bundle a user downloads from a release, `compose.yaml` (the server, the gateway and Valkey share the `net` service's network, as a pod's containers do) and `.env.example`. CI builds and smoke-tests them (`image.yml`, `scripts/image-smoke.sh`, `scripts/bundle-smoke.sh`); `release.yml` publishes them |
| `helm/locksmith` | The same install as a Helm chart: the server (`serve api`, `serve gateway` and Valkey in one pod, sharing the data volume and the pod's loopback), sign-in, and a bundled or external Postgres. CI lints and renders it (`image.yml`) |

AWS infrastructure (OpenTofu), the dev console's Lambda image and every deployment live in the private `locksmith-cloud` repository, never here (decision AR-5). The server they run is `locksmith-server` (`services/server`).
