# infra/

Infrastructure as code and deployment packaging. No secrets committed here.

| Path | Contents |
|---|---|
| `compose/` | The local stack (`just up`) |
| `docker/` | `locksmith.Dockerfile`, the self-hosted image (`ghcr.io/locksmith-hq/locksmith`): the `locksmith` binary and the console. CI builds and smoke-tests it (`image.yml`, `scripts/image-smoke.sh`); `release.yml` publishes it |

AWS infrastructure (OpenTofu), the dev console's Lambda image and every deployment live in the private `locksmith-cloud` repository, never here (decision AR-5). The server they run is `locksmith-server` (`services/server`).
