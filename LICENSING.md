# Licensing

| Part | License |
|---|---|
| Server: control plane and gateway (`services/`) and their shared runtime (`crates/ls-service`, `crates/ls-redis`) | AGPL-3.0-only ([LICENSE](LICENSE)) |
| Web console, sign-in theme and website (`apps/web`, `apps/keycloak-theme`, `apps/site`) | AGPL-3.0-only ([LICENSE](LICENSE)) |
| Deployment files: Docker images, Compose and the Helm chart (`infra/`) | AGPL-3.0-only ([LICENSE](LICENSE)) |
| Libraries, CLI, connectors, SDKs, integrations (`crates/` other than `ls-service` and `ls-redis`, `packages/`, `integrations/`) | Apache-2.0 ([LICENSE-APACHE](LICENSE-APACHE)) |
| Desktop app and docs site (`apps/desktop`, `apps/docs`) | Apache-2.0 ([LICENSE-APACHE](LICENSE-APACHE)) |
| Agent Audit, the recorder of what agents do on a computer (`agent-audit/`) | Apache-2.0 ([LICENSE-APACHE](LICENSE-APACHE)), except its Linux kernel program (`agent-audit/crates/locksmith-agent-audit/bpf/`): GPL-2.0 ([its licence](agent-audit/crates/locksmith-agent-audit/bpf/LICENSE)), which Linux requires for the functions it uses |
| Design system: the `@locksmith-hq/ui` kit, its docs and its MCP server (`design-system/`) | Apache-2.0 ([LICENSE-APACHE](LICENSE-APACHE)) |
| Third-party components | Their own licenses ([THIRD_PARTY.md](THIRD_PARTY.md)) |

Anything else, such as `tests/`, `scripts/` and `docs/`, is AGPL-3.0-only unless a `Cargo.toml` or `package.json` inside that folder names another license (`tests/e2e`, for example, is Apache-2.0). The root `package.json` and the workspace `Cargo.toml` set the default for packages, not for the repository. The `license` field of each `Cargo.toml` and `package.json` matches this table.

Everything works without a license. Unlocking, reading, writing and exporting your secrets on your own server never depends on a subscription. In the hosted service, an unpaid renewal stops writing until it is paid; unlocking, reading and exporting stay open. Paid features are not in this repository: they are separate and private, as are the hosted service, its billing and its license server. The open code gives them places to plug in (`crates/ls-entitlements`, the `AppState` builders of `services/control-plane`, `apps/web/src/console/paid.ts`) and works with nothing plugged in.

The Enterprise server image is published publicly, like the free one. It runs as the free product until a license file is added, and an expired license falls back to the free product after a grace period; nothing is locked.
