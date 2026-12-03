# Testing

One row per component directory. `just test <name>` runs the row's test command, where `<name>` is the directory's last path segment (`just test control-plane`). `bash scripts/test-recipes-check.sh` (part of `just tree-check`) fails when a component directory has no row or a row names a directory that no longer exists.

## Recipes

| Path | Kind | Test command | Needs `just up` | Covered by | Notes |
|---|---|---|---|---|---|
| `crates/a0-spikes` | Rust lib | `just test a0-spikes` | no (header and lint tests); rls tests yes | `just test-rust` (partial) | Spike tests; the `rls` binary needs Postgres and is excluded from `just test-rust` |
| `crates/locksmith-mcp` | Rust bin | `just test locksmith-mcp` | no | `just test-rust` | MCP server; exercised end to end by `just connector-smoke` |
| `crates/locksmithd` | Rust bin | `just test locksmithd` | no | `just test-rust` | Local daemon; Postgres-backed tests build their own state |
| `crates/ls-agent-token` | Rust lib | `just test ls-agent-token` | no | `just test-rust` | Agent tokens: EdDSA JWTs minted by the control plane, verified by the gateway; tests must not print token values |
| `crates/ls-oidc-verify` | Rust lib | `just test ls-oidc-verify` | no | `just test-rust` | External OIDC token verification (JWKS, workload policies, abuse limits) shared by the control plane and core; tests must not print token values |
| `crates/ls-broker` | Rust lib | `just test ls-broker` | no | `just test-rust` |  |
| `crates/ls-connector` | Rust lib | `just test ls-connector` | no | `just test-rust` | Agent connector client |
| `crates/ls-core` | Rust lib | `just test ls-core` | no | `just test-rust` |  |
| `crates/ls-crypto` | Rust lib | `just test ls-crypto` | no | `just test-rust` | Secrets path: tests must not print values |
| `crates/ls-diag` | Rust lib | `just test ls-diag` | no | `just test-rust` |  |
| `crates/ls-entitlements` | Rust lib | `just test ls-entitlements` | no | `just test-rust` |  |
| `crates/ls-envelope` | Rust lib | `just test ls-envelope` | no | `just test-rust` | Envelope crypto |
| `crates/ls-http` | Rust lib | `just test ls-http` | no | `just test-rust` | Shared outbound TLS client policy |
| `crates/ls-hooks` | Rust lib | `just test ls-hooks` | no | `just test-rust` |  |
| `crates/ls-mcp-server` | Rust lib | `just test ls-mcp-server` | no | `just test-rust` | Shared Hub and Agent MCP tool registry, switch check and no-value schema test |
| `crates/ls-ipc` | Rust lib | `just test ls-ipc` | no | `just test-rust` | `just api-types` regenerates `packages/api-types` from it |
| `crates/ls-platform` | Rust lib | `just test ls-platform` | no | `just test-rust` |  |
| `crates/ls-proxy` | Rust lib | `just test ls-proxy` | no | `just test-rust` |  |
| `crates/ls-redact` | Rust lib | `just test ls-redact` | no | `just test-rust` |  |
| `crates/ls-seal-wasm` | Rust lib (WebAssembly) | `just test ls-seal-wasm` | no | `packages/seal` | ls-envelope sealing for the browser; `scripts/seal-wasm.sh` rebuilds `packages/seal/wasm` |
| `crates/ls-tenant-lint` | Rust lib | `just test ls-tenant-lint` | no | `just test-rust` |  |
| `crates/ls-update` | Rust lib | `just test ls-update` | no | `just test-rust` |  |
| `crates/ls-audit` | Rust lib | `just test ls-audit` | no (`--features postgres` tests need Docker) | `just test-rust` (core only) | Audit chain core; the `postgres` feature adds the ledger store, tested with `cargo nextest run -p ls-audit --features postgres`; secrets path |
| `crates/locksmith-audit` | Rust bin | `just test locksmith-audit` | no (`--db` tests need Docker) | `just test-rust` | Audit ledger CLI (`verify --db` / `--dir`, `export`); `tests/tamper.rs` is `just audit-tamper-test`; secrets path: prints identifiers and counts only |
| `crates/ls-pg-test` | Rust lib (test support) | `just test ls-pg-test` | no | `just test-rust` | Shared throwaway `postgres:18` harness (needs Docker) for the control-plane, gateway and ledger tests |
| `crates/ls-vault` | Rust lib | `just test ls-vault` | no | `just test-rust` | Vault; secrets path |
| `crates/smith-cli` | Rust bin | `just test smith-cli` | no | `just test-rust` | `smith` CLI; some db tests skip without Postgres |
| `services/control-plane` | Rust service (axum) | `just test control-plane` | yes (Postgres integration tests) | `just test-e2e` (partial) | Package `ls-control-plane` |
| `services/core` | Rust service (axum) | `just test core` | no | `packages/core-client` | Package `ls-core-service`; skeleton with probes and service-token auth (b2 2.1), operations in group 3; compose service `core` and `just core-check` (b2 4.x) |
| `services/gateway` | Rust service (axum) | `just test gateway` | yes (`audit_pg`) | `just relay-smoke`, `just connector-smoke` | Package `ls-gateway` |
| `apps/api` | npm NestJS API (change b1-nestjs-api) | `just test api` | no | `just test-web` | Runs `npm test --workspace apps/api`; it checks `route-table.json` against the frozen `openapi.json` and `openapi.nest.json`. `just api-openapi` regenerates `apps/api/openapi.nest.json` (Nest-only routes, NC-1) from the zod registry and checks it for drift |
| `apps/desktop` | Tauri app (npm + Rust) | `just test desktop` | no | `just apps-build` | Runs `just desktop-test` (fmt, clippy, cargo test) plus `npm test`; not in the root Cargo workspace |
| `apps/docs` | npm static site | `just test docs` | no | `just test-web` | No tests of its own; `npm run build` in `just test-web` builds it |
| `apps/keycloak-theme` | npm Keycloak login theme (Keycloakify) | `just test keycloak-theme` | no | `just test-web` | No tests of its own; `npm run build` in `just test-web` builds it, and the `e2e-web` Playwright suite signs in through it |
| `apps/site` | npm landing page (static) | `just test site` | no | `just test-web` | Runs `npm test --workspace apps/site` (the waiting list form's logic); `npm run build` in `just test-web` builds it. Hosting and the waiting list endpoint are not in this repository |
| `apps/web` | npm web console | `just test web` | no | `just test-web` | Runs `npm test --workspace apps/web` |
| `packages/agent` | npm lib | `just test agent` | no | `just test-web` | `@locksmith/agent` agent client; vitest on the mock gateway |
| `integrations/agent-vercel-ai` | npm lib | `just test agent-vercel-ai` | no | `just test-web` | `@locksmith/agent-vercel-ai` Vercel AI SDK adapter; vitest on the mock gateway |
| `integrations/agent-openai-agents` | npm lib | `just test agent-openai-agents` | no | `just test-web` | `@locksmith/agent-openai-agents` OpenAI Agents SDK (JS) adapter; vitest on the mock gateway |
| `integrations/agent-langchain` | npm lib | `just test agent-langchain` | no | `just test-web` | `@locksmith/agent-langchain` LangChain.js and LangGraph.js adapter; vitest on the mock gateway |
| `packages/api-types` | npm generated types | `just test api-types` | no | `crates/ls-ipc` | Generated by `just api-types`; covered by the `ls-ipc` export test |
| `packages/control-plane-client` | npm generated client | `just test control-plane-client` | no | `services/control-plane` | Types come from the control-plane OpenAPI file; no tests of its own |
| `packages/core-client` | npm generated client | `just test core-client` | no | `services/core` | Types come from `services/core/openapi.json`; fixtures for every operation; a drift test fails when they differ |
| `packages/seal` | npm lib (WebAssembly) | `just test seal` | no | `crates/ls-seal-wasm` | Browser sealing for console writes; the committed `wasm/` is built by `scripts/seal-wasm.sh`; its test seals and `ls-envelope` opens its vector |
| `packages/sdk` | npm lib | `just test sdk` | no | `just test-web` | `@locksmith/sdk` typed client; vitest unit tests |
| `packages/tsconfig` | npm config | `just test tsconfig` | no | `just test-web` | Shared tsconfig, checked by `tsc --noEmit` in the app builds |
| `integrations/claude-code` | agent plugin (files) | `just test claude-code` | no | `tests/adversarial` | Thin plugin (hooks, skills and commands); real integration tests come with P3 |
| `integrations/copilot` | agent plugin (files) | `just test copilot` | no | `crates/smith-cli` | Generated hook and MCP files; drift test `agents`, wrapper replay in `smith-cli --test integrations`, handshake in `locksmith-mcp --test integrations` |
| `integrations/cline` | agent plugin (files) | `just test cline` | no | `crates/smith-cli` | Generated hook script; drift test `agents`, script replay of the recorded Cline fixtures in `smith-cli --test integrations` |
| `integrations/codex` | agent plugin (files) | `just test codex` | no | `tests/adversarial` | Thin plugin (config only); real integration tests come with P3 |
| `integrations/cursor` | agent plugin (files) | `just test cursor` | no | `tests/adversarial` | Thin plugin (hooks and MCP config); real integration tests come with P3 |
| `integrations/gemini-cli` | agent plugin (files) | `just test gemini-cli` | no | `crates/smith-cli` | Generated hook and MCP files; drift test `agents`, wrapper replay in `smith-cli --test integrations`, handshake in `locksmith-mcp --test integrations` |
| `integrations/generic-mcp` | agent plugin (files) | `just test generic-mcp` | no | `crates/smith-cli` | Generated `mcp.json` stdio snippet and docs for any MCP client; drift test `agents`, handshake in `locksmith-mcp --test integrations` |
| `integrations/github-action` | CI action (composite, files) | `just test github-action` | no | `crates/smith-cli` | Thin composite action around `smith login --workload github`; login behaviour is tested by `cargo nextest run -p smith-cli workload` |
| `integrations/kiro` | agent plugin (files) | `just test kiro` | no | `crates/smith-cli` | Generated hook and MCP files; drift test `agents`, wrapper replay of the doc-derived Kiro fixtures in `smith-cli --test integrations`, handshake in `locksmith-mcp --test integrations` |
| `integrations/opencode` | agent plugin (files) | `just test opencode` | no | `crates/smith-cli` | Generated plugin and MCP files; drift test `agents`, plugin loaded with `node` (skipped when absent) in `smith-cli --test integrations`, handshake in `locksmith-mcp --test integrations` |
| `integrations/windsurf` | agent plugin (files) | `just test windsurf` | no | `crates/smith-cli` | Generated legacy hook file, not protected until the Devin Desktop format is recorded; drift test `agents`, gating test in `smith-cli --test integrations` |
| `tests/adversarial` | shell harness | `just test adversarial` | no | self | `run.sh selftest`; agent cases need `--agent`; `just adversarial-gate` runs the gateway cases against `just up` |
| `tests/api-contract` | vitest + fetch | `just test api-contract` | no (unit tests); the scenarios need `just up` and `just api` | `just api-contract <url>` | Server-agnostic HTTP scenario suite and transcript diff for the control-plane API (B4); normalised transcripts, canary values only |
| `tests/e2e` | Rust e2e (package `ls-e2e`) | `just test e2e` | yes | self | Needs `just up` and `just api`; `just relay-smoke`, `just connector-smoke`, `just audit-smoke` |
| `tests/kit` | shell + python | `just test kit` | no | self | `leak_scan_test.sh`, `mock_gateway_test.py` |

## Dev environment

The local stack (Postgres, Grafana LGTM, OpenBao, WireMock) is described in [dev-harness.md](dev-harness.md).

- `just up` starts the stack, `just down` stops it and `just reset` wipes it.
- Behind a TLS-intercepting proxy (cloud VMs), `just up` and `just up-lite` pass the CA bundle named by `SSL_CERT_FILE` (or `CREW_EXTRA_CA`) to the core image build as the `extra_ca` BuildKit secret; it is never stored in an image layer.
- `just ps` and `just logs` show what runs.
- `just psql` opens a database shell.
- `just api` and `just gateway` run the services against the stack.
- `just relay-smoke`, `just connector-smoke` and `just audit-smoke` are the smoke tests that need `just up` and `just api`. `just audit-smoke` also runs `oha` at 200 relays/s when it is installed (`AUDIT_SMOKE_LOAD=0` skips that).
- `just agent-smoke <name>` (`client`, `vercel-ai`, `openai-agents`, `langchain`; needs `just up` and `just api`) runs that agent example as the agent against a real gateway and WireMock, asserts the credential reached WireMock, and scans the artifacts and `target/agent-smoke/<name>/transcript.jsonl` for the canary and the enrolment secret.
- `just test-e2e` runs every e2e test.
- `just test-floci` runs the Floci-backed AWS tests (`floci_assume_role`, `floci_end_to_end`; needs Docker and the AWS CLI v2), then stops Floci. It fails with a Docker message when the daemon is down.
- `just audit-export`, `just audit-verify` and `just audit-tamper-test` export, verify and tamper-test the audit ledger.
- `just leak-scan` checks for leaked canary secrets after a run.
- `just adversarial-gate [--agent claude]` (needs `just up` and `just api`) runs the S6 gateway attack cases with skips counted as failures, then `just leak-scan` over the stack, the audit export and the artifacts; `--agent claude` adds the live prompts. See [tests/adversarial/README.md](../tests/adversarial/README.md).
- `just ci` is the full suite; the PR's required checks run it. Locally, run `just quick` before pushing.

## TypeScript gates

`just lint` runs `npm run lint`, which is `turbo run lint format:check knip typecheck`:

| Gate | Tool | Config | One package |
|---|---|---|---|
| `npm run lint` | oxlint 1.94.0 | `.oxlintrc.json` | `npm run lint -w <package>` |
| `npm run format:check` | oxfmt 0.79.0 | `.oxfmtrc.json` (fix with `npx oxfmt -c .oxfmtrc.json <dir>`) | `npm run format:check -w <package>` |
| `npm run knip` | knip 6.47.0 | `knip.json` (root task `//#knip`) | `npx knip --workspace <dir>` |
| `npm run typecheck` | tsc | each package's `tsconfig.json` | `npm run typecheck -w <package>` |

`just quick` runs all four when a TypeScript file changed. CI calls `just lint`, so it enforces the same gates.

## Adding a Nest-only route

1. Register its zod schemas as a `defineRoute` entry in `apps/api/src/openapi/registry.ts`.
2. Run `just api-openapi` to emit `apps/api/openapi.nest.json`; commit it.
3. Mark the path `nest` in `apps/api/route-table.json` (an operation, that is a method on a path, must be in exactly one of `services/control-plane/openapi.json` and `openapi.nest.json`).
4. Run `just sdk-gen` to regenerate the SDK types from both documents.
5. Add scenarios in `tests/api-contract` (or a reasoned exclusion); coverage reads both documents.
<!-- merge-gate smoke test 2026-11-24: safe to delete -->
