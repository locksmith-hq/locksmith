# Testing

One row per component directory. `just test <name>` runs the row's test command, where `<name>` is the directory's last path segment (`just test control-plane`). `bash scripts/test-recipes-check.sh` (part of `just tree-check`) fails when a component directory has no row or a row names a directory that no longer exists.

## Recipes

| Path | Kind | Test command | Needs `just up` | Covered by | Notes |
|---|---|---|---|---|---|
| `crates/locksmith-mcp` | Rust bin | `just test locksmith-mcp` | no | `just test-rust` | MCP server; exercised end to end by `just connector-smoke` |
| `crates/locksmithd` | Rust bin | `just test locksmithd` | no | `just test-rust` | Local daemon; Postgres-backed tests build their own state |
| `crates/ls-agent-token` | Rust lib | `just test ls-agent-token` | no | `just test-rust` | Agent tokens: post-quantum (ML-DSA-44 + Ed25519) JWTs minted by the control plane, verified by the gateway; tests must not print token values |
| `crates/ls-oidc-verify` | Rust lib | `just test ls-oidc-verify` | no | `just test-rust` | External OIDC token verification (JWKS, workload policies, abuse limits) shared by the control plane and core; tests must not print token values |
| `crates/ls-broker` | Rust lib | `just test ls-broker` | no | `just test-rust` |  |
| `crates/ls-connector` | Rust lib | `just test ls-connector` | no | `just test-rust` | Agent connector client |
| `crates/ls-core` | Rust lib | `just test ls-core` | no | `just test-rust` |  |
| `crates/ls-crypto` | Rust lib | `just test ls-crypto` | no | `just test-rust` | Secrets path: tests must not print values |
| `crates/ls-diag` | Rust lib | `just test ls-diag` | no | `just test-rust` |  |
| `crates/ls-entitlements` | Rust lib | `just test ls-entitlements` | no | `just test-rust` |  |
| `crates/ls-envelope` | Rust lib | `just test ls-envelope` | no | `just test-rust` | Envelope crypto |
| `crates/ls-kms` | Rust lib | `just test ls-kms` | no | `just test-rust` | KMS key engine: AES-256-GCM, X-Wing, HMAC, ML-DSA and hybrid signatures; independent vectors in `tests/` |
| `crates/ls-flags` | Rust lib | `just test ls-flags` | no | `just test-rust` | Release toggles: flag documents, evaluator and in-memory cache; no store needed |
| `crates/ls-flows` | Rust lib | `just test ls-flows` | no | `just test-rust` | Critical flows: registry, failure events, counter, a call site for every flow a service alerts on |
| `crates/ls-http` | Rust lib | `just test ls-http` | no | `just test-rust` | Shared outbound TLS client policy |
| `crates/ls-hooks` | Rust lib | `just test ls-hooks` | no | `just test-rust` |  |
| `crates/ls-secret-files` | Rust lib | `just test ls-secret-files` | no | `just test-rust` | The one list of files that hold secrets; a new place is one line |
| `crates/ls-mcp-server` | Rust lib | `just test ls-mcp-server` | no | `just test-rust` | Shared Hub and Agent MCP tool registry, switch check and no-value schema test |
| `crates/ls-ipc` | Rust lib | `just test ls-ipc` | no | `just test-rust` |  |
| `crates/ls-pki` | Rust lib | `just test ls-pki` | no | `just test-rust` | Certificate authority engine: post-quantum (ML-DSA) and composite certificates, CSRs, revocation lists; OpenSSL interop tests are `--ignored` and need OpenSSL 3.5+ in `LS_PKI_OPENSSL` |
| `crates/ls-platform` | Rust lib | `just test ls-platform` | no | `just test-rust` |  |
| `crates/ls-proxy` | Rust lib | `just test ls-proxy` | no | `just test-rust` |  |
| `crates/ls-providers` | Rust lib | `just test ls-providers` | no | `just test-rust` | Secrets-provider integrations: manifests, the Provider trait, HTTP adapter, sync/import runtime; conformance suite in `tests/` |
| `crates/ls-redact` | Rust lib | `just test ls-redact` | no | `just test-rust` |  |
| `crates/ls-redis` | Rust lib | `just test ls-redis` | no | `just test-rust` | The shared Redis connection (gateway short-lived credentials, console sessions); the backends' valkey tests run in their own crates (Docker) |
| `crates/ls-seal-wasm` | Rust lib (WebAssembly) | `just test ls-seal-wasm` | no | `packages/seal` | ls-envelope sealing for the browser; `scripts/seal-wasm.sh` rebuilds `packages/seal/wasm` |
| `crates/ls-service` | Rust lib | `just test ls-service` | no | `just test-rust` | What every Locksmith HTTP service shares: bearer parsing, readiness, telemetry |
| `crates/ls-ssh` | Rust lib | `just test ls-ssh` | no | `just test-rust` | SSH logins for agents: key files, agent messages and the checks before a login is signed; needs `ssh-keygen` |
| `crates/ls-tenant-lint` | Rust lib | `just test ls-tenant-lint` | no | `just test-rust` |  |
| `crates/ls-update` | Rust lib | `just test ls-update` | no | `just test-rust` |  |
| `crates/ls-agents` | Rust lib | `just test ls-agents` | no | `just test-rust` | Finds coding agents and sets up the hook, the MCP server and the sandbox in their settings; drift test of `integrations/`; works in a temporary home folder |
| `crates/ls-audit` | Rust lib | `just test ls-audit` | no (`--features postgres` tests need Docker) | `just test-rust` (core only) | Audit chain core; the `postgres` feature adds the ledger store, tested with `cargo nextest run -p ls-audit --features postgres`; secrets path |
| `crates/locksmith-audit` | Rust bin | `just test locksmith-audit` | no (`--db` tests need Docker) | `just test-rust` | Audit ledger CLI (`verify --db` / `--dir`, `export`); `tests/tamper.rs` is `just audit-tamper-test`; secrets path: prints identifiers and counts only |
| `crates/ls-pg-test` | Rust lib (test support) | `just test ls-pg-test` | no | `just test-rust` | Shared throwaway `postgres:18` harness (needs Docker) for the control-plane, gateway and ledger tests |
| `crates/ls-vault` | Rust lib | `just test ls-vault` | no | `just test-rust` | Vault; secrets path |
| `crates/smith-cli` | Rust bin | `just test smith-cli` | no | `just test-rust` | `smith` CLI; some db tests skip without Postgres; `tests/ssh.rs` (Linux) logs in to a real server and needs `openssh-server` |
| `services/control-plane` | Rust service (axum) | `just test control-plane` | yes (Postgres integration tests) | `just test-e2e` (partial) | Package `ls-control-plane` |
| `services/core` | Rust service (axum) | `just test core` | no | `just test-rust` | Package `ls-core-service`; audit, token, enrollment-secret and data-key operations for the API; compose service `core` and `just core-check` (b2 4.x) |
| `services/gateway` | Rust service (axum) | `just test gateway` | yes (`audit_pg`) | `just relay-smoke`, `just connector-smoke` | Package `ls-gateway` |
| `services/server` | Rust service (axum) | `cargo test -p ls-server` | yes (`sealed_pg`) | none | Package `ls-server`; binary `locksmith-server` (API and core in one process) |
| `agent-audit` | Rust bin and libs, a Cargo workspace of its own | `just agent-audit` | no | `agent-audit/tests/machine` (needs administrator rights) | Agent Audit: format, lints for three systems, licences, tests, 85% coverage (`agent-audit/coverage.toml`); on Linux needs `clang` and `libbpf-dev`. The `agent-audit-machines` workflow records a pretend agent and five real ones on Linux, Windows and macOS |
| `apps/desktop` | Tauri app (npm + Rust) | `just test desktop` | no | `just apps-build` | Runs `just desktop-test` (fmt, clippy, cargo test) plus `npm test`; not in the root Cargo workspace |
| `apps/docs` | npm static site | `just test docs` | no | `just test-web` | `node --test`: the self-hosting Settings reference matches the code and is regenerated (`npm run gen`); the build fails otherwise. `just docs-check` (hygiene) runs the code check alone |
| `apps/keycloak-theme` | npm Keycloak login theme (Keycloakify) | `just test keycloak-theme` | no | `just test-web` | No tests of its own; `npm run build` in `just test-web` builds it, and the Playwright `web` project (`just e2e`) signs in through it |
| `apps/site` | npm landing page (static) | `just test site` | no | `just test-web` | Runs `npm test --workspace apps/site` (the waiting list form's logic); `npm run build` in `just test-web` builds it. Hosting and the waiting list endpoint are not in this repository |
| `apps/web` | npm web console | `just test web` | no | `just test-web` | Runs `npm test --workspace apps/web` |
| `packages/browser-telemetry` | npm lib | `just test browser-telemetry` | no | `just test-web` | `@locksmith/browser-telemetry`: Sentry for the console and the site behind a build-time DSN, the secret scrubber every report passes, the `ls.session_id` baggage and the `critical_flow` tag; tests check no DSN loads nothing, and a canary secret sent through the real SDK with a fake transport never comes out |
| `packages/control-plane-client` | npm generated client | `just test control-plane-client` | no | `services/control-plane` | Types come from the control-plane OpenAPI file; tests check the path, method and body each function sends |
| `packages/emails` | npm lib | `just test emails` | no | `services/control-plane` | `@locksmith/emails`: the email layout (console logo, font, light and dark colours) on react-email; a test keeps its colours equal to the design tokens; `npm run logo -w @locksmith/emails` redraws `src/logo.ts` from the kit's Wordmark |
| `packages/integrations` | npm lib | `just test integrations` | no | `just test-web` | `@locksmith/integrations`: one catalog file per IDE, app or agent framework (how it connects to the gateway's `/mcp`); the console's Connect panel renders it; its test renders every entry for OAuth, token and stdio and checks the JSON, TOML, TypeScript, Python and deeplinks parse |
| `packages/seal` | npm lib (WebAssembly) | `just test seal` | no | `crates/ls-seal-wasm` | Browser sealing for console writes; the committed `wasm/` is built by `scripts/seal-wasm.sh`; its test seals and `ls-envelope` opens its vector |
| `packages/service-catalog` | npm lib | `just test service-catalog` | no | `services/control-plane`, `apps/web` | Known services (GW-2): key prefix to origin, header and template; the console detects a service before sealing, the API makes its binding; tests check every entry is a valid relay binding |
| `packages/web-parts` | npm lib | `just test web-parts` | no | `just test-web` | `@locksmith/web-parts`: what the web apps share and the design system does not have: the marks of the ways to sign in, the waiting list request, and what their tests set up in jsdom |
| `packages/sdk` | npm lib | `just test sdk` | no | `just test-web` | `@locksmith/sdk` typed client; vitest unit tests |
| `packages/tsconfig` | npm config | `just test tsconfig` | no | `just test-web` | Shared tsconfig, checked by `tsc --noEmit` in the app builds |
| `integrations/claude-code` | agent plugin (files) | `just test claude-code` | no | `tests/adversarial` | Thin plugin (hooks, skills and commands); real integration tests come with P3 |
| `integrations/claude-gateway` | agent plugin (files) | `npm test --workspace packages/integrations` | no | `services/control-plane` | Thin plugin (gateway MCP over OAuth, skills, hooks); the sign-in it relies on is tested in `services/control-plane` (`tests/oauth.rs`) and the gateway's discovery in `ls-gateway` (`tenants`); validate with `claude plugin validate integrations/claude-gateway`; `packages/integrations` tests check it never asks for an address |
| `integrations/antigravity` | agent plugin (files) | `just test antigravity` | no | `crates/smith-cli` | Generated hook and MCP files; drift test in `ls-agents`, fixture replay in `smith-cli --test integrations`, golden fixtures in `ls-hooks`, handshake in `locksmith-mcp --test integrations` |
| `integrations/copilot` | agent plugin (files) | `just test copilot` | no | `crates/smith-cli` | Generated hook and MCP files; drift test in `ls-agents`, wrapper replay in `smith-cli --test integrations`, handshake in `locksmith-mcp --test integrations` |
| `integrations/cline` | agent plugin (files) | `just test cline` | no | `crates/smith-cli` | Generated hook script; drift test in `ls-agents`, script replay of the recorded Cline fixtures in `smith-cli --test integrations` |
| `integrations/codex` | agent plugin (files) | `just test codex` | no | `tests/adversarial` | Thin plugin (config only); real integration tests come with P3 |
| `integrations/cursor` | agent plugin (files) | `just test cursor` | no | `tests/adversarial` | Thin plugin (hooks and MCP config); real integration tests come with P3 |
| `integrations/gemini-cli` | agent plugin (files) | `just test gemini-cli` | no | `crates/smith-cli` | Generated hook and MCP files; drift test in `ls-agents`, wrapper replay in `smith-cli --test integrations`, handshake in `locksmith-mcp --test integrations` |
| `integrations/generic-mcp` | agent plugin (files) | `just test generic-mcp` | no | `crates/smith-cli` | Generated `mcp.json` stdio snippet and docs for any MCP client; drift test in `ls-agents`, handshake in `locksmith-mcp --test integrations` |
| `integrations/github-action` | CI action (composite, files) | `just test github-action` | no | `crates/smith-cli` | Thin composite action around `smith login --workload github`; login behaviour is tested by `cargo nextest run -p smith-cli workload` |
| `integrations/github-scan` | CI action (composite, files) | `just test github-scan` | no | `crates/smith-cli` | Thin composite action around `smith scan --report`; what it sends is tested by `cargo nextest run -p smith-cli --test scan_report` |
| `integrations/kiro` | agent plugin (files) | `just test kiro` | no | `crates/smith-cli` | Generated hook and MCP files; drift test in `ls-agents`, wrapper replay of the doc-derived Kiro fixtures in `smith-cli --test integrations`, handshake in `locksmith-mcp --test integrations` |
| `integrations/opencode` | agent plugin (files) | `just test opencode` | no | `crates/smith-cli` | Generated plugin and MCP files; drift test in `ls-agents`, plugin loaded with `node` (skipped when absent) in `smith-cli --test integrations`, handshake in `locksmith-mcp --test integrations` |
| `integrations/windsurf` | agent plugin (files) | `just test windsurf` | no | `crates/smith-cli` | Devin Desktop `hooks.v1.json`, docs-derived; drift test in `ls-agents`, fixture replay in `smith-cli --test integrations`, golden fixtures in `ls-hooks` |
| `tests/adversarial` | shell harness | `just test adversarial` | no | self | `run.sh selftest`; agent cases need `--agent`; `just adversarial-gate` runs the gateway cases against `just up` |
| `tests/e2e` | Rust e2e (package `ls-e2e`) | `just test e2e` | yes | self | Needs `just up` and `just api`; `just relay-smoke`, `just connector-smoke`, `just audit-smoke` |
| `tests/playwright` | Playwright e2e (npm `@locksmith/e2e-playwright`) | `just test playwright` | yes (`just e2e` brings up the dev stack) | `just e2e`, `just e2e selfhost`, `just e2e upgrade <release>` | One project per platform (`ui/web`, `ui/mobile`, `ui/desktop`, `ui/selfhost`, `ui/upgrade`) and per backend service (`backend/api`, `backend/gateway`); `just test playwright` typechecks and lists the tests without a stack. See [its README](../tests/playwright/README.md) for where a new test goes |
| `tests/kit` | shell + python | `just test kit` | no | self | `leak_scan_test.sh` |

## Coverage: at least 85%

CI fails when the tests run less than 85% of the lines of any one Rust crate or web package. The number is per crate and per package, so a well-tested one never hides another.

| Part | Where it is enforced | See it locally |
|---|---|---|
| Rust | the `rust-coverage` job of `ci.yml`, part of the required `rust` check: it adds up what the three test runners covered (`scripts/coverage.py`, settings in `scripts/coverage.toml`) | `just coverage <crate>`: the lines no test runs, and the share |
| Web | `npm test` of each package (`scripts/web-coverage.ts`; Node's own `--test-coverage-lines` in `design-system/mcp`), part of the required `web` check | `npm test -w <package>` |

- Write a test for what a user or a caller can see: an answer, a refusal, a record in the audit log. A test that only makes a line run is worse than none, because it hides that nothing checks that line.
- Start with the refusals and the failures. They are the lines most often missed, and in this product they matter most.
- A file may be left out only when no test here can run it or a tool generates it, with the reason beside it in `scripts/coverage.toml`. Never lower the number.
- A pull request measures only the crates it can affect, and main measures all of them. Two crates whose tests run each other's program (`smith-cli` starts `locksmithd`) are always measured together (`TOGETHER` in `scripts/affected-crates.py`).

## Dev environment

The local stack (Postgres, Grafana LGTM, OpenBao, WireMock) is described in [dev-harness.md](dev-harness.md).

- `just t`, `just tw`, `just shots` and `just pr` are the everyday loop: Rust tests with their own Postgres, console tests, console screenshots and pull requests. The `dev-loop` skill (`.claude/skills/dev-loop`) describes them; none needs the stack.
- `just up` starts the stack, `just down` stops it and `just reset` wipes it.
- Behind a TLS-intercepting proxy (cloud VMs), `just up` and `just up-lite` pass the CA bundle named by `SSL_CERT_FILE` (or `CREW_EXTRA_CA`) to the core image build as the `extra_ca` BuildKit secret; it is never stored in an image layer.
- `just ps` and `just logs` show what runs.
- `just psql` opens a database shell.
- `just api` and `just gateway` run the services against the stack.
- `just relay-smoke`, `just connector-smoke` and `just audit-smoke` are the smoke tests that need `just up` and `just api`. `just audit-smoke` also runs `oha` at 200 relays/s when it is installed (`AUDIT_SMOKE_LOAD=0` skips that).
- `just test-e2e` runs every Rust e2e test; `just e2e`, `just e2e selfhost` and `just e2e upgrade <release>` run the Playwright projects (see [tests/playwright](../tests/playwright/README.md)).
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

## Adding or changing an API route

1. Write the handler and its tests in `services/control-plane`.
2. Run `just t --gen`: it regenerates `services/control-plane/openapi.json`, the SDK types and the authorization matrix. Commit them.
<!-- merge-gate smoke test 2026-11-24: safe to delete -->
