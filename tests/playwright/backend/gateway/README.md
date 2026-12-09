# Agent gateway (`gateway` project)

No tests yet. Tests here make requests the way an agent does (relay, MCP, delegation) through the gateway on the dev
stack, and check what reached the upstream service and what the audit log recorded, using the `gateway` and `api`
clients from `fixtures/api.ts`. No browser.

To start it: have `scripts/e2e-web.sh` start `locksmith-gateway` (it listens on `127.0.0.1:8090` by default; set
`E2E_GATEWAY_URL` if not), then add `*.spec.ts` files here. Lower-level relay and connector tests stay in Rust
(`tests/e2e`, `just relay-smoke`); this folder is for flows that start in the console or the API and end at the
gateway.
