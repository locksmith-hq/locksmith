# Agent gateway (`gateway` project, `dev` stack)

Agents as a framework runs them, on gateways configured as the hosted shared gateway: relay, Smith MCP tools,
short-lived credentials. Each test makes its own workspace through the API; the gateways, the upstream service and the
agent (the official MCP SDK client) are started by the fixtures. Start from `fixtures/agents.ts`; the recipes and
rules are in `.claude/skills/e2e-playwright/SKILL.md`. Run: `just e2e dev --project=gateway` (CI: after every merge to main and nightly, not on pull requests).

Lower-level relay and connector tests stay in Rust (`tests/e2e`, `just relay-smoke`).
