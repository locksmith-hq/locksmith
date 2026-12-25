---
name: e2e-playwright
description: How to write a Locksmith end-to-end test in tests/playwright, with the ready-made setups (stacks and fixtures) that give a test a workspace, secrets, bindings, agents, gateways, a fake upstream service and the store, so the test holds only the behaviour it checks. Load before adding or changing a Playwright test, a fixture, a stack or an e2e workflow, or when asked to test a flow across the console, the API and the gateway end to end.
---

# End-to-end tests with Playwright

Every Playwright test lives in `tests/playwright` (one config, one project per platform and per backend service;
`tests/playwright/README.md` says where a new test goes). This skill is the recipe book: which setup to start from,
what is real and what is faked, and the rules every test keeps.

## Real or faked

The services we ship and the infrastructure they run on are real, from `infra/compose/compose.yaml`: Postgres,
OpenBao, the core, Valkey (and Keycloak and mailpit on the dev stack). Only what we do not control in production is
faked, inside the test worker:

| In production | In the tests | Where |
| --- | --- | --- |
| A third-party API the gateway relays to | An HTTPS echo service that records each request (`upstream`) | `fixtures/mocks.ts` |
| A third-party MCP server a workspace connects | The MCP SDK's server with a read tool and a destructive one (`mcpUpstream`) | `fixtures/mocks.ts` |
| A server agents log in to over SSH | A real OpenSSH server on this machine (`startSshd`), reached with the real `smith` (`smithAs`) | `fixtures/sshd.ts` |
| An agent framework (Claude Code, an SDK app) | The official MCP SDK client on the gateway's `/mcp` (`AgentClient`) | `fixtures/agent-client.ts` |
| An agent framework, for real | The code the console shows, with the framework's newest release (project `frameworks`, nightly) | `backend/frameworks/program.ts` |
| The hosted shared gateway | `locksmith-gateway` in token mode on the stack's Valkey (`gateways`) | `fixtures/gateways.ts` |
| A person creating things in the console | API calls with the dev-only org header (`workspace`) | `fixtures/workspace.ts` |

Never fake a Locksmith service or its store to make a test pass, and never reach the internet: a test that needs an
outside service gets a mock here (only `backend/frameworks` installs packages, in a nightly job of its own).

**Why HTTPS mocks:** bindings take `https://` origins only, and the gateway checks certificates against the system
trust store. `tests/playwright/stacks/mock-tls.sh` makes a local CA that may sign only `127.0.0.1`. On macOS trust it
once (the script prints the command); on Linux the fixture hands the gateway `bundle.pem` as `SSL_CERT_FILE`. The
gateways the fixtures start set `LOCKSMITH_INSTALL=single` and `LOCKSMITH_GATEWAY_INTERNAL_HOSTS=127.0.0.1`, the only
way a token-mode gateway may reach a loopback upstream.

Images: `scripts/e2e-images.sh` rebuilds the compose images we build (`locksmith-dev/core`, `locksmith-dev/keycloak`)
only when their inputs change, and pulls them from GHCR in CI (`E2E_IMAGE_REGISTRY`).

## Stacks

Name each part by one question (the README has the details):

| Axis | Answers | Named by | Examples |
| --- | --- | --- | --- |
| Stack | what is brought up | the environment | `dev`, `selfhost`, `upgrade`, `docs`, `sample` (the console with no API) |
| Project | what is tested | the surface (one folder) | `web`, `mobile`, `api`, `gateway` |
| Tier | when it runs | a tag, picked by the CI trigger | untagged (fast), `@slow` |

`just e2e [stack] [playwright args]`: `just e2e`, `just e2e dev --project=gateway`, `just e2e selfhost`. In CI the `e2e`
workflow runs everything on the dev stack on the newest merge to main and nightly; a pull request with the `e2e` label
runs the fast tier (`web`, `mobile`, `api`, no `@slow`). A new test that needs the gateway, or takes a minute, is
main-only by its project or its `@slow` tag; never add a workflow per suite.

With a stack already up, run Playwright directly: `cd tests/playwright && E2E_API_URL=… LOCKSMITH_GATEWAY_BIN=… npx
playwright test --project=gateway -g "expires"`.

## Recipes: agents on the gateway (`fixtures/agents.ts`)

Import `test` and `expect` from `fixtures/agents`, ask for the fixtures you need, write the checks:

```ts
import { expect, relay, test } from "../../fixtures/agents";

test("the gateway injects the key and the upstream sees it", async ({ bound, gateways, upstream }) => {
  const path = `/x/${test.info().testId}`;
  expect(await relay(gateways.a, bound.agent.token, bound.uuid, bound.url(path))).toBe(200);
  expect(upstream.carried(path, "x-e2e", bound.value)).toBe(true);
});
```

| Fixture | Scope | Gives |
| --- | --- | --- |
| `workspace` | test | A new workspace (one project, one environment): `secret()`, `httpBinding()`, `agent()`, `tool()`, `mcpServer()`, `seenTools()`, `toolRisk()`, `call()` |
| `bound` | test | `workspace` plus a secret (`value`) bound to `upstream`, an agent granted it, its relay `uuid`, `url(path)`, `on(gateway)` |
| `gateways` | worker | Two gateways `a` and `b` of one deployment (shared `storeKey`) |
| `startGateway` | test | More gateways, stopped after the test: the same deployment (a restart) or `{ storeKey: newStoreKey() }` (another one), `env` to change a setting |
| `upstream` | worker | The HTTPS echo service: `origin`, `received(path)` (header names only), `carried(path, header, value)` |
| `mcpUpstream` | worker | The fake MCP server: `url`, `calls(tool)`, `lastCallAuthorized(tool, value)`; connect it with `workspace.mcpServer()` and reach it with `new AgentClient(gateway, token, "/mcp/upstream/<slug>")` |
| helpers | | `relay()`, `AgentClient` (`tools()`, `call()`, `issue()`, `secretUuid()`), `Credential`, `keys()`/`pttl()`, `storeKeys(storeKey)` |

## Recipes: users with different access (`fixtures/people.ts`)

A test about who may do what needs several users at once. Each is signed in with the console's own sign-in, over HTTP:

```ts
const team = await Team.create(2); // an owner, an admin and two members in a new workspace
const w = await Workspace.ensure(team.owner, team.org, "app", "development"); // a user is a Caller
expect((await team.member.call("GET", "/v1/projects")).status()).toBe(200);
```

| Part | Gives |
| --- | --- |
| `Person` | `call` (answer), `ok` (body, throws on a refusal), `stepUp()` (the emailed code), `invite(person, role)`, `connect()` (an agent of theirs, as an MCP client connects), `browse(page)` (their console) |
| `Team` | `owner`, `admin`, `member`, `members`, `everyone` |
| `furnish(owner, mark)` | One of everything in the workspace, every name holding `mark`; returns the ids by route parameter |
| `operations()` (`fixtures/contract.ts`) | Every route of the API with a request it accepts: sweep them as each user (`backend/api/access.spec.ts`) |
| `walk(page, name, …)` (`ui/review/walk.ts`) | Every page the user can reach, with what is wrong on each |

With `E2E_ON=onprem` they sign up on the self-hosted install and join by an invite: one workspace, 100 invites a day.

A setup two specs need becomes a fixture in `fixtures/agents.ts` (`box: true`, so reports show the test's own steps);
a setup one spec needs stays in the spec.

## Rules

- **Isolation:** each test makes its own workspace and agents; nothing depends on another test or on run order.
  Tests run in parallel (`fullyParallel`), so a path a test checks on `upstream` carries `test.info().testId`.
- **Wait, never sleep:** settings, grants and blocks reach a gateway within seconds: `expect.poll(…)` with a timeout,
  never a fixed delay. A test that must wait out a real TTL calls `test.setTimeout`.
- **Exact outcomes:** assert the status or the error code the product promises (`no_relay_binding`, 403), not
  "not 200"; a 5xx must never pass for a refusal.
- **No secret in output:** traces are off in the gateway project. Never `expect(token).toBe(…)` or log a token, a
  credential or a secret's value: compare (`expect(a === b).toBe(true)`), keep credentials in `Credential` (prints as
  `lsst_<hidden>`), and report outcomes, not values.
- **UI tests** (`ui/web`) create their data through the API and click only through what they test; see
  `fixtures/console.ts` for sign-in and the guard every console test runs.
- **New faked dependency:** add it to `fixtures/mocks.ts` (in-process, on a random port, recording what it got) and to
  the table above.
- **CI:** a new stack gets a script under `scripts/`, a `just` recipe, an entry in `stacks/index.ts` and the config's
  `perStack`, and a workflow; heavy stacks run after merge to main, not on pull requests.
