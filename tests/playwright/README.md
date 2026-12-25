# Playwright end-to-end tests

Every Playwright test in the repository lives here, as one package (`@locksmith/e2e-playwright`) with one config.
Tests drive the real stack. Only what we do not control in production is faked (outside services the gateway calls,
agent frameworks), in `fixtures/mocks.ts` and `fixtures/agent-client.ts`; a folder's README says where.

## Layout

```
tests/playwright/
  playwright.config.ts   one project per folder below; E2E_STACK picks which run
  stacks/                what each stack is: addresses, the dev-only seal key, global setup
  fixtures/              shared helpers, imported by any project
    users.ts             the users tests sign in as
    console.ts           web console: sign in, reload, open a page, the guard every console test runs
    mail.ts              emails from the dev stack (mailpit): Keycloak's links, the API's sign-in codes
    keycloak.ts          makes users in the local realm (global setup, `freshUser`)
    api.ts               request clients for the API and the gateway
    agents.ts            agents on the gateway: `test` with ready-made setups (workspace, bound secret, gateways,
                         upstream mock); see .claude/skills/e2e-playwright for the recipes
    people.ts            users of a workspace, each signed in as themselves without a browser (owner, admin, members),
                         on the dev stack or on a self-hosted install
    furnish.ts           one of everything a workspace can hold
    contract.ts          every operation of openapi.json with a request made from its schema, for checks that sweep the API
    workspace.ts         a workspace of its own per test, filled through the API (dev-only org header)
    gateways.ts          gateways a test starts, configured as the hosted shared gateway
    agent-client.ts      an agent: the official MCP SDK client on /mcp, and the relay
    mocks.ts             faked outside services (an HTTPS echo upstream), run in the test worker
    clouds.ts            AWS and Google Cloud at their real names, faked: they check each signature and identity token
    sshd.ts              a real OpenSSH server, and `smith` signed in as an agent
    valkey.ts            reads the stack's Valkey (the gateways' shared store)
    selfhost.ts          the self-hosted bundle: sign-up and sign-in, projects, secrets, invites
  ui/                    what a user sees, one folder per platform
    web/                 project `web`: the console in desktop Chromium            (dev stack)
    mobile/              project `mobile`: the console on a phone screen           (dev stack)
    desktop/             project `desktop`: the Tauri app's screens                (desktop stack, not started)
    selfhost/            project `selfhost`: a new self-hosted install             (selfhost stack)
    docs/                project `docs`: the docs site (apps/docs), built and served  (docs stack)
    forms/               project `forms`: every form modal of the console fits      (sample stack)
                         without scrolling (AGENTS.md, UI rules)
    emails/              project `emails`: every email the API sends fits, reads    (emails stack)
                         and links right, on a computer and a phone, light and dark
    upgrade/             projects `upgrade-before`, `upgrade-after`: an install    (upgrade stack)
                         made on the previous release, upgraded
    review/              project `review`: a walk of every console page, checks of weak spots, `--look` and `--explore`; runs only
                         when asked for, because a failure is a finding to report           (dev stack)
  backend/               requests across the services, no browser, one folder per service
    api/                 project `api`: the Rust API                               (dev stack)
    gateway/             project `gateway`: agents on the gateway                  (dev stack)
    frameworks/          project `frameworks`: the console's code for each agent framework, run with the framework's
                         newest release, and the official MCP conformance tests; nightly and with E2E_FRAMEWORKS=1,
                         because it installs packages from the internet                (dev stack)
```

A folder with only a README has no tests yet; the README says how to start it.

## Stacks

Three things are named apart, each by one question:

- **Stack: what is brought up**, named by the environment (`dev`, `selfhost`, `upgrade`, `docs`, `sample`, `emails`, `desktop`). A script
  brings it up before Playwright runs; `E2E_STACK` names it, and the config runs only the projects that need it. A new
  environment (a deployed one, say) is a new stack.
- **Project: what is tested**, named by the surface, one folder each (`ui/web`, `backend/gateway`). A new surface is a
  new folder and project, on the stack it needs.
- **Tier: when it runs**, a tag on the test (`{ tag: "@slow" }`), chosen by the workflow's trigger with `--grep` /
  `--grep-invert`. A pull request runs the fast tier; main and the nightly run everything.

`just e2e [stack] [playwright args]` runs any of them.

| Stack | Brought up by | Projects | Command |
|---|---|---|---|
| `dev` (default) | `scripts/e2e-dev.sh`: compose (Postgres, OpenBao, core, Valkey, Keycloak, mailpit) and the Rust API on `:8080` (Keycloak sign-in, and dev auth for the fixtures); Playwright starts the console's dev server on `localhost:5173`; the `gateway` tests start their own gateways and fakes (`fixtures/agents.ts`) | `web`, `mobile`, `api`, `gateway` | `just e2e` |
| `selfhost` | `scripts/bundle-smoke.sh --e2e`: the self-hosted bundle (`infra/docker/compose.yaml`) | `selfhost` | `just e2e selfhost` |
| `upgrade` | `scripts/upgrade-smoke.sh --from <release>`: the bundle on the published `<release>` images (`upgrade-before`), then the same volumes on the local images (`upgrade-after`) | `upgrade-before`, `upgrade-after` | `just e2e upgrade <release>` |
| `docs` | Playwright's web server: `node build.mjs && node serve.mjs 4322` in `apps/docs` (the static docs site) | `docs` | `just e2e docs` |
| `sample` | Playwright's web server: the console's dev server on `localhost:5175` with no API, so every page shows sample data | `forms` | `just e2e sample` or `just e2e-forms` |
| `desktop` | not yet (see `ui/desktop/README.md`) | `desktop` | |

```sh
just e2e-prepare                 # once, online: build the images, fetch crates and Chromium
just e2e                         # dev stack, every project on it (works offline after the above)
just e2e --project=web           # one project
just e2e -g "machines"           # one test, by title
E2E_FRAMEWORKS=1 just e2e --project=frameworks   # each agent framework, needs the internet and uv (under a minute)
just e2e --grep-invert @slow     # the fast tier, as a pull request runs it
just e2e up                      # keep the stack running, so the next runs start in seconds (`just e2e down` stops it)
just e2e quick                   # the fast tier with a short summary; also `full` (everything) and `review`
E2E_WORKERS=2 just e2e           # fewer parallel workers (default 4)
just e2e selfhost                # the self-hosted bundle and its browser test
just e2e docs                    # the docs site, built and served locally
just e2e-forms                   # every form modal of the console, on sample data (about 40 seconds)
```

`quick`, `full`, `review`, `look` and `explore` are the presets of the `run-e2e` skill (`.claude/skills/run-e2e`), which says when
to use which. Without `just` (a cloud sandbox), call `bash scripts/e2e-dev.sh --quick` and so on. In a Claude Code cloud
session `scripts/e2e-cloud.sh` starts Docker and builds the two images from binaries built on the host.

The `review` project (so the presets, the saved setups and `explore`) runs on three installs, chosen with `--on`
(`just e2e on onprem review`). A check is written once and takes what differs from `stacks/target.ts`:

| `--on` | Install | Counts as |
| --- | --- | --- |
| `cloud` (default) | The local dev stack above | cloud |
| `onprem` | The self-hosted bundle on this machine, from this checkout or a release (`E2E_ONPREM_VERSION`) | on-premise |
| `dev` | The deployed dev environment (`E2E_DEV_URL`, `E2E_DEV_GATEWAY_URL`, `E2E_DEV_EMAIL`, `E2E_DEV_PASSWORD`) | cloud |

`E2E_SERVER_BIN` puts another build of the server in the `onprem` bundle, and `E2E_ONPREM_OVERRIDE` adds a compose file
to it; `E2E_API_BIN` and `E2E_GATEWAY_BIN` do the same for the local stack.

The last two have one owner and one workspace, so tests run one at a time, those tagged `@new-user` are left out, and a
run deletes what it made through the API. The suites (`web`, `gateway`...) run on the local stack only, except `backend/api/access.spec.ts`, which also runs on `onprem`.

With a stack already up, run Playwright directly: `cd tests/playwright && E2E_STACK=dev npx playwright test
--project=api`. `npm run e2e:list -w @locksmith/e2e-playwright` lists every test of the dev stack without running it.

## Where a new test goes

- **A screen or a flow a user clicks through:** `ui/<platform>/`. The console in a desktop browser is `ui/web`.
- **A flow across services with no browser** (the API, the gateway, the core, the audit log): `backend/<service>/`,
  named after the service the test starts from. Use the `api` and `gateway` clients from `fixtures/api.ts`.
- **A UI test that needs data first:** create it through `fixtures/api.ts`, not by clicking, unless the clicking is
  what the test is about.
- **A new platform or service:** a folder under `ui/` or `backend/`, and a project for it in `playwright.config.ts`
  with the stack it runs on. A new stack gets an entry in `stacks/index.ts`, its settings in the config's `perStack`,
  a script that brings it up, and a row in the table above.
- **Helpers:** in `fixtures/` once two projects need them; until then, next to the tests.
- Lower-level tests stay where they are: unit tests beside the code, Rust service tests in `tests/e2e`, attack cases in
  `tests/adversarial`.

## Conventions

- Files are `<area>.spec.ts`, named after what the user or agent does (`secrets.spec.ts`, `install.spec.ts`). A
  test's title says what happens, in plain words.
- Tests run in parallel. On the dev stack each worker signs in as its own user (worker 0 is the realm's alice, the
  others are `alice-<n>@locksmith.test`, made by `stacks/dev.setup.ts` through Keycloak's admin API), so no
  two tests share a workspace. A test that changes how its user signs in (a sign-in code, say) signs in as a user
  of its own instead: `freshUser` in `fixtures/console.ts`.
- Tests name everything they create with a run stamp (`stamp` in `fixtures/console.ts`), so they can run again on
  the same database.
- Every console test checks that the browser never calls an `/internal` route or a secret's material, and that the
  API answers no call with a server error (the automatic `calls` fixture in `fixtures/console.ts`).
- No test prints, logs or saves a secret value. Passwords here are dev-only.
- Offline: nothing the tests drive reaches the internet, except the `frameworks` project. After one prepare (or one run) online, runs need no network
  until a dependency is added or a base image changes: the compose images `locksmith-dev/core` and
  `locksmith-dev/keycloak` carry a hash of the files they are built from, and `scripts/e2e-dev.sh` rebuilds one only
  when that hash changes.

## Output

Logs of the services land in `target/e2e-dev/`, and with a preset also `summary.md`, `failures.md` and the review's
screenshots (`pages/`). A failed test keeps its trace and screenshot in
`tests/playwright/test-results/<stack>/`; on CI the HTML report is `tests/playwright/playwright-report/<stack>/`.

## CI

The `e2e` workflow runs the dev stack: everything on the newest merge to main, nightly and by hand; on a pull request with
the `e2e` label, only the fast tier (the console and API projects, no `@slow` test).
The `image` workflow runs the selfhost stack when it builds the self-hosted image, then the upgrade stack from the
latest published release (skipped while there is none).
