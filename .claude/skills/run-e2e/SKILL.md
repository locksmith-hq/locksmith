---
name: run-e2e
description: Runs Locksmith's end-to-end tests and product review with ready-made commands, presets, page walks, an explore mode that builds new setups with Locksmith's MCP tools, and a report template, spending few tokens. Load when asked to run or re-run e2e tests, check main features in a sandbox, look for UI or backend issues across the product, try a new setup or a "what if", or score the design from 0 to 10. To write a test, use e2e-playwright instead.
argument-hint: "[quick | full | review | explore <what to try> | <feature>] [on cloud | onprem | dev]"
---

# Run the end-to-end tests

The repeated work is scripted, so do not write a script, a crawler or a browser driver for a run. The thinking is
yours: `--explore` gives you Locksmith's MCP tools, agents and fake outside services, and you decide what to build with
them and what to try. A setup worth keeping goes in the shared library (`ui/review/setups.ts`) for later sessions.

## Presets

Pick one from the request (warm: quick 2 min, review 2 min, full 5 min, a look 6 s, an exploration 10 s); without a hint, "run the e2e tests" is `quick`, and "find issues", "judge" or "score" is
`review`, and "try", "what if" or a new kind of setup is `explore`. The commands need no `just` (cloud sandboxes don't have it) and start the stack themselves.

| Preset | Command (`bash scripts/e2e-dev.sh …`) | What it runs |
| --- | --- | --- |
| quick | `--quick` | Console, phone and API suites without `@slow`: what a labelled pull request runs |
| full | `--full` | Every suite of the dev stack (gateway and `@slow` too) and the review walk |
| review | `--review` | Every console page on a light, dark and phone screen, and checks of known weak spots |
| one feature | `--full -g "<word>"` | The tests and checks whose title has the word (`-g "invite"`) |
| one look | `--look '<code>'` | A few lines of Playwright on the running console, signed in, workspace filled |
| explore | `--explore '<code>'` | A setup you make up, tried as an owner, an agent and a user; no code: lists the MCP tools |

`selfhost`, `upgrade` and `docs` are other stacks: see `tests/playwright/README.md`.

### Which install

The same presets, saved setups and `--explore` code run on three installs. Put `--on <install>` first
(`bash scripts/e2e-dev.sh --on onprem --review`); without it, it is `cloud`.

| `--on` | What it is | Pick it when the request says |
| --- | --- | --- |
| `cloud` | The local stack, run as Locksmith Cloud: many workspaces, a shared gateway | nothing, "locally", "cloud" |
| `onprem` | The self-hosted bundle on this machine, as a customer installs it | "on-premise", "self-hosted", "install" |
| `dev` | The deployed dev environment. It is a cloud install, so judge it as one | "dev", "the dev env", "deployed" |

- `cloud` and `onprem` use the same ports: `--down` one (`--on onprem --down`) before you `--up` the other.
  `E2E_ONPREM_VERSION=0.1.1` tests a release in place of this checkout. `--down` throws the install away with its data.
- `dev` needs `E2E_DEV_URL`, `E2E_DEV_GATEWAY_URL`, and `E2E_DEV_EMAIL` and `E2E_DEV_PASSWORD` of a test account made for
  this (email and password, no second factor). The private repository's
  `scripts/e2e-deployed.sh --quick` (or another preset) fills in the addresses. Never ask
  for the password in chat, and never use a person's own account: a run adds to a project called `app`. Production is
  refused.
- `onprem` and `dev` have one owner and one workspace. There `--quick` builds every saved setup, `--review` and `--full`
  are the walk and the checks without those tagged `@new-user`, and a run deletes what it made, so build and try a
  setup in one `--explore`.
- `onprem --full` also checks every API route as nobody and as a member.
- Neither serves the hub MCP (`hub` is undefined): make projects with `await ensure("project", "environment")`. On `dev`
  the gateway can't reach this machine, so `upstream` is only an address that answers 200, `mcpUpstream` is not there,
  and what arrived can't be checked.
- On Kubernetes: `scripts/e2e-kube.sh --up` installs the Helm chart in a one-node cluster at the addresses of `onprem`;
  every `--on onprem` preset then runs on it. The same script runs `kubectl` and `helm` there, and `--down`.
- When both kinds matter, run the preset on `cloud` and on `onprem`, and report only where they differ.

## Steps

1. **Start the stack in the background** and keep it: `bash scripts/e2e-dev.sh --up`. The first start in a new sandbox
   builds the Rust services and two images, so give it up to 30 minutes and wait for its end, don't poll. With a warm
   stack it returns at once, and each preset then starts in seconds. After changing Rust code: `--down`, then `--up`.
2. **Run the preset** in the background and read only what it prints (also in `target/e2e-dev/summary.md`): totals per
   project and one line per failure.
3. **Sort the failures.** Is main red too? One call tells you:
   `gh api 'repos/locksmith-hq/locksmith/actions/workflows/e2e.yml/runs?branch=main&per_page=3' --jq '.workflow_runs[]|[.conclusion,.head_sha[0:7],.html_url]|@tsv'`.
   A `review` failure is a finding. A suite failure is a product bug, or a test that a redesign left behind: open
   `target/e2e-dev/failures.md` at that test only, then one `--look`.
4. **For a review, look at the contact sheets**: `target/e2e-dev/pages/<light|dark|phone>-<n>.png`, 12 pages on each.
   Open a single page (`pages/<screen>/<page>.jpg`) only to confirm something you saw.
5. **Use the features the walk can't judge** (below) with `--look` and `--explore`.
6. **Report**, then `bash scripts/e2e-dev.sh --down`.

## Spend few tokens

- Never print logs, traces, `failures.md` or the page source whole. Use `grep` or `sed -n` on the part you need.
- A sheet costs about as much as one screenshot. Read the sheets once, not the single pages.
- Put a whole question in one `--look`, with several steps in it, instead of one call for each click.
- Do not run a suite again when nothing changed. After a fix, run only what failed (`-g "<title>"`).

## One look

Names ready in the code: `page` (Playwright), `go("#/hash")`, `text(at?)`, `controls(at?)` (what can be clicked),
`button("name")`, `shot("name")` (path under `target/e2e-dev/look/`), `say(x)`, `expect`, `browser`. Failed requests and
page errors print by themselves. `E2E_LOOK_SCREEN=dark|phone` changes the screen, `E2E_LOOK_AS=<name>` the user.

```sh
bash scripts/e2e-dev.sh --look '
  await go("#/secrets/app/secrets"); await button("Add secret").click();
  say(await controls("[role=dialog]")); await shot("add-secret")'
```

The user stays the same between looks, so what one look makes, the next one finds. Never `say` a secret's value or a
token.

## Explore: build a new setup and try it

Use it when asked for something no preset covers, and after a `review` for the features the walk can't judge.

1. **Pick what to find out.** Write three to six questions worth an answer, such as "what does an agent see when its key
   moves to another environment?". Prefer what changed lately (`git log --oneline -20 origin/main`), what no test covers,
   and mixes: two projects, two agents on one key, a second MCP server, a name with odd characters, a revoke mid-way.
2. **Start from what is saved.** Run `--explore` alone once: it prints the saved setups, then each tool of the hub MCP
   and the agent MCP with its arguments. Use a saved setup when one fits (`await setups.agentsOnKey({ agents: 2 })`),
   and build only what is missing. Choose the ones the questions need. Build with the MCP tools first, because that also tests them, and use
   the API (`w.call`) for what they can't make.
3. **Build and try in one go**, one `--explore` for each setup, printing only the answers.
4. **Follow what surprises you** with a second setup. Stop when the questions are answered, or after about eight runs.
5. **Report** the setup, what you expected and what happened.
6. **Save what is worth keeping** (below).

On top of the names of a look:

| Name | Is |
| --- | --- |
| `setups.<name>({ … })` | The saved setups |
| `await ensure("project", "environment")` | The same as `at`, made first when it is not there |
| `hub` | The API's MCP server, authorized for every environment: `hub.catalog()`, `hub.call("create_project", { name })` |
| `await at("project", "environment")` | That environment, to fill: `secret(name, value())`, `httpBinding(secret, origin)`, `agent(...secrets)`, `mcpServer(url, secret)`, `toolRisk(id, tool, risk)`, `call(method, path, body)` for any API route |
| `as(agent)`, `as(agent, server.slug)` | The agent's MCP client: on the gateway's own tools, or on a connected server (Smith MCP) |
| `relay(agent, secret, url)` | A request through the gateway with the newest version of that secret (or its name): `{ status, body }` |
| `upstream`, `mcpUpstream` | A fake outside service (`origin`, `received(path)`) and a fake MCP server (`url`, `calls(tool)`), for this run only |

```sh
bash scripts/e2e-dev.sh --explore '
  const { payload: { project_id } } = await hub.call("create_project", { name: "shop" });
  const { payload: { environment_id } } = await hub.call("create_environment", { project_id, name: "qa" });
  await hub.call("create_secret", { project_id, environment_id, name: "PAY_KEY" });
  const w = await at("shop", "qa");
  const pay = await w.secret("PAY_KEY", value());        // the hub makes names only; this sets the value
  await w.httpBinding(pay, upstream.origin);
  const agent = await w.agent(pay);
  say((await relay(agent, "PAY_KEY", upstream.origin + "/charge")).status);   // 200
  say((await relay(agent, "PAY_KEY", "https://example.com/")).status);        // 403: not its host
  await go("#/access/bindings"); await shot("bindings")'
```

A new binding, grant, server or secret version reaches the gateway within about 15 seconds: wait with `expect.poll`
before calling a refusal a finding. A failed call returns `{ ok: false, code, why }`. The hub takes internal ids: `agent.uuid`, not `agent.id`, and ids from its
own lists. Projects stay for the next run, so give each a new name, or start clean
with `E2E_LOOK_AS=<name>`.

### Save a setup for later sessions

Save a setup without being asked when it found a problem, when it took more than a couple of steps to get right, or when
you would want it again. Leave out one-offs. Setups live in one file, `tests/playwright/ui/review/setups.ts`. Read it
first, then take the first of these that works:

1. **Reuse:** a saved setup already does it. Save nothing.
2. **Extend:** one is almost right. Give it an option, with a default that keeps what it does today.
3. **Combine:** yours contains one. Call it and add only your steps, as `connectedServer` does with `agentsOnKey`.
4. **Add:** nothing fits. Write a new setup of the parts above, with an `about` line that says what it is for and names
   its options.

A setup must build on every install. Take what differs from the kit or `stacks/target.ts`, never copy a setup for one
install, and give it `"mocks"` as its last argument only if it can't do without the fake outside services.

Never copy steps from another setup or fixture: a step two of them need moves to `fixtures/workspace.ts`. Keep no secret
values, tokens or ids in a setup. A problem the setup found becomes a check in `flows.spec.ts` that starts from it (the
`kit` fixture of `explore.ts`: `const s = await setups.connectedServer(kit)`).

Then run `bash scripts/e2e-dev.sh --review -g "saved setup"`, which builds every saved setup (add `--on onprem` for the other kind of install), and open a pull request:
the sandbox is thrown away, so a setup is saved only once it is merged. Say in the report what you saved.

## Judge the design

Score what you used, not what you guess; write "not tested" for the rest. Areas: sign-up and invites, setup guide,
Home, projects and environments, secrets, import from .env, share links, new agent, grants and bindings, gateway relay,
limits and approvals, block and pause, MCP servers, the API's MCP server, KMS keys, certificates, team and roles,
activity and notifications, the `smith` command line.

For each area, 0 to 10 on **Works** (does what it says), **Easy** (effort to finish the task), **Clear** (wording,
errors, what to do next), **Looks** (layout, hierarchy, consistency) and **Overall**, which is weighted by what matters
most in that area and is not an average. Then across the product: security behaviour, accessibility, visual design,
dark mode, phone, wording and errors, speed, test health.

| Score | Means |
| --- | --- |
| 9 to 10 | Nothing worth changing, or a detail |
| 7 to 8 | Good, with a clear improvement to make |
| 5 to 6 | The task can be done, but users get stuck or misled |
| 3 to 4 | The main task fails or misleads for some users |
| 0 to 2 | Doesn't work |

Every score under 9 names the one change that would raise it. Compare with the scores of the last review, when there
are any, and say what moved and why.

## Report template

A document, not chat text. In this order, each part only when it has content:

1. One sentence: the overall score, what held, what is weakest.
2. **Fix these first**: at most five, each with what the user sees and the cause with `file:line` when known.
3. **Scores by area**: Area, Works, Easy, Clear, Looks, Overall, Where it can be better.
4. **Scores across the whole product**: Aspect, Score, Why, Where it can be better.
5. **Other issues found**: Medium as a table (Issue, UI or API or CLI, What happens), Low as short bullets.
6. **What was tested**: which install, commit, suites and totals, and what was not tested.

Put a screenshot beside a finding that is easier to see than to read. This repository is public: keep scores and
unfixed security findings out of it, and out of pull requests.

## Several users

To judge roles, groups or a big workspace, start from `fixtures/people.ts` (skill `e2e-playwright`, "users with different
access"): `Team.create(8)` is an owner, an admin and eight members in seconds, on `cloud` and `onprem`; `furnish` puts
one of everything in the workspace; `walk` opens every page as one of them. On `onprem` use one worker, and the workspace
takes 100 invites a day: `--down` and `--up` starts a new one.

## Keep it ready

- A weak spot found by hand becomes a check in `ui/review/flows.spec.ts` (add the file when it is not there) in the same change,
  titled as what should happen. When it is fixed, move the check to the suite it belongs to.
- A new sidebar page needs nothing: the walk follows the console's own links. Data a page needs goes in `fill()`
  (`ui/review/review.ts`).
