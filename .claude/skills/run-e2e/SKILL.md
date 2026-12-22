---
name: run-e2e
description: Runs Locksmith's end-to-end tests and product review with ready-made commands, presets, page walks and a report template, spending few tokens. Load when asked to run or re-run e2e tests, check main features in a sandbox, look for UI or backend issues across the product, or score the design from 0 to 10. To write a test, use e2e-playwright instead.
argument-hint: "[quick | full | review | <feature>]"
---

# Run the end-to-end tests

Everything is scripted. Do not write a script, a crawler or a browser driver for a run: if a preset can't answer
something, use `--look`, and if you need the same look twice, add it to `tests/playwright/ui/review/`.

## Presets

Pick one from the request (warm: quick 2 min, review 2 min, full 5 min, a look 6 s); without a hint, "run the e2e tests" is `quick`, and "find issues", "judge" or "score" is
`review`. The commands need no `just` (cloud sandboxes don't have it) and start the stack themselves.

| Preset | Command (`bash scripts/e2e-dev.sh …`) | What it runs |
| --- | --- | --- |
| quick | `--quick` | Console, phone and API suites without `@slow`: what a labelled pull request runs |
| full | `--full` | Every suite of the dev stack (gateway and `@slow` too) and the review walk |
| review | `--review` | Every console page on a light, dark and phone screen, and checks of known weak spots |
| one feature | `--full -g "<word>"` | The tests and checks whose title has the word (`-g "invite"`) |
| one look | `--look '<code>'` | A few lines of Playwright on the running console, signed in, workspace filled |

`selfhost`, `upgrade` and `docs` are other stacks: see `tests/playwright/README.md`.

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
5. **Use the features the walk can't judge** (below) with `--look`.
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

To set up more data, use the fixtures (`fixtures/workspace.ts`: secrets, bindings, agents, grants, MCP servers through
the API) rather than clicking. The API's own MCP server (`/mcp`) can make projects, environments and secret names, but
no values, agents or grants.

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
6. **What was tested**: commit, suites and totals, and what was not tested.

Put a screenshot beside a finding that is easier to see than to read. This repository is public: keep scores and
unfixed security findings out of it, and out of pull requests.

## Keep it ready

- A weak spot found by hand becomes a check in `ui/review/flows.spec.ts` in the same change, titled as what should
  happen. When it is fixed, move the check to the suite it belongs to.
- A new sidebar page needs nothing: the walk follows the console's own links. Data a page needs goes in `fill()`
  (`ui/review/review.ts`).
