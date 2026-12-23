---
name: dev-loop
description: The ready-made commands for the work every change repeats - run Rust tests with their Postgres, regenerate openapi.json and the SDK types, typecheck and test the console, take console screenshots (light, dark, phone), open a pull request, read its failed checks and review comments. Load at the start of any code change in locksmith or locksmith-cloud, before writing a setup, screenshot, polling or pull request script of your own.
---

# The dev loop

Everything here is scripted, tested and prints little. Do not start Docker or Postgres by hand, write a Playwright
script for a picture, or compose `gh api` calls to look at a pull request. If a script lacks something, extend it in
the same pull request instead of working around it.

| To | Run (from the locksmith checkout) |
| --- | --- |
| Test Rust code | `scripts/test-rust.sh -p ls-control-plane --test shares`, or a word of the test's name |
| Test every crate the branch changes | `scripts/test-rust.sh` (long for the API: background) |
| See which lines of a crate no test runs (CI wants 85%) | `scripts/coverage.sh <crate>` |
| Refresh what an API route change generates | `scripts/test-rust.sh --gen` |
| Typecheck and test the console | `scripts/test-web.sh` (what the branch reaches), `--all`, or a test file |
| Show a page | `node scripts/shots.mjs --out <folder> '#/settings/controls'` |
| Open the pull request | `scripts/pr.sh open "fix(console): …" body.md` |
| See where it stands | `scripts/pr.sh status [number]` |
| Read a failed check | `scripts/pr.sh log "<check name>"` |
| Answer a review comment | `scripts/pr.sh reply <comment id> "Fixed in abc1234: …"` |

`just t`, `just tw`, `just shots` and `just pr` are the same.

## What to know

- **A fresh clone is not built.** "Cannot find module '@locksmith-hq/ui/…'" means the design system has no `dist` yet,
  not that packages are missing. `scripts/test-web.sh --ready` builds it. Never fix it with `npm install`: that rewrites
  `package-lock.json`.
- **Test narrowly, then let CI run the rest.** The API's whole suite takes many minutes and the pull request runs it
  anyway. While you work, name the test file. Never run two cargo commands at once: they wait for one lock.
- **Never `sleep` for a build or a check.** Start a long command in the background and go on; its end wakes you. For a
  pull request, subscribe to its activity and end the turn.
- **Push once.** The commit hook checks the staged files, and the push runs `just quick`, so running `just quick`
  yourself first is only useful to see an error earlier. A commit that passed is not checked again. The first push that
  touches Rust can take two minutes: run it in the background or with a long timeout.
- **Disk.** Tests build without debug info. When space is short, delete `target/debug/incremental` first; deleting
  `target` costs a full build.

## Screenshots

The console without an API shows sample data, so a page, a dialog or a tooltip needs no server. `--do` runs Playwright
steps first, with `page`, `screen`, `shot("name")` and `say(x)` ready:

```sh
node scripts/shots.mjs --out target/shots/pause-form --screens light,dark '#/settings/controls' --do '
  await page.getByRole("button", { name: "Pause activity" }).click();
  await shot("pause-form")'
```

A state the sample data lacks can be put in a page's store: `await page.evaluate(async () => { const m = await
import("/src/console/pages/certs-data.ts"); m.usePki.set({ state: "ready", authorities: [], certificates: [] }); })`.
For real sign-in, real saves or the gateway, use `scripts/e2e-dev.sh --look` (the `run-e2e` skill).

## In another repository

`scripts/pr.sh` acts on the repository of the folder you are in: `cd ../locksmith-cloud && ../locksmith/scripts/pr.sh
status`. Where a repository merges with its own `scripts/merge-if-green.sh`, `open` says so and leaves auto-merge alone.
`scripts/test-rust.sh --in ../locksmith-cloud/backend -p <crate>` tests a private crate with the same Postgres. From
`../locksmith-cloud`, `scripts/paid-dev.sh test` and `scripts/paid-dev.sh shots '<route>'` do the console's tests and
screenshots with that repository's own pages in place, and take them out again.
