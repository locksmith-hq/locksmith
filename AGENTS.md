# Locksmith monorepo

Locksmith is an open-source secrets platform and credential gateway for AI coding agents. Agents perform authenticated operations without ever holding the credential.

## Build and test
- `just ci` runs fmt, lint, test-rust, test-web, npm-audit, tree-check, diagram-check, docs-check, public-check, migration-guard, dev-stack-check, log-check, affected-check and workflow-lint. Never run it locally: the PR's required checks run it.
- Before every push run `just quick` (fmt and lint of your branch's committed changes) plus the tests you touched (`cargo test -p <crate>`).
- Local checks catch errors before CI. `npm install` turns on the git hooks (`.githooks`; or `just hooks`): pre-commit checks the staged files (rustfmt, oxfmt, oxlint, typecheck of the owning npm workspaces and their dependents, file names that differ only in case); pre-push runs `just quick`, tree-check and the migration guard. Claude Code also formats and lints each file it edits and typechecks or `cargo check`s uncommitted changes before ending a turn (`.claude/settings.json`, `scripts/hooks/`). Never skip them with `--no-verify`: fix what they report.
- Load the `dev-loop` skill before a code change: it has the ready-made commands for Rust tests with their Postgres (`just t`), console tests (`just tw`), console screenshots (`just shots`) and pull requests (`just pr`). Write no setup, screenshot or polling script of your own.
- Load the `domain-model` skill before writing a test or a change that needs a workspace, project, environment, secret, agent, grant or binding: it says how they fit together and has the ready-made way to create each one.
- **Tests cover at least 85% of the lines of every Rust crate and web package, and CI fails below it** ([docs/testing.md](docs/testing.md)). `just coverage <crate>` lists the lines no test runs; a web package's `npm test` checks its own share. Test what a user or caller can see, refusals first, never a line for its own sake, and never lower the number or leave out a file to pass.
- Other recipes: `just up` / `just down` (local stack), `just dev <app>`, and `cargo test -p <crate>` for a single crate.
- npm workspaces only. Never use pnpm or yarn. After changing a `package.json`, run `npm i` in that package's directory. `turbo.json` runs the JavaScript tasks (`npm run lint|build|test` call `turbo run`); TypeScript is checked with oxlint, oxfmt and knip.

## Layout
| Path | Contents |
|---|---|
| `crates/` | Rust libraries and binaries |
| `services/` | axum backends |
| `apps/` | web, docs, site, desktop (Tauri) |
| `packages/` | shared TypeScript |
| `integrations/` | thin agent plugins |
| `design-system/` | the component kit, published as `@locksmith-hq/ui`, and its docs site. Owner-reviewed (CODEOWNERS): do not take work here unless the owner asks |
| `infra/` | compose, helm (AWS and OpenTofu live in the private `locksmith-cloud` repo) |
| `tests/` | e2e (Rust in `tests/e2e`, Playwright in `tests/playwright`) and adversarial tests |
| `scripts/` | tooling |

`scripts/tree-check.sh` enforces this layout.

## The backend is Rust only
Services, the core and the API are written in Rust (owner decision AR-7, 2026-12-05). The API is `locksmith-api` (crate `ls-control-plane`, in `services/control-plane`); it serves every route. The NestJS API (`apps/api`) is deleted.
- Write no backend code in TypeScript. A new route goes in `services/control-plane`, with its tests.
- `services/control-plane/openapi.json` is the API contract. After a route change regenerate it and the SDK types: `UPDATE_OPENAPI=1 cargo test -p ls-control-plane --test openapi`, then `npm run gen` in `packages/sdk`.
- The console, the design system and the other web apps stay TypeScript.

## CI policy (GitHub Actions)
The repo is public, so Actions minutes are free. A PR runs only the jobs its files can affect (`.github/affected.yml`: a web-only change skips the Rust jobs, a change to docs, agent skills, changesets, dev scripts or an unrelated workflow runs only `hygiene`), the Rust tests of only the crates it changes and their dependents (`scripts/affected-crates.py`), and the slow macOS and image jobs only when it touches platform code or the image. `just affected-check` tests these rules: when a test starts to read a file outside its crate or package, make sure the file is not left out there. Main and the nightly run (01:30 UTC) run everything; when merges land faster than main's run ends, the next run is of the newest one and the merges between show as cancelled:
- `ci`: hygiene (tree-check, diagram-check, docs-check, task guard, public-check, affected-check, workflow-lint: actionlint + zizmor, gitleaks), Rust (`rust-lint`: fmt, clippy, cargo-deny, doc tests; `rust-test`: the nextest run split over three runners with `--partition slice:M/N`; `rust`, the required check, passes when both passed or were skipped), web (lint, build, tests) and desktop (the desktop app's fmt, clippy and tests);
- `ci-platforms`: macOS tests and the desktop app's bundle, and a Windows check that is paused;
- `adversarial`: the scripted adversarial cases (live cases run nightly and on main).

Windows support is paused (owner decision, 2026-12-19): the Windows check runs only when the repository variable `WINDOWS_CI` is `true`. Its job name stays, because a skipped required check counts as passed. Do not take Windows work until the owner restarts it. The desktop app is being rebuilt for macOS and Linux (owner decision, 2026-12-25): each page and each Rust part has its own folder (`apps/desktop/README.md`).

Every `uses:` names a full commit SHA with its tag in a comment (`actions/checkout@<40-hex sha> # v4.4.0`); Renovate (`helpers:pinGitHubActionDigests`) updates them, and `just workflow-lint` (actionlint, zizmor) fails on an unpinned action. A zizmor finding you accept goes in `.github/zizmor.yml` with its reason.

CI jobs call the same `just` recipes as `just ci`, so run `just quick` locally and let CI run the full suite.

## Pull requests and merging
- Every PR title is a Conventional Commit: `type(scope): subject`, e.g. `feat(api): sign-in codes by email`, `fix(console): keep the filter on reload`. Types: feat, fix, perf, refactor, docs, test, ci, build, chore, style, revert. A breaking change adds `!` before the colon (`feat(api)!: ...`). The `pr-title` check enforces it (`scripts/conventional.py`). The title becomes the changelog line and decides the next version: feat bumps the minor, fix and perf the patch, a breaking change the major, except below 1.0 (the beta), where it bumps the minor.
- Open a PR ready for review (not a draft), then turn on auto-merge (squash). It merges by itself once the required checks pass (ruleset `main-threads`: hygiene, rust, web, desktop, macos, windows-check, adversarial, pr-title). A title that is not a Conventional Commit blocks the merge: fix the title and the check runs again.
- A PR that touches a path in `.github/CODEOWNERS` (design system, infra, licensing, entitlements) needs the owner: auto-merge waits, and the owner merges it.
- Do not turn on auto-merge when the PR asks the owner a question or should not land yet; say so in the PR body.

## End-to-end tests
Every Playwright test goes in `tests/playwright`: one project per platform (`ui/web`, `ui/mobile`, `ui/desktop`, `ui/selfhost`) and per backend service (`backend/api`, `backend/gateway`), each on a stack (`E2E_STACK`, what is brought up), with tags for when it runs (`@slow`). Its README says where a new test goes and the `e2e-playwright` skill has the ready-made setups; `just e2e [stack]` runs them. To run them for someone, or to review the product, use the `run-e2e` skill's presets and write no script of your own. In CI the `e2e` workflow runs everything nightly and on the newest merge to main, and on a pull request only the fast tier, only when it has the `e2e` label. Do not add a Playwright config anywhere else.

## Diagrams
`docs/architecture*.html` are the design diagrams. `scripts/diagram-check.sh` (hygiene) fails when a migration's table is on no schema page, a crate, service, app, package or integration is in no diagram (or in `docs/architecture-undrawn.txt` with a reason), or a diagram names code that is gone. Update the diagram in the same PR as the code. A new schema page gets a tab on every schema page.

## Open and paid
This repository is the free product, and it must build and run with nothing else. Paid features (pages, API modules, Rust code) live in the private `locksmith-cloud` repository and are never written here, not even behind a flag.
- They plug in at these seams: `crates/ls-entitlements` (the open core asks, a private build injects), the `AppState` builders of `services/control-plane` such as `with_project_access` (a private build of the API passes its own implementation), `services/control-plane/src/live.rs` (`Publisher`: a build whose process sleeps between requests sends live updates and starts background work its own way, and calls `src/work.rs` for the work), `services/control-plane/src/plans.rs` (the one plan check: features and limits are rows of the `plans` table, with no limit numbers here; a private build fills them in and assigns plans), and `apps/web/src/console/paid.ts` (console pages). The `paid/` folder next to the last one is git-ignored and empty here.
- A private build may also call, never replace, the open code that stores a value: `services/gateway/src/seal_versions.rs` seals values the private gateway made, and `services/control-plane/src/api/sealed_versions.rs` stores them, with the same checks as every other write.
- Open code never imports from a `paid/` folder. A page whose plan is missing shows the kit's `UpgradeNotice`; an endpoint that is not in the build does not exist.
- Unlock, export, read and write are not extension points.

## Security rules
- Never print, log or serialize a plaintext secret.
- Secrets live only in `secrecy`/`zeroize` types, with no Debug, Display or Clone.
- Agents never receive secret values. Use relay, delegation, or short-lived scoped credentials.
- Never block unlock, export or reads because of licensing, billing or update failures. A workspace hold (`services/control-plane/src/holds.rs`) may stop changes, agents and the gateway relay, never unlock, export or reading.
- A check in the API names a permission from `services/control-plane/src/authz.rs` (`org.require(Permission::...)`), never a role. A new route is listed in `src/authz/routes.rs` with what it asks for, or the API refuses it for everyone. `authz.lock` lists what each permission opens; a change there is the owner's to review.
- Use Rust for anything that touches plaintext secrets, keys or proxies.
- Any test that needs an AWS API (STS, S3, DynamoDB, SQS, Cognito, KMS...) runs against Floci (https://github.com/floci-io/floci, `floci` in compose, `localhost:4566`), never real AWS, moto or LocalStack. One exception: the cloud role tests (`tests/playwright/fixtures/clouds.ts`) stand in for AWS and Google themselves, because the gateway signs calls only to the real host names over TLS and the test checks those signatures.

## Logs, traces and alerts
- Load the `writing-logs` skill (`.claude/skills/writing-logs`) before adding or changing a `tracing` call, span or error handling that logs. `just log-check` (in `just quick` and CI) refuses a field that would print `[REDACTED]`, a Debug of a request, body or config, and an id under an old dotted name.
- Load the `no-secrets-in-telemetry` skill before touching secrets, credentials, auth, headers, bodies or Sentry, or any log call near them, and when a secret may have reached a log.
- Load the `critical-flow-alerts` skill before building a user-critical feature or adding an alert; flows are declared in `crates/ls-flows` and `cargo run -p ls-flows --bin flow-rules` regenerates their Grafana rules.

## Data rules
- **Nothing is deleted for real.** Deleted product data is kept until a purge after the retention period that regulations require. A row deleted from a product table is copied to `deleted_rows` by a database trigger (migration 0028), cascaded children included, so the row leaves its table and no read can return it. A new product table gets the `keep_deleted_row` trigger in its migration and joins the list in `services/control-plane/tests/tenancy.rs`. Organizations are marked with `deleted_at` instead (migration 0027), because their rows must stay in place. Never delete from `deleted_rows` outside the purge, and never drop or disable the trigger. One exception: 30 days after its deletion, a workspace or an account that nobody brought back is erased, its `deleted_rows` included and its audit log kept, only by `erase_workspace()` and `erase_account()` (migration 0190, `src/erasure.rs`). A new table with an `org_id` gets a row in `erasure_rules` in its migration, which says whether that erases it; without one nothing is erased.

- **An index must be one the app role can search.** Under row-level security Postgres searches an index only with leakproof functions, so an index on `lower(email)` or `attrs ->> 'x'` is ignored for the app and used for a superuser. Store the value in a (generated) column and index that. The test `every_index_of_a_row_secured_table_can_be_searched_by_the_app` in `services/control-plane/tests/tenancy.rs` checks it.

## UI rules
- **Every web UI is built from the design system.** Websites and apps (`apps/web`, `apps/desktop`, `apps/docs` and any new one) use the `@locksmith-hq/ui` components and `@locksmith-hq/ui/styles` from `design-system/`. Do not hand-write a button, input, dialog, table or other control that the kit has, and do not add another UI library. If the kit lacks what you need, add it to the kit first (owner-reviewed), then use it.
- **Every design system component is built on shadcn/ui** (https://ui.shadcn.com). When shadcn has the component, use its source and give it the Locksmith look in `design-system/ui/styles/theme.css`; delete from the source only the classes that `design-system/ui/theme.test.mjs` lists. When it has none, write ours the shadcn way: compose shadcn parts, pass `className` and native props through, set a `data-slot`, use lucide icons. See `design-system/README.md`.
- **Tabs go under the page title.** A page with tabs shows its title first, then the tabs, then the open tab's own content (its filters, actions and data). In the console the shell draws the title and the tabs; a tab's `Head` becomes a level-2 header and drops a title that only repeats the tab or page name. The page title is the sidebar item's name, and no tab repeats it: a first tab with the same name reads "All <name>" (All secrets, All sessions). Do not draw tabs above a page's title or inside the top bar.
- **Page headers have no description.** A header is the title, then the page's filters (`Head`'s `tools`), then its actions on the right; no line of explanation under the title.
- **One tab area per page, never tabs under tabs.** A page shows at most one row of tabs. When an item opened from a tab has its own tabs (a server's Tools, Access, Check), it is a page of its own one level down: it hands its trail to `Crumbs`, the shell shows breadcrumbs in place of the parent's title and tabs, and the item's tabs are the only tab area on screen. Filter a list with a filter or segmented control, not a second row of tabs.
- **Forms go in a centered modal; the side panel shows data.** Create, edit and confirm flows open in a centered `Modal` (`apps/web/src/console/Modal.tsx`, built on the kit's dialog). The right-side `Sheet` is for reading the details of something, with at most a few small actions, never a form.
- **Long forms are split into steps.** Nobody scrolls to fill in a form: every form modal, and every step of one, fits at 1280x720 with all its fields showing. A longer one uses `FormSteps` (`apps/web/src/console/FormSteps.tsx`). Split by meaning, not by height: each step answers one question (Who, Access, Limits), has a name of one or two words, and holds the fields that belong together; what the rest depends on comes first, advanced settings come last. Two to five steps; a form that fits stays one step. An edit form passes `editing`, so any step can save. Only a search list, or rows the user keeps adding, may scroll, inside its own box. `just e2e-forms` (the `web` check) opens every form modal and fails when one is too tall, or when a new one is not in `tests/playwright/ui/forms/forms.spec.ts`.
- **Required fields have a star; nothing says "optional".** A field the form cannot be saved without gets `required` on its label (`FieldLabel`, `Label`, or the kit's field components), which draws the star; put `RequiredMark` after the name when the label wraps its control. That covers text fields and pickers (project, environment, secret, type), not switches, toggles or settings with a default to leave alone. Set `required` or `aria-required` on the control too. A field without a star may stay empty: never write "optional" in a label, hint or placeholder.
- **Icons beside a window's title.** A modal or side panel about one item shows the icon that item's row has; an agent, MCP server or connected service shows its logo; a result shows a green check or a red cross; a delete or revoke confirmation shows the red warning icon (`ConfirmDialog` with `danger` does it by itself). Pass it as the kit header's `icon` and `iconTone` (`ModalHeader`, `SheetHeader`, `AlertDialogHeader`), never as a hand-made tile. No icon on page titles, section headings, field labels or plain create forms (New project).
- **Use the standard term for a standard concept.** A page, tab, section, setting or column that is a well-known security, identity or platform concept takes the name professionals know it by, never a description of it: "Two-factor authentication (2FA)", not "Sign-in code"; "Authentication" for sign-in methods and 2FA; "Single sign-on (SSO)"; "SCIM provisioning"; "API keys"; "Audit log"; "Role-based access"; "Webhooks"; "Environment variables". Check the established name (vendor docs, RFCs, the NIST and OWASP glossaries) before naming one, use one name per concept everywhere (sidebar, tab, heading, search, toasts, activity labels, docs), and put any explanation in an empty state, a tooltip or the docs. Our own words are for what only Locksmith does and for explanations, not for renaming a common concept.
- **Stay distinct from other products.** Look at other products (another secrets manager's console, say) for what a feature does, never for how it looks or reads: do not copy their layout, page structure, labels, placeholder text, icons, screenshots, copy or code, even when the owner shares one as a reference. Name pages and features in our own words, and lead with what only Locksmith does (agent gateway, browser-sealed values, post-quantum keys, the tamper-evident audit log). Never name a competitor in this repository (code, comments, docs, commit messages), never use their names or logos, and make no comparison claim we cannot prove.

## How we work
- **Evidence and reuse:** base decisions on evidence, not guesses. Reuse a maintained OSS package before writing one.
- **Lean binaries:** load the `rust-binary-size` skill before adding or upgrading a Rust dependency or its features, or changing a Cargo `[profile.*]`. Keep one version of each crate we control, turn off default features we don't use, and put before/after `cargo bloat` numbers in the PR.
- **Local first:** `just up` plus the MCP servers in `.mcp.json` give agents access to the database, logs and traces.
