# Dev stack

`just dev-stack [preset]` runs the system on your machine with a live feedback loop: Vite hot-reloads the frontends, and `watchexec` (or `cargo-watch`) restarts the Rust control plane. `just dev-stack list` shows the presets, and `--plan` checks one without starting anything (`just dev-stack web --plan`).

| Preset | Runs |
|---|---|
| `web` (default) | Postgres, OpenBao, core, Rust control plane on dev auth, web console on :5173 |
| `web-auth` | `web` plus Keycloak and the mail catcher: real sign-up and sign-in |
| `backend` | Infrastructure and the Rust control plane, no frontend |
| `site` | The marketing site on :5174, no Docker |

`brew install watchexec` once, or the Rust side starts but does not reload.

Before a frontend starts, the script runs `npm install` when `package-lock.json` changed since its last run, builds the app's workspace dependencies with turbo (cached, so a no-op when nothing changed) and keeps the kit (`design-system/ui`) rebuilding on save. A freshly switched branch therefore needs no manual step.

## What it checks before it starts

- One stack at a time: a second run says which preset is already running and its pid.
- Every port the preset needs is free. A clash names the owner (`docker:<project>/<container>` or `<command> (pid N)`). Infrastructure ports held by this repository's own compose project are reused.
- Docker, `cargo` and `npx` are present when the preset needs them.
- `REQUIRE_ENV` variables are set (names only are ever printed) and `CHECK_URLS` answer.

Ctrl-C stops what the script started and leaves Docker up; `just down` stops Docker.

## Presets are files

A preset is a sourced shell file, `scripts/dev-presets/<name>.preset`. Keys, all optional:

| Key | Meaning |
|---|---|
| `DESCRIPTION` | One line for `list` |
| `INFRA` | `none`, `lite` (Postgres, OpenBao, core) or `auth` (adds Keycloak and mail catcher) |
| `RUST`, `WEB`, `SITE`, `AUTH` | `1` runs it. `AUTH=1` turns dev auth off so the real issuer is used |
| `API_PROXY`, `KEYCLOAK_PROXY` | Where the console's `/v1` and `/realms` go. Default is the local servers |
| `COMPOSE_FILES` | Extra compose override files, relative to the preset's directory |
| `ENV_FILES` | Env files sourced after `infra/compose/.env.example`, relative to the preset's directory |
| `REQUIRE_ENV` | Variable names that must be set after the env files load |
| `CHECK_URLS` | URLs that must answer before anything starts |

Precedence, lowest first: `infra/compose/.env.example`, the preset's `ENV_FILES`, then `.dev-stack.local.env` at the repository root (git-ignored, yours alone). A preset with `RUST=0` and `API_PROXY` set runs only the frontend against a server that is already running elsewhere.

## Running against a remote environment

The open repository holds no remote addresses or credentials, and none belong here (see `docs/public-private-boundary.md`). The engine only reads presets from a second directory, `$LOCKSMITH_DEV_PRESETS_DIR`, default `scripts/dev-presets.d/` (git-ignored, the same shape as the `paid/` folders). A preset of the same name there replaces the built-in one, and `list` marks it `[local]`.

The private `locksmith-cloud` repository ships its presets (for example one with `RUST=0`, `API_PROXY` and `KEYCLOAK_PROXY` set in an env file, and `REQUIRE_ENV` naming the token it needs) and installs them with one recipe that symlinks them into `scripts/dev-presets.d/` of a checkout. After that `just dev-stack <name>` works the same as for a built-in preset, with the same port and single-stack checks. Nothing in this repository imports from the private one; it only finds files in a directory.

Tests: `scripts/dev-stack.test.sh` (`just dev-stack-check`, run by CI hygiene) covers discovery, the override seam, required variables, port clashes and the single-stack refusal without Docker.
