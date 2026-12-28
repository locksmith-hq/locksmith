set positional-arguments

ci: fmt lint test-rust test-web npm-audit tree-check diagram-check docs-check public-check migration-guard dev-stack-check log-check affected-check workflow-lint

# Fast local check: fmt + lint only for files committed on this branch since `base`.
# The full `just ci` runs in GitHub Actions on every PR.
quick base="origin/main":
    scripts/quick.sh "$1"

# The everyday loop: t, tw, shots and pr (the dev-loop skill).
# Rust tests, ready to run (Docker, a kept Postgres, short output): `just t -p ls-control-plane share_link`.
t *args:
    scripts/test-rust.sh "$@"

# Which lines of a crate its tests never run, and its share against the 85% that CI requires:
# `just coverage ls-broker`. The packages' share is in `npm test -w <package>`.
coverage *args:
    scripts/coverage.sh "$@"

# Console typecheck and tests, of what the branch changes by default: `just tw`, `just tw --all`.
tw *args:
    scripts/test-web.sh "$@"

# Console screenshots on sample data, light, dark and phone: `just shots '#/settings/general'`.
shots *args:
    node scripts/shots.mjs "$@"

# A pull request's routine: `just pr` (status), `just pr open "<title>" body.md`, `just pr reply <comment> "<text>"`.
pr *args:
    scripts/pr.sh "$@"

# Turn on the git hooks (pre-commit: format, lint, typecheck of staged files; pre-push: quick + guards).
# `npm install` does this too.
hooks:
    git config core.hooksPath .githooks

fmt:
    cargo fmt --all --check

lint:
    cargo clippy --workspace --all-targets -- -D warnings
    npm run lint
    bash scripts/old-ui-check.sh

# Fails on a high or critical advisory in the npm lockfile (gap H-24). A finding with no fix yet is accepted with an
# override in package.json, or a reason in the pull request that adds it.
npm-audit:
    npm audit --package-lock-only --audit-level=high

test-rust:
    just test-rust-part all

# A Postgres for the tests to share: with LS_PG_TEST_PORT set, each migrated test (ls-pg-test) gets a fresh copy of
# a template migrated once, instead of a container of its own plus every migration. CI runs one per rust-test shard.
#   just pg-test-server && LS_PG_TEST_PORT=55432 just test-rust
pg-test-server port="55432":
    #!/usr/bin/env bash
    set -euo pipefail
    docker rm -f ls-pg-test >/dev/null 2>&1 || true
    # Throwaway data on tmpfs, no fsync: safe only because nothing here outlives the run.
    docker run -d --name ls-pg-test -p "127.0.0.1:$1:5432" -e POSTGRES_PASSWORD=bootstrap-test-only \
        --tmpfs /var/lib/postgresql postgres:18 \
        -c fsync=off -c synchronous_commit=off -c full_page_writes=off -c max_connections=1000 >/dev/null
    for _ in $(seq 120); do
        docker exec ls-pg-test pg_isready -q -h 127.0.0.1 -U postgres && exit 0
        sleep 0.5
    done
    docker logs ls-pg-test
    echo "ls-pg-test did not start" >&2
    exit 1

# One part of test-rust: `all`, `nextest` (the nextest run) or `doc` (doc tests). Extra arguments go to nextest; CI
# splits the nextest run over runners with `--partition slice:M/N --no-tests=pass` and runs the doc tests once.
test-rust-part part *args:
    #!/usr/bin/env bash
    set -euo pipefail
    part=$1; shift
    if [ "$part" != doc ]; then
        cargo nextest run --workspace --exclude ls-e2e "$@"
    fi
    if [ "$part" != nextest ]; then cargo test --workspace --exclude ls-e2e --doc; fi

# Pull requests: test only the crates the branch changes and the crates that depend on them (CI rust job).
# `part` and the extra nextest arguments work as in test-rust-part.
test-rust-affected base="origin/main" part="all" *args:
    #!/usr/bin/env bash
    set -euo pipefail
    base=$1; part=$2; shift 2
    pkgs=$(python3 -I scripts/affected-crates.py "$base")
    echo "test-rust-affected: $pkgs"
    if [ "$pkgs" = --workspace ]; then exec just test-rust-part "$part" "$@"; fi
    [ -n "$pkgs" ] || { echo "test-rust-affected: no workspace crate changed"; exit 0; }
    if [ "$part" != doc ]; then
        cargo nextest run $pkgs "$@"
    fi
    if [ "$part" != nextest ]; then
        libs=$(python3 -I scripts/affected-crates.py --libs "$base")
        if [ -n "$libs" ]; then cargo test $libs --doc; fi
    fi

# Rust tests without Docker or the `just up` stack (macOS ci-platforms); filter in .config/nextest.toml.
test-rust-portable:
    cargo nextest run --workspace --profile portable
    cargo test --workspace --exclude ls-e2e --doc

# Extra args go to turbo, e.g. --filter=!@locksmith/desktop.
test-web *args:
    npm run build -- {{args}} && npm test -- {{args}}

# Tauri app: not in the root workspace, so fmt/lint/test-rust skip it.
desktop-test:
    cargo fmt --manifest-path apps/desktop/src-tauri/Cargo.toml --check
    cargo clippy --manifest-path apps/desktop/src-tauri/Cargo.toml --all-targets -- -D warnings
    cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml

# Agent Audit (agent-audit/), a workspace of its own: format, lints for Linux, macOS and Windows, licences, tests and the
# 85% coverage. On Linux it needs clang and libbpf-dev. It needs no administrator rights: agent-audit/README.md has those tests.
agent-audit:
    agent-audit/check.sh

# Build every app for the host OS (web console + desktop binary); each change's Local verification runs it.
apps-build: desktop-test
    npm run build
    cd apps/desktop && npm exec -- tauri build --debug --no-bundle

# Plants a build error in each app and checks apps-build's npm build step fails on it.
apps-build-test:
    scripts/apps-build.test.sh

tree-check:
    scripts/tree-check.sh

# The design diagrams (docs/architecture*.html) match the migrations and the code folders.
diagram-check:
    scripts/diagram-check.sh

# The self-hosting Settings reference (apps/docs/settings.mjs) names every variable the services read, and no other.
docs-check:
    node apps/docs/settings-check.mjs


# Public-readiness hygiene: licences, root docs, links, denylist, secret canary.
public-check:
    scripts/public-check.test.sh
    scripts/public-check.sh

# Every `tracing` call names its fields so a reader can use them and none can print a secret (writing-logs skill).
log-check:
    python3 scripts/log-check.py --self-test
    python3 scripts/log-check.py

# The dev-stack engine without Docker: preset discovery, the private-preset seam, port and single-stack refusals.
dev-stack-check:
    bash scripts/dev-stack.test.sh

# Which CI jobs and crates a pull request runs (.github/affected.yml, scripts/affected-crates.py): no job for a file it
# cannot be affected by, and never too few.
affected-check:
    scripts/affected.test.mjs

# GitHub Actions workflows: actionlint and zizmor (scripts/workflow-lint.sh; accepted findings in .github/zizmor.yml).
workflow-lint:
    scripts/workflow-lint.sh

# Shipped database migrations must not change (add a new one). Compares against origin/main.
migration-guard:
    scripts/check-migrations.test.sh
    scripts/check-migrations.sh

# Release scripts (release.yml, cut-release.yml) and install.sh: make-manifest, gen-formula, verify-release and the installer against a stub dist/
# with a throwaway minisign key and a stub cosign; next-version's bumps, the migrations part of the release notes, and the Conventional Commit titles, bump and changelog. Needs minisign and jq; says SKIP, never PASS, when they are missing.
release-verify:
    scripts/make-manifest.test.sh
    scripts/gen-formula.test.sh
    scripts/verify-release.test.sh
    scripts/install.test.sh
    scripts/next-version.test.sh
    scripts/release-migration-notes.test.sh
    scripts/conventional.test.sh

dev app:
    npm run build -w apps/{{app}}

# Live-reload dev loop with presets; default `web`, `just dev-stack list` lists them, `--plan` only checks. See docs/dev-stack.md.
dev-stack *args:
    bash scripts/dev-stack.sh {{args}}

# Build the desktop app's packages for this computer (.deb and .rpm, or .app and .dmg); add --debug for a quick one.
desktop-package *args:
    scripts/desktop-package.sh {{args}}

# Build and install Locksmith.app (smith, locksmithd, locksmith-mcp, desktop) locally on macOS.
desktop-install:
    bash scripts/dev-install-desktop.sh

# D1 smoke: clone and push through the gateway's /git route to a real `git http-backend` fixture,
# plus the smith-cli `git setup` checks. Self-contained (no `just up` needed).
git-smoke:
    cargo nextest run -p ls-gateway git_clone_and_push_through_gateway git_fetch_only_grant_cannot_push
    cargo nextest run -p smith-cli git

# Local dev harness (infra/compose): Postgres, Grafana LGTM, OpenBao, WireMock.
# Dev values come from infra/compose/.env.example. Export OPENBAO_IMAGE etc. in the shell to override.
compose := "docker compose -f infra/compose/compose.yaml --env-file infra/compose/.env.example"

# `up` also writes the audit checkpoint public key to the verifier config (S5 task 4.1).
# Includes the Keycloak issuer and mail catcher (compose profile `auth`, T1); `up-lite` skips them.
up:
    if [ -z "${CREW_EXTRA_CA:-}" ] && [ -r "${SSL_CERT_FILE:-}" ] && [ -f "${SSL_CERT_FILE:-}" ]; then export CREW_EXTRA_CA="$SSL_CERT_FILE"; fi; \
    {{compose}} --profile auth up -d --wait
    bash scripts/audit-verifier-config.sh

up-lite:
    if [ -z "${CREW_EXTRA_CA:-}" ] && [ -r "${SSL_CERT_FILE:-}" ] && [ -f "${SSL_CERT_FILE:-}" ]; then export CREW_EXTRA_CA="$SSL_CERT_FILE"; fi; \
    {{compose}} up -d --wait
    bash scripts/audit-verifier-config.sh

# Run the Floci-backed AWS tests (the `#[ignore]` ls-proxy tests `floci_assume_role` and
# `floci_end_to_end`) against the compose `floci` service, then stop it. Needs Docker and the AWS CLI v2.
test-floci:
    #!/usr/bin/env bash
    set -euo pipefail
    docker info >/dev/null 2>&1 || { echo "test-floci: Docker is not running (start the Docker daemon)" >&2; exit 1; }
    command -v aws >/dev/null || { echo "test-floci: the AWS CLI v2 is missing (install it from aws.amazon.com/cli; pip awscli is v1)" >&2; exit 1; }
    trap '{{compose}} rm -sf floci >/dev/null 2>&1 || true' EXIT
    {{compose}} up -d --wait floci
    FLOCI_URL=http://127.0.0.1:4566 cargo test -p ls-proxy -- --ignored floci

down:
    {{compose}} --profile auth down

reset:
    {{compose}} --profile auth down -v

logs svc:
    {{compose}} --profile auth logs --tail=200 {{svc}}

psql *args:
    {{compose}} exec postgres sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" "$@"' -- "$@"

ps:
    {{compose}} --profile auth ps

# Verify the running stack (needs `just up`).
harness-check:
    bash scripts/harness-check.sh

# Start each MCP server in .mcp.json and make one read call (needs `just up`).
mcp-check:
    bash scripts/mcp-check.sh

# Canaries (fake secrets for leak tests) live in gitignored infra/compose/.canaries (mode 0600).
# `just canary new` mints one and prints its id; `just canary list` prints ids, never values.
# LOCKSMITH_CANARIES overrides the file.
canary action:
    #!/usr/bin/env bash
    set -euo pipefail
    case "$1" in new|list) ;; *) echo "usage: just canary new|list" >&2; exit 2 ;; esac
    exec python3 -I tests/kit/oracle.py "canary-$1" --file "${LOCKSMITH_CANARIES:-infra/compose/.canaries}"

# Scan Postgres, Loki and Tempo (needs `just up`), plus any --dir/--transcript, for every active
# canary. Prints `LEAK <encoding> <source>:<where>` (never a value) and exits non-zero on a hit or
# SOURCE-UNREACHABLE. Usage: just leak-scan [--explain] [--dir P] [--transcript P]
leak-scan *args:
    #!/usr/bin/env bash
    set -euo pipefail
    root={{quote(justfile_directory())}}
    eval "$(grep -E '^POSTGRES_(USER|PASSWORD|DB)=' "$root/infra/compose/.env.example")"
    export PGHOST=127.0.0.1 PGPORT=5432 PGUSER="$POSTGRES_USER" PGPASSWORD="$POSTGRES_PASSWORD" PGDATABASE="$POSTGRES_DB"
    canaries="${LOCKSMITH_CANARIES:-$root/infra/compose/.canaries}"
    cd {{quote(invocation_directory())}}
    exec python3 -I "$root/tests/kit/oracle.py" scan --canary-file "$canaries" --stack "$@"

# S5 audit ledger CLI against `just up`, as the `audit_verifier` role. The export directory is
# LOCKSMITH_AUDIT_EXPORT_DIR (default infra/compose/.audit-export, gitignored); extra args (e.g.
# --json) go to locksmith-audit.
audit-export *args:
    #!/usr/bin/env bash
    set -euo pipefail
    root={{quote(justfile_directory())}}
    eval "$(grep -E '^(POSTGRES_DB|LOCKSMITH_AUDIT_VERIFIER_PASSWORD)=' "$root/infra/compose/.env.example")"
    export LOCKSMITH_AUDIT_DATABASE_URL="postgres://audit_verifier:${LOCKSMITH_AUDIT_VERIFIER_PASSWORD}@127.0.0.1:5432/${POSTGRES_DB}"
    dir="${LOCKSMITH_AUDIT_EXPORT_DIR:-$root/infra/compose/.audit-export}"
    cd "$root" && exec cargo run -q -p locksmith-audit -- export --dir "$dir" "$@"

# Verify every org's chain and checkpoints in the database. When an export exists, also trust its
# signed checkpoints (`--checkpoints-from`, so a rewrite or truncation shows even after the
# `audit_checkpoints` rows are deleted) and verify the export itself offline (`--dir`).
audit-verify *args:
    #!/usr/bin/env bash
    set -euo pipefail
    root={{quote(justfile_directory())}}
    eval "$(grep -E '^(POSTGRES_DB|LOCKSMITH_AUDIT_VERIFIER_PASSWORD)=' "$root/infra/compose/.env.example")"
    export LOCKSMITH_AUDIT_DATABASE_URL="postgres://audit_verifier:${LOCKSMITH_AUDIT_VERIFIER_PASSWORD}@127.0.0.1:5432/${POSTGRES_DB}"
    dir="${LOCKSMITH_AUDIT_EXPORT_DIR:-$root/infra/compose/.audit-export}"
    cd "$root"
    bin="cargo run -q -p locksmith-audit --"
    if [ ! -d "$dir" ]; then
      echo "audit-verify: no export at $dir, so the database is checked against its own checkpoint rows only (run just audit-export)" >&2
      exec $bin verify --db "$@"
    fi
    rc=0
    $bin verify --db --checkpoints-from "$dir" "$@" || rc=$?
    $bin verify --dir "$dir" "$@" || { c=$?; [ "$rc" -ge "$c" ] || rc=$c; }
    exit "$rc"

# The audit tamper test (needs `just up`): in a scratch database on the compose Postgres, tamper as
# locksmith_owner (edit a field, delete a row, swap seqs, truncate past a checkpoint, edit exported
# lines, rewrite history and delete the checkpoint rows) and check each fails verify while the
# untouched ledger passes. `just ci` runs the same test against a throwaway container.
audit-tamper-test:
    #!/usr/bin/env bash
    set -euo pipefail
    root={{quote(justfile_directory())}}
    eval "$(grep -E '^POSTGRES_(USER|PASSWORD)=' "$root/infra/compose/.env.example")"
    export LOCKSMITH_AUDIT_TEST_ADMIN_URL="postgres://${POSTGRES_USER}:${POSTGRES_PASSWORD}@127.0.0.1:5432/postgres"
    cd "$root" && exec cargo nextest run -p locksmith-audit --test tamper

# S5 audit smoke (needs `just up` and `just api`): an agent relays a canary through `smith`, oha
# drives 200 relays/s when installed (prints relay and append p99), a signed checkpoint covers the
# head, then export, `audit-verify` (--db and --dir) and `leak-scan` over the stack and the export.
audit-smoke:
    #!/usr/bin/env bash
    set -euo pipefail
    root={{quote(justfile_directory())}}
    cd "$root"
    cargo build -q -p ls-gateway --bin locksmith-gateway
    cargo build -q -p smith-cli --bin smith
    cargo build -q -p locksmith-audit
    AUDIT_SMOKE_LOAD="${AUDIT_SMOKE_LOAD:-1}" cargo nextest run -p ls-e2e --test audit --no-capture
    dir="${LOCKSMITH_AUDIT_EXPORT_DIR:-$root/infra/compose/.audit-export}"
    just audit-export
    just audit-verify
    just leak-scan --explain --require-coverage --dir "$dir"

# B2 smoke check of the core service in `just up` (health, audit append, token mint and verify, DEK wrap and unwrap).
core-check:
    bash scripts/core-check.sh

# Run locksmith-api against `just up`: dev auth on, loopback bind, OTLP to the LGTM container.
api:
    #!/usr/bin/env bash
    set -euo pipefail
    root={{quote(justfile_directory())}}
    set -a; . "$root/infra/compose/.env.example"; set +a
    export LOCKSMITH_DEV_AUTH=1 LOCKSMITH_ALLOW_DEV_AUTH=1 LOCKSMITH_BIND=127.0.0.1:8080 LOCKSMITH_MCP_RESOURCE_URL=http://127.0.0.1:8080/mcp OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318
    # The core makes environment seal keys (t7); its service token comes from .env.example.
    export LOCKSMITH_CORE_URL="http://127.0.0.1:${LOCKSMITH_CORE_PORT}"
    cd "$root" && exec cargo run -q -p ls-control-plane --bin locksmith-api

# T1 sign-up, verify, sign-in (auth code + PKCE), reset and API calls against Keycloak (needs `just up` and `just api`).
auth-e2e:
    python3 -I scripts/auth-e2e.py

# A stack is what is brought up (dev by default; selfhost, upgrade, docs, sample), a project what is tested
# (`--project=web|mobile|api|gateway`), a tag when it runs (`--grep-invert @slow`). Examples: `just e2e`,
# `just e2e dev --project=gateway`, `just e2e -g "machines"`, `just e2e selfhost [version]`, `just e2e upgrade <from>`.
# `just e2e up` keeps the dev stack running between runs (`just e2e down` stops it). `just e2e quick|full|review`
# are presets with a short summary (.claude/skills/run-e2e); `just e2e on onprem review` runs one on a self-hosted
# install of this checkout, `just e2e on dev review` on the deployed dev environment.
# Playwright end-to-end tests (tests/playwright): just e2e [stack] [playwright args]
e2e *args:
    #!/usr/bin/env bash
    set -euo pipefail
    stack=dev
    case "${1:-}" in dev|selfhost|upgrade|docs|sample|emails) stack=$1; shift ;; esac
    on=()
    if [ "$stack:${1:-}" = dev:on ]; then on=(--on "${2:?cloud, onprem or dev}"); shift 2; set -- "${@:-quick}"; fi
    case "$stack:${1:-}" in
      dev:up | dev:down | dev:quick | dev:full | dev:review | dev:look | dev:explore) preset=$1; shift; exec bash scripts/e2e-dev.sh ${on[@]+"${on[@]}"} "--$preset" "$@" ;;
    esac
    case "$stack" in
      dev) exec bash scripts/e2e-dev.sh ${on[@]+"${on[@]}"} "$@" ;;
      selfhost) exec bash scripts/bundle-smoke.sh --e2e "${1:-smoke}" ;;
      upgrade) exec bash scripts/upgrade-smoke.sh --from "${1:?release to upgrade from}" --to "${2:-smoke}" ;;
      docs) cd tests/playwright && E2E_STACK=docs exec npx playwright test --project=docs "$@" ;;
      sample) cd tests/playwright && E2E_STACK=sample exec npx playwright test --project=forms "$@" ;;
      emails) cd tests/playwright && E2E_STACK=emails exec npx playwright test --project=emails "$@" ;;
    esac

# Fetch and build everything `just e2e` needs (images, crates, Chromium) while online, so later runs work offline.
e2e-prepare:
    bash scripts/e2e-dev.sh --prepare

# Older names, kept so existing docs and habits work: each is `just e2e <stack>`.
e2e-web *args:
    just e2e dev "$@"

e2e-web-prepare:
    just e2e-prepare

e2e-selfhost version="smoke":
    just e2e selfhost {{version}}

e2e-docs *args:
    just e2e docs "$@"

# Every form modal of the console fits without scrolling (AGENTS.md, UI rules).
e2e-forms *args:
    just e2e sample "$@"

# Every email the API sends, each wording, in a browser: computer and phone, light and dark.
e2e-emails *args:
    just e2e emails "$@"

# Write every email as a page to look at (target/emails/index.html). Extra catalogs add a private build's emails.
emails *args:
    npm run -s preview -w @locksmith/emails -- "$@"

e2e-upgrade from to="smoke":
    just e2e upgrade {{from}} {{to}}

# M1 hub MCP sign-in: a scripted MCP client signs in on Keycloak (consent, PKCE, resource) and lists tools (needs `just up` and `just api`).
mcp-e2e:
    python3 -I scripts/mcp-e2e.py

# Run locksmith-gateway against `just up` and `just api`. Needs LOCKSMITH_GATEWAY_BINDINGS (a TOML
# file naming the org and bindings; see tests/e2e/tests/relay.rs for the shape). The gateway connects
# as locksmith_app only for its readiness probe; it has no database role of its own (AR-3).
gateway:
    #!/usr/bin/env bash
    set -euo pipefail
    root={{quote(justfile_directory())}}
    set -a; . "$root/infra/compose/.env.example"; set +a
    : "${LOCKSMITH_GATEWAY_BINDINGS:?set LOCKSMITH_GATEWAY_BINDINGS to a bindings TOML file}"
    export OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318
    cd "$root" && exec cargo run -q -p ls-gateway --bin locksmith-gateway

# S3 relay smoke test (needs `just up` and `just api`): the test starts its own gateway, relays a
# canary secret to the WireMock upstream and checks nothing leaks back. Run `just leak-scan` after.
relay-smoke:
    cargo build -q -p ls-gateway --bin locksmith-gateway
    cargo nextest run -p ls-e2e --test relay

# S4 connector smoke test (needs `just up` and `just api`): registers an agent, grants a canary
# secret and relays to the WireMock upstream through `smith` and the MCP tools; asserts the upstream
# saw the secret and the agent did not. Run `just leak-scan` after.
connector-smoke:
    cargo build -q -p ls-gateway --bin locksmith-gateway
    cargo build -q -p smith-cli --bin smith
    cargo build -q -p locksmith-mcp
    cargo nextest run -p ls-e2e --test connector

# D3 Postgres relay smoke test (needs `just up`, `just api` and psql): the test starts its own
# gateway with a pg listener, creates a SCRAM role on the compose Postgres and runs real `psql`
# through `smith db connect --gateway`; asserts the result and that no file holds the agent token or
# the database password. Run `just leak-scan` after.
db-smoke:
    cargo build -q -p ls-gateway --bin locksmith-gateway
    cargo build -q -p smith-cli --bin smith
    cargo nextest run -p ls-e2e --test db_relay

# D2 AWS vend smoke (P1 owns `aws-smoke`, the real-AWS session smoke; this one is local on Floci; needs `just up` for Floci and `just api`; `pip install awscli`): the real `aws` CLI
# gets scoped, short-lived STS credentials from the gateway through `smith aws setup` and
# `credential_process`; asserts the assumed-role identity, expiry and that the agent HOME holds no
# key. Skips with a note without `aws` or Floci unless E2E_REQUIRE_AWS is set. Run `just leak-scan` after.
aws-vend-smoke:
    cargo build -q -p ls-gateway --bin locksmith-gateway
    cargo build -q -p smith-cli --bin smith
    cargo nextest run -p ls-e2e --test aws_smoke --no-capture

# M2 MCP gateway smoke (needs `just up` and `just api`): the upstream MCP fixture, a gateway with an
# `[[mcp_upstream]]` and `smith mcp bridge github` driven by a scripted MCP client; asserts the tool
# list (hide absent), a redacted result, deny and hold refused, the ledger events, the Bindings row
# and that the agent HOME holds no upstream key. Run `just leak-scan` after.
mcp-gateway-smoke:
    cargo build -q -p ls-gateway --bin locksmith-gateway
    cargo build -q -p smith-cli --bin smith
    cargo nextest run -p ls-e2e --test mcp_gateway --no-capture

# D4 workload-identity smoke (needs `just up` and `just workload-smoke-api`): an in-process
# GitHub-shaped OIDC stub issuer (TLS on loopback) and runner endpoint; `smith login --workload
# github` exchanges its token, relays to the WireMock upstream and holds no secret; a non-matching
# `ref` and a revoked grant are refused. Run `just leak-scan` after.
workload-smoke:
    #!/usr/bin/env bash
    set -euo pipefail
    root={{quote(justfile_directory())}}
    cd "$root"
    bash scripts/workload-smoke-cert.sh >/dev/null
    cargo build -q -p ls-gateway --bin locksmith-gateway
    cargo build -q -p smith-cli --bin smith
    cargo nextest run -p ls-e2e --test workload

# `just api` for `just workload-smoke`: trusts the stub issuer's self-signed certificate and allows
# a loopback issuer (local development only; the default `just api` does neither).
workload-smoke-api:
    #!/usr/bin/env bash
    set -euo pipefail
    root={{quote(justfile_directory())}}
    cd "$root"
    export SSL_CERT_FILE="$(bash scripts/workload-smoke-cert.sh)"
    export LOCKSMITH_WORKLOAD_ALLOW_PRIVATE_ISSUERS=1
    exec just api

# S6 stack adversarial gate (needs `just up` and `just api`; fails fast without them): every
# gateway case with skips as failures, then `leak-scan` over the stack, the audit export and the
# kept artifacts. `--agent claude` adds the live prompts (no claude CLI or key: `skip live`, fails).
adversarial-gate *args:
    @bash tests/adversarial/gate.sh "$@"

# Regenerate packages/sdk/src/schema.d.ts from the control-plane OpenAPI file.
sdk-gen:
    npm run gen --workspace packages/sdk

# SDK smoke against `just up` + `just api`: create, list, delete an agent, then leak-scan the output.
sdk-smoke:
    bash scripts/sdk-smoke.sh

# End-to-end tests against the local stack (needs `just up`).
test-e2e:
    cargo nextest run -p ls-e2e

# Run one component's tests by directory name (see docs/testing.md): `just test control-plane`.
test name:
    #!/usr/bin/env bash
    set -euo pipefail
    n="$1"
    dir=""
    for d in crates/"$n" services/"$n" apps/"$n" packages/"$n" integrations/"$n" tests/"$n"; do
      [ -d "$d" ] && dir="$d" && break
    done
    run() { echo "+ $*" >&2; "$@"; }
    if [ -z "$dir" ] || ! grep -q "^| \`$dir\` |" docs/testing.md; then
      echo "just test: unknown component '$n'. Valid names:" >&2
      sed -n 's/^| `[a-z0-9]*\/\([a-z0-9_.-]*\)` |.*/  \1/p' docs/testing.md >&2
      exit 1
    fi
    case "$dir" in
      apps/desktop) run just desktop-test; run npm test --workspace apps/desktop ;;
      apps/web) run npm test --workspace apps/web ;;
      tests/e2e) run just test-e2e ;;
      tests/adversarial) run bash tests/adversarial/run.sh selftest ;;
      tests/kit) run bash tests/kit/leak_scan_test.sh ;;
      tests/playwright) run npm run typecheck --workspace tests/playwright; run npm run e2e:list --workspace tests/playwright ;;
      *)
        pkg=$(cargo metadata --no-deps --format-version 1 | jq -r --arg m "$PWD/$dir/Cargo.toml" '.packages[]|select(.manifest_path==$m)|.name')
        if [ -n "$pkg" ]; then run cargo nextest run -p "$pkg" --no-tests pass
        elif [ -f "$dir/package.json" ] && jq -e '.scripts.test' "$dir/package.json" >/dev/null; then run npm test --workspace "$dir"
        else
          cov=$(awk -F'|' -v d="\`$dir\`" '$2 ~ d {print $6}' docs/testing.md)
          echo "just test: $n has no tests of its own; covered by:$cov" >&2
          tgt=$(grep -o '`[a-z]*/[a-z0-9_-]*`' <<<"$cov" | head -1 | tr -d '`' || true)
          if [ -n "$tgt" ]; then run just test "${tgt#*/}"
          elif grep -q 'just test-web' <<<"$cov"; then run just test-web; fi
        fi ;;
    esac
