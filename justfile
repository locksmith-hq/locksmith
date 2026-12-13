set positional-arguments

# Tests that run cargo themselves against the crates.io registry (trybuild compile-fail tests). The rust-test shards
# have no registry, so CI runs these in rust-lint (test-rust-needs-cargo) and the shards skip them.
needs_cargo := "package(/^(ls-crypto|ls-envelope)$/) & binary(no_debug)"

ci: fmt lint test-rust test-web tree-check diagram-check docs-check public-check migration-guard dev-stack-check workflow-lint

# Fast local check: fmt + lint only for files committed on this branch since `base`.
# The full `just ci` runs in GitHub Actions on every PR.
quick base="origin/main":
    scripts/quick.sh "$1"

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

# a0-spikes' rls tests need `just up` (like ls-e2e); its header and lint tests run here.
test-rust:
    just test-rust-part all

# One part of test-rust: `all`, `nextest` (the nextest run) or `doc` (doc tests). Extra arguments go to nextest; CI
# splits the nextest run over runners with `--partition slice:M/N --no-tests=pass` and runs the doc tests once.
test-rust-part part *args:
    #!/usr/bin/env bash
    set -euo pipefail
    part=$1; shift
    if [ "$part" != doc ]; then
        cargo nextest run --workspace --exclude ls-e2e -E 'not (package(a0-spikes) & binary(rls))' "$@"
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
        cargo nextest run $pkgs -E 'not (package(a0-spikes) & binary(rls))' "$@"
    fi
    if [ "$part" != nextest ]; then
        libs=$(python3 -I scripts/affected-crates.py --libs "$base")
        if [ -n "$libs" ]; then cargo test $libs --doc; fi
    fi

# Build the Rust test binaries once into a nextest archive (CI rust-build; rust-test shards run it). With `base`, only
# the crates test-rust-affected would test; writes no archive when no workspace crate changed.
test-rust-archive file base="":
    #!/usr/bin/env bash
    set -euo pipefail
    file=$1; base=${2:-}
    pkgs="--workspace --exclude ls-e2e"
    if [ -n "$base" ]; then
        pkgs=$(python3 -I scripts/affected-crates.py "$base")
        echo "test-rust-archive: $pkgs"
        [ "$pkgs" != --workspace ] || pkgs="--workspace --exclude ls-e2e"
        [ -n "$pkgs" ] || { echo "test-rust-archive: no workspace crate changed"; exit 0; }
    fi
    cargo nextest archive $pkgs --archive-file "$file"

# Run the tests in a test-rust-archive archive against this checkout. Extra arguments go to nextest (CI: a partition).
# Extracts into ./target, where the build left the binaries: tests that run a binary of the workspace find it through
# env!("CARGO_BIN_EXE_…"), an absolute path fixed at build time, so the checkout must be at the build's path too.
test-rust-from-archive file *args:
    #!/usr/bin/env bash
    set -euo pipefail
    file=$1; shift
    cargo nextest run --archive-file "$file" --workspace-remap . --extract-to . \
        -E 'not (package(a0-spikes) & binary(rls)) & not ({{needs_cargo}})' "$@"

# The tests the rust-test shards skip (needs_cargo), for the crates test-rust-archive would build with the same `base`.
test-rust-needs-cargo base="":
    #!/usr/bin/env bash
    set -euo pipefail
    base=${1:-}
    pkgs="--workspace --exclude ls-e2e"
    if [ -n "$base" ]; then
        pkgs=$(python3 -I scripts/affected-crates.py "$base")
        [ "$pkgs" != --workspace ] || pkgs="--workspace --exclude ls-e2e"
        [ -n "$pkgs" ] || { echo "test-rust-needs-cargo: no workspace crate changed"; exit 0; }
    fi
    cargo nextest run $pkgs -E '{{needs_cargo}}' --no-tests=pass

# Rust tests without Docker or the `just up` stack (macOS ci-platforms); filter in .config/nextest.toml.
test-rust-portable:
    cargo nextest run --workspace --profile portable
    cargo test --workspace --exclude ls-e2e --doc

test-web:
    npm run build && npm test

# Tauri app: not in the root workspace, so fmt/lint/test-rust skip it.
desktop-test:
    cargo fmt --manifest-path apps/desktop/src-tauri/Cargo.toml --check
    cargo clippy --manifest-path apps/desktop/src-tauri/Cargo.toml --all-targets -- -D warnings
    cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml

# Build every app for the host OS (web console + desktop binary); each change's Local verification runs it.
apps-build: desktop-test
    npm run build
    cd apps/desktop && npm exec -- tauri build --debug --no-bundle

# Plants a build error in each app and checks apps-build's npm build step fails on it.
apps-build-test:
    scripts/apps-build.test.sh

# Regenerate packages/api-types from crates/ls-ipc (ts-rs). CI runs this one.
api-types:
    cargo test -p ls-ipc --features ts export_bindings
    npx --yes oxfmt@0.79.0 -c .oxfmtrc.json packages/api-types/src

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

# The dev-stack engine without Docker: preset discovery, the private-preset seam, port and single-stack refusals.
dev-stack-check:
    bash scripts/dev-stack.test.sh

# GitHub Actions workflows: actionlint and zizmor (scripts/workflow-lint.sh; accepted findings in .github/zizmor.yml).
workflow-lint:
    scripts/workflow-lint.sh

# Shipped database migrations must not change (add a new one). Compares against origin/main.
migration-guard:
    scripts/check-migrations.test.sh
    scripts/check-migrations.sh

# Release scripts (release.yml, cut-release.yml) and install.sh: make-manifest, gen-formula, verify-release and the installer against a stub dist/
# with a throwaway minisign key and a stub cosign; next-version's bumps and the Conventional Commit titles, bump and changelog. Needs minisign and jq; says SKIP, never PASS, when they are missing.
release-verify:
    scripts/make-manifest.test.sh
    scripts/gen-formula.test.sh
    scripts/verify-release.test.sh
    scripts/install.test.sh
    scripts/next-version.test.sh
    scripts/conventional.test.sh

# Install a git pre-push hook that runs the denylist check (see docs/public-private-boundary.md).
install-hooks:
    printf '#!/usr/bin/env bash\nexec "$(git rev-parse --show-toplevel)/scripts/public-check.sh" denylist\n' > "$(git rev-parse --git-path hooks)/pre-push"
    chmod +x "$(git rev-parse --git-path hooks)/pre-push"

dev app:
    npm run build -w apps/{{app}}

# Live-reload dev loop with presets; default `web`, `just dev-stack list` lists them, `--plan` only checks. See docs/dev-stack.md.
dev-stack *args:
    bash scripts/dev-stack.sh {{args}}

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

# Playwright end-to-end tests on the dev stack (tests/playwright: projects web, mobile, api, gateway): brings up the
# stack, starts the API, runs them. Pass Playwright arguments: `just e2e-web --project=api`.
e2e-web *args:
    bash scripts/e2e-web.sh {{args}}

# Fetch and build everything `just e2e-web` needs (images, crates, Chromium) while online, so later runs work offline.
e2e-web-prepare:
    bash scripts/e2e-web.sh --prepare

# Playwright end-to-end test of the self-hosted bundle (tests/playwright, project selfhost): needs the images
# ghcr.io/locksmith-hq/locksmith{,-keycloak}:<version> locally (the `image` workflow builds them as `smoke`).
e2e-selfhost version="smoke":
    bash scripts/bundle-smoke.sh --e2e {{version}}

# Playwright test of the docs site (tests/playwright, project docs): builds apps/docs and serves it on :4322.
e2e-docs *args:
    cd tests/playwright && E2E_STACK=docs npx playwright test --project=docs {{args}}

# Upgrade test of the self-hosted bundle (tests/playwright, projects upgrade-before and upgrade-after): install the
# published release <from>, upgrade it to the local images <to>, check its secret and invites, then refuse a downgrade.
e2e-upgrade from to="smoke":
    bash scripts/upgrade-smoke.sh --from {{from}} --to {{to}}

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
