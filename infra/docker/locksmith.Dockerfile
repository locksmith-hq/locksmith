# syntax=docker/dockerfile:1
# The self-hosted Locksmith image: one binary (`locksmith serve api|gateway|all`) plus the web console it serves.
# Build context: the repository root.   docker build -f infra/docker/locksmith.Dockerfile -t locksmith .
# Run:   docker run -e DATABASE_URL=... -e DATABASE_OWNER_URL=... -v locksmith-data:/data -p 8080:8080 locksmith
# Keys are made on first start in /data (design doc self-host-docker.md, SH-1). Keep that volume and back it up.
# It also needs Valkey (or Redis) on its own loopback, 127.0.0.1:6379, for sessions and agents' short-lived credentials:
# run one in the same network namespace (`docker run --network container:<valkey>`, as scripts/image-smoke.sh does),
# or set LOCKSMITH_REDIS_URL and LOCKSMITH_GATEWAY_SHORT_LIVED_STORE_URL to a rediss:// store. The compose bundle and
# the Helm chart do this for you. Without a store the server starts, but sign-in fails.

ARG RUST_VERSION=1.100.0
ARG NODE_VERSION=24

# --- console: built once with VITE_RUNTIME_CONFIG=1, so it reads its settings from /config.json at run time.
FROM node:${NODE_VERSION}-bookworm-slim AS console
WORKDIR /src
COPY . .
RUN --mount=type=secret,id=extra_ca,required=false \
    --mount=type=cache,id=locksmith-npm,target=/root/.npm,sharing=locked \
    if [ -s /run/secrets/extra_ca ]; then export NODE_EXTRA_CA_CERTS=/run/secrets/extra_ca; fi; \
    npm ci --no-audit --no-fund \
    && VITE_RUNTIME_CONFIG=1 TURBO_TELEMETRY_DISABLED=1 npx turbo run build --filter=@locksmith/web \
    && cp -r apps/web/dist /console

# --- server binary.
FROM rust:${RUST_VERSION}-slim-bookworm AS server
ARG RUST_VERSION
ENV RUSTUP_TOOLCHAIN=${RUST_VERSION}
WORKDIR /src
COPY . .
RUN --mount=type=secret,id=extra_ca,required=false \
    --mount=type=cache,id=locksmith-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=locksmith-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=locksmith-image-target,target=/src/target,sharing=locked \
    if [ -s /run/secrets/extra_ca ]; then \
      export SSL_CERT_FILE=/run/secrets/extra_ca CARGO_HTTP_CAINFO=/run/secrets/extra_ca CURL_CA_BUNDLE=/run/secrets/extra_ca; \
    fi; \
    cargo build --release --locked -p ls-server --bin locksmith -p locksmith-audit --bin locksmith-audit \
    && cp target/release/locksmith /locksmith \
    && cp target/release/locksmith-audit /locksmith-audit \
    && mkdir -p /data-empty

# --- runtime: distroless (glibc, CA certificates, no shell), runs as the nonroot user (65532).
FROM gcr.io/distroless/cc-debian12:nonroot
ARG VERSION=dev
LABEL org.opencontainers.image.title="Locksmith" \
      org.opencontainers.image.description="Secrets and a credential gateway for AI coding agents" \
      org.opencontainers.image.source="https://github.com/locksmith-hq/locksmith" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.version="${VERSION}"
COPY LICENSE /usr/share/locksmith/LICENSE
COPY --from=server /locksmith /usr/local/bin/locksmith
# The audit ledger verifier, for a quick check on the server itself (`docker compose exec locksmith locksmith-audit
# pull ...`). An independent copy is kept with the release's locksmith-audit binary on another machine.
COPY --from=server /locksmith-audit /usr/local/bin/locksmith-audit
COPY --from=console /console /usr/share/locksmith/console
COPY --from=server --chown=65532:65532 /data-empty /data
# Where the server keeps the sign-in service's admin client secret, on a volume compose shares with that service.
COPY --from=server --chown=65532:65532 /data-empty /run/locksmith-issuer
ENV LOCKSMITH_DATA_DIR=/data \
    LOCKSMITH_BIND=0.0.0.0:8080 \
    LOCKSMITH_GATEWAY_BIND=0.0.0.0:8081 \
    LOCKSMITH_GATEWAY_ORG_MODE=token \
    LOCKSMITH_CONTROL_PLANE_URL=http://127.0.0.1:8080
VOLUME ["/data"]
EXPOSE 8080 8081
HEALTHCHECK --interval=15s --timeout=5s --start-period=30s --retries=3 CMD ["/usr/local/bin/locksmith", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/locksmith"]
CMD ["serve", "all"]
