# Local dev image for the core service (build context: the repository root).
# `docker compose -f infra/compose/compose.yaml build core`
FROM rust:1.100.1-slim-bookworm AS build
ENV RUSTUP_TOOLCHAIN=1.100.0
WORKDIR /src
COPY . .
# Behind a TLS-intercepting proxy, `just up` passes its CA as the `extra_ca` BuildKit secret (never stored in a layer).
# The crate downloads and the build directory are BuildKit caches, so a rebuild after a change compiles only what
# changed and needs no network once the crates are cached (`scripts/e2e-web.sh --prepare`).
RUN --mount=type=secret,id=extra_ca,required=false \
    --mount=type=cache,id=locksmith-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=locksmith-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=locksmith-core-target,target=/src/target,sharing=locked \
    if [ -s /run/secrets/extra_ca ]; then \
      export SSL_CERT_FILE=/run/secrets/extra_ca CARGO_HTTP_CAINFO=/run/secrets/extra_ca CURL_CA_BUNDLE=/run/secrets/extra_ca; \
    fi; \
    cargo build --release -p ls-core-service --bin locksmith-core \
    && cp target/release/locksmith-core /locksmith-core

FROM debian:bookworm-slim
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
RUN useradd --system --uid 10001 core
COPY --from=build /locksmith-core /usr/local/bin/locksmith-core
USER core
# scripts/e2e-web.sh labels the image with a hash of its inputs and rebuilds it only when they change.
ARG INPUTS_HASH=""
LABEL dev.locksmith.inputs="${INPUTS_HASH}"
ENTRYPOINT ["/usr/local/bin/locksmith-core"]
