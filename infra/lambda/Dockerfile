# The dev console's API as one AWS Lambda container image (arm64): the Rust control plane, the Rust core and the
# NestJS API behind infra/lambda/supervisor.mjs, served through the Lambda Web Adapter. Build context: the
# repository root.
#   docker buildx build --platform linux/arm64 -f infra/lambda/Dockerfile -t locksmith-console-api .
# Nothing secret is in the image: the supervisor reads its secrets from SSM at start.

# Lambda Web Adapter: turns each invocation into an HTTP request to the supervisor's router.
ARG LWA_IMAGE=public.ecr.aws/awsguru/aws-lambda-adapter:0.9.1
FROM ${LWA_IMAGE} AS lwa

FROM rust:1.100.0-slim-bookworm AS rust
ENV RUSTUP_TOOLCHAIN=1.100.0
WORKDIR /src
COPY . .
RUN --mount=type=secret,id=extra_ca,required=false \
    if [ -s /run/secrets/extra_ca ]; then \
      export SSL_CERT_FILE=/run/secrets/extra_ca CARGO_HTTP_CAINFO=/run/secrets/extra_ca CURL_CA_BUNDLE=/run/secrets/extra_ca; \
    fi; \
    cargo build --release --locked -p ls-control-plane --bin locksmith-api -p ls-core-service --bin locksmith-core

FROM node:24.12.0-bookworm-slim AS node
WORKDIR /app
COPY . .
# Only the API's dependencies (and the workspace packages it uses). tsx runs the TypeScript as in local dev.
RUN --mount=type=secret,id=extra_ca,required=false \
    if [ -s /run/secrets/extra_ca ]; then export NODE_EXTRA_CA_CERTS=/run/secrets/extra_ca; fi; \
    npm ci --workspace @locksmith/api --include-workspace-root=false --no-audit --no-fund

FROM node:24.12.0-bookworm-slim
COPY --from=lwa /lambda-adapter /opt/extensions/lambda-adapter
COPY --from=rust /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=rust /src/target/release/locksmith-api /usr/local/bin/locksmith-api
COPY --from=rust /src/target/release/locksmith-core /usr/local/bin/locksmith-core
WORKDIR /app
COPY --from=node /app/package.json /app/package.json
COPY --from=node /app/node_modules /app/node_modules
COPY --from=node /app/apps/api /app/apps/api
COPY --from=node /app/packages/core-client /app/packages/core-client
COPY --from=node /app/packages/emails /app/packages/emails
# tsx reads apps/api/tsconfig.json (decorators), which extends this one.
COPY --from=node /app/packages/tsconfig /app/packages/tsconfig
COPY infra/lambda/supervisor.mjs infra/lambda/supervisor.mjs
# The CA for Aurora's TLS certificates (not in the public trust stores): every database URL verifies against it.
ADD --chmod=644 https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem /etc/ssl/certs/rds-global-bundle.pem
ENV AWS_LWA_PORT=8000 \
    AWS_LWA_READINESS_CHECK_PATH=/_lambda/ready \
    AWS_LWA_ASYNC_INIT=true \
    NODE_ENV=production
USER node
CMD ["node", "infra/lambda/supervisor.mjs"]
